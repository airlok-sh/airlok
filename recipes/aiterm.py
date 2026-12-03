#!/usr/bin/env python3
"""Сессии ИИ-агента из браузера: сеансы tmux пользователя ai на отдельном сокете и проброс их экрана в дашборд.

  aiterm.py start ПАПКА ИНСТРУМЕНТ — новая сессия в ~/projects/ПАПКА (пусто — сам ~/projects): claude, codex,
                                     gemini или shell; печатает JSON с её именем
  aiterm.py stop ИМЯ               — закрыть сессию
  aiterm.py relay ID ИМЯ           — открыть сессию в браузере: агент сам подключается к дашборду по WebSocket
                                     и пробрасывает экран, пока вкладка открыта

Сервер не открывает входящих портов: соединение начинает агент, а дашборд только передаёт байты между ним и
браузером владельца и ничего из них не хранит. Сессии живут в tmux и после закрытия вкладки."""

import base64
import fcntl
import hashlib
import json
import os
import pty
import re
import select
import shlex
import signal
import socket
import ssl
import struct
import subprocess
import sys
import termios
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aiagent  # noqa: E402

DASHBOARD_CONF = "/etc/airlok/dashboard.env"
TOOLS = ("claude", "codex", "gemini", "shell")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TERMINAL_ID = re.compile(r"^[0-9a-f-]{36}$")
# Кадры от дашборда: первый байт — что в них. Ввод с клавиатуры, размер окна, пинг.
INPUT, RESIZE, PING = 0, 1, 2
KEEPALIVE = 25
MAX_LIFETIME = 12 * 3600
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def env_for(home):
    return {"HOME": home, "USER": aiagent.USER, "LOGNAME": aiagent.USER, "SHELL": "/bin/bash", "LANG": "C.UTF-8",
            "TERM": "xterm-256color", "PATH": f"{home}/.local/bin:/usr/local/bin:/usr/bin:/bin"}


def as_ai(args):
    return [aiagent.RUNUSER, "-u", aiagent.USER, "--", *args] if os.geteuid() == 0 else args


def project_dir(home, project):
    """Папка сессии: ~/projects или проект в нём (в том числе репозиторий проекта из нескольких)."""
    root = os.path.join(home, aiagent.WORKDIR)
    parts = project.split("/") if project else []
    # Проект и путь до репозитория в нём: репозитории бывают и в папках-группах (Projects/API-Microservices/…).
    if len(parts) > 1 + aiagent.REPO_DEPTH or not all(aiagent.PROJECT_NAME.match(p) for p in parts):
        raise RuntimeError("папка сессии — проект в ~/projects или репозиторий в нём")
    path = os.path.join(root, *parts)
    if not os.path.isdir(path) or not os.path.realpath(path).startswith(os.path.realpath(root)):
        raise RuntimeError(f"нет папки ~/{aiagent.WORKDIR}/{project}" if project else f"нет папки ~/{aiagent.WORKDIR}")
    return path


def tool_command(home, tool, mode):
    """Что запустить в сессии. После выхода из инструмента остаётся оболочка: сессия не пропадает на полуслове."""
    if tool == "shell":
        return "exec bash -l"
    if not os.access(os.path.join(home, ".local", "bin", tool), os.X_OK):
        raise RuntimeError(f"{tool} на сервере не установлен")
    cmd = tool
    if tool == "claude" and mode != "default":
        cmd += f" --permission-mode {shlex.quote(mode)}"
    return f"{cmd}; exec bash -l"


def free_name(base, taken):
    if base not in taken:
        return base
    for i in range(2, aiagent.MAX_SESSIONS + 2):
        if f"{base}-{i}" not in taken:
            return f"{base}-{i}"
    raise RuntimeError("слишком много сессий: закройте ненужные")


def tmux(home, *args):
    p = subprocess.run(as_ai(["tmux", "-L", aiagent.TERM_SOCKET, *args]), env=env_for(home), cwd=home,
                       capture_output=True, text=True, timeout=15, check=False)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip().splitlines()[-1] if p.stderr.strip() else f"tmux вернул {p.returncode}")
    return p.stdout


def start(home, project, tool, mode="default"):
    if tool not in TOOLS:
        raise RuntimeError("инструмент — claude, codex, gemini или shell")
    path = project_dir(home, project)
    current = aiagent.sessions(home)
    if len(current) >= aiagent.MAX_SESSIONS:
        raise RuntimeError("слишком много сессий: закройте ненужные")
    base = project.split("/")[-1] if project else aiagent.WORKDIR
    name = free_name(base, {s["name"] for s in current})
    command = tool_command(home, tool, mode)
    tmux(home, "new-session", "-d", "-s", name, "-c", path, "-x", "160", "-y", "48", "bash", "-lc", command)
    for opt in (("@airlok_tool", tool), ("@airlok_project", project), ("status", "off"), ("mouse", "on"), ("history-limit", "20000")):
        # «=имя:» — точно эта сессия: у set-option цель — окно, и без двоеточия tmux 3.2 её не находит.
        tmux(home, "set-option", "-t", f"={name}:", *opt)
    return name


def stop(home, name):
    if not NAME.match(name):
        raise RuntimeError("нет такой сессии")
    tmux(home, "kill-session", "-t", f"={name}")


class WebSocket:
    """Клиент WebSocket (RFC 6455) на одной стандартной библиотеке: агенту на сервере нечего ставить."""

    def __init__(self, url, headers, timeout=15):
        p = urllib.parse.urlsplit(url)
        host, port = p.hostname, p.port or (443 if p.scheme == "wss" else 80)
        sock = socket.create_connection((host, port), timeout=timeout)
        if p.scheme == "wss":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [f"GET {p.path or '/'} HTTP/1.1", f"Host: {p.netloc}", "Upgrade: websocket", "Connection: Upgrade",
                 f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13", *[f"{k}: {v}" for k, v in headers.items()]]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk or len(head) > 16384:
                raise ConnectionError("дашборд не ответил на подключение")
            head += chunk
        head, self.buf = head.split(b"\r\n\r\n", 1)
        status, *fields = head.decode("latin-1").split("\r\n")
        if " 101 " not in status + " ":
            raise ConnectionError(f"дашборд не открыл соединение: {status.strip()}")
        accept = base64.b64encode(hashlib.sha1(key.encode() + WS_GUID).digest()).decode()
        if not any(f.lower().startswith("sec-websocket-accept:") and f.split(":", 1)[1].strip() == accept for f in fields):
            raise ConnectionError("дашборд ответил не по протоколу WebSocket")
        sock.settimeout(None)
        self.sock = sock
        self.parts = []

    def fileno(self):
        return self.sock.fileno()

    def tls_pending(self):
        """Расшифрованные байты, которые TLS уже получил: select о них не узнает."""
        return isinstance(self.sock, ssl.SSLSocket) and self.sock.pending() > 0

    def send(self, data, opcode=2):
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack("!Q", n)
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(head + mask + body)

    def read(self):
        """Дочитывает данные из сокета и отдаёт готовые сообщения: [(opcode, данные)]. None — соединение закрыто."""
        chunk = self.sock.recv(65536)
        if not chunk:
            return None
        self.buf += chunk
        return self.frames()

    def frames(self):
        out = []
        while True:
            frame = self.parse()
            if frame is None:
                return out
            fin, opcode, data = frame
            if opcode == 9:
                self.send(data, opcode=10)
            elif opcode == 8:
                return out + [(8, data)]
            elif opcode in (0, 1, 2):
                self.parts.append(data)
                if fin:
                    out.append((opcode or 2, b"".join(self.parts)))
                    self.parts = []

    def parse(self):
        b = self.buf
        if len(b) < 2:
            return None
        fin, opcode, masked, n = b[0] & 0x80, b[0] & 0x0F, b[1] & 0x80, b[1] & 0x7F
        i = 2
        if n == 126:
            if len(b) < 4:
                return None
            n, i = struct.unpack("!H", b[2:4])[0], 4
        elif n == 127:
            if len(b) < 10:
                return None
            n, i = struct.unpack("!Q", b[2:10])[0], 10
        mask = b[i:i + 4] if masked else b""
        i += 4 if masked else 0
        if len(b) < i + n:
            return None
        data = b[i:i + n]
        if masked:
            data = bytes(x ^ mask[j % 4] for j, x in enumerate(data))
        self.buf = b[i + n:]
        return bool(fin), opcode, data

    def close(self):
        try:
            self.send(b"", opcode=8)
            self.sock.close()
        except OSError:
            pass


def resize(fd, payload):
    try:
        size = json.loads(payload)
        cols, rows = int(size["cols"]), int(size["rows"])
    except (ValueError, KeyError, TypeError):
        return
    if 10 <= cols <= 500 and 5 <= rows <= 200:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def handle(fd, frames):
    """Кадры от дашборда: ввод — в сессию, размер окна — терминалу. False — дашборд закрыл соединение."""
    for opcode, data in frames:
        if opcode == 8:
            return False
        if data[:1] == bytes([INPUT]):
            os.write(fd, data[1:])
        elif data[:1] == bytes([RESIZE]):
            resize(fd, data[1:])
    return True


def child_gone(child):
    try:
        return os.waitpid(child, os.WNOHANG)[0] == child
    except ChildProcessError:
        return True


def pump(ws, fd, child, deadline):
    """Байты между экраном сессии и дашбордом, пока открыта вкладка и жива сессия."""
    last = time.monotonic()
    if not handle(fd, ws.frames()):
        return
    while time.monotonic() < deadline:
        ready = select.select([ws, fd], [], [], 0 if ws.tls_pending() else KEEPALIVE)[0]
        if ws.tls_pending() and ws not in ready:
            ready.append(ws)
        if fd in ready:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                return
            ws.send(data)
            last = time.monotonic()
        if ws in ready:
            frames = ws.read()
            if frames is None or not handle(fd, frames):
                return
        if time.monotonic() - last >= KEEPALIVE:
            ws.send(b"")
            last = time.monotonic()
        if child_gone(child):
            return


def relay(home, terminal_id, name, conf=None):
    if not TERMINAL_ID.match(terminal_id) or not NAME.match(name):
        raise RuntimeError("неверная сессия")
    conf = conf or aiagent.read_conf(DASHBOARD_CONF)
    base, token = conf.get("AIRLOK_API_URL", "").rstrip("/"), conf.get("AIRLOK_AGENT_TOKEN", "")
    if not base or not token:
        raise RuntimeError("агент не подключён к дашборду")
    url = re.sub(r"^http", "ws", base) + f"/agent/v1/ai-terminals/{terminal_id}"
    ws = WebSocket(url, {"Authorization": f"Bearer {token}"})
    child, fd = pty.fork()
    if child == 0:
        env = env_for(home)
        os.chdir(home)
        args = as_ai(["env", "-i", *[f"{k}={v}" for k, v in env.items()], "tmux", "-L", aiagent.TERM_SOCKET, "attach-session", "-t", f"={name}"])
        os.execvpe(args[0], args, env)
    try:
        pump(ws, fd, child, time.monotonic() + MAX_LIFETIME)
    finally:
        ws.close()
        detach(fd, child)


def detach(fd, child):
    """Отключает клиента tmux, а сессия остаётся: закрытый терминал отключает его сам, runuser — дожидаемся,
    а если не вышел за 3 секунды, добиваем."""
    os.close(fd)
    end = time.monotonic() + 3
    while time.monotonic() < end:
        if child_gone(child):
            return
        time.sleep(0.1)
    try:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
    except (OSError, ChildProcessError):
        pass


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    home = aiagent.home_dir()
    if not home:
        print(json.dumps({"status": "failed", "message": "на сервере нет пользователя ai: сначала поставьте ИИ-агента"}))
        return 1
    try:
        if cmd == "start" and len(argv) == 4:
            name = start(home, argv[2], argv[3], aiagent.conf_mode(aiagent.read_conf()))
            print(json.dumps({"status": "success", "message": f"сессия {name} запущена", "name": name}, ensure_ascii=False))
        elif cmd == "stop" and len(argv) == 3:
            stop(home, argv[2])
            print(json.dumps({"status": "success", "message": f"сессия {argv[2]} закрыта", "name": argv[2]}, ensure_ascii=False))
        elif cmd == "relay" and len(argv) == 4:
            relay(home, argv[2], argv[3])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (OSError, RuntimeError, ValueError, ConnectionError) as e:
        print(json.dumps({"status": "failed", "message": str(e)}, ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
