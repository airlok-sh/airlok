import base64
import hashlib
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes"))
import aiagent  # noqa: E402
import aiterm  # noqa: E402


def server_frame(data, opcode=2):
    n = len(data)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + struct.pack("!H", n)
    else:
        head += bytes([127]) + struct.pack("!Q", n)
    return head + data


class FakeDashboard:
    """Сервер WebSocket на сокете: принимает подключение агента, запоминает его кадры и шлёт свои."""

    def __init__(self, replies):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.replies, self.got, self.headers = replies, [], ""
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.sock.accept()
        head = b""
        while b"\r\n\r\n" not in head:
            head += conn.recv(4096)
        self.headers = head.decode()
        key = [line.split(":", 1)[1].strip() for line in self.headers.split("\r\n") if line.lower().startswith("sec-websocket-key")][0]
        accept = base64.b64encode(hashlib.sha1(key.encode() + aiterm.WS_GUID).digest()).decode()
        conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
                     + b"".join(self.replies))
        buf = b""
        conn.settimeout(2)
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        while len(buf) >= 2:
            n, i = buf[1] & 0x7F, 2
            if n == 126:
                n, i = struct.unpack("!H", buf[2:4])[0], 4
            mask = buf[i:i + 4]
            data = bytes(x ^ mask[j % 4] for j, x in enumerate(buf[i + 4:i + 4 + n]))
            self.got.append((buf[0] & 0x0F, data))
            buf = buf[i + 4 + n:]
        conn.close()


class WebSocketTest(unittest.TestCase):
    def test_handshake_frames_and_masking(self):
        big = os.urandom(70000)
        dash = FakeDashboard([server_frame(b"hello"), server_frame(b"x" * 300), server_frame(big), server_frame(b"p", opcode=9)])
        ws = aiterm.WebSocket(f"ws://127.0.0.1:{dash.port}/agent/v1/ai-terminals/abc", {"Authorization": "Bearer t0k"})
        self.assertIn("Authorization: Bearer t0k", dash.headers)
        self.assertIn("GET /agent/v1/ai-terminals/abc HTTP/1.1", dash.headers)
        frames = ws.frames()
        while sum(len(d) for _, d in frames) < 5 + 300 + 70000:
            frames += ws.read()
        self.assertEqual([d for _, d in frames], [b"hello", b"x" * 300, big], "ping не попадает в данные")
        ws.send(b"\x00ls\r")
        ws.send(b"y" * 200)
        ws.close()
        dash.thread.join(5)
        self.assertEqual(dash.got[0], (10, b"p"), "на ping агент отвечает pong")
        self.assertEqual(dash.got[1:3], [(2, b"\x00ls\r"), (2, b"y" * 200)], "кадры агента замаскированы и доходят как есть")
        self.assertEqual(dash.got[3][0], 8)

    def test_refused_upgrade(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def deny():
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            conn.close()
        threading.Thread(target=deny, daemon=True).start()
        with self.assertRaisesRegex(ConnectionError, "404"):
            aiterm.WebSocket(f"ws://127.0.0.1:{srv.getsockname()[1]}/x", {})


class SessionsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        os.makedirs(os.path.join(self.home, "projects", "shop"))
        os.makedirs(os.path.join(self.home, "projects", "market", "api"))
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        claude = os.path.join(self.home, ".local", "bin", "claude")
        with open(claude, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(claude, 0o755)

    def test_list(self):
        out = ("shop\t1764700000\t1\tclaude\tshop\t\nprojects\t1764700100\t0\tshell\t\t\nbad line\n"
               "chat-5f0c2a1e\t1764700200\t0\tclaude\tshop\t5f0c2a1e-8d3b-4c7a-9e21-0b6d4f3a2c19\n")
        with mock.patch.object(aiagent, "run", return_value=(0, out)):
            got = aiagent.sessions(self.home)
        self.assertEqual(got, [
            {"name": "shop", "tool": "claude", "project": "shop", "started_at": "2025-12-02T18:26:40Z", "attached": True},
            {"name": "projects", "tool": "shell", "started_at": "2025-12-02T18:28:20Z", "attached": False},
            {"name": "chat-5f0c2a1e", "tool": "claude", "project": "shop", "started_at": "2025-12-02T18:30:00Z", "attached": False,
             "chat": "5f0c2a1e-8d3b-4c7a-9e21-0b6d4f3a2c19"},
        ])
        with mock.patch.object(aiagent, "run", return_value=(1, "")):
            self.assertEqual(aiagent.sessions(self.home), [], "tmux ещё не запущен — сессий нет")

    def test_start(self):
        calls = []
        with mock.patch.object(aiterm, "tmux", side_effect=lambda home, *a: calls.append(a) or ""), \
                mock.patch.object(aiagent, "sessions", return_value=[{"name": "shop"}]):
            name = aiterm.start(self.home, "shop", "claude", "acceptEdits")
        self.assertEqual(name, "shop-2", "имя занято — следующее")
        new = calls[0]
        self.assertEqual(new[:8], ("new-session", "-d", "-s", "shop-2", "-c", os.path.join(self.home, "projects", "shop"), "-x", "160"))
        self.assertEqual(new[-3:], ("bash", "-lc", "claude --permission-mode acceptEdits; exec bash -l"), "после выхода остаётся оболочка")
        self.assertIn(("set-option", "-t", "=shop-2:", "@airlok_tool", "claude"), calls)
        with mock.patch.object(aiterm, "tmux", side_effect=lambda home, *a: calls.append(a) or ""), \
                mock.patch.object(aiagent, "sessions", return_value=[]):
            self.assertEqual(aiterm.start(self.home, "market/api", "shell"), "api")
            self.assertEqual(aiterm.start(self.home, "", "shell"), "projects")
            for project, tool, why in (("../etc", "shell", "папка"), ("shop", "codex", "не установлен"), ("nope", "shell", "нет папки"),
                                       ("shop", "vim", "инструмент"), ("a/b/c/d/e/f/g/h", "shell", "папка")):
                with self.assertRaisesRegex(RuntimeError, why):
                    aiterm.start(self.home, project, tool)

    def test_resize_bounds(self):
        with mock.patch.object(aiterm.fcntl, "ioctl") as ioctl:
            aiterm.resize(5, b'{"cols": 120, "rows": 40}')
            aiterm.resize(5, b'{"cols": 9999, "rows": 40}')
            aiterm.resize(5, b"not json")
        self.assertEqual(ioctl.call_count, 1)
        self.assertEqual(ioctl.call_args[0][2], struct.pack("HHHH", 40, 120, 0, 0))

    def test_handle_frames(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        with mock.patch.object(aiterm, "resize") as rs:
            self.assertTrue(aiterm.handle(w, [(2, b"\x00ls\n"), (2, b"\x01{}"), (2, b"\x02"), (2, b"")]))
            self.assertFalse(aiterm.handle(w, [(8, b"")]), "дашборд закрыл соединение")
        os.close(w)
        self.assertEqual(os.read(r, 100), b"ls\n")
        rs.assert_called_once()

    def test_relay_needs_dashboard(self):
        with self.assertRaisesRegex(RuntimeError, "не подключён"):
            aiterm.relay(self.home, "0190d7a4-1a2b-7c3d-8e4f-001122334455", "shop", conf={})
        with self.assertRaisesRegex(RuntimeError, "неверная"):
            aiterm.relay(self.home, "../x", "shop", conf={})

    def test_main_prints_json(self):
        with mock.patch.object(aiagent, "home_dir", return_value=self.home), mock.patch.object(aiterm, "start", return_value="shop"), \
                mock.patch.object(aiagent, "read_conf", return_value={"AI_MODE": "plan"}), \
                mock.patch.object(sys, "stdout", new_callable=__import__("io").StringIO) as out:
            self.assertEqual(aiterm.main(["aiterm.py", "start", "shop", "claude"]), 0)
        self.assertEqual(json.loads(out.getvalue())["name"], "shop")


if __name__ == "__main__":
    unittest.main()
