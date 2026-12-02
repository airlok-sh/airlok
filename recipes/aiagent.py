#!/usr/bin/env python3
"""ИИ-агент на сервере: что стоит, вошёл ли Claude в аккаунт и работает ли Remote Control.

    aiagent.py report        — JSON для отметки сервера в дашборде (healthcheck.sh); {} — агента нет
    aiagent.py status        — то же словами, для человека
    aiagent.py logged-in     — код 0, если Claude вошёл в аккаунт: условие запуска службы Remote Control
    aiagent.py prepare [--bypass] — от пользователя ai: ответы на вопросы первого запуска в настройках Claude
    aiagent.py login-start   — начать вход в Claude: JSON со ссылкой для дашборда
    aiagent.py login-code    — передать Claude код со страницы claude.ai (код — на stdin): JSON с итогом
    aiagent.py install-claude-ipv4 — от пользователя ai: поставить Claude Code по IPv4 (запасной путь установки)
    aiagent.py update-claude-ipv4  — от пользователя ai: обновить Claude Code по IPv4 и убрать прежние сборки

Ставит агента ai-agent.sh. Содержимое сессий отчёт не читает: только версии, вход и состояние службы.
"""
import hashlib
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time

USER = "ai"
CONF = "/etc/airlok/ai.env"
UNIT = "airlok-ai-remote.service"
TMUX_SOCKET = "airlok-ai"
TMUX_SESSION = "remote"
CACHE = "/var/lib/airlok/health/ai-cache.json"
TOOLS = ("claude", "codex", "gemini")
# claude --version и claude auth status — по секунде на вызов, а отметка уходит раз в минуту. Пока
# Remote Control не работает, вход проверяем чаще: человек как раз входит или вход истёк.
CACHE_TTL = 600
CACHE_TTL_PROBLEM = 120
VERSION = re.compile(r"\d+\.\d+\.\d+")
# Вопросы, которые Claude Code задаёт на экране при первом запуске и ждёт ответа человека.
PROMPTS = ("Enable Remote Control? (y/n)", "Yes, I trust this folder", "Quick safety check")
# Ищем по PATH root: в PATH пользователя ai, с которым идёт команда, /usr/sbin нет.
RUNUSER = shutil.which("runuser") or "/usr/sbin/runuser"
WORKDIR = "projects"
LOGIN_SESSION = "login"
# Столько окно дашборда ждёт код со страницы claude.ai: потом вход начинают заново.
LOGIN_TIMEOUT = 900
LOGIN_URL = re.compile(r"https://(?:claude\.ai|claude\.com|platform\.claude\.com)/\S+")
# Код со страницы claude.ai — знаки base64url, состояние входа — после #.
LOGIN_CODE = re.compile(r"^[A-Za-z0-9._~#=+/-]{8,1024}$")
LOGIN_REFUSED = re.compile(r"Couldn't log in:\s*(.+)")
# Вопросы Remote Control в строку (readline): на них отвечает y, после входа из дашборда.
RC_QUESTIONS = (re.compile(r"Enable Remote Control\? \(y/n\)\s*$"), re.compile(r"Trust .+\? \[y/N\]\s*$"))


def read_conf(path=CONF):
    conf = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                key, sep, value = line.strip().partition("=")
                if sep and not key.startswith("#"):
                    conf[key] = value
    except FileNotFoundError:
        pass
    return conf


def chosen_tools(conf):
    return [t for t in TOOLS if t in conf.get("AI_TOOLS", "").split(",")]


def home_dir():
    try:
        return pwd.getpwnam(USER).pw_dir
    except KeyError:
        return None


def run(args, home, timeout=30):
    """Команда от пользователя ai с его HOME и ~/.local/bin в PATH: (код, вывод) или None — не запустилась."""
    if os.geteuid() == 0:
        args = [RUNUSER, "-u", USER, "--", *args]
    env = {"HOME": home, "USER": USER, "LOGNAME": USER, "LANG": "C.UTF-8",
           "PATH": f"{home}/.local/bin:/usr/local/bin:/usr/bin:/bin"}
    try:
        p = subprocess.run(args, env=env, cwd=home, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.returncode, p.stdout


def tool_version(home, name):
    path = os.path.join(home, ".local", "bin", name)
    if not os.access(path, os.X_OK):
        return None
    res = run([path, "--version"], home)
    m = VERSION.search(res[1]) if res and res[0] == 0 else None
    # Стоит, но версию не назвал: всё равно стоит.
    return m.group(0) if m else "?"


def parse_login(out):
    """Ответ claude auth status --json: yes, no или unknown, если его не понять."""
    try:
        data = json.loads(out or "")
    except ValueError:
        return "unknown"
    if not isinstance(data, dict) or not isinstance(data.get("loggedIn"), bool):
        return "unknown"
    return "yes" if data["loggedIn"] else "no"


def login_state(home):
    claude = os.path.join(home, ".local", "bin", "claude")
    if not os.access(claude, os.X_OK):
        return "no"
    # Код выхода 1 — и «не вошёл», и сбой, поэтому смотрим на сам ответ, а не на код.
    res = run([claude, "auth", "status", "--json"], home)
    return parse_login(res[1]) if res else "unknown"


def remote_state(active, screen):
    """Состояние службы Remote Control по ActiveState systemd и экрану tmux.

    running — работает; answer — Claude ждёт ответа на экране (первый запуск); restarting — падает и
    перезапускается; stopped — не запущена: не вошли, вход истёк или служба выключена."""
    if active == "active":
        return "answer" if any(p in (screen or "") for p in PROMPTS) else "running"
    if active in ("activating", "deactivating", "reloading"):
        return "restarting"
    return "stopped"


def service_active():
    try:
        p = subprocess.run(["systemctl", "show", "-p", "ActiveState", "--value", UNIT],
                           capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout.strip()


def screen_text(home):
    res = run(["tmux", "-L", TMUX_SOCKET, "capture-pane", "-p", "-t", TMUX_SESSION], home, timeout=10)
    return res[1] if res and res[0] == 0 else ""


def load_cache(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_cache(path, data):
    tmp = f"{path}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except OSError:
        pass


def cache_fresh(cache, tools, now, remote):
    ttl = CACHE_TTL if remote in ("off", "running") else CACHE_TTL_PROBLEM
    return cache.get("tools_set") == tools and isinstance(cache.get("at"), (int, float)) and 0 <= now - cache["at"] < ttl


def build_report(conf, versions, login, remote, latest=None):
    tools = chosen_tools(conf)
    report = {
        "tools": {t: versions.get(t) for t in tools},
        "sudo": conf.get("AI_SUDO") == "1",
        "bypass": conf.get("AI_BYPASS") == "1",
    }
    if "claude" in tools:
        report["login"] = login
        report["remote"] = remote
        # Свежая версия — для кнопки «Обновить»: сам Claude там, где его загрузки режут по IPv6, обновиться не может.
        if latest:
            report["latest"] = {"claude": latest}
    return report


def claude_latest():
    """Свежая версия Claude Code по IPv4; None — не узнали: кнопки обновления не будет."""
    try:
        v = curl4(f"{CLAUDE_DOWNLOADS}/latest", timeout=10, retries=0).decode("utf-8", "replace").strip()
    except (OSError, RuntimeError):
        return None
    return v if VERSION.fullmatch(v) else None


def report(conf_path=CONF, cache_path=CACHE, now=None):
    """cache_path None — без кэша: человеку в status нужен ответ на сейчас."""
    conf = read_conf(conf_path)
    tools = chosen_tools(conf)
    home = home_dir()
    if not tools or not home:
        return {}
    now = time.time() if now is None else now
    remote = "off"
    if "claude" in tools:
        active = service_active()
        remote = remote_state(active, screen_text(home) if active == "active" else "")
    cache = load_cache(cache_path) if cache_path else {}
    if not cache_fresh(cache, tools, now, remote):
        cache = {
            "at": now, "tools_set": tools,
            "versions": {t: tool_version(home, t) for t in tools},
            "login": login_state(home) if "claude" in tools else "no",
            "latest": claude_latest() if "claude" in tools else None,
        }
        if cache_path:
            save_cache(cache_path, cache)
    return build_report(conf, cache.get("versions") or {}, cache.get("login", "unknown"), remote, cache.get("latest"))


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_json(path, data):
    tmp = f"{path}.airlok-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def prepare(home, bypass):
    """Ответы на вопросы первого запуска — заранее, в настройках Claude, как подсказывает он сам: доверие
    к ~/projects, согласие на Remote Control и, если человек выбрал, на работу без подтверждений.
    Запускается от пользователя ai: root по ссылкам в чужой домашней папке не пишет."""
    path = os.path.join(home, ".claude.json")
    conf = load_json(path)
    projects = conf.get("projects") if isinstance(conf.get("projects"), dict) else {}
    workdir = os.path.join(home, WORKDIR)
    project = projects.get(workdir) if isinstance(projects.get(workdir), dict) else {}
    projects[workdir] = {**project, "hasTrustDialogAccepted": True}
    save_json(path, {**conf, "projects": projects, "remoteDialogSeen": True})
    if bypass:
        settings_dir = os.path.join(home, ".claude")
        os.makedirs(settings_dir, mode=0o700, exist_ok=True)
        settings = os.path.join(settings_dir, "settings.json")
        save_json(settings, {**load_json(settings), "skipDangerousModePermissionPrompt": True})


CLAUDE_DOWNLOADS = "https://downloads.claude.ai/claude-code-releases"
ARCHES = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}


def curl4(url, out=None, timeout=900, retries=3):
    """Загрузка только по IPv4: downloads.claude.ai у некоторых хостеров отвечает 403 на IPv6 сервера."""
    # --retry повторяет и обрыв по времени: CDN отвечает за доли секунды, но изредка не отвечает вовсе.
    args = ["curl", "-4", "-fsSL", "--retry", str(retries), "--retry-delay", "2", "--max-time", str(timeout), url] + (["-o", out] if out else [])
    p = subprocess.run(args, capture_output=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"{url}: {p.stderr.decode('utf-8', 'replace').strip() or f'curl вернул {p.returncode}'}")
    return p.stdout


def claude_platform(machine, musl):
    arch = ARCHES.get(machine)
    if not arch:
        raise RuntimeError(f"Claude Code не собирают под архитектуру {machine}")
    return f"linux-{arch}" + ("-musl" if musl else "")


def install_claude_ipv4(home, fetch=curl4, version=None):
    """Запасная установка Claude Code: та же сборка с downloads.claude.ai и та же проверка по манифесту, что у
    официального установщика, только по IPv4. Сам установщик в конце запускает claude install, а тот качает
    сборку заново через встроенный Bun — ему IPv4 не задать. Раскладка — как у claude install."""
    platform = claude_platform(os.uname().machine, any(os.path.exists(f"/lib/libc.musl-{m}.so.1") for m in ("x86_64", "aarch64")))
    version = version or fetch(f"{CLAUDE_DOWNLOADS}/latest", timeout=60).decode("utf-8", "replace").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", version):
        raise RuntimeError("downloads.claude.ai не назвал версию Claude Code")
    manifest = json.loads(fetch(f"{CLAUDE_DOWNLOADS}/{version}/manifest.json", timeout=60))
    checksum = manifest.get("platforms", {}).get(platform, {}).get("checksum", "")
    if not re.fullmatch(r"[a-f0-9]{64}", checksum):
        raise RuntimeError(f"в манифесте Claude Code {version} нет сборки {platform}")
    versions = os.path.join(home, ".local", "share", "claude", "versions")
    os.makedirs(versions, exist_ok=True)
    os.makedirs(os.path.join(home, ".local", "bin"), exist_ok=True)
    tmp = os.path.join(versions, f".{version}.download")
    try:
        fetch(f"{CLAUDE_DOWNLOADS}/{version}/{platform}/claude", out=tmp)
        digest = hashlib.sha256()
        with open(tmp, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                digest.update(chunk)
        if digest.hexdigest() != checksum:
            raise RuntimeError("контрольная сумма сборки Claude Code не совпала с манифестом")
        os.chmod(tmp, 0o755)
        os.replace(tmp, os.path.join(versions, version))
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    link = os.path.join(home, ".local", "bin", "claude")
    tmp_link = link + ".airlok-tmp"
    if os.path.lexists(tmp_link):
        os.remove(tmp_link)
    os.symlink(os.path.join(versions, version), tmp_link)
    os.replace(tmp_link, link)
    conf_path = os.path.join(home, ".claude.json")
    save_json(conf_path, {**load_json(conf_path), "installMethod": "native", "autoUpdates": False})
    return version


def installed_claude(home):
    """Версия, на которую указывает ~/.local/bin/claude; None — ссылки нет."""
    try:
        return os.path.basename(os.readlink(os.path.join(home, ".local", "bin", "claude")))
    except OSError:
        return None


def update_claude_ipv4(home, fetch=curl4):
    """Свежий Claude Code тем же путём, что и запасная установка, и без прежних сборок: каждая — около 200 МБ.
    Возвращает (было, стало); одинаковые — уже стояла последняя."""
    before = installed_claude(home)
    latest = fetch(f"{CLAUDE_DOWNLOADS}/latest", timeout=60).decode("utf-8", "replace").strip()
    if latest == before:
        return before, before
    after = install_claude_ipv4(home, fetch, version=latest)
    versions = os.path.join(home, ".local", "share", "claude", "versions")
    for name in os.listdir(versions):
        path = os.path.join(versions, name)
        if name != after and not name.startswith(".") and os.path.isfile(path) and not os.path.islink(path):
            os.remove(path)
    return before, after


def tmux(home, *args, stdin=None, timeout=10):
    """Команда tmux пользователя ai на сокете агента; True — удалась."""
    if os.geteuid() == 0:
        cmd = [RUNUSER, "-u", USER, "--", "tmux", "-L", TMUX_SOCKET, *args]
    else:
        cmd = ["tmux", "-L", TMUX_SOCKET, *args]
    env = {"HOME": home, "USER": USER, "LOGNAME": USER, "LANG": "C.UTF-8", "TERM": "xterm-256color",
           "PATH": f"{home}/.local/bin:/usr/local/bin:/usr/bin:/bin"}
    try:
        p = subprocess.run(cmd, env=env, cwd=home, input=stdin, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return p.returncode == 0


def pane(home, session):
    """Экран сессии tmux и закончился ли её процесс; None — сессии нет."""
    res = run(["tmux", "-L", TMUX_SOCKET, "display-message", "-p", "-t", session, "#{pane_dead}"], home, timeout=10)
    if not res or res[0] != 0:
        return None
    shot = run(["tmux", "-L", TMUX_SOCKET, "capture-pane", "-p", "-J", "-t", session], home, timeout=10)
    return (shot[1] if shot and shot[0] == 0 else ""), res[1].strip() == "1"


def login_url(screen):
    m = LOGIN_URL.search(screen or "")
    return m.group(0) if m else ""


def refusal(screen):
    """Почему Claude не принял код — словами для человека."""
    m = LOGIN_REFUSED.search(screen or "")
    if not m:
        return "Claude не вошёл в аккаунт. Получите новую ссылку и попробуйте ещё раз."
    if "wasn't accepted" in m.group(1):
        return "Код не подошёл: он неполный, устарел или уже использован. Получите новую ссылку и войдите снова."
    return "Claude не принял код: " + m.group(1).strip()[:300]


def claude_ready(conf):
    home = home_dir()
    if "claude" not in chosen_tools(conf) or not home:
        return None, "Claude Code на сервере не настроен: подготовьте сервер под ИИ-агента"
    claude = os.path.join(home, ".local", "bin", "claude")
    if not os.access(claude, os.X_OK):
        return None, "Claude Code не найден на сервере: запустите подготовку ещё раз"
    return home, ""


def login_start(conf, wait=40, step=1.0):
    """Запускает claude auth login в tmux и ждёт ссылку: процесс живёт, пока человек не пришлёт код."""
    home, why = claude_ready(conf)
    if not home:
        return {"status": "failed", "message": why}
    prep = [sys.executable, os.path.abspath(__file__), "prepare"] + (["--bypass"] if conf.get("AI_BYPASS") == "1" else [])
    if not run(prep, home):
        return {"status": "failed", "message": "не удалось записать настройки Claude"}
    claude = os.path.join(home, ".local", "bin", "claude")
    tmux(home, "kill-session", "-t", LOGIN_SESSION)
    # Окно широкое, чтобы ссылка уместилась в строку; экран остаётся после выхода — там причина отказа.
    started = tmux(home, "new-session", "-d", "-s", LOGIN_SESSION, "-x", "500", "-y", "50", "-c", os.path.join(home, WORKDIR),
                   f"timeout {LOGIN_TIMEOUT} {claude} auth login --claudeai", ";",
                   "set-option", "-t", LOGIN_SESSION, "remain-on-exit", "on")
    if not started:
        return {"status": "failed", "message": "не удалось запустить вход в Claude"}
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        time.sleep(step)
        state = pane(home, LOGIN_SESSION)
        if state is None:
            break
        screen, dead = state
        url = login_url(screen)
        if url and not dead:
            return {"status": "success", "url": url}
        if dead:
            tail = " ".join(screen.split())[-300:]
            return {"status": "failed", "message": "вход в Claude закрылся, не показав ссылку" + (f": {tail}" if tail else "")}
    tmux(home, "kill-session", "-t", LOGIN_SESSION)
    return {"status": "failed", "message": "Claude не показал ссылку для входа за 40 секунд"}


def answer_questions(home, wait=45, step=3.0):
    """После входа из дашборда отвечает y на вопросы Remote Control в строку, если они всё же появились:
    человек согласился на Remote Control, нажав «Войти». Ответ сразу после вопроса Claude не засчитывает,
    поэтому отвечаем, пока вопрос на экране."""
    deadline = time.monotonic() + wait
    calm = 0
    while time.monotonic() < deadline and calm < 3:
        time.sleep(step)
        lines = [line for line in screen_text(home).splitlines() if line.strip()]
        if lines and any(q.search(lines[-1]) for q in RC_QUESTIONS):
            tmux(home, "send-keys", "-t", TMUX_SESSION, "y", "Enter")
            calm = 0
        elif service_active() == "active":
            calm += 1


def login_code(conf, code, wait=60, step=1.0):
    """Передаёт код в идущий вход и ждёт итога; удачный вход запускает Remote Control."""
    home, why = claude_ready(conf)
    if not home:
        return {"status": "failed", "message": why}
    code = code.strip()
    if not LOGIN_CODE.match(code):
        return {"status": "failed", "message": "Это не похоже на код со страницы claude.ai: скопируйте его целиком."}
    state = pane(home, LOGIN_SESSION)
    if state is None or state[1]:
        return {"status": "failed", "message": "Вход уже закрылся: получите новую ссылку."}
    # Код — через буфер tmux со stdin: в аргументах команд его увидел бы любой пользователь сервера.
    if not (tmux(home, "load-buffer", "-b", "airlok-login", "-", stdin=code)
            and tmux(home, "paste-buffer", "-d", "-b", "airlok-login", "-t", LOGIN_SESSION)
            and tmux(home, "send-keys", "-t", LOGIN_SESSION, "Enter")):
        tmux(home, "delete-buffer", "-b", "airlok-login")
        return {"status": "failed", "message": "не удалось передать код Claude"}
    deadline = time.monotonic() + wait
    screen = ""
    while time.monotonic() < deadline:
        time.sleep(step)
        state = pane(home, LOGIN_SESSION)
        if state is None:
            break
        screen, dead = state
        if dead:
            break
    tmux(home, "kill-session", "-t", LOGIN_SESSION)
    try:
        os.remove(CACHE)
    except OSError:
        pass
    if login_state(home) != "yes":
        return {"status": "failed", "message": refusal(screen)}
    try:
        subprocess.run(["systemctl", "enable", UNIT], capture_output=True, timeout=30, check=False)
        subprocess.run(["systemctl", "restart", UNIT], capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        # Вход уже удался: служба поднимется сама, её условие запуска — вход в Claude.
        pass
    answer_questions(home)
    return {"status": "success", "message": "Claude вошёл в аккаунт, Remote Control запускается"}


TOOL_NAMES = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI"}
REMOTE_WORDS = {
    "running": "работает: подключайтесь из приложения Claude или с claude.ai/code",
    "answer": "Claude ждёт ответа на экране сервера: sudo /opt/airlok/recipes/ai-agent.sh connect",
    "restarting": "не держится и перезапускается: войдите заново — sudo /opt/airlok/recipes/ai-agent.sh connect",
    "stopped": "не запущен: sudo /opt/airlok/recipes/ai-agent.sh connect",
}


def status_lines(r):
    if not r:
        return ["ИИ-агент не настроен: sudo /opt/airlok/recipes/ai-agent.sh setup"]
    lines = [f"Пользователь {USER}: {'есть sudo' if r['sudo'] else 'без sudo'}"
             + (", Remote Control без подтверждений" if r["bypass"] else "")]
    for t, v in r["tools"].items():
        lines.append(f"{TOOL_NAMES[t]}: {v or 'не найден — запустите setup ещё раз'}")
    if "remote" in r:
        lines.append({"yes": "Вход в Claude: выполнен", "no": "Вход в Claude: не выполнен",
                      "unknown": "Вход в Claude: не удалось проверить"}[r["login"]])
        lines.append("Remote Control: " + REMOTE_WORDS[r["remote"]])
    return lines


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "report":
        print(json.dumps(report()))
    elif cmd == "status":
        print("\n".join(status_lines(report(cache_path=None))))
    elif cmd == "logged-in":
        home = home_dir()
        return 0 if home and login_state(home) == "yes" else 1
    elif cmd == "prepare":
        home = os.path.expanduser("~")
        prepare(home, "--bypass" in argv[2:])
    elif cmd == "install-claude-ipv4":
        try:
            version = install_claude_ipv4(os.path.expanduser("~"))
        except (OSError, RuntimeError, ValueError) as e:
            print(f"Claude Code не скачался по IPv4: {e}", file=sys.stderr)
            return 1
        print(f"Claude Code {version} поставлен по IPv4")
    elif cmd == "update-claude-ipv4":
        try:
            before, after = update_claude_ipv4(os.path.expanduser("~"))
        except (OSError, RuntimeError, ValueError) as e:
            print(f"Claude Code не обновился по IPv4: {e}", file=sys.stderr)
            return 1
        print(f"Claude Code {after} — уже последняя версия" if before == after else f"Claude Code обновлён по IPv4: {before or '?'} → {after}")
    elif cmd in ("login-start", "login-code"):
        # Дашборд ждёт JSON в любом случае: сбой — тоже итог, а не обрыв.
        try:
            out = login_start(read_conf()) if cmd == "login-start" else login_code(read_conf(), sys.stdin.read(4096))
        except Exception as e:  # noqa: BLE001
            out = {"status": "failed", "message": f"сбой входа на сервере: {type(e).__name__}"}
        print(json.dumps(out, ensure_ascii=False))
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
