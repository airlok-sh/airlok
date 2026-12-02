#!/usr/bin/env python3
"""ИИ-агент на сервере: что стоит, вошёл ли Claude в аккаунт и работает ли Remote Control.

    aiagent.py report     — JSON для отметки сервера в дашборде (healthcheck.sh); {} — агента нет
    aiagent.py status     — то же словами, для человека
    aiagent.py logged-in  — код 0, если Claude вошёл в аккаунт: условие запуска службы Remote Control

Ставит агента ai-agent.sh. Содержимое сессий отчёт не читает: только версии, вход и состояние службы.
"""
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


def build_report(conf, versions, login, remote):
    tools = chosen_tools(conf)
    report = {
        "tools": {t: versions.get(t) for t in tools},
        "sudo": conf.get("AI_SUDO") == "1",
        "bypass": conf.get("AI_BYPASS") == "1",
    }
    if "claude" in tools:
        report["login"] = login
        report["remote"] = remote
    return report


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
        }
        if cache_path:
            save_cache(cache_path, cache)
    return build_report(conf, cache.get("versions") or {}, cache.get("login", "unknown"), remote)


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
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
