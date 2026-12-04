#!/usr/bin/env python3
"""ИИ-агент на сервере: что стоит, вошёл ли Claude в аккаунт и работает ли Remote Control.

    aiagent.py report        — JSON для отметки сервера в дашборде (healthcheck.sh); {} — агента нет
    aiagent.py status        — то же словами, для человека
    aiagent.py logged-in     — код 0, если Claude вошёл в аккаунт: условие запуска службы Remote Control
    aiagent.py prepare [--mode РЕЖИМ] — от пользователя ai: ответы на вопросы первого запуска в настройках Claude
    aiagent.py write-rules   — от пользователя ai: блок правил Airlok в ~/.claude/CLAUDE.md (текст — на stdin)
    aiagent.py create-project ИМЯ [ВЛАДЕЛЕЦ/РЕПОЗИТОРИЙ] — от пользователя ai: проект в ~/projects (токен — на stdin)
    aiagent.py login-start   — начать вход в Claude: JSON со ссылкой для дашборда
    aiagent.py login-code    — передать Claude код со страницы claude.ai (код — на stdin): JSON с итогом
    aiagent.py install-claude-ipv4 — от пользователя ai: поставить Claude Code по IPv4 (запасной путь установки)
    aiagent.py update-claude-ipv4  — от пользователя ai: обновить Claude Code по IPv4 и убрать прежние сборки

Ставит агента ai-agent.sh. Содержимое сессий отчёт не читает: только версии, вход и состояние службы.
"""
import base64
import hashlib
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
import urllib.parse

USER = "ai"
CONF = "/etc/airlok/ai.env"
UNIT = "airlok-ai-remote.service"
TMUX_SOCKET = "airlok-ai"
# Сессии, которые человек открывает из дашборда (aiterm.py): свой сокет, чтобы не путать их с Remote Control.
TERM_SOCKET = "airlok-term"
MAX_SESSIONS = 20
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


MODES = ("default", "acceptEdits", "auto", "bypassPermissions", "plan")
# Правила Airlok для Claude — помеченный блок в его пользовательском CLAUDE.md: всё, что вне блока, — человека и
# самого Claude, это не трогаем. Текст блока человек видит и меняет в кабинете.
RULES_START = "<!-- airlok:начало — этот блок ставит Airlok; его видно и можно поменять в кабинете: «ИИ на сервере» → «Правила» -->"
RULES_START_PREFIX = "<!-- airlok:начало"
RULES_END = "<!-- airlok:конец -->"
PROJECT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
GITHUB_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
MAX_PROJECTS = 50
# Репозиториев внутри одного проекта из нескольких: микросервисы, фронт и бэкенд. Ищем их не только прямо в папке
# проекта, но и в папках-группах внутри неё (Projects/API-Microservices/…) — до REPO_DEPTH уровней.
MAX_REPOS = 200
REPO_DEPTH = 6
NOT_PROJECT_DIRS = {"node_modules", "vendor", "venv", "__pycache__", "dist", "build"}
MAX_MCP = 50
MCP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Пакет MCP-сервера в аргументах stdio-команды — его показываем; остальные аргументы могут быть ключами и строками
# подключения, они в дашборд не уходят.
MCP_PACKAGE = re.compile(r"^(@[a-z0-9._-]+/[a-z0-9._@^~-]+|[a-z0-9._@^~-]*(mcp|server)[a-z0-9._@^~-]*)$")


def conf_mode(conf):
    """Режим Remote Control из ai.env; старые настройки знали только «без подтверждений»."""
    mode = conf.get("AI_MODE", "")
    if mode in MODES:
        return mode
    return "bypassPermissions" if conf.get("AI_BYPASS") == "1" else "default"


def rules_split(text):
    """(до блока, тело блока или None, после блока)."""
    i = text.find(RULES_START_PREFIX)
    j = text.find(RULES_END, i) if i >= 0 else -1
    if i < 0 or j < 0:
        return text, None, ""
    head_end = text.find("-->", i) + 3
    return text[:i], text[head_end:j].strip(), text[j + len(RULES_END):]


def write_rules(home, rules):
    """Пишет блок правил Airlok в ~/.claude/CLAUDE.md; пустой текст убирает блок. От пользователя ai."""
    path = os.path.join(home, ".claude", "CLAUDE.md")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    try:
        with open(path, encoding="utf-8") as f:
            current = f.read()
    except FileNotFoundError:
        current = ""
    before, body, after = rules_split(current)
    if body is None:
        before, after = "", ("\n\n" + current.strip("\n") + "\n") if current.strip() else "\n"
    rules = rules.replace("\r\n", "\n").strip()
    block = f"{RULES_START}\n{rules}\n{RULES_END}" if rules else ""
    text = (before + block + after).strip("\n") + "\n" if (before + block + after).strip() else ""
    tmp = f"{path}.airlok-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def rules_sha(home):
    """sha256 тела блока правил на сервере: дашборд сверяет его со своим текстом. None — блока нет."""
    try:
        with open(os.path.join(home, ".claude", "CLAUDE.md"), encoding="utf-8") as f:
            body = rules_split(f.read())[1]
    except OSError:
        return None
    return hashlib.sha256(body.encode("utf-8")).hexdigest() if body else None


def clean_remote(url):
    """Адрес репозитория без логина и пароля: их в дашборд не отдаём."""
    return re.sub(r"//[^/@\s]+@", "//", url.strip())[:300]


def git_out(home, path, *args):
    res = run(["git", "-C", path, *args], home, timeout=10)
    return res[1].strip() if res and res[0] == 0 else ""


def is_repo(path):
    return os.path.exists(os.path.join(path, ".git"))


def subdirs(path):
    try:
        return sorted(n for n in os.listdir(path) if not n.startswith(".") and os.path.isdir(os.path.join(path, n)))
    except OSError:
        return []


def repo_info(home, path):
    info = {
        # symbolic-ref знает ветку и до первого коммита; без ветки (detached) — коммит.
        "branch": (git_out(home, path, "symbolic-ref", "--short", "-q", "HEAD") or git_out(home, path, "rev-parse", "--short", "HEAD"))[:100],
        "remote": clean_remote(git_out(home, path, "remote", "get-url", "origin")),
        "committed_at": git_out(home, path, "log", "-1", "--format=%cI")[:40],
        "dirty": bool(git_out(home, path, "status", "--porcelain", "--untracked-files=no")),
    }
    return {k: v for k, v in info.items() if v != ""}


def inner_repos(path):
    """Репозитории внутри проекта без своего git: пути от папки проекта, в репозиторий не заходим."""
    out = []

    def walk(rel, depth):
        for name in subdirs(os.path.join(path, rel) if rel else path):
            sub = f"{rel}/{name}" if rel else name
            full = os.path.join(path, sub)
            if len(out) >= MAX_REPOS or name in NOT_PROJECT_DIRS or os.path.islink(full) or not all(PROJECT_NAME.match(p) for p in sub.split("/")):
                continue
            if is_repo(full):
                out.append(sub)
            elif depth > 1:
                walk(sub, depth - 1)

    walk("", REPO_DEPTH)
    return out


def project_layout(home):
    """Состав ~/projects без подробностей git: проекты и репозитории в них. Обойти папки дёшево, поэтому это
    проверяется каждую минуту — новый проект виден в кабинете сразу, а не когда истечёт кэш."""
    root = os.path.join(home, WORKDIR)
    out = []
    for name in subdirs(root)[:MAX_PROJECTS]:
        path = os.path.join(root, name)
        out.append([name, True] if is_repo(path) else [name, *inner_repos(path)])
    return out


def projects(home):
    """Проекты — папки в ~/projects: имя и, если это git, ветка, репозиторий, последний коммит и есть ли
    несохранённые правки. Папка без своего git с репозиториями внутри — проект из нескольких: о каждом из них
    то же самое. Содержимого файлов дашборд не получает."""
    root = os.path.join(home, WORKDIR)
    out = []
    for name in subdirs(root)[:MAX_PROJECTS]:
        path = os.path.join(root, name)
        item = {"name": name[:64]}
        if is_repo(path):
            item.update(repo_info(home, path))
        else:
            inner = inner_repos(path)
            if inner:
                item["repos"] = [{"name": n, **repo_info(home, os.path.join(path, n))} for n in inner]
        out.append(item)
    return out


def create_project(home, name, repo="", token="", into=""):
    """Новый проект в ~/projects: пустой (git init) или клон репозитория GitHub. into — проект из нескольких
    репозиториев: репозиторий ложится в его папку, а нет папки — она создаётся с CLAUDE.md о том, как
    репозитории связаны. Токен — на чтение одного репозитория, живёт час; он уходит в git через окружение, а не
    в аргументы и не в .git/config."""
    if not PROJECT_NAME.match(name) or into and not PROJECT_NAME.match(into):
        raise RuntimeError("имя проекта и папки — латиница, цифры, точка, дефис и подчёркивание, до 64 знаков")
    if repo and not GITHUB_REPO.match(repo):
        raise RuntimeError("репозиторий GitHub — в виде владелец/имя")
    root = os.path.join(home, WORKDIR)
    os.makedirs(root, exist_ok=True)
    parent, new_parent = root, False
    if into:
        parent = os.path.join(root, into)
        if os.path.islink(parent) or os.path.lexists(parent) and not os.path.isdir(parent):
            raise RuntimeError(f"{into} в ~/{WORKDIR} — не папка проекта")
        if is_repo(parent):
            raise RuntimeError(f"проект {into} сам — git-репозиторий: добавлять репозитории можно в проект из нескольких")
        if not os.path.exists(parent):
            os.makedirs(parent)
            new_parent = True
            with open(os.path.join(parent, "CLAUDE.md"), "w", encoding="utf-8") as f:
                f.write(f"# {into}\n\nПроект из нескольких репозиториев: каждый — своя папка здесь, со своим git. Опиши, как они "
                        "связаны: что делает каждый, порты, переменные окружения и порядок запуска.\n")
    path = os.path.join(parent, name)
    if os.path.lexists(path):
        raise RuntimeError(f"в проекте {into} уже есть {name}" if into else f"проект {name} уже есть")
    try:
        make_repo(path, name, repo, token, into)
    except Exception:
        if new_parent:
            shutil.rmtree(parent, ignore_errors=True)
        raise


# Так git пишет, когда GitHub не отдаёт репозиторий: закрытый без доступа и несуществующий GitHub не различает.
CLONE_NO_ACCESS = ("could not read username", "authentication failed", "repository not found", "error: 403", "error: 404",
                   "the requested url returned error: 403", "the requested url returned error: 404")


def clone_error(repo, with_token, stderr, code):
    """Причина неудачного клона словами: частый случай — у GitHub-приложения Airlok нет доступа к репозиторию."""
    low = stderr.lower()
    if any(s in low for s in CLONE_NO_ACCESS):
        if with_token:
            return (f"нет доступа к репозиторию {repo} на GitHub: токен Airlok его не открывает — выдайте GitHub-приложению "
                    "Airlok доступ к нему в Настройках → GitHub")
        return (f"нет доступа к репозиторию {repo} на GitHub: он закрытый или его нет. Если он закрытый — выдайте к нему доступ "
                "GitHub-приложению Airlok в Настройках → GitHub")
    if "could not resolve host" in low or "timed out" in low or "connection reset" in low:
        return "нет связи с GitHub, попробуйте ещё раз"
    if "no space left" in low:
        return "на диске сервера кончилось место"
    lines = [line for line in stderr.splitlines() if line.strip()]
    return "git не склонировал репозиторий: " + (lines[-1] if lines else f"код {code}")


def make_repo(path, name, repo, token, into):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    if repo:
        if token:
            basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
            env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
                       GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {basic}")
        p = subprocess.run(["git", "clone", "--quiet", f"https://github.com/{repo}.git", path], env=env,
                           capture_output=True, text=True, timeout=900, check=False)
        if p.returncode != 0:
            shutil.rmtree(path, ignore_errors=True)
            raise RuntimeError(clone_error(repo, bool(token), p.stderr, p.returncode))
        return
    os.makedirs(path)
    subprocess.run(["git", "init", "-q", "-b", "main", path], env=env, capture_output=True, timeout=30, check=True)
    about = f"Новый репозиторий проекта {into}." if into else "Новый проект."
    with open(os.path.join(path, "CLAUDE.md"), "w", encoding="utf-8") as f:
        f.write(f"# {name}\n\n{about} Опиши здесь, что это, как его запускать и что важно знать, когда разберёшься.\n")


def sessions(home):
    """Сессии из дашборда — сеансы tmux пользователя ai на сокете TERM_SOCKET: имя, инструмент, папка, с какого
    времени, открыта ли сейчас и чей это чат, если сессию запустил чат. Что на экране, дашборд так не узнаёт."""
    fmt = "#{session_name}\t#{session_created}\t#{session_attached}\t#{@airlok_tool}\t#{@airlok_project}\t#{@airlok_chat}"
    res = run(["tmux", "-L", TERM_SOCKET, "list-sessions", "-F", fmt], home, timeout=10)
    if not res or res[0] != 0:
        return []
    out = []
    for line in res[1].splitlines()[:MAX_SESSIONS]:
        parts = line.split("\t")
        if len(parts) != 6 or not parts[1].isdigit():
            continue
        name, created, attached, tool, project, chat = parts
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(created)))
        item = {"name": name[:64], "tool": tool[:16], "project": project[:200], "started_at": started, "attached": attached not in ("", "0"),
                "chat": chat[:36]}
        out.append({k: v for k, v in item.items() if v != ""})
    return out


def automations(home):
    """Автоматизации и их последние запуски (aiauto.py list) — читает пользователь ai: файлы его."""
    res = run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "aiauto.py"), "list"], home, timeout=30)
    if not res or res[0] != 0:
        return []
    try:
        data = json.loads(res[1])
    except ValueError:
        return []
    return data if isinstance(data, list) else []


def mcp_target(entry):
    """Куда смотрит MCP-сервер, без секретов: у http — адрес без логина и параметров, у stdio — команда и пакет."""
    url = entry.get("url")
    if isinstance(url, str) and url:
        try:
            p = urllib.parse.urlsplit(url)
            port = f":{p.port}" if p.port else ""
        except ValueError:
            return ""
        return f"{p.scheme}://{p.hostname or ''}{port}{p.path}"[:200]
    command = entry.get("command")
    if not isinstance(command, str) or not command:
        return ""
    args = entry.get("args") if isinstance(entry.get("args"), list) else []
    package = next((a for a in args if isinstance(a, str) and len(a) <= 80 and MCP_PACKAGE.match(a)), "")
    return " ".join(x for x in (os.path.basename(command), package) if x)[:200]


def mcp_servers(home):
    """MCP-серверы Claude: для всех проектов (~/.claude.json), для папки (там же, у проекта) и из .mcp.json
    проектов. Без ключей, заголовков и переменных — только имя, вид и куда он смотрит."""
    conf = load_json(os.path.join(home, ".claude.json"))
    out = []

    def add(entries, scope, where=""):
        if not isinstance(entries, dict):
            return
        for name in sorted(n for n in entries if isinstance(n, str)):
            e = entries[name]
            if not isinstance(e, dict):
                continue
            kind = e.get("type") if e.get("type") in ("stdio", "http", "sse") else ("http" if e.get("url") else "stdio")
            item = {"name": name[:64], "scope": scope, "type": kind, "target": mcp_target(e), "project": where[:200]}
            out.append({k: v for k, v in item.items() if v != ""})

    add(conf.get("mcpServers"), "user")
    for path, project in sorted((conf.get("projects") or {}).items()) if isinstance(conf.get("projects"), dict) else []:
        if isinstance(project, dict) and isinstance(path, str) and (path == home or path.startswith(home + os.sep)):
            add(project.get("mcpServers"), "local", "~" + path[len(home):])
    root = os.path.join(home, WORKDIR)
    for name in subdirs(root)[:MAX_PROJECTS]:
        path = os.path.join(root, name)
        inner = [f"{name}/{n}" for n in inner_repos(path)] if not is_repo(path) else []
        for rel in [name, *inner]:
            add(load_json(os.path.join(root, rel, ".mcp.json")).get("mcpServers"), "project", f"~/{WORKDIR}/{rel}")
    return out[:MAX_MCP]


# Вход CLI Airlok пользователя ai: тот же файл, что пишет npx @airlok/cli login.
CLI_CONF = os.path.join(".config", "airlok", "config.json")
AIRLOK_MCP = "airlok"


def bearer(server):
    """Ключ из записи MCP-сервера в ~/.claude.json."""
    auth = ((server or {}).get("headers") or {}).get("Authorization", "") if isinstance(server, dict) else ""
    return auth[len("Bearer "):] if isinstance(auth, str) and auth.startswith("Bearer ") else ""


def cli_login(home, url, token, old=""):
    """Ключ MCP Airlok — ещё и вход CLI Airlok: с ним Claude публикует папку командой npx @airlok/cli deploy без
    npx @airlok/cli login, который на сервере без браузера не пройти. Ключ может публиковать, но не подключать
    серверы и не класть SSH-ключи. Свой вход человека не трогаем: пишем, только если входа нет или в нём прежний
    ключ MCP Airlok (old)."""
    path = os.path.join(home, CLI_CONF)
    saved = load_json(path)
    if os.path.exists(path) and not saved:
        return False  # файл не читается — не наш, не перезаписываем
    current = saved.get("token", "")
    if current and current != old:
        return False
    p = urllib.parse.urlsplit(url)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    save_json(path, {"url": f"{p.scheme}://{p.netloc}", "token": token})
    return True


def cli_logout(home, token):
    """Убрали MCP Airlok — уходит и вход CLI с тем же ключом. Другой вход остаётся."""
    path = os.path.join(home, CLI_CONF)
    if token and load_json(path).get("token") == token:
        os.remove(path)


def sync_cli_login(home):
    """Вход CLI для серверов, где MCP Airlok подключили раньше, чем агент научился его ставить."""
    server = (load_json(os.path.join(home, ".claude.json")).get("mcpServers") or {}).get(AIRLOK_MCP)
    token = bearer(server)
    if token and str(server.get("url", "")).startswith("https://"):
        cli_login(home, server["url"], token)


def mcp_apply(home, change):
    """Подключает или убирает MCP-сервер в ~/.claude.json, как claude mcp add/remove. Ключ доступа — в
    заголовке, как его хранит сам Claude; в аргументы процессов он не попадает. Из .mcp.json проекта сервер
    не убираем: этот файл — часть репозитория."""
    path = os.path.join(home, ".claude.json")
    conf = load_json(path)
    if "add" in change:
        a = change["add"]
        if not MCP_NAME.match(a.get("name", "")) or not str(a.get("url", "")).startswith("https://") or not a.get("token"):
            raise RuntimeError("для MCP-сервера нужны имя, адрес https:// и ключ")
        servers = conf.get("mcpServers") if isinstance(conf.get("mcpServers"), dict) else {}
        old = bearer(servers.get(a["name"]))
        servers[a["name"]] = {"type": "http", "url": a["url"], "headers": {"Authorization": f"Bearer {a['token']}"}}
        save_json(path, {**conf, "mcpServers": servers})
        if a["name"] == AIRLOK_MCP and cli_login(home, a["url"], a["token"], old):
            return "MCP Airlok подключён, CLI Airlok вошёл с тем же ключом: Claude увидит их в новых сессиях"
        return f"MCP-сервер {a['name']} подключён: Claude увидит его в новых сессиях"
    r = change.get("remove") or {}
    name, scope = r.get("name"), r.get("scope")
    if scope == "user":
        servers = conf.get("mcpServers") if isinstance(conf.get("mcpServers"), dict) else {}
    elif scope == "local":
        where = str(r.get("project", ""))
        full = os.path.normpath(home + where[1:]) if where.startswith("~") else ""
        projects = conf.get("projects") if isinstance(conf.get("projects"), dict) else {}
        servers = (projects.get(full) or {}).get("mcpServers") if isinstance(projects.get(full), dict) else None
    else:
        raise RuntimeError("этот MCP-сервер записан в .mcp.json проекта: уберите его из файла в репозитории")
    if not isinstance(servers, dict) or name not in servers:
        return f"MCP-сервера {name} уже нет"
    token = bearer(servers[name]) if scope == "user" and name == AIRLOK_MCP else ""
    del servers[name]
    save_json(path, conf if scope == "local" else {**conf, "mcpServers": servers})
    cli_logout(home, token)
    return f"MCP-сервер {name} убран"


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


def build_report(conf, versions, login, remote, latest=None, extra=None):
    tools = chosen_tools(conf)
    mode = conf_mode(conf)
    report = {
        "tools": {t: versions.get(t) for t in tools},
        "sudo": conf.get("AI_SUDO") == "1",
        "bypass": mode == "bypassPermissions",
        "mode": mode,
        **(extra or {}),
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
    layout = project_layout(home)
    if not cache_fresh(cache, tools, now, remote):
        cache = {
            "at": now, "tools_set": tools,
            "versions": {t: tool_version(home, t) for t in tools},
            "login": login_state(home) if "claude" in tools else "no",
            "latest": claude_latest() if "claude" in tools else None,
            "projects": projects(home),
            "mcp": mcp_servers(home),
            "layout": layout,
        }
        if cache_path:
            save_cache(cache_path, cache)
    elif cache.get("layout") != layout:
        # Появился или пропал проект или репозиторий — пересчитываем только проекты, версии и вход ждут своего срока.
        cache = {**cache, "projects": projects(home), "mcp": mcp_servers(home), "layout": layout}
        if cache_path:
            save_cache(cache_path, cache)
    # Хеш правил — каждую минуту: после «Сохранить» в кабинете дашборд должен увидеть, что они на сервере.
    # Сессии — каждую минуту: человек ждёт новую в списке.
    extra = {"projects": cache.get("projects") or [], "mcp": cache.get("mcp") or [], "sessions": sessions(home),
             "automations": automations(home)}
    sha = rules_sha(home)
    if sha:
        extra["rules"] = sha
    return build_report(conf, cache.get("versions") or {}, cache.get("login", "unknown"), remote, cache.get("latest"), extra)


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


# Экраны, которые интерактивный Claude показывает при запуске, — уже пройдены. Remote Control их не показывает,
# а чат из дашборда и задание по расписанию упёрлись бы в них: первое — экран первого запуска (тема, «Security
# notes… Press Enter»), второе — предложение нового вида, которое Claude перестаёт показывать после трёх раз.
SEEN_SCREENS = {"hasCompletedOnboarding": True, "fullscreenUpsellSeenCount": 3}


def skip_onboarding(home, folder=""):
    """Отмечает экраны SEEN_SCREENS пройденными, а с folder — ещё и доверие к этой папке: в каждой новой папке
    интерактивный Claude спрашивает «Do you trust the files in this folder?», и чат упирался в этот вопрос. Папка —
    проект человека в ~/projects, который он сам открыл в дашборде. Файл пишется, только если отметок ещё нет и сам
    файл читается: его же пишет работающий Claude, а нечитаемый перезаписывать нельзя."""
    path = os.path.join(home, ".claude.json")
    conf = load_json(path)
    if os.path.exists(path) and not conf:
        return
    todo = {k: v for k, v in SEEN_SCREENS.items() if not seen(conf.get(k), v)}
    projects = conf.get("projects") if isinstance(conf.get("projects"), dict) else {}
    # Claude ищет папку по пути, каким его видит процесс, — без ссылок; на всякий случай отмечаем оба пути.
    for key in {folder, os.path.realpath(folder)} if folder else ():
        entry = projects.get(key) if isinstance(projects.get(key), dict) else {}
        if entry.get("hasTrustDialogAccepted") is not True:
            projects[key] = {**entry, "hasTrustDialogAccepted": True}
            todo["projects"] = projects
    if todo:
        save_json(path, {**conf, **todo})


def seen(have, want):
    if isinstance(want, bool):
        return have is want
    return isinstance(have, int) and not isinstance(have, bool) and have >= want


def prepare(home, mode="default"):
    """Ответы на вопросы первого запуска — заранее, в настройках Claude, как подсказывает он сам: доверие
    к ~/projects, согласие на Remote Control и, если человек выбрал, на работу без подтверждений или в
    режиме «Авто». Запускается от пользователя ai: root по ссылкам в чужой домашней папке не пишет."""
    path = os.path.join(home, ".claude.json")
    conf = load_json(path)
    projects = conf.get("projects") if isinstance(conf.get("projects"), dict) else {}
    workdir = os.path.join(home, WORKDIR)
    project = projects.get(workdir) if isinstance(projects.get(workdir), dict) else {}
    projects[workdir] = {**project, "hasTrustDialogAccepted": True}
    save_json(path, {**conf, "projects": projects, "remoteDialogSeen": True, "hasCompletedOnboarding": True})
    consent = {"bypassPermissions": "skipDangerousModePermissionPrompt", "auto": "skipAutoPermissionPrompt"}.get(mode)
    if consent:
        settings_dir = os.path.join(home, ".claude")
        os.makedirs(settings_dir, mode=0o700, exist_ok=True)
        settings = os.path.join(settings_dir, "settings.json")
        save_json(settings, {**load_json(settings), consent: True})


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
    prep = [sys.executable, os.path.abspath(__file__), "prepare", "--mode", conf_mode(conf)]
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
        mode = argv[argv.index("--mode") + 1] if "--mode" in argv[2:-1] else ("bypassPermissions" if "--bypass" in argv[2:] else "default")
        prepare(home, mode if mode in MODES else "default")
    elif cmd == "write-rules":
        write_rules(os.path.expanduser("~"), sys.stdin.read(65536))
    elif cmd == "mcp-apply":
        try:
            change = json.loads(sys.stdin.read(65536))
            if not isinstance(change, dict):
                raise ValueError("не объект")
            print(mcp_apply(os.path.expanduser("~"), change))
        except (OSError, ValueError, RuntimeError, TypeError, AttributeError) as e:
            print(f"MCP-сервер не изменился: {e}", file=sys.stderr)
            return 1
    elif cmd == "create-project":
        args, into = argv[2:], ""
        if "--into" in args:
            i = args.index("--into")
            into = args[i + 1] if i + 1 < len(args) else ""
            args = args[:i] + args[i + 2:]
        if not args or not into and "--into" in argv:
            print("использование: aiagent.py create-project ИМЯ [ВЛАДЕЛЕЦ/РЕПОЗИТОРИЙ] [--into ПРОЕКТ]", file=sys.stderr)
            return 2
        name = args[0]
        try:
            create_project(os.path.expanduser("~"), name, args[1] if len(args) > 1 else "", sys.stdin.read(4096).strip(), into)
        except (OSError, RuntimeError, subprocess.SubprocessError) as e:
            print(f"проект не создался: {e}", file=sys.stderr)
            return 1
        where = f"{into}/{name}" if into else name
        print(f"Проект {where} готов: ~/{WORKDIR}/{where}")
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
