#!/usr/bin/env bash
# Агент: забирает команды из дашборда долгим опросом и выполняет их по одной.
#
# Работает службой airlok-agent от root, потому что деплою нужны его права. Умеет только
# выкатить коммит из GitHub, перезапустить выкаченное приложение, убрать его с сервера,
# прочитать данные его базы (только чтение, через dbquery.py), положить root'у SSH-ключи
# устройств (sshkeys.py), закрыть или открыть вход по паролю, выгрузить и загрузить данные
# приложения при переезде, сделать копию базы в хранилище и восстановить её оттуда (app-data.sh),
# а по подтверждению человека в дашборде — обновиться сам, поставить обновления системы и
# перезагрузить сервер (os-upgrade.sh), подготовить сервер под ИИ-агента (ai-agent.sh):
# произвольную команду дашборд прислать не может, а каждое поле команды проверяется здесь
# заново — значения доходят до команд от root.
# Сервер сам ходит в дашборд, входящих соединений агент не принимает.
#
# Обновление и ключи SSH всё же дают взломанному дашборду полный доступ к серверу. Строгий режим
# (strict.py) это закрывает: что дашборду нельзя, решает файл на сервере, а каждая команда пишется в
# журнал AUDIT_LOG, который дашборд не читает и стереть не может.

source "$(dirname "$0")/lib.sh"
set +e

WAIT=25
# tmpfs: в ответе дашборда токен GitHub, на диск он попадать не должен.
RUN_DIR=/run/airlok-agent
STATE_DIR=/var/lib/airlok/agent
DEPLOY_TIMEOUT=3600
UPDATE_TIMEOUT=1800
RESTART_TIMEOUT=600
REMOVE_TIMEOUT=600
DBQUERY_TIMEOUT=30
SSHKEYS_TIMEOUT=30
DATA_TIMEOUT=3600
# Столько ждём, пока человек войдёт на сервер по ключу после закрытия пароля; откат — чуть позже.
SSH_LOGIN_WAIT=300
# Как часто во время этого ожидания спрашивать новые ключи устройств.
SSH_LOGIN_SLICE=6
PROGRESS_EVERY=3
OS_UPGRADE_TIMEOUT=2700
# Node.js, Claude Code и пакеты на медленном сервере — до нескольких минут каждый.
AI_SETUP_TIMEOUT=1800
# За столько сервер точно ушёл в перезагрузку, если собирался: дальше — итог «не перезагрузился».
OS_REBOOT_WAIT=180
OS_UNIT=airlok-os-upgrade
# Обновление системы может перезапустить самого агента, а перезагрузка — точно: что он выполняет,
# лежит на диске, и новый запуск дождётся конца и отправит итог.
OS_JOB=$STATE_DIR/os-upgrade.job
OS_RC=$STATE_DIR/os-upgrade.rc
OS_LOG=$STATE_DIR/os-upgrade.log
OS_STATUS=$STATE_DIR/os-upgrade.status
OS_APPS=$STATE_DIR/os-upgrade.apps
# Шифротексты из команды и расшифрованные значения — только на tmpfs и только на время выкатки.
ENV_JSON=$RUN_DIR/env.json
PANEL_ENV=$RUN_DIR/panel.env
# Запрос к базе из команды: в нём бывают данные из базы, поэтому тоже только tmpfs.
DBQ_JSON=$RUN_DIR/dbquery.json
KEYS_JSON=$RUN_DIR/sshkeys.json
# Правила для Claude и токен GitHub для нового проекта ИИ-агента — тоже только на tmpfs и только на время команды.
AI_RULES=$RUN_DIR/ai-rules.md
AI_TOKEN=$RUN_DIR/ai-token
AI_MCP=$RUN_DIR/ai-mcp.json
ENV_ERR=$RUN_DIR/env.err
CMD_LOG=$STATE_DIR/command.log
# Долгая команда (публикация, перенос и копии данных) идёт в фоне, а агент тем временем берёт быстрые:
# запрос к базе, ключи устройств, вход по паролю, перезапуск и удаление других приложений. У неё свои
# файлы переменных, а у быстрых — свой журнал: иначе быстрый перезапуск затёр бы их посреди сборки.
LONG_ENV_JSON=$RUN_DIR/long-env.json
LONG_PANEL_ENV=$RUN_DIR/long-panel.env
LONG_ENV_ERR=$RUN_DIR/long-env.err
SIDE_LOG=$STATE_DIR/side-command.log
QUICK_KINDS=db_query,ssh_keys,ssh_password,restart,restart_part,remove,ai_login,ai_session
# Опрос посреди долгой команды короче: её конец агент замечает только между опросами.
SIDE_WAIT=10
# Как часто снова пробовать опрос со списком видов, если дашборд его не знал: его могли обновить.
SIDE_RECHECK=600
LONG_PID="" LONG_APP="" LONG_ID="" LONG_KIND="" LONG_CHILD=""
# Столько остановленному рецепту долгой команды на выход, потом KILL всей его группе: systemd ждёт
# остановки службы 90 секунд (TimeoutStopSec по умолчанию), а итог «прервано» должен успеть лечь в
# очередь и уйти. На TERM рецепт под timeout из uutils (Ubuntu 26.04) может и не выйти.
STOP_GRACE=10
STOP_MESSAGE="прервано: служба агента остановилась (перезапуск агента или сервера). Запустите ещё раз"
# Быстрая команда, которую выполняет сейчас основной цикл: остановка службы и её не должна оставить без итога.
CUR_ID="" CUR_KIND="" CUR_APP="" CUR_LOG=""
# Команды, чей рецепт идёт своей службой systemd (detach в lib.sh) и пережил остановку агента: итог
# отправит агент после перезапуска, когда служба закончит. Строка — id, вид, служба, журнал.
RESUME=$STATE_DIR/resume
# list — опрос со списком быстрых видов, keys — только ключи устройств (дашборд не знает списка),
# none — посреди долгой команды не опрашиваем вовсе (не знает и этого).
SIDE_POLL=list SIDE_POLL_AT=0
BACKOFF=5
AUDIT_LOG=/var/log/airlok-commands.log
AUDIT_MAX_BYTES=$((5 * 1024 * 1024))
# Недоставленные итоги команд. В хвосте лога бывает вывод приложения с паролями баз, поэтому
# очередь на tmpfs, а не в RUN_DIR: его systemd стирает при каждом перезапуске службы.
RESULTS_DIR=/run/airlok-results
# Позже дашборд уже сам закрыл команду как «сервер не сообщил итог», и повтор ничего не изменит.
RESULT_KEEP=3600
# Выкатку без единого хода дашборд при следующем опросе вернёт в очередь как потерянную, поэтому
# с недоставленным итогом выкатки новые команды не берём — но не дольше этого.
RESULT_HOLD=600
RESULT_RETRY=30
MAX_RESULTS=20
# Возраст итогов — по времени с загрузки: стенные часы после загрузки бывает переводит NTP, а
# очередь на tmpfs загрузку всё равно не переживает.
UPTIME=/proc/uptime

SELF=$(readlink -f "$0")
SELF_INODE=$(stat -c %i "$SELF" 2>/dev/null)

# Разбор команды. Поля выводятся через NUL в фиксированном порядке и в shell не
# исполняются; первое поле — ok или bad, второе — id команды (если его удалось понять),
# третье у ok — вид команды. Зашифрованные переменные из дашборда пишутся в файл из
# первого аргумента, последнее поле выкатки и перезапуска — 1, если они пришли. Запрос к базе
# пишется во второй, ключи устройств — в третий: их поля целиком проверяют dbquery.py и sshkeys.py.
PARSE_PY='
import json, os, re, sys

UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
NAME = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# Временная ссылка хранилища: только https и без пробелов и кавычек; в shell она не попадает.
STORE_URL = re.compile(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[^\s\"\x27\\]{1,8192}$")
REPO_PART = re.compile(r"^[A-Za-z0-9_.-]+$")
SHA = re.compile(r"^[0-9a-f]{40}$")
REF = re.compile(r"^[A-Za-z0-9._/][A-Za-z0-9._/-]*$")
# Сегмент каталога не начинается с точки или дефиса: так отсекаются «..», скрытые
# каталоги и значения, похожие на опции.
SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
# Токены установки GitHub App бывают и короткими ghs_…, и длинными, с точками (около 400 символов).
TOKEN = re.compile(r"^[A-Za-z0-9_.-]{1,2048}$")
# Код по ссылке (GitVerse, GitFlic и другие): дашборд присылает её в виде https://хост/путь.git,
# а доступ — готовым значением Basic (base64).
GIT_URL = re.compile(r"^https://[a-z0-9.-]+(/[A-Za-z0-9_][A-Za-z0-9_.~-]*){2,8}\.git$")
GIT_AUTH = re.compile(r"^[A-Za-z0-9+/=]{1,4096}$")
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
# Домен из дашборда — ASCII, кириллица уже в punycode (xn--p1ai для .рф).
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
SEALED = re.compile(r"^v1:[A-Za-z0-9+/=]{1,65536}$")
PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
GITHUB_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
MCP_URL = re.compile(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$")
LOGIN_CODE = re.compile(r"^[A-Za-z0-9._~#=+/-]{8,1024}$")
CLAUDE_MODEL = re.compile(r"^claude-[a-z0-9]+(-[a-z0-9]+){1,4}$")
AUTOMATION = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
AUTOMATION_RUN = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")


def emit(*fields):
    sys.stdout.write("".join(f.replace("\0", "") + "\0" for f in fields))
    sys.exit(0)


try:
    cmd = json.load(sys.stdin)
except ValueError:
    emit("bad", "", "ответ дашборда не разобрать")
if not isinstance(cmd, dict):
    emit("bad", "", "ответ дашборда не разобрать")
cid = cmd.get("id")
if not isinstance(cid, str) or not UUID.match(cid):
    emit("bad", "", "у команды нет корректного id")
# Половину символа (\ud800) в UTF-8 не записать: разбор упал бы посередине, а команда осталась бы без ответа.
try:
    json.dumps(cmd, ensure_ascii=False).encode()
except UnicodeEncodeError:
    emit("bad", cid, "в команде есть символ, который не записать в UTF-8")


# save_env — переменные из команды в файл; None — их нет в команде, файл приложения не трогаем.
def save_env(env):
    if env is None:
        return "0"
    if not isinstance(env, list) or len(env) > 100 or not all(
            isinstance(v, dict) and isinstance(v.get("name"), str) and ENV_NAME.match(v["name"])
            and isinstance(v.get("value"), str) and SEALED.match(v["value"]) for v in env):
        emit("bad", cid, "некорректные переменные окружения в команде")
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        json.dump([{"name": v["name"], "value": v["value"]} for v in env], f)
    return "1"


kind = cmd.get("kind")
# Хеш версии необязателен: без него ставится последняя подписанная. Что коммит из main и подписан, проверяет
# update.sh, а хеш не того вида просто не передаётся.
if kind == "update":
    u = cmd.get("update")
    sha = u.get("sha") if isinstance(u, dict) else None
    if isinstance(sha, str) and SHA.fullmatch(sha):
        emit("ok", cid, "update", sha)
    emit("ok", cid, "update")
if kind == "db_query":
    q = cmd.get("db_query")
    if not isinstance(q, dict):
        emit("bad", cid, "в команде нет запроса к базе")
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(q, f)
    emit("ok", cid, "db_query")
# ssh_keys_remove — те же ключи плюс чужие, которые надо убрать: агент, не знающий этой команды,
# откажется от неё и не отчитается об успехе, ничего не убрав.
if kind in ("ssh_keys", "ssh_keys_remove"):
    k = cmd.get("ssh_keys")
    if not isinstance(k, dict):
        emit("bad", cid, "в команде нет ключей устройств")
    with open(sys.argv[3], "w", encoding="utf-8") as f:
        json.dump(k, f)
    emit("ok", cid, "ssh_keys")
if kind == "ssh_password":
    p = cmd.get("ssh_password")
    if not isinstance(p, dict) or p.get("login") not in ("closed", "open"):
        emit("bad", cid, "в команде нет нужного входа по паролю: closed или open")
    # Пользователь, которому лежат ключи устройств: его ключ и проверяется перед закрытием.
    user = p.get("user", "root")
    if not isinstance(user, str) or not USER.match(user):
        emit("bad", cid, "некорректный пользователь сервера")
    emit("ok", cid, "ssh_password", p["login"], user)
if kind == "os_upgrade":
    u = cmd.get("os_upgrade")
    if not isinstance(u, dict) or u.get("action") not in ("upgrade", "reboot"):
        emit("bad", cid, "в команде нет нужного действия с системой: upgrade или reboot")
    emit("ok", cid, "os_upgrade", u["action"])
# tools — что поставить, remove — что убрать, update — что обновить (только claude); все пустые — только права.
if kind == "ai_setup":
    a = cmd.get("ai_setup")
    if not isinstance(a, dict):
        emit("bad", cid, "в команде нет параметров ИИ-агента")
    known = ("claude", "codex", "gemini")
    tools, remove, update = a.get("tools", []), a.get("remove", []), a.get("update", [])
    if not all(isinstance(x, list) for x in (tools, remove, update)) or not all(t in known for t in tools + remove):
        emit("bad", cid, "инструменты ИИ-агента — claude, codex или gemini")
    if any(t != "claude" for t in update):
        emit("bad", cid, "обновлять из дашборда умеет только Claude Code")
    mode = a.get("mode", "")
    if mode not in ("", "default", "acceptEdits", "auto", "bypassPermissions", "plan"):
        emit("bad", cid, "режим Claude — default, acceptEdits, auto, bypassPermissions или plan")
    # Правила и токен — в файлы на tmpfs: текст длинный, а токен не должен попасть в аргументы процессов.
    rules = a.get("rules")
    if rules is not None:
        if not isinstance(rules, str) or len(rules) > 32768 or len(sys.argv) < 5:
            emit("bad", cid, "правила для Claude — текст до 32 КБ")
        with open(sys.argv[4], "w", encoding="utf-8") as f:
            f.write(rules)
    project = a.get("project")
    name = repo = into = ""
    if project is not None:
        if not isinstance(project, dict) or not isinstance(project.get("name"), str) or not PROJECT.match(project["name"]):
            emit("bad", cid, "имя проекта — латиница, цифры, точка, дефис и подчёркивание")
        name, repo, token, into = project["name"], project.get("repo") or "", project.get("token") or "", project.get("into") or ""
        if not isinstance(into, str) or (into and not PROJECT.match(into)):
            emit("bad", cid, "проект для репозитория — латиница, цифры, точка, дефис и подчёркивание")
        if not isinstance(repo, str) or (repo and not GITHUB_REPO.match(repo)) or not isinstance(token, str) or (token and not TOKEN.match(token)):
            emit("bad", cid, "репозиторий проекта — GitHub, владелец/имя")
        if token and len(sys.argv) >= 6:
            fd = os.open(sys.argv[5], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(token)
    # MCP-сервер: подключить (с ключом — поэтому в файл на tmpfs, а не в поля) или убрать.
    mcp = a.get("mcp")
    if mcp is not None:
        add, rm = (mcp.get("add"), mcp.get("remove")) if isinstance(mcp, dict) else (None, None)
        ok_add = isinstance(add, dict) and isinstance(add.get("name"), str) and PROJECT.match(add["name"]) and \
            isinstance(add.get("url"), str) and MCP_URL.match(add["url"]) and isinstance(add.get("token"), str) and TOKEN.match(add["token"])
        ok_rm = isinstance(rm, dict) and isinstance(rm.get("name"), str) and 0 < len(rm["name"]) <= 64 and rm.get("scope") in ("user", "local") and \
            isinstance(rm.get("project", ""), str) and len(rm.get("project", "")) <= 200
        if (add is None) == (rm is None) or not (ok_add or ok_rm) or len(sys.argv) < 7:
            emit("bad", cid, "MCP-сервер: подключить — имя, адрес https:// и ключ; убрать — имя и где он записан")
        fd = os.open(sys.argv[6], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"add": add} if add is not None else {"remove": rm}, f)
    if set(tools) & set(remove):
        emit("bad", cid, "один инструмент нельзя и поставить, и убрать")
    sudo, bypass = a.get("sudo", False), a.get("bypass", False)
    # Только настоящий bool: строка "false" не должна дать агенту sudo.
    if not isinstance(sudo, bool) or not isinstance(bypass, bool):
        emit("bad", cid, "поля sudo и bypass должны быть true или false")
    emit("ok", cid, "ai_setup", ",".join(t for t in known if t in tools),
         "1" if sudo else "0", "1" if bypass else "0", ",".join(t for t in known if t in remove), "claude" if update else "",
         mode, "1" if rules is not None else "", name, repo, into, "1" if mcp is not None else "")
# Вход в Claude из дашборда: start — показать ссылку, code — передать код со страницы claude.ai.
# Код в shell не исполняется: он уходит в aiagent.py через stdin, и его формат проверяется и там.
if kind == "ai_login":
    a = cmd.get("ai_login")
    if not isinstance(a, dict) or a.get("step") not in ("start", "code"):
        emit("bad", cid, "в команде входа в Claude нет шага: start или code")
    if a["step"] == "start":
        emit("ok", cid, "ai_login", "start")
    code = a.get("code")
    if not isinstance(code, str) or not LOGIN_CODE.match(code):
        emit("bad", cid, "это не похоже на код со страницы claude.ai")
    emit("ok", cid, "ai_login", "code", code)
# Сессии из дашборда (aiterm.py): начать, закрыть или открыть в браузере — тогда агент сам подключится к дашборду.
# Чаты (aichat.py): открыть чат — тоже с подключением к дашборду — или стереть его. Автоматизации (aiauto.py):
# запустить, остановить, включить, выключить, удалить или показать вывод запуска. Файлы Claude у проекта
# (aifiles.py): открыть их во вкладке — агент подключается к дашборду.
AUTO_ACTIONS = ("auto-run", "auto-stop", "auto-enable", "auto-disable", "auto-delete", "auto-log")
if kind == "ai_session":
    s = cmd.get("ai_session")
    if not isinstance(s, dict) or s.get("action") not in ("start", "stop", "attach", "chat", "chat-delete", "files", *AUTO_ACTIONS):
        emit("bad", cid, "в команде сессии нет действия: start, stop, attach, chat, chat-delete, files или auto-*")
    action, name, project, tool, model = s["action"], s.get("session") or "", s.get("project") or "", s.get("tool") or "", s.get("model") or ""
    if action in AUTO_ACTIONS:
        run = s.get("run") or ""
        if not isinstance(name, str) or not AUTOMATION.match(name):
            emit("bad", cid, "нет такой автоматизации")
        if action == "auto-log" and (not isinstance(run, str) or not AUTOMATION_RUN.match(run)):
            emit("bad", cid, "нет такого запуска")
        emit("ok", cid, "ai_session", action, name, "", "", "", run if action == "auto-log" else "")
    if action == "files":
        project = s.get("project") or ""
        if not isinstance(project, str) or project and not PROJECT.match(project):
            emit("bad", cid, "настройки Claude — у проекта в ~/projects")
        emit("ok", cid, "ai_session", "files", "", project, "", "")
    if action in ("chat", "chat-delete"):
        name = s.get("chat") or ""
    if not all(isinstance(x, str) for x in (name, project, tool, model)) or len(project) > 400 or (project and not all(PROJECT.match(p) for p in project.split("/")) or project.count("/") > 6):
        emit("bad", cid, "папка сессии — проект в ~/projects")
    if action == "start" and tool not in ("claude", "codex", "gemini", "shell"):
        emit("bad", cid, "инструмент сессии — claude, codex, gemini или shell")
    if action in ("chat", "chat-delete"):
        if not UUID.match(name):
            emit("bad", cid, "нет такого чата")
        if action == "chat" and not CLAUDE_MODEL.match(model):
            emit("bad", cid, "неизвестная модель Claude")
    elif action != "start" and not PROJECT.match(name):
        emit("bad", cid, "нет такой сессии")
    emit("ok", cid, "ai_session", action, name, project, tool, model)
if kind == "data_move":
    m = cmd.get("data_move")
    if not isinstance(m, dict) or m.get("op") not in ("export", "import", "resume", "backup", "restore"):
        emit("bad", cid, "в команде нет нужного действия с данными: export, import, resume, backup или restore")
    app = m.get("app")
    if not isinstance(app, str) or not NAME.match(app):
        emit("bad", cid, "некорректное имя приложения")
    urls = [m.get(k) or "" for k in ("db_url", "files_url", "data_url")]
    if not all(isinstance(u, str) and (u == "" or STORE_URL.fullmatch(u)) for u in urls):
        emit("bad", cid, "некорректная ссылка на хранилище")
    if m["op"] == "backup" and not urls[0]:
        emit("bad", cid, "нет ссылки на копию базы в хранилище")
    if m["op"] == "restore" and not urls[0] and not urls[2]:
        emit("bad", cid, "нет ссылки на копию в хранилище")
    flags = [m.get(key, False) for key in ("volumes", "nightly")]
    if not all(isinstance(flag, bool) for flag in flags):
        emit("bad", cid, "поля volumes и nightly должны быть true или false")
    emit("ok", cid, "data_move", m["op"], app, *urls, *("1" if flag else "0" for flag in flags))
# Отдельный вид, а не поле в restart: агент, который его не знает, перезапустил бы всё приложение.
if kind == "restart_part":
    r = cmd.get("restart_part")
    if not isinstance(r, dict):
        emit("bad", cid, "в команде нет параметров перезапуска")
    app, part = r.get("app"), r.get("part")
    if not isinstance(app, str) or not NAME.match(app):
        emit("bad", cid, "некорректное имя приложения")
    if not isinstance(part, str) or not PART.match(part):
        emit("bad", cid, "некорректное имя службы")
    emit("ok", cid, "restart_part", app, part)
if kind == "restart":
    r = cmd.get("restart")
    if not isinstance(r, dict):
        emit("bad", cid, "в команде нет параметров перезапуска")
    app = r.get("app")
    if not isinstance(app, str) or not NAME.match(app):
        emit("bad", cid, "некорректное имя приложения")
    emit("ok", cid, "restart", app, save_env(r.get("env")))
if kind == "remove":
    r = cmd.get("remove")
    if not isinstance(r, dict):
        emit("bad", cid, "в команде нет параметров удаления")
    app, with_data = r.get("app"), r.get("with_data", False)
    if not isinstance(app, str) or not NAME.match(app):
        emit("bad", cid, "некорректное имя приложения")
    # Только настоящий bool: строка "false" не должна удалить данные.
    if not isinstance(with_data, bool):
        emit("bad", cid, "поле with_data должно быть true или false")
    emit("ok", cid, "remove", app, "1" if with_data else "0")
if kind != "deploy":
    emit("bad", cid, "агент не умеет выполнять команду %r: обновите рецепты на сервере" % str(kind)[:40])
d = cmd.get("deploy")
if not isinstance(d, dict):
    emit("bad", cid, "в команде нет параметров публикации")


def text(key):
    v = d.get(key)
    if v is None:
        return ""
    if not isinstance(v, str):
        emit("bad", cid, "поле %s должно быть строкой" % key)
    return v


app, repo, sha, ref, root, title, token, domain, git_auth = (
    text(k) for k in ("app", "repo", "sha", "ref", "root_dir", "title", "github_token", "domain", "git_auth"))
if not NAME.match(app):
    emit("bad", cid, "некорректное имя приложения")
if repo.startswith("https://"):
    if not GIT_URL.fullmatch(repo) or ".." in repo:
        emit("bad", cid, "некорректная ссылка на репозиторий")
else:
    parts = repo.split("/")
    if len(parts) != 2 or not all(REPO_PART.match(p) and p not in (".", "..") for p in parts):
        emit("bad", cid, "некорректный репозиторий")
if len(repo) > 300 or len(ref) > 255:
    emit("bad", cid, "слишком длинное имя репозитория или ветки")
if git_auth and not GIT_AUTH.fullmatch(git_auth):
    emit("bad", cid, "некорректный доступ к репозиторию")
if not SHA.match(sha):
    emit("bad", cid, "некорректный коммит")
if ref and (not REF.match(ref) or ".." in ref):
    emit("bad", cid, "некорректная ветка")
if root and not all(SEGMENT.match(s) for s in root.split("/")):
    emit("bad", cid, "некорректный каталог в репозитории")
if token and not TOKEN.match(token):
    emit("bad", cid, "некорректный токен GitHub")
# fullmatch: у match знак $ пропускает перевод строки в конце.
if domain and not DOMAIN.fullmatch(domain):
    emit("bad", cid, "некорректный домен")
# Нет поля — у дашборда нет ключа сервера или он старый: файл переменных не трогаем.
has_env = save_env(d.get("env"))
# Приложение переезжает: после публикации дашборд перенесёт его данные (app-data.sh import); compose — это тома служб.
moved, compose = d.get("moved", False), d.get("compose", False)
if not isinstance(moved, bool) or not isinstance(compose, bool):
    emit("bad", cid, "поля moved и compose должны быть true или false")
# Настройки запуска: какие годятся, решает runset.py. Нет поля — в дашборде их не задавали, и действуют запомненные.
settings = ""
if d.get("settings") is not None:
    sys.path.insert(0, os.environ["RECIPES_DIR"])
    import runset
    try:
        settings = runset.dump(runset.clean(d["settings"]))
    except runset.Bad as e:
        emit("bad", cid, "настройки запуска: %s" % e)
emit("ok", cid, "deploy", app, repo, sha, ref, root, " ".join(title.split())[:200], token, domain, has_env, git_auth, "compose" if compose else "1" if moved else "0", settings)
'

# Тело запроса к дашборду в JSON: режим progress — хвост лога и этапы идущей выкатки,
# result — итог. Сообщение итога — строка «Ошибка: …» или «Готово: …» из вывода, лог —
# хвост вывода, потому что причина неудачи обычно в последних строках. Этапы собираются из
# отметок рецептов (stage в lib.sh): без отметок их нет, и дашборд оставляет прежние.
PAYLOAD_PY='
import datetime, json, os, re, sys, time

KEYS = ("source", "build", "start", "site")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def read(path):
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def stamp(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stages(path, status, now):
    out = [{"key": k, "status": "pending"} for k in KEYS]
    by_key = {s["key"]: s for s in out}
    seen = False
    for line in read(path).splitlines():
        parts = line.split(" ", 3)
        if len(parts) < 3 or not parts[0].isdigit() or parts[1] not in by_key or parts[2] not in ("running", "skipped"):
            continue
        seen = True
        ts, cur = stamp(int(parts[0])), by_key[parts[1]]
        note = " ".join(ANSI.sub("", parts[3] if len(parts) > 3 else "").split())[:200]
        # Начало этапа закрывает предыдущий: рецепты отмечают только начала.
        for s in out:
            if s is not cur and s["status"] == "running":
                s["status"], s["finished_at"] = "done", ts
        if parts[2] == "skipped":
            cur.update(status="skipped", note=note)
            continue
        if cur["status"] != "running":
            cur.update(status="running", started_at=ts)
        if note:
            cur["note"] = note
    if not seen:
        return None
    if status != "running":
        for s in out:
            if s["status"] == "running":
                s["status"], s["finished_at"] = ("done" if status == "success" else "failed"), stamp(now)
            elif s["status"] == "pending" and status == "success":
                s["status"] = "skipped"
    return out


# apt_percent — общий прогресс по строкам APT::Status-Fd: скачивание идёт по одной
# шкале, установка по другой, а по времени установка заметно дольше. 99 — конец приходит с итогом.
def apt_percent(path):
    for line in reversed(read(path).splitlines()):
        parts = line.split(":", 3)
        if len(parts) < 3 or parts[0] not in ("dlstatus", "pmstatus"):
            continue
        try:
            value = float(parts[2])
        except ValueError:
            continue
        return min(99, max(0, int(value * 0.3 if parts[0] == "dlstatus" else 30 + value * 0.7)))
    return 0


# copy_parts — состав копии от app-data.sh, по объекту JSON в строке. Недописанную строку пропускаем.
def copy_parts(path):
    out = []
    for line in read(path).splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


# mask — без секретов приложения, о котором команда (MASK_APP). Разрезать секрет может начало куска, поэтому он
# начинается с новой строки; cut — вывод ещё пишется, и последняя строка бывает недописанной.
def mask(text, cut=False):
    if not MASK:
        return text
    if len(text) > MASK_WINDOW:
        text = text[-MASK_WINDOW:]
        text = text[text.find("\n") + 1:]
    try:
        return MASK(text, cut)
    except (ImportError, OSError) as e:
        # Итог команды дойти должен, а текст, в котором могли остаться секреты, — нет.
        return text and "вывод скрыт: переменные приложения не прочитать (%s)" % e


def app_mask(text, cut):
    global MASK
    from secretmask import Mask
    MASK = Mask(os.environ["MASK_APP"], [os.environ.get("PANEL_ENV")])
    return MASK(text, cut)


MASK, MASK_WINDOW = None, 256 << 10
if os.environ.get("MASK_APP"):
    sys.path.insert(0, os.environ["RECIPES_DIR"])
    MASK = app_mask
mode, status, message, log_path, stages_path = sys.argv[1:6]
title_path = sys.argv[6] if len(sys.argv) > 6 else ""
# progress — строки APT::Status-Fd, result — состав копии.
extra_path = sys.argv[7] if len(sys.argv) > 7 else ""
log = ANSI.sub("", read(log_path))
tail = mask(log, mode == "progress").encode()[-32768:].decode("utf-8", "ignore")
st = stages(stages_path, status if mode == "result" else "running", time.time())
for s in st or []:
    if "note" in s:
        s["note"] = mask(s["note"])
if mode == "progress":
    body = {"log": tail, "stages": st or []}
    if extra_path:
        body["percent"] = apt_percent(extra_path)
    print(json.dumps(body, ensure_ascii=False))
    sys.exit(0)
if not message:
    prefix = "Ошибка:" if status == "failed" else "Готово:"
    for line in reversed(log.splitlines()):
        if line.startswith(prefix):
            message = mask(line[len("Ошибка:"):].strip() if status == "failed" else line.strip())
            break
if not message and status == "failed":
    message = "команда завершилась с ошибкой, подробности в журнале"
body = {"status": status, "message": message[:2000], "log": tail}
if st is not None:
    body["stages"] = st
# Заголовок коммита из кода по ссылке: дашборд без API площадки его не знает.
title = " ".join(read(title_path).split())[:500]
if title:
    body["title"] = title
parts = copy_parts(extra_path)
if parts:
    body["parts"] = parts
# Порт, постоянная папка и служба, с которыми рецепт запускал приложение (run_told в app-deploy.sh). До запуска не дошло — файл пустой.
run = copy_parts(os.environ.get("RUN_FILE") or os.devnull)
if run and isinstance(run[0], dict):
    body["run"] = run[0]
if os.environ.get("APPROVAL"):
    body.update(code="approval_required", approval=int(os.environ["APPROVAL"]))
print(json.dumps(body, ensure_ascii=False))
'

# jitter СЕКУНДЫ — пауза со случайной добавкой до половины: после перезапуска дашборда агенты
# не должны повторять запросы в одни и те же секунды.
jitter() { echo $(($1 + RANDOM % ($1 / 2 + 1))); }

# send_result ID STATUS СООБЩЕНИЕ [ЛОГ] [ЭТАПЫ] [ЗАГОЛОВОК] — итог ложится в очередь и сразу
# отправляется. Не дошёл — его дошлёт основной цикл, а агент тем временем берёт новые команды.
# Дашборд принимает повтор итога без последствий: закрытая команда второй раз не закрывается.
send_result() {
	local id=$1 status=$2 message=$3 log=${4:-} stages=${5:-} title=${6:-} parts=${7:-} name up
	# Службу остановили посреди долгой команды: рецепт оборван, и причина не в проекте.
	if [[ ${LONG_STOP:-} == 1 && $status == failed ]]; then
		message=$STOP_MESSAGE
	fi
	# TERM от systemd при остановке службы мог оборвать и шаг сохранения, если совпал с концом команды:
	# второй раз systemd его не шлёт, поэтому оборванный шаг повторяем.
	up=$(uptime_cs) || up=$(uptime_cs)
	# Имя начинается с сотых секунды с загрузки одной ширины: сортировка по имени — порядок итогов.
	name=$(printf '%015d' "$up")-${id}-${status}
	# Вид команды неизвестен, если её не удалось разобрать: это могла быть и выкатка.
	[[ ${CMD_KIND:-} == deploy || ${CMD_KIND:-} == unknown ]] && name+=-hold
	if ! result_file "$name" "$status" "$message" "$log" "$stages" "$title" "$parts" &&
		! { [[ ${LONG_STOP:-} == 1 ]] && result_file "$name" "$status" "$message" "$log" "$stages" "$title" "$parts"; }; then
		echo "итог команды ${id} (${status}) не удалось сохранить в ${RESULTS_DIR} (кончилось место?), в дашборд он не уйдёт"
		return
	fi
	printf '%s\n' "$id" >>"$RUN_DIR/sent" 2>/dev/null
	flush_results
	[[ -e $RESULTS_DIR/${name}.json ]] && echo "итог команды ${id} (${status}) пока не доставлен, дошлём позже"
	return 0
}

# result_file ИМЯ СТАТУС СООБЩЕНИЕ ЛОГ ЭТАПЫ ЗАГОЛОВОК СОСТАВ — итог в очередь. Через временный файл: отправка не
# должна подхватить недописанный.
result_file() {
	local tmp=$RESULTS_DIR/.$1.tmp
	install -d -m 700 "$RESULTS_DIR" && MASK_APP=${MASK_APP:-} RECIPES_DIR=${RECIPES_DIR:-} PANEL_ENV=${PANEL_ENV:-} \
		APPROVAL=${APPROVAL:-} RUN_FILE=${RUN_FILE:-} python3 -I -c "$PAYLOAD_PY" result "${@:2}" >"$tmp" && mv "$tmp" "$RESULTS_DIR/$1.json" && return 0
	rm -f "$tmp"
	return 1
}

results_pending() { compgen -G "$RESULTS_DIR/*.json" >/dev/null; }

# sent_already ID — итог команды уже лёг в очередь: при остановке второй, «прервано», не нужен.
sent_already() { grep -qxF "$1" "$RUN_DIR/sent" 2>/dev/null; }

# job_pending ID СЛУЖБА — итог команды ID знает её служба, а не остановленный агент: она ещё работает или
# успела закончить сама, пока агент останавливался, — тогда «прервано» было бы неправдой. Служба другой
# команды (прошлая публикация, очередь webhook) не в счёт: эта до своей службы не дошла.
job_pending() {
	[[ -n $1 && $(cat "$JOBS_DIR/$2.owner" 2>/dev/null) == "$1" ]] || return 1
	systemctl is-active --quiet "$2" 2>/dev/null ||
		[[ $(sed -n 1p "$JOBS_DIR/$2.outcome" 2>/dev/null) =~ ^(success|failed)$ ]]
}

# resume_later ID ВИД СЛУЖБА ЖУРНАЛ — итог отправит агент после перезапуска (resume_jobs).
resume_later() {
	printf '%s %s %s %s\n' "$@" >>"$RESUME"
	printf '%s\n' "$1" >>"$RUN_DIR/sent" 2>/dev/null
	echo "команда ${1}: итог у службы ${3}, он придёт после перезапуска агента"
}

# resume_jobs — агент запустился, а команды, пережившие его остановку, без итога: дождаться их служб и
# отправить настоящий итог. Служба кончилась, не оставив итога, — её оборвали.
resume_jobs() {
	[[ -s $RESUME ]] || return 0
	local id kind unit log status outcome stages title limit MASK_APP RUN_FILE
	while read -r id kind unit log; do
		[[ $id =~ ^[0-9a-fA-F-]{36}$ && $unit =~ ^airlok-(publish|restart)-[a-z][a-z0-9-]{1,30}$ ]] || continue
		MASK_APP=${unit#airlok-*-}
		echo "команда ${id}: ждём, пока ${unit} закончит"
		limit=$((SECONDS + DEPLOY_TIMEOUT))
		while systemctl is-active --quiet "$unit" && ((SECONDS < limit)); do
			sleep 2
		done
		outcome=$JOBS_DIR/${unit}.outcome
		status=$(sed -n 1p "$outcome" 2>/dev/null)
		stages="" title="" RUN_FILE=""
		[[ $kind == deploy ]] && stages=$STATE_DIR/command.stages title=$STATE_DIR/command.title RUN_FILE=$STATE_DIR/command.run
		case $status in
		success) CMD_KIND=$kind send_result "$id" success "" "$log" "$stages" "$title" ;;
		failed) CMD_KIND=$kind send_result "$id" failed "" "$log" "$stages" "$title" ;;
		*) CMD_KIND=$kind send_result "$id" failed "$STOP_MESSAGE" "$log" "$stages" "$title" ;;
		esac
		rm -f "$outcome"
	done <"$RESUME"
	rm -f "$RESUME"
}
# uptime_cs — сотые секунды с загрузки.
uptime_cs() {
	local up
	read -r up _ <"$UPTIME" 2>/dev/null && [[ $up =~ ^[0-9]+\.[0-9]+$ ]] || return 1
	echo $((10#${up/./}))
}

# result_age ИМЯ_ФАЙЛА — сколько секунд итог в очереди; непонятное имя — заведомо старый итог.
result_age() {
	local at=${1%%-*} now
	now=$(uptime_cs) || { echo 999999; return; }
	if [[ $at =~ ^[0-9]{1,15}$ ]] && ((10#$at <= now)); then
		echo $(((now - 10#$at) / 100))
	else
		echo 999999
	fi
}

# drop_result ID — забыть недоставленный итог: дашборд выдал команду заново, и прежний итог закрыл
# бы уже новый её запуск. Под тем же замком, что и отправка, чтобы не уйти посреди неё.
drop_result() {
	[[ -d $RESULTS_DIR ]] || return 0
	(
		flock -w 30 9 || true
		shopt -s nullglob
		local f
		for f in "$RESULTS_DIR"/*-"$1"-*.json; do
			echo "команда ${1} пришла снова: прежний недоставленный итог больше не отправляем"
			rm -f "$f"
		done
	) 9>"$RESULTS_DIR/.lock"
}

# flush_results — дослать итоги по порядку. На первой временной ошибке останавливается: дашборд
# недоступен, и остальные подождут следующей попытки.
flush_results() {
	results_pending || return 0
	(
		# Отправляет кто-то один, иначе один итог уйдёт дважды.
		flock -n 9 || exit 0
		shopt -s nullglob
		local files=("$RESULTS_DIR"/*.json) f base id status code
		if ((${#files[@]} > MAX_RESULTS)); then
			rm -f "${files[@]:0:${#files[@]}-MAX_RESULTS}"
			files=("${files[@]:${#files[@]}-MAX_RESULTS}")
		fi
		for f in "${files[@]}"; do
			base=${f##*/}
			base=${base%.json}
			base=${base%-hold}
			status=${base##*-}
			id=${base#*-}
			id=${id%-*}
			if [[ ! $id =~ ^[0-9a-fA-F-]{36}$ ]]; then
				rm -f "$f"
				continue
			fi
			if (($(result_age "$base") > RESULT_KEEP)); then
				echo "итог команды ${id} (${status}) не доставлен за $((RESULT_KEEP / 60)) минут, больше не отправляем"
				rm -f "$f"
				continue
			fi
			code=$(dashboard_fetch POST "/agent/v1/commands/${id}/result" /dev/null "@${f}") || code=000
			case $code in
			2??)
				echo "команда ${id}: ${status}"
				rm -f "$f"
				;;
			400 | 404 | 413)
				echo "дашборд не принял итог команды ${id} (код ${code})"
				rm -f "$f"
				;;
			*) break ;;
			esac
		done
	) 9>"$RESULTS_DIR/.lock"
}

# results_hold — есть недоставленный итог выкатки моложе RESULT_HOLD: новую команду брать рано.
results_hold() (
	shopt -s nullglob
	local f
	for f in "$RESULTS_DIR"/*-hold.json; do
		(($(result_age "${f##*/}") < RESULT_HOLD)) && exit 0
	done
	exit 1
)

# results_flusher — пока идёт долгая команда, досылать итоги прежних: перезапуск или ключи
# дашборд закрывает как «сервер не сообщил итог» уже через 10–15 минут.
results_flusher() {
	while sleep "$(jitter "$RESULT_RETRY")"; do
		flush_results
		results_pending || return 0
	done
}

# stream_progress ID ЛОГ ЭТАПЫ — пока идёт выкатка, шлёт дашборду хвост лога и этапы, когда
# они меняются: иначе человек минутами смотрит на «Выкатывается» без единой строки.
# 404 — старый дашборд без этого запроса или выкатка уже закрыта: дальше слать незачем.
stream_progress() {
	local id=$1 log=$2 stages=$3 apt_status=${4:-} body=$RUN_DIR/progress.json sent="" sum code
	while sleep "$PROGRESS_EVERY"; do
		MASK_APP=${MASK_APP:-} RECIPES_DIR=${RECIPES_DIR:-} PANEL_ENV=${PANEL_ENV:-} \
			python3 -I -c "$PAYLOAD_PY" progress running "" "$log" "$stages" "" "$apt_status" >"$body" || continue
		sum=$(cksum <"$body")
		[[ $sum == "$sent" ]] && continue
		code=$(dashboard_fetch POST "/agent/v1/commands/${id}/log" /dev/null "@${body}") || code=000
		case $code in
		2??) sent=$sum ;;
		400 | 404 | 413) break ;;
		esac
	done
}

# open_env APP — расшифровать переменные из дашборда в файл на tmpfs. Ключ сервера только
# у агента: дашборд прислал шифротексты, открытых значений у него нет.
open_env() {
	local app=$1 err=$ENV_ERR
	install -m 600 /dev/null "$PANEL_ENV"
	if ! ensure_env_key; then
		echo "не удалось создать ключ сервера ${ENV_KEY}" >"$err"
		return 1
	fi
	python3 "$RECIPES_DIR/envkey.py" panel "$ENV_KEY" "$app" <"$ENV_JSON" >"$PANEL_ENV" 2>"$err"
}

run_deploy() {
	local id=$1 app=$2 repo=$3 sha=$4 ref=$5 root=$6 title=$7 token=$8 domain=$9 has_env=${10} git_auth=${11:-} moved=${12:-0} settings=${13:-}
	local MASK_APP=$app log=$CMD_LOG stages=$STATE_DIR/command.stages subject=$STATE_DIR/command.title run=$STATE_DIR/command.run public=0 rc message="" streamer panel=""
	[[ -z $token ]] && public=1
	echo "команда ${id}: публикация ${repo}${root:+/${root}} ${sha:0:12} «${title}» как ${app}${domain:+ на ${domain}}"
	if [[ $has_env == 1 ]]; then
		if ! open_env "$app"; then
			send_result "$id" failed "переменные окружения из дашборда: $(head -c 1000 "$ENV_ERR")"
			rm -f "$ENV_JSON" "$PANEL_ENV" "$ENV_ERR"
			return
		fi
		panel=$PANEL_ENV
	fi
	rm -f "$ENV_JSON" "$ENV_ERR"
	install -m 600 /dev/null "$log"
	install -m 600 /dev/null "$stages"
	install -m 600 /dev/null "$subject"
	install -m 600 /dev/null "$run"
	stream_progress "$id" "$log" "$stages" &
	streamer=$!
	# Токен — только в окружении дочернего процесса: в аргументах его было бы видно в ps.
	AIRLOK_JOB_ID=$id AIRLOK_GITHUB_TOKEN=$token AIRLOK_GITHUB_PUBLIC=$public AIRLOK_GIT_AUTH=$git_auth AIRLOK_FETCH_REF=$ref \
		AIRLOK_ROOT_DIR=$root AIRLOK_APP_NAME=$app AIRLOK_STAGE_FILE=$stages AIRLOK_BUILD_OUTPUT=1 \
		AIRLOK_PANEL_ENV=$panel AIRLOK_APP_DOMAIN=$domain AIRLOK_TITLE_FILE=$subject AIRLOK_MOVED=$moved \
		AIRLOK_APP_SETTINGS=$settings AIRLOK_RUN_FILE=$run \
		timeout --kill-after=60 "$DEPLOY_TIMEOUT" "$RECIPES_DIR/github-deploy.sh" deploy "$repo" "$sha" \
		</dev/null >"$log" 2>&1 &
	recipe_wait $!
	rc=$?
	kill "$streamer" 2>/dev/null
	wait "$streamer" 2>/dev/null
	rm -f "$RUN_DIR/progress.json"
	if ((rc == 124 || rc == 137)); then
		message="публикация не уложилась в $((DEPLOY_TIMEOUT / 60)) минут и была остановлена"
	fi
	# Службу агента остановили, когда публикация уже меняла версию: её служба доводит дело до конца.
	if [[ ${LONG_STOP:-} == 1 ]] && job_pending "$id" "airlok-publish-${app}"; then
		resume_later "$id" deploy "airlok-publish-${app}" "$log"
		rm -f "$PANEL_ENV"
		return
	fi
	if ((rc == 0)); then
		RUN_FILE=$run send_result "$id" success "$message" "$log" "$stages" "$subject"
	else
		strict_mode && AIRLOK_JOB_ID=$id python3 "$RECIPES_DIR/approvals.py" release
		RUN_FILE=$run send_result "$id" failed "$message" "$log" "$stages" "$subject"
	fi
	# После итога: публикация могла упасть раньше, чем сохранила новые значения, а прятать в логе надо и их.
	rm -f "$subject" "$run" "$PANEL_ENV"
}

# run_restart — перезапуск выкаченного приложения без сборки: с переменными из дашборда, если
# они пришли.
run_restart() {
	local id=$1 app=$2 MASK_APP=$2 has_env=$3 part=${4:-} log=$CMD_LOG rc message="" panel=""
	echo "команда ${id}: перезапуск ${app}${part:+, служба ${part}}"
	if [[ $has_env == 1 ]]; then
		if ! open_env "$app"; then
			send_result "$id" failed "переменные окружения из дашборда: $(head -c 1000 "$ENV_ERR")"
			rm -f "$ENV_JSON" "$PANEL_ENV" "$ENV_ERR"
			return
		fi
		panel=$PANEL_ENV
	fi
	rm -f "$ENV_JSON" "$ENV_ERR"
	install -m 600 /dev/null "$log"
	AIRLOK_JOB_ID=$id AIRLOK_PANEL_ENV=$panel timeout --kill-after=30 "$RESTART_TIMEOUT" "$RECIPES_DIR/app-restart.sh" "$app" ${part:+"$part"} \
		</dev/null >"$log" 2>&1
	rc=$?
	if ((rc == 124 || rc == 137)); then
		message="перезапуск не уложился в $((RESTART_TIMEOUT / 60)) минут и был остановлен"
	fi
	if ((rc == 0)); then
		send_result "$id" success "$message" "$log"
	else
		send_result "$id" failed "$message" "$log"
	fi
	rm -f "$PANEL_ENV"
}

# run_remove — убрать приложение с сервера: после успеха дашборд удаляет его и у себя.
run_remove() {
	local id=$1 app=$2 MASK_APP=$2 with_data=$3 log=$CMD_LOG rc message="" args=()
	[[ $with_data == 1 ]] && args=(--with-data)
	echo "команда ${id}: удаление ${app}${args:+ вместе с данными}"
	install -m 600 /dev/null "$log"
	timeout --kill-after=30 "$REMOVE_TIMEOUT" "$RECIPES_DIR/app-remove.sh" "$app" "${args[@]}" </dev/null >"$log" 2>&1
	rc=$?
	if ((rc == 124 || rc == 137)); then
		message="удаление не уложилось в $((REMOVE_TIMEOUT / 60)) минут и было остановлено"
	fi
	if ((rc == 0)); then
		send_result "$id" success "$message" "$log"
	else
		send_result "$id" failed "$message" "$log"
	fi
}

# run_db_query — запрос только на чтение к базе приложения для дашборда. Ответ — строки или
# ошибка — уходит отдельной ручкой: человек ждёт его на открытой странице.
run_db_query() {
	local id=$1 out=$RUN_DIR/dbquery.out err=$RUN_DIR/dbquery.err code
	echo "команда ${id}: запрос к базе"
	timeout --kill-after=5 "$DBQUERY_TIMEOUT" python3 "$RECIPES_DIR/dbquery.py" <"$DBQ_JSON" >"$out" 2>"$err"
	if [[ ! -s $out ]]; then
		python3 -I -c 'import json, sys; json.dump({"error": {"kind": "failed", "message": "запрос не выполнился: " + sys.stdin.read()[-1000:]}}, sys.stdout)' \
			<"$err" >"$out"
	fi
	# Ответ бывает в несколько мегабайт: ждём дольше обычных 10 секунд.
	code=$(dashboard_fetch POST "/agent/v1/db-queries/${id}/result" /dev/null "@${out}" 60) || code=000
	rm -f "$DBQ_JSON" "$out" "$err"
	[[ $code == 2?? ]] || echo "ответ на запрос к базе не принят (код ${code})"
}

# run_ssh_keys — ключи устройств из дашборда в authorized_keys root: дашборд присылает полный
# список, чужие ключи на сервере sshkeys.py не трогает.
run_ssh_keys() {
	# Свой журнал: ключи могут прийти, пока идёт закрытие пароля, а у него журнал команды занят.
	local id=$1 log=$STATE_DIR/ssh-keys.log
	echo "команда ${id}: ключи устройств"
	install -m 600 /dev/null "$log"
	if timeout --kill-after=5 "$SSHKEYS_TIMEOUT" python3 "$RECIPES_DIR/sshkeys.py" <"$KEYS_JSON" >"$log" 2>&1; then
		send_result "$id" success "" "$log"
	else
		send_result "$id" failed "" "$log"
	fi
	rm -f "$KEYS_JSON"
}

# wait_key_login НАЧАЛО ЖУРНАЛ — дождаться входа по ключу устройства. Коды как у wait-login.
# Команды агент выполняет по одной, но ключи ждать нельзя: человек открывает серверу устройство,
# пока идёт это ожидание, и без его ключа войти ему нечем. Остальные команды подождут.
wait_key_login() {
	local since=$1 log=$2 deadline=$((SECONDS + SSH_LOGIN_WAIT)) keys=$RUN_DIR/next-keys.json left rc code
	while :; do
		code=$(dashboard_fetch GET "/agent/v1/commands/next?wait=0&only=ssh_keys" "$keys" "" 20) || code=000
		[[ $code == 200 ]] && handle "$keys"
		rm -f "$keys"
		left=$((deadline - SECONDS))
		((left > 0)) || return 2
		python3 "$RECIPES_DIR/sshkeys.py" wait-login "$since" $((left < SSH_LOGIN_SLICE ? left : SSH_LOGIN_SLICE)) >>"$log" 2>&1
		rc=$?
		((rc == 2)) || return "$rc"
	done
}

# run_ssh_password — закрыть или открыть вход по паролю по кнопке в дашборде. Закрытие
# закрепляется, только если на сервер вошли новым соединением по ключу устройства; иначе
# пароль возвращается сразу, не дожидаясь таймера отката.
run_ssh_password() {
	local id=$1 login=$2 user=${3:-root} log=$CMD_LOG since rc
	echo "команда ${id}: вход по паролю — ${login}"
	install -m 600 /dev/null "$log"
	if [[ $login == open ]]; then
		if timeout 60 "$RECIPES_DIR/server-base.sh" ssh-open </dev/null >"$log" 2>&1; then
			send_result "$id" success "вход по паролю открыт" "$log"
		else
			send_result "$id" failed "" "$log"
		fi
		heartbeat_now
		return
	fi
	since=$(date +%s)
	if ! AIRLOK_SSH_CONFIRM=agent AIRLOK_SSH_USER=$user AIRLOK_SSH_ROLLBACK_SECONDS=$((SSH_LOGIN_WAIT + 60)) \
		timeout 120 "$RECIPES_DIR/server-base.sh" ssh </dev/null >"$log" 2>&1; then
		send_result "$id" failed "" "$log"
		return
	fi
	if ! systemctl is-active --quiet airlok-ssh-rollback.timer; then
		# Таймера нет: пароль был закрыт раньше или на сервере нет ключей — server-base.sh сказал почему.
		if grep -qx 'passwordauthentication no' <<<"$(ask_sshd -T 2>/dev/null)"; then
			send_result "$id" success "вход по паролю уже закрыт" "$log"
		else
			send_result "$id" failed "вход по паролю не закрыт: на сервере нет SSH-ключей ${user}" "$log"
		fi
		heartbeat_now
		return
	fi
	heartbeat_now
	wait_key_login "$since" "$log"
	rc=$?
	if ((rc == 0)); then
		"$RECIPES_DIR/server-base.sh" confirm-ssh >>"$log" 2>&1
		send_result "$id" success "вход по паролю закрыт, вход по ключу проверен" "$log"
	else
		systemctl start airlok-ssh-rollback.service >>"$log" 2>&1
		systemctl stop airlok-ssh-rollback.timer 2>/dev/null
		if ((rc == 2)); then
			send_result "$id" failed "за $((SSH_LOGIN_WAIT / 60)) минут на сервер не вошли по ключу устройства — вход по паролю вернули" "$log"
		else
			send_result "$id" failed "" "$log"
		fi
	fi
	heartbeat_now
}

# run_data_move — данные приложения: выгрузить и загрузить при переезде, запустить остановленное
# снова, сделать копию базы или восстановить её. Ссылки на хранилище — только в окружении app-data.sh.
run_data_move() {
	local id=$1 op=$2 app=$3 MASK_APP=$3 db_url=$4 files_url=$5 data_url=$6 volumes=${7:-0} nightly=${8:-0} log=$CMD_LOG parts=$RUN_DIR/copy-parts rc status=failed message=""
	echo "команда ${id}: данные ${app} — ${op}"
	install -m 600 /dev/null "$log"
	rm -f "$parts"
	AIRLOK_DB_URL=$db_url AIRLOK_FILES_URL=$files_url AIRLOK_DATA_URL=$data_url AIRLOK_PARTS_FILE=$parts AIRLOK_VOLUMES=$volumes AIRLOK_NIGHTLY=$nightly timeout --kill-after=60 "$DATA_TIMEOUT" \
		"$RECIPES_DIR/app-data.sh" "$op" "$app" </dev/null >"$log" 2>&1 &
	recipe_wait $!
	rc=$?
	# На остановку по времени рецепт мог ответить, что данные уже заменены: тогда это итог, а не сбой.
	((rc != 124)) || ! grep -q '^Готово: ' "$log" || rc=0
	if ((rc == 124 || rc == 137)); then
		message="работа с данными не уложилась в $((DATA_TIMEOUT / 60)) минут и была остановлена"
	fi
	((rc)) || status=success
	send_result "$id" "$status" "$message" "$log" "" "" "$parts"
}

# heartbeat_now — отметка с состоянием сервера сразу, а не через минуту: дашборд покажет,
# открыт ли теперь вход по паролю.
heartbeat_now() {
	systemctl start --no-block airlok-healthcheck.service 2>/dev/null
}

# os_job_result ID СТАТУС [СООБЩЕНИЕ] — итог команды с системой. Сначала отметка: к моменту итога
# дашборд уже должен знать, остались ли обновления и нужна ли перезагрузка.
os_job_result() {
	timeout 120 systemctl start airlok-healthcheck.service 2>/dev/null
	send_result "$1" "$2" "${3:-}" "$OS_LOG"
	rm -f "$OS_JOB" "$OS_RC" "$OS_APPS" "$OS_STATUS"
}

# finish_os_upgrade ID — дождаться службы с установкой и отправить итог. Нет файла с кодом — служба
# не дошла до конца: её оборвал таймаут или выключение сервера.
finish_os_upgrade() {
	local id=$1 rc streamer
	stream_progress "$id" "$OS_LOG" "" "$OS_STATUS" &
	streamer=$!
	while systemctl is-active --quiet "$OS_UNIT"; do
		sleep 3
	done
	kill "$streamer" 2>/dev/null
	wait "$streamer" 2>/dev/null
	rc=$(cat "$OS_RC" 2>/dev/null)
	case $rc in
	0) os_job_result "$id" success ;;
	"") os_job_result "$id" failed "установка оборвалась, не дойдя до конца. Запустите обновление ещё раз: оно продолжит с того же места" ;;
	*) os_job_result "$id" failed ;;
	esac
}

# run_os_upgrade — поставить обновления отдельной службой: у неё свой cgroup, и перезапуск агента
# её не оборвёт, иначе dpkg остановился бы на полпути. Nice и idle — чтобы приложения не тормозили.
run_os_upgrade() {
	local id=$1
	echo "команда ${id}: обновления системы"
	install -m 600 /dev/null "$OS_LOG"
	rm -f "$OS_RC" "$OS_STATUS"
	printf '%s upgrade\n' "$id" >"$OS_JOB"
	systemctl reset-failed "$OS_UNIT" 2>/dev/null
	# shellcheck disable=SC2016 # аргументы раскрывает bash внутри службы
	if ! systemd-run --quiet --collect --unit="$OS_UNIT" --property=Nice=10 --property=IOSchedulingClass=idle \
		--property=RuntimeMaxSec="$OS_UPGRADE_TIMEOUT" --setenv=AIRLOK_OS_STATUS="$OS_STATUS" \
		/bin/bash -c '"$1" upgrade >"$2" 2>&1; echo $? >"$3"' _ "$RECIPES_DIR/os-upgrade.sh" "$OS_LOG" "$OS_RC" >>"$OS_LOG" 2>&1; then
		os_job_result "$id" failed "не удалось запустить установку"
		return
	fi
	finish_os_upgrade "$id"
}

# run_os_reboot — перезагрузка. Итог отправит агент уже после неё: успех значит, что сервер вернулся.
run_os_reboot() {
	local id=$1
	echo "команда ${id}: перезагрузка сервера"
	install -m 600 /dev/null "$OS_LOG"
	printf '%s reboot %s\n' "$id" "$(cat /proc/sys/kernel/random/boot_id)" >"$OS_JOB"
	if ! "$RECIPES_DIR/os-upgrade.sh" reboot "$OS_APPS" </dev/null >"$OS_LOG" 2>&1; then
		os_job_result "$id" failed
		return
	fi
	sleep "$OS_REBOOT_WAIT"
	os_job_result "$id" failed "сервер не перезагрузился: перезагрузите его в панели хостера"
}

# resume_os_job — агент запустился, а команда с системой не закрыта: его перезапустило обновление
# или команда была перезагрузкой.
resume_os_job() {
	local id action boot
	[[ -s $OS_JOB ]] || return 0
	read -r id action boot <"$OS_JOB"
	echo "команда ${id}: продолжаем после запуска агента"
	if [[ $action == upgrade ]]; then
		finish_os_upgrade "$id"
		return
	fi
	if [[ $boot == "$(cat /proc/sys/kernel/random/boot_id)" ]]; then
		sleep "$OS_REBOOT_WAIT"
		os_job_result "$id" failed "сервер не перезагрузился: перезагрузите его в панели хостера"
		return
	fi
	if "$RECIPES_DIR/os-upgrade.sh" check-apps "$OS_APPS" </dev/null >"$OS_LOG" 2>&1; then
		os_job_result "$id" success
	else
		os_job_result "$id" failed
	fi
}

# run_update — обновление агента, которое человек подтвердил в дашборде. После отчёта агент
# перезапускается: так он продолжит на новом коде, даже если сам agent.sh не менялся.
run_update() {
	local id=$1 sha=${2:-} log=$CMD_LOG rc message=""
	echo "команда ${id}: обновление агента${sha:+ до ${sha}}"
	# update.sh без версии в строгом режиме только показывает изменения, и это выглядело бы успехом.
	if [[ -z $sha ]] && strict_mode; then
		send_result "$id" failed "строгий режим: обновить агента из дашборда можно только до названной версии"
		return
	fi
	install -m 600 /dev/null "$log"
	timeout --kill-after=60 "$UPDATE_TIMEOUT" "$RECIPES_DIR/update.sh" ${sha:+--to "$sha"} </dev/null >"$log" 2>&1
	rc=$?
	if ((rc == 124 || rc == 137)); then
		message="обновление не уложилось в $((UPDATE_TIMEOUT / 60)) минут и было остановлено"
	fi
	if ((rc != 0)); then
		send_result "$id" failed "$message" "$log"
		return
	fi
	send_result "$id" success "$message" "$log"
	# flusher — local из handle(): дальше этот процесс заменит новый код, и очередь он досылает сам.
	[[ -n ${flusher:-} ]] && kill "$flusher" 2>/dev/null
	if [[ -e $AGENT_RESTART_FLAG ]]; then
		rm -f "$AGENT_RESTART_FLAG"
		echo "служба агента изменилась, перезапуск"
		systemctl restart --no-block airlok-agent.service
		# Ждём, пока systemd остановит этот процесс: старый код не должен взять новую команду.
		sleep 60
		return
	fi
	echo "агент обновлён, перезапуск на новом коде"
	exec "$SELF"
}

# run_ai_setup ID ИНСТРУМЕНТЫ SUDO BYPASS [УБРАТЬ] [ОБНОВИТЬ] [РЕЖИМ] [ПРАВИЛА] [ПРОЕКТ] [РЕПОЗИТОРИЙ] [В ПРОЕКТ] [MCP] — ИИ-агент на
# сервере (ai-agent.sh): инструменты, режим Claude, правила для него и новый проект. Опции sudo и bypass дашборд
# присылает всегда: что отмечено в его окне, то и ставится. Правила и токен проекта — в файлах на tmpfs.
run_ai_setup() {
	local id=$1 tools=$2 log=$CMD_LOG rc message="" args=()
	[[ -n $2 ]] && args+=(--tools "$2")
	[[ -n ${5:-} ]] && args+=(--remove "$5")
	[[ -n ${6:-} ]] && args+=(--update "$6")
	[[ -n ${7:-} ]] && args+=(--mode "$7")
	[[ -n ${8:-} ]] && args+=(--rules-file "$AI_RULES")
	if [[ -n ${9:-} ]]; then
		args+=(--project "$9")
		[[ -n ${10:-} ]] && args+=(--project-repo "${10}")
		[[ -n ${11:-} ]] && args+=(--project-into "${11}")
		[[ -s $AI_TOKEN ]] && args+=(--project-token-file "$AI_TOKEN")
	fi
	[[ -n ${12:-} ]] && args+=(--mcp-file "$AI_MCP")
	if [[ $3 == 1 ]]; then args+=(--sudo); else args+=(--no-sudo); fi
	if [[ $4 == 1 ]]; then args+=(--bypass); else args+=(--no-bypass); fi
	echo "команда ${id}: ИИ-агент (поставить: ${tools:-нет}, убрать: ${5:-нет}, обновить: ${6:-нет})"
	install -m 600 /dev/null "$log"
	timeout --kill-after=30 "$AI_SETUP_TIMEOUT" "$RECIPES_DIR/ai-agent.sh" setup "${args[@]}" </dev/null >"$log" 2>&1
	rc=$?
	if ((rc == 124 || rc == 137)); then
		message="настройка не уложилась в $((AI_SETUP_TIMEOUT / 60)) минут и была остановлена"
	fi
	heartbeat_now
	if ((rc == 0)); then
		send_result "$id" success "$message" "$log"
	else
		send_result "$id" failed "$message" "$log"
	fi
}

# run_ai_login ID ШАГ [КОД] — вход в Claude из дашборда (aiagent.py): start запускает вход и отдаёт
# ссылку, code передаёт код со страницы claude.ai. Итог уходит своей ручкой: человек ждёт его в окне.
run_ai_login() {
	local id=$1 step=$2 out=$RUN_DIR/ai-login.out code
	echo "команда ${id}: вход в Claude (${step})"
	if [[ $step == start ]]; then
		timeout --kill-after=5 90 python3 "$RECIPES_DIR/aiagent.py" login-start </dev/null >"$out" 2>/dev/null
	else
		# printf — встроенная команда: код не попадает в аргументы процессов.
		printf '%s' "$3" | timeout --kill-after=5 180 python3 "$RECIPES_DIR/aiagent.py" login-code >"$out" 2>/dev/null
		heartbeat_now
	fi
	[[ -s $out ]] || printf '{"status": "failed", "message": "вход в Claude на сервере оборвался"}' >"$out"
	code=$(dashboard_fetch POST "/agent/v1/ai-logins/${id}/result" /dev/null "@${out}" 30) || code=000
	rm -f "$out"
	[[ $code == 2?? ]] || echo "итог входа в Claude не принят (код ${code})"
}

# run_ai_session ID ДЕЙСТВИЕ [ИМЯ] [ПАПКА] [ИНСТРУМЕНТ] [МОДЕЛЬ] [ЗАПУСК] — сессия, чат, автоматизация или файлы
# Claude у проекта из дашборда (aiterm.py, aichat.py, aiauto.py, aifiles.py; у чата ИМЯ — его id, у автоматизации —
# её папка). attach, chat, auto-log и files запускают в фоне проброс: агент сам подключается к дашборду, а очередь
# команд не ждёт, пока вкладка открыта.
run_ai_session() {
	local id=$1 action=$2 out=$RUN_DIR/ai-session.out code
	echo "команда ${id}: сессия ИИ-агента (${action} ${3:-${4:-}})"
	if [[ $action == attach ]]; then
		setsid python3 "$RECIPES_DIR/aiterm.py" relay "$id" "$3" </dev/null >/dev/null 2>&1 &
		disown
		return
	fi
	if [[ $action == chat ]]; then
		setsid python3 "$RECIPES_DIR/aichat.py" relay "$id" "$3" "$4" "$6" </dev/null >/dev/null 2>&1 &
		disown
		return
	fi
	if [[ $action == files ]]; then
		setsid python3 "$RECIPES_DIR/aifiles.py" relay "$id" "$4" </dev/null >/dev/null 2>&1 &
		disown
		return
	fi
	if [[ $action == auto-log ]]; then
		setsid python3 "$RECIPES_DIR/aiauto.py" relay "$id" "$3" "$7" </dev/null >/dev/null 2>&1 &
		disown
		return
	fi
	if [[ $action == start ]]; then
		timeout --kill-after=5 30 python3 "$RECIPES_DIR/aiterm.py" start "$4" "$5" </dev/null >"$out" 2>/dev/null
	elif [[ $action == auto-* ]]; then
		local sub=${action#auto-}
		[[ $sub == run ]] && sub=start
		timeout --kill-after=5 90 python3 "$RECIPES_DIR/aiauto.py" "$sub" "$3" </dev/null >"$out" 2>/dev/null
	elif [[ $action == chat-delete ]]; then
		timeout --kill-after=5 30 python3 "$RECIPES_DIR/aichat.py" delete "$3" </dev/null >"$out" 2>/dev/null
	else
		timeout --kill-after=5 30 python3 "$RECIPES_DIR/aiterm.py" stop "$3" </dev/null >"$out" 2>/dev/null
	fi
	[[ -s $out ]] || printf '{"status": "failed", "message": "сессия на сервере не ответила"}' >"$out"
	heartbeat_now
	code=$(dashboard_fetch POST "/agent/v1/ai-sessions/${id}/result" /dev/null "@${out}" 30) || code=000
	rm -f "$out"
	[[ $code == 2?? ]] || echo "итог сессии не принят (код ${code})"
}

# audit РЕШЕНИЕ ID ВИД [ПОДРОБНОСТИ] — строка в журнал команд, без токенов и ссылок на хранилище.
audit() {
	local size line=$*
	# Значения присылает дашборд: одной длинной строкой он вытеснил бы из журнала всё остальное.
	line=${line//[[:cntrl:]]/ }
	size=$(stat -c %s "$AUDIT_LOG" 2>/dev/null) || install -m 640 /dev/null "$AUDIT_LOG"
	((${size:-0} < AUDIT_MAX_BYTES)) || { mv -f "$AUDIT_LOG" "$AUDIT_LOG.1"; install -m 640 /dev/null "$AUDIT_LOG"; }
	printf '%s %s\n' "$(date -u +%FT%TZ)" "${line:0:1000}" >>"$AUDIT_LOG"
}

# refuse ID ВИД ПРИЧИНА [ЗАПРОС] — ответить дашборду, что команду сервер не выполнит; ЗАПРОС — номер запроса, на
# который ответит человек. Запрос к базе ждёт ответа на своей ручке: человек смотрит на открытую страницу.
refuse() {
	local id=$1 kind=$2 why=$3 APPROVAL=${4:-} out=$RUN_DIR/dbquery.out
	echo "команда ${id} (${kind}) не выполнена: ${why}"
	if [[ $kind == db_query ]]; then
		# code у запросов к базе — код Postgres, длиннее пяти знаков дашборд не примет: здесь только номер.
		python3 -I -c 'import json, sys; json.dump({"error": {"kind": "failed", "message": sys.argv[1], **({"approval": int(sys.argv[2])} if sys.argv[2] else {})}}, sys.stdout)' \
			"$why" "$APPROVAL" >"$out"
		dashboard_fetch POST "/agent/v1/db-queries/${id}/result" /dev/null "@${out}" >/dev/null
		rm -f "$out"
		return
	fi
	if [[ $kind == ai_login || $kind == ai_session ]]; then
		python3 -I -c 'import json, sys; json.dump({"status": "failed", "message": sys.argv[1]}, sys.stdout)' "$why" >"$out"
		dashboard_fetch POST "/agent/v1/${kind//_/-}s/${id}/result" /dev/null "@${out}" >/dev/null
		rm -f "$out"
		return
	fi
	send_result "$id" failed "$why"
}

# policy_allows check|take ID ПОДРОБНОСТИ ВИД [ЗНАЧЕНИЕ]… — можно ли выполнить команду (approvals.py); если нет, отвечает
# дашборду сам. Сбой проверки — тоже отказ: лучше не выполнить команду, чем выполнить лишнюю. Код 10 — нужен ответ
# человека на запрос, номер которого в первой строке. take — команда начнётся сейчас же: согласие на неё израсходовано.
policy_allows() {
	local step=$1 id=$2 details=$3 why rc number=""
	shift 3
	why=$(AIRLOK_JOB_ID=$id python3 "$RECIPES_DIR/approvals.py" "$step" "$@" 2>&1)
	rc=$?
	((rc == 0)) && return 0
	if ((rc == 10)); then
		number=${why%%$'\n'*}
		why=${why#*$'\n'}
		audit needs_approval "$id" "$1" "approval=${number} ${details}"
	else
		audit refused "$id" "$1" "$details"
	fi
	refuse "$id" "$1" "${why:-не удалось проверить настройки строгого режима}" "$number"
	rm -f "$ENV_JSON" "$DBQ_JSON" "$KEYS_JSON" "$AI_RULES" "$AI_TOKEN" "$AI_MCP"
	return 1
}

# long_running — идёт ли фоновая долгая команда. По таблице заданий bash, а не kill -0: номер
# завершившегося процесса мог уже достаться другому. jobs — в файл, а не через $(…): в подоболочке
# таблица заданий не та же.
long_running() {
	[[ -n $LONG_PID ]] || return 1
	jobs -rp >"$RUN_DIR/jobs" 2>/dev/null
	grep -qx "$LONG_PID" "$RUN_DIR/jobs" 2>/dev/null
}

# reap_long — забыть завершившуюся долгую команду: её итог она отправила сама.
reap_long() {
	[[ -n $LONG_PID ]] || return 0
	long_running && return 0
	wait "$LONG_PID" 2>/dev/null
	LONG_PID="" LONG_APP="" LONG_ID="" LONG_KIND=""
}

# wait_long [ID] — дождаться долгой команды: прежний порядок «по одной». Ждать можно и час, а итоги
# быстрых команд дашборд закрывает через 10–15 минут: пока ждём, их досылает фон.
wait_long() {
	[[ -n $LONG_PID ]] || return 0
	local flusher=""
	[[ -n ${1:-} ]] && echo "команда ${1}: ждёт конца команды ${LONG_ID}"
	if results_pending; then
		results_flusher &
		flusher=$!
	fi
	wait "$LONG_PID" 2>/dev/null
	if [[ -n $flusher ]]; then
		kill "$flusher" 2>/dev/null
		wait "$flusher" 2>/dev/null
	fi
	LONG_PID="" LONG_APP="" LONG_ID="" LONG_KIND=""
}

# must_wait_long ВИД ПРИЛОЖЕНИЕ — команду нельзя выполнять рядом с идущей долгой: вторая долгая,
# обновление агента или системы, перезапуск и удаление собираемого приложения. Дашборд с опросом по
# списку видов их посреди долгой не выдаёт, но другой мог — тогда выполняем по одной, как раньше.
must_wait_long() {
	[[ -n $LONG_PID ]] || return 1
	case $1 in
	db_query | ssh_keys | ssh_password | ai_login) return 1 ;;
	restart | restart_part | remove) [[ $2 == "$LONG_APP" ]] ;;
	*) return 0 ;;
	esac
}

# long_job ФУНКЦИЯ АРГУМЕНТЫ… — тело фоновой долгой команды. TERM эта оболочка переживает и сама
# пересылает рецепту (recipe_wait), а потом отправляет итог «прервано». Больше никто её потомков
# вслепую не трогает: под удар попали бы шаги, которыми она сохраняет итог.
long_job() {
	local ENV_JSON=$LONG_ENV_JSON PANEL_ENV=$LONG_PANEL_ENV ENV_ERR=$LONG_ENV_ERR
	trap 'LONG_STOP=1; [[ -n ${LONG_CHILD:-} ]] && stop_recipe TERM "$LONG_CHILD"' TERM
	"$@"
}

# stop_recipe СИГНАЛ PID — сигнал рецепту долгой команды: всей группе timeout, а не только ему.
# Пересылать сигнал своему рецепту timeout не обязан — uutils из Ubuntu 26.04 этого и не делает.
stop_recipe() {
	kill -"$1" -- "-$2" 2>/dev/null || kill -"$1" "$2" 2>/dev/null
}

# recipe_wait PID — дождаться рецепта долгой команды, запущенного в фоне. Ожидание обычной команды
# сигнал не прерывает, а wait прерывает: так trap в long_job пересылает TERM рецепту сразу, а не
# после его конца. Остановленному рецепту — STOP_GRACE секунд, потом KILL всей его группе (timeout
# заводит свою), чтобы итог успел уйти до того, как systemd добьёт службу.
recipe_wait() {
	local rc killer=""
	LONG_CHILD=$1
	while :; do
		wait "$LONG_CHILD"
		rc=$?
		if ((rc > 128)) && kill -0 "$LONG_CHILD" 2>/dev/null; then
			if [[ ${LONG_STOP:-} == 1 && -z $killer ]]; then
				# sleep — в фоне со своим trap: kill этой подоболочки иначе оставил бы его висеть в cgroup службы.
				(
					trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM
					sleep "$STOP_GRACE" &
					sleeper=$!
					wait "$sleeper"
					stop_recipe KILL "$1"
				) 2>/dev/null &
				killer=$!
			fi
			continue
		fi
		break
	done
	[[ -n $killer ]] && kill "$killer" 2>/dev/null
	LONG_CHILD=""
	return "$rc"
}

# start_long ID ПРИЛОЖЕНИЕ ФУНКЦИЯ АРГУМЕНТЫ… — долгая команда в фоне.
start_long() {
	local id=$1 app=$2
	shift 2
	[[ -e $ENV_JSON ]] && mv -f "$ENV_JSON" "$LONG_ENV_JSON"
	long_job "$@" &
	LONG_PID=$! LONG_APP=$app LONG_ID=$id LONG_KIND=${CMD_KIND:-unknown}
}

# stop_agent — службу останавливают: долгой команде дать оборвать рецепт и записать итог. Не успела —
# итог «прервано» пишет основной цикл: без итога выкатку без хода дашборд выдал бы снова, а с ходом —
# час показывал бы «выполняется». Если итог уже ушёл, дашборд второй просто не примет.
stop_agent() {
	local deadline=$((SECONDS + STOP_GRACE + 15))
	if long_running; then
		kill -TERM "$LONG_PID" 2>/dev/null
		while long_running && ((SECONDS < deadline)); do
			sleep 0.2
		done
	fi
	if [[ -n $LONG_ID ]] && ! sent_already "$LONG_ID"; then
		if [[ $LONG_KIND == deploy ]] && job_pending "$LONG_ID" "airlok-publish-${LONG_APP}"; then
			resume_later "$LONG_ID" deploy "airlok-publish-${LONG_APP}" "$STATE_DIR/command.log"
		else
			LONG_STOP=1 CMD_KIND=$LONG_KIND send_result "$LONG_ID" failed ""
		fi
	fi
	stop_current
	exit 0
}

# stop_current — итог быстрой команды, которую основной цикл выполнял в миг остановки: TERM оборвал её
# рецепт, а до своего send_result она уже не дойдёт. Обновление системы и перезагрузку доводит
# resume_os_job, перезапуск приложения, который идёт своей службой, — resume_jobs.
stop_current() {
	[[ -n $CUR_ID ]] && ! sent_already "$CUR_ID" || return 0
	case $CUR_KIND in
	os_upgrade) ;;
	db_query | ai_login) refuse "$CUR_ID" "$CUR_KIND" "$STOP_MESSAGE" ;;
	restart | restart_part)
		if job_pending "$CUR_ID" "airlok-restart-${CUR_APP}"; then
			resume_later "$CUR_ID" "$CUR_KIND" "airlok-restart-${CUR_APP}" "$CUR_LOG"
		else
			MASK_APP=$CUR_APP LONG_STOP=1 CMD_KIND=$CUR_KIND send_result "$CUR_ID" failed "" "$CUR_LOG"
		fi
		;;
	*) MASK_APP=$CUR_APP LONG_STOP=1 CMD_KIND=$CUR_KIND send_result "$CUR_ID" failed "" "$CUR_LOG" ;;
	esac
}

handle() {
	# CMD_KIND видит send_result: local, чтобы ключи, принятые посреди другой команды, не подменили её вид.
	local f=() details app="" flusher="" CMD_KIND=unknown
	rm -f "$ENV_JSON" "$DBQ_JSON" "$KEYS_JSON" "$AI_RULES" "$AI_TOKEN" "$AI_MCP"
	mapfile -d '' -t f < <(RECIPES_DIR=$RECIPES_DIR python3 -I -c "$PARSE_PY" "$ENV_JSON" "$DBQ_JSON" "$KEYS_JSON" "$AI_RULES" "$AI_TOKEN" "$AI_MCP" <"$1")
	rm -f "$1"
	[[ ${f[0]:-} == ok ]] && CMD_KIND=${f[2]:-unknown}
	[[ -n ${f[1]:-} ]] && drop_result "${f[1]}"
	if [[ ${f[0]:-} != ok ]]; then
		echo "команда ${f[1]:-без id} отклонена: ${f[2]:-ответ дашборда не разобрать}"
		# Без id это не команда, а испорченный ответ: он приходил бы на каждом опросе и вытеснил бы из журнала остальное.
		[[ -n ${f[1]:-} ]] && audit invalid "${f[1]}" - "${f[2]:-}"
		[[ -n ${f[1]:-} ]] && send_result "${f[1]}" failed "${f[2]:-}"
		return
	fi
	case ${f[2]:-} in
	update) details="sha=${f[3]:-}" ;;
	deploy) details="app=${f[3]} repo=${f[4]} sha=${f[5]} domain=${f[10]} ref=${f[6]}${f[14]:+ settings=${f[14]}}" ;;
	restart) details="app=${f[3]}" ;;
	restart_part) details="app=${f[3]} part=${f[4]}" ;;
	remove) details="app=${f[3]} with_data=${f[4]}" ;;
	data_move) details="op=${f[3]} app=${f[4]}" ;;
	ssh_password) details="login=${f[3]} user=${f[4]}" ;;
	os_upgrade) details="action=${f[3]}" ;;
	ai_setup) details="tools=${f[3]} sudo=${f[4]} bypass=${f[5]} remove=${f[6]:-} update=${f[7]:-} mode=${f[8]:-} rules=${f[9]:-} project=${f[10]:-} repo=${f[11]:-} into=${f[12]:-} mcp=${f[13]:-}" ;;
	ai_login) details="step=${f[3]}" ;;
	ai_session) details="action=${f[3]} session=${f[4]:-} project=${f[5]:-} tool=${f[6]:-} model=${f[7]:-} run=${f[8]:-}" ;;
	*) details="" ;;
	esac
	# Код входа в Claude в аргументы не идёт: их видят все пользователи сервера.
	local policy=("${f[2]}" "${f[3]:-}" "${f[4]:-}")
	case ${f[2]} in
	ai_login) policy=(ai_login) ;;
	db_query) policy=(db_query "$DBQ_JSON") ;;
	ssh_keys) policy=(ssh_keys "$KEYS_JSON") ;;
	deploy) policy=(deploy "${f[3]}" "${f[4]}" "${f[6]}" "${f[10]}" "${f[5]}" "${f[7]}" "${f[14]}") ;;
	esac
	case ${f[2]} in
	data_move) app=${f[4]} ;;
	deploy | restart | restart_part | remove) app=${f[3]} ;;
	esac
	if must_wait_long "${f[2]}" "$app"; then
		# Отказ не должен ждать чужую публикацию. Но решает проверка после ожидания: за это время режим могли сменить.
		policy_allows check "${f[1]}" "$details" "${policy[@]}" || return 0
		wait_long "${f[1]}"
	fi
	policy_allows take "${f[1]}" "$details" "${policy[@]}" || return 0
	audit accepted "${f[1]}" "${f[2]}" "$details"
	# Переменные из дашборда могут увести данные приложения на чужой сервер, а ключ для них публичный:
	# в строгом режиме значения задаются только на сервере, в shared/user.env.
	if strict_mode; then
		rm -f "$ENV_JSON"
		case ${f[2]} in
		deploy) f[11]=0 ;;
		restart) f[4]=0 ;;
		esac
	fi
	[[ -n $LONG_PID ]] && local CMD_LOG=$SIDE_LOG
	if results_pending; then
		results_flusher &
		flusher=$!
	fi
	# Ключи, принятые посреди закрытия пароля, — вложенный handle: текущей остаётся внешняя команда.
	local own=0
	if [[ -z $CUR_ID && ${f[2]} != deploy && ${f[2]} != data_move ]]; then
		CUR_ID=${f[1]} CUR_KIND=${f[2]} CUR_APP=$app CUR_LOG=$CMD_LOG own=1
		sent_trim
	fi
	case ${f[2]:-} in
	update) run_update "${f[1]}" "${f[3]:-}" ;;
	restart) run_restart "${f[1]}" "${f[3]}" "${f[4]}" ;;
	restart_part) run_restart "${f[1]}" "${f[3]}" 0 "${f[4]}" ;;
	remove) run_remove "${f[1]}" "${f[3]}" "${f[4]}" ;;
	db_query) run_db_query "${f[1]}" ;;
	ssh_keys) run_ssh_keys "${f[1]}" ;;
	ssh_password) run_ssh_password "${f[1]}" "${f[3]}" "${f[4]}" ;;
	ai_setup) run_ai_setup "${f[1]}" "${f[3]}" "${f[4]}" "${f[5]}" "${f[6]:-}" "${f[7]:-}" "${f[8]:-}" "${f[9]:-}" "${f[10]:-}" "${f[11]:-}" "${f[12]:-}" "${f[13]:-}"; rm -f "$AI_RULES" "$AI_TOKEN" "$AI_MCP" ;;
	ai_login) run_ai_login "${f[1]}" "${f[3]}" "${f[4]:-}" ;;
	ai_session) run_ai_session "${f[1]}" "${f[3]}" "${f[4]:-}" "${f[5]:-}" "${f[6]:-}" "${f[7]:-}" "${f[8]:-}" ;;
	data_move) start_long "${f[1]}" "$app" run_data_move "${f[1]}" "${f[3]}" "${f[4]}" "${f[5]}" "${f[6]}" "${f[7]}" "${f[8]}" "${f[9]}" ;;
	os_upgrade)
		if [[ ${f[3]} == reboot ]]; then
			run_os_reboot "${f[1]}"
		else
			run_os_upgrade "${f[1]}"
		fi
		;;
	*) start_long "${f[1]}" "$app" run_deploy "${f[1]}" "${f[@]:3}" ;;
	esac
	if [[ -n $flusher ]]; then
		kill "$flusher" 2>/dev/null
		wait "$flusher" 2>/dev/null
	fi
	((own)) && CUR_ID="" CUR_KIND="" CUR_APP="" CUR_LOG=""
	return 0
}

# sent_trim — список отправленных итогов нужен только для идущих команд: не даём ему расти.
sent_trim() {
	local list=$RUN_DIR/sent
	[[ -f $list ]] && (($(wc -l <"$list") > 200)) || return 0
	tail -n 50 "$list" >"$list.tmp" && mv -f "$list.tmp" "$list"
}

# side_poll — опрос, пока идёт долгая команда или не доставлен итог выкатки: только быстрые команды и без
# возврата «потерянных» выкаток в очередь, который дашборд делает при обычном опросе.
side_poll() {
	local resp=$RUN_DIR/next.json query code started pause
	if [[ $SIDE_POLL != list ]] && ((SECONDS - SIDE_POLL_AT > SIDE_RECHECK)); then
		SIDE_POLL=list
	fi
	case $SIDE_POLL in
	list) query="only=${QUICK_KINDS}${LONG_APP:+&busy_app=${LONG_APP}}" ;;
	keys) query=only=ssh_keys ;;
	*)
		if [[ -n $LONG_PID ]]; then
			wait_long
		else
			pause=$(jitter "$BACKOFF")
			echo "итог выкатки ещё не доставлен, новые команды подождут: повтор через ${pause} с"
			sleep "$pause"
			BACKOFF=$((BACKOFF * 2 > 60 ? 60 : BACKOFF * 2))
		fi
		return
		;;
	esac
	started=$SECONDS
	code=$(dashboard_fetch GET "/agent/v1/commands/next?wait=${SIDE_WAIT}&${query}" "$resp" "" $((SIDE_WAIT + 20))) || code=000
	case $code in
	200)
		BACKOFF=5
		handle "$resp"
		;;
	204)
		BACKOFF=5
		((SECONDS - started < 2)) && sleep 5
		;;
	400)
		# Дашборд старее агента и этого опроса не знает. Список видов он отвергает целиком, поэтому
		# команды не выдал: дальше — только ключи устройств, а без них — не опрашиваем.
		if [[ $SIDE_POLL == list ]]; then
			echo "дашборд не знает опроса ${query}: посреди долгой команды берём только ключи устройств"
			SIDE_POLL=keys
		else
			echo "дашборд не знает опроса ${query}: команды выполняются по одной"
			SIDE_POLL=none
		fi
		SIDE_POLL_AT=$SECONDS
		;;
	*)
		pause=$(jitter "$BACKOFF")
		echo "дашборд недоступен (код ${code}), повтор через ${pause} с"
		sleep "$pause"
		BACKOFF=$((BACKOFF * 2 > 60 ? 60 : BACKOFF * 2))
		;;
	esac
	rm -f "$resp"
}

# rest СЕКУНДЫ — пауза, которую обрывают новый токен и новый код агента: сервер только что подключили заново, и человек
# ждёт публикацию сейчас, а не через несколько минут.
rest() {
	local until=$((SECONDS + $1)) was
	was=$(stat -c '%i %y' "$DASHBOARD_CONF" "$SELF" 2>/dev/null)
	while ((SECONDS < until)); do
		sleep $((until - SECONDS < 5 ? until - SECONDS : 5))
		[[ $(stat -c '%i %y' "$DASHBOARD_CONF" "$SELF" 2>/dev/null) == "$was" ]] || return 0
	done
}

# poll_once — один шаг основного цикла.
poll_once() {
	local resp=$RUN_DIR/next.json code started pause
	reap_long
	# Обновление заменяет файл новым: между командами перезапускаемся на свежем коде. Посреди долгой
	# команды — нет: новый процесс о ней не знал бы и взял бы вторую.
	if [[ -z $LONG_PID && $(stat -c %i "$SELF" 2>/dev/null) != "$SELF_INODE" ]]; then
		echo "рецепты обновились, перезапуск"
		exec "$SELF"
	fi
	if [[ ! -r $DASHBOARD_CONF ]]; then
		sleep 30
		return
	fi
	flush_results
	if [[ -n $LONG_PID ]] || results_hold; then
		side_poll
		return
	fi
	started=$SECONDS
	code=$(dashboard_fetch GET "/agent/v1/commands/next?wait=${WAIT}" "$resp" "" $((WAIT + 20))) || code=000
	case $code in
	200)
		BACKOFF=5
		handle "$resp"
		;;
	204)
		BACKOFF=5
		# Дашборд, который не держит запрос, отвечает сразу — не засыпаем его запросами.
		((SECONDS - started < 2)) && sleep 5
		;;
	401 | 403)
		echo "дашборд не принимает токен сервера, следующая попытка через 5 минут"
		rest "$(jitter 300)"
		;;
	404)
		# Дашборд без команд для агента: проверим, не обновился ли он.
		rest "$(jitter 300)"
		;;
	*)
		pause=$(jitter "$BACKOFF")
		echo "дашборд недоступен (код ${code}), повтор через ${pause} с"
		rest "$pause"
		BACKOFF=$((BACKOFF * 2 > 300 ? 300 : BACKOFF * 2))
		;;
	esac
	rm -f "$resp"
}

main() {
	need_root
	install -d -m 700 "$RUN_DIR" "$STATE_DIR"
	install -d -m 700 "$RESULTS_DIR"
	rm -f "$RESULTS_DIR"/.*.tmp
	trap stop_agent TERM INT
	echo "агент запущен, версия $(agent_version)"
	if ensure_env_key; then
		echo "ключ переменных окружения: $(env_key_id) — тот же отпечаток показывает дашборд"
	else
		echo "не удалось создать ключ ${ENV_KEY}: переменные из дашборда не расшифровать"
	fi
	[[ -r $DASHBOARD_CONF ]] && resume_os_job
	[[ -r $DASHBOARD_CONF ]] && resume_jobs
	while :; do
		poll_once
	done
}

main "$@"
