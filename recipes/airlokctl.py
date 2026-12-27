#!/usr/bin/env python3
"""airlokctl — настройка сервера Airlok: меню и команды.

  sudo airlokctl            меню

  status                    сервер и приложения
  policy                    что можно дашборду
  policy enable closed|confirm
                            включить строгий режим
  policy set ДЕЙСТВИЕ allow|ask|deny
                            одно правило
  policy disable            выключить строгий режим
  approvals                 что дашборд просит разрешить
  approve НОМЕР             посмотреть запрос и разрешить
  deny НОМЕР|--all          отклонить
  repo                      разрешённые репозитории
  repo allow РЕПО[#ветка]   разрешить публикацию
  repo deny РЕПО[#ветка]    запретить
  repo bind ИМЯ РЕПО        сменить репозиторий приложения
  domain                    чьи домены на сервере
  domain bind ИМЯ ДОМЕН     закрепить домен за приложением
  env list ИМЯ              имена переменных
  env set ИМЯ ПЕРЕМЕННАЯ    задать; значение спросит сам
  env unset ИМЯ ПЕРЕМЕННАЯ  убрать
  settings ИМЯ              порт, постоянная папка и служба
  settings ИМЯ --port N --data ПУТЬ --service СЛУЖБА
                            задать; пустое значение "" —
                            как в airlok.yml
  logs ИМЯ [--lines N] [--follow]
                            вывод приложения
  logs ИМЯ --share|--hide   отправлять логи в Airlok час
                            или закрыть
  restart ИМЯ               перезапустить
  remove ИМЯ [--with-data]  убрать приложение с сервера
  backup                    копии на сервере
  backup now ИМЯ            сделать копию
  backup restore ИМЯ [КОПИЯ]
                            вернуть данные из копии;
                            пока для приложений из compose
  backup undo ИМЯ           отменить это: сутки после
  update                    версии и обновления
  update agent [КОММИТ]     обновить агента
  update system             поставить обновления системы
  panel                     панель в браузере
  panel install             поставить её или починить
  panel open [ДОМЕН]        открыть вход по адресу
  panel close               закрыть вход по адресу
  panel link                ссылка для входа
  panel update              обновить панель
  panel remove              убрать её с сервера
  log [--lines N]           журнал команд дашборда
  doctor                    проверка сервера

ИМЯ — имя приложения, РЕПО — владелец/имя или
https://хост/путь.git. С --json команды, которые
показывают, отвечают в JSON.
"""
import contextlib
import datetime
import fcntl
import glob
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import termios
import textwrap
import time
import unicodedata
from typing import NamedTuple, Optional

# Команда работает от root прямо из клона рецептов: __pycache__ там ни к чему.
sys.dont_write_bytecode = True

import approvals  # noqa: E402
import envkey  # noqa: E402
import osupdates  # noqa: E402
import runset  # noqa: E402
import sshkeys  # noqa: E402
import strict  # noqa: E402

WIDTH = 60
QUOTE = "  │ "
# Печатные по Unicode, но пустые на экране.
BLANK = "\u115f\u1160\u2800\u3164\uffa0"
# Сколько строк экрана оставить под вопрос после текста.
QUESTION_LINES = 8
RECIPES = os.path.dirname(os.path.realpath(__file__))
HEALTH_DIR = "/var/lib/airlok/health"
DASHBOARD_CONF = "/etc/airlok/dashboard.env"
SIGNERS_CONF = "/etc/airlok/allowed_signers"
SITES = "/etc/nginx/sites-enabled"
AUDIT_LOG = "/var/log/airlok-commands.log"
BACKUP = "/usr/local/sbin/airlok-backup"
PANEL = "/usr/local/bin/airlok-panel"
BEFORE_DEPLOY = "before-deploy/"
OS_UNIT = "airlok-os-upgrade"
OS_LOG = "/var/lib/airlok/os-upgrade.log"
LOCK_DIR = "/run"
# Проверка сайтов идёт раз в минуту.
HEALTH_FRESH = 300
BACKUP_FRESH = 2 * 86400
# Столько прежние данные лежат после восстановления (UNDO_KEEP в volumes.sh).
UNDO_KEEP = 86400
# Переменную длиннее 128 КБ вместе с именем Linux программе не передаст, и приложение не запустится.
MAX_VALUE = 120 * 1024
# Строку длиннее терминал Linux молча обрежет.
TTY_LINE = 4095
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)")
COMMAND = re.compile(r"(sudo (?:(?!\. [А-ЯЁ]| или ).)+)")
ENV_LINE = re.compile(r"[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)", re.S)
DECISIONS = {"accepted": "принята", "refused": "отказ", "needs_approval": "ждёт вашего ответа", "invalid": "ошибка в команде",
             "approved": "вы разрешили", "denied": "вы отклонили", "approval_used": "разрешение использовано"}
ANSWERS = {"allow": "Можно дашборду", "ask": "Спросить вас", "deny": "Нельзя дашборду"}
ASK_NOTE = ("«Спросить вас» — сервер не выполнит команду, пока вы не ответите здесь: sudo airlokctl approvals. Разрешение действует "
            "один раз и час: дашборд узнаёт о нём и делает остальное сам, а если не сделал — повторите действие в нём.")


class CtlError(Exception):
    pass


def clean(text):
    """Имена, журнал и логи пришли от дашборда и приложений: управляющий символ или разворот текста подделал бы экран."""
    text = ANSI.sub("", str(text))
    return "".join(" " if c in "\t\r\n" else "\ufffd" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") else c for c in text)


def visible(text):
    """Чужой текст, на который человек соглашается: ничего не вырезано, а всё, чего не видно на экране, показано кодом."""
    return "".join(" " if c == "\t" else c if c.isprintable() and (c == " " or unicodedata.category(c)[0] not in "ZM") and c not in BLANK
                   else f"\\u{{{ord(c):x}}}" for c in text)


def columns(text):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def say(text="", indent="", file=None):
    print(textwrap.fill(clean(text), WIDTH, subsequent_indent=indent, break_long_words=False, break_on_hyphens=False), file=file)


def explain(text, file=None):
    """Сообщение, в котором бывают команды: они печатаются отдельными строками, иначе перенос их портит."""
    for part in COMMAND.split(clean(text)):
        if part.startswith("sudo "):
            print(f"  {part}", file=file)
        elif part.strip(" ."):
            say(part.removeprefix(". ").strip(), file=file)


def hint(command):
    """Команда — всегда одной строкой: перенесённую не скопировать."""
    print(f"  sudo airlokctl {clean(command)}")


def emit(data):
    print(json.dumps(data, indent=2))


def moment(timestamp):
    return datetime.datetime.fromtimestamp(timestamp).strftime("%d.%m.%Y %H:%M")


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


def ask(question):
    # Набранное до вопроса — не ответ на него: «да» или Enter, вставленные вместе с командой, сошли бы за согласие.
    with contextlib.suppress(termios.error):
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    return clean(input(question)).strip()


def yes(question):
    say(question)
    return ask("да или нет: ").lower() in ("да", "д", "yes", "y")


def confirm_name(app, warning):
    if not interactive():
        raise CtlError("это нужно подтвердить, запустите команду в терминале")
    say(warning)
    say("Чтобы подтвердить, введите имя приложения.")
    if ask("Имя: ") != app:
        raise CtlError("имя не совпало, ничего не изменилось")


def read_value(name):
    """Значение переменной: в терминале — без показа, иначе из stdin. Аргументом его увидели бы в ps и в истории."""
    if sys.stdin.isatty():
        data = read_hidden(f"Значение {name} (на экране не появится): ")
        if not data:
            raise CtlError("ввод прерван, ничего не изменилось")
    else:
        data = sys.stdin.buffer.read(MAX_VALUE + 3)
    data = data.removesuffix(b"\n").removesuffix(b"\r")
    if len(data) > MAX_VALUE:
        raise CtlError(f"значение длиннее {MAX_VALUE // 1024} КБ")
    try:
        value = data.decode("utf-8")
    except UnicodeDecodeError:
        raise CtlError("значение — не текст в UTF-8") from None
    if "\0" in value:
        raise CtlError("в значении нулевой байт")
    return value


def read_hidden(prompt):
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    hidden, raw = [*old[:6], old[6][:]], [*old[:6], old[6][:]]
    hidden[3] &= ~termios.ECHO
    raw[3] &= ~(termios.ECHO | termios.ICANON)
    raw[6][termios.VMIN], raw[6][termios.VTIME] = 1, 0
    data = b""
    # После Ctrl+Z и fg оболочка вернула бы эхо, и остаток значения оказался бы на экране.
    suspend = signal.signal(signal.SIGTSTP, signal.SIG_IGN)
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
        print(prompt, end="", flush=True)
        while True:
            line = os.read(fd, TTY_LINE + 1)
            if len(line) >= TTY_LINE:
                termios.tcflush(fd, termios.TCIFLUSH)
                raise CtlError("строка слишком длинная для терминала, передайте значение файлом: airlokctl env set ИМЯ ПЕРЕМЕННАЯ < файл")
            data += line
            # Ключ из нескольких строк вставляют разом: остаток иначе достался бы оболочке как команды.
            if not line:
                return data
            if select.select([fd], [], [], 0.3)[0]:
                continue
            # Последнюю строку без перевода терминал отдаёт только после Enter; есть ли она, видно без построчного режима.
            termios.tcsetattr(fd, termios.TCSANOW, raw)
            unfinished = select.select([fd], [], [], 0)[0]
            termios.tcsetattr(fd, termios.TCSANOW, hidden)
            if not unfinished:
                return data
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        signal.signal(signal.SIGTSTP, suspend)
        print()


def recipe(name):
    return os.path.join(RECIPES, name)


def run(*args):
    """Программа с выводом на экран. Через clean: в выводе рецептов бывают строки приложения и заголовки коммитов."""
    try:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as e:
        raise CtlError(f"не запустилась {args[0]}: {e.strerror}") from e
    with proc:
        try:
            # Предел — от строки без конца: она заняла бы всю память.
            for line in iter(lambda: proc.stdout.readline(65536), b""):
                print(clean(line.decode("utf-8", "replace").rstrip("\r\n")), flush=True)
        except KeyboardInterrupt:
            # Ctrl+C получил и рецепт: дождаться, пока он приберёт за собой.
            proc.stdout.read()
            raise
    return proc.returncode


def quiet(*args, timeout=20):
    """Код и вывод программы; не запустилась или зависла — код не ноль."""
    try:
        done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return done.returncode, done.stdout.decode("utf-8", "replace").strip()


def lib(script):
    return quiet("bash", "-c", f'source "$0"; {script}', recipe("lib.sh"))


def compose(app, *args):
    folder = os.path.join(strict.APPS_ROOT, app)
    return ["docker", "compose", "-f", f"{folder}/compose.yml", "--project-directory", folder, *args]


class App(NamedTuple):
    name: str
    # up — работает, down — не отвечает, unknown — проверки нет, absent — на сервере остались только данные.
    state: str
    # Пусто — неизвестно, из какого репозитория.
    repo: str
    backup: Optional[float]


STATES = {"up": "работает", "down": "не отвечает", "unknown": "нет свежей проверки", "absent": "убрано, данные остались"}


def published(app):
    return os.path.isfile(os.path.join(strict.APPS_ROOT, app, "compose.yml"))


def apps():
    try:
        names = os.listdir(strict.APPS_ROOT)
    except OSError:
        return []
    return [App(name, app_state(name), strict.bound_repo(name) or "", last_backup(name)) for name in sorted(names)
            if strict.APP_NAME.fullmatch(name) and (published(name) or os.path.isdir(strict.shared_file(name, "")) and strict.has_data(name))]


def app_state(app):
    if not published(app):
        return "absent"
    path = os.path.join(HEALTH_DIR, app)
    try:
        with open(path, encoding="utf-8") as f:
            state = f.read(100).split(" ")[0]
        return state if state in ("up", "down") and time.time() - os.stat(path).st_mtime < HEALTH_FRESH else "unknown"
    except (OSError, UnicodeDecodeError):
        return "unknown"


def backups(app):
    """Готовые копии приложения: время, имя и размер, новые сначала. Копии перед публикацией лежат отдельно."""
    found = []
    for folder in ("", BEFORE_DEPLOY):
        try:
            with os.scandir(os.path.join(strict.shared_file(app, "backups"), folder)) as files:
                found += [(f.stat(follow_symlinks=False), folder + f.name) for f in files if f.name.endswith((".sql.gz", ".db.tar.gz", ".data.tar.gz"))]
        except OSError:
            continue
    return sorted(((st.st_mtime, name, st.st_size) for st, name in found if stat.S_ISREG(st.st_mode)), reverse=True)


def file_size(size):
    """Копия маленькой базы — считаные килобайты: «0.0 МБ» выглядело бы как пустая."""
    return f"{size / 1024 / 1024:.1f} МБ" if size >= 1024 * 1024 else f"{max(size / 1024, 1):.0f} КБ"


def last_backup(app):
    return next((when for when, _, _ in backups(app)), None)


def need_app(app):
    if not strict.APP_NAME.fullmatch(app):
        raise CtlError(f"некорректное имя приложения: {app[:40]}")
    if app not in (a.name for a in apps()):
        raise CtlError(f"приложения {app} на сервере нет. Все приложения: airlokctl status")
    return app


def shared_dir(app, claimed=False):
    """Папка с секретами приложения. Писать в неё может только root, иначе файл в ней мог бы оказаться чужой ссылкой.
    claimed — годится и имя, занятое первой публикацией, которая не дошла до конца."""
    if not (claimed and strict.APP_NAME.fullmatch(app) and strict.has_binding(app)):
        need_app(app)
    path = os.path.join(strict.APPS_ROOT, app, "shared")
    try:
        st = os.lstat(path)
    except OSError as e:
        raise CtlError(f"{path}: {e.strerror}") from e
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise CtlError(f"{path} должна быть папкой, в которую пишет только root: права изменили, ничего не трогаем")
    return path


def mode():
    """strict, normal или unclear и сама политика, если её удалось прочитать."""
    try:
        policy = strict.read_policy()
    except strict.PolicyError:
        return "unclear", None
    return ("strict" if policy.strict else "normal"), policy


def mode_title():
    name, policy = mode()
    if name == "unclear":
        return "режим записан непонятно"
    return f"строгий режим: {strict.PROFILES[policy.profile]}" if name == "strict" else "обычный режим"


def dashboard_link():
    """ok, refused, silent или none — сервер не подключён."""
    if not os.path.exists(DASHBOARD_CONF):
        return "none"
    code = lib('dashboard_fetch GET /agent/v1/ping /dev/null "" 5')[1]
    return "ok" if code.startswith("2") else "refused" if code in ("401", "403") else "silent"


LINKS = {"ok": "есть", "refused": "дашборд не принял токен", "silent": "нет", "none": "сервер не подключён"}


def memory_percent():
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            mem = {line.split(":")[0]: int(line.split()[1]) for line in f}
        return round(100 * (1 - mem["MemAvailable"] / mem["MemTotal"]))
    except (OSError, KeyError, ValueError):
        return None


def disk_percent():
    disk = shutil.disk_usage("/")
    return round(100 * disk.used / disk.total)


def system_updates():
    """Сколько обновлений ждёт и нужна ли перезагрузка; None — не посчитать."""
    found = osupdates.report(HEALTH_DIR)
    return (found["total"], found.get("reboot_required", False)) if isinstance(found.get("total"), int) else None


def plain(args, *allowed):
    if len(args) not in allowed:
        raise CtlError("не хватает значений или есть лишние. Все команды: airlokctl help")
    return args


def cmd_status(args, as_json):
    plain(args, 0)
    link, updates, found = dashboard_link(), system_updates(), apps()
    if as_json:
        emit({"server": socket.gethostname(), "mode": mode()[0], "profile": getattr(mode()[1], "profile", None), "dashboard": link,
              "agent_version": lib("agent_version")[1], "disk_percent": disk_percent(), "memory_percent": memory_percent(),
              "os_updates": updates and updates[0], "reboot_required": updates and updates[1],
              "apps": [{"name": a.name, "state": a.state, "repo": a.repo or None, "backup_at": a.backup} for a in found]})
        return 0
    say(header(link))
    say(resources(link))
    say(f"Агент: {lib('agent_version')[1]}")
    print()
    if not found:
        say("Приложений на сервере ещё нет.")
    for a in found:
        say(f"{a.name}: {STATES[a.state]}", "  ")
        say(f"  код: {a.repo or 'репозиторий не записан'}", "  ")
    return 0


def header(link):
    return f"Airlok · {socket.gethostname()} · {mode_title()}"


def resources(link):
    memory = memory_percent()
    return " · ".join([f"Диск {disk_percent()}%", *([f"память {memory}%"] if memory is not None else []), f"связь с дашбордом: {LINKS[link]}"])


def cmd_policy(args, as_json):
    action = args[0] if args else "show"
    if action == "show":
        plain(args, 0, 1)
        return show_policy(as_json)
    if action == "enable":
        profile = plain(args, 2)[1]
        if profile not in ("closed", "confirm"):
            raise CtlError("профиль — closed (закрытый) или confirm (с подтверждением)")
        for note in strict.turn_on(profile):
            explain(note)
        say(f"Готово: {mode_title()}.")
        if profile == "confirm":
            explain(ASK_NOTE)
        if not strict.read_policy().repos:
            say("Дашборд пока ничего не опубликует, разрешите репозитории приложений:")
            hint("repo allow владелец/имя")
        return 0
    if action == "disable":
        plain(args, 1)
        strict.turn_off()
        say("Готово: обычный режим, дашборду снова можно всё, что умеет агент.")
        return 0
    if action == "set":
        _, name, answer = plain(args, 3)
        warning = strict.set_action(name, answer)
        say(f"Готово: {strict.ACTIONS[name].title} — {ANSWERS[answer].lower()}.")
        if answer == "ask":
            explain(ASK_NOTE)
        if warning:
            say(warning)
        return 0
    raise CtlError(f"нет такой команды: policy {action}. Все команды: airlokctl help")


def show_policy(as_json):
    name, policy = mode()
    if as_json:
        emit({"mode": name, "profile": policy.profile if name == "strict" else None,
              "actions": strict.answers(policy) if policy else {}, "approvals": True})
        return 0 if policy else 1
    if name == "unclear":
        say(f"Файл {strict.POLICY} не понять: похоже, его правили вручную. Пока он такой, агент не выполняет ни одной команды дашборда. "
            "Выберите режим заново:")
        hint("policy enable closed")
        hint("policy enable confirm")
        hint("policy disable")
        return 1
    if name == "normal":
        say("Обычный режим: дашборд публикует, читает базу и логи, кладёт SSH-ключи и обновляет агента. Если Airlok взломают, всё это "
            "получит взломщик.")
        say("Строгий режим оставит дашборду только то, что вы разрешите. Закрытый:")
        hint("policy enable closed")
        say("С подтверждением — то же, но дашборд сам ставит обновления системы, а об остальном спросит:")
        hint("policy enable confirm")
        return 0
    say(f"Строгий режим, профиль «{strict.PROFILES[policy.profile]}».")
    for answer, title in ANSWERS.items():
        found = [(i, a) for i, a in enumerate(strict.ACTIONS, 1) if policy.answer(a) == answer]
        if found:
            print(f"\n{title}:")
        for i, a in found:
            say(f"{i:>2}  {a:<18}  {strict.ACTIONS[a].title}", " " * 24)
    print()
    explain(ASK_NOTE)
    return 0


def request_title(item):
    """Заголовок для списков: короткий, что бы ни прислал дашборд."""
    title = visible(kind_title(item))
    return title if len(title) <= 100 else f"{title[:100]}…"


def kind_title(item):
    data = item["fields"]
    app = data.get("app", "")
    return {"deploy": f"публикация {app}", "restart": f"перезапуск {app}", "restart_part": f"перезапуск службы {data.get('part')} в {app}",
            "db_query": f"запрос к базе {app}",
            "remove": f"удаление {app} " + ("вместе с данными" if data.get("with_data") == "1" else "без данных"),
            "update": f"обновление агента до {data.get('sha', '')[:12]}", "ssh_keys": f"SSH-ключи для {data.get('user')}",
            "os_upgrade": "перезагрузка сервера" if data.get("action") == "reboot" else "обновления системы",
            "ssh_password": "открыть вход по паролю" if data.get("login") == "open" else "закрыть вход по паролю"}.get(item["kind"], item["kind"])


def cmd_approvals(args, as_json):
    plain(args, 0)
    found = approvals.items()
    if as_json:
        emit([{"number": i["number"], "state": i["state"], "kind": i["kind"], "actions": i["actions"], "fields": i["fields"],
               "expires_at": approvals.expires(i)} for i in found])
        return 0
    if not found:
        say("Запросов нет.")
        if strict.is_strict():
            explain(ASK_NOTE)
        return 0
    waiting = [i for i in found if i["state"] == "pending"]
    if waiting:
        print("Ждут вашего ответа:")
    for i in waiting:
        say(f"{i['number']:>4}  {request_title(i)}, пришёл {moment(i['created'])}", " " * 6)
    if waiting:
        say("Посмотреть и разрешить или отклонить:")
        hint("approve НОМЕР")
        hint("deny НОМЕР")
    if len(waiting) >= approvals.MAX_PENDING:
        say("Больше запросов сервер не примет, пока вы не ответите на эти. Отклонить сразу все:")
        hint("deny --all")
    allowed = [i for i in found if i["state"] == "approved"]
    if allowed:
        print("Разрешены. Если в дашборде ничего не началось, повторите:")
    for i in allowed:
        say(f"{i['number']:>4}  {request_title(i)}, до {moment(approvals.expires(i))}", " " * 6)
    return 0


def request_number(value):
    if not (value.isascii() and value.isdigit() and len(value) < 10):
        raise CtlError("нужен номер запроса из airlokctl approvals")
    return int(value)


def cmd_approve(args, as_json):
    number = request_number(plain(args, 1)[0])
    if not interactive():
        raise CtlError("разрешает человек, запустите команду в терминале")
    item = approvals.find(number)
    page([f"Запрос {number}: {request_title(item)}", "", *request_details(item)])
    print()
    app = item["fields"].get("app")
    if app and {"deploy_new", "domain", "remove", "remove_data"} & set(item["actions"]):
        confirm_name(app, "Проверьте всё, что показано выше: дашборд мог прислать это и без вас.")
    elif not yes("Это вы попросили в дашборде? Разрешить один раз?"):
        say("Ничего не изменилось, запрос по-прежнему ждёт. Отклонить его:")
        hint(f"deny {number}")
        return 1
    item = approvals.answer(item, "approved")
    reply = approvals.report("approved", item)
    again = f"повторите то же действие в дашборде до {moment(approvals.expires(item))}: оно пройдёт один раз."
    if reply.get("started") is True:
        say("Разрешили. Дальше дашборд сделает всё сам, ход виден в нём.")
    elif reply.get("message"):
        say(f"Разрешили, но сам дашборд этого не повторит: {str(reply['message'])[:300]}. Если это ещё нужно, {again}")
    else:
        say(f"Разрешили. Теперь {again}")
    if "deploy_new" in item["actions"] and strict.new_source(strict.read_policy(), item["fields"]["repo"], item["fields"]["ref"]):
        ref = item["fields"]["ref"]
        say("В следующий раз сервер спросит снова. Чтобы не спрашивал, внесите в список:")
        hint(f"repo allow {item['fields']['repo']}{f'#{ref}' if strict.valid_branch(ref) else ''}")
    return 0


def cmd_deny(args, as_json):
    if args == ["--all"]:
        say(f"Отклонили запросов: {approvals.deny_all()}.")
        return 0
    number = request_number(plain(args, 1)[0])
    item = next((i for i in approvals.items() if i["number"] == number), None)
    if not item:
        raise CtlError(f"запроса {number} нет: на него уже ответили или его срок вышел")
    approvals.answer(item, "denied")
    approvals.report("denied", item)
    say(f"Отклонили: {request_title(item)}.")
    return 0


def page(lines):
    """Длинное — по экрану за раз, но целиком: обрезанное человек разрешил бы, не увидев."""
    out = []
    for line in lines:
        # Строки с чертой уже разбиты, остальные переносим по словам.
        out += [line] if line.startswith(QUOTE) else textwrap.wrap(visible(line), page_width(), break_on_hyphens=False) or [""]
    height = max((shutil.get_terminal_size().lines or 24) - QUESTION_LINES, 5)
    for i in range(0, len(out), height):
        if i:
            ask(f"— строка {i} из {len(out)}, Enter — дальше: ")
        print("\n".join(out[i:i + height]))


def page_width():
    # Запас в одну колонку: в последней часть терминалов переносит строку сама.
    # Терминал без размера Python до 3.11 так и отдаёт — нулём.
    return max(min(WIDTH, (shutil.get_terminal_size().columns or 80) - 1), 20)


def quoted(text):
    """Чужой текст под чертой: ни одна его строка не притворится сообщением сервера. Ширину считаем в колонках: перенеси
    строку сам терминал, её продолжение встало бы без черты."""
    width = page_width() - len(QUOTE)
    for line in re.split(r"\r\n|\r|\n", text):
        part, used = "", 0
        for c in visible(line):
            if used + columns(c) > width:
                yield QUOTE + part
                part, used = "", 0
            part, used = part + c, used + columns(c)
        yield QUOTE + part


def request_details(item):
    data, kind = item["fields"], item["kind"]
    if kind == "deploy":
        return deploy_details(data)
    if kind == "db_query":
        return db_details(data)
    if kind == "ssh_keys":
        return key_details(data)
    if kind == "update":
        return update_details(data["sha"])
    if kind == "remove":
        return [f"Приложение {data['app']} исчезнет с сервера " + (
            "ВМЕСТЕ С ДАННЫМИ: база, файлы, копии и переменные удалятся без возврата." if data["with_data"] == "1"
            else "и перестанет работать. База, файлы, копии и переменные останутся.")]
    if kind == "restart":
        return [f"Приложение {data['app']} перезапустится, код и данные не изменятся."]
    if kind == "restart_part":
        return [f"Служба {data['part']} приложения {data['app']} перезапустится, остальные продолжат работать. Код и данные не изменятся."]
    if kind == "os_upgrade":
        return ["Сервер перезагрузится, приложения ненадолго станут недоступны." if data["action"] == "reboot"
                else "Поставятся обновления пакетов системы."]
    if data["login"] == "open":
        return ["На сервер снова можно будет войти по паролю, и пароль начнут подбирать боты. Без этого входят только по ключу."]
    return [f"Войти можно будет только по ключу. Останется вход пользователя {data['user']} по ключам устройств: сервер закроет пароль, "
            "только если проверит, что по ключу войти получается."]


def serves(app, domain):
    """Отдаёт ли nginx приложение на этом домене сейчас: запись о домене остаётся за приложением и после его удаления."""
    try:
        with open(f"{SITES}/airlok-{app}.conf", encoding="utf-8", errors="replace") as f:
            return any(domain in line.rstrip().rstrip(";").split()[1:] for line in f if line.split()[:1] == ["server_name"])
    except OSError:
        return False


def deploy_details(data):
    app, repo, domain = data["app"], data["repo"], data["domain"]
    policy = strict.read_policy()
    lines = [f"Код: {repo}", f"Ветка: {data['ref'] or 'не названа'}", f"Коммит: {data['sha']}", f"Папка в репозитории: {data['root_dir'] or 'корень'}"]
    bound = strict.bound_repo(app)
    if bound == "":
        lines += ["", f"Приложения {app} на сервере ещё нет, появится новое."]
    elif not strict.is_own_repo(app, repo):
        lines += ["", f"ВНИМАНИЕ. Код из {repo} получит базу, файлы и переменные приложения {app}. Сейчас его репозиторий: {bound or 'не записан'}."]
        if bound:
            lines += [f"Эти данные создал код из {bound}. Если вы его здесь не публиковали, не разрешайте: он мог оставить в базе закладку."]
        lines += [f"Если публикация удастся, {app} закрепится за {repo}" + (
            "." if strict.new_source(policy, repo, data["ref"]) else ", и следующие версии оттуда дашборд опубликует уже без вопроса.")]
    elif strict.new_source(policy, repo, data["ref"]):
        lines += ["", "Этого репозитория или ветки нет в списке разрешённых."]
    now, holder = strict.current_domain(app), strict.read_domains().get(domain, "")
    if domain != now:
        lines += ["", f"Домен: {domain or 'не назван'}. Сейчас: {now or 'своего нет'}."]
    if not domain:
        lines += ["Адрес возьмётся из airlok.yml в этом коммите, если он там записан."]
    if domain and holder not in ("", app):
        lines += [f"ВНИМАНИЕ. {domain} закреплён за приложением {holder}: его посетители попадут в {app}."]
        if serves(holder, domain):
            lines += [f"Сейчас там работает сайт {holder}: пока его не уберут с этого домена, публикация не пройдёт."]
    return lines + settings_details(app, data.get("settings", ""))


def folder_change(now, new):
    """Что станет с файлами приложения от новых настроек запуска; пусто — ничего."""
    if not now.get("data") or now["data"] == new.get("data"):
        return ""
    if new.get("data"):
        return f"Постоянная папка одна: прежние файлы приложение увидит в {new['data']}, а в {now['data']} начнёт с пустого."
    return f"В {now['data']} приложение больше не увидит своих файлов. Сами файлы останутся на сервере."


def settings_details(app, text):
    """Чем настройки запуска из дашборда отличаются от тех, что на сервере."""
    if not text or text == strict.current_settings(app):
        return []
    new = runset.parse(text)
    try:
        now = runset.load(app)
    except runset.Bad:
        now = {}
    lines = ["", f"Настройки запуска: {runset.describe(new)}.", f"Сейчас: {runset.describe(now)}."]
    lost = folder_change(now, new)
    return lines + [f"ВНИМАНИЕ. {lost}"] * bool(lost)


def db_details(data):
    lines = [f"База приложения {data['app']}. Запрос только читает, изменить он ничего не может. Ответ увидит дашборд: до {data['max_rows']} строк, "
             f"до {data['max_cell']} знаков в ячейке."]
    for i, (sql, params) in enumerate(data["statements"], 1):
        lines += ["", f"Запрос {i} из {len(data['statements'])}:", *quoted(sql)]
        for j, value in enumerate(params, 1):
            lines += [f"Значение ${j}:", *quoted(value)]
    return lines


def fingerprint(key):
    try:
        return sshkeys.fingerprint(key.split()[1])
    except ValueError:
        return ""


def key_details(data):
    """Какой доступ к серверу появится и какой пропадёт."""
    user = data["user"]
    on_server = []
    for account in sshkeys.accounts():
        with contextlib.suppress(sshkeys.Failed):
            on_server += sshkeys.inventory(sshkeys.read_keys(sshkeys.keys_path(sshkeys.sshd_conf(), account)), account.name)
    # Чужой authorized_keys пишет его хозяин: запись, которая ключом только притворяется, разбор не роняет.
    on_server = [k for k in on_server if fingerprint(k["key"])]
    here = {k["key"] for k in on_server if k["user"] == user}
    lines = [f"По этим ключам можно будет войти на сервер под именем {user}" + (", то есть с полными правами:" if user == "root" else ":")]
    lines += [f"  {sshkeys.fingerprint(blob)} · {'уже есть' if f'{type_} {blob}' in here else 'НОВЫЙ'}" for _, type_, blob in data["keys"]] or ["  нет ни одного"]
    wanted = {f"{type_} {blob}" for _, type_, blob in data["keys"]}
    gone = [(k["user"], fingerprint(k["key"])) for k in on_server if k["device"] and (k["user"] != user or k["key"] not in wanted)]
    gone += [tuple(pair) for pair in data["remove"] if tuple(pair) not in gone]
    if gone:
        lines += ["", "Эти ключи сервер уберёт:", *(f"  {name}: {mark}" for name, mark in gone)]
    return [*lines, "", "Отпечаток ключа на своём компьютере покажет ssh-keygen -lf ~/.ssh/id_ed25519.pub: сверьте с новым."]


def update_details(sha):
    """Подпись и список изменений той версии, которую назвал дашборд."""
    clone = os.path.dirname(RECIPES)
    git = ("git", "-C", clone)
    if quiet(*git, "fetch", "-q", "origin", "main", timeout=60)[0]:
        raise CtlError("не удалось получить список изменений из GitHub, повторите позже")
    if quiet(*git, "merge-base", "--is-ancestor", sha, "FETCH_HEAD")[0]:
        raise CtlError(f"версии {sha[:12]} нет в ветке main агента, сервер её не поставит. Отклоните запрос")
    if quiet(*git, "merge-base", "--is-ancestor", sha, "HEAD")[0] == 0:
        return [f"Версия {sha[:12]} уже стоит или старше нынешней: ничего не изменится."]
    if lib(f'has_signers "{SIGNERS_CONF}"')[0]:
        signature = "ключи Airlok на сервере не заданы, подпись не проверяется"
    else:
        signed = lib(f'signed_commit "{clone}" {sha}')[0] == 0
        signature = "подписана ключом Airlok" if signed else "НЕ подписана ключом Airlok, сервер её не поставит"
    return [f"Версия: {sha}", f"Подпись: {signature}", "", "Что изменится:", *quoted(quiet(*git, "log", "--format=%h %s", f"HEAD..{sha}")[1]),
            "", *quoted(quiet(*git, "diff", "--stat=56", "HEAD", sha)[1]), "", "Посмотреть сам код:", f"{QUOTE}git -C {clone} diff HEAD {sha[:12]}"]


def cmd_repo(args, as_json):
    action = args[0] if args else "list"
    if action == "list":
        plain(args, 0, 1)
        return show_repos(as_json)
    if action in ("allow", "deny"):
        rule = plain(args, 2)[1]
        before = strict.read_policy().repos
        change = strict.add_rule if action == "allow" else strict.remove_rule
        policy = strict.update_policy(lambda p: p._replace(repos=change(p.repos, rule)))
        if set(before) == set(policy.repos):
            say("Так уже и было, ничего не изменилось.")
        else:
            say("Готово. Дашборду можно публиковать:" if policy.repos else "Готово: список пуст, дашборд ничего не опубликует.")
            show_rules(policy.repos)
        if not policy.strict:
            say("Сейчас обычный режим, в нём список не действует. Включить строгий:")
            hint("policy enable confirm")
        return 0
    if action == "bind":
        return bind_repo(*plain(args, 3)[1:])
    raise CtlError(f"нет такой команды: repo {action}. Все команды: airlokctl help")


def show_rules(rules):
    for rule in rules:
        repo, _, branch = rule.partition("#")
        say(f"  {repo} · {f'ветка {branch}' if branch else 'любая ветка'}", "    ")


def show_repos(as_json):
    name, policy = mode()
    if policy is None:
        raise CtlError("список не прочитать: режим записан непонятно. Что делать: airlokctl policy")
    found = apps()
    if as_json:
        emit({"mode": name, "allowed": list(policy.repos), "apps": {a.name: a.repo or None for a in found}})
        return 0
    if name == "normal":
        say("Обычный режим: дашборд публикует любой репозиторий, список ниже заработает в строгом.")
    print("Разрешены дашборду:")
    show_rules(policy.repos)
    if not policy.repos:
        print("  пока ничего")
    if found:
        print("\nОткуда приложения:")
    for a in found:
        say(f"  {a.name}: {a.repo or 'не записано'}", "    ")
    if any(not a.repo for a in found):
        say("«Не записано» — запись появится при следующей публикации. Если сервер в ней откажет, назовите репозиторий сами:")
        hint("repo bind ИМЯ владелец/имя")
    return 0


@contextlib.contextmanager
def deploy_lock(app):
    """Тот же замок, что у app-deploy.sh: публикация в конце записала бы свой репозиторий поверх выбранного."""
    fd = os.open(os.path.join(LOCK_DIR, f"airlok-deploy-{app}.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        # Замок, открытый на чтение всем, мог бы держать любой пользователь сервера.
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise CtlError(f"{app} сейчас публикуется, копируется или восстанавливается: повторите после этого") from None
    finally:
        os.close(fd)


def bind_repo(app, repo):
    shared_dir(app)
    repo = strict.normalize(repo)
    now = strict.bound_repo(app)
    if now == repo:
        say(f"{app} уже закреплено за {repo}.")
        return 0
    warning = f"Код из {repo} получит базу, файлы и переменные приложения {app}. Сейчас его репозиторий: {now or 'не записан'}."
    if now:
        warning += (f" Эти данные создал код из {now}. Если вы его здесь не публиковали, не продолжайте: он мог оставить в базе "
                    f"закладку. Удалите приложение вместе с данными (airlokctl remove {app} --with-data) и опубликуйте заново.")
    confirm_name(app, warning)
    with deploy_lock(app):
        strict.bind(app, repo)
    say(f"Готово: {app} закреплено за {repo}.")
    name, policy = mode()
    if name == "strict" and strict.allowed_branches(policy.repos, repo) is None:
        say("Публиковать его дашборду ещё нельзя, разрешите:")
        hint(f"repo allow {repo}")
    return 0


def cmd_domain(args, as_json):
    action = args[0] if args else "list"
    if action == "bind":
        return bind_domain(*plain(args, 3)[1:])
    if action != "list":
        raise CtlError(f"нет такой команды: domain {action}. Все команды: airlokctl help")
    plain(args, 0, 1)
    found = strict.read_domains()
    if as_json:
        emit(found)
        return 0
    if not found:
        say("Записей пока нет: домен закрепляется за приложением при публикации.")
        return 0
    say("В строгом режиме эти домены дашборд не отдаст приложению из другого репозитория:")
    for domain, app in sorted(found.items()):
        say(f"  {domain}: {app}", "    ")
    return 0


def ascii_domain(domain):
    """Домен так, как его пишет nginx: кириллица — в punycode."""
    try:
        domain = domain.strip().rstrip(".").lower().encode("idna").decode()
    except UnicodeError:
        domain = ""
    if not strict.DOMAIN.fullmatch(domain):
        raise CtlError("некорректный домен, нужен вид shop.example.ru")
    return domain


def bind_domain(app, domain):
    shared_dir(app, claimed=True)
    domain = ascii_domain(domain)
    now = strict.read_domains().get(domain)
    if now == app:
        say(f"{domain} уже закреплён за {app}.")
        return 0
    repo = strict.saved_repo(app)
    # Имя приложения мог занять взломанный дашборд, поэтому человек видит, чей код получит посетителей.
    confirm_name(app, f"Посетители {domain} попадут в приложение {app}. Репозиторий этого приложения: {repo or 'не записан'}. Если вы его здесь "
                      f"не публиковали, не продолжайте. Сейчас домен {f'закреплён за {now}' if now else 'ни за кем не закреплён'}.")
    with deploy_lock(app):
        if strict.saved_repo(app) != repo:
            raise CtlError(f"пока вы отвечали, репозиторий {app} сменился: проверьте его и повторите")
        strict.give_domain(app, domain)
    say(f"Готово: {domain} закреплён за {app}. Чтобы сайт открылся по нему, сначала уберите домен у прежнего приложения, если он там "
        f"ещё указан, затем укажите у {app} и опубликуйте.")
    return 0


def env_entries(text):
    """Записи env-файла по порядку: имя (None — не переменная) и строки. Значение в кавычках бывает на нескольких строках."""
    lines = re.findall(r"[^\n]*\n|[^\n]+", text)
    found, i = [], 0
    while i < len(lines):
        entry, first = lines[i], i + 1
        i += 1
        match = ENV_LINE.match(entry)
        if match and match[2][:1] in ("'", '"'):
            quote = match[2][0]
            closed = re.compile(rf"{quote}(?:\\.|[^\\{quote}])*{quote}", re.S)
            value = match[2]
            while not closed.match(value):
                if i == len(lines):
                    raise CtlError(f"строка {first}: кавычка не закрыта, поправьте файл сами")
                entry, value = entry + lines[i], value + lines[i]
                i += 1
        found.append((match[1] if match else None, entry))
    return found


def read_env(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with open(fd, encoding="utf-8", newline="") as f:
            return env_entries(f.read())
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as e:
        raise CtlError(f"{path} не прочитать: {getattr(e, 'strerror', None) or 'это не текст в UTF-8'}") from e
    except CtlError as e:
        raise CtlError(f"{path}, {e}") from None


def write_env(path, name, value):
    """Меняет одну переменную, остальное в файле не трогает; None — убирает. Возвращает, была ли она."""
    with strict.locked(path):
        entries = read_env(path)
        kept = [entry for n, entry in entries if n != name]
        if value is not None:
            if kept and not kept[-1].endswith("\n"):
                kept.append("\n")
            # В конец: из двух одинаковых имён Docker Compose берёт последнее.
            kept.append(envkey.dotenv_line(name, value) + "\n")
        strict.write_atomic(path, "".join(kept), 0o600)
    return len(entries) != len([n for n, _ in entries if n != name])


def env_names(path):
    return list(dict.fromkeys(name for name, _ in read_env(path) if name))


def cmd_env(args, as_json):
    action, app, *name = plain(args, 2, 3)
    shared = shared_dir(app)
    user, panel = os.path.join(shared, "user.env"), os.path.join(shared, "panel.env")
    if action == "list" and not name:
        return show_env(app, env_names(user), env_names(panel), as_json)
    if action not in ("set", "unset") or not name:
        raise CtlError("нужно env list ИМЯ, env set ИМЯ ПЕРЕМЕННАЯ или env unset ИМЯ ПЕРЕМЕННАЯ")
    name = name[0]
    # Приложению из compose служебные имена не нужны: DATABASE_URL и остальные ему задаёт человек.
    own = published(app) and not os.path.exists(os.path.join(shared, "parts.json"))
    if not (envkey.valid_name(name) if own else envkey.NAME.fullmatch(name)):
        raise CtlError(f"{name[:64]}: такое имя нельзя. Имя — латиница, цифры и «_»; DATABASE_URL, PORT и другие служебные задаёт сам Airlok")
    if action == "unset":
        if not write_env(user, name, None):
            raise CtlError(f"переменной {name} среди заданных на сервере нет" + (", она задана в дашборде" if name in env_names(panel) else ""))
        say(f"Готово: {name} у {app} убрана.")
        return offer_restart(app, name)
    say(f"{app}, репозиторий {strict.bound_repo(app) or 'не записан'}.")
    value = read_value(name)
    # Пустым значением отвечают на необязательные переменные из compose: без ответа публикация его ждёт.
    if not value and not (interactive() and yes(f"Значение пустое. Так и записать: {name} без значения?")):
        raise CtlError("значение пустое, ничего не изменилось")
    write_env(user, name, value)
    say(f"Готово: {name} у {app} задана, символов: {len(value)}.")
    if name in env_names(panel):
        if strict.is_strict():
            # Файл остался от обычного режима, теперь его никто не меняет, а Docker Compose ставит его выше user.env.
            write_env(panel, name, None)
            say("Прежнее значение из дашборда убрано.")
        else:
            say("Внимание: эта же переменная задана в дашборде, и работает значение оттуда. Уберите её там.")
    return offer_restart(app, name)


def cmd_settings(args, as_json):
    """Порт, постоянная папка и служба-сайт, если в проект не положить airlok.yml. Подействуют при публикации."""
    rest, given = [], {}
    args = iter(args)
    for arg in args:
        if arg[:2] == "--" and arg[2:] in runset.KEYS:
            given[arg[2:]] = next(args, None)
            if given[arg[2:]] is None:
                raise CtlError(f"после {arg} нужно значение")
        else:
            rest.append(arg)
    app = plain(rest, 1)[0]
    if as_json and given:
        raise CtlError("с --json работают только команды, которые показывают")
    # Настройки нужны и до первой удачной публикации: без них чужой проект может и не запуститься.
    shared_dir(app, claimed=True)
    if not given:
        return show_settings(app, as_json)
    if "port" in given:
        if not re.fullmatch(r"[0-9]{0,5}", given["port"]):
            raise CtlError("порт: нужно число от 1 до 65535")
        given["port"] = int(given["port"] or 0)
    if given.get("service") and os.path.islink(os.path.join(strict.APPS_ROOT, app, "current")) and not os.path.exists(strict.shared_file(app, "parts.json")):
        raise CtlError(f"{app} работает без compose, и служба у него одна: выбирать сайт не из чего. С этой настройкой публикация не прошла бы. "
                       "Чтобы запустить compose целиком, создайте новое приложение под другим именем")
    try:
        now = runset.load(app)
    except runset.Bad:
        now = {}
    try:
        new = runset.clean({**now, **given})
        lost = folder_change(now, new)
        if lost and interactive() and not yes(f"{lost} Продолжить?"):
            raise CtlError("ничего не изменилось")
        runset.save(app, new)
    except runset.Bad as e:
        raise CtlError(str(e)) from e
    say(f"Готово. Настройки запуска {app}: {runset.describe(new)}.")
    say("Подействуют при следующей публикации. Если настройки запуска заданы и в дашборде, публикация оттуда заменит эти целиком.")
    return 0


def show_settings(app, as_json):
    try:
        chosen = runset.load(app)
    except runset.Bad as e:
        raise CtlError(str(e)) from e
    running = runset.read_json(strict.shared_file(app, "run.json")) or {}
    if as_json:
        emit({"app": app, "settings": chosen, "running": running})
        return 0
    say(f"Заданы: {runset.describe(chosen)}.")
    if not running:
        say("С какими настройками приложение работает, сервер узнает при следующей публикации.")
        return 0
    say(f"Работает: {runset.describe(running)}." if any(running.get(key) for key in runset.KEYS) else "Работает: без порта и постоянной папки.")
    folder = chosen.get("data") or running.get("data")
    if running.get("volumes"):
        left = f"Внимание: в копии не попадает {', '.join(map(str, running['volumes']))}."
        if folder:
            say(f"{left} Постоянная папка одна, сейчас это {folder}. Если сменить её, прежние файлы окажутся на новом месте, а в {folder} приложение начнёт с пустого.")
        else:
            say(f"{left} Одну такую папку можно сделать постоянной:")
            hint(f"settings {app} --data {running['volumes'][0]}")
    if running.get("stuck"):
        say(f"Внимание: данные из {', '.join(map(str, running['stuck']))} не попадают в копии, и постоянной папкой это место не сделать: оно общее или системное. "
            "Если приложение умеет хранить данные в другом месте, укажите ему отдельную папку, например /app/data.")
    if running.get("services"):
        say(f"Службы: {', '.join(str(service.get('name')) for service in running['services'])}.")
    return 0


def show_env(app, user, panel, as_json):
    if as_json:
        emit({"app": app, "server": user, "dashboard": panel})
        return 0
    for title, names in (("Заданы на сервере", user), ("Из дашборда", panel)):
        print(f"{title}:")
        for name in names:
            say(f"  {name}")
        if not names:
            print("  нет")
    say("Значения не показываются.")
    return 0


def offer_restart(app, name):
    if name.startswith(envkey.BUILD_PREFIXES):
        say("Эта переменная встраивается в код при сборке: опубликуйте приложение заново.")
        return 0
    if not published(app):
        say("Подействует при публикации.")
        return 0
    say("Если в airlok.yml у неё build: true, перезапуска мало: опубликуйте приложение заново.")
    if interactive() and yes(f"Подействует после перезапуска. Перезапустить {app} сейчас?"):
        return cmd_restart([app], False)
    if not interactive():
        say("Подействует после перезапуска:")
        hint(f"restart {app}")
    return 0


def pop_lines(args, default):
    """Число строк из --lines и остальные аргументы."""
    if "--lines" not in args:
        return default, args
    i = args.index("--lines")
    value = args[i + 1] if i + 1 < len(args) else ""
    if not re.fullmatch(r"[1-9][0-9]{0,4}", value):
        raise CtlError("после --lines нужно число строк")
    return int(value), args[:i] + args[i + 2:]


def cmd_logs(args, as_json):
    if "--share" in args or "--hide" in args:
        return share_logs(args, as_json)
    lines, args = pop_lines(args, 100)
    follow = "--follow" in args
    app = need_app(plain([a for a in args if a != "--follow"], 1)[0])
    if not published(app):
        raise CtlError(f"{app} сейчас не опубликовано, логов нет")
    # У приложения из compose служб несколько: показываем все, с именем службы в начале строки.
    one = not os.path.exists(strict.shared_file(app, "parts.json"))
    command = compose(app, "logs", "--no-color", *(["--no-log-prefix"] if one else []), "--tail", str(lines), *(["--follow"] if follow else []),
                      *(["app"] if one else []))
    if not as_json:
        return run(*command)
    if follow:
        raise CtlError("--follow и --json вместе не работают")
    code, text = quiet(*command, timeout=60)
    emit({"app": app, "lines": [clean(line) for line in text.split("\n")]})
    return code


def share_logs(args, as_json):
    flag = "--share" if "--share" in args else "--hide"
    app = need_app(plain([a for a in args if a != flag], 1)[0])
    if as_json:
        raise CtlError("с --json работают только команды, которые показывают")
    if flag == "--hide":
        approvals.close_logs(app)
        say(f"Передача новых строк {app} остановлена. Собранные строки хранятся до 7 дней.")
        return 0
    say("В Airlok могут уйти до 200 последних строк каждого контейнера и новый вывод за час. "
        "Срок хранения до 7 дней, до 20 000 строк на приложение. Маскирование скрывает не все секреты. "
        "Короткие значения и личные данные могут остаться видны.")
    if interactive() and not yes("Разрешить передачу логов?"):
        return 0
    until = approvals.open_logs(app)
    say(f"На сервере разрешена передача логов {app} до {moment(until)}. "
        "Приём не подтверждён. Проверьте в настройках приложения «Собирать логи в Airlok». Остановить раньше:")
    hint(f"logs {app} --hide")
    return 0


def cmd_restart(args, as_json):
    return run(recipe("app-restart.sh"), need_app(plain(args, 1)[0]))


def cmd_remove(args, as_json):
    with_data = "--with-data" in args
    app = need_app(plain([a for a in args if a != "--with-data"], 1)[0])
    confirm_name(app, f"Приложение {app} будет убрано с сервера " + (
        "ВМЕСТЕ С ДАННЫМИ: база, файлы, копии и переменные удалятся без возврата." if with_data
        else "и перестанет работать. База, файлы, копии и переменные останутся."))
    return run(recipe("app-remove.sh"), app, *(["--with-data"] if with_data else []))


def cmd_backup(args, as_json):
    action = args[0] if args else "list"
    if action == "now":
        return make_backup(need_app(plain(args, 2)[1]))
    if action in ("restore", "undo"):
        return bring_back(action, *plain(args, 2, 3 if action == "restore" else 2)[1:])
    if action != "list":
        raise CtlError(f"нет такой команды: backup {action}. Все команды: airlokctl help")
    plain(args, 0, 1)
    found = {a.name: backups(a.name) for a in apps()}
    if as_json:
        emit({app: [{"file": name, "size": size, "at": when} for when, name, size in files] for app, files in found.items()})
        return 0
    if not any(found.values()):
        say("Копий на сервере нет. Они появляются у приложений с базой или папкой /data: раз в сутки и перед каждой публикацией.")
    for app, files in found.items():
        if files:
            print(f"{app}:")
        for when, name, size in [] if from_compose(app) else files:
            say(f"  {moment(when)}  {'база' if name.endswith('.sql.gz') else '/data'}, {file_size(size)}"
                f"{', перед публикацией' if name.startswith(BEFORE_DEPLOY) else ''}")
        for copy, when, sizes in whole_copies(files) if from_compose(app) else []:
            what = ", ".join(f"{title} {file_size(sizes[part])}" for part, title in (("db", "базы"), ("data", "остальные данные")) if part in sizes)
            say(f"  {copy}")
            say(f"    {moment(when)}, {what}", "    ")
    if any(found.values()):
        say("Файлы лежат в /srv/apps/ИМЯ/shared/backups на этом же сервере, снятые перед публикацией — там же в before-deploy: пропадёт сервер — пропадут и копии.")
    return 0


def from_compose(app):
    return os.path.exists(strict.shared_file(app, "parts.json"))


def whole_copies(files):
    """[(имя копии, время, {часть: размер})] — у приложения из compose копия это два архива с одного момента."""
    found = {}
    for when, name, size in files:
        copy, _, part = name.removesuffix(".tar.gz").rpartition(".")
        if name.endswith((".db.tar.gz", ".data.tar.gz")):
            found.setdefault(copy, (when, {}))[1][part] = size
    return [(copy, when, sizes) for copy, (when, sizes) in found.items()]


def bring_back(action, app, copy=None):
    need_app(app)
    if not from_compose(app):
        raise CtlError("пока так можно вернуть только данные приложений, запущенных из compose. Копию базы другого приложения восстанавливает дашборд")
    before = put_aside(app)
    if action == "undo":
        if before is None:
            raise CtlError("возвращать нечего: данные этого приложения из копии не восстанавливали, или прошло больше суток")
        when = moment(before["at"])
        confirm_name(app, f"Прежние данные {app} уже возвращены {when}. Эта команда снова поставит данные из копии, а нынешние останутся рядом ещё на сутки." if before["undone"]
                     else f"Вернутся данные, которые были у {app} до восстановления ({when}). Записанное после него с сайта пропадёт, но сутки полежит рядом: та же команда "
                          "поставит его снова.")
        return run(recipe("app-data.sh"), "undo", app)
    copies = whole_copies(backups(app))
    chosen = next((c for c in copies if copy in (None, c[0])), None)
    if chosen is None:
        raise CtlError(f"копии {copy} у {app} нет. Какие есть: airlokctl backup" if copy else f"копий {app} на сервере нет")
    confirm_name(app, f"Данные {app} заменятся копией от {moment(chosen[1])}{'' if len(chosen[2]) == 2 else ', в ней только ' + ('базы' if 'db' in chosen[2] else 'остальные данные')}. "
                      f"На время замены приложение остановится. " + (
                          f"Рядом останутся данные, которые были до прошлого восстановления ({moment(before['at'])}), а записанное после него пропадёт. Нужно оно — сначала "
                          f"снимите копию: airlokctl backup now {app}" if before and not before["undone"]
                          else f"Нынешние данные останутся на сервере ещё сутки, вернуть их: airlokctl backup undo {app}"))
    return run(recipe("app-data.sh"), "restore-local", app, chosen[0])


def put_aside(app):
    """Прежние данные, которые после восстановления лежат рядом с нынешними (undo.json); None — их нет."""
    path = strict.shared_file(app, "undo.json")
    try:
        with open(path, encoding="utf-8") as f:
            found = json.load(f)
        return {"at": float(found["at"]), "undone": bool(found["undone"])} if time.time() - os.stat(path).st_mtime < UNDO_KEEP else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def has_volumes(app):
    try:
        with open(strict.shared_file(app, "parts.json"), encoding="utf-8") as f:
            return bool(json.load(f)["volumes"])
    except (OSError, ValueError, KeyError, TypeError):
        return True


def partial(app):
    """Последняя копия вышла неполной: её состав сервер пишет для дашборда."""
    code, folder = lib('echo "$COPIES_DIR"')
    try:
        with open(os.path.join(folder, app), encoding="utf-8") as f:
            rows = [json.loads(line) for line in f.read().splitlines()[1:]]
        return any(row["status"] not in ("done", "absent") or row.get("missed") for row in rows)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def make_backup(app):
    if from_compose(app) and not published(app):
        raise CtlError(f"приложение {app} убрано, но данные его служб целы: они в томах Docker {app}_… Опубликуйте его снова, и копия снимется")
    if from_compose(app) and not has_volumes(app):
        raise CtlError(f"у {app} нечего копировать: у его служб нет томов")
    if not published(app) or not os.path.exists(BACKUP):
        raise CtlError(f"у {app} нечего копировать: нет ни базы, ни папки /data")
    before = {name for _, name, _ in backups(app)}
    print("Делаем копию…", flush=True)
    code = run(BACKUP, app)
    if code:
        raise CtlError("копия не удалась, причина выше")
    fresh = [name for _, name, _ in backups(app) if name not in before]
    if not fresh:
        raise CtlError(f"у {app} нечего копировать: нет ни базы, ни папки /data")
    say("Копия неполная, чего в ней нет — выше:" if partial(app) else "Готово:")
    for name in sorted(fresh):
        print(f"  {clean(strict.shared_file(app, 'backups'))}/{clean(name)}")
    say("Хранятся до 7 ночных копий, 7 сделанных руками и 3 перед публикацией, а вместе они занимают не больше четверти диска. Две последние остаются всегда."
        if from_compose(app) else "Хранятся 7 ночных копий, 7 сделанных руками и 3 перед публикацией, более старые удаляются.")
    return 0


def cmd_update(args, as_json):
    action = args[0] if args else "show"
    if action == "agent":
        commit = plain(args, 1, 2)[1:]
        if commit and not re.fullmatch(r"[0-9a-f]{7,40}", commit[0]):
            raise CtlError("коммит — от 7 до 40 знаков: цифры и буквы a–f")
        return run(recipe("update.sh"), *(["--to", *commit] if commit else []))
    if action == "system":
        plain(args, 1)
        return upgrade_system()
    if action != "show":
        raise CtlError(f"нет такой команды: update {action}. Все команды: airlokctl help")
    plain(args, 0, 1)
    version, updates = lib("agent_version")[1], system_updates()
    if as_json:
        emit({"agent_version": version, "os_updates": updates and updates[0], "reboot_required": updates and updates[1]})
        return 0
    say(f"Агент: {version}.")
    say("Посмотреть новую версию (строгий режим сам её не ставит):" if strict.is_strict() else "Поставить последнюю версию:")
    hint("update agent")
    say(f"Обновления системы: {'не посчитать' if updates is None else updates[0]}.")
    if updates and updates[0]:
        hint("update system")
    if updates and updates[1]:
        explain("Системе нужна перезагрузка: sudo reboot")
    return 0


def upgrade_system():
    """Своей службой, как у агента: оборванная связь по SSH не должна оборвать apt посреди установки пакетов."""
    if quiet("systemctl", "is-active", "--quiet", OS_UNIT)[0] == 0:
        raise CtlError("обновления уже ставятся")
    quiet("systemctl", "reset-failed", OS_UNIT)
    with open(OS_LOG, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
    say(f"Ставим обновления, это несколько минут. Окно можно закрыть: установка продолжится, журнал — {OS_LOG}.")
    code = run("systemd-run", "--quiet", "--wait", "--collect", f"--unit={OS_UNIT}", "--property=Nice=10",
               f"--property=StandardOutput=append:{OS_LOG}", f"--property=StandardError=append:{OS_LOG}", recipe("os-upgrade.sh"), "upgrade")
    with open(OS_LOG, encoding="utf-8", errors="replace") as f:
        for line in f.read().splitlines()[-5:]:
            print(clean(line))
    return code


def panel_state():
    """Что панель говорит о себе; None — её на сервере нет."""
    if not os.path.exists(PANEL):
        return None
    code, out = quiet(PANEL, "status", "--json")
    try:
        found = json.loads(out) if code == 0 else None
    except ValueError:
        found = None
    return {"version": 0, "running": False, "url": "", "paused": "", "next": 0, "unsafe": False, **(found if isinstance(found, dict) else {})}


def cmd_panel(args, as_json):
    action = args[0] if args else "show"
    if action not in ("show", *CHANGES["panel"]):
        raise CtlError(f"нет такой команды: panel {action}. Все команды: airlokctl help")
    plain(args, *{"show": (0, 1), "open": (1, 2)}.get(action, (1,)))
    if action == "install":
        return install_panel()
    state = panel_state()
    if action == "show":
        return show_panel(state, as_json)
    if state is None:
        raise CtlError("панели на сервере нет. Поставить: sudo airlokctl panel install")
    if action == "remove":
        if not interactive():
            raise CtlError("это нужно подтвердить, запустите команду в терминале")
        if not yes("Убрать панель? Сайты и приложения останутся, а пароль и ключи доступа к ней сотрутся."):
            say("Ничего не изменилось.")
            return 0
        return run(PANEL, "uninstall")
    return run(PANEL, action, *(["--domain", args[1]] if args[1:] else []))


def show_panel(state, as_json):
    if as_json:
        emit({"installed": state is not None, **(state or {})})
        return 0
    if state is None:
        say("Панели на сервере нет. С ней всем сервером управляют из браузера: приложениями, защитой, обновлениями, портами и заданиями. "
            "Дашборд для неё не нужен.")
        hint("panel install")
        return 0
    say(f"Панель: {('версия %s' % state['version']) if state['version'] else 'сборка без номера'}, {'работает' if state['running'] else 'не работает'}.")
    if not state["running"]:
        say("Поставить последнюю версию и запустить заново:")
        hint("panel install")
        say("Почему не работает:")
        print("  sudo journalctl -u airlok-panel-core -u airlok-panel -n 30")
        return 0
    if state["paused"]:
        say(f"Вход по адресу https://{state['paused']} закрыт: в этой версии нашли уязвимость. Обновите панель, и он откроется снова:")
        hint("panel update")
    elif state["next"]:
        say(f"Вышла версия {state['next']}:")
        hint("panel update")
    if state["url"]:
        say(f"Открыта по адресу {state['url']}. Ссылка для входа:")
        hint("panel link")
    elif not state["paused"]:
        say("Открывается только через SSH. Как — покажет команда:")
        hint("panel link")
        say("Открыть вход по адресу:")
        hint("panel open")
    return 0


def install_panel():
    code = run(recipe("panel.sh"))
    state = panel_state()
    if code or state is None:
        return code or 1
    if state["url"]:
        return run(PANEL, "link")
    if not interactive():
        return show_panel(state, False)
    print("\nКак вы будете её открывать?")
    choice = choose(["По готовому адресу, с сертификатом", "По своему домену", "Только через SSH"], "Решу потом")
    if choice == 1:
        return do("panel", "open")
    if choice == 2:
        return do("panel", "open", ask("Домен: "))
    if choice == 3:
        return do("panel", "link")
    return 0


def audit_lines(count):
    lines = []
    for path in (AUDIT_LOG, f"{AUDIT_LOG}.1"):
        if len(lines) < count:
            with contextlib.suppress(FileNotFoundError), open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                lines = f.read().split("\n")[:-1] + lines
    return lines[-count:]


def parse_audit(line):
    """Время, решение, вид и подробности (audit в agent.sh)."""
    when, decision, _, kind, details = [*line.split(" ", 4), "", "", "", "", ""][:5]
    try:
        at = datetime.datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
        moment(at)
    except (ValueError, OverflowError, OSError):
        return None, "", "", line
    return at, decision, kind, details


def cmd_log(args, as_json):
    count, args = pop_lines(args, 20)
    plain(args, 0)
    found = [parse_audit(line) for line in audit_lines(count)]
    if as_json:
        emit([{"at": at, "decision": decision, "kind": kind, "details": clean(details)} for at, decision, kind, details in found])
        return 0
    if not found:
        say("Дашборд ещё не присылал команд.")
    for at, decision, kind, details in found:
        if at is not None:
            say(f"{moment(at)}  {DECISIONS.get(decision, decision)}: {kind}", "  ")
        if details:
            say(f"  {details}", "  ")
    return 0


def checks():
    """Проверки сервера: всё ли в порядке, что проверяли и что делать, если нет."""
    name, _ = mode()
    yield name != "unclear", "режим агента записан понятно", "airlokctl policy"
    link = dashboard_link()
    if link != "none":
        yield quiet("systemctl", "is-active", "--quiet", "airlok-agent")[0] == 0, "служба агента работает", "systemctl restart airlok-agent"
        yield link == "ok", "дашборд отвечает этому серверу", "journalctl -u airlok-agent -n 20"
        yield (quiet("systemctl", "is-active", "--quiet", "airlok-healthcheck.timer")[0] == 0, "сайты проверяются раз в минуту",
               f"{recipe('notify.sh')} install-healthcheck")
    yield quiet("docker", "info")[0] == 0, "Docker работает", "systemctl status docker"
    yield quiet("systemctl", "is-active", "--quiet", "nginx")[0] == 0, "nginx работает", "systemctl status nginx"
    yield quiet("nginx", "-t", "-q")[0] == 0, "настройки nginx без ошибок", "nginx -t"
    yield disk_percent() < 90, "на диске есть место", "docker system df"
    yield lib(f'has_signers "{SIGNERS_CONF}"')[0] == 0, "подпись новых версий проверяется", "airlokctl update agent"
    updates = system_updates()
    yield not (updates and updates[1]), "перезагрузка не нужна", "reboot"
    if panel := panel_state():
        yield panel["running"], "панель в браузере работает", "airlokctl panel install"
        yield not panel["unsafe"], "в панели нет известных уязвимостей", "airlokctl panel update"
    for a in apps():
        if a.state == "unknown":
            yield False, f"{a.name}: есть свежая проверка сайта", f"{recipe('notify.sh')} install-healthcheck"
        elif a.state != "absent":
            yield a.state == "up", f"{a.name} отвечает", f"airlokctl logs {a.name}"
        if (has_volumes(a.name) if from_compose(a.name) else os.path.exists(strict.shared_file(a.name, "db.env"))) and a.state != "absent":
            yield a.backup is not None and time.time() - a.backup < BACKUP_FRESH, f"{a.name}: копия {'данных' if from_compose(a.name) else 'базы'} свежая", f"airlokctl backup now {a.name}"
        if name == "strict":
            yield bool(a.repo), f"{a.name}: репозиторий записан", f"airlokctl repo bind {a.name} владелец/имя"
        loose = [path for path in glob.glob(strict.shared_file(a.name, "*.env")) if os.lstat(path).st_mode & 0o077]
        yield not loose, f"{a.name}: переменные читает только root", f"chmod 600 {' '.join(loose)}"


def cmd_doctor(args, as_json):
    plain(args, 0)
    if as_json:
        found = [{"ok": ok, "check": title, "fix": None if ok else f"sudo {fix}"} for ok, title, fix in checks()]
        emit(found)
        return 0 if all(c["ok"] for c in found) else 1
    failed = 0
    for ok, title, fix in checks():
        say(f"  {'✓' if ok else '✗'} {title}{'' if ok else ' — нет'}", "    ")
        if not ok:
            failed += 1
            print(f"    sudo {clean(fix)}")
    say(f"Не в порядке: {failed}. Под каждой строкой — с чего начать." if failed else "Всё в порядке.")
    return 1 if failed else 0


COMMANDS = {"status": cmd_status, "policy": cmd_policy, "approvals": cmd_approvals, "approve": cmd_approve, "deny": cmd_deny,
            "repo": cmd_repo, "domain": cmd_domain, "env": cmd_env, "settings": cmd_settings, "logs": cmd_logs,
            "restart": cmd_restart, "remove": cmd_remove, "backup": cmd_backup, "update": cmd_update, "panel": cmd_panel, "log": cmd_log,
            "doctor": cmd_doctor}
# Команды, которые меняют сервер: ответа в JSON у них нет.
CHANGES = {"policy": ("enable", "disable", "set"), "repo": ("allow", "deny", "bind"), "domain": ("bind",), "env": ("set", "unset"), "backup": ("now", "restore", "undo"),
           "update": ("agent", "system"), "panel": ("install", "open", "close", "link", "update", "remove"), "restart": (), "remove": (),
           "approve": (), "deny": ()}


def call(argv):
    args = [a for a in argv if a != "--json"]
    if args[:1] in ([], ["help"], ["--help"], ["-h"]):
        print(__doc__.strip())
        return 0
    name, *rest = args
    if name not in COMMANDS:
        raise CtlError(f"нет такой команды: {name[:40]}. Все команды: airlokctl help")
    as_json = "--json" in argv
    if as_json and (CHANGES.get(name) == () or rest[:1] and rest[0] in CHANGES.get(name, ())):
        raise CtlError("с --json работают только команды, которые показывают")
    if os.geteuid() != 0:
        raise CtlError("запустите через sudo")
    return COMMANDS[name](rest, as_json)


def attempt(argv):
    """Команда с ошибкой, понятной человеку, вместо трассировки."""
    try:
        return call(argv)
    except (CtlError, approvals.Refused, strict.PolicyError, envkey.EnvError) as e:
        explain(f"Ошибка: {e}", file=sys.stderr)
    except OSError as e:
        if isinstance(e, BrokenPipeError):
            raise
        say(f"Ошибка: {e.filename or 'система'}: {e.strerror}", file=sys.stderr)
    return 1


def do(*args):
    """Пункт меню — это команда. Показываем её, чтобы в другой раз набрать сразу."""
    print()
    print(f"$ sudo airlokctl {clean(' '.join(args))}")
    return attempt(list(args))


def pause():
    print()
    ask("Enter — дальше: ")


def choose(options, back="Назад"):
    """Номер пункта с единицы; 0 — назад."""
    print()
    for i, title in enumerate(options, 1):
        print(f"{i:>3}  {title}")
    print(f"  0  {back}")
    while True:
        answer = ask("Номер: ")
        if answer.isascii() and answer.isdigit() and int(answer) <= len(options):
            return int(answer)
        say("Нет такого пункта.")


def pick_app():
    names = [a.name for a in apps()]
    if not names:
        say("Приложений на сервере ещё нет.")
        return ""
    print("\nКакое приложение?")
    choice = choose(names)
    return names[choice - 1] if choice else ""


def apps_screen():
    do("status")
    if not (app := pick_app()):
        return
    title = ["Показать логи", "Перезапустить", "Сделать копию", "Сменить репозиторий", "Закрепить домен", "Порт и постоянная папка",
             "Убрать, данные оставить", "Убрать вместе с данными"]
    window = approvals.logs_window()
    shared = window is not None and app in window
    if window is not None:
        title.append("Закрыть логи от дашборда" if shared else "Передавать логи в Airlok в течение часа")
    print(f"\n{app}")
    choice = choose(title)
    if choice == 4:
        do("repo", "bind", app, ask("Новый репозиторий, владелец/имя: "))
    elif choice == 5:
        do("domain")
        do("domain", "bind", app, ask("Домен: "))
    elif choice == 6:
        settings_screen(app)
    elif choice:
        do(*(("logs", app), ("restart", app), ("backup", "now", app), (), (), (), ("remove", app), ("remove", app, "--with-data"),
             ("logs", app, "--hide" if shared else "--share"))[choice - 1])


def settings_screen(app):
    do("settings", app)
    fields = (("port", "Порт"), ("data", "Постоянная папка"), ("service", "Служба-сайт (для compose)"))
    choice = choose([f"Изменить: {title}" for _, title in fields])
    if choice:
        key, title = fields[choice - 1]
        do("settings", app, f"--{key}", ask(f"{title}, пусто — как в airlok.yml: "))


def approvals_screen():
    if do("approvals"):
        return
    found = [i for i in approvals.items() if i["state"] == "pending"]
    if not found:
        return
    choice = choose([f"Запрос {i['number']}: {request_title(i)}" for i in found] + ["Отклонить все"])
    if choice == len(found) + 1:
        do("deny", "--all")
    elif choice:
        number = str(found[choice - 1]["number"])
        print()
        what = choose(["Посмотреть и разрешить", "Отклонить"])
        if what:
            do("approve" if what == 1 else "deny", number)


def waiting_requests():
    """Сколько запросов ждут ответа; None — файл не прочитать, об этом скажет сам пункт меню."""
    try:
        return sum(i["state"] == "pending" for i in approvals.items())
    except strict.PolicyError:
        return None


def policy_screen():
    do("policy")
    options = [("Включить «Закрытый»", ("policy", "enable", "closed")), ("Включить «С подтверждением»", ("policy", "enable", "confirm"))]
    name = mode()[0]
    if name == "strict":
        options.append(("Изменить одно правило", ()))
    if name != "normal":
        options.append(("Выключить строгий режим", ("policy", "disable")))
    choice = choose([title for title, _ in options])
    if not choice:
        return
    command = options[choice - 1][1]
    if not command:
        change_rule()
    elif command[1] != "disable" or yes("Дашборд снова сможет всё, что умеет агент. Выключить?"):
        do(*command)


def change_rule():
    names = list(strict.ACTIONS)
    answer = ask("Номер правила из списка выше: ")
    if not (answer.isascii() and answer.isdigit() and 1 <= int(answer) <= len(names)):
        say("Нет такого правила.")
        return
    name = names[int(answer) - 1]
    # Свободнее предела правило не поставить: такое делают только на сервере.
    free = strict.ANSWERS[strict.ANSWERS.index(strict.ACTIONS[name].limit):]
    print()
    say(strict.ACTIONS[name].title)
    if free == ("deny",):
        say("Это делают только на самом сервере, разрешить дашборду нельзя.")
        return
    choice = choose([ANSWERS[a] for a in free])
    if choice:
        do("policy", "set", name, free[choice - 1])


def repo_screen():
    do("repo")
    choice = choose(["Разрешить репозиторий", "Запретить репозиторий", "Сменить репозиторий приложения"])
    if choice == 3 and (app := pick_app()):
        do("repo", "bind", app, ask("Новый репозиторий, владелец/имя: "))
    elif choice in (1, 2):
        say("Репозиторий — владелец/имя; только одна ветка — владелец/имя#ветка.")
        do("repo", "allow" if choice == 1 else "deny", ask("Репозиторий: "))


def env_screen():
    if not (app := pick_app()):
        return
    do("env", "list", app)
    choice = choose(["Задать переменную", "Убрать переменную"])
    if choice:
        do("env", "set" if choice == 1 else "unset", app, ask("Имя переменной: "))


def backup_screen():
    do("backup")
    choice = choose(["Сделать копию сейчас", "Вернуть данные из копии", "Отменить возврат данных"])
    if choice and (app := pick_app()):
        do("backup", ("now", "restore", "undo")[choice - 1], app)


def update_screen():
    do("update")
    choice = choose(["Обновить агента", "Поставить обновления системы"])
    if choice == 2:
        do("update", "system")
    elif choice == 1:
        do("update", "agent")
        if strict.is_strict():
            commit = ask("Коммит, который поставить (Enter — не надо): ")
            if commit:
                do("update", "agent", commit)


def panel_screen():
    do("panel")
    state = panel_state()
    if state is None:
        if choose(["Поставить панель"]):
            do("panel", "install")
        return
    items = [("Ссылка для входа", ("link",)),
             *([("Закрыть вход по адресу", ("close",))] if state["url"] else
               [("Открыть по готовому адресу", ("open",)), ("Открыть по своему домену", ("open", None))]),
             (f"Обновить до версии {state['next']}" if state["next"] else "Проверить обновления", ("update",)),
             ("Починить: поставить заново", ("install",)), ("Убрать с сервера", ("remove",))]
    choice = choose([title for title, _ in items])
    if choice:
        do("panel", *(ask("Домен: ") if arg is None else arg for arg in items[choice - 1][1]))


def panel_note():
    state = panel_state()
    if state is None:
        return "не стоит"
    return "не работает" if not state["running"] else f"вышла версия {state['next']}" if state["next"] else ""


def menu():
    print("Проверяем связь с дашбордом…", flush=True)
    link = dashboard_link()
    version = lib("agent_version")[1]
    while True:
        found, updates, waiting = apps(), system_updates(), waiting_requests()
        last = max((a.backup for a in found if a.backup), default=None)
        down = [a.name for a in found if a.state == "down"]
        print()
        say(header(link))
        say(resources(link))
        items = (*(() if waiting == 0 else ((f"Ждут ответа ({'?' if waiting is None else waiting})", "", approvals_screen),)),
                 ("Приложения", f"не отвечает: {len(down)}" if down else f"всего {len(found)}" if found else "", apps_screen),
                 ("Что можно дашборду", "", policy_screen),
                 ("Репозитории", "", repo_screen),
                 ("Переменные приложения", "", env_screen),
                 ("Копии", f"последняя {moment(last)}" if last else "", backup_screen),
                 ("Обновления", f"система: {updates[0]}" if updates and updates[0] else "", update_screen),
                 ("Панель в браузере", panel_note(), panel_screen),
                 ("Журнал команд дашборда", "", lambda: do("log")),
                 ("Проверка сервера", "", lambda: do("doctor")))
        choice = choose([f"{title:<24}{note}".rstrip() for title, note, _ in items], "Выход")
        if not choice:
            return 0
        items[choice - 1][2]()
        if lib("agent_version")[1] != version:
            say("Агент обновился вместе с этим меню, запустите его заново.")
            return 0
        pause()


def main(argv):
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    sys.stdin.reconfigure(errors="replace")
    # После su без дефиса в Debian программ для root в PATH нет: так же, как в lib.sh.
    path = os.environ.get("PATH", os.defpath)
    if "/usr/sbin" not in path.split(":"):
        os.environ["PATH"] = path + ":/usr/local/sbin:/usr/sbin:/sbin"
    in_menu = not argv and interactive()
    try:
        if in_menu and os.geteuid() == 0:
            return menu()
        if in_menu:
            say("Ошибка: запустите через sudo: sudo airlokctl", file=sys.stderr)
            return 1
        return attempt(argv)
    except (KeyboardInterrupt, EOFError) as e:
        print()
        return 0 if in_menu else 1 if isinstance(e, EOFError) else 130
    except BrokenPipeError:
        # airlokctl log | head: читателя уже нет, и Python при выходе не должен об этом писать.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
