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
  repo                      разрешённые репозитории
  repo allow РЕПО[#ветка]   разрешить публикацию
  repo deny РЕПО[#ветка]    запретить
  repo bind ИМЯ РЕПО        сменить репозиторий приложения
  domain                    чьи домены на сервере
  domain bind ИМЯ ДОМЕН     закрепить домен за приложением
  env list ИМЯ              имена переменных
  env set ИМЯ ПЕРЕМЕННАЯ    задать; значение спросит сам
  env unset ИМЯ ПЕРЕМЕННАЯ  убрать
  logs ИМЯ [--lines N] [--follow]
                            вывод приложения
  restart ИМЯ               перезапустить
  remove ИМЯ [--with-data]  убрать приложение с сервера
  backup                    копии на сервере
  backup now ИМЯ            сделать копию
  update                    версии и обновления
  update agent [КОММИТ]     обновить агента
  update system             поставить обновления системы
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

import envkey  # noqa: E402
import osupdates  # noqa: E402
import strict  # noqa: E402

WIDTH = 60
RECIPES = os.path.dirname(os.path.realpath(__file__))
HEALTH_DIR = "/var/lib/airlok/health"
DASHBOARD_CONF = "/etc/airlok/dashboard.env"
SIGNERS_CONF = "/etc/airlok/allowed_signers"
AUDIT_LOG = "/var/log/airlok-commands.log"
BACKUP = "/usr/local/sbin/airlok-backup"
BEFORE_DEPLOY = "before-deploy/"
OS_UNIT = "airlok-os-upgrade"
OS_LOG = "/var/lib/airlok/os-upgrade.log"
LOCK_DIR = "/run"
# Проверка сайтов идёт раз в минуту.
HEALTH_FRESH = 300
BACKUP_FRESH = 2 * 86400
# Переменную длиннее 128 КБ вместе с именем Linux программе не передаст, и приложение не запустится.
MAX_VALUE = 120 * 1024
# Строку длиннее терминал Linux молча обрежет.
TTY_LINE = 4095
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)")
COMMAND = re.compile(r"(sudo (?:(?!\. [А-ЯЁ]| или ).)+)")
ENV_LINE = re.compile(r"[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)", re.S)
DECISIONS = {"accepted": "принята", "refused": "отказ", "needs_approval": "отказ, нужно согласие", "invalid": "ошибка в команде"}
ANSWERS = {"allow": "Можно дашборду", "ask": "Спросить вас (пока это отказ)", "deny": "Нельзя дашборду"}
ASK_NOTE = ("«Спросить» пока значит «отказать»: подтверждать запросы эта версия ещё не умеет. Такую команду дашборда сервер "
            "не выполнит и ответит почему.")


class CtlError(Exception):
    pass


def clean(text):
    """Имена, журнал и логи пришли от дашборда и приложений: управляющий символ или разворот текста подделал бы экран."""
    text = ANSI.sub("", str(text))
    return "".join(" " if c in "\t\r\n" else "\ufffd" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") else c for c in text)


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
                found += [(f.stat(follow_symlinks=False), folder + f.name) for f in files if f.name.endswith((".sql.gz", ".data.tar.gz"))]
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
            say(ASK_NOTE)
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
            say(ASK_NOTE)
        if warning:
            say(warning)
        return 0
    raise CtlError(f"нет такой команды: policy {action}. Все команды: airlokctl help")


def show_policy(as_json):
    name, policy = mode()
    if as_json:
        emit({"mode": name, "profile": policy.profile if name == "strict" else None,
              "actions": {a: policy.answer(a) for a in strict.ACTIONS} if name == "strict" else {}, "approvals": False})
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
        say(ASK_NOTE)
        return 0
    say(f"Строгий режим, профиль «{strict.PROFILES[policy.profile]}».")
    for answer, title in ANSWERS.items():
        found = [(i, a) for i, a in enumerate(strict.ACTIONS, 1) if policy.answer(a) == answer]
        if found:
            print(f"\n{title}:")
        for i, a in found:
            say(f"{i:>2}  {a:<18}  {strict.ACTIONS[a].title}", " " * 24)
    print()
    say(ASK_NOTE)
    return 0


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
    if not envkey.valid_name(name):
        raise CtlError(f"{name[:64]}: такое имя нельзя. Имя — латиница, цифры и «_»; DATABASE_URL, PORT и другие служебные задаёт сам Airlok")
    if action == "unset":
        if not write_env(user, name, None):
            raise CtlError(f"переменной {name} среди заданных на сервере нет" + (", она задана в дашборде" if name in env_names(panel) else ""))
        say(f"Готово: {name} у {app} убрана.")
        return offer_restart(app, name)
    say(f"{app}, репозиторий {strict.bound_repo(app) or 'не записан'}.")
    value = read_value(name)
    if not value:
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
    lines, args = pop_lines(args, 100)
    follow = "--follow" in args
    app = need_app(plain([a for a in args if a != "--follow"], 1)[0])
    if not published(app):
        raise CtlError(f"{app} сейчас не опубликовано, логов нет")
    command = compose(app, "logs", "--no-color", "--no-log-prefix", "--tail", str(lines), *(["--follow"] if follow else []), "app")
    if not as_json:
        return run(*command)
    if follow:
        raise CtlError("--follow и --json вместе не работают")
    code, text = quiet(*command, timeout=60)
    emit({"app": app, "lines": [clean(line) for line in text.split("\n")]})
    return code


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
        for when, name, size in files:
            say(f"  {moment(when)}  {'база' if name.endswith('.sql.gz') else '/data'}, {file_size(size)}"
                f"{', перед публикацией' if name.startswith(BEFORE_DEPLOY) else ''}")
    if any(found.values()):
        say("Файлы лежат в /srv/apps/ИМЯ/shared/backups на этом же сервере, снятые перед публикацией — там же в before-deploy: пропадёт сервер — пропадут и копии.")
    return 0


def make_backup(app):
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
    say("Готово:")
    for name in fresh:
        print(f"  {clean(strict.shared_file(app, 'backups'))}/{clean(name)}")
    say("Хранятся 7 ночных копий, 7 сделанных руками и 3 перед публикацией, более старые удаляются.")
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
    for a in apps():
        if a.state == "unknown":
            yield False, f"{a.name}: есть свежая проверка сайта", f"{recipe('notify.sh')} install-healthcheck"
        elif a.state != "absent":
            yield a.state == "up", f"{a.name} отвечает", f"airlokctl logs {a.name}"
        if os.path.exists(strict.shared_file(a.name, "db.env")) and a.state != "absent":
            yield a.backup is not None and time.time() - a.backup < BACKUP_FRESH, f"{a.name}: копия базы свежая", f"airlokctl backup now {a.name}"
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


COMMANDS = {"status": cmd_status, "policy": cmd_policy, "repo": cmd_repo, "domain": cmd_domain, "env": cmd_env, "logs": cmd_logs,
            "restart": cmd_restart, "remove": cmd_remove, "backup": cmd_backup, "update": cmd_update, "log": cmd_log, "doctor": cmd_doctor}
# Команды, которые меняют сервер: ответа в JSON у них нет.
CHANGES = {"policy": ("enable", "disable", "set"), "repo": ("allow", "deny", "bind"), "domain": ("bind",), "env": ("set", "unset"), "backup": ("now",),
           "update": ("agent", "system"), "restart": (), "remove": ()}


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
    except (CtlError, strict.PolicyError, envkey.EnvError) as e:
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
    title = ["Показать логи", "Перезапустить", "Сделать копию", "Сменить репозиторий", "Закрепить домен", "Убрать, данные оставить",
             "Убрать вместе с данными"]
    print(f"\n{app}")
    choice = choose(title)
    if choice == 4:
        do("repo", "bind", app, ask("Новый репозиторий, владелец/имя: "))
    elif choice == 5:
        do("domain")
        do("domain", "bind", app, ask("Домен: "))
    elif choice:
        do(*(("logs", app), ("restart", app), ("backup", "now", app), (), (), ("remove", app), ("remove", app, "--with-data"))[choice - 1])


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
    if choose(["Сделать копию сейчас"]) and (app := pick_app()):
        do("backup", "now", app)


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


def menu():
    print("Проверяем связь с дашбордом…", flush=True)
    link = dashboard_link()
    version = lib("agent_version")[1]
    while True:
        found, updates = apps(), system_updates()
        last = max((a.backup for a in found if a.backup), default=None)
        down = [a.name for a in found if a.state == "down"]
        print()
        say(header(link))
        say(resources(link))
        items = (("Приложения", f"не отвечает: {len(down)}" if down else f"всего {len(found)}" if found else "", apps_screen),
                 ("Что можно дашборду", "", policy_screen),
                 ("Репозитории", "", repo_screen),
                 ("Переменные приложения", "", env_screen),
                 ("Копии", f"последняя {moment(last)}" if last else "", backup_screen),
                 ("Обновления", f"система: {updates[0]}" if updates and updates[0] else "", update_screen),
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
