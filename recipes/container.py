#!/usr/bin/env python3
"""Что нужно приложению внутри контейнера: куда писать, какой порт оно слушает и почему не запустилось.

    container.py writable КАТАЛОГ   — служебные папки образа, которым нужна запись; в каталоге — их архивы из docker cp, в имени вместо / — _
    container.py ports PID          — порты, которые слушает процесс контейнера: «ПОРТ any» или «ПОРТ local»
    container.py why [compose|ПАПКА [КОНТЕЙНЕР]] — причина неудачного запуска по логу приложения в stdin; не узнали — пусто. compose — это служба
                                      из compose проекта: базу, папки и соседей ей задаёт он, а не Airlok. ПАПКА — рабочая папка образа, КОНТЕЙНЕР —
                                      где посмотреть, какие папки в нём уже есть
"""
import json
import os
import posixpath
import re
import subprocess
import sys
import tarfile

# Файл запускают от root прямо из клона рецептов: __pycache__ там ни к чему.
sys.dont_write_bytecode = True

import runset  # noqa: E402

SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")
# Кэши пакетных менеджеров: приложение в них не пишет.
PACKAGE_DIRS = ("/var/cache/apt", "/var/cache/apk", "/var/cache/debconf", "/var/cache/adduser", "/var/cache/fontconfig", "/var/cache/ldconfig",
                "/var/cache/man", "/var/cache/misc", "/var/log/apt")
MAX_DIRS = 24
LISTEN = "0A"
# DNS самого Docker внутри контейнера.
DOCKER_DNS = "0B00007F"

# С вопросом — предположение запускающего скрипта nginx, а не сбой.
READ_ONLY = re.compile(r"EROFS|read-only file system(?!\?)", re.I)
# Node создаёт папку вместе с вложенными и на диске только для чтения отвечает, что её нет.
NO_FOLDER = re.compile(r"(?:EROFS: read-only file system|ENOENT: no such file or directory), mkdir ['\"](?!/tmp\b)([\w.@+/-]{1,200})['\"]")
SQLITE = re.compile(r"unable to open database file|SQLITE_CANTOPEN|attempt to write a readonly database", re.I)
# Куда не записали, программы пишут в кавычках после ошибки (Node, Python) или перед ней (Go).
WRITTEN_AFTER = re.compile(r"read-only file system[,:] *(?:(\w+) )?['\"]([^'\"\s]{1,200})['\"]", re.I)
WRITTEN_BEFORE = re.compile(r"\b(open|mkdir|create|rename|remove) ([\w.@+/-]{1,200}): read-only file system", re.I)
PATH_IN_LINE = re.compile(r"(?:(?<![\w.])|\.)/(?!/)[\w.@+-]+(?:/[\w.@+-]+)*")
NO_TABLE = re.compile(r"relation \"[^\"]+\" does not exist|no such table: |The table `[^`]+` does not exist", re.I)
# Имя с подчёркиванием или сразу после слов «environment variable»: иначе за переменную сошло бы любое слово заглавными.
NO_VARIABLE = re.compile(r"(?i:environment variables?(?: not found| is missing| missing)?|env vars?|missing)[:\s\"'`]+([A-Z][A-Z0-9]*_[A-Z0-9_]+)\b|"
                         r"(?<![/\w])([A-Z][A-Z0-9]*_[A-Z0-9_]+)\b[\"'`]?(?: \w+){0,3} (?:is required|is not set|must be set|is missing|is not defined|not configured|not found)")
# О переменной сказано, но приложение без неё обходится.
WITHOUT_VARIABLE = re.compile(r"\b(?:disabled|optional|skipping|ignored|ignoring|using|default(?:s|ing)?|fall(?:ing)? ?back|(?:jobs?|tasks?|workers?|scheduler|cron|queues?|notifications?|reminders?) (?:will not|won't)|(?:will not|won't)(?! (?:start|boot|launch|(?:work|run) without)\b)|turned off|is off)\b"
                              r"(?!.*\b(?:required|must)\b)", re.I)
ERROR_NAME = re.compile(r"\b\w*(?:Error|Exception)\b")
# Программа упала. «Command failed» и код выхода только повторяют то, что выше.
CRASH = re.compile(r"^\s*(?:Traceback \(most|panic: |(?:Uncaught |Unhandled )?[\w.$]*(?:Error|Exception)(?::| \[))(?!.*(?:exit(?:ed)?(?: with)?(?: code| status)?:? \d|Command failed|ELIFECYCLE))")
# Такая ошибка сама ничего не объясняет, причина — выше: клиент Redis перестал ждать или программа проверила настройки и вышла.
NOT_A_REASON = re.compile(r"MaxRetriesPerRequest|Connection is closed|\b(?:invalid|bad|missing|incomplete|incorrect)(?: \w+)? (?:config\w*|settings|environment)\b|"
                          r"\bconfig\w* (?:error|is invalid)\b|\bstartup failed\b", re.I)
# Причина в адресе Redis, а не в чужой переменной, о которой сказано выше.
GAVE_UP = re.compile(r"MaxRetriesPerRequest|Connection is closed", re.I)
ADDRESS_NAME = re.compile(r"REDIS|VALKEY|KV_|QUEUE|BROKER|DATABASE|DB_|MONGO")
NO_KEY = re.compile(r"KeyError: ['\"]([A-Z][A-Z0-9]*_[A-Z0-9_]+)['\"]")
NO_VOLUME = re.compile(r"(?:no|not configure[^\n]{0,20}) persistent (?:volume|storage)", re.I)
NO_HOST = re.compile(r"(?:ENOTFOUND|EAI_AGAIN|no such host|could not translate host name|Name or service not known|Temporary failure in name resolution|"
                     r"(?:error|fail\w*|unable|could not|cannot|can't)\b[^\n]{0,40}\bconnect(?:ing)? to|Name does not resolve|UnknownHostException)", re.I)
NO_PASSWORD = re.compile(r"client password must be a|using password: NO|no password supplied", re.I)
BAD_PASSWORD = re.compile(r"password authentication failed for user|SASL: .*password|Access denied for user .* \(using password", re.I)
# Так ядро отвечает на запуск файла: его нет, он для другого процессора или не помечен исполняемым.
NO_PROGRAM = re.compile(r"^(?:.*[:\s])?exec (\S+): no such file or directory$")
NO_FIRST_LINE = re.compile(r"exec (\S+\.sh): exec format error", re.I)
OTHER_PROCESSOR = re.compile(r"exec format error", re.I)
# Перевод строки Windows сам обрывает строку лога: «env: can't execute 'bash».
WINDOWS_LINES = re.compile(r"^(?:\S{1,60}/)?env: .*(?:\\r|\r)|^(?:\S{1,60}/)?env: can't execute '[^']*$")
NO_INTERPRETER = re.compile(r"^(?:\S{1,60}/)?env: (?:can't execute )?['‘\"]?([\w.+-]{1,60})['’\"]?: No such file or directory", re.I)
CLOSED = re.compile(r"can(?:no|')t open (?:file )?['\"]?(/[^\s'\":]{1,200})['\"]?: (?:\[Errno 13\] )?Permission denied", re.I)
NO_RIGHTS = re.compile(r"(?:PermissionError: \[Errno 13\] Permission denied:|EACCES: permission denied, (\w+)) ['\"]([^'\"\s]{1,200})['\"]")
# С такими файлами папку в git кладут пустой.
EMPTY_FILES = {".gitkeep", ".keep", ".gitignore"}
MAX_ENTRIES = 200
ABSENT = re.compile(r"could not find the file|no such container:path", re.I)
NOT_EXECUTABLE = re.compile(r"(?<!\S)(\S{1,200}\.sh): (?:line \d+: )?Permission denied", re.I)
BAD_TOKEN = re.compile(r"\bTokenValidationError\b|telegram\.error\.InvalidToken|\bTelegramUnauthorizedError\b|\bToken is invalid!")
BAD_TOKEN_SAID = "Telegram не принял токен бота: проверьте его в переменных приложения"
NO_MODULE = re.compile(r"(?:ModuleNotFoundError: No module named|Cannot find (?:module|package)) ['\"]([^'\"]{1,200})['\"]")
SERVICES = {"redis": "Redis", "valkey": "Valkey", "mysql": "MySQL", "mariadb": "MariaDB", "mongo": "MongoDB", "rabbitmq": "RabbitMQ",
            "kafka": "Kafka", "elasticsearch": "Elasticsearch", "clickhouse": "ClickHouse", "memcached": "Memcached"}


def entries(root, path):
    """(полный путь, запись) из архива docker cp: первая запись архива — сама папка."""
    with tarfile.open(path, mode="r:") as tar:
        for item in tar:
            rest = item.name.strip("/").split("/", 1)
            yield (root + "/" + rest[1] if len(rest) > 1 else root), item


def writable(items):
    """Папки, которые нужно открыть на запись. Содержимое образа в них не видно, поэтому папка с файлами или со ссылками лога на
    /dev/stdout остаётся как есть, а вложенные пустые папки образа заводим заново: nginx и Apache сами их не создают."""
    dirs, busy = [], set()
    for path, item in items:
        if any(path == p or path.startswith(p + "/") for p in PACKAGE_DIRS):
            continue
        if item.isdir():
            dirs.append(path)
        elif item.issym() and not item.linkname.startswith("/dev/") and path.startswith("/var/lib/"):
            busy.add(parent(path))
        elif not path.startswith("/var/log/") or item.issym():
            # Обычные файлы логов прошлой сборки приложению не нужны.
            while path != "/":
                path = parent(path)
                busy.add(path)
    found = {d for d in dirs if d not in busy and d != "/var/cache" and SAFE_PATH.match(d)}
    if "/run" not in busy:
        found.add("/run")
    return sorted(found)[:MAX_DIRS]


def parent(path):
    return path.rsplit("/", 1)[0] or "/"


def listening(*tables):
    """Порты из /proc/PID/net/tcp и tcp6: {порт: виден ли он снаружи контейнера}."""
    ports = {}
    for table in tables:
        for line in table.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 4 or fields[3] != LISTEN:
                continue
            address, _, port = fields[1].rpartition(":")
            if address == DOCKER_DNS:
                continue
            local = address.endswith("7F") if len(address) == 8 else address == "00000000000000000000000001000000"
            ports[int(port, 16)] = ports.get(int(port, 16), False) or not local
    return ports


def read_only_path(line):
    """Куда программа не смогла записать, или "". Файл с номером строки — это место в её коде, а путь чаще назван после слов об ошибке или прямо перед ними."""
    found = [(m.start(), m[0]) for m in PATH_IN_LINE.finditer(line) if SAFE_PATH.match(m[0].lstrip(".")) and not re.match(r":\d", line[m.end():])]
    said = READ_ONLY.search(line).start()
    return next((path for at, path in found if at > said), found[-1][1] if found else "")


def written(line):
    """(куда программа не смогла записать, точно ли это папка) — или ("", False)."""
    folder = NO_FOLDER.search(line)
    if folder:
        return folder[1], True
    named = WRITTEN_AFTER.search(line) or WRITTEN_BEFORE.search(line)
    if named:
        return named[2], (named[1] or "").lower() == "mkdir"
    return (read_only_path(line), False) if READ_ONLY.search(line) else ("", False)


def is_file(path, folder):
    return not folder and posixpath.splitext(path)[1] != ""


class Contents:
    """Что лежит в контейнере. Он может быть уже остановлен, поэтому спрашиваем у Docker."""

    def __init__(self, container=""):
        self.container = container

    def look(self, path):
        """absent, file, empty — папка без файлов, full — с файлами; "" — не узнать. Читаем только до первого файла: папка бывает большой."""
        if not self.container:
            return ""
        copy = subprocess.Popen(["timeout", "10", "docker", "cp", f"{self.container}:{path}", "-"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=copy.stdout, mode="r|") as archive:
                for count, entry in enumerate(archive):
                    if not count and not entry.isdir():
                        return "file"
                    if count > MAX_ENTRIES or not entry.isdir() and posixpath.basename(entry.name) not in EMPTY_FILES:
                        return "full"
            return "empty"
        except (OSError, tarfile.TarError):
            return "absent" if ABSENT.search(copy.stderr.read(4096).decode(errors="replace")) else ""
        finally:
            copy.terminate()
            copy.communicate()

    def mounts(self):
        """(постоянная папка, тома Docker) — куда они подключены; папки нет — пусто."""
        if not self.container:
            return "", []
        try:
            found = subprocess.run(["docker", "inspect", "-f", "{{json .Mounts}}", self.container], capture_output=True, text=True, timeout=10)
            mounts = json.loads(found.stdout) or []
            return (next((m["Destination"] for m in mounts if m["Type"] == "bind" and m["Source"].endswith("/shared/data")), ""),
                    [m["Destination"] for m in mounts if m["Type"] == "volume"])
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
            return "", []


def folder_to_keep(path, folder, workdir, contents, volumes):
    """Какую папку сделать постоянной, чтобы приложение записало path; "" — такой нет. Берём самую верхнюю из тех, где в образе ничего не лежит: файлы
    проекта постоянная папка закрыла бы, и новые версии до приложения не доходили бы."""
    home = posixpath.dirname(path) if is_file(path, folder) else path
    for volume in volumes:
        if runset.inside(home, volume) and runset.usable(volume):
            return volume
    for place in [home[:m.start()] for m in re.finditer("/", home) if m.start()] + [home]:
        if not runset.usable(place) or runset.inside(workdir, place):
            continue
        there = contents.look(place)
        if there in ("absent", "empty") or not there and place == home:
            return place
    return ""


def advice(path, folder, workdir, contents, so=""):
    """Что сделать, если туда пишутся данные приложения. so — что это даст."""
    kept, volumes = contents.mounts()
    if kept and not runset.inside(path, kept):
        return f"храните их в постоянной папке {kept}: она у приложения одна. Временные файлы — в /tmp"
    keep = folder_to_keep(path, folder, workdir, contents, volumes) if path.startswith("/") else ""
    own = posixpath.join(workdir, "data")
    what = f"сделайте папку {keep} постоянной" if keep else (
        f"держите {'этот файл' if is_file(path, folder) else 'их'} в отдельной папке, например {own if runset.usable(own) else '/app/data'}, и сделайте её постоянной")
    return f"{what}{so}: «Настройки» → «Запуск» в дашборде или capabilities.data в airlok.yml, тогда это /data. Временные файлы — в /tmp"


def full_path(path, workdir):
    """Путь часто назван от рабочей папки образа, а в настройках запуска нужен полный."""
    return posixpath.normpath(posixpath.join(workdir, path)) if path else ""


def no_variable(line):
    """Имя переменной, без которой приложение не работает, или ""."""
    found = NO_KEY.search(line) or (None if WITHOUT_VARIABLE.search(line) and not ERROR_NAME.search(line) else NO_VARIABLE.search(line))
    return next(filter(None, found.groups()), "") if found else ""


def why_program(line):
    """Почему ядро или оболочка не запустили программу."""
    if WINDOWS_LINES.search(line):
        return "файл запуска сохранён с концами строк Windows (CRLF): сохраните его с LF"
    if NO_FIRST_LINE.search(line):
        return f"в файле {NO_FIRST_LINE.search(line)[1]} нет первой строки #!/bin/sh: без неё непонятно, чем его запускать"
    interpreter = NO_INTERPRETER.search(line)
    if interpreter:
        return f"в образе нет программы {interpreter[1]}, которой запускается файл: установите её в Dockerfile"
    program = NO_PROGRAM.search(line)
    if program:
        return f"файл {program[1]} не запускается: у него концы строк Windows (CRLF) или в первой строке названа программа, которой нет в образе. Сохраните файл с концами строк LF"
    if OTHER_PROCESSOR.search(line):
        return "программа собрана для другого процессора: соберите её при публикации, в Dockerfile"
    closed = CLOSED.search(line)
    if closed:
        return f"не может прочитать {closed[1]}: файл открыт только своему владельцу, а служба работает от другого пользователя. Добавьте в Dockerfile chmod -R a+rX для его папки"
    script = NOT_EXECUTABLE.search(line)
    if script:
        return f"у файла {script[1]} нет права на выполнение. Выполните chmod +x и закоммитьте файл"
    return ""


def why_part(line):
    """То же, что why, для службы из compose."""
    program = why_program(line)
    if program:
        return program
    if NO_PASSWORD.search(line):
        return "приложение не передало базе пароль: проверьте переменную, в которой он записан"
    if BAD_PASSWORD.search(line):
        return ("база не приняла пароль: он не совпадает с тем, что задан самой базе. Если вы его меняли, база помнит прежний, с первого запуска: верните его или "
                "смените пароль в самой базе")
    if BAD_TOKEN.search(line):
        return BAD_TOKEN_SAID
    if SQLITE.search(line):
        return "не может создать или изменить файл базы SQLite. Подключите к папке с базой том в compose"
    if READ_ONLY.search(line):
        return f"пишет в {read_only_path(line) or 'папку контейнера'}, а она только для чтения. Подключите к ней том в compose"
    rights = NO_RIGHTS.search(line)
    if rights:
        return (f"нет прав на {rights[2]}: служба работает не от root. Если она туда пишет, подключите к этой папке том в compose, а если только читает, добавьте в "
                "Dockerfile chmod -R a+rX")
    if NO_HOST.search(line):
        name = next((title for word, title in SERVICES.items() if re.search(rf"\b{word}", line, re.I)), "")
        if name:
            return f"не нашла {name}: такой службы нет в compose или она не запустилась"
    variable = no_variable(line)
    if variable:
        return f"не хватает переменной {variable}: задайте её в переменных приложения или в compose"
    module = NO_MODULE.search(line)
    if module:
        return f"в образе нет {'файла' if module[1].startswith(('.', '/')) else 'пакета'} {module[1]}: проверьте Dockerfile и команду запуска"
    if NO_TABLE.search(line):
        return "в базе нет таблиц, которые она ждёт: добавьте в compose службу, которая их создаёт"
    return ""


def telling(lines):
    """Строки лога с конца. Ниже по логу программа упала с ошибкой, которую не узнали, — значит, предупреждения о переменных и соседях выше ни при чём."""
    crashed, gave_up, last, named = False, False, "", any(READ_ONLY.search(line) and written(line)[0] for line in lines)
    for line in reversed(lines):
        if named and READ_ONLY.search(line) and not written(line)[0]:
            # Node повторяет ошибку по частям: «code: 'EROFS'», а путь — в другой строке.
            continue
        name = no_variable(line)
        warning = (name or NO_HOST.search(line)) and not CRASH.search(line)
        if not (warning and (crashed or gave_up and name and not ADDRESS_NAME.search(name))):
            yield line
        if CRASH.search(line) and not NO_HOST.search(line):
            # «Traceback» относится к ошибке под ним.
            last = last if last and line.startswith("Traceback") else line
            gave_up = gave_up or GAVE_UP.search(last) is not None
            crashed = crashed or not NOT_A_REASON.search(last)


def why(log, compose=False, workdir="", contents=None):
    lines = log.splitlines()
    if compose:
        return next(filter(None, map(why_part, telling(lines))), "")
    for line in telling(lines):
        if BAD_TOKEN.search(line):
            return BAD_TOKEN_SAID
        if SQLITE.search(line):
            return ("приложение не может создать или изменить файл базы SQLite: папка проекта в контейнере только для чтения. Держите файл базы в отдельной "
                    "папке и сделайте её постоянной: «Настройки» → «Запуск» в дашборде или capabilities.data в airlok.yml, тогда это /data")
        path, folder = written(line)
        if path or READ_ONLY.search(line):
            path = full_path(path, workdir)
            where = f"файл {path}, а он" if is_file(path, folder) else f"{path or 'папку контейнера'}, а она"
            return f"приложение пишет в {where} только для чтения. Если это данные, {advice(path, folder, workdir, contents or Contents())}"
        rights = NO_RIGHTS.search(line)
        if rights:
            path, folder = full_path(rights[2], workdir), rights[1] == "mkdir"
            return (f"приложению нельзя писать в {path}: оно работает не от root. Если там его данные, "
                    f"{advice(path, folder, workdir, contents or Contents(), ', и права появятся')}")
        if NO_HOST.search(line):
            name = next((title for word, title in SERVICES.items() if re.search(rf"\b{word}", line, re.I)), "")
            if name:
                return f"приложение не нашло {name}: на этом сервере Airlok его не запускает. Подключите внешний и задайте его адрес в переменных приложения"
        name = no_variable(line)
        if name:
            base = " или включите базу Airlok (capabilities.database в airlok.yml)" if name == "DATABASE_URL" else ""
            return f"приложению не хватает переменной {name}: задайте её в переменных приложения{base}"
        if NO_VOLUME.search(line):
            return ("приложению нужна постоянная папка для данных: задайте её в дашборде («Настройки» → «Запуск») или включите capabilities.data в airlok.yml, "
                    "тогда она будет в /data")
        if NO_TABLE.search(line):
            return "в базе нет таблиц, которые ждёт приложение: укажите команду миграций в run.release в airlok.yml"
    return ""


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "writable":
        items = []
        for name in sorted(os.listdir(sys.argv[2])):
            try:
                for entry in entries(name.replace("_", "/"), os.path.join(sys.argv[2], name)):
                    items.append(entry)
            except (OSError, tarfile.TarError):
                continue  # такой папки в образе нет или архив прочитан не до конца
        print("\n".join(writable(items)))
    elif len(sys.argv) == 3 and sys.argv[1] == "ports" and sys.argv[2].isdigit():
        tables = []
        for name in ("tcp", "tcp6"):
            try:
                with open(f"/proc/{sys.argv[2]}/net/{name}", encoding="ascii") as f:
                    tables.append(f.read())
            except OSError:
                pass
        for port, outside in sorted(listening(*tables).items()):
            print(port, "any" if outside else "local")
    elif sys.argv[1:] in (["why"], ["why", "compose"]):
        print(why(sys.stdin.read(), len(sys.argv) == 3))
    elif len(sys.argv) in (3, 4) and sys.argv[1] == "why" and sys.argv[2].startswith("/"):
        print(why(sys.stdin.read(), workdir=sys.argv[2], contents=Contents(*sys.argv[3:])))
    else:
        sys.exit("использование: container.py writable КАТАЛОГ | ports PID | why [compose|ПАПКА [КОНТЕЙНЕР]]")


if __name__ == "__main__":
    main()
