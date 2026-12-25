#!/usr/bin/env python3
"""Что нужно приложению внутри контейнера: куда писать, какой порт оно слушает и почему не запустилось.

    container.py writable КАТАЛОГ   — служебные папки образа, которым нужна запись; в каталоге — их архивы из docker cp, в имени вместо / — _
    container.py ports PID          — порты, которые слушает процесс контейнера: «ПОРТ any» или «ПОРТ local»
    container.py why                — причина неудачного запуска по логу приложения в stdin; не узнали — пусто
"""
import os
import re
import sys
import tarfile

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
SQLITE = re.compile(r"unable to open database file|SQLITE_CANTOPEN|attempt to write a readonly database", re.I)
PATH_IN_LINE = re.compile(r"(?:(?<![\w.])|\.)/(?!/)[\w.@+-]+(?:/[\w.@+-]+)*")
NO_TABLE = re.compile(r"relation \"[^\"]+\" does not exist|no such table: |The table `[^`]+` does not exist", re.I)
# Имя с подчёркиванием или сразу после слов «environment variable»: иначе за переменную сошло бы любое слово заглавными.
NO_VARIABLE = re.compile(r"(?i:environment variables?(?: not found| is missing| missing)?|env vars?|missing)[:\s\"'`]+([A-Z][A-Z0-9]*_[A-Z0-9_]+)\b|"
                         r"(?<![/\w])([A-Z][A-Z0-9]*_[A-Z0-9_]+)\b[\"'`]?(?: \w+){0,3} (?:is required|is not set|must be set|is missing|is not defined|not configured|not found)")
NO_VOLUME = re.compile(r"(?:no|not configure[^\n]{0,20}) persistent (?:volume|storage)", re.I)
NO_HOST = re.compile(r"(?:ENOTFOUND|EAI_AGAIN|no such host|could not translate host name|Name or service not known|Temporary failure in name resolution|"
                     r"connecting to|Name does not resolve|UnknownHostException)", re.I)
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


def why(log):
    lines = log.splitlines()
    for line in reversed(lines):
        if SQLITE.search(line):
            return ("приложение не может создать или изменить файл базы SQLite: папка проекта в контейнере только для чтения. Включите постоянную папку "
                    "(capabilities.data в airlok.yml) и держите файл базы в /data")
        if READ_ONLY.search(line):
            path = next((p for p in PATH_IN_LINE.findall(line) if SAFE_PATH.match(p.lstrip("."))), "")
            return (f"приложение пишет в {path or 'папку контейнера'}, а она только для чтения. Данные храните в /data (capabilities.data в airlok.yml), "
                    "временные файлы — в /tmp")
        if NO_HOST.search(line):
            name = next((title for word, title in SERVICES.items() if re.search(rf"\b{word}", line, re.I)), "")
            if name:
                return f"приложение не нашло {name}: на этом сервере Airlok его не запускает. Подключите внешний и задайте его адрес в переменных приложения"
        variable = NO_VARIABLE.search(line)
        if variable:
            name = variable[1] or variable[2]
            base = " или включите базу Airlok (capabilities.database в airlok.yml)" if name == "DATABASE_URL" else ""
            return f"приложению не хватает переменной {name}: задайте её в переменных приложения{base}"
        if NO_VOLUME.search(line):
            return "приложению нужна постоянная папка для данных: включите capabilities.data в airlok.yml, она будет в /data"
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
    elif sys.argv[1:] == ["why"]:
        print(why(sys.stdin.read()))
    else:
        sys.exit("использование: container.py writable КАТАЛОГ | ports PID | why")


if __name__ == "__main__":
    main()
