#!/usr/bin/env python3
"""Копия томов приложения из compose: что в неё войдёт, опись архива, сверка с приложением и распаковка. Замораживает службы и меняет папки
местами volumes.sh; docker inspect приходит в stdin.

    volumes.py who ПАПКА ИМЯ                     — работающие контейнеры, которым нужны эти тома: что с ним делать (app, base, stop — падает по кругу,
                                                   foreign — чужой, reader — чужой, но только читает), id, служба, порт Redis (0 — это не он) и его пароль
    volumes.py choose ПАПКА ИМЯ ТОМА ВИД СВОБОДНО ВЫБОР — какие тома копировать и как, в файл ВЫБОР; ответ — способ: raw, gzip или none
    volumes.py dirs ВЫБОР ЧАСТЬ                  — папки томов этой части, по одной в строке
    volumes.py seal ВЫБОР ЧАСТЬ TAR ПРИЧИНА ЖУРНАЛ — tar оборвался или не всё прочитал: оставить в выборе тома, которые скопированы целиком
    volumes.py order ВЫБОР                       — в каком порядке копировать части
    volumes.py trim ВЫБОР ЧАСТЬ ПРИЧИНА          — отказаться от последнего тома
    volumes.py body ВЫБОР ЧАСТЬ TAR              — тома из рабочего файла в stdout, без тех, от которых отказались
    volumes.py again ВЫБОР                       — код 0: копия на самом сервере взяла бы то, что не вошло в эту
    volumes.py missed ВЫБОР ЧАСТЬ                — что в копию не вошло и почему, словами
    volumes.py head ПАПКА ИМЯ ТОМА ВЫБОР ЧАСТЬ НОМЕР 0|1 — опись, начало архива; 1 — копия снята посреди смены версии
    volumes.py report ВЫБОР ЧАСТЬ БАЙТ ПРИЧИНА   — строка состава копии для дашборда; БАЙТ 0 — часть не сохранилась
    volumes.py plan ПАПКА ИМЯ ТОМА UID:GID import|restore ПЛАН ЧАСТЬ=АРХИВ… — что ляжет на место: том и 1, если его надо завести; подробности — в ПЛАН
    volumes.py notes|run|op|label ПЛАН           — предупреждения; alive или all — какие службы запускать; undo или redo; когда снята копия
    volumes.py unpack ПЛАН ЧАСТЬ АРХИВ ТОМА ПРЕДЕЛ — распаковать рядом с томами, в папку airlok-restore каждого
    volumes.py strayed ПЛАН ТОМА                 — где PostgreSQL завёл новую базу вместо той, что в копии; пусто — нигде
    volumes.py keep ПАПКА ТОМА restore|import|undo|redo ИМЯ_ТОМ… — запомнить, что прежние данные этих томов лежат в airlok-previous
    volumes.py undo ПАПКА ИМЯ ТОМА UID:GID ПЛАН  — план возврата к ним
    volumes.py reown ПЛАН ТОМА                   — отдать прежние данные тем, чьи тома теперь
    volumes.py uncovered ПАПКА НОВАЯ_ВЕРСИЯ КОПИЯ СЛУЖБА… — тома этих баз, которых нет в КОПИИ (путь без .db.tar.gz); НОВАЯ_ВЕРСИЯ — её parts.json
    volumes.py surplus ПАПКА КОПИЯ ПРЕДЕЛ СВОБОДНО — лишние копии: имя и 1, если удалить её велит место; КОПИЯ — только что снятая
    volumes.py resting ПАПКА ПАМЯТЬ              — запомнить разовые службы на образе базы, которые уже не работают
    volumes.py proven ПАПКА ПАМЯТЬ ВРЕМЯ         — открыли ли базы свои файлы: ok, wait или строка с причиной

ПАПКА — shared приложения, ТОМА — /var/lib/docker/volumes. Архив — tar.gz: первой лежит опись, дальше папки ИМЯ_ТОМ/_data с числовыми владельцами.
"""
import errno
import glob
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import tarfile
import time
import zlib
from datetime import datetime, timezone

from appdata import VOLUMES, DataError, Unpacker, each_member, inside, limit_memory, next_member
from composefile import SECRET_NAME
from parts import by_service, moment

FORMAT = 1
MAX_ABOUT = 1 << 20
VOLUME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,120}")
STAGE, PREVIOUS = "airlok-restore", "airlok-previous"
MAX_ID = (1 << 32) - 2
GB = 1 << 30
# Базы, ради которых копия и делается. Кэши, очереди и поиск — после них: место и время могут кончиться.
MAIN = ("postgres", "postgis", "pgvector", "timescale", "mysql", "mariadb", "percona", "mongo", "mssql", "azure-sql", "cockroach")
CACHES = ("redis", "valkey", "keydb")
SQLITE_NAME = re.compile(r"\.(?:db|sqlite|sqlite3|db3)$", re.I)
SQLITE = b"SQLite format 3\0"
# Сколько файлов тома просмотреть в поисках SQLite.
LOOK_AT = 20000
# Сколько данных на диске берём в каждую часть. Базу на самом сервере ограничивает только место.
LIMITS = {"store": {"db": 16 * GB, "data": 8 * GB}, "local": {"data": 8 * GB}, "before-deploy": {"data": 2 * GB}, "export": {"db": 10 * GB, "data": 10 * GB}}
# Без рабочего файла сжимать приходится под заморозкой, а это около 40 МБ/с.
GZIP_AT_ONCE = 3 * GB
RESERVE = GB // 2
# Столько база должна прожить, если своей проверки у неё нет: ElasticSearch и RabbitMQ падают на негодных файлах не сразу.
PROVEN_SECONDS = 45
# База с медленной проверкой здоровья ещё не прошла её ни разу, но всё это время работает.
STARTING_SECONDS = 180
MAX_MISSED = 20
# Сколько копий каждого вида хранить на сервере.
MOST = {"nightly": 7, "manual": 7, "before-deploy": 3}
COPY = re.compile(r"([0-9]{8}-[0-9]{6}(?:-manual)?)\.(?:db|data)\.tar\.gz")
PASSWORDS = re.compile(r"(?:POSTGRES|PGUSER|MYSQL|MARIADB|MONGO_INITDB)\w*?(?:PASSWORD|PASS|USER|USERNAME|DB|DATABASE)")


def load(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return json.load(f)


def save(value, path):
    with open(path + ".new", "w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False)
    os.replace(path + ".new", path)


def text_size(size):
    return f"{size / GB:.1f} ГБ".replace(".", ",") if size >= GB else f"{max(size >> 20, 1)} МБ"


def names(rows, most=5):
    return ", ".join(rows[:most]) + (f" и ещё {len(rows) - most}" if len(rows) > most else "")


def first_bytes(path, size):
    """Начало обычного файла. Том пишет приложение: на месте файла может быть ссылка наружу или канал, на котором чтение встало бы навсегда."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return b""
    try:
        return os.read(fd, size) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
    finally:
        os.close(fd)


def postgres_homes(folder):
    """{папка тома: версия PostgreSQL} — версию он пишет рядом со своими файлами сам."""
    found = {}
    for pattern in ("", "data/", "pgdata/", "data/pgdata/", "[0-9]*/docker/", "[0-9]*/main/"):
        for path in glob.glob(os.path.join(glob.escape(folder), pattern + "PG_VERSION")):
            version = first_bytes(path, 20).strip()
            if version.isdigit():
                found[os.path.relpath(os.path.dirname(path), folder)] = int(version)
    return found


def has_sqlite(folder):
    seen = 0
    for path, _, files in os.walk(folder):
        for name in files:
            seen += 1
            if seen > LOOK_AT:
                return False
            if SQLITE_NAME.search(name) and first_bytes(os.path.join(path, name), len(SQLITE)) == SQLITE:
                return True
    return False


def owners_now(shared):
    """Чьи файлы в томах на самом деле: отметки ТОМ=ЧЕЙ, которые ставит parts.sh. В parts.json — чьими они должны стать."""
    try:
        return dict(name.split("=", 1) for name in os.listdir(os.path.join(shared, "owners")) if "=" in name)
    except FileNotFoundError:
        return {}


def describe(shared, app, root):
    """Тома приложения сейчас: то, что уходит в опись копии и с чем её потом сверяют."""
    parts, marks, found = load(shared, "parts.json"), owners_now(shared), []
    stores, uses = set(parts.get("stores", [])), parts.get("uses", {})
    for name in parts["volumes"]:
        full = f"{app}_{name}"
        folder = os.path.join(root, full, "_data")
        there = os.path.isdir(folder)
        info = os.stat(folder) if there else None
        services = [service for service in uses.get(name, []) if service in parts["services"]]
        main = next((s for s in services if parts["services"][s]["store"]), services[0] if services else "")
        service, homes = parts["services"].get(main, {"image": "", "source": ""}), postgres_homes(folder) if there else {}
        found.append({"name": name, "part": "db" if name in stores else "data", "dir": f"{full}/_data", "there": there, "linked": os.path.islink(folder),
                      "owner": marks.get(full) or parts["owners"].get(name, "image"), "uid": info.st_uid if info else 0, "gid": info.st_gid if info else 0,
                      "services": services, "image": service["image"], "source": service["source"] or service.get("base", ""),
                      "pg": sorted(set(homes.values())), "homes": sorted(homes)})
    return found


def who(shared, app, containers):
    """[(что с ним делать, id, служба, порт Redis, пароль Redis)]. Приостановленный человеком и так стоит."""
    parts, home = load(shared, "parts.json"), os.path.dirname(os.path.abspath(shared))
    ours, found = {f"{app}_{name}" for name in parts["volumes"]}, []
    for c in containers:
        labels, state = c["Config"].get("Labels") or {}, c["State"]
        name = labels.get("com.docker.compose.service", "")
        if labels.get("com.docker.compose.project") == app and labels.get("com.docker.compose.project.working_dir") == home:
            service = parts["services"].get(name, {"store": False, "source": ""})
            if state.get("Paused"):
                continue
            cache = service["store"] and any(word in (service["source"] or service.get("base", "")).lower() for word in CACHES)
            kind = "stop" if state.get("Restarting") else "base" if service["store"] else "app"
            found.append((kind, c["Id"], name, *(cache_access(c) if cache else (0, ""))))
        else:
            writes = [m.get("RW") for m in c.get("Mounts") or [] if m.get("Type") == "volume" and m.get("Name") in ours]
            if writes:
                found.append(("foreign" if any(writes) else "reader", c["Id"], c["Name"].lstrip("/"), 0, ""))
    return found


def cache_access(container):
    """(порт, пароль) — по команде запуска и переменным."""
    words = [*(container["Config"].get("Entrypoint") or []), *(container["Config"].get("Cmd") or [])]
    env = dict(line.partition("=")[::2] for line in container["Config"].get("Env") or [])
    # Строку для sh -c делим на слова, а пароль с пробелом оставляем целым.
    words = [word for line in words for word in (line.split() if " --" in line else [line])]
    options = {word: re.sub(r"\$\{?(\w+)\}?", lambda m: env.get(m[1], ""), value.strip("\"'")) for word, value in zip(words, words[1:])}
    port = options.get("--port", "")
    found = options.get("--requirepass") or env.get("REDIS_PASSWORD") or env.get("VALKEY_PASSWORD") or env.get("KEYDB_PASSWORD") or ""
    return port if re.fullmatch(r"[1-9][0-9]{0,4}", port) else 6379, found if found.isprintable() else ""


def disk_usage(root, folders):
    out = subprocess.run(["du", "-sB1", "--null", "--", *folders], cwd=root, capture_output=True, text=True, errors="surrogateescape", check=False).stdout
    sizes = {path: int(size) for size, _, path in (row.partition("\t") for row in out.split("\0") if row)}
    # Файл, который удалили на ходу, — не повод считать том пустым: без размера не знаем, поместится ли он.
    if set(sizes) != set(folders):
        raise DataError("не удалось узнать, сколько места занимают тома")
    return sizes


def choose(rows, sizes, sqlite, kind, free):
    """{способ, взять, не войдёт}. Тома — от важных к большим; место и предел у части общие, поэтому большой том не лишает копии маленькие."""
    def rank(v):
        main = any(word in v["source"].lower() for word in MAIN) if v["part"] == "db" else v["name"] in sqlite
        return v["part"] != "db", not v["services"], not main, sizes[v["dir"]], v["name"]

    order, take, missed = sorted((v for v in rows if v["there"]), key=rank), [], []
    left = dict(LIMITS[kind])
    for v in order:
        size = sizes[v["dir"]]
        if v["linked"]:
            missed.append((v, "linked"))
            continue
        if size > left.get(v["part"], size):
            missed.append((v, "too_big"))
            continue
        if v["part"] in left:
            left[v["part"]] -= size
        take.append(v)
    room = max(free - min(RESERVE, free // 2), 0)
    # Рабочему файлу место нужно вместе со сжатым, который из него делается.
    raw, packed = int(room / 1.6), int(room / 0.7) if kind == "export" else min(int(room / 0.7), GZIP_AT_ONCE)
    total = sum(sizes[v["dir"]] for v in take)
    mode = "raw" if total <= raw or raw >= packed else "gzip"
    fits, budget = [], raw if mode == "raw" else packed
    for v in take:
        if sizes[v["dir"]] <= budget:
            budget -= sizes[v["dir"]]
            fits.append(v)
        else:
            missed.append((v, "no_space"))
    return {"mode": mode if fits else "none", "volumes": [{**v, "bytes": sizes[v["dir"]]} for v in fits],
            # Том нужен нынешней версии, а на диске его нет: копия без него не должна сойти за полную.
            "missed": [{"name": v["name"], "part": v["part"], "bytes": sizes.get(v["dir"], 0), "why": why}
                       for v, why in [*missed, *((v, "gone") for v in rows if not v["there"] and v["services"])]],
            "empty": [part for part in ("db", "data") if not any(v["part"] == part and (v["there"] or v["services"]) for v in rows)]}


def order(pick):
    """Базы важнее, но маленькая вторая часть времени у них почти не отнимет, а после них его может не остаться."""
    size = {part: sum(v["bytes"] for v in pick["volumes"] if v["part"] == part) for part in ("db", "data")}
    return ["data", "db"] if size["data"] * 10 <= size["db"] else ["db", "data"]


def drop(pick, gone, why):
    """Выбор без этих томов. torn — части, рабочий файл которых теперь нужен не весь."""
    lost = [v for v in pick["volumes"] if v["dir"] in gone]
    return {**pick, "volumes": [v for v in pick["volumes"] if v["dir"] not in gone], "torn": sorted({*pick.get("torn", []), *(v["part"] for v in lost)}),
            "missed": pick["missed"] + [{"name": v["name"], "part": v["part"], "bytes": v["bytes"], "why": why} for v in lost]}


def worth_again(pick):
    """Копия на самом сервере взяла бы то, что не вошло в эту: у хранилища пределы свои, а место и время могли кончиться случайно."""
    left = LIMITS["local"]["data"] - sum(v["bytes"] for v in pick["volumes"] if v["part"] == "data")
    return any(m["why"] in ("no_space", "slow", "failed") or m["why"] == "too_big" and (m["part"] == "db" or m["bytes"] <= left) for m in pick["missed"])


def starts(file):
    """{папка тома: где он начинается} в tar, который мог оборваться на середине."""
    found = {}
    file.seek(0)
    try:
        with tarfile.open(fileobj=file, mode="r:") as tar:
            while member := next_member(tar):
                found.setdefault("/".join(member.name.split("/")[:2]), member.offset)
                tar.members = []
    except (tarfile.TarError, EOFError, ValueError, OSError, DataError):
        pass
    return found


def unread(folders, log):
    """Тома, на файлы которых жаловался tar: вместо того, что не прочиталось, он пишет нули или пропускает файл, а сам идёт дальше."""
    harmless = (": file changed as we read it", ": File removed before we read it")
    lines = [line for line in log.splitlines() if not line.endswith(harmless)]
    return {folder for folder in folders if any(line.startswith((f"tar: {folder}/", f"tar: {folder}:")) for line in lines)}


def seal(pick, part, file, why, log):
    """Выбор без испорченных томов. tar идёт по порядку, поэтому на обрыве том цел, если за ним уже начался следующий."""
    mine = [v["dir"] for v in pick["volumes"] if v["part"] == part]
    bad = unread(mine, log)
    if why != "failed" or not bad:
        found = starts(file)
        whole = [folder for folder, after in zip(mine, mine[1:]) if after in found]
        pick = drop(pick, {*mine} - {*whole} - bad, why)
    return drop(pick, bad, "failed")


def body(pick, part, file, out):
    """Тома из рабочего файла в поток."""
    spans = [(0, None)]
    if part in pick.get("torn", []):
        found = starts(file)
        after = dict(zip(found, [*list(found.values())[1:], file.seek(0, os.SEEK_END)]))
        spans = [(found[v["dir"]], after[v["dir"]]) for v in pick["volumes"] if v["part"] == part]
    for start, end in spans:
        file.seek(start)
        left = end - start if end is not None else None
        while left is None or left > 0:
            chunk = file.read(1 << 20 if left is None else min(left, 1 << 20))
            if not chunk:
                break
            out.write(chunk)
            left = left if left is None else left - len(chunk)
    if spans != [(0, None)]:
        out.write(bytes(2 * tarfile.BLOCKSIZE))


def fingerprint(salt, name, value):
    return hmac.new(bytes.fromhex(salt), f"{name}={value}".encode(), hashlib.sha256).hexdigest()


def secret_values(shared):
    """{служба/ПЕРЕМЕННАЯ: значение} — то, от чего зависит, откроются ли данные: пароли баз и ключи."""
    services = load(shared, "..", "compose.yml").get("services", {})
    return {f"{name}/{key}": str(value) for name, service in services.items() for key, value in (service.get("environment") or {}).items()
            if value not in (None, "") and (SECRET_NAME.search(key) or PASSWORDS.fullmatch(key))}


def ready_images(parts):
    return {name: s["image"] for name, s in parts["services"].items() if not s["built"]}


def about(shared, app, root, pick, part, number, halfway):
    parts, salt = load(shared, "parts.json"), secrets.token_hex(16)
    taken = {v["dir"] for v in pick["volumes"] if v["part"] == part}
    return {"airlok": "volumes", "format": FORMAT, "part": part, "parts": [p for p in ("db", "data") if any(v["part"] == p for v in pick["volumes"])],
            "app": app, "release": parts["release"], "images": ready_images(parts), "halfway": halfway, "copy": number, "at": int(time.time()),
            "salt": salt, "secrets": {name: fingerprint(salt, name, value) for name, value in secret_values(shared).items()},
            "missed": [m["name"] for m in pick["missed"] if m["part"] == part],
            "volumes": [{key: value for key, value in v.items() if key not in ("part", "there", "linked")} for v in describe(shared, app, root) if v["dir"] in taken]}


def head(found):
    """Опись записью tar, без конца архива: дальше в тот же поток идут тома."""
    text = json.dumps(found, ensure_ascii=False).encode()
    member = tarfile.TarInfo(VOLUMES)
    member.size, member.mode, member.mtime = len(text), 0o600, found["at"]
    raw = io.BytesIO()
    raw.write(member.tobuf(tarfile.PAX_FORMAT) + text + bytes(-len(text) % tarfile.BLOCKSIZE))
    return raw.getvalue()


REASONS = {"too_big": "больше предела для копии", "no_space": "на сервере не хватило места", "slow": "не успели за две минуты", "failed": "не удалось прочитать",
           "linked": "папка тома вынесена ссылкой на другой диск, такие Airlok не копирует", "gone": "на сервере нет этих данных"}


def report(pick, part, size, why):
    """Состав копии. Причину читает человек, поэтому в ней только слова."""
    if part in pick["empty"]:
        return {"part": part, "status": "absent", "bytes": 0, "reason": "", "what": "volumes"}
    missed = [m for m in pick["missed"] if m["part"] == part]
    missed += [{"name": v["name"], "part": part, "bytes": v["bytes"], "why": "failed"} for v in pick["volumes"] if v["part"] == part and not size]
    status, reason = "done", ""
    if not size:
        first = missed[0]["why"] if missed else "failed"
        status = first if first in ("too_big", "no_space") else "failed"
        reason = why or (f"на сервере пропали данные: {names([m['name'] for m in missed if m['why'] == 'gone'])}" if first == "gone" else REASONS[first])
    # Пропавшие — первыми: строк в составе не больше двадцати.
    rows = [{"name": m["name"], "bytes": m["bytes"], "why": "failed" if m["why"] == "linked" else m["why"]}
            for m in sorted(missed, key=lambda m: (m["why"] != "gone", -m["bytes"]))[:MAX_MISSED]]
    return {"part": part, "status": status, "bytes": size if status == "done" else 0, "reason": reason[:200], "what": "volumes", **({"missed": rows} if rows else {})}


def said_missed(pick, part):
    """«media — 41,0 ГБ, слишком большие»: одинаковые причины вместе."""
    found = {}
    for m in sorted((m for m in pick["missed"] if m["part"] == part), key=lambda m: -m["bytes"]):
        found.setdefault(m["why"], []).append(m["name"] if m["why"] in ("gone", "linked") else f"{m['name']} ({text_size(m['bytes'])})")
    return "; ".join(f"{names(rows)} — {REASONS[why]}" for why, rows in found.items())


def read_about(archive):
    """Опись из начала архива, проверенная: её писал другой сервер."""
    bad = "архив повреждён: у него неверная опись"
    try:
        with gzip.open(archive) as raw, tarfile.open(fileobj=raw, mode="r:") as tar:
            member = tar.next()
            if member is None or member.name != VOLUMES or not member.isreg() or member.size > MAX_ABOUT:
                raise DataError("эта копия снята, когда приложение работало без compose: в тома его служб она не ляжет")
            found = json.loads(tar.extractfile(member).read())
    except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error) as e:
        raise DataError(f"архив повреждён: {e}")
    except (MemoryError, RecursionError):
        raise DataError(bad)
    if not isinstance(found, dict) or found.get("airlok") != "volumes" or type(found.get("format")) is not int:
        raise DataError(bad)
    if found["format"] > FORMAT:
        raise DataError("копия сделана более новой версией Airlok: обновите его на этом сервере и повторите")
    texts = all(isinstance(found.get(key), str) for key in ("part", "app", "release", "copy", "salt")) and re.fullmatch(r"(?:[0-9a-f]{2}){1,64}", found["salt"])
    maps = all(isinstance(found.get(key), dict) and all(isinstance(v, str) for v in found[key].values()) for key in ("images", "secrets"))
    maps = maps and all(re.fullmatch(r"[0-9a-f]{64}", v) for v in found["secrets"].values())
    lists = all(isinstance(found.get(key), list) and all(isinstance(v, str) for v in found[key]) for key in ("parts", "missed"))
    if not (texts and maps and lists and isinstance(found.get("halfway"), bool) and type(found.get("at")) is int and 0 <= found["at"] < 1 << 40 and isinstance(found.get("volumes"), list)):
        raise DataError(bad)
    for row in found["volumes"]:
        ok = isinstance(row, dict) and all(isinstance(row.get(key), str) for key in ("name", "dir", "owner", "image", "source"))
        ok = ok and VOLUME.fullmatch(row["name"]) and row["dir"] == f"{found['app']}_{row['name']}/_data"
        ok = ok and all(type(row.get(key)) is int and 0 <= row[key] <= MAX_ID for key in ("uid", "gid"))
        ok = ok and isinstance(row.get("pg"), list) and all(type(v) is int for v in row["pg"])
        if not ok or not all(isinstance(row.get(key), list) and all(isinstance(v, str) for v in row[key]) for key in ("services", "homes")):
            raise DataError(bad)
    return found


def uncovered(before, after, copies, services):
    """Тома этих баз, которых нет в копии. У тома, которого у приложения ещё не было, и данных нет."""
    needed = {name for name in before.get("volumes", []) if {*services} & {*after["uses"].get(name, [])}}
    return sorted(needed - {v["name"] for found in copies for v in found["volumes"]})


def copies_of(folder):
    """[(копия, байт, тома в ней)]: копия — это оба архива, база и файлы из разных ночей друг другу не подходят."""
    found = {}
    for sub in ("", "before-deploy/"):
        for name in os.listdir(os.path.join(folder, sub)) if os.path.isdir(os.path.join(folder, sub)) else []:
            path, match = os.path.join(folder, sub, name), COPY.fullmatch(name)
            if not match or not stat.S_ISREG(os.lstat(path).st_mode):
                continue
            try:
                has = {v["name"] for v in read_about(path)["volumes"]}
            except DataError:
                has = set()
            size, others = found.get(sub + match[1], (0, set()))
            found[sub + match[1]] = size + os.path.getsize(path), others | has
    return [(name, size, has) for name, (size, has) in found.items()]


def surplus(copies, mine, new, keep, limit, room):
    """[(копия, удалить ли её велит место)]. У каждого вида свой счёт, а все вместе — не больше limit, и ещё одна такая же должна поместиться. Две последние
    остаются всегда, и две последние с каждым томом тоже: копия, куда база не поместилась, не замена той, где она есть. new — только что снятая: часы сервера
    могли уйти назад, и она показалась бы самой старой."""
    order = sorted(copies, key=lambda c: (c[0] == new, c[0].rpartition("/")[2], c[0]))
    safe = {new, keep, *(c[0] for c in order[-2:]), *(c[0] for name in mine for c in [c for c in order if name in c[2]][-2:])}
    count, gone = dict.fromkeys(MOST, 0), []
    for name, _, _ in reversed(order):
        kind = "before-deploy" if name.startswith("before-deploy/") else "manual" if name.endswith("-manual") else "nightly"
        count[kind] += 1
        if count[kind] > MOST[kind] and name not in safe:
            gone.append((name, 0))
    dropped = {name for name, _ in gone}
    total = sum(size for name, size, _ in order if name not in dropped)
    room += sum(size for name, size, _ in order if name in dropped)
    for name, size, _ in order:
        if total <= limit and room >= order[-1][1] * 3:
            break
        if name not in dropped | safe:
            gone.append((name, 1))
            total, room = total - size, room + size
    return gone


def owner_change(was, now, user):
    """Как сменить владельцев файлов тома: {прежний номер: новый} отдельно для пользователей и групп, или один владелец на всё."""
    if not now["there"]:
        # Том пропал с сервера, и посмотреть, чей он, не на чем.
        now = {**now, "uid": user[0], "gid": user[1]} if now["owner"] == "app" else {**now, "owner": was["owner"]}
    if was["owner"] != now["owner"]:
        return {"all": [now["uid"], now["gid"]]}
    if was["owner"] == "app":
        # Номер пользователя приложения на каждом сервере свой.
        return {"uid": {str(was["uid"]): now["uid"]}, "gid": {str(was["gid"]): now["gid"]}}
    # Тот же образ работает от того же пользователя. А папку от root новый образ мог ещё не занять.
    if was["image"] == now["image"] or 0 in (was["uid"], now["uid"]):
        return {}
    return {"uid": {str(was["uid"]): now["uid"]}, "gid": {str(was["gid"]): now["gid"]}}


def fits(was, mine):
    """Почему база не откроет эти файлы; пусто — откроет."""
    # Тем же образом эти файлы уже открывали. А что лежит в томе сейчас, неважно: новая версия могла перевести их в свой формат, ради этого копию и возвращают.
    if not was["pg"] or not mine["pg"] or was["image"] == mine["image"]:
        return ""
    if not set(was["pg"]) & set(mine["pg"]):
        return (f"в копии файлы PostgreSQL {was['pg'][-1]}, а у приложения сейчас PostgreSQL {mine['pg'][-1]}: другая версия их не откроет, и вернуть эту копию "
                "в приложение нельзя. Как достать данные из неё, подскажет поддержка: https://app.airlok.ru/support")
    # В официальном образе на alpine у postgres номер 70, в обычном — 999. Строки они сортируют по-разному, и индексы по тексту молча перестали бы находить записи.
    if was["uid"] != mine["uid"] and 70 in (was["uid"], mine["uid"]) and 0 not in (was["uid"], mine["uid"]):
        return (f"копия снята с образа {was['source'] or 'PostgreSQL'}, а сейчас у приложения {mine['source'] or 'другой'}: PostgreSQL в обычном образе и в образе alpine "
                "по-разному сортирует строки, и поиск по базе сломался бы. Верните в compose прежний образ, опубликуйте приложение и повторите")
    return ""


def compare_secrets(copy, shared):
    """(пароли баз, остальные): переменные, значения которых теперь другие."""
    now = secret_values(shared)
    other = sorted(name for name, print_ in copy["secrets"].items() if name in now and not hmac.compare_digest(print_, fingerprint(copy["salt"], name, now[name])))
    stores = {name for name, s in load(shared, "parts.json")["services"].items() if s["store"]}
    base = [name for name in other if name.partition("/")[0] in stores]
    return base, [name for name in other if name not in base]


def plan(shared, app, root, user, op, archives):
    """(план распаковки, предупреждения). archives — {часть: архив}."""
    parts = load(shared, "parts.json")
    now = {v["name"]: v for v in describe(shared, app, root)}
    copies = {part: read_about(path) for part, path in archives.items()}
    for part, copy in copies.items():
        if copy["part"] != part:
            raise DataError("архивы копии перепутаны: в одном лежит не то, что в нём должно быть")
    if len({(copy["copy"], copy["release"], copy["app"]) for copy in copies.values()}) != 1:
        raise DataError("архивы сняты в разное время: восстанавливать их вместе нельзя")
    first = next(iter(copies.values()))
    if op == "import" and set(first["parts"]) != set(copies):
        raise DataError("со старого места пришли не все данные")
    rows, unknown, orphans = [], [], []
    for part, copy in copies.items():
        for was in copy["volumes"]:
            mine = now.get(was["name"])
            if mine is None:
                (unknown if was["services"] else orphans).append(was["name"])
                continue
            problem = f"том {was['name']} вынесен ссылкой на другой диск, и заменить его целиком нельзя" if mine["linked"] else fits(was, mine)
            if problem:
                raise DataError(problem)
            rows.append({"name": was["name"], "part": part, "from": was["dir"], "dir": mine["dir"], "stage": f"{app}_{was['name']}/{STAGE}", "new": not mine["there"],
                         "homes": was["homes"], **owner_change(was, mine, user)})
    if op == "import" and unknown:
        raise DataError(f"на новом месте у приложения нет томов {names(unknown)}, а на старом в них лежат данные служб. Обычно так бывает, когда на новом месте другой код "
                        "или не заданы переменные, которые включают службу")
    if not rows:
        raise DataError("в копии нет ни одного тома этого приложения: она снята с другого проекта" if unknown or orphans else "в копии нет данных")
    base, other = compare_secrets(first, shared)
    notes = []
    if base and op == "import":
        raise DataError(f"у базы на новом месте другие значения {names([name.partition('/')[2] for name in base])}, а пароль записан в самих данных. "
                        "Уберите новое приложение вместе с данными и переезжайте ещё раз, а в окне переезда введите те же значения, что на старом месте")
    if base:
        notes.append(f"с тех пор изменились {names(base)}: база откроется со значениями из копии. Если приложение не войдёт в базу, верните прежние значения")
    if other:
        notes.append(f"отличаются значения {names(other)}: если ими зашифрованы данные, приложение их не прочитает")
    left = [name for name, v in now.items() if v["part"] in copies and v["there"] and name not in {row["name"] for row in rows}]
    if left:
        notes.append(f"в копии нет томов {names(left)}: в них остаются нынешние данные")
    if unknown + orphans:
        notes.append(f"тома {names(unknown + orphans)} есть в копии, но не у этой версии приложения: они не восстанавливаются")
    for part in set(first["parts"]) - set(copies):
        notes.append(f"восстанавливаются только {'файлы' if part == 'db' else 'базы'}, остальное остаётся нынешним: списки файлов в базе и сами файлы могут разойтись")
    return {"run": run_kind(parts, first["release"], first["images"], first["halfway"]), "at": first["at"], "volumes": rows}, notes


def run_kind(parts, release, images, halfway=False):
    """alive — та же версия, разовые службы своё уже сделали; all — данные от другой, и миграции нужны заново."""
    same = release.partition("_")[0] == parts["release"].partition("_")[0] and images == ready_images(parts)
    return "alive" if same and not halfway else "all"


def strayed(volumes, root):
    """Папки, где PostgreSQL завёл новую базу вместо того, чтобы открыть файлы из копии: он ищет их не там, где они лежат."""
    return [f"{v['name']}/{home}" for v in volumes if v["homes"] for home in sorted(set(postgres_homes(os.path.join(root, v["dir"]))) - set(v["homes"]))]


def keep(shared, root, op, names):
    """Записать, что прежние данные этих томов лежат рядом. Второе восстановление за сутки оставляет данные, которые были до первого: иначе оно стёрло бы
    единственный экземпляр того, что было на сайте. redo — вместо них рядом снова данные из копии."""
    parts, before, marks, volumes = load(shared, "parts.json"), kept(shared), owners_now(shared), []
    for full in names:
        info, name = os.stat(os.path.join(root, full, PREVIOUS, "_data")), full.partition("_")[2]
        volumes.append({"name": name, "dir": f"{full}/_data", "owner": marks.get(full) or parts["owners"].get(name, "image"), "uid": info.st_uid, "gid": info.st_gid,
                        "image": next((s["image"] for service, s in parts["services"].items() if service in parts.get("uses", {}).get(name, [])), "")})
    found = {"release": parts["release"], "images": ready_images(parts), "at": int(time.time()), "undone": op == "undo", "volumes": volumes}
    if op in ("undo", "redo") or not before or before["undone"]:
        return found
    known = {v["name"] for v in before["volumes"]}
    return {**before, "volumes": before["volumes"] + [v for v in volumes if v["name"] not in known]}


def kept(shared):
    try:
        return load(shared, "undo.json")
    except FileNotFoundError:
        return None


def undo(shared, app, root, user):
    before = kept(shared)
    if not before:
        raise DataError("возвращать нечего: данные этого приложения из копии не восстанавливали, или прошло больше суток")
    parts, now = load(shared, "parts.json"), {v["name"]: v for v in describe(shared, app, root)}
    rows = [{**v, "change": owner_change(v, now[v["name"]], user) if v["name"] in now else {}} for v in before["volumes"]]
    return {"op": "redo" if before["undone"] else "undo", "run": run_kind(parts, before["release"], before["images"]), "at": before["at"], "volumes": rows}


def reown(rows, root):
    for row in rows:
        change = row["change"]
        if "all" not in change and all(old == str(new) for key in change for old, new in change[key].items()):
            continue
        folder = os.path.join(root, os.path.dirname(row["dir"]), PREVIOUS, "_data")
        for path, dirs, files, fd in os.fwalk(folder):
            for name in [".", *files, *(d for d in dirs if stat.S_ISLNK(os.lstat(d, dir_fd=fd).st_mode))]:
                info = os.lstat(name, dir_fd=fd)
                uid, gid = change.get("all") or (change["uid"].get(str(info.st_uid), info.st_uid), change["gid"].get(str(info.st_gid), info.st_gid))
                if (uid, gid) != (info.st_uid, info.st_gid):
                    os.chown(name, uid, gid, dir_fd=fd, follow_symlinks=False)


def resting(parts, containers):
    """Разовые службы на образе базы: завели в ней пользователя и вышли. Не работали до замены данных — не обязаны и после."""
    states = by_service(containers)
    return sorted(name for name, s in parts["services"].items() if s["store"] and s["once"] and name in states and not states[name]["State"].get("Running"))


def fell_itself(state, since):
    """Контейнер запущен не раньше since и вышел с ошибкой сам. Остановили мы, не хватило памяти, отказал Docker — это не о файлах базы."""
    return (moment(state.get("StartedAt", "")) >= since and not state.get("Error") and not state.get("OOMKilled")
            and state.get("ExitCode", 0) not in (0, 137, 143))


def proven(parts, containers, now, memory, since=0):
    """(ответ, память для следующего вызова). Память: rest — что вернул resting, falls — сколько раз служба упала, пока другая база ещё запускалась.
    since — когда начали запуск, в котором docker compose отказал: контейнеры другой версии не в счёт, а упавшей базу признаём только наверняка."""
    states, falls, fell, slow = by_service(containers), {}, "", False
    for name in [name for name, s in parts["services"].items() if s["store"] and name not in [*parts["done"], *memory.get("rest", [])]]:
        found = states.get(name, {})
        if since and found.get("Config", {}).get("Image") != parts["services"][name]["image"]:
            found = {}
        state, count = found.get("State", {}), found.get("RestartCount") or 0
        said = f"служба {name} остановилась с кодом {state.get('ExitCode', 0)}"
        # Проверку здоровья писал автор, и она могла не проходить никогда: тогда верим тому, что база работает и не падает.
        enough = {"healthy": PROVEN_SECONDS if count > 2 else 0, "starting": STARTING_SECONDS}.get((state.get("Health") or {}).get("Status"), PROVEN_SECONDS)
        if state.get("Status") == "running" and not state.get("Restarting") and now.timestamp() - moment(state.get("StartedAt", "")) >= enough:
            continue
        if since and not fell_itself(state, since):
            falls[name], slow = 0, True
            continue
        if state.get("Status") in ("exited", "dead"):
            return said, memory
        falls[name] = count
        slow = slow or count <= 2
        if count - memory.get("falls", {}).get(name, 0) > 2:
            fell = fell or said
    if fell and not slow:
        return fell, memory
    return "wait" if falls else "ok", {**memory, "falls": falls} if slow else memory


class VolumeUnpacker(Unpacker):
    """Том распаковывает root: у его файлов разные владельцы. Ссылки как есть — читать их будет только контейнер, а сами по ним не ходим."""

    FILE_MODE, DIR_MODE = 0o777, 0o777 | stat.S_ISGID | stat.S_ISVTX

    def __init__(self, limit, row):
        super().__init__(limit, 0, "")
        self.row = row

    def own(self, name, member):
        if "all" in self.row:
            uid, gid = self.row["all"]
        else:
            uid, gid = self.row.get("uid", {}).get(str(member.uid), member.uid), self.row.get("gid", {}).get(str(member.gid), member.gid)
        os.chown(name, uid, gid, follow_symlinks=False)

    def link_fits(self, name, target):
        return bool(target) and "\0" not in target

    def linkable(self, mode):
        # rsync --link-dest и cp -al связывают и сами ссылки.
        return not stat.S_ISDIR(mode)

    def put(self, tar, member, name):
        # Docker подключил бы вместо тома то, куда ведёт ссылка.
        if name == "_data" and not member.isdir():
            raise DataError("в архиве вместо папки тома что-то другое")
        super().put(tar, member, name)

    def target(self, name):
        return within(name, self.row["from"])

    def special(self, member, name):
        if not member.isfifo():
            self.skipped.append(name)
            return
        self.clear(name)
        self.spend(0)
        os.mkfifo(name, 0o600)
        self.own(name, member)
        os.chmod(name, member.mode & 0o777)


def within(name, folder):
    """Путь внутри архива → путь в распакованном томе: _data и дальше."""
    path = inside(name)
    if path != folder and not path.startswith(folder + "/"):
        raise DataError(f"в архиве путь за пределы тома: {name[:200]!r}")
    return "_data" + path[len(folder):]


def unpack(rows, archive, root, limit):
    """Папки — рядом с нынешними, на том же диске. Пропущенные устройства — в ответ."""
    limit_memory()
    by_folder, fds, skipped = {row["from"]: row for row in rows}, {}, []
    current, finished = None, set()
    with open(archive, "rb") as f:
        for row in rows:
            stage = os.path.join(root, row["stage"])
            os.mkdir(stage, 0o700)
            fds[row["from"]] = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        os.umask(0o022)

        def close():
            if current is not None:
                current.finish()
                skipped.extend(current.skipped)
                finished.add(current.row["from"])

        def add(tar, member):
            nonlocal current
            if member.name == VOLUMES:
                return
            folder = "/".join(inside(member.name).split("/")[:2])
            if folder not in by_folder:
                return
            if current is None or current.row["from"] != folder:
                close()
                if folder in finished:
                    raise DataError("архив повреждён: тома в нём вперемешку")
                os.fchdir(fds[folder])
                # Второй замок к проверке путей: ошибка в ней не выведет запись из папки этого тома.
                if os.geteuid() == 0:
                    os.chroot(".")
                current = VolumeUnpacker(limit if current is None else current.left, by_folder[folder])
            current.put(tar, member, within(member.name, folder))

        each_member(f, add, close)
    if finished != set(by_folder):
        raise DataError("архив обрезан: в нём не все тома из описи")
    return skipped


def on_this_disk(shared, app, root, kind, free):
    rows = describe(shared, app, root)
    there = [v for v in rows if v["there"]]
    sizes = disk_usage(root, [v["dir"] for v in there]) if there else {}
    sqlite = {v["name"] for v in there if v["part"] == "data" and has_sqlite(os.path.join(root, v["dir"]))}
    return choose(rows, sizes, sqlite, kind, free)


def main(argv):
    op, args = argv[1] if len(argv) > 1 else "", argv[2:]
    try:
        if op == "who" and len(args) == 2:
            for row in who(args[0], args[1], json.load(sys.stdin)):
                print(*row, sep="\t")
        elif op == "choose" and len(args) == 6:
            pick = on_this_disk(*args[:4], int(args[4]))
            save(pick, args[5])
            print(pick["mode"])
        elif op == "order" and len(args) == 1:
            print(*order(load(args[0])))
        elif op == "dirs" and len(args) == 2:
            for v in load(args[0])["volumes"]:
                if v["part"] == args[1]:
                    print(v["dir"])
        elif op == "bytes" and len(args) == 2:
            print(sum(v["bytes"] for v in load(args[0])["volumes"] if v["part"] == args[1]))
        elif op == "seal" and len(args) == 5:
            with open(args[2], "rb") as f, open(args[4], encoding="utf-8", errors="replace") as log:
                save(seal(load(args[0]), args[1], f, args[3], log.read()), args[0])
        elif op == "body" and len(args) == 3:
            # Читатель закрылся — место кончилось, и об этом скажет он сам.
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
            with open(args[2], "rb") as f:
                body(load(args[0]), args[1], f, sys.stdout.buffer)
        elif op == "missed" and len(args) == 2:
            print(said_missed(load(args[0]), args[1]), end="")
        elif op == "trim" and len(args) == 3:
            pick = load(args[0])
            mine = [v["dir"] for v in pick["volumes"] if v["part"] == args[1]]
            save(drop(pick, {*mine[-1:]}, args[2]), args[0])
        elif op == "again" and len(args) == 1:
            return 0 if worth_again(load(args[0])) else 1
        elif op == "head" and len(args) == 7:
            sys.stdout.buffer.write(head(about(*args[:3], load(args[3]), args[4], args[5], args[6] == "1")))
        elif op == "report" and len(args) == 4:
            # Без пробелов, как у part_mark: part_cut ищет часть по этой записи.
            print(json.dumps(report(load(args[0]), args[1], int(args[2]), args[3]), ensure_ascii=False, separators=(",", ":")))
        elif op == "plan" and len(args) > 6:
            limit_memory()
            found, notes = plan(*args[:3], [int(n) for n in args[3].split(":")], args[4], dict(arg.split("=", 1) for arg in args[6:]))
            save({**found, "notes": notes}, args[5])
            for row in found["volumes"]:
                print(row["name"], int(row["new"]), sep="\t")
        elif op == "notes" and len(args) == 1:
            for note in load(args[0])["notes"]:
                print(note)
        elif op in ("run", "op") and len(args) == 1:
            print(load(args[0])[op])
        elif op == "strayed" and len(args) == 2:
            print(names(strayed(load(args[0])["volumes"], args[1])), end="")
        elif op == "label" and len(args) == 1:
            print(time.strftime("%d.%m.%Y %H:%M", time.localtime(load(args[0])["at"])))
        elif op == "unpack" and len(args) == 5:
            rows = [row for row in load(args[0])["volumes"] if row["part"] == args[1]]
            skipped = unpack(rows, args[2], args[3], int(args[4])) if rows else []
            if skipped:
                print(f"устройства из копии не восстановлены: {names([s[:100] for s in skipped])}")
        elif op == "keep" and len(args) > 3:
            save(keep(args[0], args[1], args[2], args[3:]), os.path.join(args[0], "undo.json"))
        elif op == "undo" and len(args) == 5:
            found = undo(*args[:3], [int(n) for n in args[3].split(":")])
            save({**found, "notes": []}, args[4])
            for row in found["volumes"]:
                print(row["name"], 0, sep="\t")
        elif op == "reown" and len(args) == 2:
            reown(load(args[0])["volumes"], args[1])
        elif op == "uncovered" and len(args) > 3:
            archives = [path for path in (f"{args[2]}.{part}.tar.gz" for part in ("db", "data")) if os.path.isfile(path)]
            print(names(uncovered(load(args[0], "parts.json"), load(args[1]), [read_about(path) for path in archives], args[3:])), end="")
        elif op == "surplus" and len(args) == 4:
            limit_memory()
            keep_copy = first_bytes(os.path.join(args[0], "keep-copy"), 100).decode(errors="replace").strip()
            for name, tight in surplus(copies_of(os.path.join(args[0], "backups")), load(args[0], "parts.json")["volumes"], args[1], keep_copy, int(args[2]), int(args[3])):
                print(name, tight, sep="\t")
        elif op == "resting" and len(args) == 2:
            save({"rest": resting(load(args[0], "parts.json"), json.load(sys.stdin))}, args[1])
        elif op == "proven" and len(args) == 3:
            answer, memory = proven(load(args[0], "parts.json"), json.load(sys.stdin), datetime.now(timezone.utc), load(args[1]) if os.path.exists(args[1]) else {}, int(args[2]))
            save(memory, args[1])
            print(answer)
        else:
            sys.exit("\n".join(line.rstrip() for line in __doc__.strip().splitlines()[3:-2]))
    except DataError as e:
        sys.exit(str(e))
    except OSError as e:
        sys.exit("на диске кончилось место" if e.errno in (errno.ENOSPC, errno.EDQUOT) else str(e))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
