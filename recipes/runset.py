#!/usr/bin/env python3
"""Настройки запуска, которых нет в airlok.yml: порт, постоянная папка и служба-сайт compose. Их задают в дашборде или командой
airlokctl settings, когда проект чужой и файл в него не положить. Заполненное здесь главнее airlok.yml.

Запоминаются в shared/settings.json: публикация с самого сервера и по webhook берёт их оттуда.

    runset.py clean         — настройки из команды дашборда (JSON в stdin) в том виде, в каком их хранят; не подошли — причина и код 1
    runset.py get ИМЯ       — запомненные, JSON
    runset.py save ИМЯ JSON — запомнить
    runset.py data НАСТРОЙКИ — постоянная папка из настроек
    runset.py code КАТАЛОГ ПУТЬ VOLUMES WORKDIR — код среди файлов папки: первый найденный файл; папку, которую образ сам объявил томом, не смотрим,
                              если рабочая папка не внутри неё
    runset.py covers VOLUMES WORKDIR — том образа, внутри которого его рабочая папка
    runset.py place КАТАЛОГ ПУТЬ — завести в выпуске папку, вместо которой подключится постоянная
    runset.py plan ПУТИ VOLUMES MOUNTS WORKDIR ПАПКА ЗАГРУЗКИ [ТОМ ПУТЬ]… — что сделать с данными до смены версии (см. plan)
    runset.py mounts COMPOSE.YML ФАЙЛ — что было подключено приложению, если контейнера уже нет: как в Mounts у Docker
    runset.py stale MOUNTS COMPOSE.YML ПАПКА — «stale», если контейнер не от той версии, что в compose.yml (см. stale)
    runset.py remember ФАЙЛ MOUNTS — запомнить тома приложения (app.mounts); напечатать «ТОМ ПУТЬ volume|bind» о тех, на чьё место подключили другое
    runset.py names ФАЙЛ [MOUNTS] — имена запомненных томов и подключённых сейчас
    runset.py attach ФАЙЛ ТОМ ПУТЬ — назвать том в compose.yml
    runset.py attach ФАЙЛ MOUNTS — назвать в compose.yml все тома приложения
    runset.py report НАСТРОЙКИ [поле=значение]… — рассказ о запуске для дашборда; works=ФАЙЛ — прежний рассказ
    runset.py loose РАССКАЗ — папки с данными, которые не попадают в копии
    runset.py stuck РАССКАЗ — такие же папки, которые и постоянной не сделать
    runset.py failed ФАЙЛ РАССКАЗ VOLUMES COMPOSE.YML [COVERS] — рассказ, если публикация не удалась и работает прежняя версия
    runset.py works ФАЙЛ    — настройки, с которыми работает приложение, из рассказа о его запуске
"""
import contextlib
import hashlib
import json
import os
import re
import sys

# Файл запускают от root прямо из клона рецептов: __pycache__ там ни к чему.
sys.dont_write_bytecode = True

import strict  # noqa: E402

DATA_DIR = "/data"
KEYS = ("port", "data", "service")
PATH = re.compile(r"(/[A-Za-z0-9_.-]+)+")
SERVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")
MAX_PATH = 200
MAX_TEXT = 4096
# Те же списки — в internal/apprun дашборда: там об ошибке говорят сразу, а решает сервер.
SYSTEM_DIRS = (
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp",
    "/usr/bin", "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libexec", "/usr/local/bin", "/usr/local/lib", "/usr/local/sbin", "/usr/sbin",
    "/var/run", "/var/tmp")
# Целиком их занимать нельзя, а папку внутри — можно.
SHARED_DIRS = ("/app", "/home", "/opt", "/srv", "/usr", "/usr/local", "/usr/share", "/usr/src", "/var", "/var/lib", "/var/log", "/var/www")
# Как у папок compose (composefile.py): по таким файлам видно, что в папке код, а не данные.
CODE_FILES = re.compile(r"\.(py|js|mjs|cjs|ts|tsx|jsx|vue|svelte|php|rb|go|rs|java|kt|cs|ex|exs)$|(^|/)(package\.json|requirements\.txt|Dockerfile)$")
# Кэш и журналы образ часто объявляет томом, но данными они не бывают.
NOT_DATA = ("/var/cache", "/var/log")
TEMPORARY = ("/dev", "/proc", "/run", "/sys", "/tmp", "/var/run", "/var/tmp")
MAX_VOLUMES = 8
MAX_SERVICES = 60
MAX_PORTS = 10


class Bad(Exception):
    """Настройка не подходит; текст увидит человек."""


def inside(path, folder):
    return path == folder or path.startswith(folder + "/")


def clean_path(path):
    if not isinstance(path, str):
        raise Bad("постоянная папка: нужен путь")
    if not path:
        return ""
    path = path.rstrip("/") or "/"
    if len(path) > MAX_PATH or not PATH.fullmatch(path) or any(part in (".", "..") for part in path.split("/")):
        raise Bad("постоянная папка: нужен полный путь внутри контейнера, например /app/data. Годятся латиница, цифры, точка, дефис и подчёркивание, без «..»")
    if path in SHARED_DIRS or any(inside(path, folder) for folder in SYSTEM_DIRS):
        raise Bad(f"постоянная папка: {path} — системная папка или папка с кодом. Нужна отдельная, например /app/data")
    return path


def clean_port(port):
    # bool — тоже int, а true портом не бывает.
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise Bad("порт: нужно число от 1 до 65535")
    return port


def clean(data):
    """Настройки без пустых полей. Незнакомое поле — отказ: молча потерянная настройка — это приложение без своих данных."""
    if not isinstance(data, dict):
        raise Bad("настройки запуска не разобрать")
    extra = sorted(str(key)[:40] for key in data if key not in KEYS)
    if extra:
        raise Bad(f"этот агент не знает настройки запуска {', '.join(map(repr, extra[:5]))}: обновите его и опубликуйте снова")
    service = data.get("service", "")
    if not isinstance(service, str) or service and not SERVICE.fullmatch(service):
        raise Bad("служба-сайт: нужно имя службы из compose.yml")
    found = {"port": clean_port(data.get("port", 0)), "data": clean_path(data.get("data", "")), "service": service}
    return {key: value for key, value in found.items() if value}


def parse(text):
    try:
        data = json.loads(text) if len(text) <= MAX_TEXT else None
    except ValueError:
        data = None
    return clean(data)


def dump(settings):
    return json.dumps(settings, sort_keys=True, separators=(",", ":"))


def load(app):
    """Запомненные настройки приложения; нет файла — пустые. Испорченный файл — ошибка: без папки приложение не увидело бы данных."""
    path = strict.shared_file(app, "settings.json")
    try:
        with open(path, encoding="utf-8") as f:
            return parse(f.read(MAX_TEXT + 1))
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, Bad) as e:
        raise Bad(f"{path} не прочитать ({e}). Задайте настройки запуска заново: sudo airlokctl settings {app}") from e


def save(app, settings):
    if not strict.APP_NAME.fullmatch(app):
        raise Bad(f"некорректное имя приложения: {repr(app)[:60]}")
    path = strict.shared_file(app, "settings.json")
    try:
        strict.write_atomic(path, dump(settings) + "\n", 0o600)
        # Порт, найденный при прежних настройках, к новым не относится.
        with contextlib.suppress(FileNotFoundError):
            os.unlink(strict.shared_file(app, "listen"))
    except OSError as e:
        raise Bad(f"настройки запуска не сохранить: {e.strerror}") from e


def describe(settings):
    """Настройки словами: их читает человек перед тем, как разрешить."""
    names = {"port": "порт", "data": "постоянная папка", "service": "служба-сайт"}
    return ", ".join(f"{names[key]} {settings[key]}" for key in KEYS if settings.get(key)) or "нет, как в airlok.yml"


def code_in(folder):
    """Файл с кодом в папке: постоянная папка закрыла бы его, и новые версии до приложения не доходили бы."""
    for root, dirs, files in os.walk(folder):
        dirs.sort()
        for name in sorted(files):
            if CODE_FILES.search(name):
                return os.path.relpath(os.path.join(root, name), folder)
    return ""


def place(root, path):
    """Папка внутри выпуска: код подключён только для чтения, и сам Docker её там не создаст. По ссылкам не ходим: их кладёт сборка
    проекта, а мы здесь root."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.strip("/").split("/"):
            try:
                os.mkdir(part, 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            try:
                inner = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                raise Bad(f"постоянная папка: в проекте на месте {part} файл или ссылка, а нужна обычная папка. Выберите другой путь") from e
            os.close(fd)
            fd = inner
    finally:
        os.close(fd)


def usable(path):
    try:
        return clean_path(path)
    except Bad:
        return ""


def declared_in(volumes):
    return {path.rstrip("/") or "/" for path in volumes or {}}


def plan(paths, volumes=None, mounts=(), workdir="", folder="", copied=(), was_on=True, memory=(), uploads=""):
    """Что сделать с данными до смены версии: строки «from ТОМ ПУТЬ» — эти файлы приложение пишет сейчас и должно найти их в постоянной
    папке; «fresh ПУТЬ» — постоянную папку отсюда убирают; «keep ТОМ ПУТЬ» — здесь должен остаться этот том; «under ТОМ ГДЕ ПОДПАПКА» — новая папка
    закроет подпапку того, что уже подключено («-» — самой постоянной); «cover ТОМ ГДЕ ПОДПАПКА» — её закроют загрузки; «lost ТОМ ПУТЬ» — новой версии этот
    том не подключат; «moved ПУТЬ» — здесь постоянная папка была, а теперь она в другом месте; «bound ПУТЬ ПАПКА» — сюда руками подключили папку
    сервера, и новая версия её не увидит. Docker Compose новому контейнеру сам отдаёт всё, что у прежнего было
    подключено по пути из VOLUME, даже папку сервера: убранная осталась бы на месте, но выпала из копий. А тома он отдаёт не всегда: ни без прежнего контейнера, ни когда в образе
    VOLUME записан с косой чертой на конце. Поэтому свои тома называем сами.

    volumes — Config.Volumes образа, mounts — Mounts работающего контейнера, folder — постоянная папка на сервере, copied — «ТОМ ПУТЬ»
    переноса, который ещё не подтвердила удачная публикация: главный — том. was_on — папку подключал сам Airlok, memory — где данные
    лежали раньше (app.mounts), uploads — куда подключатся загрузки."""
    declared = declared_in(volumes)
    hidden = next((path for path in paths if path != DATA_DIR and workdir and inside(workdir.rstrip("/"), path) and path not in declared), "")
    if hidden:
        raise Bad(f"постоянная папка: в {hidden} лежит код приложения, и она закрыла бы его. Выберите отдельную папку, например {workdir.rstrip('/')}/data")
    now = {m["Destination"]: m for m in mounts or ()}
    now.update({path: {"Type": "volume", "Name": name} for name, path in copied})
    asleep = {m["Destination"]: m for m in memory if m["Destination"] not in now}
    kept = [f"from {m['Name']} {path}" for path in paths for m in [now.get(path) or asleep.get(path) or {}] if m.get("Type") == "volume"]
    under = [f"under {m['Name'] if m['Type'] == 'volume' else '-'} {at} {path[len(at):]}" for path in paths if path not in now
             for at, m in sorted(now.items()) if at != path and inside(path, at) and (m.get("Type") == "volume" or m.get("Source") == folder)]
    # Постоянную папку могли убрать из airlok.yml ещё при прежнем агенте: приложение ею так и пользуется, не отнимаем.
    gone = [path for path in sorted(declared - set(paths)) if was_on and now.get(path, {}).get("Type") == "bind" and now[path].get("Source") == folder]
    known, app = {**asleep, **now}, os.path.dirname(os.path.dirname(folder))
    left = [(path, m) for path, m in sorted(known.items()) if path not in paths and path != uploads and m.get("Type") == "volume"]
    keep = [f"keep {m['Name']} {path}" for path, m in left if path in declared]
    lost = [f"lost {m['Name']} {path}" for path, m in left if path not in declared and path in now]
    moved = [f"moved {path}" for path, m in sorted(now.items()) if paths and path not in paths and m.get("Type") == "bind" and m.get("Source") == folder]
    bound = [f"bound {path} {m['Source']}" for path, m in sorted(now.items())
             if m.get("Type") == "bind" and not inside(m["Source"], app) and (path in paths or path not in declared)]
    at = max((at for at in known if uploads and inside(uploads, at)), key=len, default="")
    cover = [f"cover {known[at]['Name'] if known[at]['Type'] == 'volume' else '-'} {at} {uploads[len(at):] or '/.'}"
             ] if at and (known[at]["Type"] == "volume" or known[at].get("Source") == folder) else []
    return bound + cover + under + kept + keep + lost + moved + [f"fresh {path}" for path in gone]


def remember(old, live):
    """Тома приложения по путям: подключённые сейчас и те, на чьё место ничего другого не подключили."""
    now = {m["Destination"] for m in live}
    return [{"Type": "volume", "Name": m["Name"], "Destination": m["Destination"]} for m in live if m["Type"] == "volume"] + [
        m for m in old if m["Destination"] not in now]


def displaced(old, live):
    """Запомненные тома, на чьё место подключили другое: «ТОМ ПУТЬ volume|bind». Больше о них нигде не записано."""
    now = {m["Destination"]: m for m in live}
    names = {m.get("Name") for m in live}
    return [f"{m['Name']} {m['Destination']} {now[m['Destination']]['Type']}" for m in old if m["Destination"] in now and m["Name"] not in names]


def mounts_in(text):
    """Что подключает приложению compose.yml, который написал сам Airlok, — в виде Mounts у docker inspect. Тома, имени которых в файле нет, пропускаем."""
    lines = text.splitlines()
    names = {m[1]: m[2] for m in re.finditer(r"^  ([\w.-]+):\n    external: true\n    name: ([\w.-]+)$", text, re.M)}
    found = []
    for line in lines[lines.index("    volumes:") + 1:] if "    volumes:" in lines else []:
        mount = re.fullmatch(r"      - ([^:]+):([^:]+)(?::ro)?", line)
        if not mount:
            break
        if mount[1].startswith("/"):
            found.append({"Type": "bind", "Source": mount[1], "Destination": mount[2]})
        elif mount[1] in names:
            found.append({"Type": "volume", "Name": names[mount[1]], "Destination": mount[2]})
    return found


def stale(mounts, text, folder):
    """Контейнер отменённой версии пишет в постоянную папку там, где у прежней, судя по compose.yml, том. Папки, о которой compose.yml молчит, мало:
    её могли убрать из airlok.yml, а по пути из VOLUME Compose отдал её и новому контейнеру."""
    ours = {m["Destination"]: m for m in mounts_in(text)}
    return any(m.get("Source") == folder and ours.get(m["Destination"], m).get("Source") != folder for m in mounts)


def attach(text, volume, path):
    """compose.yml, где том назван по имени: иначе Docker Compose взял бы то, что подключено прежнему контейнеру, а без него — новый пустой том."""
    lines, key = text.splitlines(), "kept-" + hashlib.sha256(volume.encode()).hexdigest()[:12]
    mount = f"      - {key}:{path}"
    if any(line.startswith("      - ") and line.split(":")[1:2] == [path] for line in lines):
        return text
    if "    volumes:" in lines:
        lines.insert(lines.index("    volumes:") + 1, mount)
    else:
        at = next((i for i, line in enumerate(lines) if line.startswith("    mem_limit:")), None)
        if at is None:
            raise Bad("настройки запуска прежней версии не разобрать: compose.yml меняли вручную. Опубликуйте один раз без постоянной папки — "
                      "Airlok запишет этот файл заново, — потом включите её снова")
        lines[at:at] = ["    volumes:", mount]
    if f"  {key}:" not in lines:
        if "volumes:" not in lines:
            lines.append("volumes:")
        at = lines.index("volumes:") + 1
        lines[at:at] = [f"  {key}:", "    external: true", f"    name: {volume}"]
    return "\n".join(lines) + "\n"


def loose_in(volumes, paths):
    """Какие из путей VOLUME не попадают в копии: туда не подключены ни постоянная папка, ни загрузки."""
    loose = []
    for path in sorted(volumes):
        path = usable(path)
        if path and path not in (*paths, *loose) and not any(inside(path, folder) for folder in NOT_DATA):
            loose.append(path)
    return loose[:MAX_VOLUMES]


def stuck_in(volumes, paths):
    """Пути VOLUME, которые в копии не попадают, а постоянной папкой не станут: это /srv, /home и другие папки, занимать которые нельзя."""
    whole = {path.rstrip("/") for path in volumes}
    return [path for path in sorted(whole) if len(path) <= MAX_PATH and PATH.fullmatch(path) and not usable(path) and path not in paths
            and not {".", ".."} & set(path.split("/")) and not any(inside(path, folder) for folder in (*NOT_DATA, *TEMPORARY))][:MAX_VOLUMES]


def report(settings, build, port="", file_port="", file_data="", file_service="", service="", paths="", volumes="", services="", since="", covers=""):
    """Как запущено приложение и откуда это взялось. port и service — что действует, paths — куда подключена постоянная папка и загрузки,
    volumes — Config.Volumes образа: чего из него нет в paths, то не попадает в копии (в stuck — то, что и постоянной папкой не сделать).
    since — когда файлы приложения перенесли в папку из тома: в копиях старше папка пустая. covers — том образа, который закрывает код:
    данными его не называем."""
    paths = paths.split()
    asked = {"port": int(file_port or 0), "data": file_data == "1", "service": file_service}
    chosen = settings.get("data", "")
    declared, covers = json.loads(volumes or "null") or {}, covers.rstrip("/")
    found = {"build": build, "port": int(port or 0), "data": chosen if chosen in paths else DATA_DIR if DATA_DIR in paths else "", "since": since,
             "service": service, "settings": settings, "file": {key: value for key, value in asked.items() if value},
             "volumes": [path for path in loose_in(declared, paths) if path != covers], "stuck": [path for path in stuck_in(declared, paths) if path != covers],
             "services": [{**item, "ports": item.get("ports", [])[:MAX_PORTS]} for item in json.loads(services or "[]")[:MAX_SERVICES]]}
    return {key: value for key, value in found.items() if value or key in ("settings", "file")}


def failed(works, new, volumes=None, mounts=(), covers=""):
    """Рассказ о неудачной публикации, после которой работает прежняя версия: действуют её настройки, а новое — только что можно выбрать. Что не
    попадает в копии, считаем по ней же: по этому списку дашборд решает, переедут ли данные. mounts — из её compose.yml, volumes — VOLUME нового образа,
    covers — его том, который закрывает код."""
    known = {key: new[key] for key in ("build", "file", "services") if key in new}
    connected = [m["Destination"] for m in mounts if m["Type"] == "bind"]
    folder = next((m["Destination"] for m in mounts if m["Type"] == "bind" and m["Source"].endswith("/shared/data")), "")
    # Прежний агент о запуске не рассказывал.
    works = works or {"settings": {}, **({"data": folder} if folder else {})}
    declared = {*works.get("volumes", ()), *works.get("stuck", ()), *(path for path in volumes or () if path.rstrip("/") != covers.rstrip("/"))}
    taken = [*connected, works.get("data", "")]
    found = {**works, **known, "volumes": loose_in(declared, taken), "stuck": stuck_in(declared, taken)}
    return {key: value for key, value in found.items() if value or key not in ("volumes", "stuck")}


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def read_mounts(path):
    """Тома, которые записал remember."""
    try:
        return json.loads(read_text(path) or "[]")
    except ValueError:
        return []


def main(argv):
    try:
        if argv == ["clean"]:
            print(dump(parse(sys.stdin.read(MAX_TEXT + 1))))
        elif len(argv) == 2 and argv[0] == "get":
            print(dump(load(argv[1])))
        elif len(argv) == 3 and argv[0] == "save":
            save(argv[1], parse(argv[2]))
        elif len(argv) == 2 and argv[0] == "data":
            print(parse(argv[1]).get("data", ""))
        elif len(argv) == 5 and argv[0] == "code":
            print("" if argv[2] in declared_in(json.loads(argv[3])) and not inside(argv[4], argv[2]) else code_in(argv[1]))
        elif len(argv) == 3 and argv[0] == "covers":
            print(next((path for path in sorted(declared_in(json.loads(argv[1]))) if argv[2] and inside(argv[2].rstrip("/"), path)), ""))
        elif len(argv) == 3 and argv[0] == "place":
            place(argv[1], argv[2])
        elif len(argv) >= 7 and argv[0] == "plan":
            shared = os.path.dirname(argv[5])
            # Публикация с папкой могла не удаться, а приложение — остаться работать: run.json о ней не знает.
            was_on = bool((read_json(os.path.join(shared, "run.json")) or {}).get("data")) or any(
                m.get("Source") == argv[5] for m in mounts_in(read_text(os.path.join(os.path.dirname(shared), "compose.yml"))))
            print("\n".join(plan(argv[1].split(), json.loads(argv[2]), json.loads(argv[3]), argv[4], argv[5], [tuple(item.split(" ", 1)) for item in argv[7:]],
                                 was_on, read_mounts(os.path.join(shared, "app.mounts")), argv[6])))
        elif len(argv) == 3 and argv[0] == "mounts":
            found = mounts_in(read_text(argv[1]))
            places = {m["Destination"] for m in found}
            print(json.dumps(found + [m for m in read_mounts(argv[2]) if m["Destination"] not in places], separators=(",", ":")))
        elif len(argv) == 4 and argv[0] == "stale":
            print("stale" if stale(json.loads(argv[1]), read_text(argv[2]), argv[3]) else "")
        elif len(argv) == 3 and argv[0] == "remember":
            old, live = read_mounts(argv[1]), json.loads(argv[2])
            try:
                strict.write_atomic(argv[1], json.dumps(remember(old, live)) + "\n", 0o600)
            except OSError as e:
                raise Bad(f"{argv[1]} не записать: {e.strerror}") from e
            print("\n".join(displaced(old, live)))
        elif len(argv) in (2, 3) and argv[0] == "names":
            print("\n".join(dict.fromkeys(m["Name"] for m in read_mounts(argv[1]) + json.loads(argv[2] if argv[2:] else "[]") if m["Type"] == "volume")))
        elif len(argv) in (3, 4) and argv[0] == "attach":
            with open(argv[1], encoding="utf-8") as f:
                text = f.read()
            for name, path in [(argv[2], argv[3])] if argv[3:] else [(m["Name"], m["Destination"]) for m in json.loads(argv[2]) if m["Type"] == "volume"]:
                text = attach(text, name, path)
            strict.write_atomic(argv[1], text, 0o600)
        elif len(argv) >= 2 and argv[0] == "report":
            fields = dict(item.split("=", 1) for item in argv[2:])
            works = read_json(fields.pop("works", "")) or {}
            print(json.dumps(report(parse(argv[1]), **{"since": str(works.get("since", "")), **fields}), ensure_ascii=False))
        elif len(argv) == 2 and argv[0] == "loose":
            print(", ".join(json.loads(argv[1] or "{}").get("volumes", [])))
        elif len(argv) == 2 and argv[0] == "stuck":
            print(", ".join(json.loads(argv[1] or "{}").get("stuck", [])))
        elif len(argv) in (5, 6) and argv[0] == "failed":
            print(json.dumps(failed(read_json(argv[1]), json.loads(argv[2]), json.loads(argv[3] or "null"), mounts_in(read_text(argv[4])), *argv[5:]),
                             ensure_ascii=False))
        elif len(argv) == 2 and argv[0] == "works":
            print(dump(clean((read_json(argv[1]) or {}).get("settings", {}))))
        else:
            sys.exit(__doc__.split("\n\n", 2)[2])
    except Bad as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main(sys.argv[1:])
