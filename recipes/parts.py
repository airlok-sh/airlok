#!/usr/bin/env python3
"""Приложение из compose на сервере: что собрать и скачать, наш compose.yml, тома и состояние служб. Docker зовёт parts.sh, здесь только
данные; РАБОТА — его временная папка с plan.json (план composefile.py), pins и images/СЛУЖБА.json (docker image inspect).

    parts.py builds РАБОТА                    — сборки: служба, папка, Dockerfile, стадия, имена аргументов со значениями человека, число аргументов и
                                                сами аргументы, через нулевой байт
    parts.py ready РАБОТА ПРЕЖНИЕ ВОЗВРАТ     — готовые образы: имя, чем он был в прошлый раз, 1 — его и оставить; 2 — таким он был у версии, к которой
                                                возвращаются (её parts.json, а если это не возврат, то пустая строка)
    parts.py dockerfiles РАБОТА               — Dockerfile всех сборок, по одному в строке
    parts.py secrets РАБОТА ВЫПУСК            — значения переменных и файлов секретов файлом *.env
    parts.py refs РАБОТА                      — образы служб: служба, 0 и готовый образ или 1 и служба, по имени которой назван собранный
    parts.py site РАБОТА                      — порт сайта, его служба и 1, если порт назвал автор, в compose или в Dockerfile
    parts.py render РАБОТА ФАЙЛЫ имя=значение… — compose.yml и parts.json в РАБОТА, файлы секретов — в ФАЙЛЫ; в ответ — предупреждения
    parts.py volumes РАБОТА                   — тома: имя, владелец (см. owners), папка с начальными файлами, 1 — только для этой сборки, число служб и о
                                                каждой — путь в контейнере и образ
    parts.py owners СЛУЖБЫ                    — том и кому принадлежат его файлы: app — пользователю приложения, image — как решил образ, номера — так
                                                сказано в compose
    parts.py owners-save ПАПКА ФАЙЛ           — записать владельцев всех файлов; owners-load — вернуть их. Службы в это время стоят
    parts.py home ПОЛЬЗОВАТЕЛЬ                — его домашняя папка по /etc/passwd образа в stdin
    parts.py bases ПРЕЖНИЕ СЛУЖБЫ             — у каких баз сменился образ: служба, прежний, новый через табуляцию
    parts.py check РАБОТА ПАПКА…              — прочёл ли Docker в нашем файле то же самое (docker compose config в stdin) и только ли эти папки
    parts.py state СЛУЖБЫ [СЛУЖБА]            — с какими службами беда (docker inspect в stdin): служба, вид, причина через табуляцию
    parts.py report ПРИЛОЖЕНИЯ ИМЯ            — службы приложения для дашборда (docker inspect в stdin): JSON одной строкой
    parts.py done СЛУЖБЫ                      — записать в СЛУЖБЫ, какие из них закончили своё и больше не нужны (docker inspect в stdin)
    parts.py undone СЛУЖБЫ СЛУЖБА             — она снова работает
    parts.py unwait COMPOSE КУДА СЛУЖБА…      — тот же compose, но этих служб никто не ждёт: им хватает быть запущенными
    parts.py remember СЛУЖБЫ ОТКУДА           — дописать в СЛУЖБЫ тома из ОТКУДА
    parts.py address РАБОТА АДРЕС             — куда сайт отправляет посетителя: 1, если этот адрес открывается только внутри, и переменные, где он записан
    parts.py get СЛУЖБЫ release|site|volumes|done|alive|services|once — значения из parts.json, по одному в строке; alive — все службы, кроме done, once — разовые

parts.json лежит в shared/ и отличает приложение из compose от остальных: по нему службы узнают перезапуск, проверка, логи и удаление.
"""
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

from composefile import around, clean_path, is_database, keeps_data, render, volume_name
from dockerfile import guess_port
from envkey import dotenv_line
from secretmask import Mask

# Что Docker дописывает к службе сам, когда читает файл.
FILLED_IN = {"command", "entrypoint", "networks"}
# Контейнер, который живёт меньше, ещё может упасть. Ответом страницы себя выдаёт только сайт, а бот без базы падает лишь через полминуты.
SETTLED_SECONDS, SILENT_SECONDS = 10, 35
# А тот, что уже падал, — тем более.
FLAPPING_SECONDS = 60
# Служба, которой автор не сказал ни перезапускаться, ни быть разовой, вышла без ошибки. Разовая справляется быстрее, а столько работают постоянные.
WORKED_SECONDS = 600
# Для дашборда падающая — и та, что держится по несколько минут: столько раз упала, а в среднем живёт не дольше этого.
LOOP_TRIES, LOOP_SECONDS = 3, 600
REPORT_STATES = {"waiting": "waiting", "new": "starting", "flaps": "flapping", "ended": "failed", "unhealthy": "unhealthy"}
LEFT = 'закончила работу без ошибки и больше не запускается. Если она нужна всё время, поставьте ей в compose restart: always, а если разовая — restart: "no"'
MAX_WHY = 300
DOCKER_PID = "/run/docker.pid"
MAX_SECRET = 64 << 10
NGINX_CONF, NGINX_TEMPLATES = "/etc/nginx/conf.d", "/etc/nginx/templates"
HERE = re.compile(r"localhost|.*\.localhost|127\.[0-9.]+|0\.0\.0\.0|::1?")


def load(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return json.load(f)


def save(text, *path, mode=0o600):
    file = os.path.join(*path)
    with os.fdopen(os.open(file + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(file + ".new", mode)
    os.replace(file + ".new", file)


def known(path):
    """parts.json прошлой версии; {} — его нет."""
    return load(path) if os.path.exists(path) else {}


def records(rows):
    sys.stdout.write("".join(f"{field}\0" for row in rows for field in row))


def builds(plan):
    """[(первая служба, все службы, сборка)]: одинаковые сборки идут одним образом."""
    found = {}
    for name, service in plan["services"].items():
        if service["build"]:
            found.setdefault(json.dumps(service["build"], sort_keys=True), []).append(name)
    return [(names[0], names, plan["services"][names[0]]["build"]) for names in found.values()]


def floating(image):
    """База без версии в имени: новый образ оказался бы старше её файлов, и она не запустилась бы. Такую сами не обновляем."""
    tag = image.rpartition("/")[2].partition("@")[0].partition(":")[2]
    return "@" not in image and not re.search(r"[0-9]", tag) and keeps_data(image)


def ready(plan, before, back):
    """back — версия, к которой возвращаются: её образы, кроме баз, берём те же, что были. Базу новый образ уже мог перевести в свой формат. По той же причине
    образ базы сам не обновляется, пока его имя в compose не сменят: 1 — без прежнего образа публиковать нельзя, 3 — можно взять новый."""
    def used(parts):
        return {s["source"]: s["image"] for s in parts.get("services", {}).values() if not s["built"]}

    was, then = used(before), {source: image for source, image in used(back).items() if not keeps_data(source)}
    images = dict.fromkeys(s["image"] for s in plan["services"].values() if not s["build"])
    same = {image: 1 if floating(image) else 3 for image in images if image in was and keeps_data(image)}
    return [(image, then.get(image) or was.get(image, ""), 2 if image in then else same.get(image, 0)) for image in images]


def inspected(work, name):
    return load(work, "images", f"{name}.json")[0].get("Config") or {}


def with_image_volumes(plan, configs, templates):
    """Папки, которые сам образ объявил данными (VOLUME), а автор не подключил: безымянный том Docker потерял бы их при удалении контейнера.
    templates — собранные службы, где nginx при запуске пишет себе настройки из шаблонов: без записи он показал бы свою страницу-заглушку."""
    services = {}
    for name, service in plan["services"].items():
        taken = {m["target"] for m in service["mounts"]}
        paths = sorted({clean_path(path) for path in configs[name].get("Volumes") or {}} - taken - {""})
        services[name] = {**service, "mounts": service["mounts"] + [
            {"type": "volume", "name": volume_name("anon", name + path), "target": path, "read_only": False} for path in paths] + [
            {"type": "anonymous", "target": NGINX_CONF} for _ in range(name in templates and NGINX_CONF not in taken)]}
    names = {m["name"] for s in services.values() for m in s["mounts"] if m["type"] == "volume"}
    return {**plan, "services": services, "volumes": sorted(names)}


def site(plan, work):
    if not plan["site"]:
        return 0, "", 0
    name, port = plan["site"]["service"], plan["site"]["port"]
    config = inspected(work, name)
    return port or guess_port(config), name, int(bool(port or config.get("ExposedPorts")))


def services(plan, work):
    """Службы, из которых выбирают сайт, и порты, которые они открывают. Базы в сайты не годятся."""
    found = []
    for name, service in plan["services"].items():
        if is_database(service):
            continue
        exposed = [int(port.partition("/")[0]) for port in inspected(work, name).get("ExposedPorts") or {} if port.partition("/")[0].isdigit()]
        ports = [target for _, target in service["ports"]] + [service["port"]] + sorted(exposed)
        found.append({"name": name, "ports": [port for port in dict.fromkeys(ports) if port]})
    return found


def own_files(plan, folder):
    """Файлы секретов и настроек, которых в проекте нет. Имя — по содержимому: прежняя версия, пока она работает, видит свой файл."""
    found = {}
    for kind in ("secrets", "configs"):
        for name, spec in plan[kind].items():
            if "content" in spec:
                file = os.path.join(folder, hashlib.sha256(f"{kind}/{name}\0{spec['content']}".encode()).hexdigest()[:24])
                # Читает программа в контейнере, от какого бы пользователя она ни работала; на сервере закрыта сама папка.
                save(spec["content"], file, mode=0o444)
                found[f"{kind}/{name}"] = file
    return found


def secrets_env(plan, release):
    """Значения из compose для secretmask.py: он вырезает их из логов, а что из них не секрет, решает сам."""
    values = {text for s in plan["services"].values() for text in [*s["environment"].values(), *(s["build"] or {"args": {}})["args"].values()]}
    for spec in plan["secrets"].values():
        if "content" in spec:
            values.add(spec["content"])
        else:
            with open(os.path.join(release, spec["file"]), encoding="utf-8", errors="replace") as f:
                values.add(f.read(MAX_SECRET).strip())
    return "".join(dotenv_line(f"SECRET_{i}", value) + "\n" for i, value in enumerate(sorted(values - {""})))


def folder_sum(path):
    """Отпечаток папки с начальными файлами: по нему видно, что автор её поправил."""
    total = hashlib.sha256()
    for folder, dirs, names in os.walk(path):
        dirs.sort()
        for name in sorted(names):
            file = os.path.join(folder, name)
            if os.path.isfile(file) and not os.path.islink(file):
                total.update(f"\0{os.path.relpath(file, path)}\0{os.path.getsize(file)}\0".encode("utf-8", "surrogateescape"))
                with open(file, "rb") as f:
                    while part := f.read(1 << 20):
                        total.update(part)
    return total.hexdigest()


def seeds(plan, release, before):
    """({том: отпечаток}, предупреждения). Начальные файлы кладём один раз, и о правках, которые до приложения не дойдут, надо сказать. Том есть, а
    отпечатка нет — папка была пустой, и файлы в ней появились только теперь."""
    found, notes = {}, []
    for folder, name in sorted({(m["seed"], m["name"]) for s in plan["services"].values() for m in s["mounts"] if m.get("seed")}):
        found[name] = folder_sum(os.path.join(release, folder))
        if before.get("seeds", {}).get(name, "" if name in before.get("volumes", []) else found[name]) != found[name]:
            notes.append(f"в папке {folder} есть правки, но приложение их не получит: данные этой папки уже лежат в его томе, а из проекта она копируется один раз. "
                         f"Если в ней настройки, а не данные, допишите к подключению :ro — тогда она всегда будет из проекта")
    return found, notes


def no_check(plan, configs):
    """Ожидание «пока служба здорова» без проверки здоровья: Docker на нём откажет, но после остановки прежней версии и своими словами."""
    for name, service in plan["services"].items():
        for target, condition in service["depends_on"].items():
            own = plan["services"][target]["healthcheck"] or {}
            image = (configs[target].get("Healthcheck") or {}).get("Test") or ["NONE"]
            if condition == "service_healthy" and (own.get("disable") or not own.get("test") and image[0] == "NONE"):
                return f"служба {name} ждёт, пока {target} будет здорова (condition: service_healthy), а проверки healthcheck у {target} нет: добавьте её в compose"
    return ""


def home_of(user, passwd):
    """Домашняя папка пользователя, заданного именем или номером; пусто — её нет, у Docker это корень."""
    user = user.partition(":")[0] or "0"
    rows = [row for row in (line.split(":") for line in passwd.splitlines()) if len(row) > 6]
    return next((clean_path(row[5]) for row in rows if user in (row[0], row[2])), "" if rows or user not in ("0", "root") else "/root")


def home(config, user, passwd):
    """Домашняя папка того, от кого служба работала бы у автора: user — из compose. У нас она работает от другого, и HOME ей задаём сами, но данные автор
    подключил сюда."""
    env = dict(line.partition("=")[::2] for line in config.get("Env") or [])
    return {"path": env.get("HOME") or home_of(user or config.get("User") or "", passwd), "search": env.get("PATH", "").split(":")}


def owners_save(folder):
    """Владельцы файлов: у папки и у всего, где он другой. Первым — её самой."""
    top = os.lstat(folder)
    found = [[".", top.st_uid, top.st_gid]]
    for path, dirs, names, fd in os.fwalk(folder):
        for name in dirs + names:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (info.st_uid, info.st_gid) != (top.st_uid, top.st_gid):
                found.append([os.path.relpath(os.path.join(path, name), folder), info.st_uid, info.st_gid])
    return found


def owners_load(folder, found):
    """Вернуть их. По ссылкам не ходим: их могла подложить версия, которая не заработала. Файлы, появившиеся при ней, — хозяину папки."""
    owner = {path: (uid, gid) for path, uid, gid in found}
    for path, dirs, names, fd in os.fwalk(folder):
        for name in dirs + names:
            os.chown(name, *owner.get(os.path.relpath(os.path.join(path, name), folder), owner["."]), dir_fd=fd, follow_symlinks=False)
    os.chown(folder, *owner["."], follow_symlinks=False)


def mountpoints(ours, release):
    """Папка проекта подключена только для чтения, и папку под том внутри неё Docker создать не сможет: заводим её в выпуске сами."""
    root = os.path.realpath(release)
    for service in ours["services"].values():
        binds = [m for m in service.get("volumes", []) if m["type"] == "bind"]
        inner = [(m["target"], m["type"] == "bind" and os.path.isfile(m["source"].replace("$$", "$")), 0o755) for m in service.get("volumes", [])]
        inner += [(ref["target"], True, 0o755) for kind in ("secrets", "configs") for ref in service.get(kind, [])]
        # Права папки переходят на то, что в ней подключено в памяти, а писать туда может любой пользователь.
        inner += [(item.rpartition(":")[0], False, 0o1777) for item in service.get("tmpfs", [])]
        for bind in binds:
            for target, is_file, mode in inner:
                if not target.startswith(bind["target"].rstrip("/") + "/"):
                    continue
                path = os.path.realpath(os.path.join(bind["source"], target[len(bind["target"].rstrip("/")) + 1:]).replace("$$", "$"))
                if os.path.lexists(path) or not path.startswith(root + os.sep) or not os.path.isdir(bind["source"].replace("$$", "$")):
                    continue
                os.makedirs(os.path.dirname(path) if is_file else path, exist_ok=True)
                if is_file:
                    save("", path, mode=0o644)
                else:
                    os.chmod(path, mode)


def writers(ours, plan):
    """{том: кто в него пишет}: app — собранная нами служба, она работает от пользователя приложения; номера — автор запускает образ от своего
    пользователя, и папка на его сервере принадлежит ему; image — решает сам образ."""
    found = {}
    for name, service in ours["services"].items():
        built, user = bool(plan["services"][name]["build"]), plan["services"][name]["user"]
        own = "app" if built else f"{user}:{user}" if user.isdigit() else user if re.fullmatch(r"[0-9]+:[0-9]+", user) else ""
        for m in service.get("volumes", []):
            if m["type"] == "volume":
                rank = (built and not m["read_only"], not m["read_only"])
                if rank > found.get(m["source"], ((-1,), ""))[0]:
                    found[m["source"]] = rank, own if not m["read_only"] else ""
    return {name: own or "image" for name, (_, own) in found.items()}


def pins(work):
    with open(os.path.join(work, "pins"), encoding="utf-8") as f:
        return dict(line.rstrip("\n").split("\t") for line in f)


def refs(work):
    plan, pinned = load(work, "plan.json"), pins(work)
    first = {name: names[0] for _, names, _ in builds(plan) for name in names}
    for name, s in plan["services"].items():
        if not s["build"] and s["image"] not in pinned:
            sys.exit(f"у службы {name} сменился образ, теперь это {s['image']}. Перезапуск новых образов не скачивает: опубликуйте приложение заново")
    return [(name, "1", first[name]) if s["build"] else (name, "0", pinned[s["image"]]) for name, s in plan["services"].items()]


def build(work, folder, options):
    plan, pinned = load(work, "plan.json"), pins(work)
    images = {name: f"{options['tag']}.{first}" for first, names, _ in builds(plan) for name in names}
    images.update({name: pinned[s["image"]] for name, s in plan["services"].items() if not s["build"]})
    configs = {name: inspected(work, name) for name in plan["services"]}
    problem = no_check(plan, configs)
    if problem:
        sys.exit(problem)
    full = with_image_volumes(plan, configs, {name for name, s in plan["services"].items() if s["build"] and (
        os.path.exists(os.path.join(work, "templates", name)) or any(m["target"].startswith(NGINX_TEMPLATES) for m in s["mounts"]))})
    writable, homes = {}, {}
    for name, service in plan["services"].items():
        if service["build"]:
            with open(os.path.join(work, "writable", name), encoding="utf-8") as f:
                writable[name] = f.read().split()
            with open(os.path.join(work, "passwd", name), encoding="utf-8", errors="replace") as f:
                homes[name] = home(configs[name], service["user"], f.read())
    app = {**{key: int(options[key]) for key in ("uid", "gid", "port", "site_port", "memory_mb")},
           **{key: options[key] for key in ("name", "release", "slice")}, "build": options["release_id"], "images": images, "writable": writable,
           "homes": homes, "files": own_files(plan, folder)}
    text = render(full, app)
    save(text, work, "compose.yml")
    mountpoints(json.loads(text), options["release"])
    before = known(options["known"])
    sums, notes = seeds(plan, options["release"], before)
    stores = {m["name"] for s in full["services"].values() if keeps_data(s["image"] or s["base"]) for m in s["mounts"] if m["type"] == "volume"}
    parts = {
        "release": options["release_id"], "file": plan["file"], "site": plan["site"] and {"service": plan["site"]["service"], "port": app["site_port"]},
        "services": {name: {"built": bool(s["build"]), "source": s["image"], "base": s["base"], "image": images[name], "once": s["once"],
                            "store": keeps_data(s["image"] or s["base"])}
                     for name, s in plan["services"].items()},
        "done": before.get("done", []) if before.get("release") == options["release_id"] else [],
        # Том службы, которой в новой версии нет, остаётся за приложением: в нём данные. stores — тома баз, uses — кому какой том нужен сейчас.
        "volumes": sorted({*full["volumes"], *before.get("volumes", [])}),
        "stores": sorted({*stores, *(set(before.get("stores", [])) - set(full["volumes"]))}),
        "uses": {name: [s for s, service in full["services"].items() if any(m["type"] == "volume" and m["name"] == name for m in service["mounts"])] for name in full["volumes"]},
        "seeds": {**before.get("seeds", {}), **sums},
        "owners": {**before.get("owners", {}), **{name: own for name, own in writers(json.loads(text), plan).items() if name in full["volumes"]}},
    }
    save(json.dumps(parts, ensure_ascii=False, indent=2) + "\n", work, "parts.json")
    return notes


def turns(services):
    """{служба: каким по счёту шагом её создаёт Docker Compose}: сначала те, кого ждут."""
    found, step = {}, 0
    while len(found) < len(services):
        found.update({name: step for name, s in services.items() if name not in found and not set(s["depends_on"]) - set(found)})
        step += 1
    return found


def volumes(work):
    """По одной записи на том. Пустой том Docker наполняет из первой созданной службы, у которой эта папка в образе не пуста, поэтому службы идут в
    том же порядке; из созданных вместе первая — та, что в том пишет."""
    ours, plan, found = load(work, "compose.yml"), load(work, "plan.json"), {}
    lasting = set(load(work, "parts.json")["volumes"])
    starts = {m["name"]: m["seed"] for s in plan["services"].values() for m in s["mounts"] if m.get("seed")}
    order, owners = turns(plan["services"]), writers(ours, plan)
    for name, service in ours["services"].items():
        for m in service.get("volumes", []):
            if m["type"] == "volume" and name not in found.setdefault(m["source"], {}):
                found[m["source"]][name] = order[name], m["read_only"], m["target"].replace("$$", "$"), service["image"]
    return [(name, owners[name], starts.get(name, ""), int(name not in lasting), len(used),
             *(field for row in sorted(used.values(), key=lambda row: row[:2]) for field in row[2:])) for name, used in sorted(found.items())]


def bases(before, parts):
    """[(служба, прежний образ, новый)] для баз, которым достался другой образ: он может перевести файлы в свой формат, и прежний их уже не откроет."""
    def label(service):
        return service["source"] or service.get("base") or "свой"

    def stores(saved, name):
        return {volume for volume, names in saved.get("uses", {}).items() if name in names}

    was, found = before.get("services", {}), []
    for name, s in parts["services"].items():
        # Службу могли переименовать: прежнюю узнаём и по тому.
        old = [was[n] for n in was if n == name or was[n]["store"] and stores(before, n) & stores(parts, name)] if s["store"] else []
        other = next((o for o in old if label(o) != label(s) or not o["built"] and not s["built"] and o["image"] != s["image"]), None)
        if other:
            found.append((name, label(other), label(s)))
    return found


def address(plan, url):
    """(1, если адрес открывается только внутри приложения или на самом сервере; переменные служб, в которых он записан)."""
    try:
        host, place = urlsplit(url).hostname or "", urlsplit(url).netloc
    except ValueError:
        return 0, ""
    names = {alias for name, s in plan["services"].items() for alias in (name, *s["aliases"])}
    found = {key for s in plan["services"].values() for key, value in s["environment"].items() if place and place in value}
    return int(host in names or HERE.fullmatch(host) is not None), " ".join(sorted(found))


def check(ours, seen, folders):
    """Расхождения между нашим файлом и тем, как его прочёл Docker. Разбор чужого файла уже сделал composefile.py; это второй замок, на
    случай ошибки в нём или своего прочтения у другой версии Docker."""
    problems = []
    roots = [os.path.realpath(folder) for folder in folders]

    def inside(path):
        real = os.path.realpath(path.replace("$$", "$"))
        return any(real == root or real.startswith(root + "/") for root in roots)

    if seen.get("name") != ours["name"] or set(seen.get("services") or {}) != set(ours["services"]):
        problems.append("другое имя проекта или другие службы")
    for name, mine in ours["services"].items():
        service = (seen.get("services") or {}).get(name) or {}
        extra = {key for key, value in service.items() if value not in (None, [], {})} - set(mine) - FILLED_IN
        if extra:
            problems.append(f"{name}: лишнее {', '.join(sorted(extra))}")
        for key in ("image", "user", "read_only", "cap_add", "cap_drop", "security_opt", "network_mode", "cgroup_parent"):
            if service.get(key) != mine.get(key):
                problems.append(f"{name}: другое {key}")
        if set(service.get("networks") or {}) - {"default"}:
            problems.append(f"{name}: чужая сеть")
        mounts = [(m.get("type"), m.get("source"), m.get("target"), bool(m.get("read_only"))) for m in service.get("volumes") or []]
        if mounts != [(m["type"], m["source"], m["target"], m["read_only"]) for m in mine.get("volumes", [])]:
            problems.append(f"{name}: другие тома")
        if any(kind != "volume" and not (kind == "bind" and read_only and inside(source)) for kind, source, _, read_only in mounts):
            problems.append(f"{name}: папка вне приложения")
        ports = [f"{p.get('host_ip')}:{p.get('published')}:{p.get('target')}" for p in service.get("ports") or []]
        if ports != mine.get("ports", []) or any(not port.startswith("127.0.0.1:") for port in ports):
            problems.append(f"{name}: другие порты")
    for name, spec in (seen.get("volumes") or {}).items():
        if spec.get("name") != f"{ours['name']}_{name}" or any(spec.get(key) for key in ("driver", "driver_opts", "external")):
            problems.append(f"том {name}: чужой")
    for name, spec in (seen.get("networks") or {}).items():
        if name != "default" or spec.get("name") != f"{ours['name']}_default" or spec.get("external") or spec.get("driver"):
            problems.append(f"сеть {name}: чужая")
    for kind in ("secrets", "configs"):
        for name, spec in (seen.get(kind) or {}).items():
            if not inside(spec.get("file") or "/") or spec.get("external"):
                problems.append(f"{kind} {name}: файл вне приложения")
    return problems


def moment(text):
    try:
        return datetime.fromisoformat(text[:19] + "+00:00").timestamp()
    except ValueError:
        return 0


def docker_said(text):
    """Отказ самого Docker запустить контейнер — словами."""
    if not text:
        return ""
    inner = re.search(r'mountpoint for "?([^\s":]+).*read-only file system', text, re.I | re.S)
    if inner:
        return f"Docker не запустил её: папку {inner[1]} негде подключить, внешняя папка доступна только для чтения. Заведите в проекте пустую папку на этом месте, например с файлом .gitkeep"
    if re.search(r"stat [^:]+: permission denied", text, re.I):
        return "Docker не запустил её: программа лежит в папке, куда службу не пускают, потому что работает она не от root. Положите программу в обычную папку, например /app"
    if re.search(r"permission denied", text, re.I):
        return "Docker не запустил её: у файла запуска нет права на выполнение. Выполните chmod +x и закоммитьте файл"
    if re.search(r"no such file or directory|executable file not found", text, re.I):
        return "Docker не запустил её: команды запуска нет в образе, или у файла запуска концы строк Windows (CRLF)"
    return f"Docker не запустил её: {text[:200]}"


def by_service(containers):
    """Служба → её контейнер, без разовых запусков docker compose run."""
    labels = [(container["Config"].get("Labels") or {}, container) for container in containers]
    return {label.get("com.docker.compose.service"): container for label, container in labels if label.get("com.docker.compose.oneoff") != "True"}


def finished(container):
    """Закончилась сама и без ошибки."""
    state = container["State"]
    return state.get("Status") == "exited" and not state.get("ExitCode") and container.get("HostConfig", {}).get("RestartPolicy", {}).get("Name") in ("on-failure", "no", "")


def settled(parts, containers, held=0):
    """Службы, которые закончили своё. Их контейнеров может уже не быть, или их создали заново и не запустили: тогда верим записанному раньше.
    held — когда приложение остановили мы сами: своим считаем только конец той разовой службы, которую запускали уже после этого."""
    states = by_service(containers)
    # Работают разве что базы — значит, приложение остановил человек: обработчик, которому велели закончить, выходит без ошибки, как и разовая служба.
    stopped = held or not any(states[name]["State"].get("Running") for name, service in parts["services"].items() if name in states and not service["store"])

    def over(name, service):
        if name not in states or states[name]["State"].get("Status") == "created" or stopped and not service["once"]:
            return name in parts["done"]
        ended = finished(states[name])
        return name in parts["done"] if ended and moment(states[name]["State"].get("StartedAt", "")) < held else ended

    return [name for name, service in parts["services"].items() if over(name, service)]


def falls(tries, site):
    pause = "" if site else ". Если так задумано, пусть ждёт следующего захода внутри: sh -c \"while true; do КОМАНДА; sleep 60; done\""
    return f"останавливается и запускается снова, уже {tries}-й раз{pause}"


def trouble(parts, containers, now, only=None):
    """[(служба, вид, причина)], only — только об этой службе. down — не работает, waiting — не запускалась, потому что ждала другую, new — только что запустилась, flaps — уже
    падала и ещё не доказала, что работает, ended — разовая закончилась ошибкой, done — закончилась сама, unhealthy — работает, но не проходит
    проверку автора."""
    found, states, working = [], by_service(containers), set()
    site = parts["site"] and parts["site"]["service"]
    for name, service in parts["services"].items():
        # После оборванной публикации у закончившей службы остаётся контейнер, который создали и не запустили.
        if name in parts["done"] and (name not in states or states[name]["State"].get("Status") == "created"):
            continue
        if name not in states:
            found.append((name, "down", "контейнера нет"))
            continue
        state, tries = states[name]["State"], states[name].get("RestartCount") or 0
        code, running = state.get("ExitCode", 0), state.get("Running") and not state.get("Restarting")
        said = docker_said(state.get("Error"))
        why = "не хватило памяти, остановлена системой" if state.get("OOMKilled") else said or f"остановилась с кодом {code}"
        if running:
            working.add(name)
        # За сайт отвечает его страница, база говорит о себе сразу, а упадёт ли остальное, видно не в первые секунды.
        silent = name != site and not service["store"] and (service["built"] or not site)
        age = now.timestamp() - moment(state.get("StartedAt", ""))
        if state.get("Status") == "created" and not said:
            found.append((name, "waiting", "не запускалась: ждала другую службу"))
        elif service["once"]:
            if not running and (code or state.get("OOMKilled")):
                found.append((name, *(("new", "пробует ещё раз") if state.get("Restarting") else ("ended", why))))
        elif not running:
            if finished(states[name]):
                found.append((name, "done", "закончила работу без ошибки и больше не запускается. Для разовой службы так и должно быть"))
            else:
                again = " и перезапускается по кругу" if state.get("Restarting") else ""
                once = "" if code or not again or name == site else '. Если это разовая служба, поставьте ей в compose restart: "no"'
                found.append((name, "down", why + again + once))
        elif tries and age < FLAPPING_SECONDS:
            found.append((name, "flaps", falls(tries, name == site)))
        elif age < (SILENT_SECONDS if silent else SETTLED_SECONDS):
            found.append((name, "new", "только что запустилась"))
        # Ноль неудач — это отметка после паузы: копия данных закончилась, а своей проверки у службы ещё не было.
        elif (state.get("Health") or {}).get("Status") == "unhealthy" and state["Health"].get("FailingStreak", 1):
            found.append((name, "unhealthy", "не проходит свою проверку (healthcheck)"))
    main = [name for name, service in parts["services"].items() if not service["store"] and not around(service["source"].lower())] or list(parts["services"])
    if site not in working and not working & set(main) and not any(kind in ("down", "waiting") for _, kind, _ in found):
        # Бот вышел сам, и работать остались база и её панель: разовым службам без единой постоянной делать нечего.
        dead = {name: (name, "down", f"остановилась с кодом {states[name]['State'].get('ExitCode', 0)}, а без неё приложение не работает")
                for name in [n for n in main if not parts["services"][n]["once"]] or main if name in states}
        found = [*dead.values(), *(row for row in found if only and row[0] not in dead)]
    return [row for row in found if only in (None, row[0])]


def memory_mb(pid):
    """Память контейнера без кеша файлов, который система заберёт, когда понадобится; None — не узнать."""
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as f:
            path = next(line[4:].rstrip("\n") for line in f if line.startswith("0::/"))
        with open(f"/sys/fs/cgroup/{path}/memory.current", encoding="utf-8") as f:
            used = int(f.read())
        with open(f"/sys/fs/cgroup/{path}/memory.stat", encoding="utf-8") as f:
            cache = next(int(line.split()[1]) for line in f if line.startswith("inactive_file "))
        return max(used - cache, 0) >> 20
    except (OSError, ValueError, StopIteration):
        return None


def loops(container, docker_at, now):
    """Работает, но всё время падает: ещё не прожила вдвое дольше обычного. Счёт перезапусков Docker начинает заново, когда запускается сам."""
    tries, started = container.get("RestartCount") or 0, moment(container["State"].get("StartedAt", ""))
    if tries < LOOP_TRIES or not container["State"].get("Running"):
        return False
    lives = (started - max(moment(container.get("Created", "")), docker_at)) / tries
    return lives <= LOOP_SECONDS and now.timestamp() - started < 2 * lives


def report(parts, containers, now, docker_at=0):
    """Службы приложения для дашборда: чем занята каждая, что с ней, с какого времени и сколько занимает памяти."""
    states, out = by_service(containers), []
    bad = {name: (kind, why) for name, kind, why in trouble(parts, containers, now)}
    site = parts["site"] and parts["site"]["service"]
    for name, service in parts["services"].items():
        state, (kind, why) = states.get(name, {}).get("State") or {}, bad.get(name, ("", ""))
        if kind in ("", "unhealthy") and name in states and loops(states[name], docker_at, now):
            kind, why = "flaps", falls(states[name]["RestartCount"], name == site)
        started, ended = moment(state.get("StartedAt", "")), moment(state.get("FinishedAt", ""))
        if kind == "down":
            what = "flapping" if state.get("Restarting") else "stopped"
        elif kind == "done":
            what, why = "stopped" if ended - started >= WORKED_SECONDS else "finished", LEFT
        else:
            what = REPORT_STATES.get(kind) or ("running" if state.get("Running") else "finished")
            # Контейнера уже нет, и сколько она проработала, не узнать.
            why = LEFT if what == "finished" and not service["once"] else why
        since = {"running": started, "starting": started, "unhealthy": started, "stopped": ended, "failed": ended, "finished": ended}.get(what, 0)
        memory = memory_mb(state["Pid"]) if state.get("Running") and state.get("Pid") else None
        out.append({"name": name, "role": "site" if name == site else "once" if service["once"] else "store" if service["store"] else "", "state": what,
                    **({"why": why[:MAX_WHY]} if why else {}), **({"since": int(since)} if since > 0 else {}),
                    **({"mem_mb": memory} if memory is not None else {}), **({} if service["built"] else {"image": service["source"]})})
    return out


def app_report(root, app, containers, now):
    """report без значений переменных: текст ошибки Docker бывает с куском команды запуска."""
    folder, mask = os.path.join(root, app), Mask(app, root=root)
    for container in containers:
        mask.add_container(container["Id"], container["Config"].get("Env") or [])
    for container in containers:
        # До разбора: в причину текст ошибки попадает обрезанным, а половину секрета уже не узнать.
        container["State"]["Error"] = mask(container["State"].get("Error") or "")
    try:
        docker_at = os.stat(DOCKER_PID).st_mtime
    except OSError:
        docker_at = 0
    services = report(load(folder, "shared/parts.json"), containers, now, docker_at)
    return [{**s, "image": mask(s["image"])} if "image" in s else s for s in services]


def get(parts, key):
    if key == "site":
        return [parts["site"]["service"]] if parts["site"] else []
    if key == "alive":
        return [name for name in parts["services"] if name not in parts["done"]]
    if key in ("services", "once"):
        return [name for name, service in parts["services"].items() if key == "services" or service["once"]]
    if key == "idle":
        return [name for name in parts["done"] if name in parts["services"] and not parts["services"][name]["once"]]
    return parts[key] if isinstance(parts[key], list) else [parts[key]]


def main(argv):
    command, args = argv[1] if len(argv) > 1 else "", argv[2:]
    if command == "builds" and len(args) == 1:
        records((name, b["context"], b["dockerfile"], b["target"], " ".join(b["private"]), len(b["args"]), *(f"{k}={v}" for k, v in b["args"].items()))
                for name, _, b in builds(load(args[0], "plan.json")))
    elif command == "ready" and len(args) == 3:
        records(ready(load(args[0], "plan.json"), known(args[1]), known(args[2])))
    elif command == "dockerfiles" and len(args) == 1:
        for name in dict.fromkeys(b["dockerfile"] for _, _, b in builds(load(args[0], "plan.json"))):
            print(name)
    elif command == "secrets" and len(args) == 2:
        sys.stdout.write(secrets_env(load(args[0], "plan.json"), args[1]))
    elif command == "refs" and len(args) == 1:
        for row in refs(args[0]):
            print("\t".join(row))
    elif command == "site" and len(args) == 1:
        print(*site(load(args[0], "plan.json"), args[0]))
    elif command == "services" and len(args) == 1:
        print(json.dumps(services(load(args[0], "plan.json"), args[0])))
    elif command == "render" and len(args) > 2:
        for note in build(args[0], args[1], dict(arg.split("=", 1) for arg in args[2:])):
            print(note)
    elif command == "volumes" and len(args) == 1:
        records(volumes(args[0]))
    elif command == "owners" and len(args) == 1:
        for name, own in load(args[0])["owners"].items():
            print(name, own, sep="\t")
    elif command == "owners-save" and len(args) == 2:
        save(json.dumps(owners_save(args[0]), ensure_ascii=True), args[1])
    elif command == "owners-load" and len(args) == 2:
        owners_load(args[0], load(args[1]))
    elif command == "home" and len(args) == 1:
        print(home_of(args[0], sys.stdin.read()))
    elif command == "bases" and len(args) == 2:
        for row in bases(known(args[0]), load(args[1])):
            print("\t".join(row))
    elif command == "address" and len(args) == 2:
        print(*address(load(args[0], "plan.json"), args[1]))
    elif command == "check" and len(args) > 1:
        problems = check(load(args[0], "compose.yml"), json.load(sys.stdin), args[1:])
        if problems:
            sys.exit("; ".join(problems))
    elif command == "state" and len(args) in (1, 2):
        for row in trouble(load(args[0]), json.load(sys.stdin), datetime.now(timezone.utc), *args[1:]):
            print("\t".join(row))
    elif command == "report" and len(args) == 2:
        print(json.dumps({"app": args[1], "parts": app_report(*args, json.load(sys.stdin), datetime.now(timezone.utc))}, ensure_ascii=False))
    elif command == "done" and len(args) == 2:
        parts = load(args[0])
        parts["done"] = settled(parts, json.load(sys.stdin), int(args[1]))
        save(json.dumps(parts, ensure_ascii=False, indent=2) + "\n", args[0])
    elif command == "undone" and len(args) == 2:
        parts = load(args[0])
        parts["done"] = [name for name in parts["done"] if name != args[1]]
        save(json.dumps(parts, ensure_ascii=False, indent=2) + "\n", args[0])
    elif command == "unwait" and len(args) > 2:
        compose = load(args[0])
        for service in compose["services"].values():
            for name, wait in service.get("depends_on", {}).items():
                if name in args[2:] and wait["condition"] == "service_healthy":
                    wait["condition"] = "service_started"
        save(json.dumps(compose, ensure_ascii=False), args[1])
    elif command == "remember" and len(args) == 2:
        parts = load(args[0])
        other = known(args[1])
        parts.update({key: sorted({*parts.get(key, []), *other.get(key, [])}) for key in ("volumes", "stores")})
        parts.update({key: {**other.get(key, {}), **parts[key]} for key in ("seeds", "owners")})
        save(json.dumps(parts, ensure_ascii=False, indent=2) + "\n", args[0])
    elif command == "get" and len(args) == 2:
        for value in get(load(args[0]), args[1]):
            print(value)
    else:
        sys.exit("\n".join(line.strip() for line in __doc__.strip().splitlines()[3:-2]))


if __name__ == "__main__":
    main(sys.argv)
