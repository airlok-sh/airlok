#!/usr/bin/env python3
"""Сборка по Dockerfile на своём сервере: что собирать и на каком порту слушает приложение.

Те же правила, что у сборщика хостинга (internal/builder/docker.go): build.dockerfile из
airlok.yml, единственный собираемый сервис compose.yml или Dockerfile в каталоге проекта.

    dockerfile.py guess-port         — порт по настройкам образа: docker image inspect .Config в stdin
    dockerfile.py node-options ФАЙЛ  — тот же Dockerfile с ARG NODE_OPTIONS в стадиях, где работает Node
    dockerfile.py frontend ФАЙЛ      — ошибка, если Dockerfile просит собирать себя чужой программой
"""
import json
import os
import posixpath
import re
import sys

import yaml

COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
# Службы, которых Airlok не запускает: приложению придётся без них или с внешними.
SERVICE_IMAGES = ("mysql", "mariadb", "mongo", "redis", "valkey", "rabbitmq", "elasticsearch", "clickhouse", "kafka")
DATABASES = SERVICE_IMAGES + ("postgres", "postgis", "pgvector", "timescale", "percona", "keydb", "dragonfly", "cockroach", "scylla", "memcached", "zookeeper", "etcd", "nats",
                              "mssql", "azure-sql", "cassandra", "influxdb")
ADMIN_TOOLS = ("adminer", "pgadmin", "phpmyadmin", "mongo-express", "redis-commander", "redisinsight", "kafka-ui", "postgrest", "mailhog", "mailpit", "maildev", "mailcatcher")
DEFAULT_PORT = 8080
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
REQUIRED_VAR = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?\?")
OWN_DEFAULT = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*):?-([^}$]*)\}$")
TRAEFIK_PORT = re.compile(r"^traefik\.http\.services\.[^.]+\.loadbalancer\.server\.port$")
LOCALHOST_PORT = re.compile(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0):(\d{2,5})\b")
PORT_FLAG = re.compile(r"(?:--port|-p|--server\.port|--listen)[ =](\d{2,5})\b")
BIND_FLAG = re.compile(r"(?:--bind|-b|--host|--listen)[ =](?:[\w.\[\]:-]*):(\d{2,5})\b")
ASGI_CLI = re.compile(r"(^|[\s/\"])(fastapi|uvicorn|gunicorn|hypercorn|granian)\b")


EXAMPLE_FILES = (".env.example", ".env.sample", ".env.template")
EXAMPLE_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", re.M)
# ${ИМЯ:-значение} и $ИМЯ в compose.yml: что там будет, если переменную не задать.
COMPOSE_VAR = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-([^{}]*)|:?\?[^{}]*)?\}|\$[A-Za-z_][A-Za-z0-9_]*")
POSTGRES_URL = re.compile(r"^((?:jdbc:)?(?:postgres|psql|pgsql|postgis)[a-z0-9+._-]*://)(?:[^@/]*@)?([^:/?@]+)(?::\d*)?(?:/[^?]*)?(\?.*)?$", re.I)
SERVICE_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$", re.I)
DB_HOST_KEY = re.compile(r"^(.+?)(?:HOST|HOSTNAME|SERVER|ADDR|ADDRESS)$", re.I)
DB_FIELDS = {"PORT": "5432", **dict.fromkeys(("PASSWORD", "PASSWD", "PASS", "PWD"), "{password}"),
             **dict.fromkeys(("USER", "USERNAME", "LOGIN", "DB", "DATABASE", "DBNAME", "DB_NAME", "DATABASE_NAME", "NAME"), "app")}
# Что образ postgres берёт из своих переменных и чем это становится в базе, которую заводит рецепт.
POSTGRES_OWN = {"POSTGRES_USER": "app", "POSTGRES_PASSWORD": "{password}", "POSTGRES_DB": "app"}
NODE_TOOL = re.compile(r"\b(node|npm|npx|yarn|pnpm|corepack)\b")
HEREDOC = re.compile(r"<<-?\s*[\"']?([A-Za-z_]\w*)")
ESCAPE = re.compile(r"^#\s*escape\s*=", re.I)
# Своя программа сборки ходит в BuildKit напрямую: ей доступны образы сервера и кэш соседних приложений.
SYNTAX = re.compile(r"^\s*(?:#|//)\s*syntax\s*=\s*(\S*)", re.I | re.M)
OFFICIAL_SYNTAX = re.compile(r"(?:docker\.io/)?docker/dockerfile(?:-upstream)?(?::[\w.-]+)?(?:@sha256:[0-9a-f]{64})?")


class DockerfileError(Exception):
    pass


def is_file(root, name):
    return os.path.isfile(os.path.join(root, *name.split("/")))


def inside(root, name):
    """Путь внутри проекта и после разворота ссылок. Docker разворачивает ссылку в корне контекста
    сборки и читает Dockerfile по ссылке от root, поэтому «ctx -> /etc» отдал бы в сборку каталог сервера."""
    real_root = os.path.realpath(root)
    path = os.path.realpath(os.path.join(root, *name.split("/"))) if name else real_root
    return os.path.commonpath([real_root, path]) == real_root


def valid_port(value):
    try:
        port = int(str(value).strip())
    except ValueError:
        return 0
    return port if 1 <= port <= 65535 else 0


def pairs(value):
    """Словарь compose.yml, записанный и как map, и как список «KEY=value»."""
    if isinstance(value, dict):
        return {str(k): "" if v is None else str(v) for k, v in value.items()}
    if isinstance(value, list):
        return dict((str(item).split("=", 1) + [""])[:2] for item in value)
    return {}


def compose_env(service):
    """Обязательные переменные (${X:?…}) и значения по умолчанию сервиса. DATABASE_URL задаёт Airlok."""
    required, defaults = [], {}
    for key, value in pairs(service.get("environment")).items():
        if not ENV_NAME.match(key) or key == "DATABASE_URL":
            continue
        if REQUIRED_VAR.search(value):
            required.append(key)
        elif "$" not in value:
            defaults[key] = value
        else:
            own = OWN_DEFAULT.match(value)
            if own and own.group(1) == key:
                defaults[key] = own.group(2)
    return sorted(required), defaults


def example_value(raw):
    """Значение из .env.example без кавычек и без комментария в конце строки."""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] in "\"'":
        end = raw.find(raw[0], 1)
        if end > 0:
            return raw[1:end]
    if " #" in raw:
        raw = raw[:raw.index(" #")]
    return raw.strip()


def read_example(root):
    for name in EXAMPLE_FILES:
        try:
            with open(os.path.join(root, name), encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            continue
    return ""


def db_env(environment, names, own):
    """Переменные приложения, в которых проект описал свою базу, — со значениями базы, которую заводит рецепт; {password} он
    подставит сам. names — имена базы в compose.yml, own — переменные её контейнера."""
    plain = {k: COMPOSE_VAR.sub(lambda m: m[1] or "", v) for k, v in environment.items()}
    groups = {m[1] for k, v in plain.items() if v in names for m in [DB_HOST_KEY.match(k)] if m}
    same = {v: POSTGRES_OWN[k] for k, v in own.items() if k in POSTGRES_OWN and "$" in v}
    found = {}
    for key, value in plain.items():
        url = POSTGRES_URL.match(value)
        field = next((DB_FIELDS[key[len(g):].upper()] for g in groups if key.startswith(g) and key[len(g):].upper() in DB_FIELDS), "")
        if url and url[2] in names:
            user = "" if url[1].lower().startswith("jdbc:") else "app:{password}@"
            found[key] = f"{url[1]}{user}{url[2]}:5432/app{url[3] or ''}"
        elif field or environment[key] in same:
            found[key] = field or same[environment[key]]
    return {k: v for k, v in found.items() if ENV_NAME.match(k) and "\n" not in v}


def compose_port(service):
    """Порт сервиса: из меток traefik, ports, expose или проверки здоровья."""
    for key, value in pairs(service.get("labels")).items():
        if TRAEFIK_PORT.match(key) and valid_port(value):
            return valid_port(value)
    for item in service.get("ports") or []:
        spec = str(item.get("target", "")) if isinstance(item, dict) else str(item)
        spec, _, proto = spec.partition("/")
        if proto in ("", "tcp") and valid_port(spec.rsplit(":", 1)[-1]):
            return valid_port(spec.rsplit(":", 1)[-1])
    for item in service.get("expose") or []:
        if valid_port(str(item).removesuffix("/tcp")):
            return valid_port(str(item).removesuffix("/tcp"))
    test = (service.get("healthcheck") or {}).get("test")
    found = LOCALHOST_PORT.search(" ".join(map(str, test)) if isinstance(test, list) else str(test or ""))
    return valid_port(found.group(1)) if found else 0


def service_source(root, compose, name, service):
    """Сборка сервиса; None — он берёт готовый образ."""
    build = service.get("build")
    if build is None:
        return None
    if isinstance(build, str):
        build = {"context": build}
    if not isinstance(build, dict):
        raise DockerfileError(f"{compose}: build сервиса {name} не разобрать")
    if build.get("dockerfile_inline"):
        raise DockerfileError(f"{compose}: сервис {name} собирается из dockerfile_inline — вынесите его в файл")
    context = str(build.get("context") or "")
    if "://" in context or context.startswith("git@"):
        raise DockerfileError(f"{compose}: сервис {name} собирается из внешнего репозитория — так нельзя, нужен код в этом репозитории")
    context = posixpath.normpath(context) if context else "."
    if context.startswith(("/", "../")) or context == "..":
        raise DockerfileError(f"{compose}: каталог сборки сервиса {name} ({context}) — вне каталога проекта. "
                              "Выберите каталогом проекта корень, от которого собирается сервис")
    context = "" if context == "." else context
    if not inside(root, context):
        raise DockerfileError(f"{compose}: каталог сборки сервиса {name} ({context}) — ссылка за пределы проекта, так нельзя")
    dockerfile = posixpath.normpath(posixpath.join(context, str(build.get("dockerfile") or "Dockerfile")))
    if dockerfile.startswith(("/", "../")) or dockerfile == ".." or not is_file(root, dockerfile):
        raise DockerfileError(f"{compose}: у сервиса {name} нет Dockerfile {dockerfile} в каталоге проекта")
    if not inside(root, dockerfile):
        raise DockerfileError(f"{compose}: Dockerfile сервиса {name} ({dockerfile}) — ссылка за пределы проекта, так нельзя")
    required, defaults = compose_env(service)
    return {"context": context, "dockerfile": dockerfile, "target": str(build.get("target") or ""), "service": name,
            "args": pairs(build.get("args")), "port": compose_port(service), "env": required, "defaults": defaults,
            "database": False, "db_names": [], "db_env": {}, "warnings": []}


def postgres(services):
    """Единственная база проекта — (имена в compose.yml, переменные её контейнера) — или None."""
    bases = [(name, s) for name, s in sorted(services.items()) if isinstance(s, dict) and is_postgres(s)]
    if len(bases) != 1:
        return None
    name, base = bases[0]
    names = (name, base.get("container_name"), base.get("hostname"))
    return [str(n) for n in dict.fromkeys(names) if n and SERVICE_NAME.match(str(n))], pairs(base.get("environment"))


def is_postgres(service):
    image = str(service.get("image") or "").lower()
    return "postgrest" not in image and ("postgres" in image or "postgis" in image)


def last_base(text):
    """Образ, на котором собран последний этап Dockerfile."""
    found, names = "", {}
    for name, body, _ in instructions(text.splitlines(keepends=True)):
        words = [word for word in body.split()[1:] if not word.startswith("--")]
        if name == "FROM" and words:
            found = names.get(words[0].lower(), words[0])
            if len(words) > 2:
                names[words[2].lower()] = found
    return found


def is_admin(image):
    return any(tool in image.lower() for tool in ADMIN_TOOLS)


def own_base(text):
    """Образ базы или очереди, на котором проект собирает свою: с расширением, настройками или начальными данными. "" — это приложение."""
    base = last_base(text).lower()
    return base if any(word in base for word in DATABASES) and not is_admin(base) else ""


def runs_base(service, text):
    """Запускает ли служба саму базу, а не свою программу на её образе."""
    said = [str(service[key]) for key in ("entrypoint", "command") if service.get(key)] or re.findall(r"^\s*(?:CMD|ENTRYPOINT)\b(.*)", text, re.I | re.M)
    return not said or any(re.search(r"\b(?:postgres|docker-entrypoint\.sh)\b(?!:)|^[\s\['\"]*-", line) for line in said)


def adds_files(text):
    """Кладёт или ставит ли Dockerfile что-то поверх своей основы."""
    return any(name in ("ADD", "COPY", "RUN") for name, _, _ in instructions(text.splitlines(keepends=True)))


def app_db_env(root, service, base):
    """db_env сервиса; переменные из env_file берём из .env.example."""
    example = {k: example_value(v) for k, v in EXAMPLE_LINE.findall(read_example(root))} if service.get("env_file") else {}
    return db_env({**example, **pairs(service.get("environment"))}, *base)


def prebuilt(root, services):
    """Имя сервиса самого проекта, если в compose.yml он указан готовым образом, а Dockerfile этого образа лежит рядом.
    Узнаём его по адресу базы проекта в переменных: почтовая заглушка или прокси её не знают."""
    base = postgres(services)
    if base is None or not is_file(root, "Dockerfile"):
        return ""
    found = {name: s for name, s in services.items() if isinstance(s, dict) and s.get("image") and not is_postgres(s)
             and not any(known in str(s["image"]).lower() for known in SERVICE_IMAGES) and app_db_env(root, s, base)}
    # На одном образе бывают и сайт, и фоновый обработчик: сайт — тот, где виден порт.
    if len({str(s["image"]) for s in found.values()}) != 1:
        return ""
    return max(sorted(found), key=lambda name: compose_port(found[name]) > 0)


def from_compose(root):
    compose = next((f for f in COMPOSE_FILES if is_file(root, f)), "")
    if not compose:
        return None
    try:
        with open(os.path.join(root, compose), encoding="utf-8") as f:
            services = (yaml.safe_load(f) or {}).get("services") or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError):
        # Сломанный compose.yml — не повод не собрать проект по Dockerfile или по стеку.
        return None
    if not isinstance(services, dict):
        return None
    chosen, builds, clean = None, {}, []
    for name in sorted(services):
        service = services[name] if isinstance(services[name], dict) else {}
        src = service_source(root, compose, name, service)
        if src is None:
            continue
        with open(os.path.join(root, *src["dockerfile"].split("/")), encoding="utf-8", errors="replace") as f:
            text = f.read(256 << 10)
        base = own_base(text)
        if base:
            services = {**services, name: {**service, "image": base}}
            if is_postgres({"image": base}) and adds_files(text) and runs_base(service, text):
                clean.append(name)
            continue
        key = (src["context"], src["dockerfile"], src["target"])
        builds.setdefault(key, []).append(name)
        # Из одинаковых сборок (например, сервис миграций на том же образе) берём ту, где виден
        # порт: это и есть веб-приложение.
        same = chosen and key == (chosen["context"], chosen["dockerfile"], chosen["target"])
        if chosen is None or (same and not chosen["port"] and src["port"]):
            chosen = src
    if not builds:
        name = prebuilt(root, services)
        if not name:
            return None
        chosen = service_source(root, compose, name, {**services[name], "build": "."})
    if len(builds) > 1:
        names = ", ".join(sorted(v[0] for v in builds.values()))
        # Приложение, которое уже работает, способ не меняет: данные у способов лежат по-разному.
        whole = ("или укажите в airlok.yml build.dockerfile. Чтобы запустить все, создайте новое приложение под другим именем" if os.environ.get("AIRLOK_BUILT_AS")
                 else "укажите в airlok.yml build.dockerfile или app.stack: compose — тогда запустим все")
        raise DockerfileError(f"в {compose} несколько собираемых сервисов ({names}). Выберите каталог одного из них как каталог проекта, {whole}")
    own = {chosen["service"], *(name for names in builds.values() for name in names)}
    for name in sorted(services):
        service = services[name] if isinstance(services[name], dict) else {}
        image = str(service.get("image") or "")
        if is_postgres(service):
            chosen["database"] = True
            volumes = service.get("volumes")
            if isinstance(volumes, list) and any("/docker-entrypoint-initdb.d" in str(item) for item in volumes):
                clean.append(name)
        elif name not in own and any(s in image.lower() for s in DATABASES) and not is_admin(image):
            chosen["warnings"].append(f"сервис {name} ({image}) из {compose} Airlok не запускает: приложению придётся "
                                      "обойтись без него или подключиться к внешнему")
    chosen["warnings"] += [f"вместо сервиса {name} из {compose} будет чистая база Airlok, без таблиц, данных и расширений, которые добавляет в неё проект" for name in dict.fromkeys(clean)]
    base = postgres(services)
    if base is not None:
        chosen["db_env"] = app_db_env(root, services[chosen["service"]], base)
        chosen["db_names"] = [n for n in base[0] if n not in ("app", "db")]
        chosen["env"] = [k for k in chosen["env"] if k not in chosen["db_env"]]
    return chosen


def find_source(root, dockerfile=""):
    """Что собирать; None — собирать по стеку."""
    if dockerfile:
        if not is_file(root, dockerfile):
            raise DockerfileError(f"airlok.yml: нет файла {dockerfile} из build.dockerfile")
        if not inside(root, dockerfile):
            raise DockerfileError(f"airlok.yml: {dockerfile} из build.dockerfile — ссылка за пределы проекта, так нельзя")
        return {"context": "", "dockerfile": dockerfile, "target": "", "service": "", "args": {}, "port": 0,
                "env": [], "defaults": {}, "database": False, "db_names": [], "db_env": {}, "warnings": []}
    src = from_compose(root)
    if src is not None:
        return src
    return find_source(root, "Dockerfile") if is_file(root, "Dockerfile") else None


def guess_port(config):
    """Порт приложения: из EXPOSE, из флагов команды запуска, по серверу (uvicorn и fastapi по
    умолчанию слушают 8000), иначе 8080 — его же Airlok передаёт в PORT."""
    specs = (spec.partition("/") for spec in config.get("ExposedPorts") or {})
    exposed = sorted(p for p in (valid_port(num) for num, _, proto in specs if proto in ("", "tcp")) if p)
    if len(exposed) == 1:
        return exposed[0]
    command = " ".join((config.get("Entrypoint") or []) + (config.get("Cmd") or []))
    for pattern in (PORT_FLAG, BIND_FLAG):
        found = pattern.search(command)
        if found:
            return valid_port(found.group(1)) or DEFAULT_PORT
    if ASGI_CLI.search(command):
        return 8000
    return exposed[0] if exposed else DEFAULT_PORT


def instructions(lines):
    """(команда, весь её текст, номер строки после неё): продолжения через \\ и вложенные документы — часть команды."""
    i = 0
    while i < len(lines):
        if not lines[i].strip() or lines[i].lstrip().startswith("#"):
            i += 1
            continue
        start = i
        while i < len(lines) and (lines[i].rstrip().endswith("\\") or i > start and lines[i].lstrip().startswith("#")):
            i += 1
        i += 1
        name = lines[start].split()[0].upper()
        if name in ("RUN", "COPY", "ADD"):
            for end in HEREDOC.findall("".join(lines[start:i])):
                while i < len(lines) and lines[i].strip() != end:
                    i += 1
                i += 1
        yield name, "".join(lines[start:i]), min(i, len(lines))


def official_frontend(text):
    """Собирает ли Dockerfile обычный сборщик Docker. BuildKit понимает «# syntax=», «// syntax=» и то же в JSON; ищем во всём файле,
    чтобы не повторять его правила о том, где строка ещё действует."""
    text = text.removeprefix("\ufeff")
    return not text.lstrip().startswith("{") and all(OFFICIAL_SYNTAX.fullmatch(name) for name in SYNTAX.findall(text))


def with_node_options(text, value):
    """Dockerfile, в котором шаги RUN видят NODE_OPTIONS со значением value. Стадии без Node не трогаем: их шаги останутся в
    кэше. Не видно, где Node (сборка своим скриптом), — ставим во все. В готовый образ ARG не попадает, если последняя
    стадия сама не перекладывает его в ENV: такую пропускаем, предел сборки больше памяти контейнера."""
    lines = text.splitlines(keepends=True)
    if any(ESCAPE.match(line) for line in lines[:5]):
        raise DockerfileError("в Dockerfile свой знак переноса строк")
    stages, kept = [], False
    for name, body, after in instructions(lines):
        if name == "FROM":
            stages.append([after, False])
            kept = False
        elif name == "RUN" and stages and NODE_TOOL.search(body):
            stages[-1][1] = True
        elif name == "ENV" and "NODE_OPTIONS" in body:
            kept = True
    if kept and stages:
        stages.pop()
    places = [after for after, node in stages if node] or [after for after, _ in stages]
    for after in reversed(places):
        if not lines[after - 1].endswith("\n"):
            lines[after - 1] += "\n"
        lines.insert(after, f"ARG NODE_OPTIONS={value}\n")
    return "".join(lines)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "node-options":
        with open(sys.argv[2], encoding="utf-8") as f:
            try:
                sys.stdout.write(with_node_options(f.read(), sys.argv[3]))
            except DockerfileError as e:
                sys.exit(str(e))
        return
    if len(sys.argv) == 3 and sys.argv[1] == "frontend":
        with open(sys.argv[2], encoding="utf-8", errors="replace") as f:
            sys.exit(0 if official_frontend(f.read()) else 1)
    if sys.argv[1:] == ["guess-port"]:
        print(guess_port(json.load(sys.stdin)))
        return
    sys.exit("использование: dockerfile.py guess-port | node-options ФАЙЛ ЗНАЧЕНИЕ | frontend ФАЙЛ")


if __name__ == "__main__":
    main()
