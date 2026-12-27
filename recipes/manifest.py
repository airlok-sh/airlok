#!/usr/bin/env python3
"""Проверяет airlok.yml и печатает настройки приложения как присваивания для bash.

    manifest.py КАТАЛОГ_ПРОЕКТА

airlok.yml необязателен: без него стек определяется по файлам проекта (detect.py), имя
приходит от дашборда, а адрес выдаёт рецепт. Все значения проходят строгую проверку
формата и экранируются: манифест пишет пользователь или его ИИ, а результат исполняется
через eval от root.
"""
import json
import os
import re
import shlex
import subprocess
import sys

import yaml

from cron import CronError, parse_jobs
from detect import STACKS, DetectError, build_prefix, detect, runtime_warnings, shell_exec, subprojects
from dockerfile import DockerfileError, example_value, find_source, read_example
from envkey import EnvError, read_dotenv
from runset import DATA_DIR, Bad, inside
from runset import parse as parse_run_settings

NAME = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
EXT = re.compile(r"^[a-z0-9]{1,8}$")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
ENV_NAME_ANY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
RESERVED_ENV = {"DATABASE_URL", "UPLOAD_DIR", "UPLOAD_MAX_BYTES", "DATA_DIR", "PORT", "HOSTNAME", "NODE_ENV", "HOME"}
# Переменные, которые проект описывает сам. Правила те же, что у сборщика хостинга airlok
# (internal/builder/env.go): дашборд и рецепт должны спрашивать одно и то же.
EXAMPLE_LINE = re.compile(r"^(#\s*)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
# Значение-заглушка: его всё равно нужно заменить своим.
PLACEHOLDER = re.compile(r"^(<.*>|.*\byour[-_ ].*|change[-_ ]?me|replace[-_ ]?me|replace[-_ ]with[-_ ].*|paste[-_ ].*|.*[-_ ]here|x{3,}|\.\.\.|todo)$", re.I)
# Комментарий говорит, что без значения можно обойтись.
OPTIONAL_HINT = re.compile(r"необязательн|по умолчанию|можно не |optional|default", re.I)
EXAMPLE_RESERVED = {"PORT", "HOST", "HOSTNAME", "HOME", "NODE_ENV"}
# Каталог готового сайта: путь внутри проекта без выходов наверх и скрытых каталогов
# (кроме .vitepress/dist — так его кладёт VitePress).
# Путь проверки: от корня сайта, без пробелов и фрагмента — так же, как на хостинге.
HEALTH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,199}$")
OUTPUT = re.compile(r"^(\.|(\.vitepress/)?[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*)$")
DOCKERFILE = re.compile(r"^(\./)?[A-Za-z0-9_][A-Za-z0-9_./-]*$")


NO_OUTBOUND = "outbound_network: false пока не поддерживается, приложение получит доступ в интернет"
COMPOSEFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "composefile.py")
COMPOSE_SECONDS = 60


class ManifestError(Exception):
    pass


class ComposeRefused(ManifestError):
    """Дело в compose.yml, а не в airlok.yml. optional — запускать compose целиком никто не просил."""

    def __init__(self, message, optional=False):
        super().__init__(message)
        self.optional = optional


class BuiltOtherwise(ManifestError):
    """Просят compose, а приложение уже работает без него."""


def run_settings():
    """Настройки запуска из дашборда или airlokctl settings (runset.py): заполненное в них главнее airlok.yml."""
    try:
        return parse_run_settings(os.environ.get("AIRLOK_RUN_SETTINGS") or "{}")
    except Bad as e:
        raise ManifestError(str(e)) from None


def section(data, key):
    value = data.get(key) or {}
    if not isinstance(value, dict):
        raise ManifestError(f"раздел {key} должен быть словарём")
    return value


def flag(data, key, default=False):
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise ManifestError(f"{key} должен быть true или false")
    return value


def number(data, key, default, low, high):
    value = data.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise ManifestError(f"{key} должен быть целым числом от {low} до {high}")
    return value


def command(data, key, label):
    value = data.get(key, "")
    if not isinstance(value, str) or len(value) > 1000 or any(c in value for c in "\n\r\x00"):
        raise ManifestError(f"{label}: одна строка до 1000 символов")
    return value.strip()


def choice(data, key, allowed, label):
    value = data.get(key, "")
    if value in ("", None):
        return ""
    if not isinstance(value, str) or value not in allowed:
        raise ManifestError(f"{label}: одно из значений {', '.join(allowed)}")
    return value


def env_spec(value):
    """env из airlok.yml: список имён (все обязательные) или словарь «ИМЯ: описание» /
    «ИМЯ: {required, secret, description, default, build}»; без default переменная обязательна.
    build — явно указанное «нужна ли сборке», None — решает имя (build_by_default)."""
    if value is None:
        return []
    if isinstance(value, list):
        if not all(isinstance(n, str) for n in value):
            raise ManifestError("env: список имён переменных вида OPENAI_API_KEY")
        return [{"name": n, "required": True, "build": None} for n in value]
    if not isinstance(value, dict):
        raise ManifestError("env: список имён переменных или словарь «ИМЯ: описание»")
    out = []
    for name, spec in value.items():
        if spec is None or isinstance(spec, str):
            out.append({"name": name, "required": True, "build": None})
            continue
        if not isinstance(spec, dict) or set(spec) - {"required", "secret", "description", "default", "build"}:
            raise ManifestError(f"env.{name}: описание строкой или поля required, secret, description, default, build")
        default = spec.get("default", "")
        required = spec.get("required", default in ("", None))
        if not isinstance(required, bool):
            raise ManifestError(f"env.{name}.required должен быть true или false")
        build = spec.get("build")
        if build is not None and not isinstance(build, bool):
            raise ManifestError(f"env.{name}.build должен быть true или false")
        out.append({"name": name, "required": required, "build": build})
    return out


def parse_env_example(text):
    """Пустое значение или заглушка — переменная обязательна (выкатку она всё же не останавливает,
    см. ENV_HINTS), заполненное или закомментированная строка — необязательна. «По умолчанию» или
    «необязательно» в комментарии над строкой тоже делают её необязательной."""
    out, notes = [], []
    for line in text.splitlines():
        line = line.strip()
        m = EXAMPLE_LINE.match(line)
        if not line:
            notes = []
            continue
        if m is None:
            notes = notes + [line.lstrip("#").strip()] if line.startswith("#") else []
            continue
        commented, name, value = m.group(1), m.group(2), example_value(m.group(3))
        desc, notes = " ".join(notes), []
        if name in EXAMPLE_RESERVED or any(v["name"] == name for v in out):
            continue
        required = not commented and (value == "" or PLACEHOLDER.match(value) is not None) and not OPTIONAL_HINT.search(desc)
        out.append({"name": name, "required": required, "example": True})
    return out


def merge_env(*sources):
    """Первый источник важнее: airlok.yml, потом .env.example."""
    out = []
    for src in sources:
        for v in src:
            if not any(o["name"] == v["name"] for o in out):
                out.append(v)
    return out


def settings(data, root):
    """Настройки приложения. Compose, который целиком не запустить (доступ к серверу, особые права), не мешает опубликовать само приложение, если
    оно собирается и отдельно."""
    try:
        return parse(data, root)
    except ComposeRefused as refused:
        if not refused.optional:
            raise
        try:
            values = parse(data, root, compose=False)
        except ManifestError:
            raise refused from None
        note = f"compose-файл целиком не запустить: {refused}. Публикуем одно приложение, без остальных служб"
        return {**values, "RUNTIME_WARNINGS": "\n".join(filter(None, (note, values["RUNTIME_WARNINGS"])))}


def parse(data, root, compose=True):
    if data is None:
        data = {"version": 1}
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ManifestError("ожидается version: 1")

    app = section(data, "app")
    name = str(app.get("name", ""))
    if name and not NAME.match(name):
        raise ManifestError("app.name: латиница в нижнем регистре, цифры и дефис, от 2 до 31 символа")
    domain = str(app.get("domain", "")).lower()
    # fullmatch: с переводом строки в конце занятый домен разошёлся бы с записанным в nginx.
    if domain and not DOMAIN.fullmatch(domain):
        raise ManifestError("app.domain: домен вида app.example.ru")
    stack = choice(app, "stack", STACKS + ("docker", "compose"), "app.stack")
    kind = choice(app, "type", ("web", "worker"), "app.type")

    build = section(data, "build")
    output = command(build, "output", "build.output")
    if output and not OUTPUT.match(output):
        raise ManifestError("build.output: каталог внутри проекта, например dist")
    dockerfile = str(build.get("dockerfile", ""))
    if dockerfile and (not DOCKERFILE.match(dockerfile) or ".." in dockerfile.split("/")):
        raise ManifestError("build.dockerfile: путь внутри проекта, например docker/Dockerfile.prod")
    run = section(data, "run")
    release = command(run, "release", "run.release")
    health = command(run, "health", "run.health")
    if health and (not HEALTH.match(health) or health.startswith("//")):
        raise ManifestError("run.health: путь на сайте приложения, например /healthz")
    runtime = section(data, "runtime")
    versions = {k: str(runtime.get(k, "")) for k in ("node", "python", "go")}
    run_command = command(run, "command", "run.command")
    chosen = run_settings()
    asked = {"FILE_PORT": number(run, "port", 0, 0, 65535), "FILE_SERVICE": command(run, "service", "run.service"),
             "FILE_DATA": int(flag(section(section(data, "capabilities"), "data"), "enabled"))}
    service = chosen.get("service") or asked["FILE_SERVICE"]
    # airlok.yml только с именем, адресом и переменными не говорит, как запускать приложение: compose по-прежнему в силе. Постоянная папка из
    # настроек запуска тоже: остальные службы без него пропали бы молча.
    given = any(data.get(key) for key in ("build", "run", "runtime", "capabilities"))
    try:
        mode = compose_mode(given, stack, service) if compose else ""
    except BuiltOtherwise as e:
        if stack or not chosen.get("service"):
            raise
        own = os.environ.get("AIRLOK_APP_NAME") or name or "ИМЯ"
        raise ComposeRefused(f"{e}. Служба-сайт {service} выбрана в настройках запуска. Если compose не нужен, уберите её: в дашборде «Настройки» → «Запуск» или на "
                             f'сервере sudo airlokctl settings {own} --service ""') from None
    try:
        plan = compose_plan(root, mode, service)
    except ComposeRefused as e:
        if chosen.get("service"):
            raise ComposeRefused(f"{e}. Служба-сайт выбрана в настройках запуска: {service}") from None
        raise
    lost = plan.get("lost")
    if lost is None:
        return compose_values(data, plan, {"APP_NAME": name, "APP_DOMAIN": domain, "HEALTH_PATH": health, "APP_KIND": kind, **asked}, chosen)
    docker = docker_source(root, stack, dockerfile)
    try:
        if docker:
            plan = {"stack": "docker", "kind": kind or "web", "framework": docker_label(docker), "node": "", "python": "",
                    "go": "", "bun": False, "install": "", "build": "", "output": "", "start": run_command}
        else:
            plan = detect(root, stack=stack, kind=kind, build_command=command(build, "command", "build.command"),
                          build_output=output, run_command=run_command, **versions)
    except DetectError as e:
        found = subprojects(root)
        if found and not stack:
            raise ManifestError(f"{e}. Похоже, приложения лежат в подкаталогах: {', '.join(found[:5])} — "
                                "укажите нужный как каталог проекта в настройках приложения в дашборде")
        raise ManifestError(str(e))

    caps = section(data, "capabilities")
    db = section(caps, "database")
    db_enabled = flag(db, "enabled") or bool(docker and docker["database"])
    folders = list(dict.fromkeys(([DATA_DIR] if asked["FILE_DATA"] else []) + ([chosen["data"]] if "data" in chosen else [])))
    uploads = section(caps, "uploads")
    exts = uploads.get("allowed", [])
    if not isinstance(exts, list) or not all(isinstance(e, str) and EXT.match(e) for e in exts):
        raise ManifestError("capabilities.uploads.allowed: список расширений вида [jpg, png, pdf]")
    uploads_enabled = flag(uploads, "enabled")
    if uploads_enabled and not exts:
        raise ManifestError("capabilities.uploads.allowed: перечислите разрешённые расширения")
    if uploads_enabled and any(inside(folder, f"{DATA_DIR}/uploads") for folder in folders):
        raise ManifestError(f"постоянная папка: в {DATA_DIR}/uploads уже лежат загрузки из airlok.yml. Выберите другой путь")
    if plan["stack"] == "static":
        if uploads_enabled or db_enabled or asked["FILE_DATA"]:
            raise ManifestError("у статического сайта нет своего кода на сервере: база и загрузки ему недоступны")
        if folders:
            folders = []
            lost.append("постоянная папка из настроек запуска не нужна: это сайт из готовых файлов, своей программы у него нет")
    if plan["kind"] == "worker" and uploads_enabled and flag(uploads, "public", True):
        raise ManifestError("у фонового приложения нет сайта: загрузки только с public: false")
    try:
        cron = parse_jobs(caps.get("cron"))
    except CronError as e:
        raise ManifestError(str(e)) from None
    if plan["stack"] == "static" and (cron or release):
        raise ManifestError("у статического сайта нет своего кода на сервере: run.release и задачам по расписанию нечего запускать")

    # Эта возможность описана в формате, но рецепт её ещё не умеет. Лучше честно
    # остановиться, чем молча развернуть приложение не так, как просили.
    if not flag(caps, "outbound_network", True):
        raise ManifestError(NO_OUTBOUND)

    declared = declared_env(data)
    clash = RESERVED_ENV.intersection(v["name"] for v in declared)
    if clash:
        raise ManifestError(f"env: {', '.join(sorted(clash))} задаёт сам рецепт, уберите из списка")
    # Что задаёт рецепт, спрашивать незачем; DATABASE_URL — только когда базу заводит он сам.
    provided = RESERVED_ENV - ({"DATABASE_URL"} if not db_enabled else set()) | set(docker["db_env"] if docker else ())
    from_compose = [{"name": n, "required": True} for n in docker["env"]] if docker else []
    needed = [v for v in merge_env(declared, from_compose, parse_env_example(read_example(root)))
              if v["required"] and v["name"] not in provided]
    # Пустое значение в .env.example — только подсказка: авторы оставляют пустыми и ключи
    # необязательных интеграций, а без нужной переменной приложение само скажет об этом при запуске.
    env = [v["name"] for v in needed if not v.get("example")]
    hints = [v["name"] for v in needed if v.get("example")]

    resources = section(data, "resources")
    return {
        "APP_NAME": name,
        "APP_STACK": plan["stack"],
        "APP_KIND": plan["kind"],
        "APP_FRAMEWORK": plan["framework"],
        "APP_DOMAIN": domain,
        "NODE_VERSION": plan["node"],
        "PYTHON_VERSION": plan["python"],
        "GO_VERSION": plan["go"],
        "APP_BUN": int(plan["bun"]),
        "BUILD_INSTALL": plan["install"],
        "BUILD_CMD": plan["build"],
        "BUILD_PREFIX": build_prefix(plan),
        # Шаг установки, который зависит от кода проекта: после снимка зависимостей он идёт отдельно.
        "BUILD_COMPILE": plan.get("compile", ""),
        "BUILD_OUTPUT": plan["output"],
        "RUN_CMD": shell_exec(plan["start"]) or plan["start"],
        "RELEASE_CMD": release,
        "CRON_JOBS": json.dumps(cron, ensure_ascii=False),
        "HEALTH_PATH": health,
        "DB_ENABLED": int(db_enabled),
        "DATA_ENABLED": int(bool(folders)),
        "DATA_PATHS": " ".join(folders),
        "UPLOADS_ENABLED": int(uploads_enabled),
        "UPLOADS_PUBLIC": int(flag(uploads, "public", True)),
        "UPLOAD_MAX_MB": number(uploads, "max_size_mb", 10, 1, 512),
        "UPLOAD_EXTS": " ".join(sorted(set(exts))),
        "ENV_NAMES": " ".join(env),
        "ENV_HINTS": " ".join(hints),
        "ENV_BLANK": "",
        # Явное build из airlok.yml; остальное решает имя (envkey.py build-env).
        "ENV_BUILD": " ".join(v["name"] for v in declared if v["build"] is True),
        "ENV_NO_BUILD": " ".join(v["name"] for v in declared if v["build"] is False),
        "MEMORY_MB": number(resources, "memory_mb", 512, 128, 8192),
        "DOCKER_CONTEXT": docker["context"] if docker else "",
        "DOCKER_FILE": docker["dockerfile"] if docker else "",
        "DOCKER_TARGET": docker["target"] if docker else "",
        "DOCKER_PORT": chosen.get("port") or asked["FILE_PORT"] or (docker["port"] if docker else 0),
        # Какой порт человек назвал сам, для приложений, собранных по файлам: они получат его и в PORT.
        "OWN_PORT": chosen.get("port", 0),
        **asked,
        "DOCKER_ARGS": "\n".join(f"{k}={v}" for k, v in literal_args(docker).items()),
        "DOCKER_DEFAULTS": "\n".join(f"{k}={v}" for k, v in sorted(docker["defaults"].items()) if "\n" not in v) if docker else "",
        "DOCKER_DB_NAMES": " ".join(docker["db_names"]) if docker else "",
        "DOCKER_DB_ENV": "\n".join(f"{k}={v}" for k, v in sorted(docker["db_env"].items())) if docker else "",
        "DOCKER_WARNINGS": "\n".join(docker["warnings"]) if docker else "",
        "RUNTIME_WARNINGS": "\n".join([*lost, *runtime_warnings(plan)]),
    }


def declared_env(data):
    declared = env_spec(data.get("env"))
    if len(declared) > 100 or not all(isinstance(v["name"], str) and ENV_NAME.match(v["name"]) for v in declared):
        raise ManifestError("env: до 100 имён переменных вида OPENAI_API_KEY")
    return declared


def compose_mode(given, stack, service):
    """Запускать ли compose проекта целиком: always — да, optional — если он описывает само приложение, "" — нет. AIRLOK_BUILT_AS — как
    приложение работает сейчас (files, docker, compose): данные лежат у этих способов по-разному, поэтому сам он не меняется."""
    built = os.environ.get("AIRLOK_BUILT_AS", "")
    if built == "compose":
        if stack not in ("", "compose"):
            raise ManifestError("приложение запущено из compose, там же его данные: другим способом его не запустить. Создайте для этого новое приложение под другим именем или удалите это вместе с данными")
        return "always"
    if stack == "compose" or service and not stack:
        if built:
            raise BuiltOtherwise("приложение уже работает без compose, и данные его лежат иначе. Чтобы запустить compose целиком, создайте новое приложение под другим именем или удалите это вместе с данными")
        return "always"
    return "" if given or built or stack else "optional"


def kept_volumes():
    """Тома, которые у приложения уже есть (parts.json)."""
    path = os.environ.get("AIRLOK_KNOWN_PARTS", "")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)["volumes"]


def compose_plan(root, mode, service):
    """План composefile.py или {"lost": [...]}, если запускать надо не compose: чего при этом не будет. Отдельным процессом: пределы памяти и времени
    стоят на нём."""
    if not mode:
        return {"lost": []}
    values = {}
    try:
        for path in filter(None, os.environ.get("AIRLOK_ENV_FILES", "").split(":")):
            values.update(read_dotenv(path, any_name=True))
    except EnvError as e:
        raise ComposeRefused(str(e)) from None
    request = json.dumps({"values": values, "site": service, "optional": mode == "optional", "kept": kept_volumes(),
                          "project": os.environ.get("AIRLOK_GIT_SLUG", "").rpartition("__")[2]})
    try:
        done = subprocess.run([sys.executable, COMPOSEFILE, root], input=request, capture_output=True, text=True, timeout=COMPOSE_SECONDS)
    except subprocess.TimeoutExpired:
        raise ComposeRefused("compose-файл не разобрать: это занимает слишком много времени", mode == "optional") from None
    if done.returncode:
        # Свои причины composefile.py пишет по одной в строке, а убитому за перерасход и сломанному сказать нечего.
        said = done.stderr.strip() if done.returncode == 1 and "Traceback" not in done.stderr else ""
        raise ComposeRefused("; ".join(said.splitlines()) or "compose-файл не разобрать: он слишком большой или запутанный", mode == "optional")
    plan = json.loads(done.stdout)
    if "lost" in plan and mode == "always":
        raise ComposeRefused("в проекте нет compose.yml, а приложение запускается из него: верните файл или создайте новое приложение под другим именем")
    return plan


def compose_values(data, plan, known, chosen):
    """Настройки приложения, которое запускается из compose целиком."""
    run, caps, build = section(data, "run"), section(data, "capabilities"), section(data, "build")
    extra = [f"build.{key}" for key in build] + [f"run.{key}" for key in ("command", "release") if run.get(key)]
    extra += [f"capabilities.{key}" for key in ("database", "data", "uploads", "cron") if caps.get(key)]
    if extra:
        raise ManifestError(f"приложение запускается из {plan['file']}, поэтому {', '.join(extra)} не подействует: опишите это там")
    if not flag(caps, "outbound_network", True):
        raise ManifestError(NO_OUTBOUND)
    if known["APP_KIND"] == "worker":
        plan["site"] = None
    port = chosen.get("port") or known["FILE_PORT"]
    if "data" in chosen:
        plan["notes"].append("постоянная папка из настроек запуска не нужна: службы compose хранят данные в своих томах, и они сохраняются")
    if plan["site"] and port:
        plan["site"]["port"] = port
    path = os.environ.get("AIRLOK_PLAN_FILE")
    if path:
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            json.dump(plan, f, ensure_ascii=False)
    declared, names = declared_env(data), list(plan["services"])
    missing = [v["name"] for v in plan["variables"] if v["missing"]]
    more = f" и ещё {len(names) - 5}" if len(names) > 5 else ""
    return {
        **dict.fromkeys(("NODE_VERSION", "PYTHON_VERSION", "GO_VERSION", "BUILD_INSTALL", "BUILD_CMD", "BUILD_PREFIX", "BUILD_COMPILE", "BUILD_OUTPUT",
                         "RUN_CMD", "RELEASE_CMD", "UPLOAD_EXTS", "DOCKER_CONTEXT", "DOCKER_FILE", "DOCKER_TARGET", "DOCKER_ARGS", "DOCKER_DEFAULTS",
                         "DOCKER_DB_NAMES", "DOCKER_DB_ENV", "DOCKER_WARNINGS", "DATA_PATHS"), ""),
        **dict.fromkeys(("APP_BUN", "DB_ENABLED", "DATA_ENABLED", "UPLOADS_ENABLED", "UPLOADS_PUBLIC", "DOCKER_PORT", "OWN_PORT"), 0),
        **known,
        "APP_STACK": "compose",
        "APP_KIND": "web" if plan["site"] else "worker",
        "APP_FRAMEWORK": f"{plan['file']} ({', '.join(names[:5])}{more})",
        "CRON_JOBS": "[]",
        # Сколько принимает сайт, решают его службы, а nginx только не должен мешать.
        "UPLOAD_MAX_MB": 512,
        "ENV_NAMES": " ".join(dict.fromkeys(missing + [v["name"] for v in declared if v["required"]])),
        "ENV_HINTS": " ".join(v["name"] for v in plan["variables"] if v["hint"] and not v["missing"]),
        # Автор умолчания не дал, но и обязательной не назвал: службе хватит пустого значения.
        "ENV_BLANK": " ".join(v["name"] for v in plan["variables"] if v["missing"] and not v["required"]),
        "ENV_BUILD": " ".join(v["name"] for v in declared if v["build"] is True),
        "ENV_NO_BUILD": " ".join(v["name"] for v in declared if v["build"] is False),
        # Предел на все службы вместе; 0 — три четверти памяти сервера.
        "MEMORY_MB": number(section(data, "resources"), "memory_mb", 0, 256, 1 << 20) if section(data, "resources").get("memory_mb") else 0,
        "RUNTIME_WARNINGS": "\n".join(plan["notes"]),
    }


def docker_source(root, stack, dockerfile):
    """Что собирать по Dockerfile. Явный стек его отменяет, как на хостинге. Приложение, которое уже
    собирается по файлам, само способ не меняет (AIRLOK_BUILT_AS): Dockerfile мог лежать в проекте
    давно и не быть рабочим. Для него нужен явный build.dockerfile или app.stack: docker."""
    if stack not in ("", "docker"):
        return None
    if not stack and not dockerfile and os.environ.get("AIRLOK_BUILT_AS") == "files":
        return None
    try:
        source = find_source(root, dockerfile)
    except DockerfileError as e:
        raise ManifestError(str(e)) from None
    if stack == "docker" and source is None:
        raise ManifestError("app.stack: docker, но в проекте нет Dockerfile: положите его в каталог проекта или укажите build.dockerfile")
    return source


def docker_label(source):
    return f"{source['dockerfile']}, сервис {source['service']} из compose" if source["service"] else source["dockerfile"]


def literal_args(source):
    """Аргументы сборки из compose.yml: значение известно только у готовых строк. Переменные приложения
    доходят до сборки отдельно, по правилам переменных сборки."""
    if not source:
        return {}
    return {k: v for k, v in source["args"].items() if ENV_NAME_ANY.match(k) and "$" not in v and "\n" not in v}


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "name":
        # Имя нужно рецепту раньше настроек: от него зависит, менять ли способ сборки.
        try:
            with open(os.path.join(sys.argv[2], "airlok.yml"), encoding="utf-8") as f:
                name = str(section(yaml.safe_load(f) or {}, "app").get("name", ""))
        except (OSError, yaml.YAMLError, ManifestError, AttributeError):
            return
        print(name if NAME.match(name) else "")
        return
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit("использование: manifest.py КАТАЛОГ_ПРОЕКТА")
    root = sys.argv[1]
    path = os.path.join(root, "airlok.yml")
    try:
        data = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        values = settings(data, root)
    except (OSError, yaml.YAMLError) as e:
        sys.exit(f"Ошибка: не удалось прочитать манифест: {e}")
    except ManifestError as e:
        sys.exit(f"Ошибка в airlok.yml: {e}" if os.path.exists(path) and not isinstance(e, ComposeRefused) else f"Ошибка: {e}")
    for key, value in values.items():
        print(f"{key}={shlex.quote(str(value))}")


if __name__ == "__main__":
    main()
