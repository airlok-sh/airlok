#!/usr/bin/env python3
"""Compose чужого проекта на своём сервере: какие службы запускать, где сайт, где данные и чего не хватает.

Файл проекта — чужой ввод, и Docker его не получает: в нём можно попросить папку сервера, docker.sock или privileged,
а это root на сервере. Поэтому разбираем его сами и собираем свой compose.yml только из известных полей. Файлы при
разборе открываются только внутри проекта, ничего не запускается и не скачивается.

    composefile.py КАТАЛОГ <ЗАПРОС.json — план в JSON; отказ — код 1 и причины, каждая на своей строке

В запросе (пустой — тоже запрос): values — переменные, которые уже задал человек; site — какую службу он выбрал сайтом; kept — тома, которые у
приложения уже есть; project — имя репозитория; optional — если compose в проекте только для разработки, а само приложение запускается без него, вместо плана
ответить {"lost": [что при этом не запустится]}. Вызывать так, а не через read(): пределы памяти и времени стоят на процесс.
"""
import hashlib
import json
import os
import posixpath
import re
import resource
import shlex
import signal
import sys
import unicodedata

import yaml

from detect import DetectError, guess_stack, is_bot, load_package, nested_code, other_language
from dockerfile import (ADMIN_TOOLS, COMPOSE_FILES, DATABASES, SERVICE_NAME, DockerfileError, adds_files, compose_port, inside, instructions, is_admin, is_file,
                        is_postgres, last_base, own_base, prebuilt, service_source, valid_port)

OVERRIDE_FILES = ("compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml", "docker-compose.override.yml")
MAX_FILE = 256 << 10
MAX_NODES = 20000
MAX_SERVICES = 25
# Больше не бывает ни у одного значения, а «$A$A» раз за разом удваивает его.
MAX_VALUE = 64 << 10
MAX_PATH = 1024
MAX_DEPTH = 60
MAX_ITEMS = 100
MAX_REASONS, MAX_NOTES = 30, 100
# Столько текста прочтём из всех файлов проекта вместе.
MAX_READ = 1 << 20
MIN_MEMORY_MB = 32
# Разбор идёт от root: что бы ни придумали в файле, сервер из-за него не встанет.
CPU_SECONDS, MEMORY_BYTES = 20, 1 << 30

VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ENV_KEY = re.compile(r"[^=\s$\x00-\x1f]{1,256}")
ENV_LINE = re.compile(r"""^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*[=:](?:[ \t]*'([^']*)'|[ \t]*"((?:[^"\\]|\\.)*)"|([^\n]*))""", re.M | re.S)
ENV_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "$": "$$"}
EXAMPLES = ("{}.example", "{}.sample", "{}.template", "{}.dist", "example{}", "sample{}")
PLACEHOLDER = re.compile(r"^(<.*>|.*\byour[-_ ].*|change[-_ ]?(?:me|this).*|replace[-_ ]?me|replace[-_ ]with[-_ ].*|paste[-_ ].*|x{3,}|\.\.\.|todo)$", re.I)
SECRET_NAME = re.compile(r"PASS|SECRET|TOKEN|KEY|SALT|PWD|CREDENTIAL", re.I)
URL_WITH_PASSWORD = re.compile(r"://[^/\s]*@")

# Папки того, кто запускает compose. Пути дальше разбираются как обычные относительные и домашние.
SHELL_VARS = {"PWD": ".", "HOME": "~"}
# Эти имена занял сам Airlok, и задать их человек не может. Значение берём, только если его нет ни у человека, ни в проекте.
PROVIDED = {"HOST": "0.0.0.0", "HOSTNAME": "0.0.0.0", "NODE_ENV": "production", "PORT": "8080"}

IMAGE = re.compile(r"^[a-z0-9][A-Za-z0-9._/:@-]{0,254}$")
# Образы приложений на этом сервере: по такому имени или по началу номера образа чужой проект получил бы код соседа.
LOCAL_IMAGE = re.compile(r"^(?:(?:index\.)?docker\.io/)?(?:library/)?airlok-|^(?:sha256:)?[0-9a-f]+$")
# Реестр самого сервера или его внутренней сети: снаружи его не видно, поэтому и пароля на нём обычно нет.
INNER_REGISTRY = re.compile(r"^(?:localhost|[^./:]+(?=:)|[^/:]+\.(?:local|localhost|internal|lan|home|corp)|127\.[0-9.]+|10\.[0-9.]+|192\.168\.[0-9.]+|172\.(?:1[6-9]|2[0-9]|3[01])\.[0-9.]+|"
                            r"169\.254\.[0-9.]+|0\.0\.0\.0)(?::[0-9]+)?/", re.I)
USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?$")
SIGNALS = {s.name.removeprefix("SIG") for s in signal.Signals} | {str(number) for number in range(1, 65)}
DURATION = re.compile(r"(?:[0-9]{1,9}(?:\.[0-9]{1,9})?(?:us|ms|s|m|h|d|w)){1,6}")
SIZE = re.compile(r"([0-9]{1,15}(?:\.[0-9]{1,9})?)\s*([kmgt]?)i?b?", re.I)
# В пути двоеточие для Docker отделяет папку от параметров, а U+0085 и U+2028 для YAML — перевод строки: «a\x85b» он прочёл бы как «a b».
BAD_PATH = re.compile("[:\x00-\x1f\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff\ud800-\udfff]")
YAML_BREAKS = re.compile("[\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff]")
CONDITIONS = ("service_started", "service_healthy", "service_completed_successfully")

# Права, которые Docker и так даёт контейнерам. Больше не даём никому, а готовым образам оставляем только нужные, чтобы
# сменить владельца своих файлов, уйти из root (Redis 8 при этом ещё и отказывается от прав, на что нужно SETPCAP) и занять порт 80.
DEFAULT_CAPS = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP",
                "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
# Просят для скорости; без них программы обычно работают.
OPTIONAL_CAPS = {"IPC_LOCK", "SYS_NICE", "SYS_RESOURCE"}
IMAGE_CAPS = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_BIND_SERVICE", "SETGID", "SETPCAP", "SETUID"]

# Поле → чего просит проект. Любое непустое значение — отказ.
FORBIDDEN = {
    "privileged": "полный доступ к серверу", "devices": "доступ к устройствам сервера", "device_cgroup_rules": "доступ к устройствам сервера",
    "gpus": "доступ к видеокарте сервера", "volumes_from": "папки другого контейнера", "cgroup_parent": "чужую группу процессов сервера",
    "use_api_socket": "управление Docker сервера", "provider": "запуск программы на самом сервере", "credential_spec": "учётные данные сервера",
    "runtime": "другую среду запуска контейнеров",
}
# Поле → значения, при которых контейнер остаётся отделённым от сервера и соседей.
NAMESPACES = {"network_mode": ("bridge", "default", "none"), "pid": ("private",), "ipc": ("private", "shareable", "none"), "uts": ("private",),
              "cgroup": ("private",), "userns_mode": ("private",)}
BUILD_FORBIDDEN = {"ssh": "ключи SSH сервера", "secrets": "секреты сервера", "network": "свою сеть при сборке", "entitlements": "особые права при сборке",
                   "privileged": "полный доступ к серверу при сборке", "additional_contexts": "дополнительные папки или образы для сборки"}
# Поля, без которых всё работает: их решает Airlok или они ничего не меняют.
IGNORED = {"annotations", "attach", "build", "cap_drop", "container_name", "deploy", "develop", "expose", "image", "labels", "logging", "mem_limit",
           "mem_reservation", "mem_swappiness", "memswap_limit", "pids_limit", "profiles", "pull_policy", "scale", "stdin_open", "tty"}
# Поле другого вида Docker тоже не принял бы. У остальных полей значение — строка, число или да/нет.
SHAPES = {**dict.fromkeys(("cap_add", "cap_drop", "configs", "device_cgroup_rules", "devices", "expose", "links", "ports", "profiles", "secrets",
                           "security_opt", "volumes", "volumes_from"), list),
          **dict.fromkeys(("command", "entrypoint", "tmpfs"), (str, list)), **dict.fromkeys(("deploy", "healthcheck", "logging", "ulimits"), dict),
          **dict.fromkeys(("annotations", "depends_on", "environment", "extra_hosts", "labels", "networks"), (dict, list))}
HANDLED = {"cap_add", "command", "configs", "depends_on", "entrypoint", "env_file", "environment", "extends", "extra_hosts", "healthcheck", "hostname",
           "init", "links", "networks", "ports", "read_only", "restart", "secrets", "security_opt", "shm_size", "stop_grace_period", "stop_signal",
           "tmpfs", "ulimits", "user", "volumes", "working_dir"}

DOCKER_SOCKET = re.compile(r"(?:docker|containerd|podman)\.sock\b")
# Прокси и обновляторы, которым нужен Docker сервера: адрес, сертификат и обновления — дело самого Airlok.
SERVER_HELPERS = re.compile(r"(?:^|/)(?:traefik|nginx-proxy|acme-companion|letsencrypt-nginx-proxy-companion|caddy-docker-proxy|watchtower|autoheal|docker-gen)(?:[:@]|$)")
# Здесь авторы держат данные своих приложений: сам сервер им не нужен, хватит своей пустой папки.
DATA_ROOTS = re.compile(r"^/(?:mnt|srv|opt|data|docker|storage|volume\d*)/[^/]")
VAR_PATH = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/")
# По такому имени ждут файл. Пустая папка на его месте сломала бы программу непонятной ошибкой.
FILE_NAME = re.compile(r"[^/]\.(?:cfg|cnf|conf|crt|db|env|hcl|html|ini|js|json|key|log|lua|pem|php|properties|py|rb|sh|sql|sqlite3?|toml|ts|txt|xml|ya?ml)$"
                       r"|/(?:Caddyfile|htpasswd|\.env|\.htpasswd)$")
CLOCK_FILES = ("/etc/localtime", "/etc/timezone")
CONFIG_TARGETS = ("/etc/", "/usr/local/etc/", "/docker-entrypoint", "/usr/share/nginx/html")
EMPTY_FILES = {".gitkeep", ".keep", ".gitignore", ".dockerignore", "README.md", "readme.md", ".DS_Store"}
# Зависимости лежат в образе и меняются с каждой сборкой: том с прошлыми спрятал бы новые.
DEPENDENCIES = re.compile(r"/(?:node_modules|\.venv|venv|vendor|\.next|\.nuxt)$")
CODE_FILES = re.compile(r"\.(?:c|cc|conf|cpp|cs|css|ex|exs|go|html?|java|jsx?|kt|lua|mjs|php|pl|py|rb|rs|scala|sh|sql|svelte|tsx?|vue)$", re.I)

# Тоже базы, но отвечают они по HTTP, и без приложения рядом сайтом бывают сами.
STORES = ("arangodb", "chroma", "couchdb", "meilisearch", "milvus", "neo4j", "opensearch", "qdrant", "surrealdb", "typesense", "weaviate")
# Помощники приложения: рядом с кодом человека сайт — не они, а его приложение.
HELPERS = re.compile(r"(?:^|[/-])(?:alertmanager|alloy|browserless|cadvisor|clamav|consul|exporter|filebeat|fluent-?bit|fluentd|flower|flyway|gotenberg|grafana|imgproxy|jaeger|keycloak|kibana|"
                     r"liquibase|localstack|logstash|loki|metabase|minio|ollama|otel|prometheus|redoc|selenium|swagger-ui|tempo|temporalio|tika|vault|zipkin)(?=[-:@/]|$)")
PROXIES = re.compile(r"(?:^|[/-])(?:nginx|caddy|httpd|haproxy|traefik|openresty)(?=[-:@]|$)")
# Образы, в которых запускают код из папки проекта.
RUNTIMES = re.compile(r"(?:^|[/-])(?:node|bun|deno|python|php|ruby|golang|rust|elixir|perl|openjdk|eclipse-temurin|amazoncorretto|maven|gradle|composer|frankenphp|"
                      r"tomcat|nginx|httpd|caddy|openresty)(?=[-:@]|$)")
# Так запускают разработку: зависимости ставятся на ходу, код перечитывается с диска. Второе на сервере тоже работает, только медленнее.
DEV_COMMAND = re.compile(r"\b(?:npm|yarn|pnpm|bun)\s+(?:run\s+)?(?:i|ci|install|dev|develop|watch|start:dev|start-watch)\b|\b(?:pip3?|composer|bundle)\s+install\b|"
                         r"\b(?:next|nuxt|vite|astro|ng)\s+(?:dev|serve)\b|\b(?:ts-node-dev|air)\b|\bgo\s+run\b")
RELOAD_COMMAND = re.compile(r"\b(?:nodemon|runserver)\b|--(?:reload|watch|debug)\b")
# Команда ставит зависимости в саму папку проекта.
INSTALL_HERE = re.compile(r"\b(?:npm|pnpm|bun)\s+(?:i|ci|install)\b(?![^&;|\"']*\s(?:-g|--global)\b)|\byarn(?:\s+install)?\s*(?:$|[&;|\"'])|\bcomposer\s+install\b")
# Образы, которые без команды ничего не запускают.
BARE_IMAGES = re.compile(r"(?:^|/)(?:python|node|ruby|golang|rust|elixir|openjdk|eclipse-temurin|alpine|debian|ubuntu|busybox|bun|deno)(?=[:@]|$)")
SITE_NAME = re.compile(r"(?:^|[-_.])(?:web|www|front|frontend|client|ui|nginx|proxy|gateway|site|portal|dashboard|control-center|grafana|kibana|react|vue|next|nextjs|nuxt|angular|"
                       r"svelte|sveltekit|streamlit)(?:$|[-_.\d])")
INNER_NAME = re.compile(r"(?:^|[-_.])(?:api|backend|worker|broker|queue|jobs?|scheduler|cron|migrat\w*|connect|registry|exporter|celery|beat|flower|bot|parser|scraper|ml|"
                        r"socket|websocket|ws)(?:$|[-_.\d])")
# Так называют и весь сайт, и его серверную часть.
SERVER_NAME = re.compile(r"(?:^|[-_.])(?:server|django|flask|fastapi|express|laravel)(?:$|[-_.\d])")
# Панель рядом с сайтом — не он сам.
PANEL_NAME = re.compile(r"(?:^|[-_.])(?:admin|dashboard|control-center|grafana|kibana)(?:$|[-_.\d])")
# HTTPS внутри проекта, SSH, gRPC и отладчики: страницу человек увидит не на них.
SIDE_PORTS = {22, 443, 2345, 4443, 5005, 5858, 8443, 9229, 9230, 50051}
# Порты баз и очередей: страниц на них не бывает, как бы ни назывался образ.
DATA_PORTS = {1433, 2181, 3306, 5432, 5672, 6379, 9042, 9092, 11211, 27017}


class ComposeError(Exception):
    """Проект запускать нельзя; reasons — все причины сразу, чтобы не чинить их по одной."""

    def __init__(self, reasons):
        self.reasons = shorten([plain(reason) for reason in reasons], MAX_REASONS)
        super().__init__("\n".join(self.reasons))


class Unclear(ValueError):
    """Значение не разобрать; текст — для человека."""


# Всё, чем Python отвечает на значение не того вида: для чужого файла это отказ, а не сбой.
PARSE_ERRORS = (ValueError, TypeError, LookupError, AttributeError, ArithmeticError, RecursionError)


def broken(error):
    return str(error) if isinstance(error, Unclear) else "значение ссылается само на себя" if isinstance(error, RecursionError) else "значение не разобрать"


def plain(text):
    """Одна строка без управляющих и невидимых знаков: в причине есть слова из чужого файла, и они могли бы выдать себя за наш вывод."""
    text = "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") else c for c in text[:400])
    return re.sub(r" {2,}", " ", text)


def shorten(texts, limit):
    return texts if len(texts) <= limit else [*texts[:limit], "и ещё, показаны не все"]


class Loader(yaml.SafeLoader):
    """YAML так, как его читает compose: yes и off — строки, а 22:22 — порты, не время. Слияния «<<: *a» не могут раздуть небольшой
    файл на гигабайты."""
    yaml_implicit_resolvers = {first: [(tag, rule) for tag, rule in rules if tag.rsplit(":", 1)[-1] in ("merge", "null")]
                               for first, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()}
    yaml_constructors = {tag: make for tag, make in yaml.SafeLoader.yaml_constructors.items()
                         if tag is None or tag.rsplit(":", 1)[-1] in ("null", "bool", "int", "float", "str", "seq", "map")}
    pairs = 0

    def fetch_flow_collection_start(self, kind):
        self.check_depth(self.flow_level)
        super().fetch_flow_collection_start(kind)

    def add_indent(self, column):
        self.check_depth(len(self.indents))
        return super().add_indent(column)

    @staticmethod
    def check_depth(depth):
        # Глубокая вложенность занимает PyYAML на секунды даже в небольшом файле.
        if depth > MAX_DEPTH:
            raise Unclear("слишком глубокая вложенность")

    def flatten_mapping(self, node):
        for key, value in node.value:
            if key.tag == "tag:yaml.org,2002:merge":
                for part in value.value if isinstance(value, yaml.SequenceNode) else [value]:
                    if isinstance(part, yaml.MappingNode):
                        self.flatten_mapping(part)
                        self.pairs += len(part.value)
                    if self.pairs > MAX_NODES:
                        raise Unclear("слишком много слияний")
        super().flatten_mapping(node)


for kind, pattern in (("bool", r"^(?:true|True|TRUE|false|False|FALSE)$"), ("int", r"^(?:[-+]?(?:0|[1-9][0-9]*)|0[0-7]+|0x[0-9a-fA-F]+)$"),
                      ("float", r"^[-+]?[0-9]+\.[0-9]*$")):
    Loader.add_implicit_resolver(f"tag:yaml.org,2002:{kind}", re.compile(pattern), list("tTfF" if kind == "bool" else "-+0123456789"))


class Report:
    """Что нашлось при разборе: причины отказа и предупреждения, без повторов. secrets — значения, которым в тексте не место."""

    def __init__(self, secrets=()):
        self.problems, self.notes, self.secrets = [], [], list(secrets)

    def problem(self, text):
        self.add(self.problems, text)

    def note(self, text):
        self.add(self.notes, text)

    def add(self, texts, text):
        if len(texts) > MAX_NOTES:
            return
        for secret in self.secrets:
            text = text.replace(secret, "…")
        text = plain(text)
        if text not in texts:
            texts.append(text)


def private(values, everything=False):
    """Что из значений переменных не показывать в сообщениях: целиком и по частям, на которые их режет разбор. everything — не только секреты:
    человек мог назвать переменную как угодно."""
    found = set()
    for name, value in values.items():
        secret = bool(SECRET_NAME.search(name))
        pieces = {value, plain(value), *re.split(r"[:=\s]+", value)}
        if URL_WITH_PASSWORD.search(value):
            found |= {value, value.partition("://")[2].rpartition("@")[0].partition(":")[2]}
        found |= {piece for piece in pieces if len(piece) > (3 if secret else 11 if everything else MAX_VALUE)}
    return sorted((text for text in found if len(text) > 3), key=len, reverse=True)


class Variables:
    """Значения ${ИМЯ} и список тех, о которых надо спросить человека. values — что он уже задал, defaults — из .env проекта."""

    def __init__(self, values, defaults):
        self.values, self.defaults, self.used, self.taken = values, defaults, {}, set()

    def given(self, name):
        """Что задал человек, или None. Помним, что его значение пригодилось."""
        if name in self.values:
            self.taken.add(name)
        return self.values.get(name)

    def get(self, name, fallback=None, required=False):
        """Значение или None, если его нигде нет. fallback — значение по умолчанию из самого compose.yml."""
        known = self.given(name)
        default = self.defaults.get(name)
        if default is not None and is_placeholder(default):
            default = None
        if default is None and not fallback:
            default = PROVIDED.get(name)
        value = known if known is not None else default if default is not None else fallback
        seen = self.seen(name)
        seen["default"] = seen["default"] or (default if default is not None else fallback) or ""
        seen["missing"] = seen["missing"] or value is None or (required and not value)
        seen["required"] = seen["required"] or required
        return value

    def seen(self, name):
        return self.used.setdefault(name, {"name": name, "default": "", "missing": False, "required": False, "hint": False, "secret": bool(SECRET_NAME.search(name))})

    def from_file(self, name, text):
        """Значение из env_file. Пустое автор мог оставить нарочно: службе оно не мешает, но человеку подскажем."""
        if not text and not self.values.get(name):
            self.seen(name)["hint"] = True
            return ""
        return self.get(name, None if is_placeholder(text) else text)


class Files:
    """Файлы проекта. Каждый открываем один раз, сколько бы раз на него ни сослались, и только внутри проекта."""

    def __init__(self, root, kept=()):
        self.root, self.known, self.left, self.kept = os.path.realpath(root), {}, MAX_READ, set(kept)

    def once(self, kind, name, find):
        if (kind, name) not in self.known:
            self.known[kind, name] = find()
        return self.known[kind, name]

    def real(self, name):
        """Настоящий путь от корня проекта, без ссылок; None — путь ведёт наружу или не годится. В план идёт он: имя ссылки Docker позже
        мог бы развернуть иначе."""
        return self.once("real", name, lambda: self.resolve(name))

    def resolve(self, name):
        if len(name) > MAX_PATH or BAD_PATH.search(name) or not inside(self.root, name):
            return None
        path = os.path.relpath(os.path.realpath(os.path.join(self.root, *name.split("/"))), self.root)
        return None if BAD_PATH.search(path) or path == ".." or path.startswith("../") else "" if path == "." else path

    def path(self, real):
        return os.path.join(self.root, real) if real else self.root

    def text(self, name):
        """Текст файла; None — такого нет, он велик, ведёт за пределы проекта или это не текст."""
        real = self.real(name)
        return None if real is None else self.once("text", real, lambda: self.read(self.path(real)))

    def read(self, path):
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read(MAX_FILE)
        self.left -= len(text)
        if self.left < 0:
            raise Unclear("файлы переменных слишком большие")
        return None if "\0" in text else text

    def env(self, name):
        """Файл переменных или, если настоящий в репозиторий не положили, его образец. (переменные или None, это образец)."""
        return self.once("env", self.real(name), lambda: self.read_env(name))

    def read_env(self, name):
        if self.text(name) is not None:
            return dotenv(self.text(name)), False
        folder, base = posixpath.split(name)
        for pattern in EXAMPLES:
            text = self.text(posixpath.join(folder, pattern.format(base)))
            if text is not None:
                return dotenv(text), True
        return None, False

    def inner(self, real):
        """Файлы папки, кроме пустышек, ради которых её держат в git. Больше нескольких сотен для решения не нужно."""
        return self.once("inner", real, lambda: self.walk(real))

    def walk(self, real, limit=300):
        found, folders = [], 0
        for folder, dirs, names in os.walk(self.path(real)):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
            found += [os.path.join(folder, name) for name in names if name not in EMPTY_FILES]
            folders += 1
            if len(found) >= limit or folders >= limit:
                break
        return found

    def copies_code(self, dockerfile):
        """Кладёт ли Dockerfile в образ всю папку сборки: тогда подключать её ещё раз, как при разработке, незачем."""
        return self.once("copies", dockerfile, lambda: copies_all(self.text(dockerfile) or ""))


def expand(text, variables, depth=0):
    """Подстановка ${ИМЯ}, ${ИМЯ:-значение}, ${ИМЯ:?ошибка}, ${ИМЯ:+замена}, $ИМЯ и $$ по правилам compose. Остальные «$» остаются как есть."""
    if len(text) > MAX_VALUE:
        raise Unclear("слишком длинное значение")
    out, i, size = [], 0, 0
    while i < len(text):
        if text[i] != "$":
            end = text.find("$", i)
            end = len(text) if end < 0 else end
            out.append(text[i:end])
            i = end
        elif text.startswith("$$", i):
            out.append("$")
            i += 2
        elif text.startswith("${", i):
            end = closing(text, i + 2)
            if end < 0 or depth > 10:
                raise Unclear(f"не разобрать переменную в «{text[:60]}»")
            out.append(braced(text[i + 2:end], variables, depth))
            i = end + 1
        else:
            name = VAR_NAME.match(text, i + 1)
            out.append(lookup(name[0], variables) or "" if name else "$")
            i = name.end() if name else i + 1
        size += len(out[-1])
        if size > MAX_VALUE:
            raise Unclear("слишком длинное значение")
    return "".join(out)


def lookup(name, variables, fallback=None, required=False):
    return SHELL_VARS.get(name) or variables.get(name, fallback, required)


def closing(text, start):
    level = 1
    for i in range(start, len(text)):
        if text.startswith("${", i):
            level += 1
        elif text[i] == "}":
            level -= 1
            if not level:
                return i
    return -1


def braced(body, variables, depth):
    name = VAR_NAME.match(body)
    rest = body[name.end():] if name else ""
    operator = re.match(r":?[-?+]", rest)
    if not name or (rest and not operator):
        raise Unclear(f"не разобрать переменную «${{{body[:40]}}}»")
    if not operator:
        return lookup(name[0], variables) or ""
    empty_counts, kind = operator[0][0] == ":", operator[0][-1]
    if kind == "?":
        return lookup(name[0], variables, required=empty_counts) or ""
    word = expand(rest[operator.end():], variables, depth + 1)
    if kind == "+":
        value = SHELL_VARS.get(name[0]) or variables.values.get(name[0], variables.defaults.get(name[0]))
        return word if value or (value is not None and not empty_counts) else ""
    value = lookup(name[0], variables, word)
    return word if empty_counts and not value else value


def expand_all(value, variables, budget):
    """Копия значения с подставленными переменными. budget не даёт раздуть её ссылками YAML (&a, *a) до гигабайтов или до часов работы."""
    budget[0] -= 1 + (len(value) >> 8 if isinstance(value, str) else 0)
    if budget[0] < 0:
        raise Unclear("слишком большой файл")
    if isinstance(value, str):
        text = expand(value, variables)
        budget[0] -= len(text) >> 8
        if "\0" in text or not text.isascii() and re.search("[\ud800-\udfff]", text):
            raise Unclear("в значении недопустимый знак")
        return text
    if isinstance(value, dict):
        return {expand_all(text_of(k).replace("$", "$$"), variables, budget): expand_all(v, variables, budget) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_all(v, variables, budget) for v in value]
    return value


def dotenv(text):
    """Переменные файла .env. ${ИМЯ} внутри него — ссылка на строку выше; неизвестные остаются пустыми."""
    found, room = {}, 4 * MAX_FILE
    for m in ENV_LINE.finditer(text.replace("\r\n", "\n")):
        name, single, double, bare = m.groups()
        if single is not None:
            found[name] = single
            continue
        value = re.sub(r"\\(.)", lambda e: ENV_ESCAPES.get(e[1], e[0]), double, flags=re.S) if double is not None else bare.strip().partition(" #")[0].strip()
        if "$" in value and room > 0:
            try:
                value = expand(value, Variables({}, found))
            except ValueError:
                pass
        room -= len(value) + len(m[0])
        found[name] = value
    return found


def is_placeholder(text):
    return len(text) < 200 and bool(PLACEHOLDER.fullmatch(text))


def as_list(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def text_of(value):
    """Число и логическое значение YAML так, как их записал бы compose."""
    if isinstance(value, (dict, list)):
        raise Unclear("вместо значения — список или вложенные поля")
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def is_set(value):
    """Поле просит что-то на самом деле. Строка «false» приходит из переменной."""
    return value not in (None, False, "", 0) and value != [] and value != {} and str(value).lower() not in ("false", "no", "off", "0")


def seconds(value):
    """Длительность вида 1m30s; 0 — не длительность."""
    if not DURATION.fullmatch(text_of(value)):
        return 0
    units = {"us": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(float(n) * units[unit] for n, unit in re.findall(r"([0-9.]+)(us|ms|s|m|h|d|w)", text_of(value)))


def megabytes(value):
    m = SIZE.fullmatch(text_of(value).strip())
    return int(float(m[1]) * {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}[m[2].lower()]) >> 20 if m else 0


def clean_path(path):
    """Путь внутри контейнера; "" — не годится."""
    path = text_of(path)
    if not path.startswith("/") or len(path) > MAX_PATH or BAD_PATH.search(path) or re.search(r"[,\\]", path):
        return ""
    path = posixpath.normpath(path)
    return re.sub(r"^/+", "/", path) if path.strip("/") else ""


def volume_name(kind, path):
    """Имя тома вместо папки. У разных путей оно разное, даже если отличаются они только знаками: данные не смешаются."""
    name = re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-")[:40]
    return f"{kind}-{name}" if name == path else f"{kind}-{name}-{hashlib.sha256(path.encode()).hexdigest()[:6]}"


def words(value):
    """command и entrypoint: строка остаётся строкой — на слова её разберёт сам compose, как разобрал бы у автора. Пустая — отмена
    команды из образа."""
    if isinstance(value, list):
        return [text_of(v) for v in value]
    if value is None:
        return None
    try:
        shlex.split(value)
    except ValueError as e:
        raise Unclear(f"команду «{value}» не разобрать: кавычка не закрыта") from e
    return value or []


def entries(value):
    """Пары из записи словарём или списком «KEY=value»; None — значения нет."""
    if isinstance(value, dict):
        return list(value.items())
    return [(key, text if sep else None) for key, sep, text in (text_of(item).partition("=") for item in as_list(value))]


def environment(value, variables, raw=None):
    """Переменные службы. KEY без значения compose берёт из окружения — значит, его должен задать человек. То, что он задал под тем же
    именем, важнее записанного в файле: иначе переменная из дашборда молча не действовала бы. raw — та же запись до подстановки."""
    found, written = {}, dict(entries(raw))
    for key, text in entries(value):
        if not ENV_KEY.fullmatch(key):
            raise Unclear(f"имя переменной «{key}» недопустимо")
        if text is None and VAR_NAME.fullmatch(key):
            text = variables.get(key)
        own = variables.given(key)
        # «SERVER_NAME: ${SERVER_NAME}, php:80»: значение человека в строке уже есть, остальное — от автора.
        if own is not None and not re.search(rf"\$\{{?{re.escape(key)}(?![A-Za-z0-9_])", str(written.get(key))):
            text = own
        if text is not None:
            found[key] = text_of(text)
    return found


def build_args(value, variables):
    """Аргументы сборки и имена тех, в которых есть значения человека. Без значения и без ответа человека аргумент не передаём: сработает
    умолчание из Dockerfile."""
    found = {}
    for key, text in entries(value):
        own = variables.given(key)
        text = own if own is not None else variables.defaults.get(key) if text is None else text
        # Этот аргумент заменил бы сборщик Docker чужой программой.
        if text is not None and key != "BUILDKIT_SYNTAX":
            found[key] = text_of(text)
    return {"args": found, "private": sorted(key for key, text in found.items() if any(value in text for value in variables.values.values() if len(value) > 3))}


def published(service, say):
    """Порты, которые автор открывал наружу: [(порт сервера или 0, порт контейнера)], только TCP."""
    found = []
    for item in as_list(service.get("ports")):
        if isinstance(item, dict):
            host, target, proto = item.get("published"), item.get("target"), item.get("protocol") or "tcp"
        else:
            spec, _, proto = text_of(item).partition("/")
            host, _, target = spec.rpartition(":")
            host = host.rpartition(":")[2]
        first, _, last = text_of(target).partition("-")
        first, last, host = valid_port(first), valid_port(last), valid_port(text_of(host).split("-")[0])
        if first and proto not in ("", "tcp"):
            say.note(f"порт {first}/{text_of(proto)} наружу не открываем: сайт работает через веб-сервер")
        elif first:
            found += [(host and host + i, first + i) for i in range(min(max(last - first, 0), MAX_ITEMS) + 1)]
    return found


# Проверки запускает сам Docker, вне пределов приложения: слишком частые заняли бы процессор всего сервера.
OFTEN = {"interval": 5, "start_interval": 1}


def healthcheck(value, say):
    if not value:
        return None
    test = value.get("test")
    if is_set(value.get("disable")) or test in ("NONE", ["NONE"]):
        return {"disable": True}
    check = {}
    if test:
        check["test"] = ["CMD-SHELL", text_of(test)] if not isinstance(test, list) else [text_of(v) for v in test]
        if check["test"][0] not in ("CMD", "CMD-SHELL"):
            say.problem("healthcheck.test не разобрать: список начинается с CMD или CMD-SHELL")
    for key in ("interval", "timeout", "start_period", "start_interval"):
        every = seconds(value.get(key))
        if 0 < every <= 86400:
            check[key] = text_of(value[key]) if every >= OFTEN.get(key, 0) else f"{OFTEN[key]}s"
    if re.fullmatch(r"[0-9]{1,4}", text_of(value.get("retries"))):
        check["retries"] = int(value["retries"])
    return check or None


def split_volume(text):
    """(откуда, куда, параметры) из записи «откуда:куда:ro»; один путь — папка без имени."""
    parts = text.split(":")
    if len(parts) == 1:
        return "", parts[0], []
    return parts[0], parts[1], [option.strip() for part in parts[2:] for option in part.split(",")]


def copies_all(text):
    for name, body, _ in instructions(text.splitlines(keepends=True)):
        parts = [p for p in re.sub(r"\\\r?\n", " ", body).split()[1:] if not p.startswith("--link") and not p.startswith("--ch")]
        if name in ("COPY", "ADD") and not any(p.startswith("--from") for p in parts) and {p.strip("[\",]") for p in parts[:-1]} & {".", "./", "*", "/"}:
            return True
    return False


def bind(files, source, target, read_only, build, say):
    """Что подключить вместо папки или файла с сервера: файлы проекта — только для чтения, данные — свой том. None — ничего."""
    if DOCKER_SOCKET.search(source):
        say.problem(f"просит доступ к Docker сервера ({source}): с ним программа управляет всем сервером")
        return None
    if source in CLOCK_FILES:
        return None
    path = posixpath.normpath(source)
    file_wanted = FILE_NAME.search(target) and FILE_NAME.search("/" + source)
    missing = f"нужен файл {source}, а в проекте его нет: добавьте файл в проект или уберите это подключение"
    if source.startswith("~") or DATA_ROOTS.match(path):
        if file_wanted:
            say.problem(missing)
            return None
        say.note(f"вместо папки {source} на сервере — своя, пустая")
        return {"type": "volume", "name": volume_name("dir", path), "folder": path, "target": target, "read_only": read_only}
    if source.startswith("/") or path == ".." or path.startswith("../"):
        where = "папку сервера" if source.startswith("/") else "папку вне проекта"
        say.problem(f"просит {where} {source}: проекту доступны только его собственные файлы")
        return None
    path = files.real("" if path == "." else path)
    if path is None:
        say.problem(f"{source} — ссылка за пределы проекта или недопустимый путь")
        return None
    full = files.path(path)
    if file_wanted and not os.path.exists(full):
        say.problem(missing)
        return None
    volume = {"type": "volume", "name": volume_name("dir", path), "folder": path, "target": target, "read_only": read_only}
    project = {"type": "project", "source": path, "target": target, "read_only": True, "author_read_only": read_only}
    if os.path.isfile(full):
        if not read_only and not target.startswith(CONFIG_TARGETS):
            say.note(f"файл {path} подключён только для чтения")
        return project
    inner = files.inner(path) if os.path.isdir(full) else []
    if not inner:
        return {**volume, "empty": True}
    if not read_only and volume["name"] in files.kept:
        # Приложение уже хранит здесь своё: файл, который в этой папке появился в проекте, не повод подменить данные кодом.
        return {**volume, "seed": path}
    whole = build is not None and (not path or build["context"] == path or build["context"].startswith(path + "/"))
    if whole and files.copies_code(build["dockerfile"]):
        say.note("код берём из собранного образа, а не из папки проекта, как при разработке")
        return {"type": "skipped", "target": target}
    if read_only or whole or target.startswith(CONFIG_TARGETS) or any(CODE_FILES.search(name) for name in inner):
        if not read_only and not target.startswith(CONFIG_TARGETS):
            say.note(f"папка {path or 'проекта'} подключена только для чтения")
        return project
    say.note(f"папка {path} — данные приложения: при первой публикации скопируем её из проекта, дальше её меняет только приложение")
    return {**volume, "seed": path}


def installs_here(files, service, found):
    """Ставит ли служба зависимости в подключённую папку проекта: записать туда она не сможет."""
    command = " ".join(text_of(word) for key in ("entrypoint", "command") for word in as_list(service.get(key)))
    install = INSTALL_HERE.search(command)
    if install is None:
        return False
    folder = text_of(service.get("working_dir"))
    for target in re.findall(r"\bcd\s+([^\s&;|\"']+)", command[:install.start()]):
        folder = posixpath.join(folder, target)
    folder = posixpath.normpath(folder) + "/" if folder.startswith("/") else ""
    # Где работает команда, не сказано — значит, скорее всего, в папке с кодом.
    return any(m["type"] == "project" and (not folder or folder.startswith(m["target"].rstrip("/") + "/")) and any(
        files.text(posixpath.join(m["source"], name)) is not None for name in ("package.json", "composer.json")) for m in found)


def runs_dev_server(files, service, build):
    command = " ".join(text_of(word) for key in ("entrypoint", "command") for word in as_list(service.get(key)))
    if not command and build and build["dockerfile"] is not None:
        # В CMD слова бывают и списком: ["npm", "run", "dev"].
        command = "\n".join(re.sub(r"[\[\]\",]+", " ", body) for name, body, _ in instructions((files.text(build["dockerfile"]) or "").splitlines(keepends=True)) if name in ("CMD", "ENTRYPOINT"))
    return DEV_COMMAND.search(command) is not None


def mounts(files, name, service, build, volumes, say):
    """Тома, файлы проекта и папки в памяти: [{type: volume|project|tmpfs|anonymous, target, …}]. anonymous — содержимое берётся из
    образа заново при каждой публикации."""
    found, skipped = [], []
    for item in as_list(service.get("volumes")):
        options = []
        if isinstance(item, dict):
            kind, source, target = text_of(item.get("type") or "volume"), text_of(item.get("source")), item.get("target")
            read_only = is_set(item.get("read_only"))
            if isinstance(item.get("volume"), dict) and item["volume"].get("subpath"):
                say.problem("подключает часть тома (subpath): такое пока не поддерживаем")
        else:
            source, target, options = split_volume(text_of(item))
            kind, read_only = "", "ro" in options
        clean = clean_path(target)
        if not clean:
            say.problem(f"том «{text_of(target)}»: нужен полный путь внутри контейнера, без двоеточий и запятых")
            continue
        if not kind:
            kind = "bind" if source.startswith((".", "/", "~")) else "volume"
        if kind == "tmpfs":
            size = item.get("tmpfs") if isinstance(item.get("tmpfs"), dict) else {}
            found.append({"type": "tmpfs", "target": clean, "size_mb": megabytes(size.get("size"))})
        elif kind == "bind":
            mount = bind(files, source, clean, read_only, build, say)
            if mount:
                (skipped if mount["type"] == "skipped" else found).append(mount)
        elif kind != "volume":
            say.problem(f"подключение вида «{kind}» не поддерживаем")
        elif DEPENDENCIES.search(clean):
            found.append({"type": "anonymous", "target": clean})
        elif not source:
            found.append({"type": "volume", "name": volume_name("anon", name + clean), "target": clean, "read_only": False})
        elif source not in volumes:
            say.problem(f"том {source} не описан в разделе volumes")
        elif volumes[source]:
            say.problem(volumes[source])
        else:
            # Том автора «dir-data» не должен совпасть с томом, который мы завели вместо папки ./data.
            own = volume_name("vol", source) if source.startswith(("dir-", "anon-", "vol-", "deps-")) else source
            found.append({"type": "volume", "name": own, "target": clean, "read_only": read_only})
    for item in as_list(service.get("tmpfs")):
        path, _, options = text_of(item).partition(":")
        size = next((o[5:] for o in options.split(",") if o.startswith("size=")), "")
        if clean_path(path):
            found.append({"type": "tmpfs", "target": clean_path(path), "size_mb": megabytes(size)})
        else:
            say.problem(f"tmpfs «{path}»: нужен полный путь внутри контейнера")
    if build is None and installs_here(files, service, found):
        say.problem("команда ставит зависимости в папку проекта, а у службы она только для чтения: добавьте Dockerfile, в котором они ставятся при сборке, и build вместо image")
    # Код из папки проекта не подключили — и зависимости в образе прятать не от чего. Но сервер разработки, например Vite, пишет прямо в них.
    covered = () if runs_dev_server(files, service, build) else tuple(mount["target"].rstrip("/") + "/" for mount in skipped)
    return [mount for mount in found if not (mount["type"] == "anonymous" and covered and mount["target"].startswith(covered))]


def declared_volumes(value, report):
    """Имя тома → почему его нельзя подключить, "" — можно. Чужие имена и драйверы не берём: том был бы папкой сервера
    или данными соседнего приложения."""
    found = {}
    for name, spec in (value if isinstance(value, dict) else {}).items():
        spec = spec if isinstance(spec, dict) else {}
        reason = ""
        if not SERVICE_NAME.fullmatch(str(name)):
            reason = f"имя тома «{str(name)}» недопустимо"
        elif is_set(spec.get("external")):
            reason = f"том {name} создан вне проекта (external): чужие данные проекту не отдаём"
        elif text_of(spec.get("driver")) not in ("", "local") or any(as_list(spec.get("driver_opts")) if not isinstance(spec.get("driver_opts"), dict)
                                                                     else spec["driver_opts"].values()):
            reason = f"том {name} со своими настройками (driver, driver_opts): так подключают папки сервера, проекту они недоступны"
        elif text_of(spec.get("name")) not in ("", name):
            report.note(f"том {name}: имя {spec['name']} не переносим, у приложения будет свой том, сначала пустой")
        found[name] = reason
    return found


def declared_files(files, value, kind, variables, say):
    """Разделы secrets и configs: имя → {"file": путь в проекте}, {"content": текст} или {"missing": True}."""
    found = {}
    for name, spec in (value if isinstance(value, dict) else {}).items():
        spec = spec if isinstance(spec, dict) else {}
        path = text_of(spec.get("file"))
        clean = posixpath.normpath(path) if path else ""
        if not SERVICE_NAME.fullmatch(str(name)) or is_set(spec.get("external")) or spec.get("driver") or spec.get("template_driver"):
            say.problem(f"{kind} {str(name)}: берём только файлы самого проекта, а этот создан вне его")
        elif clean and (clean.startswith(("/", "~", "../")) or clean == ".." or files.real(clean) is None):
            say.problem(f"{kind} {name}: файл {path} — вне проекта, так нельзя")
        elif clean:
            found[name] = {"file": files.real(clean)} if os.path.isfile(files.path(files.real(clean))) else {"missing": True}
        elif VAR_NAME.fullmatch(text_of(spec.get("environment"))):
            found[name] = {"content": variables.get(text_of(spec["environment"])) or ""}
        else:
            found[name] = {"content": text_of(spec.get("content"))}
    return found


def file_refs(value, declared, kind, folder, say):
    """Какие secrets и configs подключить службе: [{name, target}]."""
    found = []
    for item in as_list(value):
        item = item if isinstance(item, dict) else {"source": item}
        name = text_of(item.get("source"))
        target = text_of(item.get("target")) or name
        target = clean_path(target if target.startswith("/") else folder + target)
        if name not in declared or not target:
            say.problem(f"{kind} {name} не описан в файле")
        else:
            found.append({"name": name, "target": target})
    return found


class Say:
    """Сообщения о службе: имя впереди."""

    def __init__(self, report, name):
        self.report, self.name = report, name

    def problem(self, text):
        self.report.problem(f"{self.name}: {text}")

    def note(self, text):
        self.report.note(f"{self.name}: {text}")


def check_fields(service, say):
    """Отказ за всё, что выводит контейнер за его границы. Поля не того вида дальше не разбираем вовсе."""
    for key, value in service.items():
        if value is not None and not isinstance(value, SHAPES.get(key, object)):
            raise Unclear(f"поле {key} не разобрать")
        if key in ("configs", "env_file", "links", "ports", "secrets", "tmpfs", "volumes") and len(as_list(value)) > MAX_ITEMS:
            raise Unclear(f"в поле {key} больше {MAX_ITEMS} значений")
    for key, wants in FORBIDDEN.items():
        if is_set(service.get(key)):
            say.problem(f"просит {wants} ({key}), так нельзя")
    for key, allowed in NAMESPACES.items():
        value = text_of(service.get(key))
        if value and value not in allowed:
            say.problem(f"просит общее с сервером или соседом пространство ({key}: {value}), так нельзя")
    caps = {text_of(cap).upper().removeprefix("CAP_") for cap in as_list(service.get("cap_add"))} - DEFAULT_CAPS
    if caps - OPTIONAL_CAPS:
        say.problem(f"просит особые права на сервере ({', '.join(sorted(caps - OPTIONAL_CAPS))}), так нельзя")
    elif caps:
        say.note(f"особых прав ({', '.join(sorted(caps))}) не даём: обычно программы работают и без них")
    for option in as_list(service.get("security_opt")):
        if not re.fullmatch(r"no-new-privileges(?:[:=]true)?|label[:=].*", text_of(option)):
            say.problem(f"отключает или меняет защиту контейнера (security_opt: {text_of(option)}), так нельзя")
    if service.get("extends"):
        say.problem("берёт настройки из другой службы или файла (extends): такое пока не разбираем")
    if copies(service).isdigit() and int(copies(service)) > 1:
        say.note(f"запускаем одну копию вместо {copies(service)[:9]}")
    if resources(service, "reservations").get("devices"):
        say.problem("просит доступ к видеокарте сервера (deploy.resources), так нельзя")
    build = service.get("build")
    for key, wants in BUILD_FORBIDDEN.items():
        if isinstance(build, dict) and is_set(build.get(key)) and not (key == "network" and build[key] == "default"):
            say.problem(f"просит {wants} (build.{key}), так нельзя")
    for key in service:
        if key not in HANDLED and key not in IGNORED and key not in FORBIDDEN and key not in NAMESPACES and not str(key).startswith("x-"):
            say.note(f"поле {str(key)} не переносим")


def resources(service, part):
    """deploy.resources.limits или reservations; {} — не заданы."""
    value = service
    for key in ("deploy", "resources", part):
        value = value.get(key)
        if not isinstance(value, dict):
            return {}
    return value


def restart_of(service):
    """Перезапуск, как его описал автор; "" — не сказано. «no» в YAML — это False."""
    value = service.get("restart")
    text = "no" if value is False else text_of(value)
    policy = service["deploy"].get("restart_policy") if isinstance(service.get("deploy"), dict) else None
    if isinstance(policy, dict):
        tries = text_of(policy.get("max_attempts"))
        text = {"none": "no", "on-failure": "on-failure" + (f":{tries}" if re.fullmatch(r"[1-9]\d{0,2}", tries) else "")}.get(text_of(policy.get("condition")), "always")
    return text if text in ("", "no") or re.fullmatch(r"on-failure(:\d{1,3})?", text) else "unless-stopped"


def set_restarts(services, site):
    """Кого поднимать снова. У Docker без указания — никого, но приложение должно пережить и сбой, и перезагрузку сервера. Разовая служба
    (миграции, начальные данные) при этом не должна ходить по кругу: закончила с кодом 0 — больше не запускаем."""
    awaited = {name for s in services.values() for name, condition in s["depends_on"].items() if condition == CONDITIONS[2]}
    for name, service in services.items():
        policy = service["restart"]
        service["once"] = name in awaited or policy == "no"
        if site and name == site["service"]:
            service["once"] = False
            policy = policy if policy not in ("", "no") else "unless-stopped"
        elif name in awaited:
            # База в новом томе отвечает не сразу, и первые попытки часто мимо. Девять — почти минута: паузу между ними Docker удваивает.
            policy = policy if policy == "no" or policy.startswith("on-failure:") else "on-failure:9"
        elif not policy:
            health = service["healthcheck"] or {}
            serves = service["ports"] or service["port"] or health and not health.get("disable") or is_database(service)
            policy = "unless-stopped" if serves else "on-failure"
        service["restart"] = policy


def depends(value, names):
    """Служба → чего ждать. names — службы файла: ссылка на незнакомую — ошибка автора."""
    items = value.items() if isinstance(value, dict) else ((text_of(item), None) for item in as_list(value))
    found = {}
    for name, spec in items:
        if name not in names:
            if isinstance(spec, dict) and spec.get("required") is False:
                continue
            raise Unclear(f"ждёт службу {str(name)}, которой нет в файле")
        condition = text_of(spec.get("condition")) if isinstance(spec, dict) else ""
        found[name] = condition if condition in CONDITIONS else CONDITIONS[0]
    return found


def aliases(service, names):
    """Имена, по которым службу ищут соседи, кроме имён самих служб: под чужим именем она забирала бы чужие запросы."""
    networks = service.get("networks") if isinstance(service.get("networks"), dict) else {}
    found = [service.get("container_name"), service.get("hostname")]
    found += [alias for net in networks.values() if isinstance(net, dict) for alias in as_list(net.get("aliases"))]
    return sorted({text_of(a) for a in found if a and SERVICE_NAME.fullmatch(text_of(a))} - names)


def env_files(files, value, variables, say):
    """Переменные из env_file. Настоящего файла в репозитории обычно нет: берём образец, а пустые и «change-me» спросим. Вместо такого
    файла у человека — переменные приложения, поэтому служба получает их все."""
    found, done = {}, set()
    for item in as_list(value):
        path = text_of(item.get("path") if isinstance(item, dict) else item)
        clean = posixpath.normpath(path) if path else ""
        if not clean or clean.startswith(("/", "~", "../")) or clean == ".." or files.real(clean) is None:
            say.problem(f"env_file {path} — вне проекта, так нельзя")
            continue
        if files.real(clean) in done:
            continue
        done.add(files.real(clean))
        values, example = files.env(clean)
        own = {key: variables.given(key) for key in variables.values} if values is None or example else {}
        if values is None:
            if not own and (not isinstance(item, dict) or is_set(item.get("required", True))):
                say.note(f"файла {clean} в проекте нет: переменные из него задайте сами")
            found.update(own)
            continue
        for key, text in values.items():
            if VAR_NAME.fullmatch(key) and (example or is_placeholder(text) or key in variables.values):
                text = variables.from_file(key, text)
            if text is not None:
                found[key] = text
        found.update(own)
    return found


def service_of(files, compose, name, raw, context):
    """Одна служба: проверенная и в едином виде."""
    variables, say = context["variables"], Say(context["report"], name)
    service = expand_all(raw, variables, context["budget"])
    for item in as_list(raw.get("volumes")):
        # Без значения «${ПАПКА}/data» превратилась бы в /data сервера.
        unset = VAR_PATH.match(text_of(item.get("source") if isinstance(item, dict) else item))
        if unset and lookup(unset[1], variables) is None:
            raise Unclear(f"папку для данных задаёт переменная {unset[1]}, а значения у неё нет")
    check_fields(service, say)
    build = None
    if service.get("build") is not None:
        try:
            source = service_source(files.root, compose, name, service)
            build = {"context": files.real(source["context"]), "dockerfile": files.real(source["dockerfile"]), "target": source["target"],
                     **build_args(service["build"].get("args") if isinstance(service["build"], dict) else None, variables)}
            if None in build.values():
                raise Unclear("папка сборки или Dockerfile — вне проекта")
            if build["target"] and not SERVICE_NAME.fullmatch(build["target"]) or not all(ENV_KEY.fullmatch(key) for key in build["args"]):
                raise Unclear("build.target или имена в build.args недопустимы")
        except DockerfileError as e:
            context["report"].problem(str(e))
    image = text_of(service.get("image"))
    if service.get("build") is None and (not IMAGE.fullmatch(image) or LOCAL_IMAGE.match(image)):
        say.problem(f"образ «{image}» недопустим" if image else "нет ни image, ни build: запускать нечего")
    elif service.get("build") is None and INNER_REGISTRY.match(image):
        say.problem(f"образ {image} лежит в реестре этого сервера или его сети: чужому проекту он недоступен. Соберите его из кода (build) или положите в публичный реестр")
    for host in as_list(service.get("extra_hosts") if not isinstance(service.get("extra_hosts"), dict) else list(service["extra_hosts"])):
        say.note(f"имя {re.split('[:=]', text_of(host))[0]} из extra_hosts не подключаем")
    env = {**env_files(files, service.get("env_file"), variables, say), **environment(service.get("environment"), variables, raw.get("environment"))}
    ask_password(image or base_image(files, build), env, raw.get("environment"), variables)
    ask_redis_password(service.get("command"), raw.get("command"), variables)
    user = text_of(service.get("user"))
    if user and not USER.fullmatch(user):
        say.problem(f"пользователь «{user}» недопустим")
    health = healthcheck(service.get("healthcheck"), say)
    grace = min(int(seconds(service.get("stop_grace_period"))), 120)
    result = {
        "build": build, "image": "" if service.get("build") is not None else image, "base": base_image(files, build),
        "command": words(service.get("command")), "entrypoint": words(service.get("entrypoint")), "environment": env,
        "depends_on": depends(service.get("depends_on"), context["names"]), "aliases": aliases(service, context["names"]),
        "mounts": mounts(files, name, service, build, context["volumes"], say),
        "secrets": file_refs(service.get("secrets"), context["secrets"], "секрет", "/run/secrets/", say),
        "configs": file_refs(service.get("configs"), context["configs"], "файл настроек", "/", say),
        "healthcheck": health, "restart": restart_of(service), "ports": published(service, say),
        "port": compose_port({**service, "healthcheck": health}), "traefik": any(text_of(key).startswith("traefik.") for key in label_names(service)),
        "user": user, "working_dir": clean_path(service.get("working_dir")), "read_only": is_set(service.get("read_only")),
        "init": is_set(service.get("init")), "tty": is_set(service.get("tty")), "stdin_open": is_set(service.get("stdin_open")),
        "offline": text_of(service.get("network_mode")) == "none", "memory_mb": megabytes(service.get("mem_limit")) or megabytes(resources(service, "limits").get("memory")),
        "shm_mb": min(megabytes(service.get("shm_size")), 1024),
        "hostname": text_of(service.get("hostname")) if SERVICE_NAME.fullmatch(text_of(service.get("hostname"))) else "",
        "stop_signal": text_of(service.get("stop_signal")) if text_of(service.get("stop_signal")).removeprefix("SIG") in SIGNALS else "",
        "stop_grace_period": f"{grace}s" if grace else "",
        "nofile": nofile(service.get("ulimits"), say),
    }
    for link in as_list(service.get("links")):
        target, _, alias = text_of(link).partition(":")
        if target not in context["names"]:
            say.problem(f"ссылается на службу {target}, которой нет в файле")
        else:
            result["depends_on"].setdefault(target, CONDITIONS[0])
            if alias and SERVICE_NAME.fullmatch(alias):
                context["links"].append((target, alias))
    return result


# Без пароля такая база не запустится или не заведёт пользователя: чем его задают, чем разрешают пустой и с каким именем он нужен (пусто — всегда).
MYSQL = ("mysql", "mariadb", "percona")
BASE_PASSWORDS = ((("postgres", "postgis", "pgvector", "timescale"), ("POSTGRES_PASSWORD",), ("POSTGRES_HOST_AUTH_METHOD",), ()),
                  (MYSQL, ("MYSQL_ROOT_PASSWORD", "MARIADB_ROOT_PASSWORD"),
                   ("MYSQL_ALLOW_EMPTY_PASSWORD", "MYSQL_RANDOM_ROOT_PASSWORD", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "MARIADB_RANDOM_ROOT_PASSWORD"), ()),
                  (MYSQL, ("MYSQL_PASSWORD", "MARIADB_PASSWORD"), ("MARIADB_PASSWORD_HASH",), ("MYSQL_USER", "MARIADB_USER")),
                  (("mongo",), ("MONGO_INITDB_ROOT_PASSWORD",), (), ("MONGO_INITDB_ROOT_USERNAME",)))


def ask_password(image, env, raw, variables):
    """В образце .env пароль базы часто оставляют пустым: его спросим."""
    for words_, names, instead, users in BASE_PASSWORDS:
        if not any(word in image.lower() for word in words_) or is_admin(image) or any(env.get(name) for name in (*names, *(f"{n}_FILE" for n in names), *instead)):
            continue
        if users and not any(env.get(name) for name in users):
            continue
        name = next((name for name in names if name in env), "")
        written = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)(?::?-)?\}?", text_of(dict(entries(raw)).get(name) or f"${{{name}}}"))
        if name and written:
            variables.seen(written[1]).update(missing=True, required=True)


def ask_redis_password(command, raw, variables):
    """redis-server --requirepass ${REDIS_PASSWORD}: с пустым значением и без кавычек Redis не запустится."""
    written = re.search(r"--requirepass\s+\$\{?([A-Za-z_][A-Za-z0-9_]*)", raw) if isinstance(raw, str) and isinstance(command, str) else None
    if written and re.search(r"--requirepass\s*(?:$|--)", command):
        variables.seen(written[1]).update(missing=True, required=True)


def base_image(files, build):
    """На чём собран последний этап Dockerfile; "" — не из него или не узнать."""
    return last_base(files.text(build["dockerfile"]) or "") if build and build["dockerfile"] is not None else ""


def label_names(service):
    labels = service.get("labels")
    return list(labels) if isinstance(labels, dict) else [text_of(item).partition("=")[0] for item in as_list(labels)]


def nofile(value, say):
    """Предел открытых файлов просят базы; остальные пределы — дело сервера."""
    if not value:
        return 0
    if set(value) - {"nofile"}:
        say.note("поле ulimits переносим только для nofile")
    limit = value.get("nofile")
    limit = text_of(limit.get("soft") if isinstance(limit, dict) else limit)
    return min(int(limit), 1048576) if re.fullmatch(r"[0-9]{1,9}", limit) else 0


def copies(service):
    """Сколько копий службы просит автор; "" — не сказано."""
    replicas = service["deploy"].get("replicas") if isinstance(service.get("deploy"), dict) else None
    return text_of(service.get("scale") if replicas is None else replicas)


def skipped(service, profiles):
    """Почему службу не запускаем вовсе; "" — запускаем. profiles — что автор включил сам (COMPOSE_PROFILES)."""
    if as_list(service.get("profiles")) and not profiles & {"*", *map(text_of, as_list(service["profiles"]))}:
        return "включается только по запросу (profiles)"
    if copies(service) == "0":
        return "выключена автором (0 копий)"
    sources = [text_of(item.get("source") if isinstance(item, dict) else item) for item in as_list(service.get("volumes"))]
    if SERVER_HELPERS.search(text_of(service.get("image"))) and any(DOCKER_SOCKET.search(source) for source in sources):
        return "не нужна: адрес, сертификат и обновления Airlok берёт на себя"
    return ""


def is_database(service):
    """База или очередь: готовая или собранная из такого же образа."""
    image = (service["image"] or service["base"]).lower()
    return not is_admin(image) and any(word in image for word in DATABASES)


def keeps_data(image):
    """Образ базы, очереди или поиска: файлы у каждой его версии свои."""
    return not is_admin(image) and any(word in image.lower() for word in (*DATABASES, *STORES))


def is_helper(image):
    return HELPERS.search(image) is not None or any(word in image for word in STORES)


def site_label(name):
    """Что говорит имя службы: 2 — сайт, 0 — внутренняя часть, 1 — ничего."""
    return 2 if SITE_NAME.search(name.lower()) else 0 if INNER_NAME.search(name.lower()) else 1


def site_score(name, services, order):
    """Чем больше, тем вероятнее, что люди открывают именно эту службу. Первое — годится ли она в сайты вообще."""
    service = services[name]
    image = service["image"].lower()
    built = {other for other, s in services.items() if s["build"] and not is_database(s)}
    helper, admin, label = is_helper(image), is_admin(image), site_label(name)
    if label == 1 and SERVER_NAME.search(name.lower()) and any(
            site_label(other) == 2 and services[other]["ports"] and not PANEL_NAME.search(other.lower()) for other in built):
        label = 0  # рядом свой frontend, значит, это его серверная часть
    # Готовый nginx перед приложением — его вход, а сам по себе — просто ещё одна служба. Из кода могли собрать и одну внутреннюю часть.
    front = label == 2 and all(site_label(other) == 0 or SERVER_NAME.search(other.lower()) for other in built)
    own = 2 if PROXIES.search(image) and built & set(service["depends_on"]) else 1 if name in built or PROXIES.search(image) or front else 0
    hosts = {host for host, _ in service["ports"]}
    # Своё приложение часто называет порт только соседям (expose), и чужой образ с открытым портом рядом с ним — не сайт.
    shown = bool(service["ports"]) and (own > 0 or not built)
    # 80-й порт сервера автор отдаёт тому, что открывают первым, но имя «frontend» говорит больше, чем порт у «backend».
    rank = ((2, 4, 5) if 80 in hosts else (0, 1, 3))[label]
    waited = name in built and any(name in services[other]["depends_on"] and services[other]["ports"] for other in built)
    return (not is_database(service) and not (built and (helper or admin)), not helper, service["traefik"], shown, not admin, own, rank, not waited,
            not SERVER_NAME.search(name.lower()), -order)


def site_port(service):
    """Порт страницы: сначала тот, что автор открыл на 80, отладочные и HTTPS — в последнюю очередь; 0 — такого нет."""
    if service["traefik"] and service["port"]:
        return service["port"]
    ports = sorted(((i, host, port) for i, (host, port) in enumerate(service["ports"]) if port not in DATA_PORTS), key=lambda p: (p[2] in SIDE_PORTS, p[1] != 80, p[0]))
    return ports[0][2] if ports else service["port"] if service["port"] not in DATA_PORTS else 0


def is_worker(files, build):
    """Собранная служба, которой порт никто не назвал, — бот или другая программа без сайта."""
    try:
        return not any(name == "EXPOSE" for name, _, _ in instructions((files.text(build["dockerfile"]) or "").splitlines(keepends=True))) and is_bot(files.path(build["context"]))
    except (DetectError, OSError, *PARSE_ERRORS):
        return False


def find_site(files, services, wanted, report):
    """(сайт {service, port} или None, остальные службы с портами). Порт 0 — узнаем из собранного образа."""
    scored = sorted(((site_score(name, services, i), name) for i, (name, s) in enumerate(services.items()) if site_port(s)), reverse=True)
    names = [name for score, name in scored if score[0]]
    if wanted:
        if wanted not in services:
            report.problem(f"службы {wanted} в файле нет")
            return None, []
        return {"service": wanted, "port": site_port(services[wanted])}, [n for n in names if n != wanted]
    built = [name for name, s in services.items() if s["build"] and not is_database(s)]
    if not names and built and len({json.dumps(services[name]["build"], sort_keys=True) for name in built}) == 1:
        # Сайт и фоновые службы часто собирают из одного Dockerfile и различают командой.
        name = min(built, key=lambda n: (bool(INNER_NAME.search(n.lower())), services[n]["command"] is not None, built.index(n)))
        return (None, []) if is_worker(files, services[name]["build"]) else ({"service": name, "port": 0}, [])
    if not names and built:
        report.note(f"ни у одной службы не назван порт, поэтому сайта у приложения не будет. Если он есть, выберите его службу в настройках запуска приложения или в airlok.yml: app.stack: compose и run.service ({', '.join(built)})")
    if len(names) > 1:
        report.note(f"сайтом выбрали службу {names[0]}. Если это не она, выберите другую в настройках запуска приложения или в airlok.yml (app.stack: compose и run.service): {', '.join(names[1:])}")
    return ({"service": names[0], "port": site_port(services[names[0]])}, names[1:]) if names else (None, [])


def load(files):
    """(имя файла, содержимое) или (None, None), если compose в проекте нет."""
    name = next((f for f in COMPOSE_FILES if is_file(files.root, f)), "")
    if not name:
        return None, None
    text = files.text(name)
    if text is None:
        raise ComposeError([f"{name} не прочитать: он больше {MAX_FILE >> 10} КБ, ведёт за пределы проекта или это не текст"])
    try:
        document = yaml.load(text, Loader)  # noqa: S506 — наследник SafeLoader
    except (yaml.YAMLError, *PARSE_ERRORS) as e:
        mark = getattr(e, "problem_mark", None)
        raise ComposeError([f"{name} не разобрать" + (f": ошибка в строке {mark.line + 1}" if mark else "")]) from e
    if not isinstance(document, dict) or not isinstance(document.get("services"), dict) or not document["services"]:
        raise ComposeError([f"в {name} нет раздела services"])
    return name, document


def waiting_in_circle(services):
    """Службы, которые не запустятся, потому что ждут друг друга."""
    left = {name: set(service["depends_on"]) for name, service in services.items()}
    while ready := [name for name, waits in left.items() if not waits & set(left)]:
        for name in ready:
            del left[name]
    return sorted(left)


def shared_folders(services, kept, report):
    """Папка, в которую пишет хоть одна служба, — том для всех: иначе nginx отдавал бы файлы из кода и не видел загруженных. А пустая, в которую
    не пишет никто, — забытая: обычно её собирают на своём компьютере и в git не кладут."""
    page = "/usr/share/nginx/html"
    written = {m["folder"] for s in services.values() for m in s["mounts"] if m.get("folder") and not m["read_only"] and not m["target"].startswith(page)}
    for name, service in services.items():
        for m in service["mounts"]:
            if m.pop("empty", False) and m["folder"] not in written and m["name"] not in kept:
                if m["target"].startswith(page):
                    # Docker положил бы сюда страницу из образа, и вместо сайта открывалось бы «Welcome to nginx!».
                    report.problem(f"{name}: папка сайта {m['folder']} в проекте пустая или её нет: добавьте в проект собранные файлы или Dockerfile, который их собирает")
                else:
                    report.note(f"{name}: папка {m['folder']} в проекте пустая или её нет, а пишет в неё только автор: файлы добавьте в проект")
    volumes = {m["folder"]: m for s in services.values() for m in s["mounts"] if m.get("folder")}
    for service in services.values():
        mounted = []
        for m in service["mounts"]:
            read_only = m.pop("author_read_only", True)
            mounted.append({**volumes[m["source"]], "target": m["target"], "read_only": read_only} if m["type"] == "project" and m["source"] in volumes else m)
        service["mounts"] = mounted


def split_folders(services):
    """Предупреждения о вложенных папках: у автора это одни и те же файлы, а у нас данные лежат отдельно от кода и друг от друга."""
    data = {m["folder"] for s in services.values() for m in s["mounts"] if m.get("folder")}
    code = {m["source"] for s in services.values() for m in s["mounts"] if m["type"] == "project" and m["source"]}
    return (f"{outer} и {inner} у автора — одни и те же файлы, а у нас раздельные: изменения в одной папке не появятся в другой"
            for outer in sorted(data | code) for inner in sorted(data | code)
            if inner.startswith(outer.rstrip("/") + "/") and (outer in data or inner in data))


def has_code(root):
    """Есть ли в проекте приложение, которое Airlok запустит и без compose: по Dockerfile или по файлам."""
    try:
        return is_file(root, "Dockerfile") or bool(guess_stack(root, load_package(root), any(
            is_file(root, name) for name in ("requirements.txt", "pyproject.toml", "Pipfile")))[0])
    except DetectError:
        return True


def around(image):
    """Окружение приложения, а не оно само: база, её панель, почтовая заглушка, хранилище."""
    return is_helper(image) or is_admin(image) or any(word in image for word in DATABASES)


def folders_of(files, service):
    """Подключения службы до разбора: (откуда, куда, папка проекта). None — это том или папка вне проекта."""
    for item in as_list(service.get("volumes")):
        source, target = (item.get("source"), item.get("target")) if isinstance(item, dict) else split_volume(text_of(item))[:2]
        source = re.sub(r"^\$(?:PWD\b|\{PWD\})", ".", text_of(source))
        yield source, text_of(target), files.real(posixpath.normpath(source).removeprefix(".")) if source.startswith(".") and not source.startswith("..") else None


def is_code(files, folder):
    return any(CODE_FILES.search(name) for name in files.inner(folder))


def named(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def own_image(files, image, project):
    """Образ самого проекта: у программ, которые ставят на свой сервер, в compose обычно он, а рядом лежат исходники."""
    try:
        package = text_of(json.loads(files.text("package.json") or "{}").get("name"))
    except PARSE_ERRORS:
        package = ""
    base = named(image.partition("@")[0].rpartition("/")[2].partition(":")[0])
    return any(name and (base == name or len(name) > 4 and base.startswith(name)) for name in (named(project), named(package.rpartition("/")[2])))


def dockerfile_of(files, service):
    """(текст Dockerfile службы или None, его этап)."""
    build = service["build"] if isinstance(service["build"], dict) else {"context": service["build"]}
    path = files.real(posixpath.normpath(posixpath.join(text_of(build.get("context")) or ".", text_of(build.get("dockerfile")) or "Dockerfile")))
    return files.text(path) if path is not None else None, text_of(build.get("target")).lower()


def image_of(files, service):
    """Готовый образ службы или тот, на котором проект собирает свою базу; "" — из кода собирается приложение."""
    return text_of(service.get("image")).lower() if service.get("build") is None else own_base(dockerfile_of(files, service)[0] or "")


def builds_app(files, service):
    return service.get("build") is not None and not image_of(files, service)


def runs_project(files, services, project):
    """Есть ли среди служб само приложение. Базы, почтовые заглушки и хранилища рядом с кодом — это окружение для разработки."""
    for service in services.values():
        image = text_of(service.get("image")).lower()
        if builds_app(files, service) or service.get("build") is None and not around(image) and own_image(files, image, project):
            return True
        if RUNTIMES.search(image) and not around(image) and any(
                folder is not None and not target.startswith(CONFIG_TARGETS) and is_code(files, folder) for _, target, folder in folders_of(files, service)):
            return True
    return False


def starts_itself(files, service):
    """Запустится ли образ без команды из compose. Своей у Dockerfile может не быть: тогда она записана только там."""
    text, target = dockerfile_of(files, service)
    if text is None:
        return True
    stages, last = {}, ""
    for name, body, _ in instructions(text.splitlines(keepends=True)):
        words = [word.lower() for word in body.split()[1:] if not word.startswith("--")]
        if name == "FROM" and words:
            if last and last == target:
                break
            last, before = words[2] if len(words) > 2 else f"#{len(stages)}", stages.get(words[0], not BARE_IMAGES.search(words[0]))
            stages[last] = before
        elif last and (name == "CMD" or name == "ENTRYPOINT" and not re.search(r"\.sh\b", body)):
            stages[last] = True
    return stages.get(last, True)


def data_of(files, service):
    """Тома и папки службы, в которых данные, а не код, настройки или зависимости. Папки, которой в проекте нет, — тоже: Docker её завёл бы."""
    return [source for source, target, folder in folders_of(files, service) if source and not DEPENDENCIES.search(target) and (
        folder and not os.path.isfile(files.path(folder)) and not is_code(files, folder) if folder is not None else not source.startswith("/"))]


def replaced(files, service):
    """Обойдётся ли приложение без этой службы: простой Postgres Airlok заводит сам, а панель к базе на сервере не нужна. Расширений и таблиц, с которыми базу
    заводит проект, в чистой базе не было бы."""
    image = image_of(files, service)
    if service.get("build") is None and is_admin(image):
        return True
    return is_postgres({"image": image}) and "postgis" not in image and not (service.get("build") is not None and adds_files(dockerfile_of(files, service)[0]))


def for_development(files, services):
    """Одно приложение, запущенное как у разработчика, и рядом, может быть, Postgres: такое Airlok публикует по Dockerfile или по файлам, а
    команда разработки на сервере чаще не работает. Другие службы сам он не запустит — тогда берём compose как есть."""
    own = [service for service in services.values() if not replaced(files, service)]
    if len(own) != 1:
        return False
    if own[0].get("build") is None:
        return RUNTIMES.search(text_of(own[0].get("image")).lower()) is not None and has_code(files.root)
    command = " ".join(text_of(word) for key in ("entrypoint", "command") for word in as_list(own[0].get(key)))
    if DEV_COMMAND.search(command):
        return starts_itself(files, own[0])
    # Тома compose без него не подключить, а такая команда работает и на сервере.
    return RELOAD_COMMAND.search(command) is not None and starts_itself(files, own[0]) and not data_of(files, own[0])


def left_out(files, compose, services):
    """Что из compose не запустится, если публиковать одно приложение. Когда его собирают по Dockerfile, о базах скажет dockerfile.py."""
    images = {name: image_of(files, service) for name, service in services.items()}
    others = [name for name, image in images.items() if image and not around(image) and not RUNTIMES.search(image)]
    bases = [name for name, image in images.items() if keeps_data(image)] if all(images.values()) and not prebuilt(files.root, services) else []
    data = dict.fromkeys(source for name, service in services.items() if not around(images[name]) for source in data_of(files, service))
    parts = [f"{title} {', '.join(found)}" for title, found in (("служб", others + bases), ("папок и томов с данными", list(data))) if found]
    if not parts:
        return []
    if not all(map(around, images.values())):
        tips = ["Чтобы запустить его целиком, укажите в airlok.yml app.stack: compose"]
    else:
        # Самого приложения в файле нет: целиком он запустил бы одни базы.
        rest = [name for name in bases if not is_postgres({"image": images[name]})]
        tips = ["Базу Postgres даст сам Airlok: укажите в airlok.yml capabilities.database.enabled: true"] * (len(rest) < len(bases))
        tips += [f"Для {', '.join(rest)} подключите внешний сервис и задайте его адрес в переменных приложения"] * bool(rest)
    return [". ".join([f"{compose} не запускаем: похоже, он нужен для разработки. Без него не будет {' и '.join(parts)}", *tips])]


def with_builds(root, services, report):
    """Службы, которые автор описал готовым образом, хотя образ собирается из этого же проекта, — со сборкой: публикуем код человека, а не то,
    что под этим именем лежит в реестре."""
    built = {service["image"]: service["build"] for service in services.values() if service.get("build") is not None and isinstance(service.get("image"), str)}
    if not any(service.get("build") is not None for service in services.values()):
        name = prebuilt(root, services)
        if name:
            built = {services[name]["image"]: "."}
            report.note(f"образ {services[name]['image']} собираем из кода проекта, а не скачиваем готовый")
    return {name: {**service, "build": built[service["image"]]} if service.get("build") is None and isinstance(service.get("image"), str) and service["image"] in built
            else service for name, service in services.items()}


def missing_files(specs, used, kind, variables, report):
    """Файлы секретов, которых в репозитории нет: их содержимое спросим у человека переменной."""
    found = {}
    for name in sorted(used):
        spec = specs[name]
        if "missing" in spec:
            key = re.sub(r"^(?=[0-9])", "FILE_", re.sub(r"[^A-Z0-9]+", "_", name.upper()))
            spec = {"content": variables.get(key, required=True) or ""}
            report.note(f"{kind} {name}: файла в проекте нет, его содержимое берём из переменной {key}")
        found[name] = spec
    return found


def give_rest(services, site, variables, report):
    """Переменные человека, которых в compose.yml никто не назвал: их ждёт код проекта, поэтому отдаём его службам."""
    rest = {name: value for name, value in variables.values.items() if name not in variables.taken}
    names = [name for name, service in services.items() if service["build"]] or [site["service"] if site else ""]
    if rest and names[0]:
        for name in names:
            services[name]["environment"] = {**rest, **services[name]["environment"]}
        report.note(f"переменные {', '.join(sorted(rest))} в файле не названы: передали их службам {', '.join(names)}")


def read(root, values=None, site="", optional=False, kept=(), project="", lost=None):
    """План запуска или None, если compose в проекте нет. values — переменные, которые уже задал человек, site — какую службу
    он выбрал сайтом, kept — тома, которые у приложения уже есть, project — имя репозитория. optional — None и тогда, когда compose описывает не само
    приложение, а то, что нужно ему при разработке; что при этом не запустится, допишем в lost."""
    files, values = Files(root, kept), values or {}
    compose, document = load(files)
    if compose is None:
        return None
    report = Report(private(values, everything=True))
    if document.get("include"):
        report.problem("файл собран из нескольких (include): такое пока не разбираем")
    extra = next((name for name in OVERRIDE_FILES if is_file(files.root, name)), "")
    if extra:
        report.note(f"{extra} не берём: обычно в нём настройки для разработки")
    try:
        raw = {text_of(name): service for name, service in document["services"].items()}
    except PARSE_ERRORS as e:
        raise ComposeError([f"имена служб в {compose} не разобрать"]) from e
    if len(raw) > MAX_SERVICES:
        raise ComposeError([f"в {compose} больше {MAX_SERVICES} служб"])
    for name, service in raw.items():
        if not SERVICE_NAME.fullmatch(name) or not isinstance(service, dict):
            raise ComposeError([f"службу «{name[:40]}» не разобрать"])
    try:
        variables = Variables(values, files.env(".env")[0] or {})
        report.secrets += private(variables.defaults)
        profiles = set(re.split(r"[\s,]+", values.get("COMPOSE_PROFILES", variables.defaults.get("COMPOSE_PROFILES", "")))) - {""}
        reasons = {name: skipped(service, profiles) for name, service in raw.items()}
    except PARSE_ERRORS as e:
        raise ComposeError([f"{compose}: {broken(e)}"]) from e
    for name, reason in reasons.items():
        if reason:
            report.note(f"{name}: {reason}")
    kept = {name: service for name, service in raw.items() if not reasons[name]}
    try:
        if optional and (for_development(files, kept) or not runs_project(files, kept, project) and not prebuilt(files.root, kept) and (
                has_code(files.root) or (other_language(files.root) or nested_code(files.root, {
                    folder for service in kept.values() for _, _, folder in folders_of(files, service) if folder})) and all(
                    service.get("build") is not None or around(text_of(service.get("image")).lower()) for service in kept.values()))):
            if lost is not None:
                lost += left_out(files, compose, kept)
            return None
        kept = with_builds(files.root, kept, report)
        for name, service in kept.items():
            if service.get("build") is None and is_file(files.root, "Dockerfile") and not around(text_of(service.get("image")).lower()) and own_image(
                    files, text_of(service.get("image")).lower(), project):
                report.note(f"{name}: запускаем готовый образ {text_of(service['image'])}, а код из репозитория не собираем, и правки в нём на сайт не попадут. "
                            "Чтобы собирать из кода, добавьте службе build: .")
    except PARSE_ERRORS as e:
        raise ComposeError([f"{compose}: {broken(e)}"]) from e
    if not kept:
        raise ComposeError([f"в {compose} нечего запускать: {name}: {reason}" for name, reason in reasons.items()])

    context = {"variables": variables, "report": report, "budget": [MAX_NODES], "names": set(raw), "links": []}
    services = {}
    try:
        top = {key: expand_all(document.get(key) or {}, variables, context["budget"]) for key in ("volumes", "secrets", "configs", "networks")}
        context["volumes"] = declared_volumes(top["volumes"], report)
        context["secrets"] = declared_files(files, top["secrets"], "секрет", variables, report)
        context["configs"] = declared_files(files, top["configs"], "файл настроек", variables, report)
        for name, spec in (top["networks"] if isinstance(top["networks"], dict) else {}).items():
            if isinstance(spec, dict) and is_set(spec.get("internal")):
                report.note(f"сеть {name} без выхода в интернет (internal) не переносим: все службы — в одной сети проекта, и выход у них есть")
    except PARSE_ERRORS as e:
        report.problem(f"{compose}: {broken(e)}")
        raise ComposeError(report.problems) from e
    for name, service in kept.items():
        try:
            services[name] = service_of(files, compose, name, service, context)
        except PARSE_ERRORS as e:
            report.problem(f"{name}: {broken(e)}")
    if report.problems:
        raise ComposeError(report.problems)

    for name, alias in context["links"]:
        if name in services and alias not in raw:
            services[name]["aliases"] = sorted({*services[name]["aliases"], alias})
    for service in services.values():
        service["depends_on"] = {name: condition for name, condition in service["depends_on"].items() if name in services}
    circle = waiting_in_circle(services)
    if circle:
        raise ComposeError([f"службы ждут друг друга по кругу: {', '.join(circle)}"])
    shared_folders(services, files.kept, report)
    for text in split_folders(services):
        report.note(text)
    found, others = find_site(files, services, site, report)
    if report.problems:
        raise ComposeError(report.problems)
    set_restarts(services, found)
    closed = [f"{name}:{target}" for name, s in services.items() for _, target in s["ports"]
              if not found or (name, target) != (found["service"], found["port"])]
    if not found:
        ready = [name for name, s in services.items() if not s["build"] and not around(s["image"].lower())]
        report.note("службы, которую открывают в браузере, в файле нет: приложение будет фоновым, без сайта" + (
            f". Если сайт — одна из служб {', '.join(ready)}, выберите её и порт в настройках запуска приложения или в airlok.yml: app.stack: compose, run.service и run.port" if ready else ""))
    elif closed:
        report.note(f"наружу открыт только сайт; остальные порты доступны внутри проекта по имени службы: {', '.join(dict.fromkeys(closed))}")
    secrets, configs = (missing_files(context[key], {ref["name"] for s in services.values() for ref in s[key]}, kind, variables, report)
                        for key, kind in (("secrets", "секрет"), ("configs", "файл настроек")))
    give_rest(services, found, variables, report)
    return {
        "file": compose, "services": services, "site": found, "site_options": others,
        "volumes": sorted({m["name"] for s in services.values() for m in s["mounts"] if m["type"] == "volume"}),
        "secrets": secrets, "configs": configs,
        "variables": sorted(variables.used.values(), key=lambda v: (not v["missing"], v["name"])), "notes": shorten(report.notes, MAX_NOTES),
    }


def fresh_volume(service, target, build):
    """Том для папки, которую каждая сборка берёт из образа заново: у сборки он свой."""
    return f"{volume_name('deps', service + target)}-{build}"


def literal(value):
    """Docker подставляет переменные и в наш файл: каждый «$» в нём — обычный знак."""
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, dict):
        return {k: literal(v) for k, v in value.items()}
    return [literal(v) for v in value] if isinstance(value, list) else value


def at_home(env, home, mounts):
    """Выбрать собранной службе HOME и подключить туда то, что автор подключил в домашнюю папку образа. Своей домашней папки у нашего пользователя нет,
    а кэши программы пишут в неё, поэтому это /tmp; но данные из ~/.n8n должны попасть в том, а не в память."""
    path = home["path"].rstrip("/")
    if f"{path}/.local/bin" in home["search"]:
        # pip install --user: программу Python нашёл бы по PATH, а её пакеты — нет.
        env.setdefault("PYTHONUSERBASE", f"{path}/.local")
    if "HOME" in env or not path:
        env.setdefault("HOME", "/tmp")
        return []
    if any(m["type"] == "volume" and not m["read_only"] and (path == m["target"] or path.startswith(m["target"] + "/")) for m in mounts):
        env["HOME"] = path
        return []
    env["HOME"] = "/tmp"
    found = [{**m, "target": "/tmp" + m["target"][len(path):]} for m in mounts if m["target"].startswith(path + "/")]
    # Папку по дороге к тому, например ~/.cache, Docker создал бы от root, и рядом с томом программа ничего не записала бы.
    above = {m["target"][:i] for m in found for i in range(len("/tmp/"), len(m["target"])) if m["target"][i] == "/"}
    return [{"type": "tmpfs", "target": folder, "size_mb": 64} for folder in sorted(above - {m["target"] for m in found})] + found


def render(plan, app):
    """compose.yml приложения из плана. app: name, release (папка с кодом), build (метка сборки), uid, gid, port (на 127.0.0.1), site_port, memory_mb
    (больше одна служба не получит, сколько бы ни просил автор), slice (группа процессов с общим пределом), images (служба → образ), writable
    (собранная служба → служебные папки образа, которым нужна запись), homes (она же → домашняя папка образа и его PATH), files (secrets/имя и configs/имя, которых нет в проекте, → путь к
    созданному файлу). JSON — тоже YAML, и кавычки в нём не ошибутся."""
    def in_release(path):
        return posixpath.join(app["release"], path) if path else app["release"]

    services, fresh = {}, []
    # Эти тома отдаёт нашему пользователю parts.sh. Docker при первом запуске ещё раз положил бы в пустой том папку из образа и вернул бы её владельца.
    ready = {m["name"] for s in plan["services"].values() if s["build"] for m in s["mounts"] if m["type"] == "volume" and not m["read_only"]}
    for name, s in plan["services"].items():
        own = s["build"] is not None
        # Имя из compose, ПРОЕКТ-СЛУЖБА-1, совпало бы у службы api-web приложения shop и службы web приложения shop-api. В именах приложений
        # подчёркивания нет.
        out = {"image": app["images"][name], "container_name": f"{app['name']}_{name}", "restart": s["restart"], "security_opt": ["no-new-privileges:true"], "cap_drop": ["ALL"],
               "pids_limit": 200 if own else 1000, "mem_limit": f"{min(max(s['memory_mb'], MIN_MEMORY_MB) if s['memory_mb'] else app['memory_mb'], app['memory_mb'])}m"}
        if own:
            out.update(user=f"{app['uid']}:{app['gid']}", read_only=True)
        else:
            out["cap_add"] = IMAGE_CAPS
            if s["user"]:
                out["user"] = s["user"]
            if s["read_only"]:
                out["read_only"] = True
        for key in ("command", "entrypoint", "healthcheck", "working_dir", "stop_signal", "stop_grace_period"):
            if s[key] not in (None, ""):
                out[key] = s[key]
        # Без имени Docker взял бы номер контейнера, а он меняется: RabbitMQ хранит очереди в папке со своим именем и начал бы с пустой.
        out["hostname"] = s["hostname"] or name
        if app["slice"]:
            out["cgroup_parent"] = app["slice"]
        for key in ("init", "tty", "stdin_open"):
            if s[key]:
                out[key] = True
        env = dict(s["environment"])
        site = plan["site"] and plan["site"]["service"] == name
        mounted = s["mounts"]
        if own:
            home = app.get("homes", {}).get(name) or {"path": "", "search": []}
            mounted = mounted + at_home(env, home, mounted)
        if site and own:
            env.setdefault("PORT", str(app["site_port"]))
        if env:
            out["environment"] = env
        if s["depends_on"]:
            out["depends_on"] = {target: {"condition": condition} for target, condition in s["depends_on"].items()}
        volumes, tmpfs = [], [m for m in mounted if m["type"] == "tmpfs"]
        for m in mounted:
            if m["type"] == "volume":
                volumes.append({"type": "volume", "source": m["name"], "target": m["target"], "read_only": m["read_only"],
                                **({"volume": {"nocopy": True}} if m["name"] in ready else {})})
            elif m["type"] == "anonymous":
                fresh.append(fresh_volume(name, m["target"], app["build"]))
                volumes.append({"type": "volume", "source": fresh[-1], "target": m["target"], "read_only": False, "volume": {"nocopy": True}})
            elif m["type"] == "project":
                volumes.append({"type": "bind", "source": in_release(m["source"]), "target": m["target"], "read_only": True, "bind": {"create_host_path": False}})
        if volumes:
            out["volumes"] = volumes
        if own and not any(m["target"] == "/tmp" for m in mounted):
            tmpfs.append({"target": "/tmp", "size_mb": 64})
        taken = {m["target"] for m in mounted}
        folders = [path for path in app["writable"].get(name, []) if path not in taken]
        if tmpfs or folders:
            # Иначе у папки в памяти были бы права той, что лежит в образе, а она обычно root: у автора и служба работала от root.
            mine = f"mode=0755,uid={app['uid']},gid={app['gid']}"
            out["tmpfs"] = [f"{m['target']}:size={min(m['size_mb'] or 64, 512)}m,nosuid,nodev" + (f",{mine}" if own and m["target"] != "/tmp" else "") for m in tmpfs]
            out["tmpfs"] += [f"{path}:size=32m,noexec,nosuid,nodev,{mine}" for path in folders]
        for kind in ("secrets", "configs"):
            if s[kind]:
                out[kind] = [{"source": ref["name"], "target": ref["target"]} for ref in s[kind]]
        if s["shm_mb"]:
            out["shm_size"] = f"{s['shm_mb']}m"
        if s["nofile"]:
            out["ulimits"] = {"nofile": s["nofile"]}
        if s["offline"]:
            out["network_mode"] = "none"
        elif s["aliases"]:
            out["networks"] = {"default": {"aliases": s["aliases"]}}
        if site:
            out["ports"] = [f"127.0.0.1:{app['port']}:{app['site_port']}"]
        services[name] = out
    document = {"name": app["name"], "services": services}
    if plan["volumes"] or fresh:
        document["volumes"] = {name: {} for name in [*plan["volumes"], *fresh]}
    for kind in ("secrets", "configs"):
        if plan[kind]:
            document[kind] = {name: {"file": in_release(spec["file"]) if "file" in spec else app["files"][f"{kind}/{name}"]} for name, spec in plan[kind].items()}
    text = json.dumps(literal(document), ensure_ascii=False, indent=2)
    return YAML_BREAKS.sub(lambda c: f"\\u{ord(c[0]):04x}", text) + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit("использование: composefile.py КАТАЛОГ <ЗАПРОС.json")
    request = json.loads(sys.stdin.read() or "{}")
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    lost = []
    try:
        plan = read(sys.argv[1], request.get("values"), request.get("site", ""), request.get("optional", False), request.get("kept", ()), request.get("project", ""), lost)
    except ComposeError as e:
        sys.exit(str(e))
    except MemoryError:
        sys.exit("файл не разобрать: на него не хватает памяти")
    print(json.dumps(plan or {"lost": lost}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
