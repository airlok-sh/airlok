#!/usr/bin/env python3
"""Compose чужого проекта на своём сервере: какие службы запускать, где сайт, где данные и чего не хватает.

Файл проекта — чужой ввод, и Docker его не получает: в нём можно попросить папку сервера, docker.sock или privileged,
а это root на сервере. Поэтому разбираем его сами и собираем свой compose.yml только из известных полей. Файлы при
разборе открываются только внутри проекта, ничего не запускается и не скачивается.

    composefile.py КАТАЛОГ [СЛУЖБА_САЙТА] <ПЕРЕМЕННЫЕ.json — план в JSON; отказ — код 1 и причины, каждая на своей строке

Вызывать так, а не через read(): пределы памяти и времени стоят на процесс. Переменные — то, что уже задал человек; пусто — ничего.
"""
import hashlib
import json
import os
import posixpath
import re
import resource
import shlex
import sys
import unicodedata

import yaml

from dockerfile import (COMPOSE_FILES, SERVICE_IMAGES, SERVICE_NAME, DockerfileError, compose_port, inside, instructions, is_file,
                        service_source, valid_port)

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

IMAGE = re.compile(r"^[a-z0-9][A-Za-z0-9._/:@-]{0,254}$")
# Образы приложений на этом сервере: по такому имени или по началу номера образа чужой проект получил бы код соседа.
LOCAL_IMAGE = re.compile(r"^(?:(?:index\.)?docker\.io/)?(?:library/)?airlok-|^(?:sha256:)?[0-9a-f]+$")
USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?$")
SIGNAL = re.compile(r"^(?:SIG)?[A-Z0-9+]{2,10}$")
DURATION = re.compile(r"(?:[0-9]{1,9}(?:\.[0-9]{1,9})?(?:us|ms|s|m|h|d|w)){1,6}")
SIZE = re.compile(r"([0-9]{1,15}(?:\.[0-9]{1,9})?)\s*([kmgt]?)i?b?", re.I)
# В пути двоеточие для Docker отделяет папку от параметров, а U+0085 и U+2028 для YAML — перевод строки: «a\x85b» он прочёл бы как «a b».
BAD_PATH = re.compile("[:\x00-\x1f\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff\ud800-\udfff]")
YAML_BREAKS = re.compile("[\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff]")
CONDITIONS = ("service_started", "service_healthy", "service_completed_successfully")

# Права, которые Docker и так даёт контейнерам. Больше не даём никому, а готовым образам оставляем только нужные, чтобы
# сменить владельца своих файлов, уйти из root и занять порт 80.
DEFAULT_CAPS = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP",
                "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
# Просят для скорости; без них программы обычно работают.
OPTIONAL_CAPS = {"IPC_LOCK", "SYS_NICE", "SYS_RESOURCE"}
IMAGE_CAPS = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_BIND_SERVICE", "SETGID", "SETUID"]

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

DATABASES = SERVICE_IMAGES + ("postgres", "postgis", "memcached", "zookeeper", "etcd", "nats", "mssql", "azure-sql", "cassandra", "influxdb")
ADMIN_TOOLS = ("adminer", "pgadmin", "phpmyadmin", "mongo-express", "redis-commander", "redisinsight", "mailhog", "mailpit", "maildev", "mailcatcher")
SITE_NAME = re.compile(r"(?:^|[-_.])(?:web|www|front|frontend|client|ui|nginx|proxy|gateway|site|portal|dashboard|control-center|grafana|kibana)(?:$|[-_.\d])")
INNER_NAME = re.compile(r"(?:^|[-_.])(?:api|backend|worker|broker|queue|jobs?|scheduler|cron|migrat\w*|connect|registry|exporter)(?:$|[-_.\d])")
# HTTPS внутри проекта, SSH и отладчики: страницу человек увидит не на них.
SIDE_PORTS = {22, 443, 2345, 4443, 5005, 5858, 8443, 9229, 9230}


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
        self.problems, self.notes, self.secrets = [], [], secrets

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


class Variables:
    """Значения ${ИМЯ} и список тех, о которых надо спросить человека. values — что он уже задал, defaults — из .env проекта."""

    def __init__(self, values, defaults):
        self.values, self.defaults, self.used = values, defaults, {}

    def get(self, name, fallback=None, required=False):
        """Значение или None, если его нигде нет. fallback — значение по умолчанию из самого compose.yml."""
        known = self.values.get(name)
        default = self.defaults.get(name)
        if default is not None and is_placeholder(default):
            default = None
        value = known if known is not None else default if default is not None else fallback
        seen = self.seen(name)
        seen["default"] = seen["default"] or (default if default is not None else fallback) or ""
        seen["missing"] = seen["missing"] or value is None or (required and not value)
        return value

    def seen(self, name):
        return self.used.setdefault(name, {"name": name, "default": "", "missing": False, "hint": False, "secret": bool(SECRET_NAME.search(name))})

    def from_file(self, name, text):
        """Значение из env_file. Пустое автор мог оставить нарочно: службе оно не мешает, но человеку подскажем."""
        if not text and not self.values.get(name):
            self.seen(name)["hint"] = True
            return ""
        return self.get(name, None if is_placeholder(text) else text)


class Files:
    """Файлы проекта. Каждый открываем один раз, сколько бы раз на него ни сослались, и только внутри проекта."""

    def __init__(self, root):
        self.root, self.known, self.left = os.path.realpath(root), {}, MAX_READ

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


def environment(value, variables):
    """Переменные службы. KEY без значения compose берёт из окружения — значит, его должен задать человек."""
    if isinstance(value, dict):
        items = list(value.items())
    else:
        items = [(key, text if sep else None) for key, sep, text in (text_of(item).partition("=") for item in as_list(value))]
    found = {}
    for key, text in items:
        if not ENV_KEY.fullmatch(key):
            raise Unclear(f"имя переменной «{key}» недопустимо")
        text = variables.get(key) if text is None and VAR_NAME.fullmatch(key) else text
        if text is not None:
            found[key] = text_of(text)
    return found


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
        if 0 < seconds(value.get(key)) <= 86400:
            check[key] = text_of(value[key])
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
        return volume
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
            own = volume_name("vol", source) if source.startswith(("dir-", "anon-", "vol-")) else source
            found.append({"type": "volume", "name": own, "target": clean, "read_only": read_only})
    for item in as_list(service.get("tmpfs")):
        path, _, options = text_of(item).partition(":")
        size = next((o[5:] for o in options.split(",") if o.startswith("size=")), "")
        if clean_path(path):
            found.append({"type": "tmpfs", "target": clean_path(path), "size_mb": megabytes(size)})
        else:
            say.problem(f"tmpfs «{path}»: нужен полный путь внутри контейнера")
    # Код из папки проекта не подключили — и зависимости в образе прятать не от чего.
    covered = tuple(mount["target"].rstrip("/") + "/" for mount in skipped)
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
    """«no» в YAML — это False. Без указания служба должна подниматься и после перезагрузки сервера."""
    value = service.get("restart")
    text = "no" if value is False else text_of(value)
    return text if text == "no" or re.fullmatch(r"on-failure(:\d{1,3})?", text) else "unless-stopped"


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
    """Переменные из env_file. Настоящего файла в репозитории обычно нет: берём образец, а пустые и «change-me» спросим."""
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
        if values is None:
            if not isinstance(item, dict) or is_set(item.get("required", True)):
                say.note(f"файла {clean} в проекте нет: переменные из него задайте сами")
            continue
        for key, text in values.items():
            if VAR_NAME.fullmatch(key) and (example or is_placeholder(text) or key in variables.values):
                text = variables.from_file(key, text)
            if text is not None:
                found[key] = text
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
            build = {"context": files.real(source["context"]), "dockerfile": files.real(source["dockerfile"]), "target": source["target"], "args": source["args"]}
            if None in build.values():
                raise Unclear("папка сборки или Dockerfile — вне проекта")
            if build["target"] and not SERVICE_NAME.fullmatch(build["target"]) or not all(ENV_KEY.fullmatch(key) for key in build["args"]):
                raise Unclear("build.target или имена в build.args недопустимы")
        except DockerfileError as e:
            context["report"].problem(str(e))
    image = text_of(service.get("image"))
    if service.get("build") is None and (not IMAGE.fullmatch(image) or LOCAL_IMAGE.match(image)):
        say.problem(f"образ «{image}» недопустим" if image else "нет ни image, ни build: запускать нечего")
    for host in as_list(service.get("extra_hosts") if not isinstance(service.get("extra_hosts"), dict) else list(service["extra_hosts"])):
        say.note(f"имя {re.split('[:=]', text_of(host))[0]} из extra_hosts не подключаем")
    env = {**env_files(files, service.get("env_file"), variables, say), **environment(service.get("environment"), variables)}
    user = text_of(service.get("user"))
    if user and not USER.fullmatch(user):
        say.problem(f"пользователь «{user}» недопустим")
    health = healthcheck(service.get("healthcheck"), say)
    grace = min(int(seconds(service.get("stop_grace_period"))), 120)
    result = {
        "build": build, "image": "" if service.get("build") is not None else image,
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
        "stop_signal": text_of(service.get("stop_signal")) if SIGNAL.fullmatch(text_of(service.get("stop_signal"))) else "",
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


def skipped(service):
    """Почему службу не запускаем вовсе; "" — запускаем."""
    if as_list(service.get("profiles")):
        return "включается только по запросу (profiles)"
    if copies(service) == "0":
        return "выключена автором (0 копий)"
    sources = [text_of(item.get("source") if isinstance(item, dict) else item) for item in as_list(service.get("volumes"))]
    if SERVER_HELPERS.search(text_of(service.get("image"))) and any(DOCKER_SOCKET.search(source) for source in sources):
        return "не нужна: адрес, сертификат и обновления Airlok берёт на себя"
    return ""


def site_score(name, service, order):
    """Чем больше, тем вероятнее, что люди открывают именно эту службу."""
    image = service["image"].lower()
    base = any(word in image for word in DATABASES)
    label = 2 if SITE_NAME.search(name.lower()) else 0 if INNER_NAME.search(name.lower()) else 1
    hosts = {host for host, _ in service["ports"]}
    return (not base, service["traefik"], bool(service["ports"]), not any(tool in image for tool in ADMIN_TOOLS), label, 80 in hosts, -order)


def site_port(service):
    """Порт страницы: сначала тот, что автор открыл на 80, отладочные и HTTPS — в последнюю очередь."""
    if service["traefik"] and service["port"]:
        return service["port"]
    ports = sorted(enumerate(service["ports"]), key=lambda item: (item[1][1] in SIDE_PORTS, item[1][0] != 80, item[0]))
    return ports[0][1][1] if ports else service["port"]


def find_site(services, wanted, report):
    """(сайт {service, port} или None, остальные службы с портами). Порт 0 — узнаем из собранного образа."""
    scored = sorted(((site_score(name, s, i), name) for i, (name, s) in enumerate(services.items()) if site_port(s)), reverse=True)
    names = [name for score, name in scored if score[0]]
    if wanted:
        if wanted not in services:
            report.problem(f"службы {wanted} в файле нет")
            return None, []
        return {"service": wanted, "port": site_port(services[wanted])}, [n for n in names if n != wanted]
    built = [name for name, s in services.items() if s["build"]]
    if not names and len(built) == 1:
        return {"service": built[0], "port": 0}, []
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


def shared_folders(services):
    """Папка, в которую пишет хоть одна служба, — том для всех: иначе nginx отдавал бы файлы из кода и не видел загруженных."""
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


def read(root, values=None, site=""):
    """План запуска или None, если compose в проекте нет. values — переменные, которые уже задал человек, site — какую службу
    он выбрал сайтом."""
    files, values = Files(root), values or {}
    compose, document = load(files)
    if compose is None:
        return None
    report = Report([value for name, value in values.items() if len(value) > 3 and (SECRET_NAME.search(name) or URL_WITH_PASSWORD.search(value))])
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
        reasons = {name: skipped(service) for name, service in raw.items()}
    except PARSE_ERRORS as e:
        raise ComposeError([f"{compose}: {broken(e)}"]) from e
    for name, reason in reasons.items():
        if reason:
            report.note(f"{name}: {reason}")
    kept = {name: service for name, service in raw.items() if not reasons[name]}
    if not kept:
        raise ComposeError([f"в {compose} нечего запускать: {name}: {reason}" for name, reason in reasons.items()])

    try:
        variables = Variables(values, files.env(".env")[0] or {})
    except Unclear as e:
        raise ComposeError([str(e)]) from e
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
    shared_folders(services)
    for text in split_folders(services):
        report.note(text)
    # Разовая служба вроде миграций должна закончиться, а не подниматься снова и снова.
    for name in {name for s in services.values() for name, condition in s["depends_on"].items() if condition == CONDITIONS[2]}:
        services[name]["restart"] = "no"
    found, others = find_site(services, site, report)
    if report.problems:
        raise ComposeError(report.problems)
    closed = [f"{name}:{target}" for name, s in services.items() for _, target in s["ports"]
              if not found or (name, target) != (found["service"], found["port"])]
    if not found:
        report.note("в файле нет службы, которую открывают в браузере: только базы и вспомогательные")
    elif closed:
        report.note(f"наружу открыт только сайт; остальные порты доступны внутри проекта по имени службы: {', '.join(dict.fromkeys(closed))}")
    used = {ref["name"] for s in services.values() for ref in s["secrets"]}
    return {
        "file": compose, "services": services, "site": found, "site_options": others,
        "volumes": sorted({m["name"] for s in services.values() for m in s["mounts"] if m["type"] == "volume"}),
        "secrets": {name: spec for name, spec in context["secrets"].items() if name in used},
        "configs": {name: spec for name, spec in context["configs"].items() if any(ref["name"] == name for s in services.values() for ref in s["configs"])},
        "variables": sorted(variables.used.values(), key=lambda v: (not v["missing"], v["name"])), "notes": shorten(report.notes, MAX_NOTES),
    }


def literal(value):
    """Docker подставляет переменные и в наш файл: каждый «$» в нём — обычный знак."""
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, dict):
        return {k: literal(v) for k, v in value.items()}
    return [literal(v) for v in value] if isinstance(value, list) else value


def render(plan, app):
    """compose.yml приложения из плана. app: name, release (папка с кодом), uid, gid, port (на 127.0.0.1), site_port, memory_mb (больше
    одна служба не получит, сколько бы ни просил автор), images (служба → собранный образ), files (secrets/имя и configs/имя, которых нет в
    проекте, → путь к созданному файлу). JSON — тоже YAML, и кавычки в нём не ошибутся."""
    def in_release(path):
        return posixpath.join(app["release"], path) if path else app["release"]

    services = {}
    for name, s in plan["services"].items():
        own = s["build"] is not None
        out = {"image": app["images"][name] if own else s["image"], "restart": s["restart"], "security_opt": ["no-new-privileges:true"], "cap_drop": ["ALL"],
               "pids_limit": 200 if own else 1000, "mem_limit": f"{min(max(s['memory_mb'], MIN_MEMORY_MB) if s['memory_mb'] else app['memory_mb'], app['memory_mb'])}m"}
        if own:
            out.update(user=f"{app['uid']}:{app['gid']}", read_only=True)
        else:
            out["cap_add"] = IMAGE_CAPS
            if s["user"]:
                out["user"] = s["user"]
            if s["read_only"]:
                out["read_only"] = True
        for key in ("command", "entrypoint", "healthcheck", "working_dir", "hostname", "stop_signal", "stop_grace_period"):
            if s[key] not in (None, ""):
                out[key] = s[key]
        for key in ("init", "tty", "stdin_open"):
            if s[key]:
                out[key] = True
        env = dict(s["environment"])
        site = plan["site"] and plan["site"]["service"] == name
        if site and own:
            env.setdefault("PORT", str(app["site_port"]))
        if env:
            out["environment"] = env
        if s["depends_on"]:
            out["depends_on"] = {target: {"condition": condition} for target, condition in s["depends_on"].items()}
        volumes, tmpfs = [], [m for m in s["mounts"] if m["type"] == "tmpfs"]
        for m in s["mounts"]:
            if m["type"] == "volume":
                volumes.append({"type": "volume", "source": m["name"], "target": m["target"], "read_only": m["read_only"]})
            elif m["type"] == "anonymous":
                volumes.append({"type": "volume", "target": m["target"]})
            elif m["type"] == "project":
                volumes.append({"type": "bind", "source": in_release(m["source"]), "target": m["target"], "read_only": True, "bind": {"create_host_path": False}})
        if volumes:
            out["volumes"] = volumes
        if own and not any(m["target"] == "/tmp" for m in s["mounts"]):
            tmpfs.append({"target": "/tmp", "size_mb": 64})
        if tmpfs:
            out["tmpfs"] = [f"{m['target']}:size={min(m['size_mb'] or 64, 512)}m,nosuid,nodev" for m in tmpfs]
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
    if plan["volumes"]:
        document["volumes"] = {name: {} for name in plan["volumes"]}
    for kind in ("secrets", "configs"):
        if plan[kind]:
            document[kind] = {name: {"file": in_release(spec["file"]) if "file" in spec else app["files"][f"{kind}/{name}"]} for name, spec in plan[kind].items()}
    text = json.dumps(literal(document), ensure_ascii=False, indent=2)
    return YAML_BREAKS.sub(lambda c: f"\\u{ord(c[0]):04x}", text) + "\n"


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("использование: composefile.py КАТАЛОГ [СЛУЖБА_САЙТА] <ПЕРЕМЕННЫЕ.json")
    values = json.loads(sys.stdin.read() or "{}")
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    try:
        plan = read(sys.argv[1], values, sys.argv[2] if len(sys.argv) == 3 else "")
    except ComposeError as e:
        sys.exit(str(e))
    except MemoryError:
        sys.exit("файл не разобрать: на него не хватает памяти")
    print(json.dumps(plan, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
