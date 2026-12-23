"""Прячет значения переменных приложения в тексте, который уходит с сервера в дашборд.

Приложения печатают в лог адрес базы с паролем и ключи API в тексте ошибки. Значения берутся из
shared/*.env приложения, поэтому сервер прячет их сам и дашборду для этого знать их не нужно.

Прячется то, что записано в переменных, в том виде, в каком это обычно попадает в лог: как есть, внутри
JSON и адреса, построчно, отдельным паролем из адреса базы. Это защита от случайной утечки: приложение,
которое нарочно печатает свой секрет задом наперёд, она не остановит.
"""
import json
import os
import re
import threading
import urllib.parse

from envkey import BUILD_PREFIXES, RESERVED

APPS_ROOT = "/srv/apps"
LABEL = "[скрыто]"
# Как у автопочинки в дашборде: «production» или «true» — не секрет, а метка вместо них испортила бы лог.
MIN_LEN = 12
MIN_DISTINCT = 5
# Начало секрета короче этого на обрезанном конце строки не прячем: так кончается и обычный текст.
MIN_PART = 6
MAX_CONTAINERS = 50
READ_TRIES = 3
PUBLIC_PREFIXES = (*BUILD_PREFIXES, "REACT_APP_", "PUBLIC_", "NUXT_PUBLIC_", "EXPO_PUBLIC_", "GATSBY_")
# Их пишут рецепты, секрет среди них только адрес базы.
NOT_SECRET = (RESERVED - {"DATABASE_URL"}) | {"POSTGRES_USER", "POSTGRES_DB", "DATA_DIR"}
HOST = r"(?:(?:[a-z0-9_-]{1,30}\.)+[a-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3})"
# Свой адрес есть в каждой строке доступа, а адрес почты или базы без пароля нужен, чтобы понять ошибку.
ADDRESS = re.compile(rf"(?:[a-z][a-z0-9+.-]*://(?:{HOST}|[a-z0-9_-]{{1,30}})|{HOST})(?::\d{{1,5}})?/?", re.I)
ASSIGNMENT = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*", re.M)
SINGLE = re.compile(r"'((?:\\'|[^'])*)'")
DOUBLE = re.compile(r'"((?:\\.|[^"\\])*)"', re.S)
ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}


def secret_name(name):
    return name not in NOT_SECRET and not name.startswith(PUBLIC_PREFIXES)


def worth_hiding(value):
    return len(value) >= MIN_LEN and len(set(value)) >= MIN_DISTINCT and not ADDRESS.fullmatch(value)


def file_values(text):
    """Значения из env-файла во всех прочтениях: файл правят и руками, а лишний вариант ничего не ломает."""
    for m in ASSIGNMENT.finditer(text):
        if not secret_name(m[1]):
            continue
        raw = text[m.end():].split("\n", 1)[0].strip()
        yield raw
        yield raw.split(" #", 1)[0].strip()
        single, double = SINGLE.match(text, m.end()), DOUBLE.match(text, m.end())
        if single:
            yield single[1]
            yield single[1].replace("\\'", "'")
        if double:
            yield double[1]
            yield re.sub(r"\\(.)|\$\$", lambda e: ESCAPES.get(e[1], e[1]) if e[1] else "$", double[1], flags=re.S)


def container_values(env):
    for pair in env:
        name, eq, value = pair.partition("=")
        if eq and secret_name(name):
            yield value


def json_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from json_strings(item)


def parts(value):
    """Что приложение печатает отдельно от всего значения: строки ключа, пароль из адреса, поля JSON."""
    yield value
    yield value.strip()
    yield from (line.strip() for line in re.split(r"\r?\n|\\r|\\n", value))
    if "," in value and not re.search(r"\s", value):
        yield from value.split(",")
    if "://" in value:
        # Пароль со знаком / или # правильный разбор адреса порезал бы: берём всё до последней @.
        userinfo, at, rest = value.partition("://")[2].rpartition("@")
        found = [userinfo.partition(":")[2]] if at else []
        found += [pair.partition("=")[2] for pair in re.split(r"[?&#]", rest)[1:]]
        for part in found:
            yield part
            yield urllib.parse.unquote(part)
    if value.lstrip()[:1] in ("{", "["):
        try:
            yield from json_strings(json.loads(value))
        except (ValueError, RecursionError):
            pass


def spellings(value):
    """Одно значение так, как его запишут в JSON (Python, Go, PHP), в repr и в адресе."""
    quoted = [json.dumps(value, ensure_ascii=ascii_only)[1:-1] for ascii_only in (True, False)]
    quoted += [q.replace("/", "\\/") for q in quoted]
    quoted += [q.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e") for q in quoted[:2]]
    # JSON внутри строки JSON: так пишут ошибку чужого API в структурный лог.
    quoted += [json.dumps(q, ensure_ascii=False)[1:-1] for q in quoted[:2]]
    urls = [urllib.parse.quote(value, safe=safe) for safe in ("", "/", "!'()*", ";/?:@&=+$,#!'()*")]
    urls.append(urllib.parse.quote_plus(value))
    lower = [re.sub(r"%[0-9A-F]{2}", lambda m: m[0].lower(), u) for u in urls]
    return {value, repr(value)[1:-1], *quoted, *urls, *lower}


def encodable(text):
    """В JSON бывает половина суррогатной пары (\\ud800): в UTF-8 такой текст не записать."""
    return text.encode("utf-8", "replace").decode()


def patterns(values):
    """Что искать в тексте. Сначала длинное: пароль внутри адреса базы не должен разбить сам адрес."""
    found = set()
    for part in {encodable(part) for value in values for part in parts(value)}:
        if worth_hiding(part):
            found |= spellings(part)
    return sorted(found, key=lambda p: (-len(p), p))


def replace(text, secrets, label=LABEL):
    for secret in secrets:
        if secret in text:
            text = text.replace(secret, label)
    return text


def cut_tail(text, secrets):
    """Конец обрезанного текста, если это начало секрета: целиком его уже не узнать."""
    start = len(text)
    for secret in secrets:
        at = text.find(secret[:MIN_PART], max(0, len(text) - len(secret) + 1))
        while 0 <= at < start and at <= len(text) - MIN_PART:
            if secret.startswith(text[at:]):
                start = at
                break
            at = text.find(secret[:MIN_PART], at + 1)
    return text if start == len(text) else text[:start] + LABEL


def hide_in_json(value, secrets):
    if isinstance(value, dict):
        return {replace(k, secrets): hide_in_json(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [hide_in_json(v, secrets) for v in value]
    if isinstance(value, str):
        return replace(value, secrets)
    if isinstance(value, bool) or value is None:
        return value
    return LABEL if any(s in json.dumps(value) for s in secrets) else value


def parse_json(text):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def hide(text, secrets, cut=False):
    """Текст без секретов. cut — текст обрезан, и секрет мог попасть в него не целиком."""
    out = replace(text, secrets)
    if out != text and "{" in out:
        out = keep_json(text, out, secrets)
    return cut_tail(out, secrets) if cut else out


def keep_json(text, out, secrets):
    """Число, вложенный объект или текст сразу после \\ метка без кавычек превратила бы в обломки, и дашборд не разобрал
    бы строку на поля."""
    at = text.find("{")
    was = parse_json(text[at:])
    if was is None or parse_json(out[out.find("{"):]) is not None:
        return out
    head = replace(text[:at], secrets)
    quoted = replace(text[at:], secrets, f'"{LABEL}"')
    if parse_json(quoted) is not None:
        return head + quoted
    return head + encodable(json.dumps(hide_in_json(was, secrets), ensure_ascii=False, separators=(",", ":")))


class Mask:
    """Секреты одного приложения. Файлы перечитываются, как только изменились."""

    def __init__(self, app, extra=(), root=None):
        self.shared = os.path.join(root or APPS_ROOT, app, "shared")
        self.extra = [path for path in extra if path]
        self.containers = {}
        self.stamp = None
        self.secrets = []
        self.lock = threading.Lock()

    def files(self):
        try:
            names = sorted(n for n in os.listdir(self.shared) if n.endswith(".env"))
        except FileNotFoundError:
            names = []
        for path in [*(os.path.join(self.shared, n) for n in names), *self.extra]:
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue
            yield path, st.st_ino, st.st_mtime_ns, st.st_size

    def add_container(self, cid, env):
        """Переменные, с которыми контейнер запущен: файл могли поменять, а перезапустить приложение — ещё нет."""
        with self.lock:
            self.containers = dict([*self.containers.items(), (cid, list(container_values(env)))][-MAX_CONTAINERS:])
            self.stamp = None

    def read(self, stamp):
        values = {v for env in self.containers.values() for v in env}
        for path, *_ in stamp:
            with open(path, encoding="utf-8", errors="replace", newline="") as f:
                values.update(file_values(f.read()))
        return patterns(values)

    def current(self):
        """Секреты сейчас. OSError — значений не узнать: такой текст показывать нельзя."""
        with self.lock:
            for left in reversed(range(READ_TRIES)):
                stamp = tuple(self.files())
                if stamp == self.stamp:
                    break
                try:
                    self.secrets, self.stamp = self.read(stamp), stamp
                    break
                except FileNotFoundError:
                    # Публикация или удаление убрали файл, пока мы читали список: смотрим его заново.
                    if not left:
                        raise
            return self.secrets

    def __call__(self, text, cut=False):
        return hide(text, self.current(), cut)
