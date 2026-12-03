#!/usr/bin/env python3
"""Настройки Claude у проекта: инструкции, правила, команды, агенты, навыки, настройки и память Claude — файлы,
которые Claude Code читает и пишет сам. Дашборд показывает их и даёт править.

  aifiles.py relay ID ПРОЕКТ — агент сам подключается к дашборду по WebSocket, шлёт список файлов проекта
                               и его изменения, отдаёт файл на чтение, сохраняет, удаляет и ищет по ним
                               по просьбе вкладки

Открываются только файлы из перечня ниже: в папке проекта (и в каждом его репозитории, если проект из нескольких)
и в памяти Claude ~/.claude/projects/<папка>/memory. Ссылки не открываем ни на каком шаге пути: иначе через них
можно было бы прочитать или переписать чужой файл. Всё — от пользователя ai."""

import hashlib
import json
import os
import re
import select
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aiagent  # noqa: E402
import aiterm  # noqa: E402
from aichat import become_ai  # noqa: E402

MAX_FILE = 256 * 1024
MAX_FILES = 400
MAX_HITS = 200
HITS_PER_FILE = 20
MAX_QUERY = 200
TICK = 0.5
LIST_EVERY = 3.0
SEG = r"\w[\w.-]{0,99}"
MEMORY = ":memory/"
# Пути внутри проекта или репозитория. :memory/ — папка памяти Claude для этой папки, а не папка проекта.
ALLOWED = [re.compile(rf"^{p}$") for p in (
    r"CLAUDE\.md", r"CLAUDE\.local\.md", r"\.claude/CLAUDE\.md", r"\.claude/settings(\.local)?\.json",
    rf"\.claude/(rules|commands)/({SEG}/){{0,2}}{SEG}\.md", rf"\.claude/agents/{SEG}\.md", rf"\.claude/skills/{SEG}/SKILL\.md",
    rf":memory/{SEG}\.md",
)]
FIXED = ("CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", ".claude/settings.json", ".claude/settings.local.json")


def sanitize(path):
    """Имя папки сессий и памяти Claude: путь, где всё, кроме букв и цифр, заменено на «-»."""
    return re.sub(r"[^A-Za-z0-9]", "-", path)


def project_root(home, project):
    """Папка проекта: ~/projects или проект в нём. Репозиторий проекта открывается в составе проекта."""
    if project and "/" in project:
        raise RuntimeError("настройки Claude открываются у проекта целиком")
    return aiterm.project_dir(home, project)


def places(root, project):
    """Где лежат файлы Claude: сам проект и, если проект из нескольких репозиториев, каждый из них."""
    out = {"": root}
    if project and not aiagent.is_repo(root):
        for rel in aiagent.inner_repos(root):
            out[rel] = os.path.join(root, *rel.split("/"))
    return out


def memory_dir(home, place_path):
    return os.path.join(home, ".claude", "projects", sanitize(os.path.realpath(place_path)), "memory")


def split_id(file_id, where):
    """«api/CLAUDE.md» → репозиторий api и путь в нём; путь без репозитория — в самом проекте. Репозиторий может
    лежать глубже («Projects/api/CLAUDE.md») — берём самый длинный подходящий."""
    place = max((p for p in where if p and file_id.startswith(p + "/")), key=len, default="")
    return (place, file_id[len(place) + 1:]) if place else ("", file_id)


def no_links(base, path):
    """Ни один шаг от base до path не ссылка: ссылка увела бы чтение и запись за пределы папки."""
    rel = os.path.relpath(path, base)
    if rel.startswith(".."):
        return False
    cur = base
    for part in rel.split(os.sep):
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return False
    return True


def resolve(home, where, file_id):
    """Файл по id из вкладки — абсолютный путь, или RuntimeError, если такого в перечне нет."""
    if not isinstance(file_id, str) or len(file_id) > 400 or "\0" in file_id:
        raise RuntimeError("нет такого файла")
    place, rel = split_id(file_id, where)
    if not any(p.match(rel) for p in ALLOWED) or ".." in rel.split("/"):
        raise RuntimeError("этот файл здесь не открыть")
    if rel.startswith(MEMORY):
        claude_dir = os.path.join(home, ".claude")
        if os.path.islink(claude_dir):
            raise RuntimeError("папка ~/.claude — ссылка: память не открыть")
        base, path = claude_dir, os.path.join(memory_dir(home, where[place]), rel[len(MEMORY):])
    else:
        base, path = where[place], os.path.join(where[place], *rel.split("/"))
    if not no_links(base, path):
        raise RuntimeError("в пути к файлу есть ссылка: такой файл не открываем")
    return path


def walk(base, rel, depth):
    """Файлы .md в папке base/rel и вложенных до depth уровней, без ссылок."""
    out = []
    try:
        entries = sorted(os.scandir(os.path.join(base, rel)), key=lambda e: e.name)
    except OSError:
        return out
    for e in entries:
        if e.is_symlink() or e.name.startswith("."):
            continue
        sub = f"{rel}/{e.name}"
        if e.is_dir(follow_symlinks=False) and depth > 0:
            out += walk(base, sub, depth - 1)
        elif e.is_file(follow_symlinks=False) and e.name.endswith(".md"):
            out.append(sub)
    return out


def candidates(home, place_path):
    """Пути (как в id, без репозитория), которые есть в этой папке."""
    rels = [r for r in FIXED if os.path.isfile(os.path.join(place_path, r))]
    for kind in ("rules", "commands"):
        rels += walk(place_path, f".claude/{kind}", 2)
    rels += walk(place_path, ".claude/agents", 0)
    skills = os.path.join(place_path, ".claude", "skills")
    for name in aiagent.subdirs(skills):
        if os.path.isfile(os.path.join(skills, name, "SKILL.md")):
            rels.append(f".claude/skills/{name}/SKILL.md")
    mem = memory_dir(home, place_path)
    rels += [MEMORY + r.split("/", 1)[1] for r in walk(os.path.dirname(mem), "memory", 0)]
    return rels


def digest(data):
    return hashlib.sha256(data).hexdigest()


def listing(home, where):
    files = []
    for place, path in where.items():
        for rel in candidates(home, path):
            file_id = f"{place}/{rel}" if place else rel
            try:
                full = resolve(home, where, file_id)
                st = os.stat(full)
                if st.st_size > MAX_FILE:
                    files.append({"id": file_id, "size": st.st_size, "mtime": int(st.st_mtime), "sha": "", "big": True})
                    continue
                with open(full, "rb") as f:
                    files.append({"id": file_id, "size": st.st_size, "mtime": int(st.st_mtime), "sha": digest(f.read())})
            except (OSError, RuntimeError):
                continue
            if len(files) >= MAX_FILES:
                return files
    return files


def read(path):
    """(текст, sha); файла нет — (None, "")."""
    try:
        if os.path.getsize(path) > MAX_FILE:
            raise RuntimeError("файл больше 256 КБ: откройте его в терминале")
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
    except FileNotFoundError:
        return None, ""
    try:
        return data.decode("utf-8"), digest(data)
    except UnicodeDecodeError as e:
        raise RuntimeError("файл не в UTF-8: откройте его в терминале") from e


def current_sha(path):
    try:
        with open(path, "rb") as f:
            return digest(f.read())
    except FileNotFoundError:
        return ""


def write(path, text, expected):
    """Сохранить, только если файл не поменялся с тех пор, как его открыли (expected — его sha, "" — файла не было)."""
    data = text.encode("utf-8")
    if len(data) > MAX_FILE:
        raise RuntimeError("текст больше 256 КБ")
    if path.endswith(".json"):
        try:
            parsed = json.loads(text) if text.strip() else {}
        except ValueError as e:
            raise RuntimeError(f"это не JSON: {e}") from e
        if not isinstance(parsed, dict):
            raise RuntimeError("настройки Claude — объект JSON в фигурных скобках")
    if current_sha(path) != expected:
        raise Changed()
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    try:
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".airlok-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return digest(data)


def delete(path, expected):
    if current_sha(path) != expected:
        raise Changed()
    os.remove(path)
    # Навык — папка с SKILL.md: пустую убираем вместе с ним.
    if os.path.basename(path) == "SKILL.md":
        try:
            os.rmdir(os.path.dirname(path))
        except OSError:
            pass


def search(home, where, query):
    """Строки файлов Claude, где есть query, без учёта регистра: сначала память — её и ищут чаще всего."""
    q = " ".join(str(query).split())[:MAX_QUERY].lower()
    if len(q) < 2:
        return []
    files = sorted(listing(home, where), key=lambda f: MEMORY not in f["id"])
    hits = []
    for f in files:
        if f.get("big"):
            continue
        try:
            text, _ = read(resolve(home, where, f["id"]))
        except (OSError, RuntimeError):
            continue
        found = 0
        for n, line in enumerate((text or "").splitlines(), 1):
            if q in line.lower():
                hits.append({"id": f["id"], "line": n, "text": line.strip()[:300]})
                found += 1
                if found >= HITS_PER_FILE or len(hits) >= MAX_HITS:
                    break
        if len(hits) >= MAX_HITS:
            break
    return hits


class Changed(Exception):
    """Файл поменялся на сервере (обычно его переписал Claude), пока человек его правил."""


def handle(ws, home, where, frames):
    """Просьбы вкладки. False — вкладка закрылась."""
    for opcode, data in frames:
        if opcode == 8:
            return False
        try:
            msg = json.loads(data.decode("utf-8")) if data else None
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(msg, dict):
            continue
        if msg.get("t") == "search" and isinstance(msg.get("q"), str):
            put(ws, {"t": "found", "q": msg["q"], "hits": search(home, where, msg["q"])})
            continue
        file_id = msg.get("id")
        try:
            path = resolve(home, where, file_id)
            if msg.get("t") == "read":
                text, sha = read(path)
                put(ws, {"t": "file", "id": file_id, "text": text, "sha": sha})
            elif msg.get("t") == "write" and isinstance(msg.get("text"), str) and isinstance(msg.get("sha"), str):
                put(ws, {"t": "saved", "id": file_id, "sha": write(path, msg["text"], msg["sha"])})
            elif msg.get("t") == "delete" and isinstance(msg.get("sha"), str):
                delete(path, msg["sha"])
                put(ws, {"t": "deleted", "id": file_id})
        except Changed:
            # sha — какой файл сейчас на сервере: с ним вкладка может сохранить поверх, если человек так решит.
            put(ws, {"t": "error", "id": file_id, "code": "changed", "sha": current_sha(path),
                     "message": "файл поменялся на сервере, пока вы его правили — скорее всего, его переписал Claude"})
        except (OSError, RuntimeError) as e:
            put(ws, {"t": "error", "id": file_id, "message": str(e)})
    return True


def put(ws, msg):
    ws.send(json.dumps(msg, ensure_ascii=False).encode("utf-8"))


def pump(ws, home, project, where, deadline):
    root_label = f"~/{aiagent.WORKDIR}/{project}" if project else f"~/{aiagent.WORKDIR}"
    info = [{"place": p, "path": root_label + (f"/{p}" if p else "")} for p in where]
    last_list, next_list, last_sent = None, 0.0, time.monotonic()
    if not handle(ws, home, where, ws.frames()):
        return
    while time.monotonic() < deadline:
        now = time.monotonic()
        if now >= next_list:
            files = listing(home, where)
            if files != last_list:
                put(ws, {"t": "list", "places": info, "files": files})
                last_list, last_sent = files, now
            next_list = now + LIST_EVERY
        ready = select.select([ws], [], [], 0 if ws.tls_pending() else TICK)[0]
        if ready or ws.tls_pending():
            frames = ws.read()
            if frames is None or not handle(ws, home, where, frames):
                return
            # После сохранения или удаления список нужен сразу, а не через три секунды.
            next_list = 0.0
        if time.monotonic() - last_sent >= aiterm.KEEPALIVE:
            ws.send(b"")
            last_sent = time.monotonic()


def relay(home, terminal_id, project):
    if not aiterm.TERMINAL_ID.match(terminal_id):
        raise RuntimeError("неверный запрос")
    conf = aiagent.read_conf(aiterm.DASHBOARD_CONF)
    base, token = conf.get("AIRLOK_API_URL", "").rstrip("/"), conf.get("AIRLOK_AGENT_TOKEN", "")
    if not base or not token:
        raise RuntimeError("агент не подключён к дашборду")
    ws = aiterm.WebSocket(re.sub(r"^http", "ws", base) + f"/agent/v1/ai-terminals/{terminal_id}", {"Authorization": f"Bearer {token}"})
    try:
        become_ai(home)
        try:
            root = project_root(home, project)
        except RuntimeError as e:
            put(ws, {"error": f"Папки проекта нет на сервере: {e}"})
            return
        pump(ws, home, project, places(root, project), time.monotonic() + aiterm.MAX_LIFETIME)
    finally:
        ws.close()


def main(argv):
    home = aiagent.home_dir()
    if not home:
        print(json.dumps({"status": "failed", "message": "на сервере нет пользователя ai: сначала поставьте ИИ-агента"}, ensure_ascii=False))
        return 1
    if len(argv) != 4 or argv[1] != "relay":
        print(__doc__, file=sys.stderr)
        return 2
    try:
        relay(home, argv[2], argv[3])
    except (OSError, RuntimeError, ValueError, ConnectionError) as e:
        print(json.dumps({"status": "failed", "message": str(e)}, ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
