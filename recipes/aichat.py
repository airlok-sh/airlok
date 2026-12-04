#!/usr/bin/env python3
"""Чаты с Claude из дашборда: настоящий Claude Code в tmux пользователя ai, а дашборд показывает его переписку
как чат.

  aichat.py relay ID ЧАТ ПАПКА МОДЕЛЬ — открыть чат во вкладке: агент сам подключается к дашборду по WebSocket,
                                       шлёт переписку из журнала сессии Claude и что Claude спрашивает на экране,
                                       а сообщения из вкладки вставляет в Claude
  aichat.py delete ЧАТ               — закрыть Claude этого чата и стереть его переписку

Claude запускается с первым сообщением, а не при открытии: старый чат можно перечитать, не занимая память
сервера. Модель и усилие меняются командами /model и /effort прямо перед сообщением и только если их поменяли в
чате. Всё, что
касается файлов пользователя ai, делается от его имени: root только читает настройки агента и подключается."""

import base64
import glob
import json
import mimetypes
import os
import pwd
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aiagent  # noqa: E402
import aiterm  # noqa: E402

CHAT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MODEL = re.compile(r"^claude-[a-z0-9]+(-[a-z0-9]+){1,4}$")
EFFORTS = ("low", "medium", "high", "xhigh", "max")
# Усилие, с которым Claude запустился без --effort: его прежний выбор из настроек, а не рекомендованное.
# «Рекомендованное» из вкладки (пустое усилие) поэтому всё равно отправит /effort auto перед первым сообщением.
SAVED_EFFORT = "saved"
# Режим, который можно выбрать одному чату поверх режима сервера. «Авто» и «без подтверждений» Claude при первом
# запуске подтверждает отдельным экраном — их включают на весь сервер, где агент заранее снимает этот вопрос.
CHAT_MODES = ("default", "acceptEdits", "plan")
HISTORY = 400
BATCH = 100
MAX_TEXT = 20000
MAX_RESULT = 2000
MAX_DETAIL = 300
MAX_MESSAGE = 100_000
MAX_ANSWER = 2000
# Вложения из вкладки: в папке проекта, чтобы Claude читал их без лишних вопросов о доступе, и в скрытой папке со
# своим .gitignore, чтобы они не попали в коммиты.
UPLOADS = ".airlok-uploads"
MAX_UPLOAD = 20 << 20
MAX_CHAT_UPLOADS = 200 << 20
MAX_ATTACHMENTS = 10
UPLOAD_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
ATTACHMENTS = "[Вложения: {} — открой их инструментом Read]"
# Файлы, которые Claude упомянул в ответе (скриншот, отчёт), вкладка просит показать. Читаются от пользователя ai —
# то же, что владелец сервера и так видит в терминале сессии.
MAX_FETCH = 20 << 20
FETCH_CHUNK = 384 << 10
TICK = 0.5
SCREEN_EVERY = 1.0
READY_WAIT = 25
PASTE_WAIT = 0.5
KEYS = {**{str(i): str(i) for i in range(1, 10)}, "esc": "Escape", "enter": "Enter"}

# Вопрос Claude на экране — пункты «1. Да», «2. …», у выбранного стрелка ❯.
OPTION = re.compile(r"^(❯|›|>)?\s*(\d)\.\s+(\S.*?)\s*$")
RULE = re.compile(r"^[─━═╌┄-]{3,}$")
FRAME = "│┃╭╮╰╯ \t"
BUSY = re.compile(r"esc to interrupt", re.I)
# Строка хода, пока Claude работает: «· Beboppin'… (2s · ↓ 233 tokens · thinking)».
SPINNER = re.compile(r"^[·✢✳✶✻✽*]\s+\S.*…\s*\((.+)\)\s*$")
# Шаг Claude на экране: «● Bash(…)», «● Read 3 files (ctrl+o to expand)» — это не текст ответа.
TOOL_LINE = re.compile(r"^[A-Z][A-Za-z]+(\(|\s+\d+\s)|\(ctrl\+o")
MAX_PREVIEW = 4000
# Пункты вопроса Claude (AskUserQuestion): «Type something.» — поле для своего ответа, «Chat about this» — выйти
# из вопроса в разговор. Цифра в поле печатается, поэтому пункты выбираются стрелками.
TYPE_SOMETHING = "Type something."
CHAT_ABOUT = "Chat about this"
# Экран, который ждёт только Enter: первый запуск, новости версии. Не наш ли он — решает человек кнопкой.
PRESS_ENTER = re.compile(r"press enter to continue", re.I)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
COMMAND = re.compile(r"<command-name>\s*(/\S+)\s*</command-name>")
COMMAND_ARGS = re.compile(r"<command-args>(.*?)</command-args>", re.S)
STDOUT = re.compile(r"<local-command-(?:stdout|stderr)>(.*?)</local-command-(?:stdout|stderr)>", re.S)
INTERRUPTED = "[Request interrupted by user"
# Claude сам дописывает в разговор от имени человека, что фоновая команда или помощник закончили, — это его
# служебная строка, а не сообщение человека.
TASK_NOTICE = re.compile(r"^\s*<task-notification>(.*?)</task-notification>", re.S)
TASK_SUMMARY = re.compile(r"<summary>(.*?)</summary>", re.S)
TASK_STATUS = re.compile(r"<status>\s*(\w+)\s*</status>")
TASK_NAMED = re.compile(r'^(?:Background command|Agent|Task)\s+"(.+?)"', re.S)
TASK_DONE = {"completed": "завершилась", "failed": "завершилась с ошибкой", "killed": "остановлена"}
# Строка состояния Claude получает JSON с контекстом и лимитами подписки — команда чата сохраняет его сюда.
# Лимиты общие на вход Claude, и последние известные лежат отдельно: новый чат покажет их до первого ответа.
STATUS_DIR = os.path.join(".cache", "airlok-chats")
LIMITS_FILE = "limits.json"
LIMIT_WINDOWS = ("five_hour", "seven_day")
SGR = re.compile(r"\x1b\[([0-9;:]*)m")
# Пример, который Claude показывает в пустом поле нового разговора, — не подсказка по разговору.
EXAMPLE_HINT = re.compile(r'^Try ".*"$')
# Что показать у вызова инструмента: первое из этих полей.
DETAIL_FIELDS = ("file_path", "notebook_path", "path", "command", "pattern", "url", "query", "description", "prompt", "skill")


def session_name(chat):
    return "chat-" + chat.replace("-", "")[:8]


def transcript_path(home, chat):
    """Журнал сессии Claude: ~/.claude/projects/<папка>/<id>.jsonl. Папку Claude называет по рабочей, её не угадываем."""
    found = glob.glob(os.path.join(home, ".claude", "projects", "*", f"{chat}.jsonl"))
    return found[0] if found else None


def cut(text, n):
    return text if len(text) <= n else text[: n - 1] + "…"


def flat_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def tool_detail(name, data, cwd):
    if not isinstance(data, dict):
        return ""
    if name == "TodoWrite" and isinstance(data.get("todos"), list):
        return f"{len(data['todos'])} пунктов"
    for field in DETAIL_FIELDS:
        value = data.get(field)
        if isinstance(value, str) and value.strip():
            if cwd and value.startswith(cwd + "/"):
                value = value[len(cwd) + 1:]
            return cut(" ".join(value.split()) if field in ("prompt", "description") else value.strip(), MAX_DETAIL)
    return ""


def task_note(body):
    """Строка про фоновую задачу Claude: что за задача и чем кончилась."""
    summary = TASK_SUMMARY.search(body)
    summary = " ".join(summary.group(1).split()) if summary else ""
    named = TASK_NAMED.match(summary)
    status = TASK_STATUS.search(body)
    done = TASK_DONE.get(status.group(1).lower(), "") if status else ""
    if named:
        return cut(f"Фоновая задача «{named.group(1)}» {done or 'завершилась'}", MAX_DETAIL)
    return cut(f"Фоновая задача {done or 'завершилась'}" + (f": {summary}" if summary else ""), MAX_DETAIL)


def user_text_item(key, text, at):
    """Строка человека: обычное сообщение, команда вроде /model, её вывод или отметка, что Claude остановили."""
    command = COMMAND.search(text)
    if command:
        args = COMMAND_ARGS.search(text)
        args = args.group(1).strip() if args else ""
        if command.group(1) in ("/model", "/effort"):
            return {"k": command.group(1)[1:], "key": key, "text": cut(args, 80), "at": at} if args else None
        return {"k": "command", "key": key, "text": cut(f"{command.group(1)} {args}".strip(), MAX_DETAIL), "at": at}
    out = STDOUT.search(text)
    if out:
        note = ANSI.sub("", out.group(1)).strip()
        return {"k": "note", "key": key, "text": cut(note, MAX_DETAIL), "at": at} if note else None
    task = TASK_NOTICE.match(text)
    if task:
        return {"k": "note", "key": key, "text": task_note(task.group(1)), "at": at}
    if text.startswith(INTERRUPTED):
        return {"k": "note", "key": key, "text": "Остановлено", "at": at}
    if text.lstrip().startswith(("<local-command-caveat>", "<system-reminder>", "Caveat:")) or not text.strip():
        return None
    return {"k": "user", "key": key, "text": cut(text, MAX_TEXT), "at": at}


def items_of(entry, cwd=""):
    """Запись журнала Claude в пункты чата. Помощники Claude (sidechain) и служебные строки не показываем."""
    if not isinstance(entry, dict) or entry.get("type") not in ("user", "assistant") or entry.get("isSidechain") or entry.get("isMeta"):
        return []
    message = entry.get("message") if isinstance(entry.get("message"), dict) else {}
    content = message.get("content")
    blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content if isinstance(content, list) else []
    uid, at = str(entry.get("uuid", ""))[:64], str(entry.get("timestamp", ""))[:40]
    out = []
    for i, b in enumerate(blocks):
        if not isinstance(b, dict):
            continue
        key, kind = f"{uid}:{i}", b.get("type")
        if entry["type"] == "user":
            if kind == "text" and isinstance(b.get("text"), str):
                item = user_text_item(key, b["text"], at)
            elif kind == "image":
                item = {"k": "user", "key": key, "text": "[картинка]", "at": at}
            elif kind == "tool_result":
                item = {"k": "result", "key": key, "tool_id": str(b.get("tool_use_id", ""))[:64],
                        "text": cut(ANSI.sub("", flat_text(b.get("content"))), MAX_RESULT), "error": bool(b.get("is_error"))}
            else:
                item = None
        elif kind == "text" and isinstance(b.get("text"), str) and b["text"].strip():
            item = {"k": "text", "key": key, "text": cut(b["text"], MAX_TEXT), "model": str(message.get("model", ""))[:60], "at": at}
        elif kind == "tool_use":
            name = str(b.get("name", ""))[:64]
            item = {"k": "tool", "key": key, "tool_id": str(b.get("id", ""))[:64], "name": name,
                    "detail": tool_detail(name, b.get("input"), cwd), "at": at}
        else:
            item = None
        if item:
            out.append(item)
    return out


class Transcript:
    """Журнал сессии Claude, дочитываемый по мере записи. Файла нет, пока в чате не было ни одного сообщения."""

    def __init__(self, home, chat, cwd):
        self.home, self.chat, self.cwd = home, chat, cwd
        self.path, self.pos, self.rest = None, 0, b""

    def read(self):
        if not self.path:
            self.path = transcript_path(self.home, self.chat)
            if not self.path:
                return []
        items = []
        while True:
            try:
                with open(self.path, "rb") as f:
                    f.seek(self.pos)
                    data = f.read(1 << 20)
            except OSError:
                return items
            if not data:
                return items
            self.pos += len(data)
            lines = (self.rest + data).split(b"\n")
            self.rest = lines.pop()
            for line in lines:
                try:
                    items += items_of(json.loads(line), self.cwd)
                except ValueError:
                    continue


def clean_line(line):
    return line.strip(FRAME).rstrip()


def screen_state(text):
    """Что сейчас у Claude на экране: ask — вопрос с пунктами (и сами вопрос и пункты), busy — работает, idle — ждёт
    сообщения."""
    lines = [clean_line(x) for x in (text or "").splitlines()]
    while lines and not lines[-1]:
        lines.pop()
    tail = lines[-30:]
    found, gap, marked = [], 0, False
    for i in range(len(tail) - 1, -1, -1):
        m = OPTION.match(tail[i])
        if m:
            found.append((i, m.group(2), m.group(3)))
            marked = marked or bool(m.group(1))
            gap = 0
        elif found:
            gap += 1
            if gap > 2:
                break
    found.reverse()
    numbers = [n for _, n, _ in found]
    if marked and len(found) >= 2 and numbers == [str(i) for i in range(1, len(found) + 1)]:
        at = next(k for k, (i, _, _) in enumerate(found) if OPTION.match(tail[i]).group(1))
        question = []
        for line in reversed(tail[:found[0][0]]):
            if RULE.match(line) or len(question) >= 12 or (not line and question and not question[-1]):
                break
            question.append(line)
        text = "\n".join(reversed(question)).strip()
        options = []
        for k, (i, n, label) in enumerate(found):
            end = found[k + 1][0] if k + 1 < len(found) else i + 1
            hint = " ".join(x for x in tail[i + 1:end] if x and not RULE.match(x))
            options.append({"key": n, "label": cut(label, 200), **({"hint": cut(hint, 300)} if hint else {})})
        # Поле своего ответа — перед «Chat about this»; с набранным текстом его подпись — этот текст.
        if options[-1]["label"] == CHAT_ABOUT:
            options[-1]["kind"] = "chat"
            if len(options) >= 3:
                options[-2]["kind"] = "text"
        for o in options:
            if o["label"] == TYPE_SOMETHING:
                o["kind"] = "text"
        return {"state": "ask", "ask": {"text": cut(text, 2000), "options": options, "at": at}}
    enter = next((i for i in range(len(tail) - 1, -1, -1) if PRESS_ENTER.search(tail[i])), None)
    if enter is not None:
        text = "\n".join(tail[max(0, enter - 12):enter + 1]).strip()
        return {"state": "ask", "ask": {"text": cut(text, 2000), "options": [{"key": "enter", "label": "Продолжить"}]}}
    if BUSY.search("\n".join(tail)):
        return {"state": "busy", **live(lines)}
    return {"state": "idle"}


def live(lines):
    """Что Claude пишет прямо сейчас: последняя фраза ответа и строка хода. Claude 2.1.3xx дописывает текст ответа
    в журнал только вместе со следующим шагом, и чат иначе молчал бы, пока Claude пишет большой файл."""
    # Поле ввода внизу — между двумя линиями: всё, что ниже верхней из них, к ответу не относится.
    rules = [i for i, line in enumerate(lines) if RULE.match(line)]
    end = rules[-2] if len(rules) >= 2 else len(lines)
    start = max((i for i in range(end) if lines[i].startswith("❯ ")), default=-1) + 1
    status, text, block = "", "", None
    for line in lines[start:end]:
        spin = SPINNER.match(line)
        if spin:
            status, block = spin.group(1), None
        elif line.startswith(("● ", "⏺ ")):  # ⏺ — у прежних версий Claude
            first = line[2:]
            block = None if TOOL_LINE.search(first) else [first]
            if block:
                text = ""
        elif block is not None and not line.startswith("⎿"):
            # Отступы экран уже срезал (clean_line): продолжение фразы — всё до следующего шага или строки хода.
            block.append(line)
        else:
            block = None
        if block:
            text = "\n".join(block).strip()
    out = {}
    if text:
        out["text"] = cut(text, MAX_PREVIEW)
    if status:
        out["status"] = cut(status, 120)
    return {"live": out} if out else {}


def sgr_flags(params, dim, rev):
    """Бледность и инверсия после SGR-последовательности; аргументы цвета (38;5;N, 48;2;R;G;B) — не атрибуты."""
    codes = re.split("[;:]", params)
    i = 0
    while i < len(codes):
        c = codes[i]
        if c in ("", "0"):
            dim = rev = False
        elif c == "2":
            dim = True
        elif c == "22":
            dim = False
        elif c == "7":
            rev = True
        elif c == "27":
            rev = False
        elif c in ("38", "48", "58") and i + 1 < len(codes):
            i += 2 if codes[i + 1] == "5" else 4 if codes[i + 1] == "2" else 0
        i += 1
    return dim, rev


def ghost_text(line):
    """Бледный текст после «❯» в строке поля ввода (с SGR из capture-pane -e). Курсор Claude рисует инверсией —
    такой знак тоже часть подсказки. Хоть один обычный знак — это набранный текст, а не подсказка."""
    dim = rev = False
    chars, pos = [], 0
    for m in list(SGR.finditer(line)) + [None]:
        chunk = line[pos:m.start() if m else len(line)]
        chars += [(ch, dim, rev) for ch in ANSI.sub("", chunk)]
        if m is None:
            break
        dim, rev = sgr_flags(m.group(1), dim, rev)
        pos = m.end()
    text = "".join(ch for ch, _, _ in chars)
    start = text.find("❯")
    if start < 0:
        return ""
    body = chars[start + 1:]
    if body and body[0][0] in (" ", "\xa0"):
        body = body[1:]
    while body and body[-1][0].isspace():
        body.pop()
    if not body or not any(d for _, d, _ in body) or any(not (d or r) for ch, d, r in body if not ch.isspace()):
        return ""
    out = "".join(ch for ch, _, _ in body).replace("\xa0", " ").strip()
    return "" if EXAMPLE_HINT.match(out) else cut(out, MAX_ANSWER)


def suggestion(text):
    """Подсказка следующего сообщения, которую Claude вводит по Tab: бледный текст в пустом поле ввода."""
    raw = (text or "").splitlines()
    plain = [clean_line(ANSI.sub("", x)) for x in raw]
    rules = [i for i, line in enumerate(plain) if RULE.match(line)]
    # Поле ввода — между двумя последними линиями, как в live().
    if len(rules) < 2:
        return ""
    for i in range(rules[-2] + 1, rules[-1]):
        if plain[i].startswith("❯"):
            return ghost_text(raw[i])
    return ""


def status_path(home, chat):
    return os.path.join(home, STATUS_DIR, f"{chat}.json")


def status_settings(home, chat):
    """--settings чата: строка состояния сохраняет свой JSON в файл чата. Вывода нет — в терминале строка пустая."""
    path = shlex.quote(status_path(home, chat))
    return json.dumps({"statusLine": {"type": "command", "command": f'cat > {path}.$$ && mv -f {path}.$$ {path}'}})


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def context_of(data):
    """Контекст из строки состояния: сколько процентов окна занято и какого оно размера. До первого ответа
    Claude процента не знает — тогда ничего."""
    ctx = data.get("context_window")
    if not isinstance(ctx, dict) or not number(ctx.get("used_percentage")) or not number(ctx.get("context_window_size")):
        return None
    tokens = ctx.get("total_input_tokens")
    return {"used": round(float(ctx["used_percentage"]), 1), "size": int(ctx["context_window_size"]),
            **({"tokens": int(tokens)} if number(tokens) else {})}


def limits_of(data):
    """Лимиты подписки: окно за 5 часов и за неделю — процент и время сброса (unix, секунды). По ключу API
    их нет."""
    limits = data.get("rate_limits")
    if not isinstance(limits, dict):
        return None
    out = {}
    for key in LIMIT_WINDOWS:
        w = limits.get(key)
        if isinstance(w, dict) and number(w.get("used_percentage")):
            out[key] = {"used": round(float(w["used_percentage"]), 1),
                        **({"resets_at": int(w["resets_at"])} if number(w.get("resets_at")) else {})}
    return out or None


class Usage:
    """Контекст чата и лимиты подписки для вкладки. Файлы проверяем по времени изменения: строка состояния
    обновляется, пока Claude работает, а лимиты мог обновить и другой чат."""

    def __init__(self, home, chat):
        self.chat_path = status_path(home, chat)
        self.limits_path = os.path.join(home, STATUS_DIR, LIMITS_FILE)
        self.stamp, self.sent = None, None

    def read(self):
        """Кадр {"t": "usage", context?, limits?}, если что-то поменялось с прошлого раза, иначе None."""
        stamp = (mtime(self.chat_path), mtime(self.limits_path))
        if stamp == self.stamp:
            return None
        self.stamp = stamp
        data = read_json(self.chat_path)
        context, limits = context_of(data), limits_of(data)
        saved = read_json(self.limits_path)
        known = {k: saved[k] for k in LIMIT_WINDOWS if isinstance(saved.get(k), dict) and number(saved[k].get("used"))} or None
        if limits and limits != known:
            try:
                save_json(self.limits_path, limits)
            except OSError:
                pass  # не сохранились — этот чат всё равно покажет свои
        msg = {"t": "usage", **({"context": context} if context else {}), **({"limits": limits or known} if limits or known else {})}
        if msg == self.sent or len(msg) == 1:
            return None
        self.sent = msg
        return msg


def mtime(path):
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def save_json(path, data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".limits-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def tmux_out(*args, stdin=None):
    """tmux на сокете сессий; вывод или None — команда не удалась (например, сессии нет)."""
    p = subprocess.run(["tmux", "-L", aiagent.TERM_SOCKET, *args], input=stdin, capture_output=True, text=True, timeout=15, check=False)
    return p.stdout if p.returncode == 0 else None


def alive(name):
    return tmux_out("has-session", "-t", f"={name}") is not None


def screen(name):
    return tmux_out("capture-pane", "-p", "-J", "-t", f"={name}:")


def start(home, chat, project, model, mode, effort=""):
    """Claude этого чата в tmux: с первого раза — новая сессия с этим id, потом — продолжение её."""
    name = session_name(chat)
    path = aiterm.project_dir(home, project)
    if not os.access(os.path.join(home, ".local", "bin", "claude"), os.X_OK):
        raise RuntimeError("Claude Code на сервере не установлен")
    aiagent.skip_onboarding(home, path)
    aiagent.sync_cli_login(home)
    if len(aiagent.sessions(home)) >= aiagent.MAX_SESSIONS:
        raise RuntimeError("на сервере слишком много сессий: закройте ненужные")
    resume = "--resume" if transcript_path(home, chat) else "--session-id"
    # Без модели — та, что у Claude по умолчанию: так запускаются автоматизации, где модель не задана.
    cmd = f"claude {resume} {chat}" + (f" --model {shlex.quote(model)}" if model else "")
    effort = effort if effort in EFFORTS else ""
    if effort:
        cmd += f" --effort {effort}"
    if mode != "default":
        cmd += f" --permission-mode {shlex.quote(mode)}"
    os.makedirs(os.path.join(home, STATUS_DIR), mode=0o700, exist_ok=True)
    cmd += f" --settings {shlex.quote(status_settings(home, chat))}"
    # Без оболочки после выхода: иначе следующее сообщение из чата ушло бы в bash командой.
    if tmux_out("new-session", "-d", "-s", name, "-c", path, "-x", "160", "-y", "48", "bash", "-lc", f"exec {cmd}") is None:
        raise RuntimeError("Claude не запустился")
    for opt in (("@airlok_tool", "claude"), ("@airlok_project", project), ("@airlok_chat", chat), ("@airlok_model", model or ""), ("@airlok_mode", mode),
                ("@airlok_effort", effort or SAVED_EFFORT), ("@airlok_ultracode", "off"),
                ("status", "off"), ("history-limit", "20000")):
        tmux_out("set-option", "-t", f"={name}:", *opt)
    wait_ready(name)


def wait_ready(name, wait=READY_WAIT, step=0.7):
    """Ждём, пока Claude нарисует экран и он перестанет меняться, — до этого вставка потерялась бы."""
    last, end = None, time.monotonic() + wait
    while time.monotonic() < end:
        time.sleep(step)
        shot = screen(name)
        if shot is None:
            raise RuntimeError("Claude закрылся сразу после запуска: откройте чат в терминале, чтобы увидеть почему")
        if shot.strip() and (shot == last or screen_state(shot)["state"] == "ask"):
            return
        last = shot


def option(name, key):
    out = tmux_out("show-options", "-v", "-t", f"={name}:", key)
    return (out or "").strip()


def current_model(name):
    return option(name, "@airlok_model")


def type_line(name, text):
    tmux_out("send-keys", "-t", f"={name}:", "-l", text)
    time.sleep(0.3)
    tmux_out("send-keys", "-t", f"={name}:", "Enter")


def send(home, chat, project, model, mode, text, effort=None, ultracode=None, server_mode=None):
    """Сообщение в Claude: запустить, если не запущен, сменить модель, усилие и Ultracode, если их поменяли, и
    вставить текст. effort и ultracode None — вкладка их не прислала (старый дашборд, автоматизация): не трогаем.
    Режим на ходу не меняется: Claude перезапускается с --resume, переписка остаётся. Claude, запущенный до того, как
    агент стал помнить режим, работает в режиме сервера — server_mode."""
    name = session_name(chat)
    if alive(name) and mode != (option(name, "@airlok_mode") or server_mode or mode):
        if screen_state(screen(name) or "")["state"] != "idle":
            raise RuntimeError("Claude сейчас работает: режим сменится, когда он закончит, — отправьте сообщение чуть позже")
        restart(name)
    if not alive(name):
        start(home, chat, project, model, mode, effort or "")
    # Enter на вопросе Claude выбрал бы первый пункт — «Да» за человека.
    if screen_state(screen(name) or "")["state"] == "ask":
        raise RuntimeError("Claude ждёт ответа на вопрос: выберите вариант, потом отправьте сообщение")
    if MODEL.match(model) and model != current_model(name):
        type_line(name, f"/model {model}")
        tmux_out("set-option", "-t", f"={name}:", "@airlok_model", model)
        # Пока Claude выполняет команду, вставку он не принимает: ждём, пока экран успокоится.
        settle(name)
    if effort is not None and effort != option(name, "@airlok_effort"):
        # Пустое — вернуть усилие, какое у Claude по умолчанию.
        type_line(name, f"/effort {effort or 'auto'}")
        tmux_out("set-option", "-t", f"={name}:", "@airlok_effort", effort)
        settle(name)
    # Ultracode — Claude поручает каждую большую задачу нескольким агентам; включается тем же /effort.
    if ultracode is not None and ("on" if ultracode else "off") != option(name, "@airlok_ultracode"):
        type_line(name, f"/effort ultracode {'on' if ultracode else 'off'}")
        tmux_out("set-option", "-t", f"={name}:", "@airlok_ultracode", "on" if ultracode else "off")
        settle(name)
    paste(name, text)
    tmux_out("send-keys", "-t", f"={name}:", "Enter")


def restart(name, wait=5.0, step=0.2):
    """Закрыть Claude чата, чтобы запустить его снова с другими флагами."""
    tmux_out("kill-session", "-t", f"={name}")
    end = time.monotonic() + wait
    while alive(name) and time.monotonic() < end:
        time.sleep(step)
    if alive(name):
        raise RuntimeError("Claude не закрылся, режим не сменился")


def settle(name, wait=8.0, step=0.4):
    last, end = None, time.monotonic() + wait
    time.sleep(step)
    while time.monotonic() < end:
        shot = screen(name)
        if shot == last:
            return
        last = shot
        time.sleep(step)


def paste(name, text, tries=2):
    """Вставка, а не набор: многострочный текст Claude получает целиком, а не отправляет по первой строке.
    Вставку проверяем по экрану: занятый Claude её молча теряет, и Enter тогда ушёл бы в пустое поле."""
    buf = f"airlok-{name}"
    for attempt in range(tries):
        before = screen(name)
        if tmux_out("load-buffer", "-b", buf, "-", stdin=text) is None or tmux_out("paste-buffer", "-p", "-d", "-b", buf, "-t", f"={name}:") is None:
            raise RuntimeError("сообщение не дошло до Claude")
        time.sleep(PASTE_WAIT)
        if screen(name) != before:
            return
        if attempt + 1 < tries:
            time.sleep(1.0)
    raise RuntimeError("Claude не принял сообщение: отправьте ещё раз или откройте чат в терминале")


def press(chat, key, text=""):
    """Ответ на вопрос Claude: пункт, Enter или Esc. Пункт выбирается стрелками от того, где стоит курсор, и Enter:
    цифру перехватило бы поле своего ответа. В это поле — text: старый текст стирается, новый впечатывается. Без
    вопроса на экране клавиши ушли бы в поле ввода — их не шлём."""
    name = session_name(chat)
    if key not in KEYS or not alive(name):
        return
    target = f"={name}:"
    if key == "esc":
        tmux_out("send-keys", "-t", target, "Escape")
        return
    state = screen_state(screen(name) or "")
    if state["state"] != "ask":
        return
    ask = state["ask"]
    pick = next((i for i, o in enumerate(ask["options"]) if o["key"] == key), None)
    if key == "enter":
        tmux_out("send-keys", "-t", target, "Enter")
        return
    if pick is None:
        return
    option = ask["options"][pick]
    text = " ".join(text.split())[:MAX_ANSWER]
    if option.get("kind") == "text" and not text:
        return
    move = pick - ask["at"]
    if move:
        tmux_out("send-keys", "-t", target, *(["Down"] * move if move > 0 else ["Up"] * -move))
    if option.get("kind") == "text":
        tmux_out("send-keys", "-t", target, "C-u")
        tmux_out("send-keys", "-t", target, "-l", text)
    tmux_out("send-keys", "-t", target, "Enter")


def state_of(chat):
    name = session_name(chat)
    if not alive(name):
        return {"state": "stopped"}
    shot = screen(name)
    if shot is None:
        return {"state": "stopped"}
    state = screen_state(shot)
    if state["state"] == "idle":
        # Отдельный снимок с цветами: бледную подсказку от набранного текста отличает только оформление.
        hint = suggestion(tmux_out("capture-pane", "-p", "-e", "-J", "-t", f"={name}:"))
        if hint:
            state["suggest"] = hint
    return {**state, "model": current_model(name)}


def safe_name(name):
    """Имя вложения для файла на сервере: без папок, управляющих знаков и «;» — им разделены пути в сообщении."""
    base = re.sub(r"[^\w .()\-]", "_", str(name).replace("\\", "/").rsplit("/", 1)[-1]).strip(" .")
    return base[:100] or "file"


class Uploads:
    """Вложения, которые вкладка присылает кусками по WebSocket: файл собирается во временном и появляется под
    своим именем, только когда пришёл целиком."""

    def __init__(self, home, chat, project):
        self.home, self.chat, self.project = home, chat, project
        self.parts = {}

    def folder(self):
        base = os.path.join(aiterm.project_dir(self.home, self.project), UPLOADS)
        path = os.path.join(base, self.chat)
        if os.path.islink(base) or os.path.islink(path):
            raise RuntimeError("папка вложений — ссылка: файлы туда не кладём")
        os.makedirs(path, exist_ok=True)
        ignore = os.path.join(base, ".gitignore")
        if not os.path.exists(ignore):
            with open(ignore, "w", encoding="utf-8") as f:
                f.write("# Вложения из чатов Airlok — не для git\n*\n")
        return path

    def chunk(self, msg):
        """Кусок файла; на последнем — {"t": "uploaded", …}, до него — None."""
        uid, seq, data = msg.get("id"), msg.get("seq"), msg.get("data")
        if not isinstance(uid, str) or not UPLOAD_ID.match(uid) or not isinstance(seq, int) or not isinstance(data, str):
            raise RuntimeError("непонятный кусок файла")
        if seq == 0:
            self.abort(uid)
            size = msg.get("size")
            if not isinstance(size, int) or size < 0 or size > MAX_UPLOAD:
                raise RuntimeError(f"файл больше {MAX_UPLOAD >> 20} МБ")
            folder = self.folder()
            used = sum(e.stat().st_size for e in os.scandir(folder) if e.is_file(follow_symlinks=False))
            if used + size > MAX_CHAT_UPLOADS:
                raise RuntimeError(f"во вложениях этого чата больше {MAX_CHAT_UPLOADS >> 20} МБ: удалите чат или начните новый")
            fd, tmp = tempfile.mkstemp(dir=folder, prefix=".part-")
            self.parts[uid] = {"f": os.fdopen(fd, "wb"), "tmp": tmp, "size": size, "got": 0, "seq": 0, "folder": folder,
                               "name": safe_name(msg.get("name") or "file")}
        else:
            part = self.parts.get(uid)
            if not part or seq != part["seq"] + 1:
                self.abort(uid)
                raise RuntimeError("куски файла пришли не по порядку: прикрепите его ещё раз")
            part["seq"] = seq
        part = self.parts[uid]
        try:
            raw = base64.b64decode(data, validate=True)
        except ValueError as e:
            self.abort(uid)
            raise RuntimeError("файл пришёл испорченным: прикрепите его ещё раз") from e
        part["got"] += len(raw)
        if part["got"] > part["size"]:
            self.abort(uid)
            raise RuntimeError("файл больше, чем заявлено")
        part["f"].write(raw)
        if not msg.get("last"):
            return None
        part["f"].close()
        if part["got"] != part["size"]:
            self.abort(uid)
            raise RuntimeError("файл пришёл не целиком: прикрепите его ещё раз")
        stem, ext = os.path.splitext(part["name"])
        final, n = os.path.join(part["folder"], part["name"]), 2
        while os.path.exists(final):
            final, n = os.path.join(part["folder"], f"{stem}-{n}{ext}"), n + 1
        os.replace(part["tmp"], final)
        os.chmod(final, 0o644)
        del self.parts[uid]
        return {"t": "uploaded", "id": uid, "path": final, "name": os.path.basename(final)}

    def abort(self, uid):
        part = self.parts.pop(uid, None)
        if part:
            part["f"].close()
            if os.path.exists(part["tmp"]):
                os.remove(part["tmp"])

    def close(self):
        for uid in list(self.parts):
            self.abort(uid)

    def attached(self, paths):
        """Пути вложений из сообщения — только файлы из папки вложений этого чата."""
        if not isinstance(paths, list) or len(paths) > MAX_ATTACHMENTS:
            raise RuntimeError(f"к сообщению — не больше {MAX_ATTACHMENTS} файлов")
        folder = os.path.realpath(self.folder())
        out = []
        for p in paths:
            real = os.path.realpath(p) if isinstance(p, str) else ""
            if os.path.dirname(real) != folder or not os.path.isfile(real):
                raise RuntimeError("вложение не найдено на сервере: прикрепите его ещё раз")
            out.append(real)
        return out


def fetch(ws, cwd, msg):
    """Файл с сервера во вкладку кусками: {"t": "fetched", id, seq, data, last, name, mime, size}."""
    fid, path = msg.get("id"), msg.get("path")
    if not isinstance(fid, str) or not UPLOAD_ID.match(fid) or not isinstance(path, str) or not path or len(path) > 1000 or "\0" in path:
        raise RuntimeError("непонятный путь к файлу")
    full = os.path.expanduser(path)
    full = os.path.realpath(full if os.path.isabs(full) else os.path.join(cwd, full))
    if not os.path.isfile(full):
        raise RuntimeError("такого файла на сервере нет — возможно, его уже удалили")
    size = os.path.getsize(full)
    if size > MAX_FETCH:
        raise RuntimeError(f"файл больше {MAX_FETCH >> 20} МБ — скачайте его в терминале")
    head = {"t": "fetched", "id": fid, "name": os.path.basename(full), "size": size,
            "mime": mimetypes.guess_type(full)[0] or "application/octet-stream"}
    with open(full, "rb") as f:
        chunk, seq = f.read(FETCH_CHUNK), 0
        while True:
            after = f.read(FETCH_CHUNK)
            put(ws, {**head, "seq": seq, "data": base64.b64encode(chunk).decode(), "last": not after})
            if not after:
                return
            chunk, seq = after, seq + 1


def with_attachments(text, paths):
    return f"{text}\n\n{ATTACHMENTS.format('; '.join(paths))}" if paths else text


def handle(ws, home, chat, project, model, mode, frames, uploads=None):
    """Сообщения из вкладки. False — вкладка закрылась."""
    for opcode, data in frames:
        if opcode == 8:
            return False
        try:
            msg = json.loads(data.decode("utf-8")) if data else None
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(msg, dict):
            continue
        if msg.get("t") == "fetch":
            try:
                fetch(ws, aiterm.project_dir(home, project), msg)
            except (OSError, RuntimeError) as e:
                put(ws, {"t": "error", "fetch": str(msg.get("id"))[:64], "message": str(e)})
            continue
        if msg.get("t") == "upload" and uploads:
            try:
                done = uploads.chunk(msg)
                if done:
                    put(ws, done)
            except (OSError, RuntimeError) as e:
                put(ws, {"t": "error", "upload": str(msg.get("id"))[:64], "message": str(e)})
            continue
        try:
            if msg.get("t") == "send" and isinstance(msg.get("text"), str) and msg["text"].strip():
                chosen = msg.get("model") if isinstance(msg.get("model"), str) and MODEL.match(msg["model"]) else model
                effort = msg.get("effort") if msg.get("effort") in EFFORTS + ("",) else None
                ultracode = msg["ultracode"] if isinstance(msg.get("ultracode"), bool) else None
                files = uploads.attached(msg["files"]) if uploads and msg.get("files") else []
                # Режим чата поверх режима сервера; пустой или незнакомый — как на сервере.
                chat_mode = msg["mode"] if msg.get("mode") in CHAT_MODES else mode
                send(home, chat, project, chosen, chat_mode, with_attachments(msg["text"][:MAX_MESSAGE], files), effort, ultracode, mode)
            elif msg.get("t") == "key" and isinstance(msg.get("key"), str):
                press(chat, msg["key"], msg["text"] if isinstance(msg.get("text"), str) else "")
        except (OSError, RuntimeError, subprocess.SubprocessError) as e:
            put(ws, {"t": "error", "message": str(e)})
    return True


def put(ws, msg):
    ws.send(json.dumps(msg, ensure_ascii=False).encode("utf-8"))


def put_items(ws, items, reset=False):
    for i in range(0, max(len(items), 1 if reset else 0), BATCH):
        put(ws, {"t": "items", "reset": reset and i == 0, "items": items[i:i + BATCH]})


def pump(ws, home, chat, project, model, mode, deadline):
    cwd = os.path.join(home, aiagent.WORKDIR, *project.split("/")) if project else os.path.join(home, aiagent.WORKDIR)
    log = Transcript(home, chat, cwd)
    put_items(ws, log.read()[-HISTORY:], reset=True)
    last_state, next_screen, last_sent = None, 0.0, time.monotonic()
    uploads, usage = Uploads(home, chat, project), Usage(home, chat)
    try:
        if not handle(ws, home, chat, project, model, mode, ws.frames(), uploads):
            return
        while time.monotonic() < deadline:
            ready = select.select([ws], [], [], 0 if ws.tls_pending() else TICK)[0]
            if ready or ws.tls_pending():
                frames = ws.read()
                if frames is None or not handle(ws, home, chat, project, model, mode, frames, uploads):
                    return
            new = log.read()
            if new:
                put_items(ws, new)
                last_sent = time.monotonic()
            now = time.monotonic()
            if now >= next_screen:
                state = state_of(chat)
                if state != last_state:
                    put(ws, {"t": "state", **state})
                    last_state, last_sent = state, now
                spent = usage.read()
                if spent:
                    put(ws, spent)
                    last_sent = now
                next_screen = now + SCREEN_EVERY
            if time.monotonic() - last_sent >= aiterm.KEEPALIVE:
                ws.send(b"")
                last_sent = time.monotonic()
    finally:
        # Вкладку закрыли посреди загрузки — недокачанные куски не оставляем.
        uploads.close()


def become_ai(home):
    """Дальше — от пользователя ai: его файлы и tmux читаются его правами, и ссылка в его папке не откроет root'у
    чужой файл."""
    if os.geteuid() != 0:
        return
    pw = pwd.getpwnam(aiagent.USER)
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ.clear()
    os.environ.update(aiterm.env_for(home))
    os.chdir(home)


def relay(home, terminal_id, chat, project, model):
    if not aiterm.TERMINAL_ID.match(terminal_id) or not CHAT.match(chat) or not MODEL.match(model):
        raise RuntimeError("неверный чат")
    mode = aiagent.conf_mode(aiagent.read_conf())
    conf = aiagent.read_conf(aiterm.DASHBOARD_CONF)
    base, token = conf.get("AIRLOK_API_URL", "").rstrip("/"), conf.get("AIRLOK_AGENT_TOKEN", "")
    if not base or not token:
        raise RuntimeError("агент не подключён к дашборду")
    ws = aiterm.WebSocket(re.sub(r"^http", "ws", base) + f"/agent/v1/ai-terminals/{terminal_id}", {"Authorization": f"Bearer {token}"})
    try:
        become_ai(home)
        # Причину отказа вкладка показывает словами: агент к этому времени уже на связи с ней.
        try:
            aiterm.project_dir(home, project)
        except RuntimeError as e:
            put(ws, {"error": f"Папки чата нет на сервере: {e}"})
            return
        pump(ws, home, chat, project, model, mode, time.monotonic() + aiterm.MAX_LIFETIME)
    finally:
        ws.close()


def delete(home, chat):
    if not CHAT.match(chat):
        raise RuntimeError("нет такого чата")
    become_ai(home)
    name = session_name(chat)
    if alive(name):
        tmux_out("kill-session", "-t", f"={name}")
    for path in glob.glob(os.path.join(home, ".claude", "projects", "*", f"{chat}.jsonl")) + glob.glob(status_path(home, chat)):
        os.remove(path)
    for path in glob.glob(os.path.join(home, ".claude", "projects", "*", chat)):
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
    # Вложения чата — в папке проекта, в котором он был: проект бывает и в глубине ~/projects.
    for depth in range(aiagent.REPO_DEPTH + 2):
        for path in glob.glob(os.path.join(home, aiagent.WORKDIR, *["*"] * depth, UPLOADS, chat)):
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
    return name


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    home = aiagent.home_dir()
    if not home:
        print(json.dumps({"status": "failed", "message": "на сервере нет пользователя ai: сначала поставьте ИИ-агента"}, ensure_ascii=False))
        return 1
    try:
        if cmd == "relay" and len(argv) == 6:
            relay(home, argv[2], argv[3], argv[4], argv[5])
        elif cmd == "delete" and len(argv) == 3:
            name = delete(home, argv[2])
            print(json.dumps({"status": "success", "message": "чат удалён", "name": name}, ensure_ascii=False))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (OSError, RuntimeError, ValueError, ConnectionError, subprocess.SubprocessError) as e:
        print(json.dumps({"status": "failed", "message": str(e)}, ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
