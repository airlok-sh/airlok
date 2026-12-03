#!/usr/bin/env python3
"""Автоматизации ИИ-агента: что-то делать по расписанию на сервере — скрипт или задание для Claude.

Каждая автоматизация — папка ~/automations/<имя> пользователя ai с automation.json. Её создаёт сам Claude, когда
человек просит об этом в чате; формат — в ~/automations/README.md, его пишет агент. Запуски — в runs/ той же папки.

  от root (агент):
  aiauto.py tick                — раз в минуту: запустить автоматизации, чьё время пришло
  aiauto.py start ИМЯ           — запустить сейчас (кнопка в дашборде)
  aiauto.py stop ИМЯ            — остановить идущий запуск
  aiauto.py enable|disable ИМЯ  — включить или выключить расписание
  aiauto.py delete ИМЯ          — остановить и удалить автоматизацию с её запусками
  aiauto.py relay ID ИМЯ ЗАПУСК — показать вывод запуска во вкладке: агент подключается к дашборду сам
  от ai:
  aiauto.py list                — автоматизации и последние запуски для отметки агента
  aiauto.py due | check ИМЯ | run ИМЯ ЗАПУСК РЕЖИМ | set-enabled ИМЯ 0|1 | mark-stopped ИМЯ | remove ИМЯ

Каждый запуск — отдельная служба systemd airlok-auto-<имя> от пользователя ai: она переживает отметку агента, а
вторая копия той же автоматизации не стартует, пока идёт первая. Файлы пользователя ai читаются только от его имени."""

import datetime
import glob
import json
import os
import pwd
import re
import select
import shutil
import signal
import subprocess
import sys
import time
import uuid
import zoneinfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aiagent  # noqa: E402
import aichat  # noqa: E402
import aiterm  # noqa: E402

DIR = "automations"
SPEC = "automation.json"
STATE = ".state.json"
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
RUN_ID = re.compile(r"^\d{8}T\d{6}Z$")
MAX_AUTOMATIONS = 30
MAX_RUNS_KEPT = 30
RUNS_REPORTED = 8
MAX_LOG = 1 << 20
DEFAULT_TIMEOUT = {"script": 30, "claude": 60}
CATCH_UP = 10
SELF = os.path.abspath(__file__)

README = """# Автоматизации

Этот файл пишет Airlok и обновляет сам — правки в нём пропадут. Здесь описано, как устроены автоматизации на
этом сервере. Человек видит их в кабинете Airlok: «ИИ на сервере» → «Автоматизации» — расписание, запуски, вывод.

Автоматизация — папка `~/automations/<имя>` (латиница, цифры, дефис, до 48 знаков) с файлом `automation.json`:

```json
{{
  "title": "Сводка ошибок сайта",
  "description": "Каждое утро смотрит логи и пишет, что сломалось",
  "schedule": "0 9 * * *",
  "timezone": "Europe/Moscow",
  "project": "shop",
  "run": "./check.sh",
  "timeout_minutes": 30,
  "enabled": true
}}
```

- `schedule` — cron из пяти полей: минута, час, день месяца, месяц, день недели (0 или 7 — воскресенье);
  можно `*/15`, `1-5`, `1,15`, а также `@hourly`, `@daily`, `@weekly`, `@monthly`. Без `schedule` автоматизация
  запускается только кнопкой «Запустить сейчас».
- `timezone` — пояс расписания (`Europe/Moscow`, `Asia/Yerevan`). Без него — UTC. Спроси человека, если не ясно.
- `project` — папка в `~/projects`, в ней идёт запуск. Без него — сама папка автоматизации.
- Что делать — ровно одно из двух:
  - `run` — команда bash. Скрипты клади в папку автоматизации и вызывай от неё: `$AUTOMATION_DIR/check.sh`.
    Подходит для всего, что можно сделать кодом: запуск без ИИ быстрый и не тратит лимиты подписки.
  - `prompt` — задание для Claude: в назначенное время запускается Claude в папке проекта и получает этот
    текст. Для задач, где нужно подумать: разобрать ошибки, написать сводку, поправить код. Можно `model`
    (`claude-sonnet-5-5`, `claude-opus-5-5`, `claude-haiku-5-5`), без неё — модель Claude по умолчанию.
- `timeout_minutes` — сколько ждать (по умолчанию 30 для `run`, 60 для `prompt`, не больше 720).
- `enabled: false` — расписание выключено, кнопкой запустить можно.

Проверить `automation.json` после правки: `python3 {aiauto} check <имя>` — ответит, что не так, или вид
и время ожидания, если всё верно. Запустить, как по расписанию, человек может кнопкой «Запустить сейчас».

Перед тем как ставить расписание, запусти скрипт сам и проверь, что он работает. Скрипт пишет в вывод коротко
и по делу: последняя строка вывода видна в списке запусков. Секреты — в `.env` папки автоматизации, не в
`automation.json`. Запуски и их вывод — в `runs/`, их не трогай.
"""


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cut(text, n):
    text = text or ""
    return text if len(text) <= n else text[: n - 1] + "…"


# Расписание

ALIASES = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@weekly": "0 0 * * 0",
           "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}
BOUNDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


def parse_field(text, lo, hi):
    values = set()
    for part in text.split(","):
        step = 1
        if "/" in part:
            part, raw = part.split("/", 1)
            step = int(raw)
            if step < 1:
                raise ValueError("шаг меньше 1")
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
        else:
            a = b = int(part)
            if step > 1:
                b = hi
        if not lo <= a <= b <= hi:
            raise ValueError(f"{part}: вне {lo}–{hi}")
        values.update(range(a, b + 1, step))
    return values


def parse_cron(expr):
    """Расписание в виде (минуты, часы, дни, месяцы, дни недели, ограничен ли день, ограничен ли день недели)."""
    expr = ALIASES.get(expr.strip(), expr.strip())
    fields = expr.split()
    if len(fields) != 5:
        raise ValueError("в расписании должно быть пять полей: минута, час, день, месяц, день недели")
    try:
        sets = [parse_field(f, lo, hi) for f, (lo, hi) in zip(fields, BOUNDS)]
    except ValueError as e:
        raise ValueError(f"расписание «{expr}» не разобрать: {e}") from None
    dow = {0 if d == 7 else d for d in sets[4]}
    return sets[0], sets[1], sets[2], sets[3], dow, fields[2] != "*", fields[4] != "*"


def day_matches(cron, d):
    _, _, days, months, dows, dom_set, dow_set = cron
    if d.month not in months:
        return False
    dom_ok, dow_ok = d.day in days, (d.weekday() + 1) % 7 in dows
    # Как в cron: если заданы и день месяца, и день недели, хватает одного из них.
    if dom_set and dow_set:
        return dom_ok or dow_ok
    return dom_ok and dow_ok


def matches(cron, local):
    return local.minute in cron[0] and local.hour in cron[1] and day_matches(cron, local)


def next_run(cron, after, tz):
    """Следующая минута расписания после after (aware); None — в ближайшие 400 дней её нет."""
    local = after.astimezone(tz).replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    day = local.date()
    for _ in range(400):
        if day_matches(cron, day):
            for h in sorted(cron[1]):
                for m in sorted(cron[0]):
                    cand = datetime.datetime(day.year, day.month, day.day, h, m, tzinfo=tz)
                    if cand >= local:
                        return cand
        day += datetime.timedelta(days=1)
    return None


# Описание автоматизации

def root_dir(home):
    return os.path.join(home, DIR)


def load_spec(home, name):
    """automation.json как есть и ошибка словами (пусто — всё в порядке)."""
    path = os.path.join(root_dir(home), name, SPEC)
    if os.path.islink(path):
        return {}, "automation.json — ссылка, а не файл"
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        return {}, "нет файла automation.json"
    except (OSError, ValueError) as e:
        return {}, f"automation.json не читается: {e}"
    if not isinstance(raw, dict):
        return {}, "automation.json — не объект JSON"
    return raw, ""


def validate(home, name, raw):
    """Проверенная автоматизация: dict с полями для запуска; ValueError — что в описании не так."""
    def text(key, limit, default=""):
        v = raw.get(key, default)
        if not isinstance(v, str) or len(v) > limit:
            raise ValueError(f"{key} — строка до {limit} знаков")
        return v.strip()

    run, prompt = text("run", 4000), text("prompt", 20000)
    if bool(run) == bool(prompt):
        raise ValueError("нужно ровно одно из двух: run (команда) или prompt (задание для Claude)")
    kind = "script" if run else "claude"
    schedule = text("schedule", 100)
    cron = parse_cron(schedule) if schedule else None
    tz_name = text("timezone", 64, "UTC") or "UTC"
    try:
        tz = zoneinfo.ZoneInfo(tz_name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"неизвестный часовой пояс {tz_name}") from None
    project = text("project", 130)
    if project:
        aiterm.project_dir(home, project)
    model = text("model", 40)
    if model and not aichat.MODEL.match(model):
        raise ValueError("model — id модели Claude, например claude-sonnet-5-5")
    timeout = raw.get("timeout_minutes", DEFAULT_TIMEOUT[kind])
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 720:
        raise ValueError("timeout_minutes — целое от 1 до 720")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("enabled — true или false")
    return {"name": name, "title": text("title", 100) or name, "description": text("description", 500), "kind": kind,
            "run": run, "prompt": prompt, "schedule": schedule, "cron": cron, "timezone": tz_name, "tz": tz,
            "project": project, "model": model, "timeout": timeout, "enabled": enabled}


def names(home):
    try:
        entries = sorted(os.listdir(root_dir(home)))
    except OSError:
        return []
    return [n for n in entries if NAME.match(n) and os.path.isdir(os.path.join(root_dir(home), n))
            and not os.path.islink(os.path.join(root_dir(home), n))][:MAX_AUTOMATIONS]


def ensure_dir(home):
    """Папка автоматизаций и README к ней: Claude читает его, когда человек просит что-то делать по расписанию."""
    path = root_dir(home)
    os.makedirs(path, mode=0o755, exist_ok=True)
    readme = os.path.join(path, "README.md")
    text = README.format(aiauto=SELF)
    try:
        with open(readme, encoding="utf-8") as f:
            if f.read() == text:
                return
    except OSError:
        pass
    tmp = readme + ".airlok-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, readme)


# Запуски

def runs_dir(home, name):
    return os.path.join(root_dir(home), name, "runs")


def read_run(home, name, run_id):
    try:
        with open(os.path.join(runs_dir(home, name), f"{run_id}.json"), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def write_run(home, name, data):
    path = os.path.join(runs_dir(home, name), f"{data['id']}.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def run_ids(home, name):
    return sorted((os.path.basename(p)[:-5] for p in glob.glob(os.path.join(runs_dir(home, name), "*.json"))
                   if RUN_ID.match(os.path.basename(p)[:-5])), reverse=True)


def pid_alive(pid):
    try:
        os.kill(int(pid), 0)
    except (OSError, ValueError, TypeError):
        return False
    return True


def run_view(data):
    """Запуск для дашборда: без лишнего и с понятным итогом, если процесс пропал на полуслове."""
    status = data.get("status", "")
    if status in ("running", "waiting") and not pid_alive(data.get("pid")):
        status = "lost"
    out = {"id": data.get("id", ""), "status": status, "trigger": data.get("trigger", ""),
           "started_at": data.get("started_at", ""), "finished_at": data.get("finished_at", ""),
           "code": data.get("code"), "summary": cut(data.get("summary", ""), 200), "chat": data.get("chat", "")}
    return {k: v for k, v in out.items() if v not in ("", None)}


def prune(home, name):
    for run_id in run_ids(home, name)[MAX_RUNS_KEPT:]:
        for ext in (".json", ".log"):
            try:
                os.remove(os.path.join(runs_dir(home, name), run_id + ext))
            except OSError:
                pass


def run_script(home, auto, data, log_path):
    cwd = aiterm.project_dir(home, auto["project"]) if auto["project"] else os.path.join(root_dir(home), auto["name"])
    env = {**aiterm.env_for(home), "AUTOMATION": auto["name"], "AUTOMATION_DIR": os.path.join(root_dir(home), auto["name"])}
    deadline = time.monotonic() + auto["timeout"] * 60
    written, last_line = 0, ""
    with open(log_path, "wb") as log:
        p = subprocess.Popen(["bash", "-lc", auto["run"]], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        timed_out = False
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                os.killpg(p.pid, signal.SIGKILL)
                break
            if not select.select([p.stdout], [], [], min(left, 1.0))[0]:
                if p.poll() is not None:
                    break
                continue
            chunk = os.read(p.stdout.fileno(), 65536)
            if not chunk:
                break
            if written < MAX_LOG:
                log.write(chunk[: MAX_LOG - written])
                log.flush()
                written += len(chunk)
            lines = [x for x in chunk.decode("utf-8", "replace").splitlines() if x.strip()]
            if lines:
                last_line = lines[-1].strip()
        if written > MAX_LOG:
            log.write(f"\n… вывод длиннее {MAX_LOG >> 20} МБ, дальше не сохранён\n".encode())
        code = p.wait()
    data["code"] = code
    data["summary"] = cut(aichat.ANSI.sub("", last_line), 200)
    if timed_out:
        data["status"], data["summary"] = "timeout", f"не уложился в {auto['timeout']} мин"
    else:
        data["status"] = "success" if code == 0 else "failed"


def run_claude(home, auto, data, mode):
    chat = str(uuid.uuid4())
    data["chat"] = chat
    write_run(home, auto["name"], data)
    header = (f"[Автоматизация «{auto['title']}» ({auto['name']}), запуск {data['id']}. Человек сейчас не смотрит: "
              "не задавай вопросов, сделай что можно и в конце коротко напиши итог.]\n\n")
    deadline = time.monotonic() + auto["timeout"] * 60
    name = aichat.session_name(chat)
    cwd = os.path.join(home, aiagent.WORKDIR, *auto["project"].split("/")) if auto["project"] else os.path.join(home, aiagent.WORKDIR)
    log = aichat.Transcript(home, chat, cwd)
    texts = []
    try:
        aichat.start(home, chat, auto["project"], auto["model"], mode)
        aichat.send(home, chat, auto["project"], auto["model"], mode, header + auto["prompt"])
        busy_seen, idle_streak, waiting = False, 0, False
        while time.monotonic() < deadline:
            time.sleep(3)
            state = aichat.state_of(chat)["state"]
            if state == "stopped":
                data["status"], data["summary"] = "failed", "Claude закрылся посреди работы"
                return
            if state == "ask" and not waiting:
                waiting = True
                data["status"] = "waiting"
                write_run(home, auto["name"], data)
            busy_seen = busy_seen or state == "busy"
            idle_streak = idle_streak + 1 if state == "idle" else 0
            texts += [i["text"] for i in log.read() if i["k"] == "text"]
            if state != "ask" and waiting:
                waiting = False
                data["status"] = "running"
                write_run(home, auto["name"], data)
            # Ответил быстрее, чем мы заглянули на экран, — «работает» можно и не застать: смотрим и на журнал.
            if (busy_seen or texts) and idle_streak >= 2:
                data["status"] = "success"
                break
        else:
            data["status"] = "timeout"
            data["summary"] = f"не уложился в {auto['timeout']} мин" + (": ждал ответа на вопрос" if waiting else "")
    finally:
        texts += [i["text"] for i in log.read() if i["k"] == "text"]
        if texts and data.get("status") == "success":
            data["summary"] = cut(" ".join(texts[-1].split()), 200)
        # Claude запуска больше не нужен: переписка остаётся, а открыть её можно в дашборде.
        if aichat.alive(name):
            aichat.tmux_out("kill-session", "-t", f"={name}")


def run(home, name, run_id, mode):
    raw, error = load_spec(home, name)
    if error:
        raise RuntimeError(error)
    auto = validate(home, name, raw)
    os.makedirs(runs_dir(home, name), exist_ok=True)
    trigger = os.environ.get("AIRLOK_TRIGGER", "manual")
    data = {"id": run_id, "kind": auto["kind"], "status": "running", "trigger": trigger, "started_at": iso(now_utc()), "pid": os.getpid()}
    write_run(home, name, data)
    try:
        if auto["kind"] == "script":
            run_script(home, auto, data, os.path.join(runs_dir(home, name), f"{run_id}.log"))
        else:
            run_claude(home, auto, data, mode)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
        data["status"], data["summary"] = "failed", cut(str(e), 200)
    data["finished_at"] = iso(now_utc())
    write_run(home, name, data)
    prune(home, name)


def mark_stopped(home, name):
    for run_id in run_ids(home, name)[:3]:
        data = read_run(home, name, run_id)
        if data and data.get("status") in ("running", "waiting"):
            data.update(status="stopped", finished_at=iso(now_utc()), summary="остановлен из дашборда")
            write_run(home, name, data)
            if data.get("chat") and aichat.alive(aichat.session_name(data["chat"])):
                aichat.tmux_out("kill-session", "-t", f"={aichat.session_name(data['chat'])}")


# Списки для агента

def due(home, now=None):
    """Автоматизации, чьё время пришло с прошлой проверки (но не раньше CATCH_UP минут: после простоя сервера
    пропущенное не догоняем). Каждая — не чаще раза за проверку."""
    ensure_dir(home)
    now = (now or now_utc()).replace(second=0, microsecond=0)
    state_path = os.path.join(root_dir(home), STATE)
    state = aiagent.load_json(state_path)
    out = []
    for name in names(home):
        raw, error = load_spec(home, name)
        try:
            auto = validate(home, name, raw) if not error else None
        except (ValueError, RuntimeError):
            auto = None
        last = state.get(name)
        state[name] = iso(now)
        if not auto or not auto["enabled"] or not auto["cron"]:
            continue
        try:
            since = datetime.datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        except (TypeError, ValueError):
            since = now - datetime.timedelta(minutes=1)
        since = max(since, now - datetime.timedelta(minutes=CATCH_UP))
        minute = since + datetime.timedelta(minutes=1)
        while minute <= now:
            if matches(auto["cron"], minute.astimezone(auto["tz"])):
                out.append({"name": name, "kind": auto["kind"], "timeout": auto["timeout"]})
                break
            minute += datetime.timedelta(minutes=1)
    aiagent.save_json(state_path, {k: v for k, v in state.items() if k in names(home)})
    return out


def listing(home, now=None):
    now = now or now_utc()
    out = []
    for name in names(home):
        raw, error = load_spec(home, name)
        item = {"name": name, "title": cut(str(raw.get("title") or name), 100)}
        try:
            if error:
                raise ValueError(error)
            auto = validate(home, name, raw)
        except (ValueError, RuntimeError) as e:
            item["error"] = cut(str(e), 300)
            out.append(item)
            continue
        item.update({"kind": auto["kind"], "description": auto["description"], "schedule": auto["schedule"],
                     "timezone": auto["timezone"], "project": auto["project"], "model": auto["model"],
                     "timeout": auto["timeout"], "enabled": auto["enabled"]})
        item["command" if auto["kind"] == "script" else "prompt"] = cut(auto["run"] or auto["prompt"], 600)
        if auto["cron"] and auto["enabled"]:
            nxt = next_run(auto["cron"], now, auto["tz"])
            if nxt:
                item["next_at"] = iso(nxt)
        runs = [read_run(home, name, r) for r in run_ids(home, name)[:RUNS_REPORTED]]
        item["runs"] = [run_view(r) for r in runs if r]
        out.append({k: v for k, v in item.items() if v not in ("", None)})
    return out


def check(home, name):
    raw, error = load_spec(home, name)
    if error:
        raise RuntimeError(error)
    auto = validate(home, name, raw)
    return {"kind": auto["kind"], "timeout": auto["timeout"]}


def set_enabled(home, name, enabled):
    raw, error = load_spec(home, name)
    if error:
        raise RuntimeError(error)
    path = os.path.join(root_dir(home), name, SPEC)
    tmp = path + ".airlok-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({**raw, "enabled": enabled}, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def remove(home, name):
    path = os.path.join(root_dir(home), name)
    if os.path.islink(path) or not os.path.isdir(path):
        raise RuntimeError("нет такой автоматизации")
    mark_stopped(home, name)
    shutil.rmtree(path)


# От root: запуск служб и проброс вывода

def as_ai(home, *args, timeout=60):
    """Подкоманда этого же файла от пользователя ai: её JSON или RuntimeError со словами из неё."""
    res = aiagent.run([sys.executable, SELF, *args], home, timeout=timeout)
    if res is None:
        raise RuntimeError("не удалось выполнить от пользователя ai")
    try:
        data = json.loads(res[1] or "null")
    except ValueError:
        data = None
    if res[0] != 0:
        raise RuntimeError(data.get("message") if isinstance(data, dict) and data.get("message") else "ошибка от пользователя ai")
    return data


def unit_name(name):
    return f"airlok-auto-{name}"


def start(home, name, trigger="manual"):
    info = as_ai(home, "check", name)
    mode = aiagent.conf_mode(aiagent.read_conf())
    run_id = now_utc().strftime("%Y%m%dT%H%M%SZ")
    timeout = int(info["timeout"])
    # Задание Claude убирает за собой свой tmux само: служба не должна прибить сервер tmux, где живут чаты.
    kill_mode = "process" if info["kind"] == "claude" else "control-group"
    env = aiterm.env_for(home)
    cmd = ["systemd-run", "--quiet", "--collect", f"--unit={unit_name(name)}", f"--uid={aiagent.USER}", f"--gid={pwd.getpwnam(aiagent.USER).pw_gid}",
           f"--working-directory={home}", f"--property=RuntimeMaxSec={(timeout + 5) * 60}", f"--property=KillMode={kill_mode}",
           "--property=Nice=5",
           # Отметка сразу после запуска («+» — от root): итог виден в кабинете, а не через минуту.
           "--property=ExecStopPost=+/bin/systemctl start --no-block airlok-healthcheck.service",
           *[f"--setenv={k}={v}" for k, v in {**env, "AIRLOK_TRIGGER": trigger}.items()],
           "--", sys.executable, SELF, "run", name, run_id, mode]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if p.returncode != 0:
        if "already" in p.stderr or "exists" in p.stderr:
            raise RuntimeError("эта автоматизация уже идёт")
        raise RuntimeError(f"не удалось запустить: {cut(p.stderr.strip(), 200)}")
    return run_id


def stop(home, name):
    subprocess.run(["systemctl", "stop", unit_name(name)], capture_output=True, timeout=60, check=False)
    as_ai(home, "mark-stopped", name)


def tick(home):
    started = []
    for item in as_ai(home, "due") or []:
        try:
            started.append(start(home, item["name"], "schedule"))
        except (RuntimeError, OSError, subprocess.SubprocessError):
            continue
    return started


def relay(home, terminal_id, name, run_id):
    """Вывод запуска во вкладке: весь, что уже есть, и дальше по мере появления, пока запуск идёт."""
    if not aiterm.TERMINAL_ID.match(terminal_id) or not NAME.match(name) or not RUN_ID.match(run_id):
        raise RuntimeError("неверный запуск")
    conf = aiagent.read_conf(aiterm.DASHBOARD_CONF)
    base, token = conf.get("AIRLOK_API_URL", "").rstrip("/"), conf.get("AIRLOK_AGENT_TOKEN", "")
    if not base or not token:
        raise RuntimeError("агент не подключён к дашборду")
    ws = aiterm.WebSocket(re.sub(r"^http", "ws", base) + f"/agent/v1/ai-terminals/{terminal_id}", {"Authorization": f"Bearer {token}"})
    try:
        aichat.become_ai(home)
        pump_log(ws, home, name, run_id, time.monotonic() + aiterm.MAX_LIFETIME)
    finally:
        ws.close()


def pump_log(ws, home, name, run_id, deadline):
    path = os.path.join(runs_dir(home, name), f"{run_id}.log")
    pos, last_view, last_sent = 0, None, time.monotonic()
    while time.monotonic() < deadline:
        data = read_run(home, name, run_id)
        if data is None:
            aichat.put(ws, {"error": "Такого запуска на сервере нет: его могли удалить."})
            return
        try:
            with open(path, "rb") as f:
                f.seek(pos)
                chunk = f.read(256 << 10)
        except OSError:
            chunk = b""
        if chunk:
            pos += len(chunk)
            aichat.put(ws, {"t": "log", "text": chunk.decode("utf-8", "replace")})
            last_sent = time.monotonic()
        view = run_view(data)
        if view != last_view:
            aichat.put(ws, {"t": "run", "run": view})
            last_view, last_sent = view, time.monotonic()
        if view["status"] not in ("running", "waiting") and not chunk:
            aichat.put(ws, {"t": "done"})
            return
        if ws.tls_pending() or select.select([ws], [], [], 0 if chunk else 1.0)[0]:
            frames = ws.read()
            if frames is None or any(op == 8 for op, _ in frames):
                return
        if time.monotonic() - last_sent >= aiterm.KEEPALIVE:
            ws.send(b"")
            last_sent = time.monotonic()


def reply(status, message, name=""):
    print(json.dumps({"status": status, "message": message, **({"name": name} if name else {})}, ensure_ascii=False))


def main(argv):
    cmd, args = (argv[1] if len(argv) > 1 else ""), argv[2:]
    home = aiagent.home_dir()
    if not home:
        if cmd == "tick":
            return 0
        reply("failed", "на сервере нет пользователя ai: сначала поставьте ИИ-агента")
        return 1
    if args and cmd not in ("relay",) and not NAME.match(args[0]):
        reply("failed", "нет такой автоматизации")
        return 1
    try:
        if cmd == "tick" and not args:
            if os.path.isdir(home):
                tick(home)
        elif cmd == "start" and len(args) == 1:
            reply("success", "запуск начался", start(home, args[0]))
        elif cmd == "stop" and len(args) == 1:
            stop(home, args[0])
            reply("success", "запуск остановлен", args[0])
        elif cmd in ("enable", "disable") and len(args) == 1:
            as_ai(home, "set-enabled", args[0], "1" if cmd == "enable" else "0")
            reply("success", "расписание включено" if cmd == "enable" else "расписание выключено", args[0])
        elif cmd == "delete" and len(args) == 1:
            subprocess.run(["systemctl", "stop", unit_name(args[0])], capture_output=True, timeout=60, check=False)
            as_ai(home, "remove", args[0])
            reply("success", "автоматизация удалена", args[0])
        elif cmd == "relay" and len(args) == 3:
            relay(home, *args)
        elif cmd == "list" and not args:
            print(json.dumps(listing(home), ensure_ascii=False))
        elif cmd == "due" and not args:
            print(json.dumps(due(home), ensure_ascii=False))
        elif cmd == "check" and len(args) == 1:
            print(json.dumps(check(home, args[0])))
        elif cmd == "run" and len(args) == 3 and RUN_ID.match(args[1]) and args[2] in aiagent.MODES:
            run(home, *args)
        elif cmd == "set-enabled" and len(args) == 2 and args[1] in ("0", "1"):
            set_enabled(home, args[0], args[1] == "1")
            print("{}")
        elif cmd == "mark-stopped" and len(args) == 1:
            mark_stopped(home, args[0])
            print("{}")
        elif cmd == "remove" and len(args) == 1:
            remove(home, args[0])
            print("{}")
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (OSError, RuntimeError, ValueError, ConnectionError, subprocess.SubprocessError) as e:
        reply("failed", str(e))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
