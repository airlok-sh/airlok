#!/usr/bin/env python3
"""Запросы дашборда, на которые в строгом режиме отвечает человек: «спросить» в strict.py.

Команда, на которую нужно согласие, становится запросом с номером. Человек читает его на самом сервере
(sudo airlokctl approve НОМЕР) и разрешает, а дашборд, узнав об ответе, ставит действие заново: свежая команда с тем же
смыслом проходит один раз. Смысл — это все поля, от которых зависит, что сделает сервер, и то, чьи данные и домен
это затронет: сменилось хоть что-то — нужен новый ответ. Токены и временные ссылки в него не входят.

Для агента и рецептов (AIRLOK_JOB_ID — id команды):

    approvals.py check ВИД [ЗНАЧЕНИЕ]… — код 0 — можно; 10 — нужно согласие: первая строка — номер запроса,
                                         дальше причина; другой код — нельзя
    approvals.py take ВИД [ЗНАЧЕНИЕ]…  — то же перед самым выполнением: разрешение достаётся этой команде
    approvals.py release               — публикация сорвалась раньше, чем чужой код запустился: вернуть разрешение
    approvals.py branches РЕПОЗИТОРИЙ  — как strict.py branches, с учётом разрешения
    approvals.py claim ПРИЛОЖЕНИЕ РЕПОЗИТОРИЙ — как strict.py claim; разрешение на этом израсходовано
    approvals.py claim-domain ПРИЛОЖЕНИЕ РЕПОЗИТОРИЙ ДОМЕН — как strict.py claim-domain
    approvals.py logs-open             — код 0 — открыто ли окно логов
    approvals.py logs-off              — закрыть окна, у которых вышло время (таймер airlok-logs-off)
"""
import contextlib
import datetime
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

# Агент запускает файл от root прямо из клона рецептов: __pycache__ там ни к чему.
sys.dont_write_bytecode = True

import dbquery  # noqa: E402
import sshkeys  # noqa: E402
import strict  # noqa: E402

QUEUE = "/var/lib/airlok/approvals/queue.json"
LOGS_WINDOW = "/var/lib/airlok/approvals/logs.json"
AUDIT_LOG = "/var/log/airlok-commands.log"
DASHBOARD_CONF = "/etc/airlok/dashboard.env"
UNIT_DIR = "/etc/systemd/system"
CTL_LINK = "/usr/local/bin/airlokctl"
REQUEST_LIFE = 86400
GRANT_LIFE = 3600
LOGS_LIFE = 3600
MAX_PENDING = 10
MAX_ANSWERED = 50
# Больше человек глазами не проверит, а десять таких запросов ещё не займут диск.
MAX_REQUEST = 128 * 1024
# Часы после загрузки подводят. Ответ «из будущего» дальше этого не действует: иначе переведённые назад часы продлили бы его.
CLOCK_SKEW = 60
FIELDS = {"deploy": ("app", "repo", "ref", "domain", "sha", "root_dir", "settings"), "restart": ("app",), "restart_part": ("app", "part"), "remove": ("app", "with_data"),
          "update": ("sha",), "os_upgrade": ("action",), "ssh_password": ("login", "user")}


class Refused(Exception):
    """Нельзя, и спрашивать не о чем."""


class Asked(Exception):
    """Нужен ответ человека на запрос number."""

    def __init__(self, number, why):
        super().__init__(why)
        self.number = number


def ctl(command):
    link = os.path.join(strict.RECIPES, "airlokctl.py")
    return f"sudo {'airlokctl' if os.path.realpath(CTL_LINK) == link else link} {command}"


def db_fields(path):
    with open(path, encoding="utf-8") as f:
        app, statements, max_rows, max_cell = dbquery.parse_request(json.load(f))
    return {"app": app, "statements": [[sql, params] for sql, params in statements], "max_rows": max_rows, "max_cell": max_cell}


def key_fields(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    removals = sshkeys.parse_removals(data)
    user = data.get("user", "root")
    if not isinstance(user, str) or not sshkeys.USER.fullmatch(user):
        raise sshkeys.Failed("некорректный пользователь сервера")
    # Порядок ключей в команде случаен и ничего не меняет.
    return {"user": user, "keys": sorted(list(k) for k in sshkeys.parse_request(data)),
            "remove": sorted([name, fp] for name, fps in removals.items() for fp in fps)}


def fields(kind, values):
    """Поля команды в том виде, в каком их возьмёт рецепт: большие лежат в файле, остальные разобрал агент."""
    if kind in ("db_query", "ssh_keys"):
        try:
            return (db_fields if kind == "db_query" else key_fields)(*values[:1])
        except (OSError, ValueError, TypeError, AttributeError, dbquery.Failed, sshkeys.Failed) as e:
            raise Refused(f"команду не разобрать: {e}") from e
    names = FIELDS.get(kind, ())
    if not names or len(values) < len(names):
        raise Refused(f"строгий режим: о команде {kind!r:.60} сервер спросить не умеет, поэтому не выполнил её")
    # Остальное о формате знает разбор в agent.sh, но его «$» пропускает перевод строки в конце.
    if not all(v.isascii() and v.isprintable() for v in values):
        raise Refused("в команде недопустимые символы")
    return dict(zip(names, values))


def context(data):
    """Что команда затронет на сервере сейчас. Разрешили занять новое имя — а под ним уже чужая база: это другой вопрос."""
    found = {}
    if data.get("app"):
        found["repo"] = strict.bound_repo(data["app"])
    if "domain" in data:
        found["domain"] = strict.current_domain(data["app"])
        found["holder"] = strict.read_domains().get(data["domain"], "")
    if data.get("settings"):
        found["settings"] = strict.current_settings(data["app"])
    return found


def fingerprint(kind, data, around, actions):
    return hashlib.sha256(json.dumps([kind, data, around, actions], sort_keys=True).encode()).hexdigest()


def expires(item):
    return item["created"] + REQUEST_LIFE if item["state"] == "pending" else item["answered"] + GRANT_LIFE


def uptime():
    """Какая это загрузка сервера и сколько секунд она идёт: эти часы назад не перевести."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            return f.read().strip(), time.clock_gettime(time.CLOCK_BOOTTIME)
    except (OSError, AttributeError):
        return "", 0.0


def is_live(item, now):
    if item["state"] not in ("pending", "approved"):
        return now < item["created"] + 2 * REQUEST_LIFE
    if item["state"] == "approved":
        boot, seconds = uptime()
        if item.get("boot") == boot and seconds >= item.get("boot_seconds", 0) + GRANT_LIFE:
            return False
    since = item["created"] if item["state"] == "pending" else item["answered"]
    return since - CLOCK_SKEW <= now < expires(item)


def valid(item):
    return (isinstance(item, dict) and isinstance(item.get("number"), int) and isinstance(item.get("fields"), dict)
            and isinstance(item.get("context"), dict) and isinstance(item.get("actions"), list)
            and isinstance(item.get("created"), (int, float)) and isinstance(item.get("answered"), (int, float))
            and all(isinstance(item.get(k), str) for k in ("kind", "state", "job", "fingerprint")))


def load(now):
    """Следующий номер и живые запросы. Номера не повторяются: иначе человек ответил бы «5» уже на другой запрос."""
    try:
        with open(QUEUE, encoding="utf-8") as f:
            data = json.load(f)
        number, items = data["next"], data["items"]
        if not isinstance(number, int) or not all(valid(i) for i in items):
            raise ValueError
    except FileNotFoundError:
        return 1, []
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise strict.PolicyError(f"файл запросов {QUEUE} не прочитать, пока он такой, сервер никого ни о чём не спросит. Уберите его "
                                 "на самом сервере, и запросы начнутся заново") from e
    items = [i for i in items if is_live(i, now)]
    open_items = [i for i in items if i["state"] in ("pending", "approved")]
    done = [i for i in items if i not in open_items][-MAX_ANSWERED:]
    return number, sorted(open_items + done, key=lambda i: i["number"])


def store(number, items):
    strict.write_atomic(QUEUE, json.dumps({"next": number, "items": items}), 0o600)


@contextlib.contextmanager
def queue():
    """Под замком: агент кладёт запрос, пока человек отвечает на другой."""
    os.makedirs(os.path.dirname(QUEUE), mode=0o700, exist_ok=True)
    with strict.locked(QUEUE):
        yield time.time()


def items():
    return [i for i in load(time.time())[1] if i["state"] in ("pending", "approved")]


def journal(decision, item):
    """Строка в журнал команд, в том же виде, что audit в agent.sh. Текст запроса к базе туда не идёт: в нём бывают данные."""
    data = item["fields"]
    details = [f"approval={item['number']}", *(f"{k}={data[k]}" for k in data if isinstance(data[k], (str, int)))]
    line = "".join(c if c.isprintable() else " " for c in " ".join([decision, item["job"] or "-", item["kind"], *details]))[:1000]
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fd = os.open(AUDIT_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
    with open(fd, "a", encoding="utf-8", errors="replace") as f:
        f.write(f"{stamp} {line}\n")


def permit(kind, values, job=""):
    """Пускает команду или бросает Refused и Asked. job — команда сейчас начнётся, разрешение достаётся ей. Возвращает
    номер разрешения; пусто — человека спрашивать не нужно."""
    policy = strict.read_policy()
    if job and policy.strict:
        disown(job)
    answer, why = strict.decide(policy, kind, *values)
    if answer == "allow":
        return ""
    if answer != "ask":
        raise Refused(why)
    data = fields(kind, values)
    if kind == "update" and not data["sha"]:
        raise Refused("строгий режим: обновить агента из дашборда можно только до названной версии")
    actions = [a for a in strict.requested(policy, kind, values) if policy.answer(a) == "ask"]
    around = context(data)
    mark = fingerprint(kind, data, around, actions)
    with queue() as now:
        number, found = load(now)
        same = {i["state"]: i for i in found if i["fingerprint"] == mark}
        if "approved" in same:
            item = same["approved"]
            if job:
                item.update(state="taken", job=job)
                store(number, found)
                journal("approval_used", item)
            return str(item["number"])
        if "denied" in same:
            raise Refused(f"вы отклонили этот запрос на сервере, номер {same['denied']['number']}. Передумали — откройте его снова: "
                          f"{ctl('approve ' + str(same['denied']['number']))}")
        item = same.get("pending")
        if not item:
            if sum(i["state"] == "pending" for i in found) >= MAX_PENDING:
                raise Refused(f"{why}. Сервер уже ждёт ответа на {MAX_PENDING} запросов и новых не берёт. Ответьте на них: {ctl('approvals')}")
            item = {"number": number, "kind": kind, "fields": data, "context": around, "actions": actions, "fingerprint": mark,
                    "created": now, "answered": 0, "state": "pending", "job": ""}
            if len(json.dumps(item)) > MAX_REQUEST:
                raise Refused("строгий режим: запрос слишком большой, чтобы человек мог его проверить")
            store(number + 1, [*found, item])
    raise Asked(item["number"], f"{why}. Посмотрите запрос и ответьте на самом сервере: {ctl('approve ' + str(item['number']))}. "
                + ("Когда разрешите, повторите запрос" if kind == "db_query" else "Когда разрешите, действие начнётся само, а если нет — повторите его здесь"))


def disown(job):
    """Номер команды выбирает дашборд: повторив прежний, он прошёл бы проверки рецептов со старым разрешением."""
    if not os.path.exists(QUEUE):
        return
    with queue() as now:
        number, found = load(now)
        old = [i for i in found if i["job"] == job]
        for item in old:
            item.update(state="used", job="")
        if old:
            store(number, found)


def find(number):
    """Запрос, который можно разрешить: ждущий или отклонённый по ошибке."""
    item = next((i for i in load(time.time())[1] if i["number"] == number and i["state"] in ("pending", "denied")), None)
    if not item:
        raise Refused(f"запроса {number} нет: на него уже ответили или его срок вышел")
    if item["context"] != context(item["fields"]):
        raise Refused(f"пока запрос {number} ждал, у приложения сменился репозиторий, домен или настройки запуска. Повторите действие в дашборде, "
                      "придёт новый запрос")
    return item


def answer(item, state):
    """Ответ человека на тот запрос, который он видел. Отклонить можно и то, что уже разрешено, но ещё не выполнено."""
    with queue() as now:
        number, found = load(now)
        fresh = next((i for i in found if i["number"] == item["number"] and i["fingerprint"] == item["fingerprint"]
                      and i["state"] in ("pending", "denied" if state == "approved" else "approved")), None)
        if not fresh:
            raise Refused(f"запроса {item['number']} уже нет: на него ответили или его срок вышел")
        boot, seconds = uptime()
        fresh.update(state=state, answered=now, boot=boot, boot_seconds=seconds)
        store(number, found)
    journal(state, fresh)
    return fresh


def dashboard():
    """Адрес дашборда и токен агента; пусто — сервер не подключён."""
    conf = {}
    with contextlib.suppress(OSError, ValueError), open(DASHBOARD_CONF, encoding="utf-8") as f:
        conf = dict(line.strip().split("=", 1) for line in f if "=" in line and not line.startswith("#"))
    return conf.get("AIRLOK_API_URL", "").rstrip("/"), conf.get("AIRLOK_AGENT_TOKEN", "")


def report(state, *found):
    """Сообщает дашборду ответ человека: разрешённое он поставит заново сам. Возвращает, что дашборд сказал о последнем
    запросе; пусто — не ответил или таких сообщений ещё не знает, и действие человек повторит руками."""
    url, token = dashboard()
    reply = {}
    for item in found if url and token else ():
        # Запрос к базе ждёт открытая страница, повторить его за неё дашборд не может.
        if item["kind"] == "db_query":
            continue
        call = urllib.request.Request(f"{url}/agent/v1/approvals/{item['number']}", data=json.dumps({"answer": state}).encode(), method="POST",
                                      headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        for attempt in range(2):
            try:
                with urllib.request.urlopen(call, timeout=10) as answered:
                    reply = json.loads(answered.read(65536))
                break
            except urllib.error.HTTPError as error:
                reply = {}
                error.close()
                if error.code < 500 or attempt:
                    break
                time.sleep(0.5)
            except (OSError, ValueError):
                return {}
    return reply if isinstance(reply, dict) else {}


def deny_all():
    with queue() as now:
        number, found = load(now)
        waiting = [i for i in found if i["state"] in ("pending", "approved")]
        for item in waiting:
            item.update(state="denied", answered=now)
        store(number, found)
    for item in waiting:
        journal("denied", item)
    report("denied", *waiting)
    return len(waiting)


def forget():
    """Человек поменял режим или правило: прежние вопросы и ответы к ним не относятся. Номера идут дальше."""
    if os.path.exists(QUEUE):
        with queue() as now:
            try:
                store(load(now)[0], [])
            except strict.PolicyError:
                os.remove(QUEUE)
    with contextlib.suppress(FileNotFoundError):
        os.remove(LOGS_WINDOW)


def granted(app="", repo=""):
    """Разрешение, с которым идёт эта публикация. Не о том репозитории или приложении — отказ, а не проверка без разрешения:
    та могла бы пропустить код, не отметив, что ответ человека израсходован."""
    job = os.environ.get("AIRLOK_JOB_ID")
    if not job or not strict.is_strict():
        return None
    found = [i for i in load(time.time())[1] if i["kind"] == "deploy" and i["job"] == job and i["state"] in ("taken", "used")]
    item = found[-1] if found else None
    if item and (strict.normalize(item["fields"]["repo"]) != strict.normalize(repo) or app not in ("", item["fields"]["app"])):
        raise strict.PolicyError("строгий режим: вы разрешили публиковать другое приложение или репозиторий")
    return item


def mark_used(item):
    with queue() as now:
        number, found = load(now)
        for i in found:
            if i["number"] == item["number"]:
                i["state"] = "used"
        store(number, found)


def release(job):
    with queue() as now:
        number, found = load(now)
        item = next((i for i in found if job and i["job"] == job and i["state"] == "taken"), None)
        if not item:
            return
        item.update(state="approved", job="")
        store(number, found)


def branches(repo):
    item = granted(repo=repo)
    new = item and "deploy_new" in item["actions"]
    ref = item["fields"]["ref"] if new else ""
    # Без ветки в запросе человек согласился только на репозиторий: если ветки для него уже выбраны, они в силе.
    if not new or not ref and strict.allowed_branches(strict.read_policy().repos, repo):
        strict.print_branches(repo)
        return
    if ref and not strict.valid_branch(ref):
        raise strict.PolicyError(f"некорректная ветка: {ref!r:.80}")
    print(ref or "*")


def claim(app, repo):
    item = granted(app, repo)
    if item:
        # Дальше начинается сборка чужого кода: второй раз этот ответ не сработает, чем бы она ни кончилась.
        mark_used(item)
        if "deploy_new" in item["actions"] and not strict.is_own_repo(app, repo) and strict.bound_repo(app) == item["context"]["repo"]:
            print("new")
            return
    print("same" if strict.claim(app, repo) else "new")


def claim_domain(app, repo, domain):
    item = granted(app, repo)
    if item and "domain" in item["actions"] and item["fields"]["domain"] == domain \
            and strict.read_domains().get(domain, "") in ("", app, item["context"]["holder"]):
        return
    strict.claim_domain(app, repo, domain)


def logs_window(now=None):
    """Чьи логи человек открыл дашборду: приложение и с какого времени. None — обычный режим, окна не нужны."""
    try:
        policy = strict.read_policy()
        if not policy.strict:
            return None
        if policy.answer("logs") == "deny":
            return {}
        with open(LOGS_WINDOW, encoding="utf-8") as f:
            saved = json.load(f)
        now = time.time() if now is None else now
        return {app: since for app, since in saved.items() if since - CLOCK_SKEW <= now < since + LOGS_LIFE}
    except (OSError, ValueError, TypeError, AttributeError, strict.PolicyError):
        return {}


def systemctl(*args):
    return subprocess.run(["systemctl", *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode


def open_logs(app):
    """Окно логов на час; возвращает, когда оно закроется."""
    if not os.path.exists(DASHBOARD_CONF):
        raise Refused("сервер не подключён к дашборду")
    if logs_window() is None:
        raise Refused("в обычном режиме логи и так уходят в дашборд")
    if strict.read_policy().answer("logs") == "deny":
        raise Refused(f"логи закрыты правилом. Сначала поменяйте его: {ctl('policy set logs ask')}")
    with queue() as now:
        strict.write_atomic(LOGS_WINDOW, json.dumps({**(logs_window(now) or {}), app: now}), 0o600)
    # Таймер раньше службы: оборвётся на полпути — останется закрытие без открытия, а не наоборот.
    if not logs_timer(now + LOGS_LIFE):
        close_logs(app)
        raise Refused("не запустился таймер, который закроет логи, поэтому не открываем их: systemctl status airlok-logs-off.timer")
    if subprocess.run([os.path.join(strict.RECIPES, "notify.sh"), "install-logs"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                      check=False).returncode:
        close_logs(app)
        raise Refused("служба логов не запустилась: journalctl -u airlok-logs -n 30")
    return now + LOGS_LIFE


def logs_timer(until):
    """Когда закрыть логи. Время календарное, и Persistent: перезагрузка посреди окна его не продлит, а пропущенное закрытие
    сработает сразу после неё."""
    at = datetime.datetime.fromtimestamp(until + 1, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    strict.write_atomic(f"{UNIT_DIR}/airlok-logs-off.service", f"""[Unit]
Description=airlok: закрыть дашборду логи приложений

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {strict.RECIPES}/approvals.py logs-off
""", 0o644)
    strict.write_atomic(f"{UNIT_DIR}/airlok-logs-off.timer", f"""[Unit]
Description=airlok: когда закрыть дашборду логи приложений

[Timer]
OnCalendar={at}
AccuracySec=1s
Persistent=true

[Install]
WantedBy=timers.target
""", 0o644)
    systemctl("daemon-reload")
    systemctl("enable", "airlok-logs-off.timer")
    return systemctl("restart", "airlok-logs-off.timer") == 0


def close_logs(app=""):
    """Закрывает логи приложения; без имени — только окна, у которых вышло время."""
    with queue() as now:
        left = {a: since for a, since in (logs_window(now) or {}).items() if a != app}
        if left:
            strict.write_atomic(LOGS_WINDOW, json.dumps(left), 0o600)
            return
        with contextlib.suppress(FileNotFoundError):
            os.remove(LOGS_WINDOW)
    if strict.is_strict():
        systemctl("disable", "--now", "airlok-logs.service")
    systemctl("disable", "--now", "airlok-logs-off.timer")


def main(args):
    command, job = args[0] if args else "", os.environ.get("AIRLOK_JOB_ID", "")
    try:
        if command in ("check", "take") and len(args) > 1:
            if command == "take" and not job:
                raise Refused("команда без id")
            print(permit(args[1], args[2:], job if command == "take" else ""))
        elif command == "release":
            release(job)
        elif command == "branches" and len(args) == 2:
            branches(args[1])
        elif command == "claim" and len(args) == 3:
            claim(*args[1:])
        elif command == "claim-domain" and len(args) == 4:
            claim_domain(*args[1:])
        elif command == "logs-open":
            return 0 if logs_window() else 1
        elif command == "logs-off":
            close_logs()
        else:
            print(__doc__.strip(), file=sys.stderr)
            return 2
    except Asked as e:
        print(f"{e.number}\n{e}")
        return strict.ASK_CODE
    except (Refused, strict.PolicyError) as e:
        print(e)
        return 1
    except OSError as e:
        print(f"не удалось проверить, можно ли это дашборду: {e.strerror}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
