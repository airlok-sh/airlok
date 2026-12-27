#!/usr/bin/env python3
"""Строгий режим агента: что дашборду нельзя, решает файл на самом сервере.

Даже взломанный бэкенд Airlok не получит root: он не положит SSH-ключ, не обновит код агента, не
прочитает базу и не опубликует чужой репозиторий. Файл меняет только человек на сервере: ни одна
команда дашборда его не трогает, поэтому и выключить режим дашборд не может.

    strict.py show                  — режим, правила и разрешённые репозитории
    strict.py enable [--profile closed|confirm] [--allow-repo РЕПОЗИТОРИЙ]…
    strict.py disable
    strict.py allow РЕПОЗИТОРИЙ
    strict.py deny РЕПОЗИТОРИЙ
    strict.py set ДЕЙСТВИЕ allow|ask|deny — своё правило; имена действий показывает show
    strict.py check ВИД [ЗНАЧЕНИЕ]… — для агента: код 0 — можно, 10 — нужно подтверждение, другой — нельзя
    strict.py answers               — для отметки агента: ответы дашборду по действиям, JSON; в обычном режиме пусто
    strict.py branches РЕПОЗИТОРИЙ  — для github-deploy.sh: ветки, из которых можно публиковать; * — любая
    strict.py claim ПРИЛОЖЕНИЕ РЕПОЗИТОРИЙ — для app-deploy.sh, до сборки: можно ли этому коду к данным приложения
    strict.py bind ПРИЛОЖЕНИЕ РЕПОЗИТОРИЙ  — закрепить приложение за репозиторием
    strict.py claim-domain ПРИЛОЖЕНИЕ РЕПОЗИТОРИЙ ДОМЕН — для app-deploy.sh: не отберёт ли публикация чужой домен
    strict.py hold-domain ПРИЛОЖЕНИЕ ДОМЕН… — записать за приложением домены, которые ещё ни за кем
    strict.py give-domain ПРИЛОЖЕНИЕ ДОМЕН — закрепить домен за приложением, у прежнего он отбирается
    strict.py drop-domains ПРИЛОЖЕНИЕ — забыть домены приложения, убранного вместе с данными

То же с меню и пояснениями — команда airlokctl.

РЕПОЗИТОРИЙ — владелец/имя на GitHub или https://хост/путь.git, с #веткой — только эта ветка.
Профили: closed — закрытый, confirm — с подтверждением, custom — свой, его создаёт set.
"""
import contextlib
import fcntl
import json
import os
import pwd
import re
import signal
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

POLICY = "/etc/airlok/policy.env"
APPS_ROOT = "/srv/apps"
DOMAINS = "/etc/airlok/domains"
LOCK_WAIT = 10
RECIPES = os.path.dirname(os.path.realpath(__file__))
# Окна, которые дашборд держит открытыми на сервере часами: терминал, чат, файлы и вывод автоматизации.
WINDOWS = ("aiterm.py", "aichat.py", "aifiles.py", "aiauto.py")
REPO_PART = re.compile(r"^[A-Za-z0-9_.-]+$")
# Как в агенте: другого вида он команду публикации не примет.
GIT_URL = re.compile(r"^https://[a-z0-9.-]+(/[A-Za-z0-9_][A-Za-z0-9_.~-]*){2,8}\.git$")
APP_NAME = re.compile(r"[a-z][a-z0-9-]{1,30}")
# Свободнее, чем в агенте и airlok.yml: имя приложения бывает с дефисом на конце, а с ним и адрес по умолчанию.
DOMAIN = re.compile(r"(?=.{1,253}$)([a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{1,62}")
# Ветка в том же виде, в каком её принимает агент; пустые части пути git всё равно не знает.
BRANCH = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]*(/[A-Za-z0-9._-]+)*")
# От самого свободного ответа к самому строгому.
ANSWERS = ("allow", "ask", "deny")
# Не 1 и не 2: с ними падает сам Python, а сбой не должен выглядеть как вопрос человеку.
ASK_CODE = 10


class Action(NamedTuple):
    title: str
    closed: str
    confirm: str
    # Самый свободный ответ, который можно выставить в своём профиле.
    limit: str = "allow"


ACTIONS = {
    "deploy": Action("публикация из разрешённых репозиториев", "allow", "allow"),
    "deploy_new": Action("публикация из нового репозитория или ветки", "deny", "ask"),
    "domain": Action("смена домена приложения", "allow", "ask"),
    # Чужой порт или служба открыли бы посетителям базу или её панель, а без постоянной папки приложение не увидело бы своих данных.
    "app_settings": Action("порт, постоянная папка и служба-сайт", "deny", "ask"),
    "restart": Action("перезапуск приложения", "allow", "allow"),
    "remove": Action("удаление приложения, данные остаются", "allow", "ask"),
    "remove_data": Action("удаление приложения вместе с данными", "deny", "deny", "ask"),
    # Вывод приложений шлёт отдельная служба, согласие открывает её на час (approvals.py).
    "logs": Action("логи приложений", "deny", "ask", "ask"),
    "db_query": Action("запросы к базе", "deny", "ask"),
    "os_upgrade": Action("обновления системы", "deny", "allow"),
    "os_reboot": Action("перезагрузка сервера", "deny", "ask"),
    "update": Action("обновление агента", "deny", "ask"),
    "ssh_keys": Action("SSH-ключи", "deny", "ask"),
    "ssh_password_close": Action("закрыть вход по паролю", "deny", "ask"),
    "ssh_password_open": Action("открыть вход по паролю", "deny", "deny", "ask"),
    "data_move": Action("копия в хранилище Airlok, восстановление и переезд", "deny", "deny", "deny"),
    # Ключ шифрования переменных публичный, подменить их может кто угодно: агент их просто отбрасывает.
    "env": Action("переменные окружения из дашборда", "deny", "deny", "deny"),
    # Настройка может дать пользователю ai sudo, а сессия — это любой код от его имени.
    "ai_setup": Action("настройка ИИ-агента", "deny", "deny", "deny"),
    "ai_login": Action("вход в Claude", "deny", "deny", "deny"),
    "ai_session": Action("сессии ИИ-агента", "deny", "deny", "deny"),
}
# Какие действия бывают у вида команды; какие из них в этой команде, решает requested. Вида, которого здесь
# нет, строгий режим не пропускает: забытая запись должна закрывать новую команду, а не открывать её
# взломанному дашборду.
KINDS = {
    "deploy": ("deploy", "deploy_new", "domain", "app_settings"),
    "restart": ("restart",),
    "remove": ("remove", "remove_data"),
    "update": ("update",),
    "db_query": ("db_query",),
    "ssh_keys": ("ssh_keys",),
    "ssh_password": ("ssh_password_close", "ssh_password_open"),
    "os_upgrade": ("os_upgrade", "os_reboot"),
    "data_move": ("data_move",),
    "ai_setup": ("ai_setup",),
    "ai_login": ("ai_login",),
    "ai_session": ("ai_session",),
}
# Чем «Закрытый» объясняет отказ.
REFUSED = {
    "update": "обновление агента из дашборда",
    "db_query": "запросы к базе из дашборда",
    "ssh_keys": "SSH-ключи из дашборда",
    "ssh_password": "вход по паролю из дашборда",
    "os_upgrade": "обновления системы из дашборда",
    "data_move": "перенос данных через хранилище Airlok",
    "ai_setup": "запуск настройки ИИ-агента из дашборда",
    "ai_login": "вход в Claude из дашборда",
    "ai_session": "сессии ИИ-агента из дашборда",
}
PROFILES = {"closed": "закрытый", "confirm": "с подтверждением", "custom": "свой"}
HINT = "Настройки строгого режима меняются только на самом сервере: sudo airlokctl policy"
ALLOW_HINT = "Разрешить можно только на самом сервере: sudo airlokctl repo allow"
UNCLEAR = (f"режим в {POLICY} записан непонятно: похоже, файл правили вручную. Пока он такой, агент не выполняет команды "
           "дашборда. Запишите режим заново на самом сервере: sudo /opt/airlok/recipes/strict.py enable или disable")


class PolicyError(Exception):
    pass


class Policy(NamedTuple):
    strict: bool = False
    # владелец/имя или владелец/имя#ветка.
    repos: tuple = ()
    profile: str = "closed"
    # Правила своего профиля; действия без правила закрыты.
    actions: dict = {}

    def answer(self, action):
        if self.profile == "custom":
            return self.actions.get(action, "deny")
        return ACTIONS[action].confirm if self.profile == "confirm" else ACTIONS[action].closed


def answers(policy):
    """Ответы дашборду по действиям; в обычном режиме пусто: запретов нет. Репозитории, ветки и домены сюда не попадают."""
    return {action: policy.answer(action) for action in ACTIONS} if policy.strict else {}


def normalize(repo):
    """Один репозиторий — одна запись: GitHub не различает регистр и пишется по-разному."""
    repo = repo.strip()
    for prefix in ("https://github.com/", "git@github.com:"):
        if repo.lower().startswith(prefix):
            repo = repo[len(prefix):]
            break
    if not repo.startswith("https://"):
        repo = repo.removesuffix(".git")
    if repo.startswith("https://"):
        if not GIT_URL.fullmatch(repo) or ".." in repo:
            raise PolicyError(f"некорректная ссылка на репозиторий: {repo}")
        return repo.lower()
    parts = repo.split("/")
    if len(parts) != 2 or not all(REPO_PART.match(p) and p not in (".", "..") for p in parts):
        raise PolicyError(f"некорректный репозиторий: {repo}. Нужно владелец/имя или https://хост/путь.git")
    return repo.lower()


def split_rule(rule):
    """Правило, набранное человеком: репозиторий и ветка; без ветки — пустая строка."""
    repo, sep, branch = rule.strip().partition("#")
    if sep and not valid_branch(branch):
        raise PolicyError(f"некорректная ветка: {branch or 'пусто'}. Нужно владелец/имя#ветка")
    return normalize(repo), branch


def valid_branch(branch):
    return bool(BRANCH.fullmatch(branch)) and ".." not in branch


def add_rule(repos, rule):
    repo, branch = split_rule(rule)
    if branch:
        # Рядом с правилом «любая ветка» ограничение ничего бы не значило.
        return (*(r for r in repos if r != repo), f"{repo}#{branch}")
    return (*(r for r in repos if r.partition("#")[0] != repo), repo)


def remove_rule(repos, rule):
    repo, branch = split_rule(rule)
    if not branch:
        return tuple(r for r in repos if r.partition("#")[0] != repo)
    if repo in repos:
        raise PolicyError(f"у {repo} разрешены все ветки, одну из них не запретить. Назовите разрешённые: strict.py allow {repo}#ветка")
    return tuple(r for r in repos if r != f"{repo}#{branch}")


def allowed_branches(repos, repo):
    """Ветки, из которых можно публиковать репозиторий: пустой список — любая, None — репозитория в списке нет."""
    try:
        repo = normalize(repo)
    except PolicyError:
        return None
    rules = [(sep, branch) for name, sep, branch in (r.partition("#") for r in repos) if name == repo]
    if any(sep for sep, _ in rules):
        # Испорченная ветка не превращается в «любую», даже если рядом есть правило без ветки.
        return [branch for sep, branch in rules if sep and valid_branch(branch)] or None
    return [] if rules else None


def check_actions(actions):
    for name, answer in actions.items():
        if name not in ACTIONS or answer not in ANSWERS:
            raise PolicyError(f"нет такого правила: {name} {answer}. Действия: {', '.join(ACTIONS)}; ответы: {', '.join(ANSWERS)}")
        limit = ACTIONS[name].limit
        if ANSWERS.index(answer) < ANSWERS.index(limit):
            raise PolicyError(f"«{ACTIONS[name].title}» разрешить дашборду нельзя, это делают на самом сервере. Самое свободное правило: {limit}")


def policy_lines(text):
    return [line for line in text.split("\n") if not line.lstrip(" \t\r\v\f").startswith("#")]


def parse_policy(text):
    """Режим и правила принимаются только в том виде, в каком их пишет write_policy: рецепты на bash сравнивают
    строку режима буквально (strict_mode в lib.sh), а опечатка в правиле не должна ничего открыть."""
    modes = [line for line in policy_lines(text) if "AIRLOK_MODE" in line]
    if modes not in (["AIRLOK_MODE=strict"], ["AIRLOK_MODE=normal"]):
        raise PolicyError(UNCLEAR)
    is_on = modes == ["AIRLOK_MODE=strict"]
    # В обычном режиме правила не действуют, и ошибка в них его не меняет: так же решает и strict_mode в lib.sh.
    return Policy(is_on, saved_repos(text), *(parse_rules(text) if is_on else clear_rules(text)))


def parse_rules(text):
    """Профиль и правила. Похожее на них, но записанное иначе — ошибка: «profile=confirm» молча дал бы «Закрытый», а
    домен и удаление приложения в нём свободнее."""
    keys = [(line.partition("=")[0], line) for line in policy_lines(text)]
    profiles = [line for key, line in keys if "PROF" in key.upper()]
    if profiles not in ([], *([f"PROFILE={p}"] for p in PROFILES)):
        raise PolicyError(UNCLEAR)
    profile = profiles[0].partition("=")[2] if profiles else "closed"
    actions = {}
    for key, line in keys:
        if "ACTION" not in key.upper():
            continue
        name = key.removeprefix("ACTION_")
        if name == key or name in actions or profile != "custom":
            raise PolicyError(UNCLEAR)
        actions[name] = line.partition("=")[2]
    try:
        check_actions(actions)
    except PolicyError as e:
        raise PolicyError(UNCLEAR) from e
    return profile, actions


def clear_rules(text):
    """Правила, а если их не понять — «Свой» профиль, в котором дашборду закрыто всё: выбрать должен человек."""
    try:
        return parse_rules(text)
    except PolicyError:
        return "custom", {}


def saved_repos(text):
    pairs = (line.strip().partition("=") for line in text.split("\n"))
    return tuple(value for key, _, value in pairs if key == "ALLOW_REPO" and value)


def read_text(path):
    """Текст файла политики; None — файла нет, и это обычный режим."""
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8")
    except FileNotFoundError:
        if os.path.islink(path):
            raise PolicyError(UNCLEAR) from None
        return None
    except (OSError, UnicodeDecodeError) as e:
        raise PolicyError(UNCLEAR) from e


def read_policy(path=POLICY):
    text = read_text(path)
    return Policy() if text is None else parse_policy(text)


def is_strict(path=POLICY):
    """Для рецептов, которые решают, что отдать наружу: непонятный режим — строгий, как strict_mode в lib.sh."""
    try:
        return read_policy(path).strict
    except PolicyError:
        return True


@contextlib.contextmanager
def locked(path):
    """Файл правят меню и команды: без замка один из двух одновременных ответов человека потерялся бы."""
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    # 0600: замок, который может взять любой пользователь сервера, не дал бы root поменять правила.
    fd = os.open(f"{path}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise PolicyError("настройки сейчас меняет другая команда, попробуйте ещё раз") from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def write_atomic(path, text, mode):
    fd, tmp = tempfile.mkstemp(prefix=f"{os.path.basename(path)}.", dir=os.path.dirname(path))
    try:
        # newline: \r внутри значения переменной должен остаться собой.
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(text)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    # Без этого отключение питания вернуло бы прежнее содержимое, а у политики — более свободные правила.
    directory = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def write_policy(policy, path=POLICY):
    check_actions(policy.actions)
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    lines = ["# Строгий режим агента Airlok. Менять через recipes/strict.py, дашборд этот файл не трогает.",
             f"AIRLOK_MODE={'strict' if policy.strict else 'normal'}", f"PROFILE={policy.profile}"]
    if policy.profile == "custom":
        lines += [f"ACTION_{name}={policy.answer(name)}" for name in ACTIONS]
    lines += [f"ALLOW_REPO={r}" for r in sorted(set(policy.repos))]
    write_atomic(path, "\n".join(lines) + "\n", 0o644)


def salvage(path):
    """Что можно взять из непонятного файла: репозитории и правила, если они записаны ясно."""
    try:
        # newline: без него Python сам убрал бы \r, и испорченная строка выглядела бы верной.
        with open(path, encoding="utf-8", errors="replace", newline="") as f:
            text = f.read()
    except FileNotFoundError:
        return Policy()
    except OSError as e:
        raise PolicyError(f"{path} не прочитать: {e.strerror}. Уберите его и запустите команду ещё раз") from e
    return Policy(False, saved_repos(text), *clear_rules(text))


def update_policy(change, path=POLICY, repair=False):
    """Прочитать, изменить и записать под замком. repair — для enable и disable: они записывают режим заново, поэтому
    годится и непонятный файл."""
    with locked(path):
        try:
            policy = read_policy(path)
        except PolicyError:
            if not repair:
                raise
            policy = salvage(path)
        policy = change(policy)
        write_policy(policy, path)
    return policy


def current_domain(app):
    """Домен, который дашборд назначил приложению раньше (save_panel_domain в app-deploy.sh); None — не узнать."""
    if not APP_NAME.fullmatch(app):
        return None
    try:
        with open(os.path.join(APPS_ROOT, app, "shared", "panel.domain"), encoding="utf-8") as f:
            return f.read().rstrip("\n")
    except FileNotFoundError:
        return ""
    except (OSError, UnicodeDecodeError):
        return None


def shared_file(app, name):
    return os.path.join(APPS_ROOT, app, "shared", name)


def current_settings(app):
    """Запомненные настройки запуска в том виде, в каком их пишет runset.py; None — не узнать."""
    if not APP_NAME.fullmatch(app):
        return None
    try:
        with open(shared_file(app, "settings.json"), encoding="utf-8") as f:
            return f.read().strip()
    except FileNotFoundError:
        return "{}"
    except (OSError, UnicodeDecodeError):
        return None


def has_binding(app):
    return os.path.lexists(shared_file(app, "git.repo"))


def has_data(app):
    """Есть ли рядом с записью о репозитории что-то ещё; git.repo.* — её черновик от оборванной публикации."""
    return any(name != "git.repo" and not name.startswith("git.repo.") for name in os.listdir(shared_file(app, "")))


def bound_repo(app):
    """За каким репозиторием закреплены данные приложения; "" — данных ещё нет, None — не узнать. Запись лежит рядом с
    данными и живёт столько же: удаление приложения без данных её не снимает."""
    if not APP_NAME.fullmatch(app):
        return None
    try:
        shared = os.path.join(APPS_ROOT, app, "shared")
        # Одна запись без данных — от публикации, которая остановилась, ещё ничего не создав. Закреплённый домен — тоже
        # данные: иначе его вместе с именем занял бы другой репозиторий.
        if not os.path.lexists(shared) or not (has_data(app) or app in read_domains().values()):
            return ""
    except (OSError, PolicyError):
        return None
    return saved_repo(app)


def saved_repo(app):
    """Запись о репозитории приложения, даже если данных ещё нет; None — её нет или её не понять."""
    try:
        with open(shared_file(app, "git.repo"), encoding="utf-8", newline="") as f:
            repo = f.read(1000).removesuffix("\n")
        return repo if normalize(repo) == repo else None
    except (OSError, UnicodeDecodeError, PolicyError):
        return None


def published_before(app, repo):
    """Для приложений, опубликованных до git.repo: тот ли это репозиторий по отметке прошлой публикации. Коммит релиза
    не доказательство: чужую историю кладут веткой в любой репозиторий."""
    parts = repo.removeprefix("https://").removesuffix(".git").split("/")
    slug = "__".join(parts)
    # В git.slug «/» записан как «__»: a/b__c и a__b/c там не различить, a_/b и a/_b тоже.
    if slug.split("__") != parts or any(p.startswith("_") or p.endswith("_") for p in parts):
        return False
    try:
        with open(shared_file(app, "git.slug"), encoding="utf-8") as f:
            return f.read().removesuffix("\n").lower() == slug
    except (OSError, UnicodeDecodeError):
        return False


def is_own_repo(app, repo):
    """Можно ли коду репозитория к данным приложения: они его же или их ещё нет."""
    try:
        repo = normalize(repo)
    except PolicyError:
        return False
    bound = bound_repo(app)
    if bound is not None:
        return bound in ("", repo)
    # Испорченная запись — не повод верить следам: они старше её.
    return bool(APP_NAME.fullmatch(app)) and not has_binding(app) and published_before(app, repo)


def bind(app, repo):
    if not APP_NAME.fullmatch(app):
        raise PolicyError(f"некорректное имя приложения: {repr(app)[:60]}")
    repo = normalize(repo)
    try:
        os.makedirs(shared_file(app, ""), mode=0o755, exist_ok=True)
        write_atomic(shared_file(app, "git.repo"), f"{repo}\n", 0o644)
    except OSError as e:
        raise PolicyError(f"не удалось записать, из какого репозитория приложение {app}: {e.strerror}") from e


def claim(app, repo):
    """Перед сборкой, под замком публикации. True — код из того же репозитория, приложение за ним закреплено; False — репозиторий
    другой, но его можно: закреплять рано, данные пока прежнего, а новая версия может и не подняться."""
    if is_own_repo(app, repo):
        if bound_repo(app) != normalize(repo):
            bind(app, repo)
        return True
    policy = read_policy()
    if policy.strict and policy.answer("deploy_new") != "allow":
        raise PolicyError(f"строгий режим: {other_repo(app, repo)}")
    return False


def load_domains():
    try:
        # newline: \r в конце строки — тоже непонятная запись, Python сам бы его убрал.
        with open(DOMAINS, encoding="utf-8", newline="") as f:
            pairs = [line.split(" ") for line in f.read().split("\n") if line]
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as e:
        raise PolicyError(f"{DOMAINS} не прочитать") from e
    if not all(len(p) == 2 and DOMAIN.fullmatch(p[0]) and APP_NAME.fullmatch(p[1]) for p in pairs) or len(dict(pairs)) != len(pairs):
        raise PolicyError(f"файл {DOMAINS} записан непонятно, нужны строки вида «shop.ru shop», каждый домен один раз: поправьте его на "
                          "самом сервере")
    return dict(pairs)


def live_domains(domains):
    return {domain: app for domain, app in domains.items() if os.path.isdir(shared_file(app, ""))}


def read_domains():
    """За каким приложением закреплён домен. Запись действует, пока целы данные приложения."""
    return live_domains(load_domains())


def update_domains(app, change):
    if not APP_NAME.fullmatch(app):
        raise PolicyError(f"некорректное имя приложения: {repr(app)[:60]}")
    try:
        with locked(DOMAINS):
            before = load_domains()
            after = change(live_domains(before))
            if after != before:
                write_atomic(DOMAINS, "".join(f"{d} {a}\n" for d, a in sorted(after.items())), 0o644)
    except OSError as e:
        raise PolicyError(f"не удалось записать, чьи домены у {app}: {e.strerror}") from e


def hold_domains(app, names):
    """Записывает только домены, которые ещё ни за кем. Чего DOMAIN не пропускает (маски, «_»), публикация и так не займёт."""
    update_domains(app, lambda domains: {**{name: app for name in names if DOMAIN.fullmatch(name)}, **domains})


def give_domain(app, domain):
    check_domain(domain)
    update_domains(app, lambda domains: {**domains, domain: app})


def drop_domains(app):
    """Без этого запись ожила бы вместе с именем, если его потом займёт другое приложение."""
    update_domains(app, lambda domains: {domain: a for domain, a in domains.items() if a != app})


def check_domain(domain):
    if not DOMAIN.fullmatch(domain):
        raise PolicyError(f"некорректный домен: {repr(domain)[:80]}")


def claim_domain(app, repo, domain):
    """Дашборд может снять домен с одного приложения и назвать его в публикации другого: в строгом режиме чужой код не
    получает вместе с доменом и посетителей. Приложения одного репозитория меняются доменами свободно."""
    check_domain(domain)
    holder = read_domains().get(domain, app)
    if holder == app or is_own_repo(holder, repo):
        return
    policy = read_policy()
    if policy.strict and not policy.answer("domain") == policy.answer("deploy_new") == "allow":
        raise PolicyError(f"строгий режим: домен {domain} закреплён за приложением {holder}, а {app} получило бы его посетителей. "
                          f"Если домен переносите вы, разрешите это на самом сервере: sudo airlokctl domain bind {app} {domain}")


def requested(policy, kind, values):
    """Действия, из которых состоит команда: на неё нужны ответы на все. Пусто — такой команды сервер не знает.
    Значения те же, что разобрал агент: у публикации это приложение, репозиторий, ветка, домен, коммит, папка и настройки запуска."""
    first, second, ref, domain, _, _, settings = (*values, *[None] * 7)[:7]
    if kind == "deploy":
        branches = allowed_branches(policy.repos, second or "")
        # Ветку называет дашборд, и верить ему нельзя: что коммит из неё, проверит github-deploy.sh.
        known = branches is not None and (not branches or not ref or ref in branches) and is_own_repo(first or "", second)
        found = ["deploy"] if known else ["deploy", "deploy_new"]
        # Человек мог отдать домен другому приложению, а за прежним он ещё записан: вернуть его — тоже смена.
        same = domain is not None and domain == current_domain(first) and read_domains().get(domain, first) == first
        found += [] if same else ["domain"]
        # Пусто — дашборд настроек не прислал, и действуют запомненные.
        return [*found, "app_settings"] if settings and settings != current_settings(first or "") else found
    if kind == "remove":
        return ["remove", "remove_data"] if second == "1" else ["remove"]
    if kind == "os_upgrade":
        return {"upgrade": ["os_upgrade"], "reboot": ["os_reboot"]}.get(first, [])
    if kind == "ssh_password":
        return {"closed": ["ssh_password_close"], "open": ["ssh_password_open"]}.get(first, [])
    return list(KINDS.get(kind, ()))


def new_source(policy, repo, ref):
    """Чего нет в списке разрешённых и какой командой это добавить; пусто — в списке всё есть."""
    branches = allowed_branches(policy.repos, repo)
    if branches is None:
        return f"репозитория {repo} нет в списке разрешённых. {ALLOW_HINT} {repo}"
    if branches and ref and ref not in branches:
        rule = f"{repo}#{ref}" if valid_branch(ref) else f"{repo}#ветка"
        return f"из {repo} разрешены только ветки: {', '.join(branches)}. {ALLOW_HINT} {rule}"
    return ""


def other_repo(app, repo):
    """Почему коду не дают данные приложения. Прежний репозиторий не называем: причину видит и дашборд."""
    known = "закреплено за другим репозиторием" if bound_repo(app) else "опубликовано неизвестно из какого репозитория"
    return (f"приложение {app} {known}, а код из {repo} получил бы его базу, файлы и переменные. Если приложение публиковали "
            f"вы и репозиторий меняете вы, разрешите это на самом сервере: sudo airlokctl repo bind {app} {repo}")


def decide(policy, kind, *values):
    """Ответ на команду дашборда — allow, ask или deny — и причина, если не allow."""
    if not policy.strict:
        return "allow", ""
    if kind not in KINDS:
        # repr: вид приходит снаружи, а причина попадает в терминал, журнал и дашборд.
        return "deny", (f"строгий режим: команда {repr(kind)[:60]} этому серверу незнакома, поэтому он её не выполнил. "
                        "Посмотреть, есть ли новая версия агента, можно на самом сервере: sudo /opt/airlok/recipes/update.sh")
    actions = requested(policy, kind, values)
    answer = max((policy.answer(a) for a in actions), key=ANSWERS.index, default="deny")
    if answer == "allow":
        return answer, ""
    asked = [a for a in actions if policy.answer(a) == answer]
    hint = HINT
    if "deploy_new" in asked:
        app, repo, ref = (*values, "", "", "")[:3]
        found = [new_source(policy, repo, ref), "" if is_own_repo(app, repo) else other_repo(app, repo)]
        hint = ". ".join(f"{text[0].upper()}{text[1:]}" if i else text for i, text in enumerate(filter(None, found)))
    titles = "; ".join(ACTIONS[a].title for a in asked)
    if answer == "ask":
        return answer, f"строгий режим: сначала нужно согласие человека на самом сервере ({titles})"
    if "deploy_new" in asked:
        return answer, f"строгий режим: {hint}"
    if asked == ["app_settings"]:
        return answer, (f"строгий режим: порт, постоянную папку и службу-сайт дашборду менять нельзя. Уберите их из дашборда («Настройки» → «Запуск») и опубликуйте "
                        f"снова, а задают их на самом сервере: sudo airlokctl settings {values[0]}")
    if "remove_data" in asked:
        return answer, f"строгий режим: удалять приложение вместе с данными из дашборда нельзя. {hint}"
    if policy.profile == "closed" and kind in REFUSED:
        return answer, f"строгий режим запрещает {REFUSED[kind]} на этом сервере. {hint}"
    return answer, f"строгий режим запрещает дашборду: {titles or 'такая команда'}. {hint}"


def device_keys():
    """Где лежат ключи, положенные через дашборд: включение режима их не убирает, это решает человек."""
    found = []
    for user in pwd.getpwall():
        path = os.path.join(user.pw_dir, ".ssh", "authorized_keys")
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                if any("airlok-device:" in line for line in f):
                    found.append(path)
        except OSError:
            continue
    return found


def dashboard_windows(proc="/proc"):
    """Процессы открытых из дашборда окон ИИ: агент запускает их как python3 …/recipes/aiterm.py relay …"""
    found = []
    for pid in filter(str.isdigit, os.listdir(proc)):
        try:
            with open(os.path.join(proc, pid, "cmdline"), "rb") as f:
                args = [os.fsdecode(a) for a in f.read().split(b"\0")]
        except OSError:
            continue
        if len(args) > 2 and args[2] == "relay" and os.path.basename(args[1]) in WINDOWS \
                and os.path.realpath(os.path.dirname(args[1])) == RECIPES:
            found.append(int(pid))
    return found


def close_dashboard_windows():
    """Закрывает окна ИИ и возвращает, сколько их было. Сами сессии остаются на сервере."""
    closed = set()
    for attempt in range(10):
        pids = dashboard_windows()
        # Первые две секунды смотрим и впустую: агент мог проверить политику за миг до её записи.
        if attempt > 3 and not pids:
            break
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL if pid in closed else signal.SIGTERM)
            except ProcessLookupError:
                continue
            closed.add(pid)
        time.sleep(0.5)
    return len(closed)


def service(*args):
    subprocess.run(["systemctl", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def show(path=POLICY):
    try:
        policy = read_policy(path)
    except PolicyError as e:
        print(f"Внимание: {e}")
        return
    print(f"Режим: {'строгий' if policy.strict else 'обычный'}")
    if not policy.strict:
        return
    print(f"Профиль: {PROFILES[policy.profile]}")
    repos = [r if "#" in r else f"{r} (любая ветка)" for r in policy.repos]
    print("Разрешённые репозитории: " + (", ".join(repos) or "нет"))
    for answer, title in (("allow", "Можно дашборду"), ("ask", "Только с вашего согласия"), ("deny", "Нельзя дашборду")):
        found = [f"  {name:<19} {a.title}" for name, a in ACTIONS.items() if policy.answer(name) == answer]
        if found:
            print("\n".join([f"{title}:", *found]))
    if any(policy.answer(name) == "ask" for name in ACTIONS):
        print("Запросы, которые ждут вашего ответа: sudo airlokctl approvals")
    if all(policy.answer(name) == "deny" for name in ACTIONS):
        print("Сейчас дашборду закрыто всё. Выбрать профиль: sudo /opt/airlok/recipes/strict.py enable --profile closed или confirm")
    print("Журнал всех команд дашборда: /var/log/airlok-commands.log")


def enable(args, path=POLICY):
    usage = "использование: strict.py enable [--profile closed|confirm] [--allow-repo РЕПОЗИТОРИЙ]…"
    profile, rules = None, []
    while args:
        if len(args) < 2 or args[0] not in ("--allow-repo", "--profile"):
            raise PolicyError(usage)
        if args[0] == "--allow-repo":
            rules.append(args[1])
        elif args[1] in ("closed", "confirm"):
            profile = args[1]
        else:
            raise PolicyError(usage)
        args = args[2:]
    notes = turn_on(profile, rules, path)
    show(path)
    for note in notes:
        print(note)


def forget_answers():
    import approvals  # здесь, а не наверху: approvals.py сам строится на этом файле
    approvals.forget()


def turn_on(profile=None, rules=(), path=POLICY):
    """Включает строгий режим и возвращает, что ещё сказать человеку."""
    def change(policy):
        repos = policy.repos
        for rule in rules:
            repos = add_rule(repos, rule)
        policy = policy._replace(strict=True, repos=repos)
        return policy._replace(profile=profile, actions={}) if profile else policy

    update_policy(change, path, repair=True)
    forget_answers()
    windows = close_dashboard_windows()
    # Логи приложений бывают с секретами, а опись ключей дашборду больше незачем.
    service("disable", "--now", "airlok-logs.service")
    service("start", "--no-block", "airlok-healthcheck.service")
    return [*([f"Закрыты окна ИИ, открытые из дашборда: {windows}. Сами сессии остались на сервере"] if windows else []),
            *(f"Внимание: в {key_file} остались ключи, положенные через дашборд. Если они не ваши, уберите их: "
              f"sudo sed -i '/airlok-device:/d' {key_file}" for key_file in device_keys())]


def turn_off(path=POLICY):
    update_policy(lambda policy: policy._replace(strict=False), path, repair=True)
    forget_answers()
    if os.path.exists("/etc/systemd/system/airlok-logs.service"):
        service("enable", "--now", "airlok-logs.service")
    service("start", "--no-block", "airlok-healthcheck.service")


def set_action(name, answer, path=POLICY):
    """Меняет одно правило и возвращает предупреждение, если оно опасное."""
    def change(policy):
        if not policy.strict:
            raise PolicyError("правила действуют только в строгом режиме, сначала включите его: strict.py enable")
        return policy._replace(profile="custom", actions={**{a: policy.answer(a) for a in ACTIONS}, name: answer})

    update_policy(change, path)
    forget_answers()
    if answer == "allow" and ACTIONS[name].confirm != "allow":
        return f"Внимание: если Airlok взломают, это сделают без вашего ведома: {ACTIONS[name].title}"
    return ""


def check(args):
    """Код 0 — только на ясное «можно»: агент выполняет команду по нему."""
    try:
        answer, why = decide(read_policy(), *args)
    except PolicyError as e:
        answer, why = "deny", str(e)
    if answer != "allow":
        print(why)
        sys.exit(ASK_CODE if answer == "ask" else 1)


def print_branches(repo):
    policy = read_policy()
    free = not policy.strict or policy.answer("deploy_new") == "allow"
    branches = [] if free else allowed_branches(policy.repos, repo)
    if branches is None:
        raise PolicyError(f"строгий режим: репозитория {repo} нет в списке разрешённых")
    print("\n".join(branches or ["*"]))


def print_claim(args):
    """Для app-deploy.sh: same — приложение этого репозитория, new — закрепить после успешной публикации."""
    try:
        app, repo = args
        print("same" if claim(app, repo) else "new")
    except (PolicyError, ValueError) as e:
        print(e)
        sys.exit(1)


def domain_command(command, args):
    try:
        if command == "hold-domain":
            hold_domains(args[0], args[1:])
        else:
            {"claim-domain": claim_domain, "give-domain": give_domain, "drop-domains": drop_domains}[command](*args)
    except (PolicyError, TypeError, IndexError) as e:
        print(e)
        sys.exit(1)


def main():
    args = sys.argv[1:]
    command = args[0] if args else ""
    if command == "check":
        check(args[1:])
        return
    if command == "claim":
        print_claim(args[1:])
        return
    if command in ("claim-domain", "hold-domain", "give-domain", "drop-domains"):
        domain_command(command, args[1:])
        return
    if command == "show":
        show()
        return
    if command == "answers":
        try:
            print(json.dumps(answers(read_policy())))
        except PolicyError as e:
            sys.exit(f"Ошибка: {e}")
        return
    if command not in ("enable", "disable", "allow", "deny", "set", "branches", "bind"):
        sys.exit(__doc__)
    if command != "branches" and os.geteuid() != 0:
        sys.exit("Ошибка: запустите через sudo")
    try:
        if command == "enable":
            enable(args[1:])
        elif command == "disable":
            turn_off()
            show()
        elif command == "set":
            if len(args) != 3:
                raise PolicyError("использование: strict.py set ДЕЙСТВИЕ allow|ask|deny")
            warning = set_action(args[1], args[2])
            show()
            if warning:
                print(warning)
        elif command == "bind":
            if len(args) != 3:
                raise PolicyError("использование: strict.py bind ПРИЛОЖЕНИЕ РЕПОЗИТОРИЙ")
            bind(args[1], args[2])
        else:
            if len(args) != 2:
                raise PolicyError(f"использование: strict.py {command} РЕПОЗИТОРИЙ")
            if command == "branches":
                print_branches(args[1])
                return
            rule = add_rule if command == "allow" else remove_rule
            update_policy(lambda policy: policy._replace(repos=rule(policy.repos, args[1])))
            show()
    except PolicyError as e:
        sys.exit(f"Ошибка: {e}")


if __name__ == "__main__":
    main()
