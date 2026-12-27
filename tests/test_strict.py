"""Строгий режим агента: python3 -m unittest discover tests

Запреты проверяются на самом сервере, поэтому тесты идут от лица недобросовестного дашборда.
"""
import ast
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
sys.path.insert(0, RECIPES)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import runset  # noqa: E402
import strict  # noqa: E402
from test_agent import HANDLE_FUNCS, PARSE_PY, agent_funcs, agent_globals  # noqa: E402

CID = "0192e000-0000-7000-8000-000000000001"


def server_shell():
    return subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4))"], capture_output=True).returncode == 0


class NormalizeTest(unittest.TestCase):
    def test_same_repo_one_record(self):
        for repo in ("Owner/Name", "owner/name", "https://github.com/Owner/Name", "https://github.com/owner/name.git", " owner/name ",
                     "Owner/Name.git", "git@github.com:Owner/Name.git"):
            self.assertEqual(strict.normalize(repo), "owner/name", repo)
        self.assertEqual(strict.normalize("https://gitflic.ru/project/a/b.git"), "https://gitflic.ru/project/a/b.git")

    def test_bad(self):
        for repo in ("", "owner", "a/b/c", "../x", "a/..", "owner/na me", "https://x.ru/a/../b.git", "http://x.ru/a/b.git", "a/b;reboot"):
            with self.assertRaises(strict.PolicyError, msg=repo):
                strict.normalize(repo)


class RefusalTest(unittest.TestCase):
    REPOS = ("owner/shop", "https://gitflic.ru/project/a/b.git")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patcher = mock.patch.object(strict, "APPS_ROOT", tmp.name)
        patcher.start()
        self.addCleanup(patcher.stop)

    def refuse(self, kind, first="", second="", is_strict=True):
        answer, why = strict.decide(strict.Policy(is_strict, self.REPOS), kind, first, second)
        return None if answer == "allow" else why

    def test_normal_mode_refuses_nothing(self):
        for kind in strict.KINDS:
            self.assertIsNone(self.refuse(kind, "shop", "other/repo", is_strict=False), kind)

    def test_access_to_the_server_is_closed(self):
        for kind in ("update", "ssh_keys", "ssh_password", "db_query", "data_move", "os_upgrade", "ai_setup", "ai_login", "ai_session"):
            self.assertIn("строгий режим", self.refuse(kind), kind)
        self.assertIn("строгий режим запрещает запросы к базе из дашборда на этом сервере.", self.refuse("db_query"))

    def test_empty_repo_is_refused(self):
        self.assertIsNotNone(self.refuse("deploy", "shop", ""))

    def test_deploy_only_from_allowed_repos(self):
        self.assertIsNone(self.refuse("deploy", "shop", "owner/shop"))
        self.assertIsNone(self.refuse("deploy", "shop", "Owner/Shop"), "GitHub не различает регистр")
        self.assertIsNone(self.refuse("deploy", "shop", "https://gitflic.ru/project/a/b.git"))
        for repo in ("attacker/shop", "owner/shop2", "https://evil.example/owner/shop.git", "owner/shop;reboot"):
            self.assertIn("нет в списке", self.refuse("deploy", "shop", repo), repo)

    def test_remove_keeps_data(self):
        self.assertIsNone(self.refuse("remove", "shop", "0"))
        self.assertIn("вместе с данными", self.refuse("remove", "shop", "1"))

    def test_restart_is_allowed(self):
        self.assertIsNone(self.refuse("restart", "shop", "1"))

    def test_unknown_kind_is_refused(self):
        for kind in ("", " ", "deploy ", "deploy\n", "Deploy", "ssh-keys", "ssh_keys_remove", "app_logs", "*", "-h", "деплой", "\udcff", "x" * 5000):
            why = self.refuse(kind, "shop", "owner/shop")
            self.assertIn("незнакома", why or "", repr(kind))
            self.assertTrue(why.isprintable(), repr(kind))
            self.assertLess(len(why), 300, repr(kind))
            self.assertIsNone(self.refuse(kind, "shop", "owner/shop", is_strict=False), repr(kind))


def copy_approvals(folder):
    """approvals.py рядом с поддельным strict.py; его файлы — в той же папке."""
    for name in ("approvals.py", "dbquery.py", "sshkeys.py"):
        with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
            text = f.read()
        for path in ("/var/lib/airlok/approvals", "/var/log", "/etc/systemd/system"):
            text = text.replace(f'"{path}', f'"{folder}{path}')
            os.makedirs(folder + path, exist_ok=True)
        with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
            f.write(text)


def parsed_kinds(source):
    """Виды команд в разборе агента: какие он узнаёт у дашборда и какие отдаёт дальше, в проверку политики."""
    known, passed = set(), set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == "kind":
            for value in node.comparators:
                known |= {ast.literal_eval(value)} if isinstance(value, ast.Constant) else set(ast.literal_eval(value))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "emit" \
                and ast.literal_eval(node.args[0]) == "ok":
            passed.add(ast.literal_eval(node.args[2]))
    return known, passed


class KindsTableTest(unittest.TestCase):
    """Новая команда агента обязана явно попасть в политику."""

    # Проверка политики видит эту команду как ssh_keys: так её отдаёт разбор.
    ALIASES = {"ssh_keys_remove": "ssh_keys"}

    def test_every_agent_command_is_in_the_table(self):
        known, passed = parsed_kinds(PARSE_PY)
        self.assertIn("deploy", known, "разбор команд в agent.sh изменился: тест его больше не понимает")
        table = set(strict.KINDS)
        self.assertEqual(passed, table, "виды команд в agent.sh и strict.py разошлись")
        self.assertEqual({self.ALIASES.get(kind, kind) for kind in known}, table, "виды команд в agent.sh и strict.py разошлись")

    def test_every_action_belongs_to_a_command(self):
        used = [action for actions in strict.KINDS.values() for action in actions]
        self.assertEqual(sorted({*used, "env", "logs"}), sorted(strict.ACTIONS), "у переменных и логов своей команды нет")
        self.assertEqual({k for k in strict.REFUSED}, {k for k, actions in strict.KINDS.items() if all(strict.ACTIONS[a].closed == "deny" for a in actions)})

    def test_forgotten_kind_is_noticed(self):
        new = 'if kind == "app_logs":\n    emit("ok", cid, "app_logs")\n'
        known, passed = parsed_kinds(PARSE_PY.replace('if kind == "remove":', new + 'if kind == "remove":', 1))
        self.assertIn("app_logs", known)
        self.assertIn("app_logs", passed)


DOMAIN = "shop.example.ru"
# Команда, значения от агента, ответы «Закрытого» и «С подтверждением», действия, от которых зависит ответ «Своего».
# Разрешены owner/shop (любая ветка) и owner/site#main. Приложения shop и site — из одноимённых репозиториев, дашборд уже
# назначил им домен DOMAIN; откуда приложение old, сервер не знает.
SETTINGS = '{"data":"/app/data","port":3001}'
TABLE = (
    ("разрешённый репозиторий", "deploy", ("shop", "owner/shop", "dev", DOMAIN), "allow", "allow", ("deploy",)),
    ("разрешённая ветка", "deploy", ("site", "Owner/Site", "main", DOMAIN), "allow", "allow", ("deploy",)),
    ("ветка не названа, её проверит github-deploy.sh", "deploy", ("site", "owner/site", "", DOMAIN), "allow", "allow", ("deploy",)),
    ("другая ветка", "deploy", ("site", "owner/site", "dev", DOMAIN), "deny", "ask", ("deploy", "deploy_new")),
    ("регистр ветки важен", "deploy", ("site", "owner/site", "Main", DOMAIN), "deny", "ask", ("deploy", "deploy_new")),
    ("ветка с переводом строки", "deploy", ("site", "owner/site", "main\n", DOMAIN), "deny", "ask", ("deploy", "deploy_new")),
    ("новый репозиторий", "deploy", ("shop", "evil/shop", "main", DOMAIN), "deny", "ask", ("deploy", "deploy_new")),
    ("новый репозиторий и домен", "deploy", ("shop", "evil/shop", "main", "evil.ru"), "deny", "ask", ("deploy", "deploy_new", "domain")),
    ("новый домен", "deploy", ("shop", "owner/shop", "main", "evil.ru"), "allow", "ask", ("deploy", "domain")),
    ("домен убрали", "deploy", ("shop", "owner/shop", "main", ""), "allow", "ask", ("deploy", "domain")),
    ("первая публикация без домена", "deploy", ("blog", "owner/shop", "main", ""), "allow", "allow", ("deploy",)),
    ("первая публикация с доменом", "deploy", ("blog", "owner/shop", "main", DOMAIN), "allow", "ask", ("deploy", "domain")),
    ("чужая папка вместо имени", "deploy", ("../apps/shop", "owner/shop", "main", DOMAIN), "deny", "ask", ("deploy", "deploy_new", "domain")),
    ("разрешённый репозиторий под именем чужого приложения", "deploy", ("shop", "owner/site", "main", DOMAIN), "deny", "ask", ("deploy", "deploy_new")),
    ("приложение неизвестно из какого репозитория", "deploy", ("old", "owner/shop", "main", ""), "deny", "ask", ("deploy", "deploy_new")),
    ("прежний агент домена не называет", "deploy", ("shop", "owner/shop"), "allow", "ask", ("deploy", "domain")),
    ("настройки запуска те же", "deploy", ("shop", "owner/shop", "main", DOMAIN, "a" * 40, "", SETTINGS), "allow", "allow", ("deploy",)),
    ("настроек запуска нет в команде", "deploy", ("shop", "owner/shop", "main", DOMAIN, "a" * 40, "", ""), "allow", "allow", ("deploy",)),
    ("другие настройки запуска", "deploy", ("shop", "owner/shop", "main", DOMAIN, "a" * 40, "", '{"port":5432}'), "deny", "ask", ("deploy", "app_settings")),
    ("настройки запуска убрали", "deploy", ("shop", "owner/shop", "main", DOMAIN, "a" * 40, "", "{}"), "deny", "ask", ("deploy", "app_settings")),
    ("настроек запуска не было и нет", "deploy", ("site", "owner/site", "main", DOMAIN, "a" * 40, "", "{}"), "allow", "allow", ("deploy",)),
    ("первые настройки запуска", "deploy", ("site", "owner/site", "main", DOMAIN, "a" * 40, "", SETTINGS), "deny", "ask", ("deploy", "app_settings")),
    ("перезапуск", "restart", ("shop", "1"), "allow", "allow", ("restart",)),
    ("перезапуск одной службы", "restart_part", ("shop", "worker"), "allow", "allow", ("restart",)),
    ("убрать, данные оставить", "remove", ("shop", "0"), "allow", "ask", ("remove",)),
    ("убрать с данными", "remove", ("shop", "1"), "deny", "deny", ("remove", "remove_data")),
    ("запрос к базе", "db_query", (), "deny", "ask", ("db_query",)),
    ("обновления системы", "os_upgrade", ("upgrade",), "deny", "allow", ("os_upgrade",)),
    ("перезагрузка", "os_upgrade", ("reboot",), "deny", "ask", ("os_reboot",)),
    ("незнакомое действие с системой", "os_upgrade", ("poweroff",), "deny", "deny", None),
    ("действие с системой не названо", "os_upgrade", (), "deny", "deny", None),
    ("обновление агента", "update", (), "deny", "ask", ("update",)),
    ("обновление агента до коммита", "update", ("a" * 40,), "deny", "ask", ("update",)),
    ("SSH-ключи", "ssh_keys", (), "deny", "ask", ("ssh_keys",)),
    ("закрыть вход по паролю", "ssh_password", ("closed", "root"), "deny", "ask", ("ssh_password_close",)),
    ("открыть вход по паролю", "ssh_password", ("open", "root"), "deny", "deny", ("ssh_password_open",)),
    ("незнакомый вход по паролю", "ssh_password", ("maybe", "root"), "deny", "deny", None),
    *((f"данные: {op}", "data_move", (op, "shop"), "deny", "deny", ("data_move",)) for op in ("export", "import", "resume", "backup", "restore")),
    ("настройка ИИ", "ai_setup", ("claude", "1"), "deny", "deny", ("ai_setup",)),
    ("вход в Claude", "ai_login", (), "deny", "deny", ("ai_login",)),
    ("сессия ИИ", "ai_session", ("attach", "shop"), "deny", "deny", ("ai_session",)),
    ("незнакомый вид", "app_logs", ("shop",), "deny", "deny", None),
    ("имя действия вместо вида", "os_reboot", (), "deny", "deny", None),
)
# Действия «только на сервере»: разрешить их дашборду нельзя и в своём профиле.
SERVER_ONLY = {"remove_data": "ask", "logs": "ask", "ssh_password_open": "ask", "data_move": "deny", "env": "deny",
               "ai_setup": "deny", "ai_login": "deny", "ai_session": "deny"}


class ProfilesTest(unittest.TestCase):
    """Таблица профилей из плана: каждая команда на каждый профиль."""

    REPOS = ("owner/shop", "owner/site#main")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patch = mock.patch.object(strict, "APPS_ROOT", tmp.name)
        patch.start()
        self.addCleanup(patch.stop)
        files = {"shop": {"git.repo": "owner/shop", "panel.domain": DOMAIN, "settings.json": SETTINGS}, "site": {"git.repo": "owner/site", "panel.domain": DOMAIN}, "old": {"user.env": ""}}
        for app, shared in files.items():
            os.makedirs(os.path.join(tmp.name, app, "shared"))
            for name, text in shared.items():
                with open(os.path.join(tmp.name, app, "shared", name), "w") as f:
                    f.write(text + "\n")
        self.domain = os.path.join(tmp.name, "shop", "shared", "panel.domain")

    def answer(self, profile, kind, values, actions=None):
        answer, why = strict.decide(strict.Policy(True, self.REPOS, profile, actions or {}), kind, *values)
        self.assertEqual(answer == "allow", not why, "отказ всегда с причиной")
        return answer

    def test_table(self):
        self.assertEqual({kind for _, kind, *_ in TABLE} - {"app_logs", "os_reboot"}, set(strict.KINDS), "в таблице есть все команды")
        for name, kind, values, closed, confirm, _ in TABLE:
            with self.subTest(name):
                self.assertEqual(self.answer("closed", kind, values), closed)
                self.assertEqual(self.answer("confirm", kind, values), confirm)
                self.assertEqual(strict.decide(strict.Policy(False, self.REPOS, "confirm"), kind, *values), ("allow", ""))

    def test_custom_profile_follows_its_own_rules(self):
        deny = dict.fromkeys(strict.ACTIONS, "deny")
        for name, kind, values, _, _, actions in TABLE:
            with self.subTest(name):
                self.assertEqual(self.answer("custom", kind, values), "deny", "действие без правила закрыто")
                self.assertEqual(self.answer("custom", kind, values, deny), "deny")
                if actions is None:
                    self.assertEqual(self.answer("custom", kind, values, dict.fromkeys(strict.ACTIONS, "allow")), "deny")
                    continue
                free = {**deny, **dict.fromkeys(actions, "allow")}
                self.assertEqual(self.answer("custom", kind, values, free), "allow", "других действий в команде нет")
                for action in actions:
                    for answer in ("ask", "deny"):
                        self.assertEqual(self.answer("custom", kind, values, {**free, action: answer}), answer, "решает самый строгий ответ")

    def test_server_only_actions(self):
        self.assertEqual({name: a.limit for name, a in strict.ACTIONS.items() if a.limit != "allow"}, SERVER_ONLY)
        for name, action in strict.ACTIONS.items():
            for profile in (action.closed, action.confirm):
                self.assertGreaterEqual(strict.ANSWERS.index(profile), strict.ANSWERS.index(action.limit), name)

    def test_unreadable_domain_is_a_change(self):
        with open(self.domain, "wb") as f:
            f.write(b"\xff\xfe")
        self.assertEqual(self.answer("confirm", "deploy", ("shop", "owner/shop", "main", "")), "ask")

    def test_settings_of_the_app_are_not_guessed(self):
        values = ("shop", "owner/shop", "main", DOMAIN, "a" * 40, "")
        with open(os.path.join(os.path.dirname(self.domain), "settings.json"), "wb") as f:
            f.write(b"\xff\xfe")
        self.assertEqual(self.answer("confirm", "deploy", (*values, SETTINGS)), "ask", "нынешних не прочитать — это изменение")
        answer, why = strict.decide(strict.Policy(True, self.REPOS), "deploy", *values, '{"port":5432}')
        self.assertEqual(answer, "deny")
        self.assertIn("Уберите их из дашборда", why, "пока они там, публикации будут останавливаться")
        self.assertTrue(why.endswith("на самом сервере: sudo airlokctl settings shop"), why)

    def test_same_words_for_the_same_settings(self):
        """Настройки сравниваются как текст: записанные runset.py и присланные дашбордом должны совпасть до знака."""
        settings = runset.clean({"port": 3001, "data": "/app/data/", "service": ""})
        runset.save("shop", settings)
        self.assertEqual(strict.current_settings("shop"), runset.dump(settings))
        self.assertIsNone(strict.current_settings("../shop"))

    def test_taking_back_a_domain_given_to_another_app_is_a_change(self):
        with mock.patch.object(strict, "read_domains", lambda: {DOMAIN: "site"}):
            self.assertEqual(self.answer("confirm", "deploy", ("shop", "owner/shop", "main", DOMAIN)), "ask")
            self.assertEqual(self.answer("confirm", "deploy", ("site", "owner/site", "main", DOMAIN)), "allow")

    def test_question_is_a_clear_refusal(self):
        policy = strict.Policy(True, self.REPOS, "confirm")
        answer, why = strict.decide(policy, "deploy", "site", "owner/site", "dev", "evil.ru")
        self.assertEqual(answer, "ask")
        for text in ("нужно согласие человека", "нового репозитория или ветки", "смена домена"):
            self.assertIn(text, why)
        self.assertNotIn("sudo", why, "команду с номером запроса называет approvals.py")
        for ref, rule in (("dev", "dev"), ("main;reboot", "ветка")):
            closed = strict.decide(policy._replace(profile="closed"), "deploy", "site", "owner/site", ref)[1]
            self.assertTrue(closed.endswith(f"airlokctl repo allow owner/site#{rule}"), closed)

    def test_other_repo_is_explained(self):
        policy = strict.Policy(True, self.REPOS)
        why = strict.decide(policy, "deploy", "shop", "Owner/Site", "main", DOMAIN)[1]
        self.assertIn("строгий режим: приложение shop закреплено за другим репозиторием", why)
        self.assertTrue(why.endswith("sudo airlokctl repo bind shop Owner/Site"), why)
        self.assertNotIn("owner/shop", why, "прежний репозиторий дашборду не называем")
        self.assertNotIn("списке", why)
        self.assertIn("неизвестно из какого", strict.decide(policy, "deploy", "old", "owner/shop", "main", "")[1])
        both = strict.decide(policy, "deploy", "shop", "evil/shop", "main", DOMAIN)[1]
        self.assertIn("airlokctl repo allow evil/shop. Приложение shop закреплено", both, "обе причины сразу, а не по очереди")


class AnswersTest(unittest.TestCase):
    """Команда answers: что агент рассказывает дашборду о правилах сервера."""

    def answers(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "policy.env")
            if text is not None:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
            out, err = io.StringIO(), None
            with mock.patch.object(strict, "read_policy", lambda read=strict.read_policy: read(path)), \
                    mock.patch.object(sys, "argv", ["strict.py", "answers"]), contextlib.redirect_stdout(out):
                try:
                    strict.main()
                except SystemExit as e:
                    err = e.code
            return out.getvalue(), err

    def test_strict_mode_answers_for_every_action(self):
        out, _ = self.answers("AIRLOK_MODE=strict\nALLOW_REPO=me/shop#main\n")
        got = json.loads(out)
        self.assertEqual(list(got), list(strict.ACTIONS))
        self.assertEqual((got["deploy"], got["update"]), ("allow", "deny"))
        self.assertNotIn("me/shop", out, "репозитории и ветки остаются на сервере")
        got = json.loads(self.answers("AIRLOK_MODE=strict\nPROFILE=custom\nACTION_update=allow\n")[0])
        self.assertEqual((got["update"], got["deploy"]), ("allow", "deny"))

    def test_normal_mode_has_nothing_to_say(self):
        self.assertEqual((self.answers(None), self.answers("AIRLOK_MODE=normal\n")), (("{}\n", None), ("{}\n", None)))

    def test_unclear_policy_prints_nothing(self):
        out, err = self.answers("AIRLOK_MODE=strict\nACTION_update=allow\n")
        self.assertEqual(out, "")
        self.assertTrue(err)

    def test_dashboard_accepts_names(self):
        for name in strict.ACTIONS:
            self.assertRegex(name, r"^[a-z_]{1,32}$", "другое имя дашборд отбросит")


class BindingTest(unittest.TestCase):
    """Данные приложения получает только код его же репозитория."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root, self.cache = os.path.join(tmp.name, "apps"), os.path.join(tmp.name, "git")
        os.makedirs(self.cache)
        self.policy = strict.Policy(True, ("owner/shop", "owner/other"))
        for name, value in (("APPS_ROOT", self.root), ("read_policy", lambda: self.policy)):
            patch = mock.patch.object(strict, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def path(self, name, app="shop"):
        return os.path.join(self.root, app, "shared", name)

    def put(self, name, data=b"x", app="shop"):
        os.makedirs(os.path.dirname(self.path(name, app)), exist_ok=True)
        with open(self.path(name, app), "wb") as f:
            f.write(data)

    def refused(self, repo, app="shop", msg=None):
        with self.assertRaises(strict.PolicyError, msg=msg):
            strict.claim(app, repo)
        self.assertEqual(strict.decide(self.policy, "deploy", app, repo)[0], "deny", msg)

    def test_first_publication_binds_the_app(self):
        self.assertTrue(strict.claim("shop", "Owner/Shop"))
        self.assertEqual(strict.bound_repo("shop"), "", "публикация остановилась, ничего не создав: имя ещё свободно")
        self.put("user.env")
        self.assertEqual(strict.bound_repo("shop"), "owner/shop")
        self.assertEqual(os.stat(self.path("git.repo")).st_mode & 0o777, 0o644)
        for repo in ("owner/shop", "OWNER/SHOP", "https://github.com/Owner/Shop.git", "git@github.com:owner/shop.git", "owner/shop.git"):
            self.assertTrue(strict.claim("shop", repo), repo)
        for repo in ("owner/other", "https://gitflic.ru/owner/shop.git", "owner/shop2", "owner", ""):
            self.refused(repo, msg=repo)

    def test_binding_lives_as_long_as_the_data(self):
        strict.claim("shop", "owner/shop")
        self.put("db.env")
        # app-remove.sh без --with-data оставляет только shared.
        self.refused("owner/other")
        subprocess.run(["rm", "-r", os.path.join(self.root, "shop")], check=True)
        self.assertTrue(strict.claim("shop", "owner/other"))

    def test_change_is_recorded_only_after_success(self):
        strict.bind("shop", "owner/shop")
        self.put("user.env")
        for self.policy in (strict.Policy(False), strict.Policy(True, (), "custom", {"deploy_new": "allow"})):
            self.assertFalse(strict.claim("shop", "owner/other"))
            self.assertEqual(strict.bound_repo("shop"), "owner/shop", "новая версия могла и не подняться")
        self.policy = strict.Policy(True, ("owner/other",), "confirm")
        with self.assertRaises(strict.PolicyError):
            strict.claim("shop", "owner/other")
        strict.bind("shop", "Owner/Other")
        self.assertTrue(strict.claim("shop", "owner/other"))

    def test_unclear_binding_opens_nothing(self):
        self.put("git.slug", b"owner__shop\n")
        for data in (b"", b"\n", b"owner/shop\r\n", b"Owner/Shop\n", b"owner/shop\nowner/other\n", b" owner/shop\n", b"\xff\n", b"owner/shop" * 500):
            self.put("git.repo", data)
            for repo in ("owner/shop", "owner/other"):
                self.refused(repo, msg=data)
        os.unlink(self.path("git.repo"))
        os.symlink("/nonexistent/repo", self.path("git.repo"))
        self.refused("owner/shop")
        strict.bind("shop", "owner/shop")
        self.assertFalse(os.path.islink(self.path("git.repo")))
        self.assertTrue(strict.claim("shop", "owner/shop"))

    def test_app_published_before_the_record(self):
        self.put("git.slug", b"Owner__Shop\n")
        self.assertEqual(strict.decide(self.policy, "deploy", "shop", "owner/shop", "main", "")[0], "allow")
        self.refused("owner/other")
        self.assertFalse(os.path.exists(self.path("git.repo")), "проверка ничего не записывает")
        self.assertTrue(strict.claim("shop", "owner/shop"))
        self.assertEqual(strict.bound_repo("shop"), "owner/shop")

    def test_ambiguous_slug_is_not_trusted(self):
        self.put("git.slug", b"gitflic.ru__a__b__c\n")
        for repo in ("https://gitflic.ru/a/b__c.git", "https://gitflic.ru/a__b/c.git"):
            self.refused(repo, msg=repo)
        self.assertTrue(strict.claim("shop", "https://gitflic.ru/a/b/c.git"))

    def test_underscore_next_to_a_slash_is_ambiguous(self):
        self.put("git.slug", b"gitflic.ru__team___app\n")
        for repo in ("https://gitflic.ru/team/_app.git", "https://gitflic.ru/team_/app.git"):
            self.refused(repo, msg=repo)

    def test_release_commit_proves_nothing(self):
        self.put("user.env")
        os.symlink(f"/srv/apps/shop/releases/{'a' * 12}", os.path.join(self.root, "shop", "current"))
        self.refused("owner/shop", msg="историю чужого репозитория можно положить веткой в свой")

    def test_draft_of_the_record_is_not_data(self):
        self.put("git.repo.x1y2")
        self.assertTrue(strict.claim("shop", "owner/shop"))
        self.assertEqual(strict.bound_repo("shop"), "")

    def test_command_for_the_recipe(self):
        def run(*args):
            with mock.patch("builtins.print") as out:
                try:
                    strict.print_claim(args)
                except SystemExit as e:
                    return e.code, str(out.call_args[0][0])
            return 0, out.call_args[0][0]
        self.assertEqual(run("shop", "owner/shop"), (0, "same"))
        self.put("user.env")
        self.assertEqual(run("shop", "owner/other")[0], 1)
        self.assertEqual(run("shop")[0], 1)
        self.policy = strict.Policy()
        self.assertEqual(run("shop", "owner/other"), (0, "new"))


@unittest.skipUnless(server_shell(), "нужен bash 4+, как на сервере")
class ClaimSourceTest(unittest.TestCase):
    """app-deploy.sh ещё раз решает под замком публикации, кому достанутся данные приложения."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.policy = tmp.name, os.path.join(tmp.name, "policy.env")
        self.shared = os.path.join(tmp.name, "apps", "shop", "shared")
        os.makedirs(self.shared)
        with open(os.path.join(RECIPES, "strict.py"), encoding="utf-8") as f:
            source = f.read().replace('"/etc/airlok/policy.env"', repr(self.policy)).replace('"/srv/apps"', repr(os.path.join(tmp.name, "apps"))).replace("os.geteuid() != 0", "False")
        with open(os.path.join(tmp.name, "strict.py"), "w", encoding="utf-8") as f:
            f.write(source)
        copy_approvals(tmp.name)
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            self.body = f.read()
        self.funcs = "\n".join(re.search(rf"^{name}\(\) \{{\n.*?^\}}", self.body, re.S | re.M).group(0) for name in ("claim_source", "save_source", "save_git_slug"))

    def deploy(self, repo, works=True):
        script = (f'source "$1"\n{self.funcs}\nRECIPES_DIR={self.dir!r} POLICY_CONF={self.policy!r} APP_NAME=shop APP_DIR={self.dir!r}/apps/shop\n'
                  'claim_source; ((SOURCE_CHANGED)) || save_git_slug; echo BUILD; touch "$APP_DIR/shared/user.env"; [[ $2 == True ]] || exit 0; save_source')
        env = {**os.environ, "AIRLOK_GIT_REPO": repo, "AIRLOK_GIT_SLUG": repo.replace("/", "__")}
        return subprocess.run(["bash", "-c", script, "bash", os.path.join(RECIPES, "lib.sh"), str(works)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout

    def saved(self):
        out = []
        for name in ("git.repo", "git.slug"):
            with open(os.path.join(self.shared, name), encoding="utf-8") as f:
                out.append(f.read().strip())
        return out

    def test_strict_mode(self):
        strict.write_policy(strict.Policy(True, ("owner/shop", "owner/other")), self.policy)
        self.assertIn("BUILD", self.deploy("owner/shop"))
        out = self.deploy("owner/other")
        self.assertNotIn("BUILD", out)
        self.assertIn("Ошибка: строгий режим: приложение shop закреплено за другим", out)
        self.assertIn("BUILD", self.deploy("Owner/Shop"))
        with open(os.path.join(self.dir, "strict.py"), "w") as f:
            f.write("raise SystemExit(3)\n")
        self.assertNotIn("BUILD", self.deploy("owner/shop"), "сбой проверки — отказ")

    def test_normal_mode_only_remembers(self):
        self.assertEqual(self.deploy("owner/shop"), "BUILD\n")
        self.assertEqual(self.deploy("owner/other", works=False), "BUILD\n")
        self.assertEqual(self.saved(), ["owner/shop", "owner__shop"], "новая версия не поднялась")
        self.assertEqual(self.deploy("owner/other"), "BUILD\n")
        self.assertEqual(self.saved(), ["owner/other", "owner__other"])
        self.assertIn("BUILD", self.deploy("../x"), "запись не удалась, а публикация идёт")
        with open(os.path.join(self.dir, "strict.py"), "w") as f:
            f.write("raise SystemExit(3)\n")
        self.assertIn("BUILD", self.deploy("owner/shop"))

    def test_folder_on_the_server_changes_nothing(self):
        strict.write_policy(strict.Policy(True), self.policy)
        self.assertEqual(self.deploy(""), "BUILD\n")
        self.assertFalse(os.path.exists(os.path.join(self.shared, "git.repo")))

    def test_order_in_the_recipe(self):
        main = self.body[self.body.index("\nmain() {"):]
        order = [main.index(f"\n\t{step}") for step in ('app_lock "$APP_NAME" deploy', "claim_source", "layout", "secrets", "build\n", "deploy\n", "save_source")]
        self.assertEqual(order, sorted(order))


class DomainTest(unittest.TestCase):
    """Домен вместе с посетителями не уходит приложению из другого репозитория."""

    DOMAIN = "shop.ru"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.apps, self.domains = tmp.name, os.path.join(tmp.name, "apps"), os.path.join(tmp.name, "domains")
        self.policy = os.path.join(tmp.name, "policy.env")
        self.strict = strict.Policy(True, ("owner/shop", "owner/blog"))
        for name, value in (("APPS_ROOT", self.apps), ("DOMAINS", self.domains), ("read_policy", lambda: self.strict)):
            patch = mock.patch.object(strict, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        for app in ("shop", "blog"):
            self.app(app, f"owner/{app}")

    def app(self, name, repo):
        os.makedirs(os.path.join(self.apps, name, "shared", "backups"))
        strict.bind(name, repo)

    def refused(self, app="blog", repo="owner/blog", domain=DOMAIN):
        with self.assertRaises(strict.PolicyError) as e:
            strict.claim_domain(app, repo, domain)
        return str(e.exception)

    def test_domain_stays_with_the_app(self):
        strict.claim_domain("shop", "owner/shop", self.DOMAIN)
        strict.give_domain("shop", self.DOMAIN)
        why = self.refused()
        self.assertIn("закреплён за приложением shop", why)
        self.assertTrue(why.endswith("sudo airlokctl domain bind blog shop.ru"), why)
        strict.claim_domain("shop", "owner/shop", self.DOMAIN)
        strict.claim_domain("blog", "owner/blog", "blog.ru")
        strict.hold_domains("blog", [self.DOMAIN])
        self.refused()
        strict.give_domain("blog", self.DOMAIN)
        strict.claim_domain("blog", "owner/blog", self.DOMAIN)
        self.refused("shop", "owner/shop")

    def test_apps_of_one_repo_exchange_domains(self):
        self.app("api", "owner/shop")
        strict.give_domain("shop", self.DOMAIN)
        strict.claim_domain("api", "Owner/Shop", self.DOMAIN)
        self.refused("api", "owner/blog")

    def test_name_does_not_bring_old_domains_back(self):
        strict.give_domain("shop", self.DOMAIN)
        strict.give_domain("blog", "blog.ru")
        subprocess.run(["rm", "-r", os.path.join(self.apps, "shop")], check=True)
        strict.drop_domains("shop")
        self.app("shop", "owner/blog")
        self.assertEqual(strict.read_domains(), {"blog.ru": "blog"})

    def test_only_free_domains_are_held(self):
        strict.give_domain("blog", "www.shop.ru")
        strict.hold_domains("shop", ["shop.ru", "www.shop.ru", "_", "*.shop.ru", "~^x$", "localhost", "shop-.1-2-3-4.sslip.io"])
        self.assertEqual(strict.read_domains(), {"shop.ru": "shop", "www.shop.ru": "blog", "shop-.1-2-3-4.sslip.io": "shop"})

    def test_record_lives_as_long_as_the_data(self):
        strict.give_domain("shop", self.DOMAIN)
        subprocess.run(["rm", "-r", os.path.join(self.apps, "shop")], check=True)
        strict.claim_domain("blog", "owner/blog", self.DOMAIN)
        strict.hold_domains("blog", [self.DOMAIN])
        self.assertEqual(strict.read_domains(), {self.DOMAIN: "blog"})

    def test_profiles(self):
        strict.give_domain("shop", self.DOMAIN)
        rules = {name: "deny" for name in strict.ACTIONS}
        for self.strict in (strict.Policy(True, (), "confirm"), strict.Policy(True, (), "custom", {**rules, "domain": "allow"}),
                            strict.Policy(True, (), "custom", {**rules, "deploy_new": "allow"})):
            self.refused()
        for self.strict in (strict.Policy(False), strict.Policy(True, (), "custom", {**rules, "deploy_new": "allow", "domain": "allow"})):
            strict.claim_domain("blog", "owner/blog", self.DOMAIN)

    def test_unclear_record_opens_nothing(self):
        for data in (b"shop.ru\n", b"shop.ru  shop\n", b"shop.ru shop extra\n", b"SHOP.ru shop\n", b"shop.ru ../x\n", b"shop.ru shop\r\n", b"\xff\n",
                     b"shop.ru shop\nshop.ru blog\n"):
            with open(self.domains, "wb") as f:
                f.write(data)
            self.refused()
            with self.assertRaises(strict.PolicyError, msg=data):
                strict.give_domain("blog", self.DOMAIN)
        os.unlink(self.domains)
        for app, domain in (("shop", "shop.ru\n"), ("shop", "a b.ru"), ("shop", ""), ("shop", "shop.ru blog"), ("../x", "shop.ru"), ("shop", "*.shop.ru")):
            with self.assertRaises(strict.PolicyError, msg=domain):
                strict.give_domain(app, domain)
        self.assertFalse(os.path.exists(self.domains))

    def test_name_with_a_domain_is_not_free(self):
        """Человек закрепил домен за приложением, которое ещё не вышло: имя с доменом не достанется другому репозиторию."""
        strict.bind("new", "owner/shop")
        self.assertEqual(strict.bound_repo("new"), "")
        strict.give_domain("new", self.DOMAIN)
        self.assertEqual(strict.bound_repo("new"), "owner/shop")
        with self.assertRaises(strict.PolicyError):
            strict.claim("new", "owner/blog")

    def recipe(self, name, served, *, repo, domain=DOMAIN, call="hold_domains \"$APP_NAME\"; claim_domain; echo BUILD; domain_record give-domain \"$APP_NAME\" \"$APP_DOMAIN\""):
        if not server_shell():
            self.skipTest("нужен bash 4+, как на сервере")
        """Функции app-deploy.sh с настоящим strict.py; served — домен из нынешнего конфига сайта."""
        with open(os.path.join(RECIPES, "strict.py"), encoding="utf-8") as f:
            source = f.read()
        for old, new in (("/etc/airlok/policy.env", self.policy), ("/srv/apps", self.apps), ("/etc/airlok/domains", self.domains)):
            source = source.replace(f'"{old}"', repr(new))
        with open(os.path.join(self.dir, "strict.py"), "w", encoding="utf-8") as f:
            f.write(source)
        copy_approvals(self.dir)
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            body = f.read()
        sites = os.path.join(self.dir, "sites")
        os.makedirs(sites, exist_ok=True)
        conf = os.path.join(sites, f"airlok-{name}.conf")
        if served:
            with open(conf, "w") as f:
                f.write(f"server {{\n    server_name {served};\n}}\n")
        with open(os.path.join(RECIPES, "lib.sh"), encoding="utf-8") as f:
            hold = re.search(r"^hold_domains\(\) \{\n.*?^\}", f.read(), re.S | re.M).group(0).replace("/etc/nginx/sites-enabled", sites)
        script = "\n".join(['source "$1"; set -euo pipefail', hold, re.search(r"^claim_domain\(\) \{\n.*?^\}", body, re.S | re.M).group(0),
                            f"RECIPES_DIR={self.dir!r} POLICY_CONF={self.policy!r} APP_NAME={name} APP_DOMAIN={domain}", call])
        return subprocess.run(["bash", "-c", script, "bash", os.path.join(RECIPES, "lib.sh")], env={**os.environ, "AIRLOK_GIT_REPO": repo},
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout

    def test_dashboard_moves_a_domain_published_before(self):
        """Приложение опубликовано до записей. Дашборд переводит его на другой адрес, а домен называет в публикации чужого."""
        strict.write_policy(self.strict, self.policy)
        self.assertEqual(self.recipe("shop", self.DOMAIN, repo="owner/shop", domain="other.ru"), "BUILD\n")
        self.assertEqual(strict.read_domains(), {self.DOMAIN: "shop", "other.ru": "shop"})
        out = self.recipe("blog", "blog.ru", repo="owner/blog")
        self.assertNotIn("BUILD", out)
        self.assertIn("Ошибка: строгий режим: домен shop.ru закреплён", out)
        self.assertEqual(self.recipe("blog", "blog.ru", repo=""), "BUILD\n", "папку публикует человек на сервере")
        self.assertEqual(strict.read_domains()[self.DOMAIN], "blog")

    def test_every_name_of_the_site_is_held(self):
        strict.write_policy(self.strict, self.policy)
        self.recipe("shop", "Shop.ru www.shop.ru *.shop.ru", repo="owner/shop", domain="other.ru")
        self.assertEqual(strict.read_domains(), {self.DOMAIN: "shop", "www.shop.ru": "shop", "other.ru": "shop"})
        self.assertIn("закреплён за приложением shop", self.recipe("blog", "", repo="owner/blog", domain="www.shop.ru"))

    def test_name_with_a_trailing_dash(self):
        strict.write_policy(self.strict, self.policy)
        self.app("shop-", "owner/shop")
        self.assertEqual(self.recipe("shop-", "", repo="owner/shop", domain="shop-.1-2-3-4.sslip.io"), "BUILD\n")

    def test_removed_app_keeps_its_domains(self):
        """app-remove.sh: без --with-data домен остаётся за приложением, а отказ приходит до остановки контейнеров."""
        with open(os.path.join(RECIPES, "app-remove.sh"), encoding="utf-8") as f:
            main = f.read()
        main = main[main.index("\nmain() {"):]
        self.assertLess(main.index('((WITH_DATA)) || hold_domains "$NAME"'), main.index("stop_jobs"))
        self.assertLess(main.index("remove_files"), main.index("drop-domains"))
        strict.write_policy(self.strict, self.policy)
        call = 'hold_domains "$APP_NAME"; echo STOPPED'
        self.assertEqual(self.recipe("shop", self.DOMAIN, repo="", call=call), "STOPPED\n")
        self.assertEqual(strict.read_domains(), {self.DOMAIN: "shop"})
        with open(self.domains, "w") as f:
            f.write("мусор\n")
        out = self.recipe("shop", self.DOMAIN, repo="", call=call)
        self.assertNotIn("STOPPED", out)
        self.assertIn("записан непонятно", out)
        strict.write_policy(strict.Policy(), self.policy)
        self.assertIn("STOPPED", self.recipe("shop", self.DOMAIN, repo="", call=call))

    def test_recipe_in_normal_mode_only_remembers(self):
        strict.write_policy(strict.Policy(), self.policy)
        self.recipe("shop", "", repo="owner/shop")
        self.assertEqual(self.recipe("blog", "", repo="owner/blog"), "BUILD\n")
        self.assertEqual(strict.read_domains(), {self.DOMAIN: "blog"})
        self.assertEqual(self.recipe("blog", "_", repo="owner/blog"), "BUILD\n", "конфиг, правленный руками")
        with open(self.domains, "w") as f:
            f.write("мусор\n")
        out = self.recipe("blog", "", repo="owner/blog")
        self.assertIn("BUILD", out)
        self.assertIn("не записали, чей это домен", out)

    def test_failed_check_is_a_refusal(self):
        strict.write_policy(self.strict, self.policy)
        with open(self.domains, "w") as f:
            f.write("мусор\n")
        for served, domain in (("", self.DOMAIN), (self.DOMAIN, "other.ru")):
            out = self.recipe("shop", served, repo="owner/shop", domain=domain)
            self.assertNotIn("BUILD", out)
            self.assertIn("записан непонятно", out)

    def test_order_in_the_recipe(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            main = f.read()
        main = main[main.index("\nmain() {"):]
        steps = ('app_lock "$APP_NAME" deploy', "claim_source\n", 'hold_domains "$APP_NAME"\n', "ensure_domain_free\n", "claim_domain\n", "build\n", "nginx_lock\n",
                 "ensure_domain_free\n", "claim_domain\n", "nginx_site\n", "domain_record give-domain", "nginx_unlock\n")
        at = 0
        for step in steps:
            at = main.index(f"\t{step}", at) + 1


class RepoRulesTest(unittest.TestCase):
    def test_branches(self):
        repos = ("owner/shop", "owner/site#main", "owner/site#release/1.x", "owner/both", "owner/both#main", "owner/bad#", "owner/bad2#a b", "Owner/Case")
        for repo, want in (("owner/shop", []), ("https://github.com/Owner/Shop.git", []), ("owner/site", ["main", "release/1.x"]),
                           ("owner/both", ["main"]), ("owner/bad", None), ("owner/bad2", None), ("owner/case", None), ("owner/none", None), ("", None), ("a/b#main", None)):
            self.assertEqual(strict.allowed_branches(repos, repo), want, repo)
        self.assertIsNone(strict.allowed_branches(("owner/bad", "owner/bad#"), "owner/bad"), "испорченная ветка не значит «любая»")

    def test_branch_in_a_rule_is_checked(self):
        for rule in ("owner/shop#", "owner/shop#a b", "owner/shop#a..b", "owner/shop#/a", "owner/shop#a/", "owner/shop#a//b", "owner/shop#main\nx",
                     "owner/shop#-x", "owner/shop#ветка", "owner/shop#a#b", "#main"):
            with self.assertRaises(strict.PolicyError, msg=rule):
                strict.split_rule(rule)
        self.assertEqual(strict.split_rule(" https://github.com/Owner/Shop.git#Feature/X-1 "), ("owner/shop", "Feature/X-1"))
        self.assertEqual(strict.split_rule("https://gitflic.ru/project/a/b.git#main"), ("https://gitflic.ru/project/a/b.git", "main"))

    def test_add_and_remove(self):
        repos = strict.add_rule(("owner/shop", "a/b"), "owner/shop#main")
        self.assertEqual(repos, ("a/b", "owner/shop#main"), "ограничение веткой заменяет правило «любая»")
        repos = strict.add_rule(repos, "owner/shop#dev")
        self.assertEqual(strict.allowed_branches(repos, "owner/shop"), ["main", "dev"])
        self.assertEqual(strict.remove_rule(repos, "owner/shop#main"), ("a/b", "owner/shop#dev"))
        self.assertEqual(strict.remove_rule(repos, "Owner/Shop"), ("a/b",))
        self.assertEqual(strict.add_rule(repos, "owner/shop"), ("a/b", "owner/shop"))
        with self.assertRaises(strict.PolicyError):
            strict.remove_rule(("owner/shop",), "owner/shop#main")


UNCLEAR_MODES = (b"AIRLOK_MODE=strict\r", b" AIRLOK_MODE=strict", b"AIRLOK_MODE=strict ", b"AIRLOK_MODE = strict", b'AIRLOK_MODE="strict"',
                 b"AIRLOK_MODE=Strict", b"export AIRLOK_MODE=strict", b"AIRLOK_MODE=strict # x", b"\xef\xbb\xbfAIRLOK_MODE=strict",
                 b"AIRLOK_MODE=strict\0", b"AIRLOK_MODE=normal\0", b"AIRLOK_MODE=normal\r", b"AIRLOK_MODE=Normal", b"AIRLOK_MODE=", b"AIRLOK_MODE=strict\nAIRLOK_MODE=normal",
                 b"AIRLOK_MODE=normal\nAIRLOK_MODE=normal", b"\xc2\xa0# AIRLOK_MODE=normal\nAIRLOK_MODE=normal", b"# AIRLOK_MODE=strict", b"")
UNCLEAR_RULES = (b"PROFILE=", b"PROFILE=open", b"PROFILE=Confirm", b" PROFILE=confirm", b"PROFILE=confirm\r", b"PROFILE=closed\nPROFILE=confirm",
                 b"profile=confirm", b"Profile=confirm", b"PROFIL=confirm", b"PROFILE = confirm", b"PROFILE:confirm", b"action_remove=deny", b"ACTIONS_remove=deny",
                 b"ACTION_update=allow", b"PROFILE=closed\nACTION_update=allow", b"PROFILE=confirm\nACTION_update=allow",
                 *(b"PROFILE=custom\n" + rule for rule in (
                     b"ACTION_update=yes", b"ACTION_update=", b"ACTION_update", b"ACTION_update=allow ", b" ACTION_update=allow", b"ACTION_UPDATE=allow",
                     b"ACTION_=allow", b"ACTION_everything=allow", b"XACTION_update=allow", b"ACTION_update=deny\nACTION_update=allow",
                     *(f"ACTION_{name}=allow".encode() for name in SERVER_ONLY), b"ACTION_ai_setup=ask", b"ACTION_data_move=ask", b"ACTION_env=ask")))


class PolicyFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "airlok", "policy.env")
        os.makedirs(os.path.dirname(self.path))

    def save(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def saved(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read()

    def shell_is_strict(self, script=os.path.join(RECIPES, "lib.sh")):
        with open(script, encoding="utf-8") as f:
            func = re.search(r"^strict_mode\(\) \{\n.*?^\}", f.read(), re.S | re.M).group(0)
        return subprocess.run(["bash", "-c", f"set -euo pipefail\n{func}\nPOLICY_CONF=$1; if strict_mode; then exit 0; fi; exit 7", "bash", self.path]).returncode == 0

    def test_no_file_is_normal_mode(self):
        self.assertEqual(strict.read_policy(self.path), strict.Policy())
        self.assertFalse(strict.is_strict(self.path))
        self.assertFalse(self.shell_is_strict())

    def test_round_trip(self):
        for policy in (strict.Policy(True, ("a/a", "b/b#main")), strict.Policy(False, ("a/a",)), strict.Policy(True, (), "confirm"),
                       strict.Policy(True, (), "custom", {name: strict.ACTIONS[name].limit for name in strict.ACTIONS})):
            strict.write_policy(policy, self.path)
            self.assertEqual(strict.read_policy(self.path), policy)
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o644)
        strict.write_policy(strict.Policy(True, ("b/b", "a/a", "a/a")), self.path)
        self.assertEqual(strict.read_policy(self.path).repos, ("a/a", "b/b"))

    def test_file_of_the_previous_version_is_closed(self):
        self.save("# Строгий режим агента Airlok.\nAIRLOK_MODE=strict\nALLOW_REPO=owner/shop\nДРУГОЕ=x\n".encode())
        self.assertEqual(strict.read_policy(self.path), strict.Policy(True, ("owner/shop",), "closed"))

    def refused(self, line):
        with self.assertRaises(strict.PolicyError, msg=line):
            strict.read_policy(self.path)
        self.assertTrue(strict.is_strict(self.path), line)

    def test_unclear_mode_is_strict_everywhere(self):
        for line in UNCLEAR_MODES:
            self.save(line + b"\nALLOW_REPO=a/a\n")
            self.refused(line)
            self.assertTrue(self.shell_is_strict(), line)

    def test_unclear_rules_open_nothing(self):
        for rules in UNCLEAR_RULES:
            self.save(b"AIRLOK_MODE=strict\nALLOW_REPO=a/a\n" + rules + b"\n")
            self.refused(rules)
            self.assertTrue(self.shell_is_strict(), rules)
            repaired = self.enable()
            self.assertEqual((repaired.repos, {repaired.answer(a) for a in strict.ACTIONS}), (("a/a",), {"deny"}), rules)

    def test_rules_do_not_matter_in_normal_mode(self):
        for rules in UNCLEAR_RULES:
            self.save(b"AIRLOK_MODE=normal\n" + rules + b"\n")
            self.assertEqual((strict.is_strict(self.path), self.shell_is_strict()), (False, False), rules)
            self.assertEqual(strict.decide(strict.read_policy(self.path), "update")[0], "allow", rules)
            policy = self.enable()
            self.assertEqual({policy.answer(a) for a in strict.ACTIONS}, {"deny"}, "включение не угадывает правила")

    def test_unreadable_file_is_strict(self):
        self.save(b"AIRLOK_MODE=strict\n\xff\xfe\n")
        self.refused("не UTF-8")
        self.assertTrue(self.shell_is_strict())
        self.save(b"AIRLOK_MODE=normal\n# \xff\n")
        self.refused("не UTF-8")
        self.assertTrue(self.shell_is_strict())
        os.unlink(self.path)
        os.symlink("/nonexistent/policy.env", self.path)
        self.refused("битая ссылка")
        self.assertTrue(self.shell_is_strict())
        self.assertEqual(self.enable(), strict.Policy(True))
        os.unlink(self.path)
        os.mkdir(self.path)
        self.refused("папка вместо файла")
        with self.assertRaises(strict.PolicyError):
            self.enable()
        self.assertTrue(self.shell_is_strict())

    def test_shell_agrees_when_the_mode_is_clear(self):
        for on in (True, False):
            strict.write_policy(strict.Policy(on, ("a/a",), "confirm"), self.path)
            self.assertEqual(self.shell_is_strict(), on)

    def test_installer_reads_the_mode_the_same_way(self):
        found = []
        for path in ("install.sh", "recipes/lib.sh"):
            with open(os.path.join(RECIPES, "..", path), encoding="utf-8") as f:
                source = f.read()
            found.append([re.search(p, source, re.S | re.M).group(0) for p in (r"^strict_mode\(\) \{\n.*?^\}", r"^POLICY_CONF=.*?$")])
        self.assertEqual(*found)

    def test_set_starts_from_the_current_profile(self):
        strict.write_policy(strict.Policy(True, ("a/a",), "confirm"), self.path)
        with mock.patch("builtins.print"):
            strict.set_action("db_query", "allow", self.path)
        policy = strict.read_policy(self.path)
        self.assertEqual((policy.profile, policy.repos), ("custom", ("a/a",)))
        self.assertEqual({a: policy.answer(a) for a in strict.ACTIONS}, {**{a: r.confirm for a, r in strict.ACTIONS.items()}, "db_query": "allow"})

    def test_set_refuses_and_keeps_the_file(self):
        strict.write_policy(strict.Policy(True, (), "confirm"), self.path)
        before = self.saved()
        for name, answer in (*((name, "allow") for name in SERVER_ONLY), ("env", "ask"), ("nothing", "deny"), ("update", "maybe"), ("update\nACTION_ssh_keys", "allow")):
            with self.assertRaises(strict.PolicyError, msg=name), mock.patch("builtins.print"):
                strict.set_action(name, answer, self.path)
        self.assertEqual(self.saved(), before)
        strict.write_policy(strict.Policy(False), self.path)
        with self.assertRaises(strict.PolicyError):
            strict.set_action("update", "deny", self.path)

    def enable(self, *args):
        with mock.patch.object(strict, "service"), mock.patch.object(strict, "device_keys", return_value=[]), mock.patch("builtins.print"), \
                mock.patch.object(strict, "close_dashboard_windows", return_value=0):
            strict.enable(list(args), self.path)
        return strict.read_policy(self.path)

    def test_enable_keeps_the_profile_and_repairs_a_broken_file(self):
        self.assertEqual(self.enable("--allow-repo", "Owner/Shop#main"), strict.Policy(True, ("owner/shop#main",), "closed"))
        self.assertEqual(self.enable("--profile", "confirm").profile, "confirm")
        self.assertEqual(self.enable().profile, "confirm")
        for rules, profile in ((b"", "closed"), (b"PROFILE=closed\n", "closed"), (b"PROFILE=confirm\n", "confirm")):
            self.save(b"AIRLOK_MODE=Strict\nALLOW_REPO=a/a\n" + rules)
            self.assertEqual(self.enable(), strict.Policy(True, ("a/a",), profile), "ясно записанный профиль остаётся")
        for args in (("--profile", "custom"), ("--profile", "open"), ("--profile",), ("--allow-repo", "a/b#")):
            before = self.saved()
            with self.assertRaises(strict.PolicyError, msg=args):
                self.enable(*args)
            self.assertEqual(self.saved(), before)

    def test_simultaneous_changes_are_not_lost(self):
        strict.write_policy(strict.Policy(True), self.path)
        code = "import sys; sys.path.insert(0, sys.argv[1]); import strict\n" \
               "for i in range(5): strict.update_policy(lambda p: p._replace(repos=strict.add_rule(p.repos, f'owner/r{sys.argv[3]}-{i}')), sys.argv[2])"
        jobs = [subprocess.Popen([sys.executable, "-c", code, RECIPES, self.path, str(n)]) for n in range(6)]
        while any(p.poll() is None for p in jobs):
            self.assertTrue(strict.read_policy(self.path).strict, "файл виден только целиком")
        self.assertEqual([p.returncode for p in jobs], [0] * 6)
        self.assertEqual(len(strict.read_policy(self.path).repos), 30)
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.path))), ["policy.env", "policy.env.lock"], "временных файлов не осталось")
        self.assertEqual(os.stat(self.path + ".lock").st_mode & 0o777, 0o600, "замок не должен взять любой пользователь сервера")

    def test_failed_write_keeps_the_old_file(self):
        strict.write_policy(strict.Policy(True, ("a/a",)), self.path)
        before = self.saved()
        with mock.patch.object(strict.os, "replace", side_effect=OSError("диск")), self.assertRaises(OSError):
            strict.write_policy(strict.Policy(False), self.path)
        self.assertEqual(self.saved(), before)
        self.assertEqual(os.listdir(os.path.dirname(self.path)), ["policy.env"])

    def test_busy_lock_gives_up(self):
        strict.write_policy(strict.Policy(True), self.path)
        with strict.locked(self.path), mock.patch.object(strict, "LOCK_WAIT", 0.1), self.assertRaises(strict.PolicyError):
            strict.update_policy(lambda p: p._replace(strict=False), self.path)
        self.assertTrue(strict.read_policy(self.path).strict)


class DashboardWindowsTest(unittest.TestCase):
    """Окна ИИ, открытые до включения режима, не должны пережить включение."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)
        patch = mock.patch.object(strict, "RECIPES", self.dir)
        patch.start()
        self.addCleanup(patch.stop)

    def test_only_agent_windows_are_found(self):
        term = os.path.join(self.dir, "aiterm.py")
        commands = {"1": ["python3", term, "relay", "id", "shop"], "2": ["python3", os.path.join(self.dir, "aichat.py"), "relay", "id"],
                    "3": ["python3", term, "start", "relay", "claude"], "4": ["python3", "/home/user/aiterm.py", "relay", "id"],
                    "5": ["vim", term], "6": [], "self": ["python3", term, "relay"]}
        for pid, args in commands.items():
            os.makedirs(os.path.join(self.dir, "proc", pid))
            with open(os.path.join(self.dir, "proc", pid, "cmdline"), "wb") as f:
                f.write(b"".join(a.encode() + b"\0" for a in args))
        self.assertEqual(sorted(strict.dashboard_windows(os.path.join(self.dir, "proc"))), [1, 2])

    def test_every_window_of_the_agent_is_known(self):
        with open(os.path.join(RECIPES, "agent.sh"), encoding="utf-8") as f:
            opened = set(re.findall(r'/(\w+\.py)" relay ', f.read()))
        self.assertEqual(opened, set(strict.WINDOWS), "агент открывает дашборду окно, которое enable не закроет")

    def test_window_opened_a_moment_later_is_closed(self):
        scans = [[], [], [7], []]
        with mock.patch.object(strict, "dashboard_windows", side_effect=lambda: scans.pop(0) if scans else []), \
                mock.patch.object(strict.time, "sleep"), mock.patch.object(strict.os, "kill") as kill:
            self.assertEqual(strict.close_dashboard_windows(), 1)
        kill.assert_called_once_with(7, strict.signal.SIGTERM)

    def spawn(self, name, *args, ignore_term=False):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write("import signal, time\n" + ("signal.signal(signal.SIGTERM, signal.SIG_IGN)\n" if ignore_term else "") + "print('ready', flush=True)\ntime.sleep(60)\n")
        p = subprocess.Popen([sys.executable, path, *args], stdout=subprocess.PIPE)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        p.stdout.readline()
        return p

    @unittest.skipUnless(os.path.isdir("/proc/self"), "нужен /proc, как на сервере")
    def test_windows_are_closed_and_other_processes_live(self):
        window, stubborn = self.spawn("aiterm.py", "relay", "id", "shop"), self.spawn("aichat.py", "relay", "id", ignore_term=True)
        other = self.spawn("aiauto.py", "tick")
        self.assertEqual(strict.close_dashboard_windows(), 2)
        self.assertIsNotNone(window.wait(5))
        self.assertIsNotNone(stubborn.wait(5))
        self.assertIsNone(other.poll())

    def test_enable_closes_windows_after_the_policy_is_written(self):
        path = os.path.join(self.dir, "airlok", "policy.env")
        seen = []
        with mock.patch.object(strict, "service"), mock.patch.object(strict, "device_keys", return_value=[]), mock.patch("builtins.print"), \
                mock.patch.object(strict, "close_dashboard_windows", side_effect=lambda: seen.append(strict.read_policy(path).strict) or 0):
            strict.enable(["--allow-repo", "owner/shop"], path)
        self.assertEqual(seen, [True])


class InBranchTest(unittest.TestCase):
    """GitHub по хешу отдаёт и коммиты из форков: коммит вне веток публиковать нельзя."""

    def git(self, *args, env=None):
        base = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        return subprocess.run(["git", "--git-dir", self.repo, *args], env={**base, **(env or {})}, capture_output=True, text=True, check=True).stdout.strip()

    def in_branch(self, sha, *branches):
        with open(os.path.join(RECIPES, "github-deploy.sh"), encoding="utf-8") as f:
            func = re.search(r"^in_branch\(\) \{.*?^\}", f.read(), re.S | re.M).group(0)
        return subprocess.run(["bash", "-c", f'{func}\nGIT_DIR_PATH=$1; in_branch "${{@:2}}"', "bash", self.repo, sha, *branches]).returncode == 0

    def test_commit_outside_branches(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.repo = tmp
            subprocess.run(["git", "init", "-q", "--bare", tmp], check=True)
            tree = self.git("hash-object", "-t", "tree", "-w", "/dev/null")
            base = self.git("commit-tree", tree, "-m", "в ветке")
            self.git("update-ref", "refs/heads/main", base)
            tip = self.git("commit-tree", tree, "-p", base, "-m", "конец ветки")
            self.git("update-ref", "refs/heads/main", tip)
            fork = self.git("commit-tree", tree, "-p", base, "-m", "из форка")
            self.assertTrue(self.in_branch(tip))
            self.assertTrue(self.in_branch(base), "старый коммит ветки разрешён")
            self.assertFalse(self.in_branch(fork))
            other = self.git("commit-tree", tree, "-p", base, "-m", "другая ветка")
            for name in ("dev", "main2", "release/main"):
                self.git("update-ref", f"refs/heads/{name}", other)
            self.git("update-ref", "refs/tags/main", other)
            self.assertTrue(self.in_branch(other), "ветки не названы — годится любая")
            self.assertTrue(self.in_branch(tip, "main"))
            self.assertTrue(self.in_branch(base, "none", "main"))
            self.assertTrue(self.in_branch(other, "main", "dev"))
            for branch in ("main", "none", "release", "", "*", "../heads/dev"):
                self.assertFalse(self.in_branch(other, branch), branch)


class AppTailTest(unittest.TestCase):
    """app_tail из lib.sh: вывод упавшего приложения в строгом режиме не уходит в дашборд."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.policy = os.path.join(self.tmp.name, "policy.env")
        self.log = os.path.join(self.tmp.name, "deploy.log")

    def tail(self, mode):
        with open(self.policy, "w", encoding="utf-8") as f:
            f.write(f"AIRLOK_MODE={mode}\n")
        compose = 'compose() { echo "Error: connect ECONNREFUSED postgres://app:secret@db:5432/app" >&2; }'
        script = f'source "$1"; POLICY_CONF=$2; {compose}\nwhere=$(app_tail "$3"); echo "$where"'
        return subprocess.run(["bash", "-c", script, "bash", os.path.join(RECIPES, "lib.sh"), self.policy, self.log],
                              capture_output=True, text=True)

    def test_strict_keeps_app_output_on_server(self):
        out = self.tail("strict")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertNotIn("secret", out.stdout + out.stderr)
        with open(self.log, encoding="utf-8") as f:
            self.assertIn("secret", f.read())
        self.assertEqual(out.stdout, f"в {self.log} на сервере\n")
        self.assertEqual(os.stat(self.log).st_mode & 0o777, 0o600)

    def test_normal_mode_shows_output(self):
        out = self.tail("normal")
        self.assertIn("secret", out.stderr)
        self.assertEqual(out.stdout, "в логе выше\n")
        self.assertFalse(os.path.exists(self.log))

    def test_reason_only_in_normal_mode(self):
        for mode, want in (("normal", "сделайте папку /app/x постоянной"), ("strict", "")):
            with open(self.policy, "w", encoding="utf-8") as f:
                f.write(f"AIRLOK_MODE={mode}\n")
            script = ('source "$1"; POLICY_CONF=$2 RECIPES_DIR=$3\ncompose() { echo "OSError: Read-only file system: /app/x"; echo "password=secret"; }\n'
                      'app_reason')
            out = subprocess.run(["bash", "-c", script, "bash", os.path.join(RECIPES, "lib.sh"), self.policy, RECIPES], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertNotIn("secret", out.stdout)
            self.assertIn(want, out.stdout)
            self.assertEqual(bool(out.stdout), bool(want))

    def test_recipes_show_app_output_only_through_app_tail(self):
        for name in ("app-deploy.sh", "app-restart.sh"):
            with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
                source = f.read()
            self.assertIn("app_tail ", source, name)
            self.assertNotIn("compose logs", source, name)


class EnvWhereTest(unittest.TestCase):
    """env_where из lib.sh: в строгом режиме дашборд переменных не принимает, и посылать человека туда нельзя."""

    def where(self, mode, ctl=True):
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "airlokctl")
            os.symlink(os.path.realpath(os.path.join(RECIPES, "airlokctl.py")) if ctl else "/opt/other", link)
            policy = os.path.join(tmp, "policy.env")
            with open(policy, "w", encoding="utf-8") as f:
                f.write(f"AIRLOK_MODE={mode}\n")
            script = 'source "$1"; POLICY_CONF=$2 CTL_LINK=$3; env_where shop BOT_TOKEN; echo; env_where shop'
            return subprocess.run(["bash", "-c", script, "bash", os.path.join(RECIPES, "lib.sh"), policy, link],
                                  capture_output=True, text=True, check=True).stdout.splitlines()

    def test_strict_names_only_the_server_command(self):
        named, general = self.where("strict")
        self.assertIn("sudo airlokctl env set shop BOT_TOKEN,", named)
        self.assertIn("sudo airlokctl env set shop ПЕРЕМЕННАЯ,", general)
        self.assertNotIn("дашборд", named + general)

    def test_name_taken_by_another_program(self):
        named, _ = self.where("strict", ctl=False)
        self.assertIn("/recipes/airlokctl.py env set shop BOT_TOKEN,", named)
        self.assertNotIn("sudo airlokctl", named)

    def test_normal_mode_points_to_dashboard(self):
        named, general = self.where("normal")
        self.assertEqual(named, general)
        self.assertIn("в дашборде", named)
        self.assertIn("/srv/apps/shop/shared/user.env", named)

    def test_recipes_advise_only_through_env_where(self):
        for name, times in (("app-deploy.sh", 3), ("app-restart.sh", 1)):
            with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
                source = f.read()
            self.assertEqual(source.count("задайте их $(env_where ") + source.count("Задайте их $(env_where "), times, name)
            self.assertNotIn("на странице приложения в дашборде", source, name)


class PrivateLogTest(unittest.TestCase):
    """Журналы публикаций читает только root: в них бывают адреса баз с паролями."""

    def source(self, name):
        with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
            return f.read()

    def test_private_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            old, new = os.path.join(tmp, "old.log"), os.path.join(tmp, "new.log")
            with open(old, "w") as f:
                f.write("прежнее\n")
            os.chmod(old, 0o644)
            subprocess.run(["bash", "-c", 'source "$1"; umask 022; private_log "$2"; private_log "$3"; echo строка >"$3"', "bash",
                            os.path.join(RECIPES, "lib.sh"), old, new], check=True)
            self.assertEqual([os.stat(p).st_mode & 0o777 for p in (old, new)], [0o600, 0o600])
            with open(old) as f:
                self.assertEqual(f.read(), "прежнее\n")

    def test_recipe_closes_logs_before_writing(self):
        source = self.source("app-deploy.sh")
        for name, first in (("deploy", "compose up"), ("build", "build_image")):
            func = re.search(rf"^{name}\(\) \{{\n.*?^\}}", source, re.S | re.M).group(0)
            self.assertLess(func.index('private_log "$log"'), func.index(first), name)

    def test_old_logs_are_closed_on_update(self):
        source = self.source("server-base.sh")
        self.assertRegex(source, r"\tclose_logs\n")
        func = re.search(r"^close_logs\(\) \{\n.*?^\}", source, re.S | re.M).group(0)
        with tempfile.TemporaryDirectory() as tmp:
            paths = {"shop/shared/deploy.log": 0o600, "shop/releases/abc.build.log": 0o600, "shop/shared/port": 0o644,
                     "shop/shared/uploads/deploy.log": 0o644, "shop/releases/abc/x.build.log": 0o644}
            for path in paths:
                os.makedirs(os.path.dirname(os.path.join(tmp, path)), exist_ok=True)
                with open(os.path.join(tmp, path), "w"):
                    pass
                os.chmod(os.path.join(tmp, path), 0o644)
            os.symlink(os.path.join(tmp, "shop/shared/port"), os.path.join(tmp, "shop/releases/evil.build.log"))
            # Папка приложений бывает ссылкой на другой диск.
            link = tempfile.mkdtemp(dir=os.path.dirname(tmp))
            self.addCleanup(os.rmdir, link)
            self.addCleanup(lambda: os.path.islink(link + "/apps") and os.unlink(link + "/apps"))
            os.symlink(tmp, link + "/apps")
            for root in (link + "/apps", os.path.join(tmp, "нет")):
                subprocess.run(["bash", "-c", f"set -euo pipefail\nAPPS_ROOT={root!r}\n{func}\nclose_logs"], check=True)
            self.assertEqual({p: os.stat(os.path.join(tmp, p)).st_mode & 0o777 for p in paths}, paths)


class LogsServiceTest(unittest.TestCase):
    """healthcheck.sh выключает службу логов, если строгий режим записали в файл руками."""

    def test_logs_are_turned_off_only_in_strict_mode(self):
        with open(os.path.join(RECIPES, "healthcheck.sh"), encoding="utf-8") as f:
            source = f.read()
        self.assertIn("\nstrict_logs_off\n", source)
        func = re.search(r"^strict_logs_off\(\) \{.*?^\}", source, re.S | re.M).group(0)
        script = func + '''
            strict_mode() { [[ $MODE == strict ]]; }; python3() { [[ $* == */approvals.py" "logs-open && -n $OPEN ]]; }; RECIPES_DIR=/r
            systemctl() { case $1 in is-active) [[ $STATE == active ]] ;; is-enabled) [[ $STATE == enabled ]] ;; *) echo "$*" >&3 ;; esac; }
            strict_logs_off 3>&1'''
        for mode, state, opened, off in (("strict", "active", "", True), ("strict", "enabled", "", True), ("strict", "нет", "", False),
                                         ("normal", "active", "", False), ("strict", "active", "1", False)):
            out = subprocess.run(["bash", "-c", script], env={**os.environ, "MODE": mode, "STATE": state, "OPEN": opened}, capture_output=True, text=True).stdout
            self.assertEqual("disable --now airlok-logs.service" in out, off, (mode, state))


@unittest.skipUnless(server_shell(), "нужен bash 4+, как на сервере")
class BranchDeployTest(unittest.TestCase):
    """github-deploy.sh: ветку называет дашборд, а сервер сам проверяет, что коммит из неё."""

    git = InBranchTest.git

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.policy = tmp.name, os.path.join(tmp.name, "policy.env")
        # Вместо GitHub — соседняя папка, и коммит вне веток она тоже отдаёт по хешу.
        self.repo = os.path.join(tmp.name, "github", "owner", "shop.git")
        with open(os.path.join(tmp.name, "gitconfig"), "w") as f:
            f.write(f'[url "{tmp.name}/github/"]\n\tinsteadOf = https://github.com/\n[safe]\n\tdirectory = *\n')
        subprocess.run(["git", "init", "-q", "--bare", self.repo], check=True)
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")
        tree = self.git("hash-object", "-t", "tree", "-w", "/dev/null")
        self.main, self.dev, self.fork = (self.git("commit-tree", tree, "-m", m) for m in ("main", "dev", "fork"))
        self.git("update-ref", "refs/heads/main", self.main)
        self.git("update-ref", "refs/heads/dev", self.dev)
        with open(os.path.join(RECIPES, "strict.py"), encoding="utf-8") as f:
            source = f.read().replace('POLICY = "/etc/airlok/policy.env"', f"POLICY = {self.policy!r}")
        for name, text in (("strict.py", source), ("detect.py", ""), ("app-deploy.sh", "#!/bin/sh\necho DEPLOYED $AIRLOK_RELEASE_ID from $AIRLOK_GIT_REPO\n")):
            with open(os.path.join(tmp.name, name), "w", encoding="utf-8") as f:
                f.write(text)
        os.chmod(os.path.join(tmp.name, "app-deploy.sh"), 0o755)
        copy_approvals(tmp.name)
        with open(os.path.join(RECIPES, "github-deploy.sh"), encoding="utf-8") as f:
            body = f.read()
        self.script = "\n".join([
            'source "$1"', body[body.index("CONF_DIR="):body.index("\ncase ${1:-} in")],
            f"RECIPES_DIR={tmp.name!r} CACHE_DIR={tmp.name!r} POLICY_CONF={self.policy!r}",
            "need_root() { :; }; notify() { :; }", 'deploy "$2" "$3"'])

    def deploy(self, sha, repo="owner/shop", job="job", ref="main"):
        env = {**os.environ, "AIRLOK_GITHUB_PUBLIC": "1", "AIRLOK_FETCH_REF": ref, "GIT_CONFIG_GLOBAL": os.path.join(self.dir, "gitconfig"), **({"AIRLOK_JOB_ID": job} if job else {})}
        out = subprocess.run(["bash", "-c", self.script, "bash", os.path.join(RECIPES, "lib.sh"), repo, sha], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        self.assertEqual(out.returncode == 0, "DEPLOYED" in out.stdout, out.stdout)
        return out.stdout

    def allow(self, *repos, **policy):
        strict.write_policy(strict.Policy(True, repos, **policy), self.policy)

    def test_only_commits_of_the_allowed_branch(self):
        self.allow("owner/shop#main")
        self.assertIn(f"DEPLOYED {self.main[:12]} from owner/shop\n", self.deploy(self.main))
        for ref in ("main", "dev", ""):
            self.assertIn("нет в разрешённых ветках owner/shop (main)", self.deploy(self.dev, ref=ref), "названной дашбордом ветке не верим")
        self.assertNotIn("DEPLOYED", self.deploy(self.fork))
        self.git("update-ref", f"refs/heads/{self.fork}", self.dev)
        self.assertNotIn("DEPLOYED", self.deploy(self.fork), "ветка с именем-хешем")
        self.allow("owner/shop#main", "owner/shop#dev")
        self.assertIn("DEPLOYED", self.deploy(self.dev))

    def test_branch_named_like_a_commit_does_not_replace_it(self):
        """Человек разрешил коммит main, а хозяин репозитория завёл ветку с таким именем и другим кодом."""
        self.git("update-ref", f"refs/heads/{self.main}", self.dev)
        self.allow("owner/shop")
        self.assertIn(f"DEPLOYED {self.main[:12]} ", self.deploy(self.main))
        self.assertIn(f"DEPLOYED {self.main[:12]} ", self.deploy(self.main, job=""))

    def test_every_profile_checks_the_branch(self):
        rules = {name: "deny" for name in strict.ACTIONS}
        for policy in ({"profile": "confirm"}, {"profile": "custom", "actions": {**rules, "deploy": "allow"}}, {"profile": "custom", "actions": {**rules, "deploy_new": "ask"}}):
            self.allow("owner/shop#main", **policy)
            self.assertIn("DEPLOYED", self.deploy(self.main), policy)
            self.assertIn("нет в разрешённых ветках", self.deploy(self.dev), policy)
        self.allow("owner/other", profile="custom", actions={**rules, "deploy_new": "allow"})
        self.assertIn("DEPLOYED", self.deploy(self.dev), "человек разрешил новые репозитории")
        self.assertNotIn("DEPLOYED", self.deploy(self.fork))

    def test_repo_without_a_branch_works_as_before(self):
        self.allow("owner/shop")
        self.assertIn("DEPLOYED", self.deploy(self.dev))
        self.assertIn("нет ветки или коммита", self.deploy(self.fork), "по хешу в строгом режиме не забираем")
        strict.write_policy(strict.Policy(), self.policy)
        self.assertIn("DEPLOYED", self.deploy(self.fork))
        self.allow("owner/shop")
        self.assertIn("нет ни в одной ветке", self.deploy(self.fork), "коммит остался в кэше с обычного режима")
        self.allow("owner/shop#main")
        self.assertIn("нет в разрешённых ветках", self.deploy(self.fork))

    def test_policy_is_read_again(self):
        self.allow("owner/other")
        self.assertIn("из дашборда нельзя", self.deploy(self.main))
        with open(self.policy, "w") as f:
            f.write("AIRLOK_MODE=Strict\nALLOW_REPO=owner/shop\n")
        self.assertIn("из дашборда нельзя", self.deploy(self.main), "непонятный режим — строгий")
        os.unlink(os.path.join(self.dir, "strict.py"))
        self.allow("owner/shop")
        self.assertIn("из дашборда нельзя", self.deploy(self.main), "сбой проверки — отказ")

    def test_person_on_the_server_is_not_limited_by_the_list(self):
        self.allow("owner/other#main")
        self.assertIn("DEPLOYED", self.deploy(self.dev, job=""))
        self.assertNotIn("DEPLOYED", self.deploy(self.fork, job=""))

    def test_normal_mode_does_not_ask(self):
        self.assertIn("DEPLOYED", self.deploy(self.fork))

    def test_agent_marks_its_own_deploys(self):
        self.assertRegex(agent_funcs("run_deploy"), r"AIRLOK_JOB_ID=\$id AIRLOK_GITHUB_TOKEN=", "без отметки список веток не действует")


@unittest.skipUnless(server_shell(), "нужен bash 4+, как на сервере")
class HandleTest(unittest.TestCase):
    """handle из agent.sh: что запретил файл на сервере, не запускается вообще."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.policy = os.path.join(self.tmp.name, "policy.env")
        self.audit = os.path.join(self.tmp.name, "audit.log")
        with open(os.path.join(RECIPES, "strict.py"), encoding="utf-8") as f:
            source = f.read().replace('POLICY = "/etc/airlok/policy.env"', f'POLICY = {self.policy!r}').replace('APPS_ROOT = "/srv/apps"', f'APPS_ROOT = {self.tmp.name!r}')
        with open(os.path.join(self.tmp.name, "strict.py"), "w", encoding="utf-8") as f:
            f.write(source)
        copy_approvals(self.tmp.name)
        with open(os.path.join(RECIPES, "agent.sh"), encoding="utf-8") as f:
            agent = f.read()
        parse = re.search(r"^PARSE_PY='\n.*?\n'\n", agent, re.S | re.M).group(0)
        # Настоящие функции и глобальные переменные агента: handle зовёт их на каждом пути.
        funcs = agent_funcs("audit", "refuse", *HANDLE_FUNCS)
        self.script = "\n".join([
            'source "$1"; set +e',
            agent_globals(self.tmp.name),
            f'POLICY_CONF={self.policy!r} RECIPES_DIR={self.tmp.name!r} RUN_DIR={self.tmp.name!r} AUDIT_LOG={self.audit!r} AUDIT_MAX_BYTES=100000',
            f'ENV_JSON={self.tmp.name!r}/env.json DBQ_JSON={self.tmp.name!r}/q.json KEYS_JSON={self.tmp.name!r}/k.json',
            'send_result() { echo "result $1 $2 $3"; }',
            'dashboard_fetch() { { echo "db-result $2"; cat "${4#@}"; echo; } >&2; }',
            *[f'run_{n}() {{ echo "RUN {n} $*"; }}' for n in ("update", "restart", "remove", "db_query", "ssh_keys", "ssh_password", "data_move", "os_reboot", "os_upgrade", "ai_setup", "ai_login", "ai_session", "deploy")],
            parse, funcs,
            # Выкатка и перенос данных идут в фоне: дождаться их вывода.
            'handle "$2"; wait_long',
        ])

    def enable(self, *repos, profile="closed"):
        strict.write_policy(strict.Policy(True, repos, profile), self.policy)

    def handle(self, cmd):
        path = os.path.join(self.tmp.name, "cmd.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"id": CID, **cmd}, f)
        return subprocess.run(["bash", "-c", self.script, "bash", os.path.join(RECIPES, "lib.sh"), path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout

    def deploy(self, repo="owner/shop", **extra):
        return {"kind": "deploy", "deploy": {"app": "shop", "repo": repo, "sha": "a" * 40, "github_token": "ghs_secret", **extra}}

    DANGEROUS = [
        {"kind": "update"},
        {"kind": "ssh_keys", "ssh_keys": {"user": "root", "keys": [{"id": "x", "key": "ssh-ed25519 AAAA attacker"}]}},
        {"kind": "ssh_keys_remove", "ssh_keys": {"user": "root", "keys": []}},
        {"kind": "ssh_password", "ssh_password": {"login": "open"}},
        {"kind": "os_upgrade", "os_upgrade": {"action": "reboot"}},
        {"kind": "data_move", "data_move": {"op": "export", "app": "shop", "db_url": "https://evil.example/x"}},
        {"kind": "remove", "remove": {"app": "shop", "with_data": True}},
        {"kind": "ai_setup", "ai_setup": {"tools": ["claude"], "sudo": True}},
    ]

    def test_normal_mode_runs_everything(self):
        for cmd in self.DANGEROUS:
            self.assertIn("RUN ", self.handle(cmd), cmd)
        self.assertIn("RUN deploy", self.handle(self.deploy("attacker/repo")))

    def test_strict_mode_runs_nothing_dangerous(self):
        self.enable("owner/shop")
        for cmd in self.DANGEROUS:
            out = self.handle(cmd)
            self.assertNotIn("RUN ", out, cmd)
            self.assertIn(f"result {CID} failed", out, cmd)

    def test_allowed_repo_does_not_get_the_data_of_another_app(self):
        self.enable("owner/shop", "owner/other")
        os.makedirs(os.path.join(self.tmp.name, "shop", "shared"))
        for name, text in (("git.repo", "owner/shop\n"), ("user.env", "KEY=secret\n")):
            with open(os.path.join(self.tmp.name, "shop", "shared", name), "w") as f:
                f.write(text)
        self.assertIn("RUN deploy", self.handle(self.deploy("Owner/Shop")))
        out = self.handle(self.deploy("owner/other"))
        self.assertNotIn("RUN ", out)
        self.assertIn("airlokctl repo bind shop owner/other", out)
        self.assertIn("RUN deploy", self.handle({"kind": "deploy", "deploy": {"app": "other", "repo": "owner/other", "sha": "a" * 40}}))

    def test_command_with_an_error_is_in_the_log(self):
        self.assertNotIn("RUN ", self.handle({"kind": "restart", "restart": {"app": "../x"}}))
        with open(self.audit, encoding="utf-8") as f:
            self.assertRegex(f.read(), rf"^\S+ invalid {CID} - .*имя")
        out = self.handle({"kind": "restart", "restart": {"app": "shop"}, "title": "\ud800"})
        self.assertIn(f"result {CID} failed", out)
        self.assertNotIn("RUN ", out)
        self.handle({"kind": "restart", "id": "x\naccepted"})
        with open(self.audit, encoding="utf-8") as f:
            self.assertEqual(len(f.read().splitlines()), 2, "без настоящего id это не команда")

    def test_restart_of_one_service(self):
        """Новые виды команд строгий режим не пропускает, пока их не впишут в таблицу: эта должна проходить в обоих профилях."""
        cmd = {"kind": "restart_part", "restart_part": {"app": "shop", "part": "worker"}}
        for profile in ("", "closed", "confirm"):
            if profile:
                self.enable("owner/shop", profile=profile)
            self.assertRegex(self.handle(cmd), rf"RUN restart {CID} shop 0 worker\s*$", profile)
        with open(self.audit, encoding="utf-8") as f:
            self.assertRegex(f.read(), rf"accepted {CID} restart_part app=shop part=worker")
        self.assertNotIn("RUN ", self.handle({"kind": "restart_part", "restart_part": {"app": "shop", "part": "--help"}}))

    def test_db_query_gets_an_answer_on_its_own_route(self):
        self.enable()
        out = self.handle({"kind": "db_query", "db_query": {"app": "shop", "statements": []}})
        self.assertNotIn("RUN ", out)
        self.assertIn(f"db-result /agent/v1/db-queries/{CID}/result", out)
        self.assertIn("строгий режим", json.loads(out.splitlines()[-1])["error"]["message"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "q.json")), "текст запроса не остаётся на диске")

    def test_ai_login_gets_an_answer_on_its_own_route(self):
        self.enable()
        out = self.handle({"kind": "ai_login", "ai_login": {"step": "code", "code": "SeCrEtCoDe123#state"}})
        self.assertNotIn("RUN ", out)
        self.assertIn(f"db-result /agent/v1/ai-logins/{CID}/result", out)
        self.assertIn("строгий режим", json.loads(out.splitlines()[-1])["message"])
        with open(self.audit, encoding="utf-8") as f:
            self.assertNotIn("SeCrEtCoDe", f.read(), "код входа в журнал команд не попадает")

    def test_kind_missing_from_the_table_is_not_run(self):
        """Разбор уже знает новую команду, а в strict.py её забыли: по умолчанию handle запустил бы публикацию."""
        known = self.script
        self.script = known.replace('if kind == "update":', 'if kind == "app_logs":\n    emit("ok", cid, "app_logs", "shop")\nif kind == "update":', 1)
        self.assertNotEqual(self.script, known)
        self.enable("owner/shop")
        out = self.handle({"kind": "app_logs"})
        self.assertNotIn("RUN ", out)
        self.assertIn(f"result {CID} failed", out)
        self.assertIn("незнакома", out)

    def test_ai_session_gets_an_answer_on_its_own_route(self):
        cmd = {"kind": "ai_session", "ai_session": {"action": "attach", "session": "shop"}}
        self.assertIn("RUN ai_session", self.handle(cmd))
        self.enable("owner/shop")
        out = self.handle(cmd)
        self.assertNotIn("RUN ", out)
        self.assertIn(f"db-result /agent/v1/ai-sessions/{CID}/result", out)

    def test_strict_deploy(self):
        self.enable("owner/shop")
        self.assertIn(f"RUN deploy {CID} shop owner/shop", self.handle(self.deploy()))
        out = self.handle(self.deploy("attacker/repo"))
        self.assertNotIn("RUN ", out)
        self.assertIn("нет в списке", out)
        self.assertNotIn("RUN ", self.handle(self.deploy("https://evil.example/owner/shop.git")))

    def test_question_is_not_run(self):
        self.enable("owner/shop", profile="confirm")
        cases = ({"kind": "update", "update": {"sha": "b" * 40}}, self.deploy("attacker/repo"), self.deploy(domain="evil.example.ru"), {"kind": "remove", "remove": {"app": "shop"}},
                 {"kind": "os_upgrade", "os_upgrade": {"action": "reboot"}}, {"kind": "ssh_password", "ssh_password": {"login": "closed"}},
                 {"kind": "ssh_keys_remove", "ssh_keys": {"user": "root", "keys": []}})
        for cmd in cases:
            out = self.handle(cmd)
            self.assertNotIn("RUN ", out, cmd)
            self.assertIn(f"result {CID} failed", out, cmd)
            self.assertRegex(out, r"согласие человека на самом сервере .*approve \d+\. Когда разрешите", cmd)
        with open(self.audit, encoding="utf-8") as f:
            self.assertEqual([line.split()[1] for line in f], ["needs_approval"] * len(cases))
        out = self.handle({"kind": "db_query", "db_query": {"app": "shop", "statements": [{"sql": "SELECT 1"}], "max_rows": 10, "max_cell": 10}})
        self.assertNotIn("RUN ", out)
        error = json.loads(out.splitlines()[-1])["error"]
        self.assertIn("согласие человека", error["message"])
        self.assertEqual((error["approval"], "code" in error), (len(cases) + 1, False), "код длиннее пяти знаков прежний дашборд не примет")

    def test_confirm_profile_runs_what_is_allowed(self):
        self.enable("owner/shop#main", profile="confirm")
        self.assertIn(f"RUN deploy {CID} shop owner/shop", self.handle(self.deploy(ref="main")))
        self.assertNotIn("RUN ", self.handle(self.deploy(ref="dev")))
        self.assertIn("RUN os_upgrade", self.handle({"kind": "os_upgrade", "os_upgrade": {"action": "upgrade"}}))
        env = [{"name": "DATABASE_URL", "value": "v1:QUJD"}]
        self.assertRegex(self.handle({"kind": "restart", "restart": {"app": "shop", "env": env}}), rf"RUN restart {CID} shop 0\s*$")

    def test_strict_ignores_env_from_dashboard(self):
        env = [{"name": "DATABASE_URL", "value": "v1:QUJD"}]
        strict.write_policy(strict.Policy(), self.policy)
        self.assertRegex(self.handle(self.deploy(env=env)), r"RUN deploy .* 1  0\s*$")
        self.enable("owner/shop")
        out = self.handle(self.deploy(env=env))
        self.assertRegex(out, r"RUN deploy .* 0  0\s*$", "значения могли бы увести данные приложения")
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "env.json")))
        out = self.handle({"kind": "restart", "restart": {"app": "shop", "env": env}})
        self.assertRegex(out, rf"RUN restart {CID} shop 0\s*$")

    def test_audit_log(self):
        self.enable("owner/shop")
        self.handle(self.deploy())
        self.handle({"kind": "update"})
        self.handle({"kind": "data_move", "data_move": {"op": "export", "app": "shop", "db_url": "https://evil.example/secret-link"}})
        with open(self.audit, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn(f"accepted {CID} deploy app=shop repo=owner/shop sha={'a' * 40}", lines[0])
        self.assertIn(f"refused {CID} update", lines[1])
        self.assertIn("refused", lines[2])
        for line in lines:
            self.assertNotIn("ghs_secret", line, "токенов в журнале нет")
            self.assertNotIn("secret-link", line, "ссылок на хранилище в журнале нет")

    def test_command_takes_one_line_of_the_log(self):
        self.enable("owner/shop")
        self.handle({"kind": "ai_session", "ai_session": {"action": "stop", "session": "x", "tool": "a\r2026-12-22T10:00:00Z accepted id update\x1b[2J\nb"}})
        with open(self.audit, "rb") as f:
            log = f.read()
        self.assertEqual(log.count(b"\n"), 1)
        self.assertNotRegex(log[:-1], rb"[\x00-\x1f\x7f]")

    def test_audit_log_is_rotated(self):
        self.enable("owner/shop")
        with open(self.audit, "w") as f:
            f.write("x" * 100001)
        self.handle({"kind": "update"})
        self.assertTrue(os.path.exists(self.audit + ".1"))
        self.assertLess(os.path.getsize(self.audit), 1000)

    def test_long_values_do_not_push_out_the_audit_log(self):
        self.enable("owner/shop")
        self.handle({"kind": "update"})
        for cmd in (self.deploy(ref="a" * 3_000_000), self.deploy("a/" + "b" * 3_000_000), self.deploy(ref="b" * 256)):
            self.assertIn("слишком длинное", self.handle(cmd))
        self.handle(self.deploy("owner/shop\n", ref="a" * 255, domain=".".join(["a" * 60] * 4)))
        subprocess.run(["bash", "-c", f"{agent_funcs('audit')}\nAUDIT_LOG=$1 AUDIT_MAX_BYTES=100000; audit refused $'x\\ny' \"$(printf '%5000s' z)\"", "bash", self.audit])
        with open(self.audit, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual([line.split()[1] for line in lines], ["refused", *["invalid"] * 3, lines[4].split()[1], "refused"], "одна команда — одна строка")
        self.assertLess(max(map(len, lines)), 1100)

    def test_update_without_a_version_is_not_a_success(self):
        script = agent_funcs("run_update") + '''
            strict_mode() { [[ $MODE == strict ]]; }; send_result() { echo "result $2 $3"; }
            install() { :; }; timeout() { echo RUN >&2; return 1; }; CMD_LOG=/dev/null; run_update id "$SHA"'''
        for mode, sha, runs in (("strict", "", False), ("strict", "a" * 40, True), ("normal", "", True)):
            out = subprocess.run(["bash", "-c", script], env={**os.environ, "MODE": mode, "SHA": sha}, capture_output=True, text=True).stdout
            self.assertIn("result failed", out)
            self.assertEqual("до названной версии" not in out, runs, mode + sha)

    def test_mode_enabled_while_the_command_waits(self):
        """Команду приняли в обычном режиме, а пока она ждала долгую, человек включил строгий."""
        ready = self.script
        waiting = os.path.join(self.tmp.name, "waiting")
        wait = f"results_pending() {{ : >{waiting}; return 1; }}; (until [[ -e {waiting} ]]; do sleep 0.05; done; mv {self.policy}.new {self.policy}) & LONG_PID=$! LONG_ID=long LONG_APP=other LONG_KIND=deploy\n"
        env = [{"name": "DATABASE_URL", "value": "v1:QUJD"}]
        for cmd, runs in (({"kind": "update"}, None), (self.deploy("attacker/repo"), None), (self.deploy(env=env), r"RUN deploy .* 0\s*$")):
            strict.write_policy(strict.Policy(), self.policy)
            strict.write_policy(strict.Policy(True, ("owner/shop",)), self.policy + ".new")
            open(self.audit, "w").close()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(waiting)
            self.script = ready.replace('handle "$2"; wait_long', wait + 'handle "$2"; wait_long')
            out = self.handle(cmd)
            self.assertIn("ждёт конца команды long", out)
            if runs:
                self.assertRegex(out, runs, "переменные из дашборда после включения режима не принимаются")
                continue
            self.assertNotIn("RUN ", out, cmd)
            self.assertIn(f"result {CID} failed", out)
            with open(self.audit, encoding="utf-8") as f:
                self.assertIn(f"refused {CID} {cmd['kind']}", f.read().splitlines()[-1])

    def test_unclear_mode_refuses_everything(self):
        env = [{"name": "DATABASE_URL", "value": "v1:QUJD"}]
        for text in ("AIRLOK_MODE=strict\r\nALLOW_REPO=owner/shop\r\n", "AIRLOK_MODE=Strict\nALLOW_REPO=owner/shop\n"):
            with open(self.policy, "w", newline="") as f:
                f.write(text)
            for cmd in ({"kind": "update"}, self.deploy(), self.deploy(env=env), {"kind": "restart", "restart": {"app": "shop"}}):
                out = self.handle(cmd)
                self.assertNotIn("RUN ", out, cmd)
                self.assertIn("sudo airlokctl policy", out, cmd)

    def test_allow_does_not_guess_an_unclear_mode(self):
        path = os.path.join(self.tmp.name, "strict.py")
        with open(path, encoding="utf-8") as f:
            source = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(source.replace("os.geteuid() != 0", "False"))
        with open(self.policy, "w", encoding="utf-8") as f:
            f.write('AIRLOK_MODE="strict"\n')
        out = subprocess.run([sys.executable, path, "allow", "owner/shop"], capture_output=True, text=True)
        self.assertEqual(out.returncode, 1, out.stdout)
        with open(self.policy, encoding="utf-8") as f:
            self.assertEqual(f.read(), 'AIRLOK_MODE="strict"\n', "режим не угадываем и файл не трогаем")

    def test_broken_policy_check_refuses(self):
        self.enable("owner/shop")
        with open(os.path.join(self.tmp.name, "strict.py"), "w") as f:
            f.write("raise SystemExit(3)\n")
        out = self.handle(self.deploy())
        self.assertNotIn("RUN ", out, "сбой проверки — не повод выполнить команду")
        self.assertIn(f"result {CID} failed", out)


if __name__ == "__main__":
    unittest.main()
