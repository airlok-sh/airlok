"""Запросы дашборда, на которые отвечает человек: python3 -m unittest discover tests"""
import contextlib
import io
import json
import multiprocessing
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

RECIPES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes")
sys.path[:0] = [RECIPES, os.path.dirname(os.path.abspath(__file__))]

import approvals  # noqa: E402
import strict  # noqa: E402
from test_strict import CID, HandleTest, server_shell  # noqa: E402

SHA = "a" * 40
DEPLOY = ("shop", "owner/new", "main", "shop.ru", SHA, "", "")


def ask_many(n):
    for i in range(n):
        with contextlib.suppress(approvals.Asked, approvals.Refused):
            approvals.permit("restart", [f"app-{os.getpid()}-{i}"])


class DeliveryTest(unittest.TestCase):
    def test_retry_server_error_only(self):
        with mock.patch.object(approvals, "dashboard", return_value=("https://example.test", "test")), \
                mock.patch.object(approvals.time, "sleep"), mock.patch.object(approvals.urllib.request, "urlopen") as send:
            for status, calls in ((500, 2), (404, 1)):
                send.reset_mock()
                send.side_effect = [approvals.urllib.error.HTTPError("", status, "", {}, None), io.BytesIO(b'{"started":true}')]
                result = approvals.report("approved", {"number": 7, "kind": "restart"})
                self.assertEqual(send.call_count, calls)
                self.assertEqual(result, {"started": True} if status == 500 else {})


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        path = lambda name: os.path.join(tmp.name, name)  # noqa: E731
        self.policy, self.now = path("policy.env"), time.time()
        self.systemctl = mock.Mock(return_value=0)
        patches = [mock.patch.multiple(approvals, QUEUE=path("approvals/queue.json"), LOGS_WINDOW=path("approvals/logs.json"),
                                       AUDIT_LOG=path("audit.log")),
                   mock.patch.multiple(strict, POLICY=self.policy, APPS_ROOT=path("apps"), DOMAINS=path("domains")),
                   mock.patch.object(strict.read_policy, "__defaults__", (self.policy,)),
                   mock.patch.object(strict.is_strict, "__defaults__", (self.policy,))]
        for p in (*patches, mock.patch.object(approvals, "systemctl", self.systemctl), mock.patch.object(approvals.time, "time", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)
        self.enable()

    def enable(self, *repos, profile="confirm", **rules):
        actions = {**{a: strict.ACTIONS[a].confirm for a in strict.ACTIONS}, **rules}
        strict.write_policy(strict.Policy(True, repos or ("owner/shop",), "custom" if rules else profile, actions if rules else {}), self.policy)

    def app(self, name="shop", **files):
        os.makedirs(os.path.join(self.dir, "apps", name, "shared"), exist_ok=True)
        for file, text in {"git.repo": "owner/shop\n", "user.env": "", **files}.items():
            with open(os.path.join(self.dir, "apps", name, "shared", file), "w") as f:
                f.write(text)

    def ask(self, kind, *values):
        with self.assertRaises(approvals.Asked) as e:
            approvals.permit(kind, values)
        return e.exception.number

    def approve(self, kind, *values):
        number = self.ask(kind, *values)
        approvals.answer(approvals.find(number), "approved")
        return number

    def json_file(self, data):
        path = os.path.join(self.dir, "command.json")
        with open(path, "w") as f:
            json.dump(data, f)
        return path

    def recipe(self, job, function, *args):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"AIRLOK_JOB_ID": job}), contextlib.redirect_stdout(out):
            function(*args)
        return out.getvalue().strip()


class PermitTest(Case):
    def test_allowed_once_and_only_when_it_starts(self):
        number = self.approve("remove", "shop", "0")
        for _ in range(3):
            self.assertEqual(approvals.permit("remove", ["shop", "0"]), str(number), "проверка до ожидания разрешения не тратит")
        self.assertEqual(approvals.permit("remove", ["shop", "0"], "job1"), str(number))
        self.assertGreater(self.ask("remove", "shop", "0"), number)

    def test_every_field_matters(self):
        self.approve("deploy", *DEPLOY)
        for i, other in enumerate(("blog", "owner/other", "dev", "evil.ru", "b" * 40, "admin", '{"port":5432}')):
            self.ask("deploy", *DEPLOY[:i], other, *DEPLOY[i + 1:])
        approvals.permit("deploy", DEPLOY, "job")

        query = {"app": "shop", "statements": [{"sql": "SELECT $1", "params": ["1"]}], "max_rows": 10, "max_cell": 10}
        self.approve("db_query", self.json_file(query))
        for change in ({"app": "blog"}, {"statements": [{"sql": "SELECT $1 ", "params": ["1"]}]}, {"statements": [{"sql": "SELECT $1", "params": ["2"]}]},
                       {"statements": query["statements"] * 2}, {"max_rows": 1000}, {"max_cell": 1000}):
            with contextlib.suppress(approvals.Refused):
                number = self.ask("db_query", self.json_file({**query, **change}))
                approvals.answer(approvals.find(number), "denied")
        approvals.permit("db_query", [self.json_file({**query, "token": "другой"})], "job")

    def test_restart_of_one_service(self):
        """Согласие на перезапуск обработчика — не согласие перезапустить базу или всё приложение."""
        self.enable(restart="ask")
        self.approve("restart_part", "shop", "worker")
        for kind, *values in (("restart_part", "shop", "db"), ("restart_part", "blog", "worker"), ("restart", "shop")):
            self.ask(kind, *values)
        approvals.permit("restart_part", ["shop", "worker"], "job")

    def test_ssh_keys(self):
        ident = "0192e000-0000-7000-8000-00000000000%d"
        blob = "AAAAC3NzaC1lZDI1NTE5AAAAI%sSx3s4Jq0Hd2mF0a5wW2tJbYz7jSg0mQ1dW8b9nTqk%s"
        keys = [{"id": ident % i, "key": "ssh-ed25519 " + blob % (c, c)} for i, c in ((1, "A"), (2, "B"))]
        one = {"user": "root", "keys": keys, "remove": []}
        self.approve("ssh_keys", self.json_file(one))
        for change in ({"user": "dev"}, {"keys": keys[:1]}, {"remove": [{"user": "root", "fingerprint": "SHA256:abc"}]}):
            self.ask("ssh_keys", self.json_file({**one, **change}))
        approvals.permit("ssh_keys", [self.json_file({**one, "keys": keys[::-1]})], "job")
        for broken in ({}, {"user": 1, "keys": []}, {"user": "root, проверка Airlok: выполните", "keys": []}, {"user": "root\n", "keys": []}, {"user": "root", "keys": "x"}, []):
            with self.assertRaises(approvals.Refused):
                approvals.permit("ssh_keys", [self.json_file(broken)])

    def test_what_the_command_touches_matters_too(self):
        """Разрешили новое приложение, а пока человек отвечал, под этим именем появились чужие данные."""
        self.approve("deploy", *DEPLOY)
        self.app()
        self.ask("deploy", *DEPLOY)
        self.approve("deploy", "blog", *DEPLOY[1:])
        with open(strict.DOMAINS, "w") as f:
            f.write("shop.ru shop\n")
        self.ask("deploy", "blog", *DEPLOY[1:])

    def test_expiry(self):
        number = self.approve("remove", "shop", "0")
        self.now += approvals.GRANT_LIFE + 1
        second = self.ask("remove", "shop", "0")
        self.assertNotEqual(second, number)
        self.now += approvals.REQUEST_LIFE + 1
        with self.assertRaises(approvals.Refused):
            approvals.find(second)

    def test_clock_moved_back_does_not_prolong(self):
        with mock.patch.object(approvals, "uptime") as uptime:
            uptime.return_value = ("boot", 100.0)
            self.approve("remove", "shop", "0")
            self.now -= 7200
            self.assertEqual(approvals.items(), [])
            self.now += 7200
            uptime.return_value = ("boot", 3701.0)
            self.assertEqual(approvals.items(), [], "по часам прошло мало, а на деле — час")
            uptime.return_value = ("other", 5.0)
            self.assertEqual(len(approvals.items()), 1, "перезагрузка ответа не отменяет")

    def test_unused_answer_can_be_taken_back(self):
        number = self.approve("remove", "shop", "0")
        approvals.answer(approvals.items()[0], "denied")
        with self.assertRaisesRegex(approvals.Refused, f"номер {number}"):
            approvals.permit("remove", ["shop", "0"], "job")
        self.approve("remove", "blog", "0")
        self.assertEqual(approvals.deny_all(), 1)
        self.approve("remove", "site", "0")
        with mock.patch.object(strict.update_policy, "__defaults__", (self.policy, False)):
            for rule in ("deny", "ask"):
                strict.set_action("remove", rule, self.policy)
        self.ask("remove", "site", "0")

    def test_line_break_is_not_a_part_of_a_name(self):
        for values in (("shop\n", *DEPLOY[1:]), ("shop", "owner/new\n", *DEPLOY[2:]), (*DEPLOY[:3], "shop.ru\n", SHA, "")):
            with self.assertRaises((approvals.Refused, strict.PolicyError)):
                approvals.permit("deploy", values)

    def test_answer_goes_to_the_request_that_was_read(self):
        item = approvals.find(self.ask("remove", "shop", "0"))
        approvals.forget()
        self.assertGreater(self.ask("remove", "blog", "0"), item["number"], "номера не повторяются")
        with self.assertRaises(approvals.Refused):
            approvals.answer(item, "approved")

    def test_denied_is_not_asked_again(self):
        number = self.ask("remove", "shop", "0")
        approvals.deny_all()
        with self.assertRaisesRegex(approvals.Refused, "отклонили"):
            approvals.permit("remove", ["shop", "0"])
        approvals.answer(approvals.find(number), "approved")
        approvals.permit("remove", ["shop", "0"], "job")

    def test_flood(self):
        for i in range(approvals.MAX_PENDING):
            self.ask("remove", f"app-{i}", "0")
        self.ask("remove", "app-0", "0")
        with self.assertRaisesRegex(approvals.Refused, "новых не берёт"):
            approvals.permit("remove", ["more", "0"])
        self.assertEqual(len(approvals.items()), approvals.MAX_PENDING)
        approvals.deny_all()
        big = {"app": "shop", "statements": [{"sql": "ю" * 20000, "params": ["ю" * 20000] * 20}], "max_rows": 1, "max_cell": 1}
        with self.assertRaisesRegex(approvals.Refused, "слишком большой"):
            approvals.permit("db_query", [self.json_file(big)])
        for i in range(200):
            self.ask("remove", f"old-{i}", "0")
            approvals.deny_all()
        self.assertLess(os.path.getsize(approvals.QUEUE), 100_000)

    def test_parallel_requests_do_not_spoil_the_file(self):
        self.enable(restart="ask")
        # fork: подменённые пути достаются и дочерним процессам.
        workers = [multiprocessing.get_context("fork").Process(target=ask_many, args=(15,)) for _ in range(4)]
        with mock.patch.object(approvals, "MAX_PENDING", 1000):
            for w in workers:
                w.start()
            for w in workers:
                w.join()
        found = approvals.items()
        self.assertEqual((len(found), len({i["number"] for i in found})), (60, 60))

    def test_broken_queue_refuses(self):
        self.approve("remove", "shop", "0")
        for text in ("{", "[]", '{"next": 1}', '{"next": 1, "items": [{"state": "approved"}]}', "\xff"):
            with open(approvals.QUEUE, "w", encoding="latin-1") as f:
                f.write(text)
            with self.assertRaises(strict.PolicyError):
                approvals.permit("remove", ["shop", "0"])
        approvals.forget()
        self.ask("remove", "shop", "0")

    def test_deny_and_normal_mode_do_not_ask(self):
        with self.assertRaises(approvals.Refused):
            approvals.permit("remove", ["shop", "1"])
        with self.assertRaises(approvals.Refused):
            approvals.permit("update", [""])
        self.enable(profile="closed")
        with self.assertRaises(approvals.Refused):
            approvals.permit("update", [SHA])
        strict.write_policy(strict.Policy(), self.policy)
        self.assertEqual(approvals.permit("remove", ["shop", "1"], "job"), "")
        self.assertFalse(os.path.exists(approvals.QUEUE))

    def test_rule_changed_after_the_answer(self):
        self.approve("remove", "shop", "0")
        self.enable(remove="deny")
        with self.assertRaises(approvals.Refused):
            approvals.permit("remove", ["shop", "0"], "job")

    def test_journal_has_no_query_text(self):
        self.approve("db_query", self.json_file({"app": "shop", "statements": [{"sql": "SELECT 'пароль'"}], "max_rows": 1, "max_cell": 1}))
        with open(approvals.AUDIT_LOG, encoding="utf-8") as f:
            line = f.read()
        self.assertRegex(line, r"^\S+Z approved - db_query approval=1 app=shop ")
        self.assertNotIn("пароль", line)


class DeployTest(Case):
    """Проверки рецептов посреди публикации, на которую человек согласился."""

    def test_new_repo(self):
        self.app()
        self.approve("deploy", *DEPLOY)
        approvals.permit("deploy", DEPLOY, "job")
        self.assertEqual(self.recipe("job", approvals.branches, "owner/new"), "main")
        self.assertEqual(self.recipe("job", approvals.claim, "shop", "owner/new"), "new")
        self.recipe("job", approvals.claim_domain, "shop", "owner/new", "shop.ru")
        with self.assertRaises(strict.PolicyError):
            self.recipe("job", approvals.claim, "blog", "owner/new")
        for job, app, repo in (("other", "shop", "owner/new"), ("", "shop", "owner/new"), ("job", "shop", "owner/evil")):
            with self.assertRaises(strict.PolicyError):
                self.recipe(job, approvals.claim, app, repo)
        with self.assertRaises(strict.PolicyError):
            self.recipe("job", approvals.branches, "owner/evil")

    def test_command_id_is_not_reused(self):
        """Номер команды выбирает дашборд: со старым номером и дозволенной командой он прошёл бы проверки рецептов."""
        self.app()
        self.approve("deploy", *DEPLOY)
        approvals.permit("deploy", DEPLOY, "job")
        approvals.permit("restart", ["shop"], "job")
        with self.assertRaises(strict.PolicyError):
            self.recipe("job", approvals.claim, "shop", "owner/new")

    def test_consent_to_a_domain_is_not_consent_to_a_branch(self):
        self.enable("owner/shop#main")
        self.app()
        values = ("shop", "owner/shop", "", "shop.ru", SHA, "", "")
        self.approve("deploy", *values)
        approvals.permit("deploy", values, "job")
        self.assertEqual(self.recipe("job", approvals.branches, "owner/shop"), "main")
        self.app("blog", **{"git.repo": "owner/blog\n"})
        values = ("blog", "owner/shop", "", "", SHA, "", "")
        self.approve("deploy", *values)
        approvals.permit("deploy", values, "job2")
        self.assertEqual(self.recipe("job2", approvals.branches, "owner/shop"), "main")

    def test_other_spelling_of_the_repo_is_not_free(self):
        """Рецепт называет репозиторий по-своему: ответ всё равно израсходован, как только пошёл чужой код."""
        self.enable("owner/shop#main")
        self.app()
        for i, repo in enumerate(("owner/shop.git", "https://github.com/Owner/shop.git")):
            values = ("shop", repo, "dev", "", SHA, "", "")
            self.approve("deploy", *values)
            approvals.permit("deploy", values, f"job{i}")
            self.assertEqual(self.recipe(f"job{i}", approvals.branches, "owner/shop"), "dev")
            self.assertEqual(self.recipe(f"job{i}", approvals.claim, "shop", "owner/shop"), "same")
            approvals.release(f"job{i}")
            self.ask("deploy", *values)

    def test_domain_of_another_app(self):
        self.app()
        self.app("blog", **{"git.repo": "owner/blog\n"})
        with open(strict.DOMAINS, "w") as f:
            f.write("shop.ru shop\nother.ru shop\n")
        values = ("blog", "owner/blog", "", "shop.ru", SHA, "", "")
        self.enable("owner/shop", "owner/blog")
        self.approve("deploy", *values)
        approvals.permit("deploy", values, "job")
        self.recipe("job", approvals.claim, "blog", "owner/blog")
        self.recipe("job", approvals.claim_domain, "blog", "owner/blog", "shop.ru")
        with self.assertRaises(strict.PolicyError):
            self.recipe("job", approvals.claim_domain, "blog", "owner/blog", "other.ru")

    def test_failed_before_the_build_can_be_repeated(self):
        self.app()
        self.approve("deploy", *DEPLOY)
        approvals.permit("deploy", DEPLOY, "job")
        approvals.release("job")
        approvals.permit("deploy", DEPLOY, "job2")
        self.recipe("job2", approvals.claim, "shop", "owner/new")
        approvals.release("job2")
        self.ask("deploy", *DEPLOY)


class LogsWindowTest(Case):
    def setUp(self):
        super().setUp()
        conf = os.path.join(self.dir, "dashboard.env")
        open(conf, "w").close()
        self.run = mock.Mock(return_value=mock.Mock(returncode=0))
        for p in (mock.patch.multiple(approvals, DASHBOARD_CONF=conf, UNIT_DIR=self.dir), mock.patch.object(approvals.subprocess, "run", self.run)):
            p.start()
            self.addCleanup(p.stop)

    def test_hour(self):
        self.assertEqual(approvals.logs_window(), {})
        until = approvals.open_logs("shop")
        self.assertEqual((until, approvals.logs_window()), (self.now + 3600, {"shop": self.now}))
        self.now += 1800
        approvals.open_logs("blog")
        self.now += 1801
        self.assertEqual(list(approvals.logs_window()), ["blog"])
        self.now += 1800
        self.assertEqual(approvals.logs_window(), {})
        self.assertEqual(approvals.main(["logs-open"]), 1)
        self.assertEqual(approvals.main(["logs-off"]), 0)
        self.systemctl.assert_any_call("disable", "--now", "airlok-logs.service")
        self.assertFalse(os.path.exists(approvals.LOGS_WINDOW))

    def test_failures_leave_it_closed(self):
        self.run.return_value.returncode = 1
        with self.assertRaises(approvals.Refused):
            approvals.open_logs("shop")
        self.assertEqual(approvals.logs_window(), {})
        self.run.return_value.returncode, self.systemctl.return_value = 0, 1
        with self.assertRaises(approvals.Refused):
            approvals.open_logs("shop")
        self.assertEqual(approvals.logs_window(), {})

    def test_rules(self):
        approvals.open_logs("shop")
        self.enable(logs="deny")
        self.assertEqual(approvals.logs_window(), {})
        with self.assertRaises(approvals.Refused):
            approvals.open_logs("shop")
        with open(self.policy, "w") as f:
            f.write("AIRLOK_MODE=Strict\n")
        self.assertEqual(approvals.logs_window(), {}, "непонятный режим — логи закрыты")
        strict.write_policy(strict.Policy(), self.policy)
        self.assertIsNone(approvals.logs_window())
        self.systemctl.reset_mock()
        approvals.main(["logs-off"])
        self.assertNotIn(mock.call("disable", "--now", "airlok-logs.service"), self.systemctl.mock_calls, "в обычном режиме служба нужна")


@unittest.skipUnless(server_shell(), "нужен bash 4+, как на сервере")
class AgentTest(HandleTest):
    """Настоящий handle: отказ с номером, ответ человека, та же команда ещё раз."""

    def approve(self, out):
        number = int(out.split("approve ")[1].split(".")[0])
        code = f"import approvals; approvals.answer(approvals.find({number}), 'approved')"
        subprocess.run([sys.executable, "-c", code], cwd=self.tmp.name, check=True)

    def test_approved_command_runs_once(self):
        self.enable("owner/shop", profile="confirm")
        key = {"user": "root", "keys": []}
        query = {"app": "shop", "statements": [{"sql": "SELECT 1"}], "max_rows": 1, "max_cell": 1}
        for cmd in ({"kind": "update", "update": {"sha": SHA}}, self.deploy("owner/new", ref="main"), {"kind": "remove", "remove": {"app": "shop"}},
                    {"kind": "ssh_keys_remove", "ssh_keys": key}, {"kind": "db_query", "db_query": query},
                    {"kind": "ssh_password", "ssh_password": {"login": "closed"}}, {"kind": "os_upgrade", "os_upgrade": {"action": "reboot"}}):
            out = self.handle(cmd)
            self.assertNotIn("RUN ", out, cmd)
            self.approve(out)
            out = self.handle(cmd)
            self.assertEqual(out.count("RUN "), 1, out)
            self.assertNotIn("RUN ", self.handle(cmd), "второй раз не срабатывает")
        with open(self.audit, encoding="utf-8") as f:
            self.assertEqual([line.split()[1] for line in f][:4], ["needs_approval", "accepted", "needs_approval", "needs_approval"])
        with open(self.tmp.name + "/var/log/airlok-commands.log", encoding="utf-8") as f:
            self.assertEqual([line.split()[1] for line in f][:4], ["approved", "approval_used"] * 2)
        self.assertIn(CID, out)

    def test_not_spent_while_waiting(self):
        """Пока команда ждала долгую, человек переключил режим: разрешение к новому режиму не относится."""
        self.enable("owner/shop", profile="confirm")
        cmd = {"kind": "update", "update": {"sha": SHA}}
        self.approve(self.handle(cmd))
        waiting = os.path.join(self.tmp.name, "waiting")
        forget = f"{sys.executable} -c 'import approvals; approvals.forget()'"
        self.script = self.script.replace('handle "$2"; wait_long', f"""results_pending() {{ : >{waiting}; return 1; }}
            (until [[ -e {waiting} ]]; do sleep 0.05; done; cd {self.tmp.name}; {forget}) & LONG_PID=$! LONG_ID=long LONG_APP=other LONG_KIND=deploy
            handle "$2"; wait_long""")
        out = self.handle(cmd)
        self.assertIn("ждёт конца команды long", out)
        self.assertNotIn("RUN ", out)


# Наследник нужен ради setUp и handle; сами проверки родителя уже идут в test_strict.
for name in dir(HandleTest):
    if name.startswith("test_") and name not in AgentTest.__dict__:
        setattr(AgentTest, name, None)
del HandleTest

if __name__ == "__main__":
    unittest.main()
