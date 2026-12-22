"""Строгий режим агента: python3 -m unittest discover tests

Запреты проверяются на самом сервере, поэтому тесты идут от лица недобросовестного дашборда.
"""
import ast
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

import strict  # noqa: E402
from test_agent import HANDLE_FUNCS, PARSE_PY, agent_funcs, agent_globals  # noqa: E402

CID = "0192e000-0000-7000-8000-000000000001"


class NormalizeTest(unittest.TestCase):
    def test_same_repo_one_record(self):
        for repo in ("Owner/Name", "owner/name", "https://github.com/Owner/Name", "https://github.com/owner/name.git", " owner/name "):
            self.assertEqual(strict.normalize(repo), "owner/name", repo)
        self.assertEqual(strict.normalize("https://gitflic.ru/project/a/b.git"), "https://gitflic.ru/project/a/b.git")

    def test_bad(self):
        for repo in ("", "owner", "a/b/c", "../x", "a/..", "owner/na me", "https://x.ru/a/../b.git", "http://x.ru/a/b.git", "a/b;reboot"):
            with self.assertRaises(strict.PolicyError, msg=repo):
                strict.normalize(repo)


class RefusalTest(unittest.TestCase):
    REPOS = ["owner/shop", "https://gitflic.ru/project/a/b.git"]

    def refuse(self, kind, first="", second="", is_strict=True):
        return strict.refusal(is_strict, self.REPOS, kind, first, second)

    def test_normal_mode_refuses_nothing(self):
        for kind in (*strict.REFUSED, "deploy", "remove", "restart"):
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
    """Новая команда агента обязана явно попасть в политику: в REFUSED или в ALLOWED."""

    # Проверка политики видит эту команду как ssh_keys: так её отдаёт разбор.
    ALIASES = {"ssh_keys_remove": "ssh_keys"}

    def test_every_agent_command_is_in_the_table(self):
        known, passed = parsed_kinds(PARSE_PY)
        self.assertIn("deploy", known, "разбор команд в agent.sh изменился: тест его больше не понимает")
        table = {*strict.REFUSED, *strict.ALLOWED}
        self.assertEqual(passed, table, "виды команд в agent.sh и strict.py разошлись")
        self.assertEqual({self.ALIASES.get(kind, kind) for kind in known}, table, "виды команд в agent.sh и strict.py разошлись")

    def test_kind_is_either_refused_or_allowed(self):
        self.assertEqual(set(strict.REFUSED) & set(strict.ALLOWED), set())

    def test_forgotten_kind_is_noticed(self):
        new = 'if kind == "app_logs":\n    emit("ok", cid, "app_logs")\n'
        known, passed = parsed_kinds(PARSE_PY.replace('if kind == "remove":', new + 'if kind == "remove":', 1))
        self.assertIn("app_logs", known)
        self.assertIn("app_logs", passed)


class PolicyFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "airlok", "policy.env")

    def test_no_file_is_normal_mode(self):
        self.assertEqual(strict.read_policy(self.path), (False, []))

    def test_round_trip(self):
        strict.write_policy(True, ["b/b", "a/a", "a/a"], self.path)
        self.assertEqual(strict.read_policy(self.path), (True, ["a/a", "b/b"]))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o644)
        strict.write_policy(False, ["a/a"], self.path)
        self.assertEqual(strict.read_policy(self.path), (False, ["a/a"]))

    def test_only_exact_mode_counts(self):
        os.makedirs(os.path.dirname(self.path))
        for line, want in (("AIRLOK_MODE=strict\n", True), ("AIRLOK_MODE=normal\n", False), ("# AIRLOK_MODE=strict\n", False)):
            with open(self.path, "w") as f:
                f.write(line)
            self.assertEqual(strict.read_policy(self.path)[0], want, line)


    def test_mode_is_clear_only_as_written_by_strict_py(self):
        self.assertTrue(strict.mode_is_clear(self.path), "файла нет — обычный режим")
        for on in (True, False):
            strict.write_policy(on, ["a/a"], self.path)
            self.assertTrue(strict.mode_is_clear(self.path))
        for line in (b"AIRLOK_MODE=strict\r", b" AIRLOK_MODE=strict", b"AIRLOK_MODE=strict ", b"AIRLOK_MODE = strict", b'AIRLOK_MODE="strict"',
                     b"AIRLOK_MODE=Strict", b"export AIRLOK_MODE=strict", b"AIRLOK_MODE=strict # x", b"\xef\xbb\xbfAIRLOK_MODE=strict",
                     b"AIRLOK_MODE=strict\0", b"AIRLOK_MODE=", b"AIRLOK_MODE=strict\nAIRLOK_MODE=normal", b"# AIRLOK_MODE=strict", b""):
            with open(self.path, "wb") as f:
                f.write(line + b"\nALLOW_REPO=a/a\n")
            self.assertFalse(strict.mode_is_clear(self.path), line)

    def test_shell_agrees_when_the_mode_is_clear(self):
        script = 'source "$1"; POLICY_CONF=$2; strict_mode'
        for on in (True, False):
            strict.write_policy(on, ["a/a"], self.path)
            shell = subprocess.run(["bash", "-c", script, "bash", os.path.join(RECIPES, "lib.sh"), self.path]).returncode == 0
            self.assertEqual(shell, on)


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
                mock.patch.object(strict, "close_dashboard_windows", side_effect=lambda: seen.append(strict.read_policy(path)[0]) or 0):
            strict.enable(["--allow-repo", "owner/shop"], path)
        self.assertEqual(seen, [True])


class InBranchTest(unittest.TestCase):
    """GitHub по хешу отдаёт и коммиты из форков: коммит вне веток публиковать нельзя."""

    def git(self, *args, env=None):
        base = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        return subprocess.run(["git", "--git-dir", self.repo, *args], env={**base, **(env or {})}, capture_output=True, text=True, check=True).stdout.strip()

    def in_branch(self, sha):
        with open(os.path.join(RECIPES, "github-deploy.sh"), encoding="utf-8") as f:
            func = re.search(r"^in_branch\(\) \{.*?^\}", f.read(), re.S | re.M).group(0)
        return subprocess.run(["bash", "-c", f'{func}\nGIT_DIR_PATH=$1; in_branch "$2"', "bash", self.repo, sha]).returncode == 0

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

    def test_normal_mode_shows_output(self):
        out = self.tail("normal")
        self.assertIn("secret", out.stderr)
        self.assertEqual(out.stdout, "в логе выше\n")
        self.assertFalse(os.path.exists(self.log))

    def test_recipes_show_app_output_only_through_app_tail(self):
        for name in ("app-deploy.sh", "app-restart.sh"):
            with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
                source = f.read()
            self.assertIn("app_tail ", source, name)
            self.assertNotIn("compose logs", source, name)


def server_shell():
    return subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4))"], capture_output=True).returncode == 0


@unittest.skipUnless(server_shell(), "нужен bash 4+, как на сервере")
class HandleTest(unittest.TestCase):
    """handle из agent.sh: что запретил файл на сервере, не запускается вообще."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.policy = os.path.join(self.tmp.name, "policy.env")
        self.audit = os.path.join(self.tmp.name, "audit.log")
        with open(os.path.join(RECIPES, "strict.py"), encoding="utf-8") as f:
            source = f.read().replace('POLICY = "/etc/airlok/policy.env"', f'POLICY = {self.policy!r}')
        with open(os.path.join(self.tmp.name, "strict.py"), "w", encoding="utf-8") as f:
            f.write(source)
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

    def enable(self, *repos):
        strict.write_policy(True, list(repos), self.policy)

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

    def test_strict_ignores_env_from_dashboard(self):
        env = [{"name": "DATABASE_URL", "value": "v1:QUJD"}]
        strict.write_policy(False, [], self.policy)
        self.assertRegex(self.handle(self.deploy(env=env)), r"RUN deploy .* 1\s*$")
        self.enable("owner/shop")
        out = self.handle(self.deploy(env=env))
        self.assertRegex(out, r"RUN deploy .* 0\s*$", "значения могли бы увести данные приложения")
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

    def test_audit_log_is_rotated(self):
        self.enable("owner/shop")
        with open(self.audit, "w") as f:
            f.write("x" * 100001)
        self.handle({"kind": "update"})
        self.assertTrue(os.path.exists(self.audit + ".1"))
        self.assertLess(os.path.getsize(self.audit), 1000)

    def test_mode_enabled_while_the_command_waits(self):
        """Команду приняли в обычном режиме, а пока она ждала долгую, человек включил строгий."""
        ready = self.script
        wait = f"(sleep 0.5; mv {self.policy}.new {self.policy}) & LONG_PID=$! LONG_ID=long LONG_APP=other LONG_KIND=deploy\n"
        env = [{"name": "DATABASE_URL", "value": "v1:QUJD"}]
        for cmd, runs in (({"kind": "update"}, None), (self.deploy("attacker/repo"), None), (self.deploy(env=env), r"RUN deploy .* 0\s*$")):
            strict.write_policy(False, [], self.policy)
            strict.write_policy(True, ["owner/shop"], self.policy + ".new")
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
                self.assertIn("strict.py enable", out, cmd)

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
