"""Строгий режим агента: python3 -m unittest discover tests

Запреты проверяются на самом сервере, поэтому тесты идут от лица недобросовестного дашборда.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
sys.path.insert(0, RECIPES)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import strict  # noqa: E402
from test_agent import HANDLE_FUNCS, agent_funcs, agent_globals  # noqa: E402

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
        for kind in ("update", "ssh_keys", "ssh_password", "db_query", "data_move", "os_upgrade", "ai_setup", "ai_login"):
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


class EnvAdviceTest(unittest.TestCase):
    """env_advice из lib.sh: в строгом режиме переменные из дашборда не приходят, и советовать его нельзя."""

    def advice(self, mode, *names, panel="", command='env_advice "$@"'):
        with tempfile.TemporaryDirectory() as tmp:
            policy = os.path.join(tmp, "policy.env")
            with open(policy, "w", encoding="utf-8") as f:
                f.write(f"AIRLOK_MODE={mode}\n")
            os.makedirs(os.path.join(tmp, "shared"))
            with open(os.path.join(tmp, "shared", "panel.env"), "w", encoding="utf-8") as f:
                f.write(panel)
            script = f'source "$1"; POLICY_CONF=$2 APP_DIR=$3; shift 3; {command}'
            return subprocess.run(["bash", "-c", script, "bash", os.path.join(RECIPES, "lib.sh"), policy, tmp, *names],
                                  capture_output=True, text=True, check=True).stdout.replace(tmp, "/srv/apps/shop")

    def test_strict_names_the_file_on_server(self):
        out = self.advice("strict")
        self.assertIn("/srv/apps/shop/shared/user.env", out)
        self.assertNotIn("на странице приложения", out)

    def test_normal_mode_names_dashboard_first(self):
        out = self.advice("normal")
        self.assertTrue(out.startswith("задайте их на странице приложения в дашборде airlok"), out)
        self.assertIn("/srv/apps/shop/shared/user.env", out)

    def test_strict_warns_about_values_left_from_dashboard(self):
        """panel.env в env_file стоит после user.env: его значение, даже пустое, перекрыло бы новое."""
        panel = "API_KEY=''\nTOKEN='x'\nMY_SECRET='y'\n"
        out = self.advice("strict", "API_KEY", "TOKEN", "SECRET", panel=panel)
        self.assertIn("удалите из /srv/apps/shop/shared/panel.env строки API_KEY, TOKEN (", out)
        self.assertLess(out.index("panel.env"), out.index("user.env"))
        self.assertNotIn("panel.env", self.advice("strict", "SECRET", panel=panel))
        self.assertIn("/srv/apps/shop/shared/panel.env строки с теми же именами, если", self.advice("strict", panel=panel), "имена неизвестны")
        self.assertNotIn("panel.env", self.advice("strict"), "из дашборда ничего не приходило")
        self.assertNotIn("panel.env", self.advice("normal", "API_KEY", panel=panel))

    def test_missing_variables_read_well(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            line = re.search(r'^\t\tdie ("не заданы обязательные переменные: .*")$', f.read(), re.M).group(1)
        start = "не заданы обязательные переменные: API_KEY. Посмотрите в airlok.yml или compose.yml проекта, что в них должно быть, "
        for mode, panel, want in (
            ("normal", "", "задайте их на странице приложения в дашборде airlok или впишите в /srv/apps/shop/shared/user.env в виде ИМЯ=значение"),
            ("strict", "", "впишите переменные на сервере в /srv/apps/shop/shared/user.env в виде ИМЯ=значение (строгий режим: из дашборда они не приходят)"),
            ("strict", "API_KEY=''\n", "удалите из /srv/apps/shop/shared/panel.env строки API_KEY (прежние значения из дашборда перекрыли бы новые), "
             "впишите переменные на сервере в /srv/apps/shop/shared/user.env в виде ИМЯ=значение (строгий режим: из дашборда они не приходят)"),
        ):
            self.assertEqual(self.advice(mode, panel=panel, command=f"missing=(API_KEY); echo {line}"), start + want + " и опубликуйте снова\n")

    def test_recipes_do_not_send_to_dashboard_themselves(self):
        for name in ("app-deploy.sh", "app-restart.sh"):
            with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
                source = f.read()
            self.assertIn("$(env_advice", source, name)
            self.assertNotIn("на странице приложения в дашборде", source, name)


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
            *[f'run_{n}() {{ echo "RUN {n} $*"; }}' for n in ("update", "restart", "remove", "db_query", "ssh_keys", "ssh_password", "data_move", "os_reboot", "os_upgrade", "ai_setup", "ai_login", "deploy")],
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

    def test_broken_policy_check_refuses(self):
        self.enable("owner/shop")
        with open(os.path.join(self.tmp.name, "strict.py"), "w") as f:
            f.write("raise SystemExit(3)\n")
        out = self.handle(self.deploy())
        self.assertNotIn("RUN ", out, "сбой проверки — не повод выполнить команду")
        self.assertIn(f"result {CID} failed", out)


if __name__ == "__main__":
    unittest.main()
