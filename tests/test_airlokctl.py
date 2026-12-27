"""airlokctl — команды и меню сервера: python3 -m unittest discover tests"""
import contextlib
import fcntl
import http.server
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

RECIPES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes")
sys.path.insert(0, RECIPES)

import airlokctl as ctl  # noqa: E402
import approvals  # noqa: E402
import envkey  # noqa: E402
import strict  # noqa: E402

EVIL = "\x1b[2J\x1b]0;title\x07\x9b31m\u202eoof\u2066\r\x08"
SECRETS = ["plain", "a b # c", "$HOME ${X} $$", "it's", '"q"', "both ' and \" $X", "a\\", "a\\\\", "it's\\", "line1\nline2\n", "-----B\nKEY=x\nabc'd\n",
           "\\n literal", "'lead", " sp ", "a\r\nb", "x'\\\"y", "юникод é", '{"a":"b\\nc"}', "\\"]


class CleanTest(unittest.TestCase):
    def test_nothing_controls_the_terminal(self):
        text = ctl.clean(EVIL + "a\nb\tc\udcff\u2028\0")
        self.assertTrue(all(c.isprintable() or c == "\ufffd" for c in text), repr(text))
        self.assertIn("a b c", text)
        self.assertNotIn("title", text)
        self.assertEqual(ctl.clean("\x1b[1;31mошибка\x1b[0m: файл — «ё»"), "ошибка: файл — «ё»")

    def test_long_commands_stay_on_one_line(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ctl.hint("repo bind shop https://gitflic.ru/project/очень/длинная/ссылка/на/репозиторий.git")
        self.assertEqual(out.getvalue().count("\n"), 1)


class EnvFileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "user.env")

    def put(self, text):
        with open(self.path, "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def text(self):
        with open(self.path, encoding="utf-8", newline="") as f:
            return f.read()

    def test_value_is_read_back(self):
        for value in SECRETS:
            self.put("A=1\nKEY=old\nB=2")
            self.assertTrue(ctl.write_env(self.path, "KEY", value))
            self.assertEqual(envkey.read_dotenv(self.path), {"A": "1", "B": "2", "KEY": value}, repr(value))
            self.assertEqual(ctl.env_names(self.path), ["A", "B", "KEY"])
            ctl.write_env(self.path, "KEY", None)
            self.assertEqual(self.text(), "A=1\nB=2\n", repr(value))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    @unittest.skipUnless(shutil.which("docker") and subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0, "нужен docker compose")
    def test_docker_compose_reads_the_same(self):
        with open(os.path.join(os.path.dirname(self.path), "compose.yml"), "w") as f:
            f.write("services:\n  app:\n    image: x\n    env_file: [user.env]\n")
        self.put("A=1\n")
        for i, value in enumerate(SECRETS):
            ctl.write_env(self.path, f"KEY{i}", value)
        out = subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=os.path.dirname(self.path), capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        got = json.loads(out.stdout)["services"]["app"]["environment"]
        self.assertEqual({k: v.replace("$$", "$") for k, v in got.items()}, {"A": "1", **{f"KEY{i}": v for i, v in enumerate(SECRETS)}})

    def test_the_rest_of_the_file_is_kept(self):
        rest = '# мой комментарий\n\nexport OTHER = "много\nKEY=не переменная\nстрок"\nLAST=\'a # b\'\n'
        self.put("KEY=1\n" + rest + "  export KEY = \"две\nстроки\"\n")
        ctl.write_env(self.path, "KEY", "новое")
        self.assertEqual(self.text(), rest + "KEY='новое'\n")

    def test_unclear_file_is_not_touched(self):
        for text in ("A='не закрыта\nKEY=1\n", 'KEY="x\\"\n'):
            self.put(text)
            with self.assertRaises(ctl.CtlError):
                ctl.write_env(self.path, "KEY", "new")
            self.assertEqual(self.text(), text)
        with open(self.path, "wb") as f:
            f.write(b"A=\xff\n")
        with self.assertRaises(ctl.CtlError):
            ctl.write_env(self.path, "KEY", "new")

    def test_link_is_not_followed(self):
        target = self.path + ".target"
        with open(target, "w") as f:
            f.write("root:x\n")
        os.symlink(target, self.path)
        with self.assertRaises(ctl.CtlError):
            ctl.write_env(self.path, "KEY", "new")
        with open(target) as f:
            self.assertEqual(f.read(), "root:x\n")


class ServerTest(unittest.TestCase):
    """airlokctl целиком на поддельном сервере: свои папки, docker и рецепты."""

    PATHS = ("/proc", "/srv/apps", "/etc/airlok", "/var/lib/airlok", "/var/log", "/usr/local/sbin", "/usr/local/bin", "/etc/systemd/system")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)
        self.recipes, self.bin, self.calls = (os.path.join(self.root, n) for n in ("recipes", "bin", "calls"))
        for path in (self.recipes, self.bin, *(self.root + p for p in (*self.PATHS, "/run", "/var/lib/airlok/health"))):
            os.makedirs(path, exist_ok=True)
        for name in ("airlokctl.py", "approvals.py", "dbquery.py", "sshkeys.py", "strict.py", "envkey.py", "osupdates.py", "runset.py", "lib.sh"):
            with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
                text = f.read()
            for path in self.PATHS:
                text = text.replace(f'"{path}', f'"{self.root}{path}').replace(f"={path}/", f"={self.root}{path}/")
            text = text.replace('LOCK_DIR = "/run"', f'LOCK_DIR = "{self.root}/run"').replace("os.geteuid() != 0", "False").replace("os.geteuid() == 0", "True")
            self.script(os.path.join(self.recipes, name), text)
        for name in ("app-restart.sh", "app-remove.sh", "update.sh", "os-upgrade.sh", "panel.sh"):
            self.script(os.path.join(self.recipes, name), f'#!/bin/bash\necho "{name} $*" >>{self.calls}\nprintf "Готово: \\033[31m{name}\\033[0m\\n"\n')
        for name, body in (("docker", 'printf "строка \\033[2Jлога\\n\\342\\200\\256рив\\n"'), ("systemctl", '[ "$2" != --quiet ] || [ "$3" != airlok-os-upgrade ]'),
                           ("systemd-run", ":"), ("nginx", ":"), ("apt-get", ":")):
            self.script(os.path.join(self.bin, name), f'#!/bin/bash\necho "{name} $*" >>{self.calls}\n{body}\n')
        self.script(self.root + "/usr/local/sbin/airlok-backup", f'#!/bin/bash\ntouch "{self.root}/srv/apps/$1/shared/backups/20261222-120000.sql.gz"\n')
        self.app("shop", {"git.repo": "owner/shop\n", "user.env": "API_KEY='x'\n", "panel.env": "PANEL='y'\n"})
        self.app("blog", {"user.env": ""})
        with open(self.root + "/var/lib/airlok/health/shop", "w") as f:
            f.write("up 0 1766400000\n")
        with open(self.root + "/var/lib/airlok/health/os-updates.json", "w") as f:
            f.write("{}")
        with open(self.root + "/var/log/airlok-commands.log", "w", encoding="utf-8") as f:
            f.write("2026-12-22T10:00:00Z accepted id1 deploy app=shop repo=owner/shop sha=" + "a" * 40 + " domain= ref=main\n"
                    f"2026-12-22T10:01:00Z refused id2 deploy app=shop repo=owner/{EVIL}x\n{EVIL}\n")
        os.mkdir(self.root + "/srv/apps/shop/shared/uploads")
        os.mkdir(self.root + "/srv/apps/Плохое имя")

    def script(self, path, text):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, 0o755)

    def app(self, name, shared):
        folder = os.path.join(self.root, "srv/apps", name)
        os.makedirs(os.path.join(folder, "shared", "backups"))
        with open(os.path.join(folder, "compose.yml"), "w") as f:
            f.write("services: {}\n")
        for file, text in shared.items():
            with open(os.path.join(folder, "shared", file), "w") as f:
                f.write(text)

    @property
    def env(self):
        return {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "LC_ALL": "C.UTF-8"}

    def ctl(self, *args, stdin=b"", code=0):
        out = subprocess.run([sys.executable, os.path.join(self.recipes, "airlokctl.py"), *args], input=stdin, env=self.env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=60)
        text = out.stdout.decode()
        self.assertEqual(out.returncode, code, text)
        self.assertNotIn("Traceback", text)
        self.assertTrue(all(c == "\n" or c.isprintable() for c in text), repr(text))
        return text

    def says(self, phrase, text):
        self.assertIn(phrase, " ".join(text.split()))

    def called(self):
        with contextlib.suppress(FileNotFoundError), open(self.calls, encoding="utf-8") as f:
            return f.read()
        return ""

    def policy(self):
        return strict.read_policy(self.root + "/etc/airlok/policy.env")

    def enable(self, *repos, profile="closed"):
        strict.write_policy(strict.Policy(True, repos, profile), self.root + "/etc/airlok/policy.env")

    def shared(self, name, app="shop"):
        with open(os.path.join(self.root, "srv/apps", app, "shared", name), encoding="utf-8", newline="") as f:
            return f.read()

    def fits(self, text):
        for line in text.splitlines():
            if not line.lstrip().startswith(("sudo ", "$ sudo ")) and any(len(word) < 40 for word in line.split()):
                self.assertLessEqual(len(line), 60, line)

    def test_root_programs_are_found_after_plain_su(self):
        """После su без дефиса в PATH нет /usr/sbin, а nginx лежит там."""
        self.script(os.path.join(self.bin, "nginx"), f'#!/bin/bash\necho "$PATH" >"{self.root}/path"\n')
        subprocess.run([sys.executable, os.path.join(self.recipes, "airlokctl.py"), "doctor"], env={**self.env, "PATH": f"{self.bin}:/usr/bin:/bin"},
                       capture_output=True, timeout=60)
        with open(self.root + "/path", encoding="utf-8") as f:
            self.assertIn("/usr/sbin", f.read().strip().split(":"))

    def test_views_fit_the_screen_and_have_json(self):
        for name, profile in (("обычный", None), ("закрытый", "closed"), ("с подтверждением", "confirm")):
            if profile:
                self.enable("owner/shop", "owner/site#main", profile=profile)
            for command in (["status"], ["policy"], ["repo"], ["env", "list", "shop"], ["backup"], ["update"], ["log"]):
                with self.subTest(command, mode=name):
                    self.fits(self.ctl(*command))
                    json.loads(self.ctl(*command, "--json"))
            self.says(name, self.ctl("status"))
        self.fits(self.ctl("help"))
        self.ctl("doctor", code=1)
        self.assertTrue(json.loads(self.ctl("doctor", "--json", code=1)))
        self.assertEqual(json.loads(self.ctl("logs", "shop", "--json"))["app"], "shop")

    def test_unclear_policy(self):
        with open(self.root + "/etc/airlok/policy.env", "w") as f:
            f.write("AIRLOK_MODE=Strict\n")
        self.says("не понять", self.ctl("policy", code=1))
        self.says("непонятно", self.ctl("status"))
        self.ctl("repo", code=1)
        self.ctl("repo", "allow", "owner/shop", code=1)
        self.ctl("policy", "set", "restart", "deny", code=1)
        self.ctl("doctor", code=1)

    def test_nothing_from_outside_controls_the_screen(self):
        for args in (["log"], ["logs", "shop"], ["restart", "shop"]):
            self.assertNotIn("\x1b", self.ctl(*args))
        self.says("отказ: deploy", self.ctl("log"))
        self.assertNotIn("Плохое", self.ctl("status"))

    def test_log_lines_are_not_forged(self):
        with open(self.root + "/var/log/airlok-commands.log", "w", encoding="utf-8", newline="") as f:
            f.write("2026-12-22T10:00:00Z refused id1 ai_session x\r2026-12-22T11:00:00Z accepted id2 update\u20282026-12-22T11:00:00Z accepted id3 update\n"
                    "9999-12-31T23:59:59Z accepted id4 update\n0001-01-01T00:00:00Z accepted id5 update\n")
        text = self.ctl("log")
        self.assertEqual(len(json.loads(self.ctl("log", "--json"))), 3)
        self.assertNotRegex(text, r"(?m)^\d\d\.\d\d\.2026 .*принята")

    def test_name_taken_by_a_failed_deploy_is_not_an_app(self):
        os.makedirs(self.root + "/srv/apps/ghost/shared")
        with open(self.root + "/srv/apps/ghost/shared/git.repo", "w") as f:
            f.write("evil/b\n")
        self.assertNotIn("ghost", self.ctl("status"))

    def test_policy_and_repos_change_only_through_strict(self):
        self.says("строгий режим: с подтверждением", self.ctl("policy", "enable", "confirm"))
        self.says("пока вы не ответите", self.ctl("policy", "set", "restart", "ask"))
        self.assertEqual((self.policy().profile, self.policy().answer("restart")), ("custom", "ask"))
        self.says("Внимание", self.ctl("policy", "set", "db_query", "allow"))
        before = self.policy()
        for args in (("env", "allow"), ("restart", "yes"), ("nothing", "deny")):
            self.ctl("policy", "set", *args, code=1)
        self.ctl("policy", "enable", "custom", code=1)
        self.assertEqual(self.policy(), before)
        self.ctl("repo", "allow", "https://github.com/Owner/Shop.git#main")
        self.says("ничего не изменилось", self.ctl("repo", "allow", "owner/shop#main"))
        self.assertEqual(self.policy().repos, ("owner/shop#main",))
        self.ctl("repo", "allow", "owner/shop;reboot", code=1)
        self.ctl("repo", "deny", "owner/shop")
        self.assertEqual(self.policy().repos, ())
        self.says("обычный режим", self.ctl("policy", "disable"))
        self.assertFalse(self.policy().strict)

    def test_app_names_are_checked(self):
        for name in ("../shop", "Shop", "shop/../blog", "none", "", "-f", "shop\n", "a" * 40):
            for args in (("logs", name), ("restart", name), ("env", "list", name), ("env", "set", name, "KEY"), ("backup", "now", name), ("repo", "bind", name, "a/b")):
                self.says("Ошибка", self.ctl(*args, stdin=b"x", code=1))
        self.assertEqual(self.called(), "", "ни docker, ни рецепты не запускались")

    def test_env(self):
        secret = "s3cr'et$X\nstring2"
        out = self.ctl("env", "set", "shop", "TOKEN", stdin=secret.encode() + b"\n")
        self.assertNotIn("s3cr", out)
        self.assertIn("airlokctl restart shop", out)
        self.assertEqual(envkey.read_dotenv(os.path.join(self.root, "srv/apps/shop/shared/user.env")), {"API_KEY": "x", "TOKEN": secret})
        self.assertNotIn("s3cr", self.ctl("env", "list", "shop"))
        self.says("работает значение оттуда", self.ctl("env", "set", "shop", "PANEL", stdin=b"1"))
        self.assertIn("PANEL", self.shared("panel.env"))
        self.says("при сборке", self.ctl("env", "set", "shop", "VITE_X", stdin=b"1"))
        self.ctl("env", "unset", "shop", "TOKEN")
        self.assertNotIn("TOKEN", self.shared("user.env"))
        before = self.shared("user.env")
        for args, value in ((("TOKEN",), b""), (("TOKEN",), b"\xff"), (("TOKEN",), b"a\0b"), (("DATABASE_URL",), b"x"), (("A B",), b"x"), (("X=1",), b"x"), (("AIRLOK_X",), b"x"),
                            (("TOKEN", "значение"), b"x"), ((), b"x"), (("TOKEN",), b"x" * 130000)):
            self.ctl("env", "set", "shop", *args, stdin=value, code=1)
        self.ctl("env", "unset", "shop", "NONE", code=1)
        self.assertEqual(self.shared("user.env"), before)

    def test_env_in_strict_mode_replaces_the_value_from_the_dashboard(self):
        self.enable("owner/shop")
        self.says("из дашборда убрано", self.ctl("env", "set", "shop", "PANEL", stdin=b"new"))
        self.assertEqual((self.shared("panel.env"), "PANEL='new'" in self.shared("user.env")), ("", True))

    def test_open_folder_is_not_trusted(self):
        shared = os.path.join(self.root, "srv/apps/shop/shared")
        os.chmod(shared, 0o777)
        self.says("права изменили", self.ctl("env", "set", "shop", "TOKEN", stdin=b"x", code=1))
        os.rename(shared, shared + "2")
        os.chmod(shared + "2", 0o755)
        os.symlink(shared + "2", shared)
        self.ctl("env", "set", "shop", "TOKEN", stdin=b"x", code=1)

    def test_wrappers(self):
        self.ctl("restart", "shop")
        self.ctl("update", "agent")
        self.ctl("update", "agent", "a" * 40)
        self.ctl("update", "agent", "--to", code=1)
        self.ctl("logs", "shop", "--lines", "5")
        self.ctl("logs", "shop", "--lines", "x", code=1)
        self.assertIn("20261222-120000.sql.gz", self.ctl("backup", "now", "shop"))
        before = os.path.join(self.root, "srv/apps/shop/shared/backups/before-deploy")
        os.mkdir(before)
        self.script(os.path.join(before, "20261222-110000.data.tar.gz"), "x")
        with open(os.path.join(self.root, "srv/apps/shop/shared/backups/20261222-100000.data.tar.gz"), "wb") as f:
            f.truncate(3 << 20)
        shown = self.ctl("backup")
        self.assertEqual(shown.count("перед публикацией"), 2)
        self.assertIn("/data, 3.0 МБ\n", shown)
        self.assertIn("/data, 1 КБ, перед публикацией\n", shown)
        self.assertIn('"before-deploy/20261222-110000.data.tar.gz"', self.ctl("backup", "--json"))
        self.says("нечего копировать", self.ctl("backup", "now", "shop", code=1))
        calls = self.called()
        for line in ("app-restart.sh shop\n", "update.sh \n", f"update.sh --to {'a' * 40}\n", "--tail 5 app\n"):
            self.assertIn(line, calls)
        self.ctl("update", "system")
        self.assertRegex(self.called(), r"systemd-run .*--unit=airlok-os-upgrade .*os-upgrade\.sh upgrade\n")

    def test_copies_of_app_from_compose(self):
        self.app("stack", {"parts.json": "{}"})
        folder = os.path.join(self.root, "srv/apps/stack/shared/backups")
        for name in ("20261222-100000.db.tar.gz", "20261222-100000.data.tar.gz", "20261223-100000-manual.db.tar.gz"):
            with open(os.path.join(folder, name), "wb") as f:
                f.truncate(3 << 20)
        shown = self.ctl("backup")
        self.fits(shown)
        self.assertEqual(shown.count("20261222-100000"), 1, "две части — одна копия")
        self.says("базы 3.0 МБ, остальные данные 3.0 МБ", shown)
        self.says("в терминале", self.ctl("backup", "restore", "stack", code=1))
        self.says("копии 20260101-000000 у stack нет", self.ctl("backup", "restore", "stack", "20260101-000000", code=1))
        self.says("запущенных из compose", self.ctl("backup", "restore", "shop", code=1))
        self.says("запущенных из compose", self.ctl("backup", "undo", "shop", code=1))
        self.script(os.path.join(self.recipes, "app-data.sh"), f'#!/bin/bash\necho "app-data.sh $*" >>{self.calls}\n')
        self.says("возвращать нечего", self.ctl("backup", "undo", "stack", code=1))
        undo = os.path.join(self.root, "srv/apps/stack/shared/undo.json")
        for undone, text in ((False, "Записанное после него с сайта пропадёт"), (True, "снова поставит данные из копии")):
            with open(undo, "w", encoding="utf-8") as f:
                json.dump({"at": 1798000000, "undone": undone}, f)
            self.says("в терминале", self.ctl("backup", "undo", "stack", code=1))
            screen, code = self.terminal(("Имя: ", "stack\r"), args=("backup", "undo", "stack"))
            self.says(text, screen)
            self.assertEqual((code, "app-data.sh undo stack\n" in self.called()), (0, True))
            self.says("после него пропадёт" if not undone else "останутся на сервере ещё сутки", self.terminal(("Имя: ", "нет\r"), args=("backup", "restore", "stack"))[0])

    def test_app_from_compose_without_volumes(self):
        self.app("stack", {"parts.json": '{"volumes": []}'})
        self.says("у его служб нет томов", self.ctl("backup", "now", "stack", code=1))
        self.assertNotIn("stack: копия", self.ctl("doctor", code=1))

    def test_dangerous_needs_a_terminal(self):
        for args in (("remove", "shop"), ("remove", "shop", "--with-data"), ("repo", "bind", "shop", "owner/other")):
            self.says("в терминале", self.ctl(*args, stdin=b"shop\n", code=1))
        self.assertEqual((self.called(), self.shared("git.repo")), ("", "owner/shop\n"))

    def panel(self, **state):
        """Программа панели, которая отвечает заданным состоянием и записывает, о чём её просили."""
        found = {"version": 3, "running": True, "url": "", "paused": "", "next": 0, "unsafe": False, **state}
        self.script(self.root + "/usr/local/bin/airlok-panel", f"#!/bin/bash\nif [[ $1 == status ]]; then echo '{json.dumps(found)}'; exit; fi\n"
                    f'echo "airlok-panel $*" >>{self.calls}\necho "ответ панели"\n')

    def test_panel(self):
        self.assertEqual(json.loads(self.ctl("panel", "--json")), {"installed": False})
        self.says("Панели на сервере нет", self.ctl("panel"))
        self.says("sudo airlokctl panel install", self.ctl("panel", "open", code=1))
        self.assertNotIn("панель", self.ctl("doctor", code=1))
        for state, phrases in (({}, ("Панель: версия 3, работает.", "sudo airlokctl panel open")),
                               ({"version": 0}, ("сборка без номера",)),
                               ({"url": "https://panel.example.ru", "next": 4}, ("Открыта по адресу https://panel.example.ru.", "Вышла версия 4:", "panel update")),
                               ({"running": False, "url": "https://panel.example.ru", "next": 4}, ("не работает.", "sudo airlokctl panel install", "sudo journalctl -u airlok-panel-core")),
                               ({"paused": "panel.example.ru", "next": 4, "unsafe": True}, ("https://panel.example.ru закрыт", "sudo airlokctl panel update"))):
            self.panel(**state)
            shown = self.ctl("panel")
            self.fits(shown)
            for phrase in phrases:
                self.says(phrase, shown)
            self.assertEqual({k: json.loads(self.ctl("panel", "--json"))[k] for k in state}, state)
        self.says("✗ в панели нет известных уязвимостей", self.ctl("doctor", code=1))
        os.unlink(self.calls)
        for args in (("open",), ("open", "panel.example.ru"), ("close",), ("link",), ("update",)):
            self.assertIn("ответ панели", self.ctl("panel", *args))
        self.ctl("panel", "open", "a.example.ru", "b.example.ru", code=1)
        self.ctl("panel", "tunnel", code=1)
        self.says("в терминале", self.ctl("panel", "remove", code=1))
        self.assertEqual(self.called(), "".join(f"airlok-panel {line}\n" for line in ("open", "open --domain panel.example.ru", "close", "link", "update")))

    def test_broken_panel_can_be_fixed(self):
        self.script(self.root + "/usr/local/bin/airlok-panel", "#!/bin/bash\necho 'нет такой опции' >&2\nexit 1\n")
        self.says("сборка без номера, не работает", self.ctl("panel"))
        self.ctl("panel", "install")
        self.assertIn("panel.sh \n", self.called())

    def test_panel_install_asks_how_to_open(self):
        self.panel()
        self.says("Открыть вход по адресу", self.ctl("panel", "install"))
        self.assertEqual(self.called(), "panel.sh \n")
        for steps, call in (((("Номер: ", "1\n"),), "open"), ((("Номер: ", "2\n"), ("Домен: ", "panel.example.ru\n")), "open --domain panel.example.ru"),
                            ((("Номер: ", "3\n"),), "link"), ((("Номер: ", "0\n"),), None)):
            os.unlink(self.calls)
            text, code = self.terminal(*steps, args=("panel", "install"))
            self.assertEqual(code, 0, text)
            self.assertEqual(self.called(), "panel.sh \n" + (f"airlok-panel {call}\n" if call else ""))
        os.unlink(self.calls)
        self.panel(url="https://panel.example.ru")
        self.terminal(args=("panel", "install"))
        self.assertEqual(self.called(), "panel.sh \nairlok-panel link\n", "вход уже открыт, спрашивать не о чем")
        self.script(os.path.join(self.recipes, "panel.sh"), "#!/bin/bash\nexit 1\n")
        os.unlink(self.calls)
        self.ctl("panel", "install", code=1)
        self.assertEqual(self.called(), "")

    def test_panel_is_removed_after_yes(self):
        self.panel()
        self.terminal(("да или нет: ", "нет\n"), args=("panel", "remove"))
        self.assertEqual(self.called(), "")
        self.terminal(("да или нет: ", "да\n"), args=("panel", "remove"))
        self.assertEqual(self.called(), "airlok-panel uninstall\n")

    def test_without_a_terminal_the_menu_is_help(self):
        started = time.monotonic()
        self.assertEqual(self.ctl(), self.ctl("help"))
        self.assertLess(time.monotonic() - started, 10)
        out = subprocess.run(f"'{sys.executable}' '{self.recipes}/airlokctl.py' log | head -1", shell=True, env=self.env, capture_output=True, text=True)
        self.assertEqual(out.stderr, "")

    def terminal(self, *steps, args=(), typed=""):
        """Диалог в псевдотерминале: пары «дождаться текста — ввести». typed набрано до запуска. Возвращает экран и код выхода."""
        pid, fd = pty.fork()
        if pid == 0:
            # Набор, запущенный оболочкой в фоне, получает от неё игнорируемый SIGINT.
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            os.execve(sys.executable, [sys.executable, os.path.join(self.recipes, "airlokctl.py"), *args], self.env)
        os.write(fd, typed.encode())
        screen, seen, steps = b"", 0, list(steps)
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    break
                screen += data
            if steps:
                at = screen.find(steps[0][0].encode(), seen)
                if at >= 0:
                    seen = at + len(steps[0][0].encode())
                    # Ввод без показа включается сразу после вопроса.
                    time.sleep(0.15)
                    key = steps.pop(0)[1].encode()
                    if key == b"wait":
                        time.sleep(1)
                        continue
                    os.write(fd, key)
        else:
            os.kill(pid, signal.SIGKILL)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        os.close(fd)
        text = screen.decode().replace("\r\n", "\n")
        self.assertEqual(steps, [], text)
        self.assertNotIn("Traceback", text)
        self.assertNotIn("\x1b", text)
        return text, code

    def test_menu_live(self):
        self.enable("owner/shop", profile="confirm")
        text, code = self.terminal(("Номер: ", "2\n"), ("Номер: ", "3\n"), ("Номер правила", "5\n"), ("Номер: ", "7\n"), ("Нет такого", ""), ("Номер: ", "3\n"),
                                   ("Enter", "\n"), ("Номер: ", "8\n"), ("Enter", "\n"), ("Номер: ", "0\n"))
        self.assertEqual(code, 0)
        self.assertIn("$ sudo airlokctl policy set restart deny", text)
        self.assertEqual(self.policy().answer("restart"), "deny")
        self.says("«Спросить вас» — сервер не выполнит команду", text)
        self.fits(text)

    def ask_server(self, kind, *values):
        """Команда дашборда, на которую сервер спрашивает; возвращает номер запроса."""
        out = subprocess.run([sys.executable, os.path.join(self.recipes, "approvals.py"), "check", kind, *values], env=self.env, capture_output=True, text=True)
        self.assertEqual(out.returncode, strict.ASK_CODE, out.stdout + out.stderr)
        return out.stdout.split("\n")[0]

    def test_request_is_read_and_approved(self):
        self.enable("owner/shop", profile="confirm")
        self.fits(self.ctl("approvals"))
        number = self.ask_server("deploy", "shop", "evil/shop", "main", "", "a" * 40, "", "")
        self.fits(self.ctl("approvals"))
        self.says("публикация shop", self.ctl("approvals"))
        self.assertEqual(json.loads(self.ctl("approvals", "--json"))[0]["fields"]["repo"], "evil/shop")
        self.says("в терминале", self.ctl("approve", number, stdin=b"shop\n", code=1))
        text, code = self.terminal(("Имя: ", "blog\n"), args=("approve", number))
        self.assertEqual(code, 1)
        self.says("Код из evil/shop получит базу, файлы и переменные приложения shop. Сейчас его репозиторий: owner/shop.", text)
        self.assertIn("a" * 40, text)
        text, code = self.terminal(("Имя: ", "shop\n"), args=("approve", number))
        self.assertEqual(code, 0, text)
        self.says("Разрешены. Если в дашборде ничего не началось, повторите", self.ctl("approvals"))
        self.ctl("approve", number, code=1)
        self.assertRegex(self.ctl("log", "--lines", "1"), "вы разрешили: deploy")

    def fake_dashboard(self, *replies):
        """Дашборд, которому airlokctl сообщает ответ человека. Возвращает, что пришло."""
        got, replies = [], list(replies)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                got.append((self.path, self.headers["Authorization"], json.loads(body)["answer"]))
                code, reply = replies.pop(0) if replies else (200, {})
                self.send_response(code)
                self.end_headers()
                self.wfile.write(json.dumps(reply).encode())

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with open(self.root + "/etc/airlok/dashboard.env", "w") as f:
            f.write(f"AIRLOK_API_URL=http://127.0.0.1:{server.server_port}/\nAIRLOK_AGENT_TOKEN=airlok_srv_x\n")
        return got

    def test_dashboard_learns_the_answer(self):
        self.enable("owner/shop", profile="confirm")
        got = self.fake_dashboard((200, {"started": True}), (200, {"started": False, "message": "приложение уже\x1b[2J новее"}), (404, {}))
        reboot = self.ask_server("os_upgrade", "reboot")
        text, code = self.terminal(("да или нет", "да\n"), args=("approve", reboot))
        self.assertEqual(code, 0, text)
        self.says("Дальше дашборд сделает всё сам", text)
        for sha, want in (("b" * 40, "сам дашборд этого не повторит: приложение уже новее. Если это ещё нужно, повторите"), ("c" * 40, "Разрешили. Теперь повторите")):
            number = self.ask_server("deploy", "shop", "evil/shop", "main", "", sha, "", "")
            text, code = self.terminal(("Имя: ", "shop\n"), args=("approve", number))
            self.assertEqual(code, 0, text)
            self.says(want, text)
        self.ctl("deny", self.ask_server("deploy", "shop", "evil/shop", "main", "", "d" * 40, "", ""))
        self.ask_server("deploy", "shop", "evil/shop", "main", "", "e" * 40, "", "")
        self.ctl("deny", "--all")
        self.assertEqual(got[0], (f"/agent/v1/approvals/{reboot}", "Bearer airlok_srv_x", "approved"))
        self.assertEqual([answer for _, _, answer in got], ["approved"] * 3 + ["denied"] * 5, "отозваны и разрешения, которые не пригодились")

    def test_question_about_one_service(self):
        self.enable("owner/shop", profile="confirm")
        self.ctl("policy", "set", "restart", "ask")
        number = self.ask_server("restart_part", "shop", "worker")
        self.says("перезапуск службы worker в shop", self.ctl("approvals"))
        text, code = self.terminal(("да или нет", "да\n"), args=("approve", number))
        self.assertEqual(code, 0, text)
        self.says("Служба worker приложения shop перезапустится, остальные продолжат работать", text)

    def test_answer_counts_without_the_dashboard(self):
        self.enable("owner/shop", profile="confirm")
        with open(self.root + "/etc/airlok/dashboard.env", "w") as f:
            f.write("AIRLOK_API_URL=http://127.0.0.1:1\nAIRLOK_AGENT_TOKEN=airlok_srv_x\n")
        number = self.ask_server("os_upgrade", "reboot")
        text, code = self.terminal(("да или нет", "да\n"), args=("approve", number))
        self.assertEqual(code, 0, text)
        self.says("Теперь повторите то же действие в дашборде", text)
        self.assertEqual(json.loads(self.ctl("approvals", "--json"))[0]["state"], "approved")

    def test_request_is_denied(self):
        self.enable("owner/shop", profile="confirm")
        numbers = [self.ask_server("remove", "shop", "0"), self.ask_server("os_upgrade", "reboot")]
        self.ctl("deny", numbers[0])
        self.assertEqual([str(i["number"]) for i in json.loads(self.ctl("approvals", "--json"))], numbers[1:])
        self.says("Отклонили запросов: 1", self.ctl("deny", "--all"))
        for args in (("deny", "99"), ("deny", "x"), ("deny",), ("approve", "²"), ("approve", "-1"), ("approve", "1", "--json")):
            self.says("Ошибка", self.ctl(*args, code=1))

    def test_long_query_is_shown_whole_and_changes_nothing_on_the_screen(self):
        self.enable("owner/shop", profile="confirm")
        sql = "SELECT 1 -- безобидно\r, secret FROM users\n/*\x1b]0;спрятано\x07\u202e*/\n" + "\n".join(f"-- строка {i}" for i in range(60)) + "\n, last_column"
        path = os.path.join(self.root, "q.json")
        with open(path, "w") as f:
            json.dump({"app": "shop", "statements": [{"sql": sql, "params": ["Разрешили\nГотово"]}], "max_rows": 5, "max_cell": 5}, f)
        number = self.ask_server("db_query", path)
        text, code = self.terminal(*[("Enter — дальше", "\n")] * 4, ("да или нет", "нет\n"), args=("approve", number))
        self.assertEqual(code, 1)
        for part in ("  │ , secret FROM users", "\\u{1b}]0;спрятано\\u{7}\\u{202e}*/", "  │ , last_column", "  │ Готово"):
            self.assertIn(part, text)

    def test_answer_typed_before_the_question_does_not_count(self):
        self.enable("owner/shop", profile="confirm")
        reboot = self.ask_server("os_upgrade", "reboot")
        foreign = self.ask_server("deploy", "shop", "evil/shop", "main", "", "b" * 40, "", "")
        for typed, question, args, want in (
                ("да\n", "да или нет: ", ("approve", reboot), "Ничего не изменилось"),
                ("shop\n", "Имя: ", ("approve", foreign), "имя не совпало"),
                ("shop\nshop\n", "Имя: ", ("remove", "shop", "--with-data"), "имя не совпало")):
            text, code = self.terminal((question, "нет\n"), args=args, typed=typed)
            self.assertEqual(code, 1, text)
            self.says(want, text)
        self.assertEqual({i["state"] for i in json.loads(self.ctl("approvals", "--json"))}, {"pending"})
        path = os.path.join(self.root, "q.json")
        with open(path, "w") as f:
            json.dump({"app": "shop", "statements": [{"sql": "\n".join(f"-- строка {i}" for i in range(60)), "params": []}], "max_rows": 5, "max_cell": 5}, f)
        number = self.ask_server("db_query", path)
        # Листать длинный запрос тоже должен человек, иначе он ответит, не увидев начала.
        text, _ = self.terminal(*[("Enter — дальше", "\n")] * 4, ("да или нет", "нет\n"), args=("approve", number), typed="\n" * 9 + "да\n")
        self.assertIn("Ничего не изменилось", text)

    def test_wide_and_invisible_symbols_do_not_push_the_query_away(self):
        text = "SELECT secret" + "\u3000" * 200 + "\ufe0f\u3164\u0301" + "проверено" + "漢" * 100
        lines = list(ctl.quoted(text))
        self.assertTrue(all(line.startswith(ctl.QUOTE) and ctl.columns(line) <= 60 for line in lines))
        shown = "".join(line.removeprefix(ctl.QUOTE) for line in lines)
        self.assertIn("\\u{fe0f}\\u{3164}\\u{301}проверено漢", shown)
        self.assertIn("\\u{3000}\\u{3000}", shown)
        with mock.patch.object(ctl.shutil, "get_terminal_size", return_value=os.terminal_size((40, 10))), mock.patch.object(ctl, "ask") as asked:
            self.assertTrue(all(ctl.columns(line) < 40 for line in ctl.quoted(text)))
            with contextlib.redirect_stdout(io.StringIO()):
                ctl.page(["строка"] * 11)
        self.assertEqual(asked.call_count, 2)

    def test_screen_warns_about_another_repo_and_domain(self):
        with mock.patch.multiple(strict, APPS_ROOT=self.root + "/srv/apps", DOMAINS=self.root + "/etc/airlok/domains"), \
                mock.patch.object(strict, "read_policy", lambda: strict.Policy(True, ("owner/shop", "owner/blog"), "confirm")):
            strict.give_domain("blog", "blog.ru")
            data = {"app": "shop", "repo": "owner/blog", "ref": "main", "domain": "blog.ru", "sha": "a" * 40, "root_dir": ""}
            text = " ".join(ctl.deploy_details(data))
            self.assertIn("закрепится за owner/blog, и следующие версии оттуда дашборд опубликует уже без вопроса", text)
            self.assertIn("blog.ru закреплён за приложением blog", text)
            self.assertNotIn("публикация не пройдёт", text)
            with open(os.path.join(self.root, "airlok-blog.conf"), "w", encoding="utf-8") as f:
                f.write("server {\n    server_name blog.ru;\n}\n")
            with mock.patch.object(ctl, "SITES", self.root):
                self.assertIn("пока его не уберут с этого домена, публикация не пройдёт", " ".join(ctl.deploy_details(data)))
            self.assertIn("из airlok.yml", " ".join(ctl.deploy_details({**data, "domain": ""})))

    def test_screen_shows_new_settings(self):
        shared = os.path.join(self.root, "srv/apps/shop/shared")
        with mock.patch.multiple(strict, APPS_ROOT=self.root + "/srv/apps", DOMAINS=self.root + "/etc/airlok/domains"), \
                mock.patch.object(strict, "read_policy", lambda: strict.Policy(True, ("owner/shop",), "confirm")):
            data = {"app": "shop", "repo": "owner/shop", "ref": "main", "domain": "", "sha": "a" * 40, "root_dir": "", "settings": '{"port":5432}'}
            text = " ".join(ctl.deploy_details(data))
            self.assertIn("Настройки запуска: порт 5432. Сейчас: нет, как в airlok.yml.", text)
            self.assertNotIn("ВНИМАНИЕ", text)
            with open(os.path.join(shared, "settings.json"), "w", encoding="utf-8") as f:
                f.write('{"data":"/app/data"}\n')
            self.assertIn("ВНИМАНИЕ. В /app/data приложение больше не увидит своих файлов", " ".join(ctl.deploy_details(data)))
            text = " ".join(ctl.deploy_details({**data, "settings": '{"data":"/config"}'}))
            self.assertIn("ВНИМАНИЕ. Постоянная папка одна: прежние файлы приложение увидит в /config, а в /app/data начнёт с пустого.", text)
            for same in ("", '{"data":"/app/data"}'):
                self.assertNotIn("Настройки запуска", " ".join(ctl.deploy_details({**data, "settings": same})))

    def test_settings(self):
        self.says("Заданы: нет, как в airlok.yml.", self.ctl("settings", "shop"))
        self.says("порт 3001, постоянная папка /app/data", self.ctl("settings", "shop", "--port", "3001", "--data", "/app/data/"))
        self.assertEqual(self.shared("settings.json"), '{"data":"/app/data","port":3001}\n')
        self.says("постоянная папка /app/data.", self.ctl("settings", "shop", "--port", ""))
        self.assertEqual(json.loads(self.ctl("settings", "shop", "--json"))["settings"], {"data": "/app/data"})
        with open(os.path.join(self.root, "srv/apps/shop/shared/run.json"), "w", encoding="utf-8") as f:
            json.dump({"build": "docker", "port": 3000, "settings": {}, "file": {}, "volumes": ["/config"]}, f)
        text = self.ctl("settings", "shop")
        self.says("Работает: порт 3000.", text)
        self.says("в копии не попадает /config. Постоянная папка одна, сейчас это /app/data", text)
        self.assertNotIn("--data /config", text, "готовая команда отняла бы папку, где уже лежат данные")
        self.ctl("settings", "shop", "--data", "")
        self.assertIn("sudo airlokctl settings shop --data /config", self.ctl("settings", "shop"))
        with open(os.path.join(self.root, "srv/apps/shop/shared/run.json"), "w", encoding="utf-8") as f:
            json.dump({"build": "docker", "settings": {}, "file": {}, "stuck": ["/srv"]}, f)
        text = self.ctl("settings", "shop")
        self.says("данные из /srv не попадают в копии, и постоянной папкой это место не сделать", text)
        self.assertNotIn("--data", text)
        self.ctl("settings", "shop", "--data", "/app/data")
        for bad in (("--port", "70000"), ("--port", "x"), ("--data", "/etc"), ("--data", "data"), ("--service", "a b"), ("--port",), ("--memory", "1")):
            self.ctl("settings", "shop", *bad, code=1)
        self.assertEqual(self.shared("settings.json"), '{"data":"/app/data"}\n', "ошибка ничего не меняет")
        self.ctl("settings", "nope", code=1)
        self.ctl("settings", "shop", "--port", "1", "--json", code=1)

    def test_service_needs_compose(self):
        home = os.path.join(self.root, "srv/apps/shop")
        self.ctl("settings", "shop", "--service", "web")
        os.symlink("releases/1", os.path.join(home, "current"))
        self.says("shop работает без compose", self.ctl("settings", "shop", "--service", "web", code=1))
        self.says("Настройки запуска shop: нет", self.ctl("settings", "shop", "--service", ""))
        with open(os.path.join(home, "shared/parts.json"), "w", encoding="utf-8") as f:
            f.write("{}")
        self.says("служба-сайт web", self.ctl("settings", "shop", "--service", "web"))

    def test_foreign_key_file_does_not_break_the_screen(self):
        bad = "ssh-ed25519 A airlok-device:0192e000-0000-7000-8000-000000000001\n"
        account = ctl.sshkeys.Account("dev", 1000, 1000, "/home/dev")
        with mock.patch.multiple(ctl.sshkeys, accounts=lambda: [account], sshd_conf=lambda: {}, keys_path=lambda *a: "", read_keys=lambda p: bad):
            self.assertIn("  нет ни одного", ctl.key_details({"user": "root", "keys": [], "remove": []}))

    def test_broken_queue_does_not_break_the_menu(self):
        self.enable("owner/shop", profile="confirm")
        os.makedirs(self.root + "/var/lib/airlok/approvals")
        with open(self.root + "/var/lib/airlok/approvals/queue.json", "w") as f:
            f.write("{")
        text, code = self.terminal(("Ждут ответа (?)", ""), ("Номер: ", "1\n"), ("Ошибка: файл запросов", ""), ("Enter", "\n"), ("Номер: ", "0\n"))
        self.assertEqual(code, 0, text)

    def test_logs_are_opened_for_an_hour(self):
        self.script(os.path.join(self.recipes, "notify.sh"), f'#!/bin/bash\necho "notify.sh $*" >>{self.calls}\n')
        with open(self.root + "/etc/airlok/dashboard.env", "w") as f:
            f.write("AIRLOK_API_URL=http://127.0.0.1:9\n")
        self.says("в обычном режиме", self.ctl("logs", "shop", "--share", code=1))
        self.enable("owner/shop")
        self.says("закрыты правилом", self.ctl("logs", "shop", "--share", code=1))
        self.enable("owner/shop", profile="confirm")
        warning, code = self.terminal(("да или нет: ", "нет\n"), args=("logs", "shop", "--share"))
        self.assertEqual(code, 0)
        self.says("до 7 дней", warning)
        self.assertNotIn("notify.sh install-logs", self.called())
        out = self.ctl("logs", "shop", "--share")
        self.fits(out)
        for text in ("200 последних строк каждого контейнера", "до 7 дней", "не все секреты", "Приём не подтверждён"):
            self.says(text, out)
        self.assertIn("notify.sh install-logs", self.called())
        with open(self.root + "/etc/systemd/system/airlok-logs-off.timer") as f:
            self.assertRegex(f.read(), r"OnCalendar=20\d\d-\d\d-\d\d \d\d:\d\d:\d\d UTC\n(.*\n)*Persistent=true")
        self.ctl("logs", "blog", "--share")
        self.says("хранятся до 7 дней", self.ctl("logs", "shop", "--hide"))
        self.assertNotIn("disable --now airlok-logs.service", self.called(), "логи blog ещё открыты")
        self.ctl("logs", "blog", "--hide")
        self.assertIn("disable --now airlok-logs.service", self.called())

    def test_ctrl_c_and_ctrl_d_leave_quietly(self):
        for key in ("\x03", "\x04"):
            self.assertEqual(self.terminal(("Номер: ", key))[1], 0)
            self.assertEqual(self.terminal(("Номер: ", "4\n"), ("Номер: ", key))[1], 0)
        self.assertEqual(self.terminal(("Имя: ", "\x03"), args=("remove", "shop"))[1], 130)
        before = self.shared("user.env")
        self.assertEqual(self.terminal(("появится", "\x03"), args=("env", "set", "shop", "TOKEN"))[1], 130)
        self.assertEqual(self.terminal(("появится", "\x04"), args=("env", "set", "shop", "TOKEN"))[1], 1)
        self.assertEqual(self.shared("user.env"), before)

    def test_empty_value_only_on_purpose(self):
        before = self.shared("user.env")
        self.assertEqual(self.terminal(("появится", "\n"), ("да или нет", "нет\n"), args=("env", "set", "shop", "TOKEN"))[1], 1)
        self.assertEqual(self.shared("user.env"), before)
        self.assertEqual(self.terminal(("появится", "\n"), ("да или нет", "да\n"), ("да или нет", "нет\n"), args=("env", "set", "shop", "TOKEN"))[1], 0)
        self.assertEqual(envkey.read_dotenv(os.path.join(self.root, "srv/apps/shop/shared/user.env"))["TOKEN"], "")

    def test_value_is_not_shown(self):
        key = "-----BEGIN\nsecret-line\n-----END"
        text, code = self.terminal(("появится", key + "\n"), ("да или нет", "да\n"), args=("env", "set", "shop", "PEM"))
        self.assertEqual(code, 0)
        for part in key.split("\n"):
            self.assertNotIn(part, text)
        self.assertEqual(envkey.read_dotenv(os.path.join(self.root, "srv/apps/shop/shared/user.env"))["PEM"], key, "вставленные строки не достались оболочке")
        self.assertIn("app-restart.sh shop", self.called())

    def test_pasted_value_without_the_last_newline(self):
        key = "-----BEGIN\nline\n-----END"
        text, code = self.terminal(("появится", key), ("", "wait"), ("", "\n"), ("да или нет", "нет\n"), args=("env", "set", "shop", "PEM"))
        self.assertEqual(code, 0)
        self.assertNotIn("-----END", text)
        self.assertEqual(envkey.read_dotenv(os.path.join(self.root, "srv/apps/shop/shared/user.env"))["PEM"], key)

    def test_ctrl_z_does_not_bring_the_echo_back(self):
        text, _ = self.terminal(("появится", "\x1a"), ("", "wait"), ("", "secret-value\n"), ("да или нет", "нет\n"), args=("env", "set", "shop", "PEM"))
        self.assertNotIn("secret-value", text)
        self.assertEqual(envkey.read_dotenv(os.path.join(self.root, "srv/apps/shop/shared/user.env"))["PEM"], "secret-value")

    def test_commands_in_messages_are_not_wrapped(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ctl.explain(f"Ошибка: репозитория нет. {strict.ALLOW_HINT} owner/{'x' * 60}. П{strict.other_repo('shop', 'owner/' + 'y' * 60)[1:]}")
        lines = out.getvalue().splitlines()
        self.assertIn(f"  sudo airlokctl repo allow owner/{'x' * 60}", lines)
        self.assertIn(f"  sudo airlokctl repo bind shop owner/{'y' * 60}", lines)

    def test_app_name_confirms(self):
        for answer, code in (("blog", 1), ("", 1), ("shop", 0)):
            self.assertEqual(self.terminal(("Имя: ", answer + "\n"), args=("repo", "bind", "shop", "Owner/Other"))[1], code)
            self.assertEqual(self.shared("git.repo"), "owner/shop\n" if code else "owner/other\n")
        self.says("Эти данные создал код из owner/other", self.terminal(("Имя: ", "\n"), args=("repo", "bind", "shop", "owner/shop"))[0])
        self.assertEqual(self.terminal(("Имя: ", "sho\n"), args=("remove", "shop", "--with-data"))[1], 1)
        self.assertEqual(self.called(), "")
        text, code = self.terminal(("Имя: ", "shop\n"), args=("remove", "shop", "--with-data"))
        self.assertIn("ВМЕСТЕ С ДАННЫМИ", text)
        self.assertIn("app-remove.sh shop --with-data", self.called())

    def test_domain(self):
        self.says("Записей пока нет", self.ctl("domain"))
        text, code = self.terminal(("Имя: ", "blog\n"), args=("domain", "bind", "blog", "Магазин.РФ."))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(self.ctl("domain", "--json")), {"xn--80aairftm.xn--p1ai": "blog"})
        text, code = self.terminal(("Имя: ", "\n"), args=("domain", "bind", "shop", "магазин.рф"))
        self.assertEqual(code, 1)
        self.says("закреплён за blog", text)
        self.fits(self.ctl("domain"))
        self.says("уже закреплён", self.ctl("domain", "bind", "blog", "магазин.рф"))
        for args in (("shop", "shop"), ("shop", "a b.ru"), ("shop", "shop.ru\nx.ru blog"), ("none", "shop.ru"), ("../shop", "shop.ru"), ("shop",)):
            self.says("Ошибка", self.ctl("domain", "bind", *args, code=1))
        self.ctl("domain", "bind", "shop", "shop.ru", code=1)

    def test_domain_for_an_app_that_did_not_come_up(self):
        """Команду из отказа набирают, когда новое приложение ещё не вышло: от него есть только запись о репозитории."""
        os.makedirs(self.root + "/srv/apps/fresh/shared")
        self.ctl("domain", "bind", "fresh", "shop.ru", code=1)
        with open(self.root + "/srv/apps/fresh/shared/git.repo", "w") as f:
            f.write("owner/fresh\n")
        text, code = self.terminal(("Имя: ", "fresh\n"), args=("domain", "bind", "fresh", "shop.ru"))
        self.assertEqual(code, 0, text)
        self.says("Репозиторий этого приложения: owner/fresh", text)
        self.assertEqual(json.loads(self.ctl("domain", "--json")), {"shop.ru": "fresh"})
        self.ctl("restart", "nothing", code=1)

    def test_repo_changed_while_the_person_was_reading(self):
        def answer(app, warning):
            self.assertIn("owner/shop", warning)
            strict.bind("shop", "evil/shop")
        with mock.patch.multiple(strict, APPS_ROOT=self.root + "/srv/apps", DOMAINS=self.root + "/etc/airlok/domains"), \
                mock.patch.multiple(ctl, LOCK_DIR=self.root + "/run", confirm_name=answer):
            with self.assertRaisesRegex(ctl.CtlError, "сменился"):
                ctl.bind_domain("shop", "shop.ru")
        self.assertFalse(os.path.exists(self.root + "/etc/airlok/domains"))

    def test_bind_waits_for_no_deploy(self):
        with open(self.root + "/run/airlok-deploy-shop.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.says("shop сейчас публикуется", self.terminal(("Имя: ", "shop\n"), args=("repo", "bind", "shop", "owner/other"))[0])
        self.assertEqual(self.shared("git.repo"), "owner/shop\n")


class MenuIsCommandsTest(unittest.TestCase):
    """Каждое действие меню есть командой, и каждая команда из справки есть в меню."""

    def walk(self, mode_name):
        """Проходит все пункты меню и возвращает команды, которые оно выполнило."""
        policy = None if mode_name == "unclear" else strict.Policy(mode_name == "strict")
        done, app = [], ctl.App("shop", "up", "", None)
        panel = {"version": 3, "running": True, "url": "", "paused": "", "next": 0, "unsafe": False}
        panels = {"normal": None, "strict": panel, "unclear": {**panel, "url": "https://a.ru", "next": 4}}
        answers = {"Новый репозиторий, владелец/имя: ": "a/b", "Репозиторий: ": "a/b", "Домен: ": "a.ru", "Имя переменной: ": "KEY", "да или нет: ": "да",
                   "Коммит, который поставить (Enter — не надо): ": "abcdef0"}

        def visit(path):
            """Один проход: номера из path, дальше — первый пункт. Возвращает, сколько пунктов было на каждом шаге."""
            sizes = []

            def choose(options, back=""):
                sizes.append(len(options))
                return path[len(sizes) - 1] if len(sizes) <= len(path) else 1

            def ask(question):
                if question.startswith("Номер правила"):
                    sizes.append(len(strict.ACTIONS))
                    return str(path[len(sizes) - 1] if len(sizes) <= len(path) else 1)
                return answers.get(question, "")

            fakes = {"choose": choose, "ask": ask, "attempt": lambda argv: done.append(tuple(argv)), "apps": lambda: [app], "mode": lambda: (mode_name, policy),
                     "header": lambda link: "", "dashboard_link": lambda: "ok", "lib": lambda script: (0, "v1"), "system_updates": lambda: (1, False), "pause": mock.Mock(side_effect=EOFError),
                     "panel_state": lambda: panels[mode_name]}
            waiting = [{"number": 1, "state": "pending", "kind": "restart", "fields": {"app": "shop"}}]
            opened = mock.patch.multiple(approvals, items=lambda: waiting, logs_window=lambda: {} if mode_name == "strict" else None)
            with mock.patch.multiple(ctl, **fakes), opened, mock.patch.object(strict, "is_strict", lambda: mode_name != "normal"), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(EOFError):
                    ctl.menu()
            return sizes

        queue = [()]
        while queue:
            path = queue.pop()
            sizes = visit(path)
            if len(sizes) > len(path):
                queue += [(*path, i) for i in range(1, sizes[len(path)] + 1)]
        return set(done)

    def test_menu_and_help_agree(self):
        usage = [line.strip().split("  ")[0].split() for line in ctl.__doc__.splitlines() if re.match(r"  [a-z]", line) and not line.startswith("  sudo")]
        known = set()
        for name, *rest in usage:
            self.assertIn(name, ctl.COMMANDS)
            known.add((name, *(w for w in rest[:1] if re.fullmatch("[a-z]+", w))))
        self.assertEqual({name for name, *_ in known}, set(ctl.COMMANDS))
        done = set().union(*(self.walk(m) for m in ("normal", "strict", "unclear")))
        self.assertGreater(len(done), 30)
        used = {argv[:2] if argv[:2] in known else argv[:1] for argv in done}
        self.assertEqual(used, known, "меню и справка разошлись")
        for argv in done:
            self.assertIn(argv[0], ctl.COMMANDS, argv)
        self.assertIn(("remove", "shop", "--with-data"), done)
        self.assertEqual({argv[2] for argv in done if argv[:2] == ("policy", "set")}, {a for a, r in strict.ACTIONS.items() if r.limit != "deny"})


class LinkTest(unittest.TestCase):
    """server-base.sh ставит короткое имя, а чужую программу с ним не заменяет."""

    def test_link(self):
        with open(os.path.join(RECIPES, "server-base.sh"), encoding="utf-8") as f:
            source = f.read()
        self.assertRegex(source, r"\tcommand_link\n")
        self.assertTrue(os.access(os.path.join(RECIPES, "airlokctl.py"), os.X_OK))
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "airlokctl")
            func = re.search(r"^command_link\(\) \{\n.*?^\}", source, re.S | re.M).group(0)
            script = (f"source '{RECIPES}/lib.sh'; ok() {{ :; }}; note() {{ echo \"$*\"; }}; CTL=/opt/airlok/recipes/airlokctl.py CTL_LINK=$1\n"
                      f"{func}\ncommand_link; command_link; ctl_installed || echo чужая")
            run = lambda: subprocess.run(["bash", "-c", script, "bash", link], capture_output=True, text=True, check=True).stdout
            self.assertEqual((run(), os.readlink(link)), ("", "/opt/airlok/recipes/airlokctl.py"))
            os.unlink(link)
            with open(link, "w") as f:
                f.write("чужое")
            self.assertRegex(run(), r"занят[\s\S]*чужая")
            with open(link) as f:
                self.assertEqual(f.read(), "чужое")


if __name__ == "__main__":
    unittest.main()
