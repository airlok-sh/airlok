"""Рецепт panel.sh целиком: выпуск с сервера на localhost, подпись одноразовым ключом, вместо панели — сценарий.

python3 -m unittest tests/test_panel.py
"""
import gzip
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

RECIPES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes")


class Shelf(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.files, self.asked = {}, []
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.rsplit("/", 1)[1]
        self.server.asked.append(name)
        data = self.server.files.get(name)
        self.send_response(404 if data is None else 200)
        # Размер заранее не говорим: предел должен держаться и без него.
        self.end_headers()
        if data:
            try:
                self.wfile.write(data)
            except OSError:
                pass

    def log_message(self, *args):
        pass


@unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("curl"), "нужны ssh-keygen и curl")
class PanelTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        for name in ("bin", "recipes", "usr", "state"):
            os.mkdir(self.path(name))
        self.shelf = Shelf()
        self.addCleanup(self.shelf.server_close)
        self.addCleanup(self.shelf.shutdown)
        self.key = self.keygen("release")
        with open(self.key + ".pub", encoding="utf-8") as pub:
            self.write("recipes/panel_signers", 'release@airlok.ru namespaces="airlok-panel" ' + pub.read())
        shutil.copy(os.path.join(RECIPES, "lib.sh"), self.path("recipes"))
        with open(os.path.join(RECIPES, "panel.sh"), encoding="utf-8") as f:
            text = f.read()
        for old, new in (("\nneed_root\n", "\n"), ("PANEL=/usr/local/bin/", f"PANEL={self.path('usr')}/"), ("PANEL_STATE=/var/lib/", f"PANEL_STATE={self.path('state')}/"),
                         ("https://airlok.ru/releases/panel\n", f"http://127.0.0.1:{self.shelf.server_port}/panel\n")):
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        self.write("recipes/panel.sh", text)
        self.fake("dpkg", "echo amd64")
        self.fake("flock", 'exit "${BUSY:-0}"')
        self.fake("sha256sum", "exec shasum -a 256")

    def path(self, name):
        return os.path.join(self.tmp, name)

    def write(self, name, text, mode=0o644):
        with open(self.path(name), "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(self.path(name), mode)

    def fake(self, name, body):
        self.write("bin/" + name, f"#!/bin/bash\n{body}\n", 0o755)

    def keygen(self, name):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", self.path(name)], check=True)
        return self.path(name)

    def program(self, version, works=True):
        """Панель, которая называет свою версию и записывает, что ей велели."""
        return (f'#!/bin/bash\n[[ $1 != version ]] || {{ echo {version}; exit; }}\necho "{version} $*" >>{self.path("calls")}\n'
                + ("" if works else '[[ $1 != install ]] || exit 1\n')).encode()

    def publish(self, version, works=True, key=None, use="airlok-panel", spoil=lambda text: text):
        packed = gzip.compress(self.program(version, works))
        name = f"airlok-panel-{version}-amd64.gz"
        text = json.dumps({"version": version, "at": "2027-01-05T10:00:00Z", "safe_from": 0, "notes": ["Новое"],
                           "files": {"amd64": {"name": name, "size": len(packed), "sha256": hashlib.sha256(packed).hexdigest()}}}, ensure_ascii=False)
        signature = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", key or self.key, "-n", use], input=text.encode(), capture_output=True, check=True).stdout.decode()
        self.shelf.files = {name: packed, "latest.json": json.dumps({"release": spoil(text), "signature": signature}).encode()}
        return name

    def run_recipe(self, code=0, **env):
        calls = self.path("calls")
        if os.path.exists(calls):
            os.unlink(calls)
        self.shelf.asked.clear()
        done = subprocess.run(["bash", self.path("recipes/panel.sh")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
                              env={**os.environ, "PATH": f"{self.path('bin')}:{os.environ['PATH']}", **env})
        self.assertEqual(done.returncode, code, done.stdout)
        self.assertEqual([n for n in os.listdir(self.path("usr")) if n.startswith(".")], [], "остались временные файлы")
        return done.stdout

    def calls(self):
        try:
            with open(self.path("calls"), encoding="utf-8") as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def stands(self):
        try:
            return subprocess.run([self.path("usr/airlok-panel"), "version"], capture_output=True, text=True, check=True).stdout.strip()
        except FileNotFoundError:
            return None

    def test_installs_repairs_and_updates(self):
        name = self.publish(3)
        out = self.run_recipe()
        self.assertIn("версия 3 от 05.01.2027", out)
        self.assertIn("подпись верна", out)
        self.assertEqual((self.stands(), self.calls()), ("3", ["3 install --quiet", "3 update"]))
        self.assertEqual(os.stat(self.path("usr/airlok-panel")).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(self.path("state/airlok-panel")).st_mode & 0o777, 0o700)

        self.assertIn("версия 3 уже на сервере", self.run_recipe())
        self.assertNotIn(name, self.shelf.asked, "ту же версию второй раз не качаем")
        self.assertEqual(self.calls(), ["3 install --quiet", "3 update"])

        self.publish(4)
        self.run_recipe()
        self.assertEqual((self.stands(), self.calls()), ("4", ["4 install --quiet", "4 update"]))
        self.publish(3)
        self.run_recipe()
        self.assertEqual(self.stands(), "4", "назад не откатываем")

    def test_program_without_a_number_is_replaced(self):
        for text in (self.program(0).decode(), "#!/bin/bash\necho 'нет такой команды' >&2\nexit 1\n"):
            self.write("usr/airlok-panel", text, 0o755)
            self.publish(1)
            self.run_recipe()
            self.assertEqual(self.stands(), "1")

    def test_previous_version_comes_back(self):
        self.publish(3, works=False)
        self.assertIn("панель не запустилась", self.run_recipe(code=1))
        self.publish(4)
        self.run_recipe()
        self.publish(5, works=False)
        self.assertIn("версия 5 на этом сервере не заработала, вернули прежнюю", self.run_recipe(code=1))
        self.assertEqual((self.stands(), self.calls()), ("4", ["5 install --quiet", "4 install --quiet"]))

    def test_only_airlok_releases(self):
        other = self.keygen("other")
        for why, given in (("чужой ключ", {"key": other}), ("подпись для другого", {"use": "git"}), ("текст поменяли", {"spoil": lambda text: text.replace("Новое", "Чужое")})):
            with self.subTest(why):
                self.publish(3, **given)
                self.assertIn("подпись панели не подошла", self.run_recipe(code=1))
                self.assertEqual((self.shelf.asked, self.stands(), self.calls()), (["latest.json"], None, []))
        for why, answer in (("страница вместо выпуска", b"<html>"), ("не тот вид", b"[1]"), ("без подписи", b'{"release": "{}"}')):
            with self.subTest(why):
                self.shelf.files["latest.json"] = answer
                self.assertIn("подпись панели не подошла", self.run_recipe(code=1))

    def test_damaged_program_is_not_installed(self):
        name = self.publish(3)
        self.shelf.files[name] = gzip.compress(self.program(3) + b"# x\n")
        self.assertRegex(self.run_recipe(code=1), "скачалась с ошибкой|не удалось скачать")
        self.shelf.files[name] = b"x" * 5_000_000
        self.assertIn("не удалось скачать", self.run_recipe(code=1))
        self.shelf.files["latest.json"] = b"x" * 5_000_000
        self.assertIn("не удалось скачать", self.run_recipe(code=1))
        self.assertIsNone(self.stands())

    def test_reasons(self):
        self.assertIn("Проверьте, что airlok.ru открывается", self.run_recipe(code=1))
        self.publish(3)
        self.assertIn("обновляется сама", self.run_recipe(code=1, BUSY="1"))
        self.fake("dpkg", "echo riscv64")
        self.assertIn("у этого сервера riscv64", self.run_recipe(code=1))
        self.fake("dpkg", "echo arm64")
        self.assertIn("агент не понял описание", self.run_recipe(code=1))
        self.assertIsNone(self.stands())


class KeysTest(unittest.TestCase):
    def test_keys_are_the_same_as_for_the_agent(self):
        def keys(name, use):
            with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
                lines = [line for line in f.read().splitlines() if line.strip() and not line.startswith("#")]
            found = [re.fullmatch(rf'release@airlok\.ru namespaces="{use}" (ssh-ed25519 \S+) .+', line) for line in lines]
            self.assertTrue(all(found), name)
            return [m.group(1) for m in found]

        self.assertEqual(keys("panel_signers", "airlok-panel"), keys("allowed_signers", "git"))


if __name__ == "__main__":
    unittest.main()
