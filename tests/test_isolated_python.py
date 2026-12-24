"""Рецепты не выполняют модули Python из папки, где их запустили: python3 -m unittest discover tests"""
import glob
import json
import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LIB = os.path.join(ROOT, "recipes", "lib.sh")
MODULES = ("datetime", "json", "os", "re", "time", "uuid")


class IsolatedPythonTest(unittest.TestCase):
    def test_event_ignores_modules_from_current_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            ran = os.path.join(tmp, "ran")
            cwd = os.path.join(tmp, "project")
            os.mkdir(cwd)
            for name in MODULES:
                with open(os.path.join(cwd, name + ".py"), "w", encoding="utf-8") as f:
                    f.write("open(%r, 'w').close()\n" % ran)
            script = ('source "$1"; DASHBOARD_CONF=/dev/null; report_event() { printf "%s\\n" "$1"; }; '
                      'report_deploy shop shop.example.ru 1 "Заголовок" ok 5 ""; report_health shop shop.example.ru down 502 "нет ответа"')
            res = subprocess.run(["bash", "-c", script, "bash", LIB], cwd=cwd, capture_output=True, text=True)
            self.assertFalse(os.path.exists(ran), "выполнился модуль из текущей папки")
            deploy, health = (json.loads(line) for line in res.stdout.splitlines())
            self.assertEqual(deploy["deploy"]["title"], "Заголовок", res.stderr)
            self.assertEqual(health["health"]["http_code"], 502)

    def test_every_inline_script_is_isolated(self):
        inline = re.compile(r"python3 +(?!-I )(-|<)")
        for path in [os.path.join(ROOT, "install.sh"), *glob.glob(os.path.join(ROOT, "*", "*.sh"))]:
            with open(path, encoding="utf-8") as f:
                for number, line in enumerate(f, 1):
                    self.assertIsNone(inline.search(line), "%s:%d: нужен python3 -I" % (os.path.relpath(path, ROOT), number))


if __name__ == "__main__":
    unittest.main()
