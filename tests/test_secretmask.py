"""Секреты приложения в тексте, который уходит в дашборд: python3 -m unittest discover tests"""
import base64
import json
import os
import re
import sys
import tempfile
import time
import unittest
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "recipes"))
import envkey  # noqa: E402
import secretmask  # noqa: E402

LABEL = secretmask.LABEL
TOKEN = "sk-live-9f8Aq2Lm7Xz0"
PASSWORD = "0123456789abcdef0123456789abcdef"
PEM = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\nq8Zt1LxPp7VvYw3NnRr5TtKk\n-----END PRIVATE KEY-----\n"


def hide(text, *values, cut=False):
    return secretmask.hide(text, secretmask.patterns(values), cut)


class HideTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(hide(f"Unauthorized: {TOKEN}, повтор {TOKEN}", TOKEN), f"Unauthorized: {LABEL}, повтор {LABEL}")

    def test_short_and_plain_values_stay(self):
        for value in ("production", "true", "8080", "000000000000", "https://shop.ru", "https://shop.ru/", "smtp.mail.ru:465",
                      "http://127.0.0.1:3000", "redis://cache:6379"):
            self.assertEqual(hide(f"значение {value} видно", value), f"значение {value} видно")
        self.assertIn(LABEL, hide("https://hooks.chat.ru/services/T0/B0xyz", "https://hooks.chat.ru/services/T0/B0xyz"),
                      "адрес с путём бывает ключом")

    def test_database_url_and_its_password(self):
        url = f"postgres://app:{PASSWORD}@db:5432/app"
        self.assertEqual(hide(f"connect {url} failed", url), f"connect {LABEL} failed")
        self.assertEqual(hide(f"password={PASSWORD}", url), f"password={LABEL}")
        self.assertEqual(hide("db:5432 connection refused", url), "db:5432 connection refused")
        odd = "Pa/ss#wo?rd@12345"
        self.assertEqual(hide(f"auth failed: {odd}", f"mysql://root:{odd}@db/x"), f"auth failed: {LABEL}")
        self.assertEqual(hide(f"auth failed: {odd}", f"mysql://root:{urllib.parse.quote(odd, safe='')}@db/x"), f"auth failed: {LABEL}")
        self.assertEqual(hide(f"key {TOKEN}", f"https://api.ru/v1?user=me&key={TOKEN}"), f"key {LABEL}")

    def test_multiline(self):
        printed = f"key:\n{PEM}конец"
        self.assertEqual(hide(printed, PEM), f"key:\n{LABEL}конец")
        for line in printed.split("\n")[1:-1]:
            self.assertEqual(hide(f"app-1  | {line}", PEM), f"app-1  | {LABEL}", "docker отдаёт вывод построчно")
        self.assertEqual(hide(PEM.split("\n")[1], PEM.replace("\n", "\\n")), LABEL, "в .env ключ часто записан с \\n буквами")

    def test_escaped(self):
        value = 'p"a\\ss/wörd&<x>\n12'
        for text in (json.dumps(value), json.dumps(value, ensure_ascii=False), json.dumps(value).replace("/", "\\/"),
                     json.dumps(value, ensure_ascii=False).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e"),
                     json.dumps(json.dumps(value)[1:-1]), repr(value)):
            self.assertEqual(hide(text, value)[1:-1], LABEL, text)

    def test_in_url(self):
        value = "пароль a+b/c=d?e"
        for safe in ("", "/", "!'()*"):
            quoted = urllib.parse.quote(value, safe=safe)
            for text in (quoted, re.sub("%..", lambda m: m[0].lower(), quoted)):
                self.assertEqual(hide(f"GET /?k={text} 200", value), f"GET /?k={LABEL} 200")
        self.assertEqual(hide("k=" + urllib.parse.quote_plus(value), value), f"k={LABEL}")

    def test_list_of_keys(self):
        self.assertEqual(hide(f"bad key {TOKEN}", f"sk-other-0123456789,{TOKEN}"), f"bad key {LABEL}")
        text = "Ты вежливый помощник, отвечай коротко"
        self.assertEqual(hide("отвечай коротко", text), "отвечай коротко", "фраза с запятыми — не список ключей")

    def test_json_line_stays_json(self):
        creds = json.dumps({"type": "service", "private_key": PEM, "id": "ab"})
        cases = {
            "строка": ({"level": "error", "msg": f"bad {TOKEN}", "n": 1.10}, TOKEN),
            "число": ({"chat": -1001234567890, "ok": True}, "-1001234567890"),
            "объект": ({"creds": json.loads(creds), "level": "info"}, creds),
        }
        for name, (line, value) in cases.items():
            with self.subTest(name):
                text = json.dumps(line)
                got = hide(text, value)
                self.assertEqual(set(json.loads(got)), set(line))
                self.assertNotIn(value, got)
                self.assertIn(LABEL, got)
        self.assertEqual(json.loads(hide('2026-12-23 INFO {"id":123456789012}', "123456789012")[16:]), {"id": LABEL})
        self.assertEqual(hide('{"n":1.10,"big":12345678901234567890}', TOKEN), '{"n":1.10,"big":12345678901234567890}',
                         "строка без секретов не меняется ни на знак")

    def test_deep_json(self):
        text = '{"a":' * 5000 + f'"{TOKEN}"'
        self.assertNotIn(TOKEN, hide(text, TOKEN))

    def test_cut(self):
        self.assertEqual(hide(f"token {TOKEN[:9]}", TOKEN, cut=True), f"token {LABEL}")
        self.assertEqual(hide(f"token {TOKEN[:9]}", TOKEN), f"token {TOKEN[:9]}", "строка целая: это другой текст")
        self.assertEqual(hide("готово", TOKEN, cut=True), "готово")
        self.assertEqual(hide(f"sk-livesk-live-{TOKEN[8:12]}", TOKEN, cut=True), f"sk-live{LABEL}")
        self.assertEqual(hide(TOKEN, TOKEN, cut=True), LABEL)

    def test_speed(self):
        """Предел службы логов — 200 строк в секунду на приложение: секунда вывода не должна занимать процессор."""
        values = [base64.b64encode(os.urandom(32)).decode() for _ in range(100)] + [PEM]
        secrets = secretmask.patterns(values)
        line = json.dumps({"msg": "запрос выполнен " * 200, "id": 1})[:4096]
        started = time.process_time()
        for _ in range(200):
            secretmask.hide(line, secrets, cut=True)
        self.assertLess(time.process_time() - started, 0.5)


class FileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.shared = os.path.join(self.tmp.name, "shop", "shared")
        os.makedirs(self.shared)
        self.mask = secretmask.Mask("shop", root=self.tmp.name)

    def write(self, name, text):
        with open(os.path.join(self.shared, name), "w", encoding="utf-8") as f:
            f.write(text)

    def test_everything_dotenv_line_writes(self):
        for value in (TOKEN, PEM, "it's a \"secret\" $HOME", "ends-with-slash\\", "tab\tand\r\nlines-0123", "  с пробелами 123 "):
            self.write("panel.env", envkey.dotenv_line("KEY", value) + "\n")
            self.assertEqual(self.mask(f"<{value}>"), f"<{LABEL}>", repr(value))

    def test_file_written_by_hand(self):
        self.write("user.env", f"# {PASSWORD[::-1]}\nexport A = {TOKEN} # боевой\nB=\"{PEM}\"\nC='unclosed-value-1\nD=after-unclosed-22\n"
                               "E='quoted-value-333' # хвост\r\n")
        for value in (TOKEN, PEM.split("\n")[2], "after-unclosed-22", "quoted-value-333"):
            self.assertEqual(self.mask(value), LABEL)
        self.assertEqual(self.mask(PASSWORD[::-1]), PASSWORD[::-1], "комментарий — не переменная")

    def test_public_and_recipe_names(self):
        self.write("app.env", f"UPLOAD_DIR=/data/uploads\nDATABASE_URL=postgres://app:{PASSWORD}@db:5432/app\n")
        self.write("user.env", "NEXT_PUBLIC_KEY=public-key-012345\n")
        self.assertEqual(self.mask(f"/data/uploads public-key-012345 {PASSWORD}"), f"/data/uploads public-key-012345 {LABEL}")

    def test_changes_are_seen(self):
        self.assertEqual(self.mask(TOKEN), TOKEN)
        self.write("user.env", f"A={TOKEN}\n")
        self.assertEqual(self.mask(TOKEN), LABEL)
        self.mask.add_container("c1", ["OLD=previous-value-777", "PATH=/usr/local/bin:/usr/bin"])
        os.remove(os.path.join(self.shared, "user.env"))
        self.assertEqual(self.mask(f"{TOKEN} previous-value-777 /usr/local/bin:/usr/bin"), f"{TOKEN} {LABEL} /usr/local/bin:/usr/bin",
                         "контейнер ещё работает с прежними значениями")

    def test_file_removed_while_reading(self):
        self.write("panel.env", "A=gone-value-000111\n")
        self.write("user.env", f"A={TOKEN}\n")
        files, stale = self.mask.files, []

        def racing():
            stamp = list(files())
            if not stale:
                stale.append(1)
                os.remove(os.path.join(self.shared, "panel.env"))
            return stamp

        self.mask.files = racing
        self.assertEqual(self.mask(TOKEN), LABEL, "остальные файлы прочитаны заново")
        self.mask.files = lambda: [(os.path.join(self.shared, "panel.env"), 1, 1, 1)]
        with self.assertRaises(OSError):
            self.mask(TOKEN)
        self.mask.files = files
        self.assertEqual(self.mask(TOKEN), LABEL)

    def test_half_of_a_surrogate_pair(self):
        self.write("user.env", 'A={"key":"\\ud800abcdefghijk"}\nB=123456789012\n')
        line = '{"a":"\\ud800","text":"x 123456789012","n":123456789012,"o":{"123456789012":"\\"123456789012"}}'
        out = self.mask(line)
        out.encode()
        self.assertNotIn("123456789012", out)

    def test_values_before_they_are_saved(self):
        path = os.path.join(self.tmp.name, "panel.env")
        mask = secretmask.Mask("shop", [path, None], self.tmp.name)
        self.assertEqual(mask(TOKEN), TOKEN)
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"A='{TOKEN}'\n")
        self.assertEqual(mask(TOKEN), LABEL)


if __name__ == "__main__":
    unittest.main()
