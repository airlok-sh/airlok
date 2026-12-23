"""Осмотр сервера: python3 -m unittest discover tests

Каркас проверяется на настоящих программах, папках и процессах, а сами проверки — на FakeServer и CheckTest: их берут и test_checkup_*.py.
"""
import ast
import contextlib
import fcntl
import json
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import traceback
import unicodedata
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "checkup"))

import checkup  # noqa: E402
from checkup import Check, Evidence, File, Finding, Found, Item, Mount, Question, Skip  # noqa: E402

LINUX = sys.platform.startswith("linux")
NOBODY = 65534
ONLY_ROOT_WRITES = checkup.only_root_writes
if not LINUX:
    # Подпись к отчёту читает файлы и там, где этого флага нет.
    os.O_PATH = 0

# Очистка экрана, заголовок окна, цвет, разворот строки, невидимые буквы, возврат каретки и нулевой байт.
EVIL = "\x1b[2J\x1b]0;заголовок\x07\x9b31m\u202e\u2066\u200b\U000e0041\u3164\r\x08\0"
# Собраны из кусков, чтобы файл не принимали за утечку настоящих ключей.
KEYS = ["sk-" + "ant-api03-" + "aB3dE5" * 6, "sk_" + "live_" + "aB3dE5" * 5, "gh" + "p_" + "aB3dE5" * 6, "xox" + "b-1234567890-" + "aB3dE5" * 3,
        "AKIA" + "ABCDEFGH23456789", "t1" + ".9euelZ" + "aB3dE5-_" * 9, "$" + "6$rounds=5000$" + "aB3dE5./" * 9, "bot7123456789:" + "AAF" + "aB3dE5_x-" * 4,
        "live" + "_aB3-" + "aB3dE5_x-" * 5, "dckr" + "_pat_" + "aB3-dE5_x" * 3,
        "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "0123456789abcdef" * 4]
# Строка с секретом hunter2 и то, что от неё должно остаться.
SECRETS = [
    ("postgres://shop:hunter2@db:5432/shop", "@db:5432/shop"),
    ("postgres://shop:hunter2/@x@db/shop", "@db/shop"),
    ("DATABASE_URL=mysql+pymysql://root:hunter2@10.0.0.5/app", "DATABASE_URL=mysql+pymysql://"),
    ("redis://:hunter2@cache:6379/0", "@cache:6379/0"),
    ("https://hunter2@github.com/me/shop.git", "@github.com/me/shop.git"),
    ("scp dump.sql backup:hunter2@10.0.0.5", "scp dump.sql backup:"),
    ("node server.js --token hunter2 --port 3000", "--port 3000"),
    ("app --db-password=hunter2 --port 3000", "--port 3000"),
    ("PGPASSWORD=hunter2 pg_dump shop", "pg_dump shop"),
    ("PASSWORD=x,hunter2 next", "next"),
    ("password: 'one hunter2' next", "next"),
    ("password : hunter2 next", "next"),
    ("password := hunter2 next", "next"),
    ("'password' => 'hunter2', next", "next"),
    ("--from-literal=password:hunter2 next", "next"),
    ("пароль: hunter2 next", "next"),
    ("ENV DB_PASSWORD hunter2", "ENV DB_PASSWORD"),
    ("SESSION_STRING=hunter2 next", "next"),
    ("encryption_key: hunter2 next", "next"),
    ("define('DB_PASSWORD', 'hunter2');", "define('DB_PASSWORD"),
    ("ALTER USER shop IDENTIFIED BY 'hunter2'", "ALTER USER shop"),
    ('{"name":"shop","api_key": "hunter2"}', '"name":"shop"'),
    (r'{\"name\":\"shop\",\"password\":\"hunter2\"}', r'\"name\":\"shop\"'),
    ("root:x/hunter2@tcp(127.0.0.1:3306)/shop", "@tcp(127.0.0.1:3306)/shop"),
    ("python bot.py --proxy 45.10.20.30:8000:me:hunter2 --debug", "45.10.20.30:8000:*** --debug"),
    ("mysqldump -u root -phunter2 shop", "mysqldump -u root"),
    ("sshpass -p hunter2 ssh me@host", "ssh me@host"),
    ("podman login -u me -p hunter2 ghcr.io", "ghcr.io"),
    ("redis-cli -h cache -a hunter2 ping", "redis-cli -h cache"),
    ("valkey-cli -a hunter2 ping", "valkey-cli -a *** ping"),
    ("7z a -phunter2 -mhe=on copy.7z /srv/shop", "7z a -p*** -mhe=on copy.7z /srv/shop"),
    ("rar a -hphunter2 copy.rar /srv/shop", "rar a -hp*** copy.rar /srv/shop"),
    ("zip -r -P hunter2 copy.zip /srv/shop", "zip -r -P *** copy.zip /srv/shop"),
    ("zip -rP hunter2 copy.zip /srv/shop", "zip -rP *** copy.zip /srv/shop"),
    ("tar c /srv | openssl enc -aes-256-cbc -k hunter2 -out copy", "openssl enc -aes-256-cbc -k *** -out copy"),
    ("openssl aes-256-cbc -salt -k hunter2 -in copy", "openssl aes-256-cbc -salt -k *** -in copy"),
    ("echo hunter2 | sudo -S apt-get update", "echo *** | sudo -S apt-get update"),
    ("echo 'bot:hunter2' | chpasswd", "echo *** | chpasswd"),
    ("printf hunter2 | docker login -u me --password-stdin ghcr.io", "printf *** | docker login -u me --password-stdin"),
    ("lftp -u me,hunter2 -e 'put copy.zip' ftp.example.ru", "lftp -u me,*** -e 'put copy.zip' ftp.example.ru"),
    ("smbclient //nas/copies -U me%hunter2 -c 'put copy.zip'", "smbclient //nas/copies -U me%*** -c 'put copy.zip'"),
    ("ffmpeg -i in.mp4 -f flv rtmp://a.rtmp.youtube.com/live2/ab-hunter2 -y", "rtmp://a.rtmp.youtube.com/live2/*** -y"),
    ("A temporary password is generated for root@localhost: hunter2", "A temporary password is generated for root@localhost: ***"),
    ("Admin password is hunter2, change it", "Admin password is"),
    ("Your password is: hunter2", "Your password is: ***"),
    ("htpasswd -bB -C 10 /etc/nginx/users shop hunter2 && nginx -s reload", "htpasswd -bB -C 10 /etc/nginx/users shop *** && nginx -s reload"),
    ("htpasswd -n -b shop 'my hunter2' > /etc/nginx/users", "htpasswd -n -b shop *** > /etc/nginx/users"),
    ("requirepass hunter2", "requirepass"),
    ("db_password hunter2", "db_password"),
    ("curl -u me:hunter2 https://example.ru", "https://example.ru"),
    ("curl -su me:hunter2 https://example.ru", "curl -su *** https://example.ru"),
    ("curl --proxy-user me:hunter2 https://example.ru", "curl --proxy-user *** https://example.ru"),
    ("curl -H 'Authorization: Token hunter2' https://example.ru", "https://example.ru"),
    ("Cookie: a=1; session=hunter2", "Cookie:"),
    ("https://example.ru/hook?id=7&sig=hunter2", "https://example.ru/hook?id=7"),
    ("APP_KEY=base64:hunter2=", "APP_KEY="),
    ("-----BEGIN " + "OPENSSH PRIVATE KEY-----\nhunter2\n-----END OPENSSH PRIVATE KEY----- me", "me"),
    ("-----BEGIN " + "RSA PRIVATE KEY-----\nhunter2", ""),
    ("PASS\x1b[0mWORD=hunter2 next", "next"),
    ("node\0--token\0hunter2\0--port\0003000", "--port 3000"),
]
ORDINARY = [
    "/home/me/мой сайт/.env.production", "postgresql@16-main.service", "user@1000.service", "postgres:16-alpine", "ghcr.io/me/shop:v1.2.3",
    "git@github.com:me/shop.git", "backup@10.0.0.5:/srv/copies", "127.0.0.1:5432->5432/tcp", "[::]:443", "ssh -p 2222 me@host",
    "docker run -p 80:80 nginx", "my-very-long-service-name-for-the-production-worker-2.service", "PasswordAuthentication yes", "author: Иван",
    "/root/.ssh/authorized_keys", "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8", "SHA256:nThbg6k/UpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8",
    "t1.my-example-shop.ru", "npm_worker_for_production.service", "0 3 * * * /usr/local/bin/backup.sh >/dev/null 2>&1",
    "127.0.0.1:5432:5432", "live_stream_for_production.service", "session-12.scope", "ssl_certificate_key /etc/ssl/shop.key",
    "550e8400-e29b-41d4-a716-446655440000", "ёЁ — «»", "mkdir -p /srv/library-rar", "tar czf copy.zip -P /srv", "gunzip -k copy.gz",
    "run-r0123456789abcdef0123456789abcdef.service", "echo готово | tee /srv/log", "openssl x509 -in /srv/cert.pem -noout", "curl -fsSL http://127.0.0.1:3000/health",
    "password is required for user1", "rtmp://127.0.0.1/live", "date -U +%F", "smbclient -U me //nas/copies",
    "htpasswd -c /etc/nginx/users shop",
]


class FakeServer(checkup.Server):
    """Сервер из фикстур. Чего в них нет, того нет и на сервере.

    programs — ответы программ по полной команде или по имени: текст, (код, вывод, ошибки) или Skip.
    texts — содержимое файлов по полному пути или Skip.
    disk — что увидит обход диска, см. file(); unseen — Skip о том, чего он не увидел.
    stats — права, время правки, владелец и время появления файлов: (0o755, 1797940000, 1000, 1797940000). У остальных файлов из texts они 0o644 и нули.
    """

    def __init__(self, programs=None, texts=None, disk=(), root=True, unseen=(), stats=None):
        super().__init__()
        self.is_root, self.stats = root, stats or {}
        self.programs, self.texts, self.disk, self.unseen = programs or {}, texts or {}, disk, unseen

    def start(self, args, seconds):
        answer = self.answer(self.programs.get(" ".join(args), self.programs.get(args[0])), args[0])
        return (0, answer, "") if isinstance(answer, str) else answer

    def read(self, path, limit=checkup.MAX_READ):
        return self.answer(self.texts.get(path), path)

    def names(self, path):
        top = path.rstrip("/") + "/"
        names = {known[len(top):].split("/")[0] for known in self.texts if known.startswith(top)}
        return sorted(self.answer(names or None, path))

    def stat(self, path):
        mode, mtime, uid, ctime = (*self.answer(self.stats.get(path, (0o644, 0) if path in self.texts else None), path), 0, 0)[:4]
        return os.stat_result((mode if stat.S_IFMT(mode) else stat.S_IFREG | mode, 0, 0, 1, uid, 0, 0, 0, mtime, ctime))

    def mounts(self):
        return checkup.parse_mounts(self.texts.get("/proc/self/mountinfo", "1 0 8:1 / / rw - ext4 /dev/sda1 rw"))

    def files(self, wants):
        def fits(want, f):
            return want(f.path, os.path.basename(f.path), stat.S_ISDIR(f.mode))
        return {name: Found([f for f in self.disk if fits(want, f)], not self.unseen) for name, want in wants.items()}, self.unseen

    @staticmethod
    def answer(value, name):
        if value is None:
            raise Skip("absent", name)
        if isinstance(value, Skip):
            raise value
        return value


def file(path, mode=0o644, kind=stat.S_IFREG, uid=0, size=1, mtime=0.0, reachable=True):
    return File(path, kind | mode, uid, size, mtime, reachable)


CONTRACT = {
    "schema": int, "version": str, "advisories_date": str, "root": bool, "duration_ms": int,
    "host": {"os": str, "os_version": str, "mem_total_mb": int, "disk_free_mb": int},
    "summary": {"crit": int, "high": int, "low": int, "skipped": int},
    "findings": [{"id": str, "level": str, "confidence": str, "title": str, "risk": str, "fix": str,
                  "evidence": [{"kind": str, "value": str, "owner": str}], "fingerprint": str}],
    "questions": [{"id": str, "text": str}],
    "skipped": [{"check": str, "reason": str}],
    "inventory": {"containers": list, "compose": list, "pm2": list, "services": list, "sites": list, "cron": list, "databases": list},
    "connect": {"ready": bool, "installed": bool, "blockers": [{"id": str, "detail": str, "fix": str}], "warnings": [{"id": str, "detail": str}], "changes": [str], "unchecked": [str]},
}


def fits(value, shape):
    if isinstance(shape, dict):
        return isinstance(value, dict) and all(key in value and fits(value[key], part) for key, part in shape.items())
    if isinstance(shape, list):
        return isinstance(value, list) and all(fits(item, shape[0]) for item in value)
    return type(value) is shape


def strings(value):
    if isinstance(value, dict):
        return [s for pair in value.items() for part in pair for s in strings(part)]
    if isinstance(value, list):
        return [s for item in value for s in strings(item)]
    return [value] if isinstance(value, str) else []


class CheckTest(unittest.TestCase):
    """Основа для тестов проверок: report() ведёт их тем же путём, что и в жизни, и заодно сверяет отчёт с контрактом."""

    def report(self, server, *checks):
        """checks — имена заведённых проверок или свои Check."""
        chosen = [c for c in checkup.CHECKS if c.name in checks] + [c for c in checks if isinstance(c, Check)]
        self.assertEqual(len(chosen), len(checks), "нет такой проверки")
        events = json.loads(json.dumps(list(checkup.inspect(server, chosen))))
        for own in (e.get("finding") or e.get("question") or e for e in events):
            for text in (own[part] for part in ("title", "risk", "fix", "text") if part in own):
                self.assertEqual(checkup.clean(text), text, "очистка испортила наш собственный текст")
        report = checkup.assemble(events, server.is_root, 1200)
        self.assertEqual({s["check"] for s in report["skipped"]} & {c["check"] for c in report["checked"]}, set())
        self.assertContract(report)
        return report

    def assertContract(self, report):
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertTrue(fits(report, CONTRACT), report)
        self.assertEqual(report["schema"], 1)
        for item in report["findings"] + report["questions"]:
            self.assertRegex(item["id"], r"^[a-z0-9_]+\.[a-z0-9_]+$")
        for finding in report["findings"]:
            self.assertIn(finding["level"], checkup.LEVELS)
            self.assertIn(finding["confidence"], ("sure", "likely"))
            self.assertFalse(finding["level"] == "crit" and finding["confidence"] != "sure", finding)
            self.assertRegex(finding["fingerprint"], "^[0-9a-f]{64}$")
        self.assertLessEqual({s["reason"] for s in report["skipped"]}, set(checkup.REASONS))
        for text in strings(report):
            self.assertTrue(all(c.isprintable() or c == "\ufffd" for c in text), repr(text))
            self.assertLessEqual(len(text), checkup.MAX_TEXT)

    def reasons(self, report):
        return {s["check"]: s["reason"] for s in report["skipped"]}


def problem(name="test.first", level="low", evidence=(), confidence="sure"):
    return Finding(name, level, "Заголовок", "Чем это грозит.", "Что с этим сделать.", evidence, confidence)


def unprivileged(work):
    """Результат work() от лица пользователя без прав: root не остановят ни закрытая папка, ни чужой файл."""
    if os.geteuid() != 0:
        return work()
    source, sink = os.pipe()
    child = os.fork()
    if not child:
        try:
            drop_root()
            with open(sink, "wb") as out:
                out.write(json.dumps(work()).encode())
        except BaseException:
            traceback.print_exc()
        finally:
            os._exit(0)
    os.close(sink)
    with open(source, "rb") as f:
        answer = f.read()
    os.waitpid(child, 0)
    return json.loads(answer.decode())


def drop_root():
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(NOBODY)
        os.setuid(NOBODY)


def running(marker):
    """Номера живых процессов, в командной строке которых есть метка."""
    if not LINUX:
        listing = subprocess.run(["ps", "-axo", "pid=,command="], stdout=subprocess.PIPE).stdout.decode("utf-8", "replace")
        return [int(line.split()[0]) for line in listing.splitlines() if marker in line]
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        with contextlib.suppress(OSError), open("/proc/%s/cmdline" % pid, "rb") as f:
            if marker in f.read().replace(b"\0", b" ").decode("utf-8", "replace"):
                found.append(int(pid))
    return found


def wait_for(condition, seconds=20):
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.02)
    return condition()


class TempTest(unittest.TestCase):
    def setUp(self):
        self.top = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.top, True)
        os.chmod(self.top, 0o755)

    def path(self, *parts):
        return os.path.join(self.top, *parts)

    def make(self, *paths, text="x"):
        for path in map(self.path, paths):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)

    def program(self, name, body):
        self.make("bin/" + name, text="#!/bin/sh\n" + body + "\n")
        os.chmod(self.path("bin", name), 0o755)

    def marker(self):
        """Команда sleep, которую не спутать с чужой. Что от неё останется, уберём за собой."""
        marker = "sleep %d%05d" % (len(self.id()) % 9 + 1, os.getpid() % 100000)
        self.addCleanup(lambda: [os.kill(pid, signal.SIGKILL) for pid in running(marker)])
        return marker

    def assertNothingLeft(self, marker, message=None):
        """На занятой машине остановленный процесс исчезает не сразу."""
        self.assertTrue(wait_for(lambda: not running(marker)), message)


class CleanTest(unittest.TestCase):
    def test_nothing_controls_the_terminal_or_hides_from_the_reader(self):
        text = checkup.clean(EVIL + "мой\nсайт\tи\udcff\u2028")
        self.assertTrue(all(c.isprintable() or c == "\ufffd" for c in text), repr(text))
        self.assertIn("мой сайт и", text)
        self.assertIn("заголовок", text, "спрятанное в заголовок окна человек должен увидеть")
        self.assertEqual(checkup.clean("\x1b[1;31mошибка\x1b[0m: файл — «ё»"), "ошибка: файл — «ё»")
        for blank in "\u115f\u2800\u3164\ufe0f\uffa0\U000e0100":
            self.assertEqual(checkup.clean("a%sb" % blank), "a\ufffdb", "для Python эта пустота — печатный символ")

    def test_name_in_any_encoding(self):
        """В локали C старый Python отдаёт кириллицу половинками пар."""
        self.assertEqual(checkup.clean("сайт".encode().decode("ascii", "surrogateescape")), "сайт")
        self.assertEqual(checkup.clean("caf\udce9 \ud800"), "caf\ufffd \ufffd")

    def test_secrets(self):
        for text, rest in SECRETS:
            shown = checkup.clean(text)
            self.assertNotIn("hunter2", shown, text)
            self.assertIn(rest, shown, text)
            self.assertEqual(checkup.clean(shown), shown, "второй проход ничего не меняет")

    def test_keys_known_by_their_look(self):
        for key in KEYS:
            for text in (key, "curl https://example.ru/%s/x" % key, "x=" + key):
                self.assertNotIn(key[-20:], checkup.clean(text), text)

    def test_ordinary_text_is_untouched(self):
        for text in ORDINARY:
            self.assertEqual(checkup.clean(text), text)

    def test_length(self):
        path = "/srv/" + "очень-длинная-папка/" * 40 + ".env"
        shown = checkup.clean(path, 60)
        self.assertEqual(len(shown), 60)
        self.assertTrue(shown.startswith("/srv/очень") and shown.endswith("/.env"), shown)
        self.assertEqual(len(checkup.clean("я " * 10 ** 6)), checkup.MAX_TEXT)
        self.assertEqual(checkup.clean("/srv/" + "папка/" * 1000, 60), "/srv/" + "папка/" * 9 + "…")
        for size in range(0, 700, 7):
            self.assertNotIn("hunter2", checkup.clean("a" * size + " PASSWORD=hunter2 " + "b" * 600))

    def test_secret_cut_in_half(self):
        """Адрес, обрезанный на пароле, на адрес уже не похож. Довести его до обрыва помогает всё, что потом исчезнет."""
        for filler in (" ", "\0", "\x1b[0m", "a ", "\u200b "):
            for shift in range(30):
                text = "x " + filler * ((checkup.MAX_RAW - shift) // len(filler)) + "postgres://shop:hunter2@db/shop"
                self.assertNotIn("hunt", checkup.clean(text), (filler, shift))

    def test_hostile_text_does_not_slow_us_down(self):
        started = time.monotonic()
        for piece in ("a://", "mysql -", "redis-cli ", "--pass", "://@", "a.b-", "eyJ", "\x1b[", "-key", "password=\"", "a:b", "-----BEGIN PRIVATE KEY", " "):
            checkup.clean(piece * 10000)
        self.assertLess(time.monotonic() - started, 2)

    def test_value_is_judged_by_its_name(self):
        data = {"DB_PASSWORD": "hunter2", "PORT": "3000", "tokens": ["hunter2"], "secret": {"a": "hunter2"}, "pwd": 123456,
                "password_login": True, "password_file": None, "names": ["a", EVIL]}
        shown = checkup.scrub({"env": data})["env"]
        self.assertEqual({k: v for k, v in shown.items() if v == "***"}.keys(), {"DB_PASSWORD", "tokens", "secret", "pwd"})
        self.assertEqual((shown["PORT"], shown["password_login"], shown["password_file"]), ("3000", True, None))
        self.assertNotIn("\x1b", json.dumps(shown, ensure_ascii=False))


class ProgramTest(TempTest):
    def setUp(self):
        super().setUp()
        # Свои программы лежат во временной папке: настоящая проверка владельца их не пропустила бы.
        patch = mock.patch.multiple(checkup, PATH=self.path("bin") + ":/usr/bin:/bin", only_root_writes=lambda path: True)
        patch.start()
        self.addCleanup(patch.stop)
        self.server = checkup.Server()

    def why(self, *args, **options):
        with self.assertRaises(Skip) as caught:
            self.server.run(*args, **options)
        return caught.exception

    def test_answer(self):
        self.program("tool", "echo вывод; echo ошибки >&2; exit 3")
        self.assertEqual(self.server.run("tool", ok=(0, 3)), "вывод\n")
        self.assertEqual(self.server.run("tool", ok=(0, 3), warnings=True), "вывод\nошибки\n")
        why = self.why("tool")
        self.assertEqual((why.reason, why.detail), ("error", "tool завершился с кодом 3"))

    def test_why_there_is_no_answer(self):
        cases = [
            ("exit 1", "error", "error"),
            ("echo 'dial unix /var/run/docker.sock: connect: permission denied' >&2; exit 1", "error", "no_root"),
            ("echo 'ERROR: You need to be root to run this script' >&2; exit 1", "error", "no_root"),
            ("echo 'System has not been booted with systemd as init system' >&2; exit 1", "absent", "absent"),
            ("echo 'Failed to connect to system scope bus via local transport' >&2; exit 1", "absent", "absent"),
            ("echo 'crontab: must be privileged to use -u' >&2; exit 1", "error", "no_root"),
            ("echo 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?' >&2; exit 1", "absent", "absent"),
            ("echo 'FirewallD is not running' >&2; exit 252", "absent", "absent"),
            ("echo 'Failed to access socket path: /run/fail2ban.sock. Is fail2ban running?' >&2; exit 255", "absent", "absent"),
            ("echo 'failed to connect to the docker API at unix:///var/run/docker.sock' >&2; exit 1", "absent", "absent"),
            ("echo \"Running in chroot, ignoring command 'list-units'\" >&2", "absent", "absent"),
            ("echo 'Error response from daemon: container abc is not running' >&2; exit 1", "error", "error"),
            ("echo 'Another instance of Certbot is already running.' >&2; exit 1", "error", "error"),
            ("echo 'failed to connect to database: device or resource busy' >&2; exit 1", "error", "error"),
        ]
        for number, (body, for_root, for_user) in enumerate(cases):
            for is_root, expected in ((True, for_root), (False, for_user)):
                name = "tool%d%d" % (number, is_root)
                self.program(name, body)
                self.server.is_root = is_root
                why = self.why(name)
                self.assertEqual(why.reason, expected, body)
                self.assertNotIn("docker.sock", why.detail, "слова программы в отчёт не идут")
        self.assertEqual(self.why("no-such-tool").reason, "absent")
        self.make("bin/broken", text="не программа")
        os.chmod(self.path("bin/broken"), 0o755)
        self.assertEqual(self.why("broken").reason, "error")

    def test_program_someone_else_can_replace(self):
        """Ссылку /usr/bin/node на ~/.nvm ставят часто: от root выполнилось бы то, что лежит в домашней папке."""
        self.program("tool", "echo подложили")
        os.mkdir(self.path("links"))
        os.symlink(self.path("bin/tool"), self.path("links/tool"))
        with mock.patch.multiple(checkup, PATH=self.path("links"), only_root_writes=ONLY_ROOT_WRITES):
            why = self.why("tool")
        self.assertEqual((why.reason, why.detail), ("error", self.path("bin/tool") + " может подменить не только root, поэтому не запускаем"))
        self.assertTrue(ONLY_ROOT_WRITES(os.path.realpath("/bin/sh")))

    def test_who_can_replace(self):
        """Подменить программу может и тот, кому открыта на запись любая папка по дороге к ней."""
        own = dict.fromkeys(("/", "/usr", "/usr/bin", "/usr/bin/tool"), (0o755, 0))
        for change, expected in (({}, True), ({"/usr/bin/tool": (0o775, 0)}, False), ({"/usr/bin/tool": (0o757, 0)}, False),
                                 ({"/usr/bin/tool": (0o755, 1000)}, False), ({"/usr": (0o775, 0)}, False), ({"/": (0o755, 1000)}, False)):
            info = {path: os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0)) for path, (mode, uid) in dict(own, **change).items()}
            with mock.patch.object(checkup.os, "stat", info.__getitem__):
                self.assertIs(ONLY_ROOT_WRITES("/usr/bin/tool"), expected, change)

    def test_script_run_by_a_replaceable_program(self):
        """pm2 принадлежит root, но выполняет его node, а тот бывает ссылкой в домашнюю папку."""
        self.program("node", "echo подложили")
        node = os.path.realpath(self.path("bin/node"))
        for number, first in enumerate(("#!/usr/bin/env node", "#! /usr/bin/env -S NODE_ENV=x node --harmony", "#!" + node)):
            name = "pm%d" % number
            self.make("bin/" + name, text=first + "\necho x\n")
            os.chmod(self.path("bin/" + name), 0o755)
            with mock.patch.object(checkup, "only_root_writes", lambda path: path != node):
                why = self.why(name)
            self.assertEqual((why.reason, why.detail), ("error", node + " может подменить не только root, поэтому не запускаем"))

    def test_program_outside_the_system_path(self):
        """Docker из /usr/local/bin на сервере есть, просто мы его оттуда не запускаем."""
        self.program("tool", "echo x")
        with mock.patch.multiple(checkup, PATH="/usr/bin", OTHER_PATH=self.path("bin")):
            why = self.why("tool")
        self.assertEqual((why.reason, why.detail), ("error", self.path("bin/tool") + ": отсюда программы не запускаем"))

    def test_program_from_snap(self):
        """Все они — ссылки на одну программу snap, а та при запуске заводит папки в домашней."""
        self.program("snap", "echo x")
        os.symlink(self.path("bin/snap"), self.path("certbot"))
        os.symlink(self.path("certbot"), self.path("bin/certbot"))
        why = self.why("certbot")
        self.assertEqual((why.reason, why.detail), ("error", "certbot стоит из snap: оттуда программы не запускаем"))

    def test_no_shell(self):
        text = "$(id) `id` ; id | cat > %s *" % self.path("made")
        self.assertEqual(self.server.run("echo", text), text + "\n")
        self.assertFalse(os.path.exists(self.path("made")))

    def test_nothing_of_the_caller_is_passed_on(self):
        with mock.patch.dict(os.environ, {"DOCKER_HOST": "tcp://other", "LD_PRELOAD_X": "x", "HOME": self.top}):
            seen = dict(line.split("=", 1) for line in self.server.run("env").splitlines())
        self.assertEqual({k: seen[k] for k in ("PATH", "LC_ALL", "HOME")}, {"PATH": checkup.PATH, "LC_ALL": "C", "HOME": "/proc/nonexistent"})
        self.assertFalse({"DOCKER_HOST", "LD_PRELOAD_X"} & set(seen))
        self.assertEqual(self.server.run("cat"), "", "ввода у программы нет")
        self.assertEqual(self.server.run("pwd"), "/\n")

    def test_flood(self):
        self.program("tool", "while :; do echo 0123456789; done")
        with mock.patch.object(checkup, "MAX_OUTPUT", 100000):
            self.assertEqual(self.why("tool").reason, "error")

    def test_same_question_is_asked_once(self):
        self.program("tool", "echo x >> %s; echo $1" % self.path("calls"))
        for _ in range(3):
            self.assertEqual(self.server.run("tool", "a"), "a\n")
        self.server.run("tool", "b")
        with open(self.path("calls")) as f:
            self.assertEqual(f.read(), "x\n" * 2)

    def test_program_is_not_to_blame_for_lack_of_time(self):
        """Проверке осталось меньше, чем нужно программе. Следующая спросит ещё раз."""
        self.program("tool", "sleep 0.5; echo ответ")
        self.server.deadline = time.monotonic() + 0.1
        self.assertEqual(self.why("tool").reason, "timeout")
        self.server.begin()
        self.assertEqual(self.server.run("tool"), "ответ\n")

    def test_hung_program_is_not_called_again(self):
        marker = self.marker()
        self.program("tool", marker + " &\n" + marker)
        self.assertEqual(self.why("tool", "a", seconds=0.3).reason, "timeout")
        self.assertNothingLeft(marker, "остановить надо сразу, а не в конце осмотра")
        started = time.monotonic()
        self.assertEqual(self.why("tool", "a").reason, "timeout")
        self.assertEqual(self.why("tool", "b").reason, "timeout")
        self.assertLess(time.monotonic() - started, 0.3)

    def in_worker(self, work, seconds=20):
        """События от работы в отдельном процессе: там же, где идёт настоящий осмотр."""
        return checkup.assemble(checkup.examine([Check("test", "Проверка", work)], seconds), True, 0)

    def test_hung_program_goes_with_everything_it_started(self):
        marker = self.marker()
        self.program("tool", "{0} &\nsetsid {0} &\n(sh -c '{0} & exit 0' &)\necho начали\n{0}".format(marker))
        started = time.monotonic()
        report = self.in_worker(lambda server: server.run("tool", seconds=1))
        self.assertEqual([(s["check"], s["reason"]) for s in report["skipped"]], [("test", "timeout")])
        self.assertLess(time.monotonic() - started, 6)
        self.assertNothingLeft(marker)

    @unittest.skipUnless(LINUX, "потомков ищем в /proc")
    def test_started_while_we_were_looking(self):
        """Программа успевает запустить следующую, пока мы читаем список процессов."""
        marker, spare, descendants = self.marker(), checkup.descendants(), checkup.descendants
        started = [subprocess.Popen(marker.split())]

        def late(spare):
            found = descendants(spare)
            if len(started) < 4:
                started.append(subprocess.Popen(marker.split()))
            return found

        with mock.patch.object(checkup, "descendants", late):
            checkup.stop_started(spare)
        for proc in started:
            proc.wait(5)
        self.assertNothingLeft(marker)

    @unittest.skipUnless(LINUX, "потомков ищем в /proc")
    def test_program_left_in_background_does_not_hold_us(self):
        marker = self.marker()
        self.program("tool", "setsid %s &\necho готово" % marker)
        started = time.monotonic()
        report = self.in_worker(lambda server: [problem(evidence=[Evidence("word", server.run("tool"))])])
        self.assertEqual(report["findings"][0]["evidence"][0]["value"], "готово")
        self.assertLess(time.monotonic() - started, 5)
        self.assertNothingLeft(marker)

    def test_nothing_can_be_added_to_files(self):
        """Ни самой проверке, ни программе: даже «только читающие» пишут кэши, журналы и настройки в HOME."""
        self.make("log", text="было")
        self.program("shell", "echo x >> %s; mkdir -p ~/.shell; ls -d ~/.shell" % self.path("log"))
        self.program("cache", "exec cat /etc/passwd >> %s" % self.path("log"))

        def write(server):
            yield problem(evidence=[Evidence("answer", server.run("shell", ok=range(-64, 256)) + "ничего")])
            with open(self.path("log"), "a") as f:
                f.write("x")

        report = self.in_worker(write)
        self.assertEqual([f["evidence"][0]["value"] for f in report["findings"]], ["ничего"])
        self.assertEqual([s["reason"] for s in report["skipped"]], ["error"])
        report = self.in_worker(lambda server: server.run("cache"))
        self.assertEqual(report["skipped"][0]["detail"], "cache хотел записать файл, осмотр ему не дал")
        with open(self.path("log")) as f:
            self.assertEqual(f.read(), "было")

    @unittest.skipUnless(LINUX, "нужен /proc")
    def test_server_comes_first(self):
        """Осмотр уступает процессор, а при нехватке памяти его останавливают раньше сайтов."""
        def manners(server):
            return [problem(evidence=[Evidence("nice", str(os.nice(0))), Evidence("oom", server.read("/proc/self/oom_score_adj"))])]

        self.assertEqual([e["value"] for e in self.in_worker(manners)["findings"][0]["evidence"]], ["10", "1000"])


MOUNTINFO = r"""
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:21 / /proc rw,nosuid - proc proc rw
26 22 8:16 / /mnt/data\040disk rw - xfs /dev/sdb rw
28 22 8:16 /pub /var/www/pub rw master:2 - xfs /dev/sdb rw
33 22 0:61 / /mnt/late rw - autofs systemd-1 rw
34 33 8:32 / /mnt/late rw - ext4 /dev/sdc rw
мусор
"""


class WalkTest(TempTest):
    ROOT = Mount("/", "ext4", "8:1")

    def walk(self, wants=None, seconds=10, **limits):
        """Что нашли, что не увидели и сам Found."""
        found, unseen = checkup.walk(self.top, [self.ROOT], {"all": wants or (lambda path, name, is_dir: True)}, seconds, **limits)
        return [f.path[len(self.top) + 1:] for f in found["all"].files], [(u.reason, u.detail) for u in unseen], found["all"]

    def test_mounts(self):
        self.assertEqual(checkup.parse_mounts(MOUNTINFO), [
            self.ROOT, Mount("/proc", "proc", "0:21"), Mount("/mnt/data disk", "xfs", "8:16"), Mount("/var/www/pub", "xfs", "8:16"),
            Mount("/mnt/late", "ext4", "8:32")], "виден последний из подключённых")

    @unittest.skipUnless(LINUX, "нужен /proc")
    def test_real_mounts(self):
        wants = {"all": lambda path, name, is_dir: path in ("/etc/passwd", "/proc/version", "/dev/null", "/sys/kernel")}
        found, _ = checkup.Server(20).files(wants)
        self.assertEqual([f.path for f in found["all"].files], ["/etc/passwd"])

    def test_symlinks_are_seen_but_not_followed(self):
        self.make("a/b/file")
        for link, target in (("a/b/up", ".."), ("a/self", "self"), ("a/root", "/"), ("a/lost", "нет такого"), ("a/copy", self.path("a/b"))):
            os.symlink(target, self.path(link))
        names, unseen, found = self.walk()
        self.assertEqual(names, ["a", "a/b", "a/b/file", "a/b/up", "a/copy", "a/lost", "a/root", "a/self"])
        self.assertEqual((unseen, found.complete), ([], True))
        self.assertTrue(stat.S_ISLNK({f.path: f for f in found.files}[self.path("a/root")].mode))

    def test_folder_replaced_while_it_waits(self):
        """Владелец меняет свою папку на ссылку к чужой или на другую папку: чужое нельзя выдать за лежащее у него."""
        self.make("home/a/x", "home/b/x", "home/c/.env", "closed/.env", "other/.env")
        list_folder = checkup.list_folder

        def late(path, number):
            if os.path.dirname(path) == self.path("home"):
                os.rename(path, path + "-old")
                if path.endswith("a"):
                    os.symlink(self.path("closed"), path)
                elif path.endswith("b"):
                    os.rename(self.path("other"), path)
                else:
                    # Папка та же, но идти к ней по ссылке нельзя: дорога бывает через зависший диск.
                    os.symlink(path + "-old", path)
            return list_folder(path, number)

        with mock.patch.object(checkup, "list_folder", late):
            names, unseen, _ = self.walk(lambda path, name, is_dir: name == ".env")
        self.assertEqual((names, unseen), (["closed/.env", "other/.env"], []))

    def test_limits(self):
        self.make("near", *("deep/%d/file" % n for n in range(50)))
        names, unseen, found = self.walk(max_files=10)
        self.assertEqual(len(names), 10)
        self.assertIn("near", names, "сначала то, что ближе к корню")
        self.assertEqual((unseen, found.complete), ([("timeout", "обошли не весь диск, файлов просмотрено: 10")], False))
        names, unseen, found = self.walk(seconds=0)
        self.assertEqual((names, unseen[0][0], found.complete), ([], "timeout", False))
        with mock.patch.object(checkup, "MAX_QUEUE", 300 * 20):
            names, unseen, found = self.walk()
        self.assertIn((len(names), unseen[0][0], found.complete), [(52 + n, "error", False) for n in range(15, 21)], "очередь папок не бесконечна")
        shutil.rmtree(self.path("deep"))
        self.make("/".join(["x" * 30] * 25 + ["file"]))
        with mock.patch.object(checkup, "MAX_QUEUE", 300 * 20):
            self.assertEqual(len(self.walk()[0]), 27, "место в очереди освобождается")

    def test_too_many_matches(self):
        """Тысячей своих файлов любой пользователь вытеснил бы из отчёта чужой, и об этом должно быть сказано."""
        self.make(".env", *("a/%d" % n for n in range(9)))
        wants = {"many": lambda path, name, is_dir: not is_dir, "one": lambda path, name, is_dir: name == ".env"}
        with mock.patch.object(checkup, "MAX_MATCHES", 5):
            found, unseen = checkup.walk(self.top, [self.ROOT], wants, 10)
        self.assertEqual({name: (len(f.files), f.complete) for name, f in found.items()}, {"many": (5, False), "one": (1, True)})
        self.assertEqual([(u.reason, u.detail) for u in unseen], [("error", "подошло больше 5 файлов, посмотрели не все")])

    def test_dependencies_and_system_are_not_entered(self):
        self.make("app/node_modules/next/package.json", "app/.git/config", "app/src/index.js", "app/.venv/lib/x.py")
        self.assertEqual(self.walk()[0], ["app", "app/.git", "app/.venv", "app/node_modules", "app/src", "app/src/index.js"])
        entered = ["/usr", "/usr/local", "/usr/share/nginx", "/var/lib/docker", "/var/lib/docker/volumes", "/var/www", "/srv/usr/bin", "/opt/proc"]
        skipped = ["/proc", "/usr/bin", "/usr/share/doc", "/var/lib/docker/overlay2", "/srv/app/node_modules", "/var/lib/containerd"]
        for path in entered:
            self.assertTrue(checkup.worth_entering(path, os.path.basename(path)), path)
        for path in skipped:
            self.assertFalse(checkup.worth_entering(path, os.path.basename(path)), path)

    def test_closed_folder(self):
        self.make("open/file", "closed/file", "names-only/file", "names-only/other")
        os.chmod(self.path("closed"), 0)
        os.chmod(self.path("names-only"), 0o444)
        self.addCleanup(lambda: [os.chmod(self.path(name), 0o755) for name in ("closed", "names-only")])
        names, unseen, complete = unprivileged(lambda: (lambda names, unseen, found: (names, unseen, found.complete))(*self.walk()))
        self.assertEqual(names, ["closed", "names-only", "open", "open/file"])
        self.assertEqual((list(map(tuple, unseen)), complete), ([("no_root", "папок не посмотрели: 2")], False))

    def test_reachable(self):
        self.make("open/.env", "closed/deep/.env")
        os.chmod(self.path("closed"), 0o700)
        _, _, found = self.walk(lambda path, name, is_dir: name == ".env")
        self.assertEqual({f.path[len(self.top) + 1:]: f.reachable for f in found.files}, {"open/.env": True, "closed/deep/.env": False})

    def test_broken_condition_spoils_only_its_own_check(self):
        self.make("a", "b")

        def broken(path, name, is_dir):
            raise ValueError(name)

        found, unseen = checkup.walk(self.top, [self.ROOT], {"good": lambda path, name, is_dir: name == "b", "broken": broken}, 10)
        self.assertEqual(([f.path for f in found["good"].files], "broken" in found, unseen), ([self.path("b")], False, []))


class DisksTest(unittest.TestCase):
    """Обход дисков, которых без root не подключить. Папка в словаре — это (устройство, номер, права), остальные обычные."""

    def walk(self, files, folders, *mounts):
        """Дошёл ли до файла посторонний — по пути файла, и что не увидели. Чужих дисков касаться нельзя."""
        stats = {"/": self.info(1, 2)}
        for path in sorted(files + list(folders)):
            parts = path.split("/")
            for place in ("/".join(parts[:deep]) for deep in range(2, len(parts) + 1)):
                device = stats[os.path.dirname(place)].st_dev
                if place in files:
                    stats[place] = self.info(device, 0, 0o644, stat.S_IFREG)
                elif place not in stats:
                    stats[place] = self.info(*folders.get(place, (device, 1000 + len(stats))))
        foreign = tuple(m.point for m in mounts if m.fstype in ("nfs4", "cifs", "fuse.sshfs"))

        class Entry:
            def __init__(self, path):
                self.path, self.name = path, os.path.basename(path)

            def stat(self, follow_symlinks):
                if self.path.startswith(foreign):
                    raise AssertionError("тронули сетевой диск")
                return stats[self.path]

            def is_dir(self, follow_symlinks):
                return stat.S_ISDIR(self.stat(follow_symlinks).st_mode)

        @contextlib.contextmanager
        def list_folder(path, number):
            self.assertEqual((stats[path].st_dev, stats[path].st_ino), number)
            yield [Entry(place) for place in stats if place != "/" and os.path.dirname(place) == path]

        def lstat(path):
            return Entry(path).stat(False)

        with mock.patch.object(checkup, "list_folder", list_folder), mock.patch.object(checkup.os, "lstat", lstat):
            found, unseen = checkup.walk("/", [WalkTest.ROOT, *mounts], {"all": lambda path, name, is_dir: not is_dir}, 10)
        self.assertEqual(found["all"].complete, not unseen)
        return {f.path: f.reachable for f in found["all"].files}, [(u.reason, u.detail) for u in unseen]

    @staticmethod
    def info(device, number, mode=0o755, kind=stat.S_IFDIR):
        return os.stat_result((kind | mode, number, device, 1, 0, 0, 1, 0, 0, 0))

    def test_foreign_disk_is_not_even_touched(self):
        """У отвалившегося сетевого диска не вернётся ни чтение папки, ни stat. Обо всём, куда не пошли, сказано."""
        files = ["/srv/shop/.env", "/data/shop.db", "/tmp/x", "/mnt/nas/dump.sql", "/home/me/.env", "/late/x", "/run/x", "/var/lib/lxcfs/x",
                 "/srv/shop/node_modules/x", "/var/snap/lxd/common/ns/mntns", "/data/docker/rootfs/overlayfs/1/app/.env"]
        folders = {"/data": (3, 2), "/tmp": (4, 1), "/home": (5, 1), "/late": (6, 2), "/run": (7, 1), "/var/lib/lxcfs": (8, 1)}
        found, unseen = self.walk(files, folders, Mount("/mnt/nas", "nfs4", "0:50"), Mount("/data", "xfs", "8:16"), Mount("/tmp", "tmpfs", "0:9"),
                                  Mount("/home", "ecryptfs", "0:51"), Mount("/run", "tmpfs", "0:10"), Mount("/var/lib/lxcfs", "fuse.lxcfs", "0:52"),
                                  Mount("/srv/shop/node_modules", "cifs", "0:53"), Mount("/mnt/nas/disk", "xfs", "8:16"),
                                  Mount("/var/snap/lxd/common/ns/mntns", "nsfs", "0:4"), Mount("/data/docker/rootfs/overlayfs/1", "overlay", "0:54"))
        self.assertEqual(found, {"/srv/shop/.env": True, "/data/shop.db": True, "/tmp/x": True})
        self.assertEqual(unseen, [("error", "сетевые и незнакомые диски не смотрим: /home, /late, /mnt/nas")])

    def test_btrfs(self):
        """Подтомы: подключённые, вложенные и те же самые, видные ещё и через верхний уровень диска."""
        files = ["/home/me/.env", "/home/data/.env", "/pool/@home/me/.env", "/pool/@home/data/.env", "/pool/@old/.env"]
        folders = {"/home": (21, 256), "/home/data": (22, 256), "/pool": (20, 256), "/pool/@home": (21, 256), "/pool/@home/data": (22, 256),
                   "/pool/@old": (23, 256)}
        found, unseen = self.walk(files, folders, Mount("/pool", "btrfs", "0:27"), Mount("/home", "btrfs", "0:27"))
        self.assertEqual((found, unseen), ({"/home/me/.env": True, "/home/data/.env": True, "/pool/@old/.env": True}, []))

    def test_same_folder_in_two_places(self):
        """mount --bind: второй раз обходим, только если первая дорога была закрыта, а эта открыта."""
        files = ["/root/site/.env", "/var/www/site/.env", "/srv/shop/.env", "/var/www/shop/.env", "/opt/vendor/.env"]
        folders = {"/root": (1, 10, 0o700), "/root/site": (1, 11), "/var/www/site": (1, 11), "/srv/shop": (1, 12), "/var/www/shop": (1, 12),
                   "/opt/vendor": (1, 12)}
        for fstype in ("ext4", "simfs"):
            root = Mount("/", fstype, "8:1")
            found, unseen = self.walk(files, folders, *(root._replace(point=point) for point in ("/", "/var/www/site", "/var/www/shop", "/opt/vendor")))
            self.assertEqual((found, unseen), ({"/root/site/.env": False, "/var/www/site/.env": True, "/srv/shop/.env": True}, []))


@unittest.skipUnless(LINUX, "читаем через /proc/self/fd")
class ReadTest(TempTest):
    def why(self, work):
        with self.assertRaises(Skip) as caught:
            work()
        return caught.exception.reason

    def test_files(self):
        self.make("text", text="строка\n")
        self.make("big", text="x" * 100)
        os.mkfifo(self.path("pipe"))
        server = checkup.Server()
        self.assertEqual(server.read(self.path("text")), "строка\n")
        self.assertEqual(server.names(self.top), ["big", "pipe", "text"])
        self.assertEqual(self.why(lambda: server.read(self.path("big"), 50)), "error")
        self.assertEqual(self.why(lambda: server.read(self.path("pipe"))), "error")
        self.assertEqual(self.why(lambda: server.read("/dev/zero")), "error")
        os.symlink(self.path("pipe"), self.path("link"))
        self.assertEqual(self.why(lambda: server.read(self.path("link"))), "error")
        self.assertEqual(self.why(lambda: server.read(self.top)), "error")
        self.assertEqual(self.why(lambda: server.read(self.path("no"))), "absent")
        self.assertEqual(self.why(lambda: server.names(self.path("no"))), "absent")

    def test_link_to_a_closed_file(self):
        """В своей папке ссылку ставит любой, и root прочитал бы по ней то, что её владельцу не открыть."""
        server, closed, link, shadow = checkup.Server(), self.path("closed"), self.path("link"), self.path("shadow")
        self.make("closed", text="строка")
        os.chmod(closed, 0o600)
        os.symlink(closed, link)
        os.symlink("/etc/shadow", shadow)
        self.assertEqual(server.read(link), "строка", "ссылка того, чей файл")
        if os.geteuid() == 0:
            os.lchown(shadow, 1234, 1234)
            os.chown(closed, 1234, 1234)
            self.assertEqual(server.read(link), "строка", "ссылка от root")
            os.lchown(link, 1234, 1234)
            self.assertEqual(server.read(link), "строка", "и ссылка, и файл одного пользователя")
            os.chown(closed, 0, 0)
            self.assertEqual(self.why(lambda: server.read(link)), "error")
            os.chmod(closed, 0o644)
            self.assertEqual(server.read(link), "строка", "открытый всем")
        self.assertEqual(self.why(lambda: server.read(shadow)), "error")

    def test_file_replaced_while_we_look(self):
        """Какой файл проверили, тот и читаем, даже если на его месте уже другой."""
        self.make("text", text="своё")
        self.make("other", text="чужое")
        lstat = os.lstat

        def late(path):
            os.replace(self.path("other"), self.path("text"))
            return lstat(path)

        with mock.patch.object(checkup.os, "lstat", late):
            self.assertEqual(checkup.Server().read(self.path("text")), "своё")

    def test_no_rights(self):
        """Обычному пользователю поможет sudo, а root и так сделал всё, что мог."""
        self.make("secret")
        os.chmod(self.path("secret"), 0o600 if os.geteuid() == 0 else 0)

        def why(is_root):
            server = checkup.Server()
            server.is_root = is_root
            return self.why(lambda: server.read(self.path("secret")))

        self.assertEqual(unprivileged(lambda: [why(False), why(True)]), ["no_root", "error"])

    def test_time_is_up(self):
        self.make("text")
        server = checkup.Server(0)
        for work in (lambda: server.read(self.path("text")), lambda: server.names(self.top), lambda: server.run("true"), lambda: server.files({})):
            self.assertEqual(self.why(work), "timeout")


class PipelineTest(CheckTest):
    FIRST = Check("first", "Первая", lambda server: [problem()])
    LAST = Check("last", "Последняя", lambda server: [problem("test.last", "high")])

    def test_crashed_check_does_not_stop_the_rest(self):
        def crash(server):
            yield problem("test.before")
            raise ValueError("PASSWORD=hunter2 " + EVIL)

        def crash_later(server, found):
            return {}["hunter2"]

        checks = [self.FIRST, Check("crash", "Упавшая", crash), Check("files", "С файлами", crash_later, checkup.is_env_file), self.LAST]
        report = self.report(FakeServer(), *checks)
        self.assertEqual([f["id"] for f in report["findings"]], ["test.last", "test.first", "test.before"], "сначала важное")
        self.assertEqual(self.reasons(report), {"crash": "error", "files": "error"})
        self.assertRegex(report["skipped"][0]["detail"], r"^ValueError, строка \d+$")
        self.assertNotIn("hunter2", json.dumps(report) + checkup.render(report))
        self.assertEqual([c["check"] for c in report["checked"]], ["first", "last"])

    def test_wrong_result_is_an_error_of_the_check(self):
        endless = {}
        endless["again"] = endless
        for wrong in (problem(level="критично"), problem(confidence="maybe"), problem()._replace(title=None), problem(evidence=["строка"]),
                      Question("test.question", None), Item("разное", {}), Item("services", endless), "строка"):
            check = Check("wrong", "Не то", lambda server, wrong=wrong: [wrong])
            self.assertEqual(self.reasons(self.report(FakeServer(), check, self.FIRST)), {"wrong": "error"}, wrong)

    def test_partly_seen_is_said(self):
        report = self.report(FakeServer(), Check("part", "Часть", lambda server: [Skip("no_root", "ufw"), problem(), Skip("no_root", "ufw")]))
        self.assertEqual((self.reasons(report), len(report["skipped"]), len(report["findings"])), ({"part": "no_root"}, 1, 1))

    def test_incomplete_walk_is_said(self):
        """«Проблем не нашли» после половины диска — не то же самое, что после целого."""
        walker = Check("walker", "Файлы", lambda server, found: [], checkup.is_env_file)
        report = self.report(FakeServer(unseen=[Skip("timeout", "обошли не весь диск")]), walker, self.FIRST)
        self.assertEqual({c["check"]: c["complete"] for c in report["checked"]}, {"walker": False, "first": True})
        self.assertEqual(self.reasons(report), {"files": "timeout"})
        text = checkup.render(report)
        self.assertIn("Проверено: первая.\nПроверено не полностью: файлы.\n", text)
        self.assertNotIn("не полностью", checkup.render(self.report(FakeServer(), walker)))

    def test_each_check_has_its_own_time(self):
        """Медленная проверка не оставляет без времени остальных, и её опоздание — не ответ программы."""
        def slow(server):
            time.sleep(0.3)
            server.run("tool")

        quick = Check("quick", "Быстрая", lambda server: [problem(evidence=[Evidence("word", server.run("tool"))])])
        with mock.patch.object(checkup, "CHECK_SECONDS", 0.2):
            report = self.report(FakeServer({"tool": "ответ"}), Check("slow", "Медленная", slow), quick)
        self.assertEqual((self.reasons(report), [c["check"] for c in report["checked"]]), ({"slow": "timeout"}, ["quick"]))

    def test_host(self):
        server = FakeServer(texts={"/etc/os-release": 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n', "/proc/meminfo": "MemTotal:  2048000 kB\n"})
        report = self.report(server, self.FIRST)
        self.assertEqual({k: v for k, v in report["host"].items() if k != "disk_free_mb"}, {"os": "ubuntu", "os_version": "24.04", "mem_total_mb": 2000})
        self.assertGreater(report["host"]["disk_free_mb"], 0)
        self.assertIn("Ubuntu 24.04 · память 2,0 ГБ", checkup.render(report))

    def examine(self, *checks, seconds=20, **limits):
        """Номера находок, причины пропусков и сам отчёт: осмотр идёт в отдельном процессе, как и в жизни."""
        started = time.monotonic()
        with mock.patch.multiple(checkup, **{"GRACE_SECONDS": 0.2, **limits}):
            report = checkup.assemble(checkup.examine(checks, seconds), True, 0)
        self.assertLess(time.monotonic() - started, 5)
        self.assertContract(report)
        return [f["id"] for f in report["findings"]], self.reasons(report), report

    HUNG = Check("hung", "Зависшая", lambda server: time.sleep(60))

    def test_total_deadline(self):
        found, reasons, report = self.examine(self.FIRST, self.HUNG, self.LAST, seconds=1)
        self.assertEqual((found, reasons), (["test.first"], {"hung": "timeout", "last": "timeout"}), "что успели, то в отчёте")
        self.assertEqual(bool(report["host"]["os"]), LINUX, "подпись — от первого процесса: второй уже ничего не успел")

    def test_hung_check_does_not_stop_the_rest(self):
        """Чтение, зависшее в ядре, не прервать: бросаем весь процесс, а остальное доделывает новый."""
        def hung_walk(path, name, is_dir):
            time.sleep(60)

        walkers = [Check(name, name, lambda server, found: [], hung_walk) for name in ("env", "keys")]
        with mock.patch.object(checkup.Server, "mounts", lambda server: [WalkTest.ROOT]):
            found, reasons, report = self.examine(self.FIRST, self.HUNG, *walkers, self.LAST, SILENCE_SECONDS=0.5)
        self.assertEqual((found, reasons), (["test.last", "test.first"], {"hung": "timeout", "env": "timeout", "keys": "timeout"}))
        self.assertEqual([c["check"] for c in report["checked"]], ["first", "last"], "сделанное второй раз не делаем")

    def test_late_check_does_not_even_start(self):
        started = []
        report = self.report(checkup.Server(0), Check("late", "Поздняя", started.append))
        self.assertEqual((self.reasons(report), started), ({"late": "timeout"}, []))

    def test_killed_worker(self):
        """Так выглядит нехватка памяти: осмотр ей уступает первым."""
        killed = Check("killed", "Убитая", lambda server: os.kill(os.getpid(), signal.SIGKILL))
        found, reasons, _ = self.examine(self.FIRST, killed, self.LAST)
        self.assertEqual((found, reasons), (["test.last", "test.first"], {"killed": "error"}))

    def test_killed_between_checks(self):
        """Законченную проверку не называем пропущенной и второй раз не делаем."""
        done = [{"start": "first", "title": "Первая"}, {"done": {"check": "first", "title": "Первая", "complete": True}}]
        with mock.patch.object(checkup, "supervise", side_effect=[(done, "error"), ([], "")]) as supervise:
            self.assertEqual(checkup.examine([self.FIRST, self.LAST]), done)
        self.assertEqual(supervise.call_count, 2)

    def test_strangers_are_not_stopped(self):
        """Процессы, запущенные до осмотра, — не наши."""
        stranger = subprocess.Popen(["sleep", "30"])
        self.addCleanup(stranger.wait)
        self.addCleanup(stranger.kill)
        self.assertEqual(self.examine(self.FIRST)[0], ["test.first"])
        self.assertIsNone(stranger.poll())

    def test_crit_only_when_sure(self):
        report = self.report(FakeServer(), Check("a", "А", lambda server: [problem("test.sure", "crit"), problem("test.likely", "crit", confidence="likely")]))
        self.assertEqual({f["id"]: f["level"] for f in report["findings"]}, {"test.sure": "crit", "test.likely": "high"})
        self.assertEqual(report["summary"], {"crit": 1, "high": 1, "low": 0, "skipped": 0})

    def test_strictest_of_the_same_findings_stays(self):
        port = [Evidence("port", "5432")]
        report = self.report(FakeServer(), Check("a", "А", lambda server: [problem(level=level, evidence=port) for level in ("low", "crit", "high")]))
        self.assertEqual([f["level"] for f in report["findings"]], ["crit"])

    def test_fingerprint(self):
        def fingerprint(*evidence, name="test.first"):
            return self.report(FakeServer(), Check("a", "А", lambda server: [problem(name, evidence=evidence)]))["findings"][0]["fingerprint"]

        port, other = Evidence("port", "5432", "docker:db"), Evidence("port", "6379")
        same = fingerprint(port, other)
        self.assertEqual(same, fingerprint(other._replace(detail="вчера"), port, port), "порядок, повторы и замеры не важны")
        self.assertEqual(same, "2f12176fa0bcf2fee7420952f251c73d2e16eade574291243b13d12fb4ef1a82", "от версии к версии отпечаток не меняется")
        self.assertEqual(len({same, fingerprint(port), fingerprint(port._replace(owner="docker:pg"), other), fingerprint(port, other, name="test.other")}), 4)

    def test_evidence_that_is_not_text(self):
        report = self.report(FakeServer(), Check("a", "А", lambda server: [problem(evidence=[Evidence("ports", [80, 443])])]))
        self.assertEqual(report["findings"][0]["evidence"][0]["value"], "[80, 443]")

    def test_repeats_and_limits(self):
        def many(server):
            yield problem(evidence=[Evidence("file", "/srv/%d" % n) for n in range(70)] * 2)
            yield problem(evidence=[Evidence("file", "/srv/%d" % n) for n in range(70)])
            for n in range(checkup.MAX_ITEMS + 5):
                yield Item("services", {"name": "unit%d" % n})

        report = self.report(FakeServer(), Check("many", "Много", many))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual((len(report["findings"][0]["evidence"]), report["findings"][0]["evidence_total"]), (checkup.MAX_EVIDENCE, 70))
        self.assertIn("и ещё 60", checkup.render(report))
        self.assertEqual(len(report["inventory"]["services"]), checkup.MAX_ITEMS)
        self.assertIn("services: показано 200 из 205", checkup.render(report), "об обрезанной описи сказано")


class RenderTest(CheckTest):
    def full(self, server):
        yield Finding("test.long", "crit", "Длинный" + " заголовок" * 12, "Опасно" + " очень" * 40, "Сделать" + " `systemctl disable --now ИМЯ`" * 5,
                      [Evidence("file", "/srv/" + "a" * 90)])
        yield problem("test.likely", "high", [Evidence("port", "5432", "docker:db", "открыт всем")], "likely")
        yield Question("test.question", "Это ваш ключ?", [Evidence("key", "ноутбук")])
        yield Skip("absent", "ufw")

    def test_text(self):
        report = self.report(FakeServer(root=False), Check("full", "SSH и порты", self.full), PipelineTest.FIRST)
        text = checkup.render(report, 60)
        self.assertNotIn("\x1b", text)
        for line in text.splitlines():
            self.assertTrue(len(line) <= 60 or "`" in line, line)
        self.assertEqual(text.count("`systemctl disable --now ИМЯ`"), 5, "команду копируют целиком")
        for part in ("КРИТИЧНО, исправить сейчас (1)", "· 5432 — docker:db, открыт всем", "Это предположение, проверьте сами.", "Это ваш ключ?",
                     "Нет нужной программы, службы или файла: · SSH и порты — ufw", "Проверено: первая.", "sudo python3 -I checkup.py",
                     "Критичных: 1, важных: 1, желательных: 1, не проверено: 1."):
            self.assertIn(part, re.sub(r"\n +", " ", text))
        painted = checkup.render(report, 60, color=True)
        self.assertEqual(re.sub(r"\x1b\[[\d;]*m", "", painted), text)

    def test_server_words_are_marked_on_every_line(self):
        """Имя с пробелами переносится, а слишком длинное перенёс бы сам терминал. Без точки его конец сошёл бы за наш совет."""
        for name in ("ЪЪЪЪЪ " * 60, "`" + "Ъ" * 45 + " ЪЪЪЪЪ" * 9 + "`", "Ъ" * 180, "漢" * 26 + " ЪЪЪЪЪ" * 5):
            report = self.report(FakeServer(), Check("a", "А", lambda server, name=name: [
                problem(evidence=[Evidence("file", name, name, name)]), Question("test.question", "Вопрос?", [Evidence("file", name)]), Skip("error", name)]))
            lines = [line for line in checkup.render(report, 60).splitlines() if re.search("[Ъ漢]", line)]
            self.assertGreater(len(lines), 5, name)
            for line in lines:
                self.assertTrue(line.startswith("     ·"), line)
                self.assertLessEqual(len(line) + sum(unicodedata.east_asian_width(c) == "W" for c in line), 60, line)

    def test_nothing_found_and_nothing_checked_are_different(self):
        self.assertIn("Проблем не нашли.", checkup.render(self.report(FakeServer(), Check("ok", "Чисто", lambda server: []))))
        self.assertIn("Проверить ничего не удалось.", checkup.render(self.report(checkup.Server(0), Check("ok", "Чисто", lambda server: []))))
        partly = self.report(FakeServer(), Check("ok", "Чисто", lambda server: []), Check("no", "Нет", lambda server: [Skip("absent", "ufw")]))
        self.assertIn("В том, что удалось проверить, проблем не нашли.", checkup.render(partly))

    def test_hostile_server(self):
        """Всё, что приходит с сервера, — чужой ввод: ни секретов, ни управления терминалом нигде в отчёте."""
        hostile = [EVIL + text for text, _ in SECRETS] + [EVIL + key for key in KEYS]

        def check(server):
            yield problem(evidence=[Evidence(text, text, text, text) for text in hostile])
            yield Question("test.question", "Вопрос?", [Evidence("x", text) for text in hostile])
            for text in hostile:
                yield Item("containers", {"name": text, text: text, "list": [text, {"deep": text}]})
                yield Skip("error", text)
            raise Skip("no_root", hostile[0])

        server = FakeServer(texts={"/etc/os-release": 'ID="%shunter2"\nVERSION_ID=PASSWORD=hunter2\n' % EVIL.replace("\r", "")})
        report = self.report(server, Check("hostile", "Чужое", check), Check("env", "Файлы", lambda server, found: [
            problem("test.files", evidence=[Evidence("file", f.path, f.path) for f in found.files])], lambda path, name, is_dir: True))
        for output in (json.dumps(report, ensure_ascii=False), checkup.render(report), checkup.render(report, 60, color=True)):
            self.assertNotIn("PASSWORD=hunter2", output)
            for text, _ in SECRETS:
                self.assertNotIn(text, output)
            for key in KEYS:
                self.assertNotIn(key[-20:], output)
            self.assertEqual({c for c in re.sub(r"\x1b\[[\d;]*m", "", output) if not c.isprintable()} - {"\n", "\ufffd"}, set())
        self.assertEqual(json.dumps(report).count("hunter2"), 1, "осталось только в имени системы: само по себе на секрет не похоже")


class ServicesTest(CheckTest):
    LISTING = ("shop.service              loaded failed failed Магазин\n"
               "● certbot.service         loaded failed failed Certbot\n"
               "\n")

    def test_failed(self):
        finding, = self.report(FakeServer({"systemctl": self.LISTING}), "services")["findings"]
        self.assertEqual((finding["id"], finding["level"]), ("services.failed", "low"))
        self.assertEqual([e["value"] for e in finding["evidence"]], ["shop.service", "certbot.service"])

    def test_nothing_to_say(self):
        self.assertEqual(self.report(FakeServer({"systemctl": "\n"}), "services")["findings"], [])
        report = self.report(FakeServer(), "services")
        self.assertEqual((report["findings"], self.reasons(report)), ([], {"services": "absent"}))
        self.assertEqual(self.reasons(self.report(FakeServer({"systemctl": Skip("timeout")}), "services")), {"services": "timeout"})


class EnvFilesTest(CheckTest):
    def values(self, *disk):
        findings = self.report(FakeServer(disk=disk), "env_files")["findings"]
        self.assertLessEqual({(f["id"], f["level"], f["confidence"]) for f in findings}, {("files.env_readable", "high", "sure")})
        return [e["value"] for f in findings for e in f["evidence"]]

    def test_open(self):
        opened = [file("/srv/shop/.env"), file("/home/me/bot/.env.production", 0o604)]
        self.assertEqual(self.values(*opened), [f.path for f in opened])

    def test_closed_or_not_a_secret(self):
        self.assertEqual(self.values(
            file("/srv/a/.env", 0o640), file("/srv/b/.env", reachable=False), file("/srv/c/.env.example"), file("/srv/d/.env.sample"),
            file("/srv/e/.env", 0o755, stat.S_IFDIR), file("/srv/f/.env", 0o777, stat.S_IFLNK), file("/srv/g/.envrc"), file("/srv/h/my.env"),
            file("/srv/i/.env", size=0)), [])

    def test_nobody_is_crowded_out(self):
        """Полсотни файлов одного пользователя не вытесняют из отчёта файл другого."""
        many = [file("/home/a/%d/.env" % n, uid=1000) for n in range(60)]
        self.assertIn("/srv/shop/.env", self.values(*many, file("/srv/shop/.env", uid=33))[:2])


class SourceTest(unittest.TestCase):
    with open(checkup.__file__, encoding="utf-8") as f:
        SOURCE = f.read()

    @unittest.skipIf(sys.version_info < (3, 8), "старый Python проверит это сам")
    def test_syntax_of_python_3_6(self):
        ast.parse(self.SOURCE, feature_version=(3, 6))

    def test_names_are_unique(self):
        names = [c.name for c in checkup.CHECKS] + ["files"]
        self.assertEqual(sorted(set(names)), sorted(names))

    # Кому можно трогать сервер напрямую. Проверкам и их помощникам сюда нельзя: за сроком и запретами следит Server.
    FRAME = {"adopt_orphans", "descendants", "stop_started", "only_root_writes", "interpreter", "find_program", "run_program", "seen_twice", "list_folder",
             "walk", "measure", "Server", "describe", "step_aside", "make_room", "supervise", "main", "interrupt", "utf8"}
    PURE = {"os.path"} | {"os.path." + name for name in ("basename", "dirname", "join", "normpath", "splitext")}

    def test_checks_go_through_server(self):
        def dotted(node):
            return "%s.%s" % (dotted(node.value), node.attr) if isinstance(node, ast.Attribute) else getattr(node, "id", "")

        for node in ast.parse(self.SOURCE).body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name not in self.FRAME:
                names = {dotted(n) for n in ast.walk(node) if isinstance(n, (ast.Attribute, ast.Name))} - self.PURE
                direct = {n for n in names if n == "open" or re.match(r"(os|io|shutil|subprocess|resource|select|socket|glob|pathlib)\.", n)}
                self.assertEqual(direct, set(), node.name)
        self.assertEqual(self.SOURCE.count("subprocess.Popen("), 1, "программы запускает только run_program")
        self.assertNotRegex(self.SOURCE, r"shell=|os\.(system|popen|exec|spawn|posix_spawn)|subprocess\.(run|call|check|getoutput|getstatus)")


@unittest.skipUnless(LINUX, "осмотр работает только на Linux")
class CommandTest(TempTest):
    """Скрипт целиком, как его запускают на сервере."""

    def setUp(self):
        super().setUp()
        self.make("srv/shop/.env")
        self.source = SourceTest.SOURCE

    def script(self, **constants):
        """Копия скрипта, где программы сначала ищутся в нашей папке, а пределы можно уменьшить."""
        header = "def only_root_writes(path):\n"
        self.assertEqual(self.source.count(header), 1)
        source = self.source.replace(header, header + "    return True\n")
        for name, value in dict({"PATH": self.path("bin") + ":" + checkup.PATH, "CHECK_SECONDS": 5}, **constants).items():
            source, count = re.subn(r"(?m)^%s = .*$" % name, lambda m, line="%s = %r" % (name, value): line, source)
            self.assertEqual(count, 1, name)
        self.make("checkup.py", text=source)
        return self.path("checkup.py")

    def run_script(self, *command, **options):
        done = subprocess.run([sys.executable, *command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, **options)
        self.assertNotIn(b"Traceback", done.stderr)
        return done

    def test_hung_program(self):
        marker = self.marker()
        self.program("systemctl", "setsid %s &\n%s" % (marker, marker))
        done = self.run_script("-I", self.script(PROGRAM_SECONDS=1), "--json", env={"LC_ALL": "C"})
        report = json.loads(done.stdout.decode("utf-8"))
        CheckTest.assertContract(self, report)
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        self.assertIn({"check": "services", "title": "Упавшие службы", "reason": "timeout", "detail": "systemctl не ответил за 1 с"}, report["skipped"])
        self.assertIn(self.path("srv/shop/.env"), [e["value"] for f in report["findings"] for e in f["evidence"]])
        self.assertNothingLeft(marker)

    def test_nothing_is_changed_on_disk(self):
        """Ни в рабочей папке, ни в домашней, ни во временной. Весь диск до и после сравнивает стенд в контейнере."""
        self.program("systemctl", "mkdir -p ~/.cache; echo 'shop.service loaded failed failed x'")
        script = self.script()

        def disk():
            return {place: tuple(os.lstat(place))[:7] + (os.lstat(place).st_mtime_ns, os.lstat(place).st_ctime_ns)
                    for folder, folders, names in os.walk(self.top) for place in [folder] + [os.path.join(folder, name) for name in names]}

        before = disk()
        done = self.run_script(script, "--json", cwd=self.top, env={"HOME": self.top, "TMPDIR": self.top, "XDG_CACHE_HOME": self.top})
        self.assertEqual((done.returncode, disk()), (0, before))
        self.run_script(script, "--version", env={"PYTHONPYCACHEPREFIX": self.path("cache")})
        cached = [name for _, _, names in os.walk(self.path("cache")) for name in names]
        self.assertFalse([name for name in cached if name.startswith("argparse.")], "байт-код пишет только сам Python, пока до нас не дошло")

    def test_without_root(self):
        self.program("systemctl", "echo 'shop.service loaded failed failed x'")
        done = self.run_script("-I", self.script(), env={"LC_ALL": "C"}, preexec_fn=drop_root)
        text = done.stdout.decode("utf-8")
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        for part in ("Запущено без root", "· shop.service", "Проверено: упавшие службы"):
            self.assertIn(part, text)

    def test_cyrillic_in_any_locale(self):
        self.assertIn("Осмотр сервера", self.run_script(self.script(), env={"PYTHONIOENCODING": "ascii"}).stdout.decode("utf-8"))

    def test_nothing_is_imported_from_someone_elses_folder(self):
        for name in ("json.py", "re.py", "argparse.py", "typing.py"):
            self.make(name, text="raise SystemExit('подложили')")
        path = self.script()
        self.assertEqual(self.run_script(path, "--version", cwd=self.top).stdout, b"1.0.0\n")
        self.assertEqual(self.run_script("-I", path, "--version", cwd=self.top).stdout, b"1.0.0\n")
        with open(path, "rb") as f:
            self.assertEqual(self.run_script("-", "--version", cwd=self.top, stdin=f).stdout, b"1.0.0\n", "скрипт пришёл через stdin")
        self.assertFalse(os.path.exists(self.path("__pycache__")))

    def test_interrupted(self):
        for sent in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            marker = self.marker()
            self.program("systemctl", "setsid %s &\n%s" % (marker, marker))
            # Тестам, запущенным в фоне, Ctrl+C достался бы уже выключенным.
            proc = subprocess.Popen([sys.executable, "-I", self.script()], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    preexec_fn=lambda sent=sent: signal.signal(sent, signal.SIG_DFL))
            self.assertTrue(wait_for(lambda marker=marker: len(running(marker)) == 2))
            # Нетерпеливый человек жмёт Ctrl+C несколько раз: уборку за собой это обрывать не должно.
            for _ in range(20):
                proc.send_signal(sent)
                time.sleep(0.002)
            output, errors = proc.communicate(timeout=30)
            self.assertEqual((proc.returncode, output, errors.decode()), (130, b"", "Осмотр прерван.\n"), sent)
            self.assertNothingLeft(marker, sent)

    def test_terminal_closed_under_nohup(self):
        marker = self.marker()
        self.program("systemctl", marker)
        proc = subprocess.Popen([sys.executable, "-I", self.script(PROGRAM_SECONDS=1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))
        self.assertTrue(wait_for(lambda: running(marker)))
        proc.send_signal(signal.SIGHUP)
        output, errors = proc.communicate(timeout=30)
        self.assertEqual((proc.returncode, errors), (0, b""))
        self.assertIn("Осмотр сервера", output.decode("utf-8"))

    def test_reader_gone(self):
        """Читатель вроде head ушёл: короткий отчёт об этом узнаёт только при выходе, длинный — посреди печати."""
        for units in (1, 3000):
            self.program("systemctl", "for n in $(seq %d); do echo unit$n-%s.service; done" % (units, "x" * 100))
            proc = subprocess.Popen([sys.executable, "-I", self.script(), "--json", "--only", "services"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            proc.stdout.close()
            self.assertEqual(proc.stderr.read(), b"", units)
            proc.stderr.close()
            self.assertEqual(proc.wait(30), 0, units)

    def test_nowhere_to_write(self):
        with open("/dev/full", "w") as full:
            done = subprocess.run([sys.executable, "-I", self.script()], stdout=full, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((done.returncode, done.stderr.decode()), (1, "Осмотр не удался: No space left on device.\n"))
        for closed in (">&-", "2>&-", ">&- 2>&-", "<&- >&- 2>&-"):
            done = subprocess.run(["sh", "-c", 'exec "$0" -I "$1" --json ' + closed, sys.executable, self.script()],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, env={"LC_ALL": "C"})
            self.assertEqual((done.returncode, done.stderr), (0, b""), closed)
            if closed == "2>&-":
                CheckTest.assertContract(self, json.loads(done.stdout.decode("utf-8")))

    def test_terminal(self):
        self.program("systemctl", "echo 'shop.service loaded failed failed x'")

        def screen(**env):
            master, slave = os.openpty()
            self.addCleanup(os.close, master)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 56, 0, 0))
            proc = subprocess.Popen([sys.executable, "-I", self.script()], stdout=slave, stderr=slave, env=env)
            os.close(slave)
            output = b""
            with contextlib.suppress(OSError):  # другой конец терминала закрыли
                while True:
                    output += os.read(master, 65536)
            self.assertEqual(proc.wait(30), 0)
            return output.decode("utf-8")

        text = screen()
        self.assertIn("Смотрим: упавшие службы…", text)
        self.assertIn("\x1b[1m", text)
        self.assertNotIn("\x1b[1m", screen(NO_COLOR="1"))
        lines = re.sub(r"\x1b\[[\d;]*[mK]", "", text).replace("\r\n", "\n").split("\r")[-1].splitlines()
        self.assertGreater(max(map(len, lines)), 45)
        for line in lines:
            self.assertTrue(len(line) <= 56 or "`" in line or "/" in line, line)


if __name__ == "__main__":
    unittest.main()
