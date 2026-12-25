"""Служебные папки образа, порт приложения и причина неудачного запуска."""
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
LIB = os.path.join(RECIPES, "lib.sh")
sys.path.insert(0, RECIPES)

import container  # noqa: E402
import dockerfile  # noqa: E402

with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
    DEPLOY = f.read()
with open(LIB, encoding="utf-8") as f:
    SHARED = f.read()


def func(name, source=DEPLOY):
    return re.search(rf"^{name}\(\) \{{\n.*?\n\}}\n", source, re.M | re.S).group(0)


def archive(path, *names):
    """Архив как у docker cp: имена с «/» в конце — папки, «имя -> куда» — ссылки, остальное — файлы."""
    with tarfile.open(path, "w") as tar:
        for name in names:
            name, _, target = name.partition(" -> ")
            item = tarfile.TarInfo(name.rstrip("/"))
            item.type = tarfile.SYMTYPE if target else tarfile.DIRTYPE if name.endswith("/") else tarfile.REGTYPE
            item.linkname = target
            tar.addfile(item, io.BytesIO(b"") if item.isreg() else None)


class WritableTest(unittest.TestCase):
    def dirs(self, **images):
        with tempfile.TemporaryDirectory() as tmp:
            for name, names in images.items():
                archive(os.path.join(tmp, name), *names)
            open(os.path.join(tmp, "_var_missing"), "w").close()
            out = subprocess.run([sys.executable, os.path.join(RECIPES, "container.py"), "writable", tmp], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            return out.stdout.split()

    def test_nginx(self):
        self.assertEqual(self.dirs(_run=["run/", "run/lock/"], _var_run=["run -> /run"], _var_cache=["cache/", "cache/apt/", "cache/apt/lock", "cache/nginx/"],
                                   _var_log=["log/", "log/dpkg.log", "log/nginx/", "log/nginx/access.log -> /dev/stdout"]),
                         ["/run", "/run/lock", "/var/cache/nginx"], "ссылки лога на stdout не закрываем: иначе логи пропали бы")

    def test_nginx_from_alpine_packages(self):
        self.assertEqual(self.dirs(_run=["run/", "run/nginx/"], _var_log=["log/", "log/nginx/"],
                                   _var_lib_nginx=["nginx/", "nginx/html/", "nginx/html/index.html", "nginx/modules -> /usr/lib/nginx/modules", "nginx/tmp/"]),
                         ["/run", "/run/nginx", "/var/lib/nginx/tmp", "/var/log", "/var/log/nginx"])

    def test_apache(self):
        self.assertEqual(self.dirs(_run=["run/", "run/apache2/", "run/apache2/socks/", "run/lock/", "run/lock/apache2/"],
                                   _var_log=["log/", "log/apache2/", "log/apache2/error.log -> /dev/stderr", "log/supervisor/"]),
                         ["/run", "/run/apache2", "/run/apache2/socks", "/run/lock", "/run/lock/apache2", "/var/log/supervisor"])

    def test_files_stay_visible(self):
        self.assertEqual(self.dirs(_run=["run/", "run/app/", "run/app/settings.json", "run/empty/"]), ["/run/empty"])
        self.assertEqual(self.dirs(), ["/run"], "у образа без системы папку заведёт Docker")

    def test_strange_names(self):
        self.assertEqual(self.dirs(_run=["run/", "run/a: b/", 'run/x"\n - y/']), ["/run"], "имя попадает в compose.yml")


class PortsTest(unittest.TestCase):
    HEAD = "  sl  local_address rem_address   st\n"

    def test_listening(self):
        tcp = self.HEAD + ("   0: 00000000:0050 00000000:0000 0A 0\n   1: 0100007F:1388 00000000:0000 0A 0\n"
                           "   2: 0B00007F:A1B2 00000000:0000 0A 0\n   3: 020011AC:0050 010011AC:D431 01 0\n")
        tcp6 = self.HEAD + ("   0: 00000000000000000000000000000000:0BB9 00000000000000000000000000000000:0000 0A 0\n"
                            "   1: 00000000000000000000000001000000:1389 00000000000000000000000000000000:0000 0A 0\n")
        self.assertEqual(container.listening(tcp, tcp6), {80: True, 5000: False, 3001: True, 5001: False})
        self.assertEqual(container.listening(""), {})


class WhyTest(unittest.TestCase):
    def test_reasons(self):
        for line, want in {
            "django.db.utils.OperationalError: unable to open database file": "держите файл базы в /data",
            "nginx: [emerg] mkdir() \"/var/cache/nginx/client_temp\" failed (30: Read-only file system)": "приложение пишет в /var/cache/nginx/client_temp",
            "  [Error: EROFS: read-only file system, mkdir '/app/.next/cache']": "приложение пишет в /app/.next/cache",
            "Trace: Error: EROFS: read-only file system, mkdir './data/'": "приложение пишет в ./data",
            "OSError: [Errno 30] Read-only file system: 'out.txt'": "приложение пишет в папку контейнера",
            "/usr/lib/ruby/fileutils.rb:250:in 'Dir.mkdir': Read-only file system @ dir_s_mkdir - /app/tmp (Errno::EROFS)": "приложение пишет в /app/tmp,",
            "redis.exceptions.ConnectionError: Error -3 connecting to redis:6379. Try again.": "приложение не нашло Redis",
            "Error: getaddrinfo ENOTFOUND mongo": "приложение не нашло MongoDB",
            'django.db.utils.ProgrammingError: relation "wagtailcore_site" does not exist': "run.release",
            "[2026-12-24][vaultwarden][ERROR] No persistent volume!": "нужна постоянная папка",
            "Runtime terminating ({message=><<\"BASE_URL configuration option is required. See https://example.ru\">>": "переменной BASE_URL: ",
            "error: Environment variable not found: DATABASE_URL.": "capabilities.database",
            "KeyError: missing `SECRET_KEY`": "переменной SECRET_KEY: ",
            "Error: STRIPE_SECRET_KEY environment variable is not set": "переменной STRIPE_SECRET_KEY: ",
        }.items():
            self.assertIn(want, container.why(f"start\n{line}\nnpm notice\n"), line)

    def test_service_of_compose(self):
        for line, want in (("Error connecting to redis: timeout", "не нашла Redis"), ("Connecting to redis…", ""), ("ModuleNotFoundError: No module named 'flask'", "в образе нет пакета flask"),
                           ("SENTRY_DSN is not set, error reporting disabled", ""), ("SMTP_HOST is not set, mail is off", ""), ("SMTP_HOST is not set, emails will not be sent", ""),
                           ("ValueError: SECRET_KEY is not set, using default is not allowed", "не хватает переменной SECRET_KEY"),
                           ("SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a string", "приложение не передало базе пароль"),
                           ("Access denied for user 'root'@'172.18.0.3' (using password: NO)", "приложение не передало базе пароль"),
                           ("Access denied for user 'root'@'172.18.0.3' (using password: YES)", "база не приняла пароль"),
                           ("exec /entrypoint.sh: exec format error", "в файле /entrypoint.sh нет первой строки"), ("env: ‘bash\\r’: No such file or directory", "файл запуска сохранён с концами строк Windows"),
                           ("env: can't execute 'bash\r': No such file or directory", "файл запуска сохранён с концами строк Windows"),
                           ("env: can't execute 'bash': No such file or directory", "в образе нет программы bash"), ("env: ‘node’: No such file or directory", "в образе нет программы node"),
                           ("sh: 0: cannot open /root/start.sh: Permission denied", "не может прочитать /root/start.sh"),
                           ("python: can't open file '/root/app.py': [Errno 13] Permission denied", "не может прочитать /root/app.py"),
                           ("PermissionError: [Errno 13] Permission denied: '/app/cache'", "нет прав на /app/cache"), ("Error: EACCES: permission denied, mkdir '/app/.next'", "нет прав на /app/.next"),
                           ("aiogram.utils.token.TokenValidationError: Token is invalid!", "Telegram не принял токен бота"), ("REDIS_URL is not set, using in-memory cache", ""), ("PORT_NAME is not set and has no default, it is required", "не хватает переменной PORT_NAME"),
                           ("KeyError: 'BOT_TOKEN'", "не хватает переменной BOT_TOKEN"), ("KeyError: 'name'", ""), ("exec ./start.sh: no such file or directory", "файл ./start.sh не запускается: у него концы строк Windows"),
                           ("exec /app/main: exec format error", "программа собрана для другого процессора"), ("/bin/sh: ./start.sh: Permission denied", "у файла ./start.sh нет права на выполнение"),
                           ('FATAL:  password authentication failed for user "app"', "база не приняла пароль"),
                           ("Error: Cannot find module '/app/dist/main.js'", "в образе нет файла /app/dist/main.js"), ("getaddrinfo ENOTFOUND mysql", "не нашла MySQL")):
            self.assertTrue(container.why(line, True).startswith(want) and bool(want) == bool(container.why(line, True)), line)

    def test_path_in_another_line(self):
        log = "Error: EROFS: read-only file system, mkdir '/project/node_modules/.vite-temp'\n  errno: -30,\n  code: 'EROFS',\n  syscall: 'mkdir'\n}"
        self.assertIn("пишет в /project/node_modules/.vite-temp,", container.why(log, True))
        self.assertIn("пишет в /project/node_modules/.vite-temp,", container.why(log))

    def test_warning_above_a_crash(self):
        """Предупреждение о переменной было, но упала программа не из-за неё."""
        warning = "REDIS_URL is not set\nstarting\n"
        for crash in ("Traceback (most recent call last):\n  File x\nZeroDivisionError: division by zero", "panic: runtime error: index out of range", "Error: listen EADDRINUSE", "java.lang.IllegalStateException: x"):
            self.assertEqual((container.why(warning + crash, True), container.why(warning + crash)), ("", ""), crash)
        for repeat in ("Error: Command failed with exit code 1", "npm error Lifecycle script `start` failed", "INFO shutting down"):
            self.assertIn("не хватает переменной REDIS_URL", container.why(warning + repeat, True), repeat)
        self.assertIn("TOKEN_KEY", container.why("KeyError: 'TOKEN_KEY'\n\nDuring handling of the above exception, another exception occurred:\n\nRuntimeError: bad settings", True))

    def test_error_that_explains_nothing(self):
        """Программа назвала причину и вышла со своей ошибкой: «неверные настройки»."""
        node = "/app/index.js:5\n  throw new Error('Invalid configuration')\n  ^\n\nError: Invalid configuration\n    at x (/app/index.js:5:9)\n\nNode.js v24.1.0"
        python = "Traceback (most recent call last):\n  File \"/app/main.py\", line 3, in <module>\n    raise RuntimeError('bad settings')\nRuntimeError: bad settings"
        redis = "[ioredis] Unhandled error event: Error: getaddrinfo EAI_AGAIN redis\n    at x\n" * 3 + "MaxRetriesPerRequestError: Reached the max retries per request limit (which is 20)."
        broken = "Error: Server startup failed"
        for log, want in ((f"BOT_TOKEN is not set\nstopping\nRuntimeError: Configuration error", "переменной BOT_TOKEN"), (f"MongooseError: getaddrinfo ENOTFOUND mongo\n{broken}", "не нашла MongoDB"), (f"Missing environment variable: JWT_SECRET\n{node}", "переменной JWT_SECRET"), (f"ERROR config: BOT_TOKEN is not set\n{python}", "переменной BOT_TOKEN"),
                          (f"MongoDB connection error: getaddrinfo ENOTFOUND mongo\n{node}", "не нашла MongoDB"), (redis, "не нашла Redis"), (redis + "\nError: Connection is closed.", "не нашла Redis")):
            self.assertIn(want, container.why(log, True))
        for line in ("SMTP_HOST is not set\n[ioredis] Unhandled error event: Error: connect ECONNREFUSED 127.0.0.1:6379\nMaxRetriesPerRequestError: x", "SENTRY_DSN is not set\nError: Connection is closed."):
            self.assertEqual(container.why(line, True), "", "дело в Redis, а не в этой переменной")
        self.assertIn("переменной REDIS_URL", container.why("REDIS_URL is not set\nError: Connection is closed.", True))
        self.assertEqual(container.why("SENTRY_DSN is not set\nTypeError: Cannot read properties of undefined (reading 'config')", True), "")

    def test_long_line(self):
        started = time.monotonic()
        self.assertEqual(container.why("\n".join(["a" * 100000] * 50), True), "")
        self.assertLess(time.monotonic() - started, 3)

    def test_program_refuses_to_start(self):
        for line in ("BOT_TOKEN is not set. Bot will not start.", "BOT_TOKEN is missing, the app won't work without it"):
            self.assertIn("не хватает переменной BOT_TOKEN", container.why(line, True), line)
        self.assertIn("не хватает переменной API_KEY", container.why("API_KEY is not set. The app will not run without it", True))
        for line in ("SMTP_HOST is not set, emails will not be sent", "CRON_SECRET is not set, scheduled jobs will not run", "REDIS_URL is not configured, background workers will not run"):
            self.assertEqual((container.why(line, True), container.why(line)), ("", ""), line)

    def test_shell_of_debian(self):
        self.assertIn("CRLF", container.why("/usr/bin/env: ‘bash\\r’: No such file or directory", True))
        self.assertIn("нет программы bash", container.why("/usr/bin/env: ‘bash’: No such file or directory", True))

    def test_folder_the_script_writes_to(self):
        self.assertIn("пишет в /etc/nginx/conf.d/default.conf,", container.why("/t/c.sh: line 2: can't create /etc/nginx/conf.d/default.conf: Read-only file system", True))

    def test_unknown(self):
        for line in ("Error: Cannot find module 'express'", "listening on http://redis:3000", "connected to redis", "ERR_MODULE_NOT_FOUND",
                     "GET /API_DOCS not found",
                     "info: can not modify /etc/nginx/conf.d/default.conf (read-only file system?)", "NODE_ENV is production", ""):
            self.assertEqual(container.why(line), "", line)


@unittest.skipUnless(sys.platform == "linux", "нужны bash 4+ и /proc")
class FindPortTest(unittest.TestCase):
    """Приложение слушает не тот порт: рецепт находит его сам и запоминает."""

    def run_sh(self, ports, call, listen="", pages=""):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "shared"))
            if listen:
                with open(os.path.join(tmp, "shared", "listen"), "w") as f:
                    f.write(listen)
            script = ('source "$1"; eval "$2"; APP_DIR=$3 LISTEN_PORT=8080 LOCAL_PORT=\ncompose() { echo cid; }; note() { echo "$1"; }\n'
                      'docker() { echo "42 172.18.0.2 "; }; curl() { local url=${@: -1}; case $url in *:9100/) echo 000 ;; ' + pages + ' *) echo 404 ;; esac; }\n'
                      'python3() { [[ "$2 $3" == "ports 42" ]] && printf "%s\\n" ' + " ".join(f'"{p}"' for p in ports) + '; }\n'
                      'known_port; ' + call + '; echo "port=$LISTEN_PORT local=$LOCAL_PORT"; cat "$APP_DIR/shared/listen" 2>/dev/null || true')
            out = subprocess.run(["bash", "-c", script, "bash", LIB, func("known_port", SHARED) + func("find_port", SHARED), tmp], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            return out.stdout

    def test_switch(self):
        out = self.run_sh(["80 any", "5000 local", "9100 any"], "find_port")
        self.assertIn("приложение слушает порт 80, а не 8080", out)
        self.assertTrue(out.endswith("port=80 local=5000\n8080 80\n"), out)
        self.assertIn("port=3000", self.run_sh(["9100 any", "3000 any"], "find_port"), "порт без HTTP не подходит")

    def test_page_is_better_than_an_error(self):
        ports, pages = ["3999 any", "5000 any", "9090 any"], '*:5000/) echo 200 ;; *:9090/) [[ $* == *http_code* ]] && echo 200 || echo "# HELP go_info" ;;'
        self.assertIn("port=5000", self.run_sh(ports, "find_port", pages=pages))
        self.assertIn("port=3999", self.run_sh(["3999 any", "9090 any"], "find_port", pages=pages), "метрики сайтом не бывают")
        self.assertIn("port=8080", self.run_sh(["3999 any"], "find_port 1 || true"), "сайт ещё может запуститься")

    def test_debugger_is_not_a_site(self):
        self.assertIn("port=3000", self.run_sh(["9229 any", "3000 any"], 'SIDE_PORTS="22 9229"; find_port'))

    def test_nothing_to_switch_to(self):
        for ports, want in ((["5000 local"], "port=8080 local=5000\n"), (["80 any", "8080 any"], "port=8080 local=\n"), ([""], "port=8080 local=\n")):
            self.assertEqual(self.run_sh(ports, "find_port || true"), want, ports)

    def test_remembered(self):
        self.assertIn("port=80 ", self.run_sh([], "true", "8080 80\n"))
        self.assertIn("port=8080 ", self.run_sh([], "true", "3000 80\n"), "в проекте теперь указан другой порт")
        self.assertIn("8080 3001\n", self.run_sh(["3001 any"], "find_port", "8080 80\n"), "приложение переехало ещё раз")


@unittest.skipUnless(sys.platform == "linux", "нужны bash 4+ и flock")
class PortTest(unittest.TestCase):
    def test_neighbours_at_the_same_second(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = ('source "$1"; eval "$2"; APPS_ROOT=$3 PORTS_LOCK=$3/lock; ss() { sleep 0.1; }\n'
                      'for i in 1 2 3 4 5; do (APP_DIR=$3/app$i; mkdir -p "$APP_DIR/shared"; allocate_port; echo "$APP_PORT") & done; wait')
            out = subprocess.run(["bash", "-c", script, "bash", LIB, func("allocate_port"), tmp], capture_output=True, text=True, timeout=30)
            self.assertEqual(sorted(out.stdout.split()), ["3100", "3101", "3102", "3103", "3104"], out.stderr)


@unittest.skipUnless(sys.platform == "linux", "нужны bash 4+ и /proc")
class WaitHealthyTest(unittest.TestCase):
    def wait(self, curl, wait=3, found="return 1"):
        """Ожидание ответа: curl — что делает проверка, found — что находит find_port. sleep не ждёт."""
        script = ('source "$1"; eval "$2"; APP_KIND=web APP_STACK=docker APP_PORT=3100 RELEASE=$3/x APP_DIR=$3 HEALTH_WAIT=' + str(wait) + '\nmkdir -p "$3/shared"; '
                  'sleep() { :; }; crashing() { return 1; }; compose() { echo "compose $*" >&2; }; write_compose() { echo переписан; }\n'
                  'find_port() { ' + found + '; }; curl() { ' + curl + '; }\nbegan=$SECONDS; wait_healthy && echo ответило || echo нет; ((SECONDS - began <= 4)) && echo вовремя')
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run(["bash", "-c", script, "bash", LIB, func("wait_healthy"), tmp], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.split()

    def test_slow_answers_do_not_stretch_it(self):
        self.assertEqual(self.wait("command sleep 1; echo 000"), ["нет", "вовремя"])
        self.assertEqual(self.wait("echo 200"), ["ответило", "вовремя"])

    def test_moves_to_real_port(self):
        self.assertEqual(self.wait("[[ -e $APP_DIR/moved ]] && echo 200 || echo 000", found="[[ ! -e $APP_DIR/moved ]] && touch $APP_DIR/moved"),
                         ["переписан", "ответило", "вовремя"])


class DockerCacheTest(unittest.TestCase):
    def prune(self, disk, old=False):
        script = ('source "$1"; eval "$2"; df() { printf "Filesystem 1M-blocks\\n/dev/sda1 %s 1 1 1%% /\\n" ' + str(disk) + '; }\n'
                  'docker() { [[ $* != *max-used* || -z "' + ("1" if old else "") + '" ]] || return 125; echo "$*" >>"$3"; }\n'
                  'docker_cache; cat "$3"')
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run(["bash", "-c", script.replace('"$3"', f'"{tmp}/calls"'), "bash", LIB, func("docker_cache")], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.splitlines()

    def test_limit(self):
        self.assertEqual(self.prune(78000), ["builder prune -f --filter until=168h", "builder prune -af --max-used-space 7800MB"])
        self.assertIn("--max-used-space 2048MB", self.prune(14000)[1])
        self.assertIn("--max-used-space 10240MB", self.prune(500000)[1])
        self.assertIn("--keep-storage 7800MB", self.prune(78000, old=True)[1])


class GitHistoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.src, self.release = os.path.join(self.tmp, "src"), os.path.join(self.tmp, "release")
        os.makedirs(self.release)
        self.git("init", "-q", self.src)
        for text in ("one", "two"):
            with open(os.path.join(self.src, "a.txt"), "w") as f:
                f.write(text)
            self.git("-C", self.src, "add", "-A")
            self.git("-C", self.src, "-c", "user.name=t", "-c", "user.email=t@example.ru", "commit", "-qm", text)
        self.git("-C", self.src, "remote", "add", "origin", "https://user:secret@example.ru/x.git")
        self.sha = self.git("-C", self.src, "rev-parse", "HEAD").strip()
        with open(os.path.join(self.release, "a.txt"), "w") as f:
            f.write("two")

    def git(self, *args):
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout

    def build(self, dockerfile):
        with open(os.path.join(self.release, "Dockerfile"), "w") as f:
            f.write(dockerfile)
        script = ('source "$1"; eval "$2"; RELEASE=$3 DOCKER_FILE=Dockerfile BUILD_USER=$(id -un) AIRLOK_GIT_DIR=$4/.git AIRLOK_GIT_SHA=$5\n'
                  'release_path() { echo "$RELEASE/$1"; }; chown() { :; }; git_history Dockerfile')
        out = subprocess.run(["bash", "-c", script, "bash", LIB, func("git_history"), self.release, self.src, self.sha], capture_output=True, text=True)
        self.assertEqual((out.returncode, out.stdout), (0, ""), out.stderr)
        return os.path.isdir(os.path.join(self.release, ".git"))

    def test_only_when_asked(self):
        for text in ("FROM x\nCOPY . .\n", "FROM x\nCOPY .gitignore .\nRUN git clone https://example.ru/x.git\n"):
            self.assertFalse(self.build(text), text)

    def test_one_commit(self):
        self.assertTrue(self.build("FROM x\nCOPY .git .git\nRUN git describe --always\n"))
        self.assertEqual(self.git("-C", self.release, "log", "--format=%s").split(), ["two"], "истории нет")
        self.assertEqual(self.git("-C", self.release, "status", "--porcelain").split(), ["??", "Dockerfile"], "код совпадает с коммитом")
        with open(os.path.join(self.release, ".git", "config")) as f:
            self.assertNotIn("secret", f.read())


class ComposePortTest(unittest.TestCase):
    def test_number_in_healthcheck(self):
        self.assertEqual(dockerfile.compose_port({"healthcheck": {"test": ["CMD", "curl", "-m", 5, "http://localhost:3000/"]}}), 3000)


if __name__ == "__main__":
    unittest.main()
