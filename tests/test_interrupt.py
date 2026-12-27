"""Остановка службы агента посреди работы: публикация не оставляет сайт лежать, контейнер сборки и
недособранный релиз не переживают её, а у каждой команды есть итог."""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

try:
    import test_agent
except ImportError:
    from tests import test_agent

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
LIB = os.path.join(RECIPES, "lib.sh")


def read(name):
    with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
        return f.read()


DEPLOY = read("app-deploy.sh")
LIB_SRC = read("lib.sh")
AGENT = read("agent.sh")
REMOVE = read("app-remove.sh")
DATA = read("app-data.sh")
PAYLOAD_PY = re.search(r"PAYLOAD_PY='\n(.*?)\n'\n", AGENT, re.S).group(1)
CID = "0192e000-0000-7000-8000-000000000001"
CID2 = "0192e000-0000-7000-8000-000000000002"


def func(src, name):
    return (re.search(r"^%s\(\) \{ .*\}$" % name, src, re.M)
            or re.search(r"^%s\(\) [{(]\n.*?^[})]$" % name, src, re.S | re.M)).group(0) + "\n"


def const(src, name):
    return re.search(r"^%s=.*$" % name, src, re.M).group(0) + "\n"


def server_shell():
    return subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4))"], capture_output=True).returncode == 0


class Fakes:
    """Каталог с подделками команд: имя → текст скрипта."""

    def __init__(self, t, scripts):
        self.bin = os.path.join(t, "bin")
        os.makedirs(self.bin, exist_ok=True)
        for name, text in scripts.items():
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write("#!/bin/sh\n" + text)
            os.chmod(path, 0o755)

    def env(self, t, **extra):
        return {**os.environ, "PATH": self.bin + ":" + os.environ["PATH"], "T": t, **extra}


def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return f.read().splitlines()


def wait_file(path, seconds=10):
    deadline = time.monotonic() + seconds
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise AssertionError("не дождались " + path)
        time.sleep(0.05)


class BuildStopTest(unittest.TestCase):
    """Сборку остановили: контейнер убирается сразу, а не через минуты, и релиз без сборки не остаётся."""

    # docker run не выходит на TERM, пока жив контейнер (там sh с PID 1 сигнал не замечает); docker rm -f
    # убирает контейнер, и тогда выходит и клиент.
    DOCKER = """
echo "$*" >>"$T/docker"
case $1 in
run)
	trap '' TERM
	echo $$ >"$T/client"
	: >"$T/started"
	i=0
	while [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
	;;
rm) [ -f "$T/client" ] && kill -9 "$(cat "$T/client")" 2>/dev/null; rm -f "$T/client" ;;
esac
exit 0
"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name
        self.fakes = Fakes(self.t, {"docker": self.DOCKER})
        self.release = os.path.join(self.t, "app", "releases", "r1")
        os.makedirs(self.release)
        open(self.release + ".building", "w").close()

    def start(self, phase):
        funcs = "".join(func(DEPLOY, n) for n in ("build_container", "build_wait", "stall_watch", "memory_stall", "drop_build", "on_term"))
        script = f"""
source "$1"
((BASH_VERSINFO[0] >= 4)) || set +u
{funcs}
JOBS_DIR=$T/jobs AIRLOK_DETACHED=1 PUBLISH_UNIT=airlok-publish-shop APP_NAME=shop APP_DIR=$T/app RELEASE=$T/app/releases/r1
INTERRUPTED=0 NODE_HEAP=0 BUILD_CGROUP=$T PRESSURE=/dev/null STALL_STEP=1 BUILD_ENV=() BUILD_PARENT=() BUILD_CACHE="" BUILD_MEM=1024 BUILD_MEM_SWAP=2048 BUILD_UID=1 BUILD_GID=1 BUILD_IMAGE=node
mkdir -p "$JOBS_DIR"
job_phase "$PUBLISH_UNIT" {phase}
trap 'rc=$?; ((rc == 0)) || drop_build; echo "exit $rc INTERRUPTED=$INTERRUPTED" >"$T/exit"' EXIT
trap on_term TERM INT HUP
build_container "npm ci" "$T/log"
"""
        return subprocess.Popen(["bash", "-c", script, "bash", LIB], env=self.fakes.env(self.t),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_term_stops_build_at_once(self):
        proc = self.start("build")
        wait_file(os.path.join(self.t, "started"))
        started = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=10)
        self.assertLess(time.monotonic() - started, 5, "сборка не ждёт, пока контейнер доработает")
        self.assertEqual(proc.returncode, 143)
        calls = lines(os.path.join(self.t, "docker"))
        self.assertEqual(calls[0], "rm -f airlok-build-shop", "контейнер прошлой оборванной сборки — до новой")
        self.assertTrue(calls[1].startswith("run --rm --name airlok-build-shop"))
        self.assertEqual(calls[2:], ["rm -f airlok-build-shop"], "контейнер сборки убран")
        self.assertFalse(os.path.exists(self.release), "недособранный релиз убран")
        self.assertFalse(os.path.exists(self.release + ".building"))
        self.assertEqual(lines(os.path.join(self.t, "exit")), ["exit 143 INTERRUPTED=1"])


class SwitchStopTest(unittest.TestCase):
    """Сигнал остановки посреди смены версии не обрывает её: служба публикации доводит её до конца."""

    def run_phase(self, phase):
        with tempfile.TemporaryDirectory() as t:
            script = f"""
source "$1"
{func(DEPLOY, "on_term")}
JOBS_DIR=$T/jobs AIRLOK_DETACHED=1 PUBLISH_UNIT=airlok-publish-shop INTERRUPTED=0
mkdir -p "$JOBS_DIR"
job_phase "$PUBLISH_UNIT" {phase}
trap on_term TERM
: >"$T/ready"
/bin/sleep 1.5
echo "контейнер сменён, CUT=$CUT"
"""
            proc = subprocess.Popen(["bash", "-c", script, "bash", LIB], env={**os.environ, "T": t},
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            wait_file(os.path.join(t, "ready"))
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=10)
            return proc.returncode, out

    def test_finish_phase_completes(self):
        rc, out = self.run_phase("finish")
        self.assertEqual(rc, 0)
        self.assertIn("доводим её до конца", out)
        self.assertIn("контейнер сменён, CUT=1", out, "сигнал получил и docker compose: остановка контейнера могла оборваться")

    def test_build_phase_stops(self):
        rc, out = self.run_phase("build")
        self.assertEqual(rc, 143)
        self.assertNotIn("контейнер сменён", out)


@unittest.skipUnless(sys.platform == "linux" and os.getuid() == 0, "нужны bash 4+, GNU coreutils и root, как на сервере")
class SwitchBackTest(unittest.TestCase):
    """Новая версия обычного приложения не запустилась: прежняя возвращается, а человеку говорят правду. Контейнер — файл app: версия и как он работает."""

    SCRIPT = r"""
source "$T/deploy.sh"
APPS_ROOT=$T/apps APP_DIR=$T/apps/shop APP_NAME=shop APP_DOMAIN="" APP_STACK=node APP_KIND=web APP_PORT=3100 DB_ENABLED=0 DATA_ENABLED=0 RELEASE_CMD="" REUSED=0
FILE_PORT=0 FILE_DATA=0 FILE_SERVICE="" OWN_PORT=0 DATA_PATHS="" UPLOADS_ENABLED=0 RUN_SETTINGS={} LISTEN_PORT=3100
# Перенос файлов в постоянную папку — в test_run_data.py.
docker() { :; }; run_known() { :; }; data_plan() { DATA_FROM="" DATA_SEED="" DATA_KEPT=() DATA_GONE=() DATA_LOST=() DATA_SPARE=0 DATA_HOME=0; }; data_known() { :; }
PUBLISH_UNIT=u STARTED=0 INTERRUPTED=0 HEALTH_WAIT=4 BACK_WAIT=4 UNFINISHED_DIR=$T/unfinished
RELEASE=$APP_DIR/releases/${NEW:-new} RELEASE_ID=${NEW:-new}
private_log() { :; }; listen_port() { :; }; recover_later() { echo recover >>"$T/calls"; }; clean_releases() { :; }; unknown_host() { :; }; app_tail() { echo "в логе"; }; app_reason() { :; }
notify() { echo "телеграм: $*"; }; report_deploy() { echo "итог: $5 | $7"; }; job_outcome() { :; }; sleep() { :; }; job_phase() { :; }; hub_hint() { :; }; drop_build() { :; }; own_back() { :; }
write_compose() { printf 'image: new\n    ports:\n%s:/app\n' "$RELEASE" >"$APP_DIR/compose.yml"; }
crashing() { [[ $(cat "$T/app") == *crash ]]; }
curl() { case $(cat "$T/app") in *ok) printf 200 ;; *) printf 000 ;; esac; }
# Как поведёт себя версия, — в файле с её именем; busy N — порт занят ещё N раз.
compose() {
	echo "$*" >>"$T/calls"
	local image left; image=$(awk '/image/ {print $2}' "$APP_DIR/compose.yml")
	case "$*" in
	"ps -q --status running app") [[ ! $(cat "$T/app") =~ (ok|crash|slow)$ ]] || echo id ;;
	*"--wait db"*) [[ ! -e $T/nodb ]] ;;
	*" db") grep -q '^  db:' "$APP_DIR/compose.yml" ;;
	*" app") left=$(cat "$T/busy"); if ((left)); then echo $((left - 1)) >"$T/busy"; echo "$image down" >"$T/app"; return 1; fi; echo "$image $(cat "$T/$image")" >"$T/app" ;;
	esac
}
eval "$STUBS"
trap 'deploy_finished $?' EXIT
deploy
"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name
        for folder in ("apps/shop/shared", "apps/shop/releases/old", "apps/shop/releases/new", "unfinished"):
            os.makedirs(os.path.join(self.t, folder))
        self.write("deploy.sh", DEPLOY.replace('$(dirname "$0")', os.path.abspath(RECIPES)).removesuffix('main "$@"\n'))
        self.write("apps/shop/compose.yml", "image: old\n    ports:\n")
        self.write("apps/shop/shared/port", "3100\n")
        for name, text in (("app", "old ok"), ("old", "ok"), ("new", "crash"), ("busy", "0"), ("calls", "")):
            self.write(name, text)
        os.symlink(os.path.join(self.t, "apps/shop/releases/old"), os.path.join(self.t, "apps/shop/current"))

    def write(self, name, text):
        with open(os.path.join(self.t, name), "w", encoding="utf-8") as f:
            f.write(text)

    def read(self, name):
        with open(os.path.join(self.t, name), encoding="utf-8") as f:
            return f.read().strip()

    def deploy(self, code=1, journal=False, **env):
        out = subprocess.run(["bash", "-c", self.SCRIPT], env={**os.environ, "T": self.t, "STUBS": "", **env}, capture_output=True, text=True, timeout=60)
        text = out.stdout + out.stderr
        self.assertEqual(out.returncode, code, text)
        self.assertEqual(os.path.exists(os.path.join(self.t, "unfinished/shop")), journal, text)
        return text

    def test_success(self):
        self.write("new", "ok")
        self.assertIn("итог: success", self.deploy(0))
        self.assertEqual((self.read("app"), self.read("calls").count("recover")), ("new ok", 1))

    def test_journal_is_closed_last(self):
        """Оборвут сразу после удачи — задачи по расписанию, остановленные ради переноса файлов, включить больше некому."""
        self.write("new", "ok")
        out = self.deploy(0, STUBS='CRON_OFF=1; start_cron_timers() { [[ ! -e $T/unfinished/shop ]] || echo "задачи включены, журнал открыт"; }')
        self.assertIn("задачи включены, журнал открыт", out)
        self.assertIn("не запустились", self.deploy(0, STUBS="CRON_OFF=1; start_cron_timers() { return 143; }"), "версия работает, и публикация удалась")

    def test_stopped_when_the_version_works(self):
        """TERM получает вся служба разом: команда, оборванная после смены версии, не должна назвать удачную публикацию неудачной."""
        self.write("new", "ok")
        for step in ("data_known", "unknown_host", "clean_releases"):
            with self.subTest(step):
                self.assertIn("итог: success", self.deploy(0, STUBS=step + "() { command sleep 0.2 & kill -TERM $! $$; wait $!; }; APP_DOMAIN=example.ru"))
        self.assertIn("итог: success", self.deploy(0, STUBS="clean_releases() { return 1; }"))

    def test_failed_when_the_version_works(self):
        self.write("new", "ok")
        out = self.deploy(STUBS="unknown_host() { exit 1; }")
        self.assertIn("Приложение уже работает на новой версии", out)
        self.assertNotIn("остался на прежней", out)

    def test_back_and_answers(self):
        for busy in ("0", "1"):
            with self.subTest(busy=busy):
                self.write("busy", busy)
                out = self.deploy()
                self.assertIn("вернули предыдущую (old)", out)
                self.assertIn("итог: rolled_back", out)
                self.assertEqual((self.read("app"), self.read("apps/shop/compose.yml").split()[1]), ("old ok", "old"))

    def test_command_before_start_failed(self):
        """Команда поработала с новой постоянной папкой и упала. Прежняя версия папку не знает: оставленное в ней не должно сойти за данные."""
        folder = os.path.join(self.t, "apps/shop/shared/data")
        os.makedirs(folder)
        stubs = """RELEASE_CMD=migrate
data_plan() { DATA_ENABLED=1 DATA_FROM="" DATA_SEED="" DATA_KEPT=() DATA_GONE=() DATA_LOST=() DATA_SPARE=0 DATA_HOME=0; }
docker() { [[ "$1 $2" != "ps -q" ]] || echo c0ffee; }
python3() { [[ $1 == */cron.py ]] || { command python3 "$@"; return; }; command sleep 0.05; echo начато >"$APP_DIR/shared/data/db"; return 1; }"""
        self.assertIn("команда перед запуском (run.release) не прошла", self.deploy(STUBS=stubs))
        self.assertEqual((self.read("app"), os.listdir(folder)), ("old ok", []))
        self.assertFalse(os.path.exists(folder + ".from"))
        (attempt,) = os.listdir(folder + ".undone")
        self.assertEqual(self.read(f"apps/shop/shared/data.undone/{attempt}/db"), "начато")

    def test_command_before_start_failed_and_nothing_works(self):
        """Контейнер прежней версии убрали руками ещё до публикации: сказать «работает прежняя» мало, её надо запустить."""
        self.write("app", "нет")
        out = self.deploy(STUBS='RELEASE_CMD=migrate; python3() { [[ $1 == */cron.py ]] && return 1; command python3 "$@"; }')
        self.assertIn("новая версия не запущена, вернули предыдущую (old)", out)
        self.assertEqual(self.read("app"), "old ok")

    def test_last_publication_was_not_undone(self):
        """Прошлую публикацию оборвали, а служба возврата ещё не успела: в compose.yml — её настройки, а не прежней версии."""
        self.write("apps/shop/compose.yml", "image: cut\n    ports:\n")
        self.write("apps/shop/shared/compose.prev.yml", "image: old\n    ports:\n")
        self.write("unfinished/shop", f"phase=publish\nprev={os.path.realpath(self.t)}/apps/shop/releases/old\n")
        self.assertIn("вернули предыдущую (old)", self.deploy(journal=True))
        self.assertEqual((self.read("app"), self.read("apps/shop/compose.yml").split()[1]), ("old ok", "old"))

    def test_running_app_before_the_first_success(self):
        """Прошлую публикацию удачной не признали, но приложение работает. Новая не запустилась — остаётся прежнее, со своими настройками."""
        os.remove(os.path.join(self.t, "apps/shop/current"))
        self.write("busy", "1")
        docker = 'docker() { echo "docker $*" >>"$T/calls"; case $* in "ps -q"* | *"if not .State.Error"*) echo c0ffee ;; esac; }'
        self.assertIn("приложение не запустилось", self.deploy(STUBS=docker))
        self.assertEqual(self.read("apps/shop/compose.yml").split()[1], "old")
        self.assertIn("docker start c0ffee", self.read("calls"))

    def test_old_version_does_not_start(self):
        """Порт занят и для прежней: журнал остаётся, и служба пробует раз в минуту."""
        self.write("busy", "2")
        out = self.deploy(journal=True)
        self.assertIn("а предыдущая (old) тоже не запустилась. Сервер будет пробовать", out)
        self.assertIn("итог: failed", out)
        self.assertNotIn("Сайт", out)
        self.assertEqual(self.read("unfinished/shop"), "phase=start")

    def test_signal_during_the_change(self):
        """Сигнал получил и docker compose: его остатки мешают первому запуску прежней версии, но не второму."""
        self.write("busy", "2")
        self.assertIn("итог: rolled_back", self.deploy(STUBS="CUT=1"))
        self.assertEqual(self.read("app"), "old ok")

    def test_static_conf_the_old_agent_did_not_keep(self):
        """Обрыв при прежнем агенте: static.conf остался от оборванной версии, а копии прежнего нет."""
        self.write("apps/shop/shared/compose.prev.yml", "image: old\n    ports:\n/apps/shop/releases/old:/app\n")
        self.write("apps/shop/compose.yml", "image: cut\n    ports:\n/apps/shop/releases/older:/app\n")
        self.write("apps/shop/shared/static.conf", "от оборванной")
        own = 'APP_STACK=static BUILD_OUTPUT=site; load_manifest() { BUILD_OUTPUT=public; }; static_conf() { echo "$(basename "$RELEASE") $BUILD_OUTPUT" >"${1:-$APP_DIR/shared/static.conf}"; }'
        self.deploy(STUBS=own)
        self.assertEqual(self.read("apps/shop/shared/static.conf"), "old public", "папка сайта — из настроек прежней версии")

    def test_site_that_failed_to_become_a_worker(self):
        """Порт прежней версии берём у неё: у новой, фоновой, его нет."""
        out = self.deploy(STUBS="APP_KIND=worker; unset APP_PORT")
        self.assertNotIn("unbound", out)
        self.assertIn("итог: rolled_back", out)

    def test_dashboard_hears_that_the_old_version_is_down(self):
        """Итог команды агент берёт из последней строки с «Ошибка:»."""
        self.write("nodb", "")
        self.write("busy", "1")
        self.write("app", "old down")
        self.write("app-backup.sh", "#!/bin/sh\n")
        os.chmod(os.path.join(self.t, "app-backup.sh"), 0o755)
        out = self.deploy(journal=True, STUBS="DB_ENABLED=1 RECIPES_DIR=$T")
        said = [line for line in out.splitlines() if "Ошибка:" in line][-1]
        self.assertIn("база не запустилась", said)
        self.assertIn("сервер будет пробовать запустить её раз в минуту", said)

    def test_docker_hub_is_named(self):
        self.write("busy", "1")
        self.assertIn("Виноват Docker Hub", self.deploy(STUBS='hub_hint() { cat "$1" >/dev/null; echo ". Виноват Docker Hub"; }'))

    def test_old_version_does_not_answer(self):
        self.write("old", "crash")
        out = self.deploy()
        self.assertIn("а предыдущая (old) после возврата не отвечает", out)
        self.assertIn("итог: failed", out)

    def test_same_version_again(self):
        for busy, said, journal in (("1", "приложение не запустилось, вернули прежние настройки запуска.", False), ("2", "и прежние настройки не помогли: версия old тоже не запустилась", True)):
            with self.subTest(busy):
                self.write("busy", busy)
                out = self.deploy(NEW="old", journal=journal)
                self.assertIn(said, out)
                self.assertIn("итог: failed", out)

    def test_database_does_not_start(self):
        """До приложения дело не дошло: прежний контейнер работает, и пересоздавать его с новыми переменными незачем."""
        self.write("nodb", "")
        self.write("app-backup.sh", "#!/bin/sh\n")
        os.chmod(os.path.join(self.t, "app-backup.sh"), 0o755)
        for old, starts in (("image: old\n    ports:\n  db:\n", 1), ("image: old\n    ports:\n", 0)):
            with self.subTest("база была и раньше" if starts else "базу включили впервые"):
                self.write("calls", "")
                self.write("apps/shop/compose.yml", old)
                out = self.deploy(STUBS="DB_ENABLED=1 RECIPES_DIR=$T")
                self.assertIn("база не запустилась", out)
                self.assertNotIn("Прежняя версия не запустилась", out)
                self.assertEqual(self.read("calls").count("--no-deps db"), starts)
                self.assertNotIn("--no-deps app", self.read("calls"))
                self.assertEqual((self.read("app"), self.read("apps/shop/compose.yml")), ("old ok", old.strip()))

    def test_down_before_the_publication(self):
        """Приложение не поднималось и раньше: неудачная публикация не отнимает у службы её работу."""
        self.write("unfinished/shop", "phase=start\n")
        self.deploy(journal=True)
        self.write("new", "ok")
        self.deploy(0)

    def test_settings_of_a_cut_publication_are_not_saved(self):
        """Прошлую публикацию оборвали при прежнем агенте, без журнала: compose.yml ещё от неё, а отложены нужные."""
        self.write("apps/shop/shared/compose.prev.yml", "image: old\n    ports:\n/apps/shop/releases/old:/app\n")
        self.write("apps/shop/compose.yml", "image: cut\n    ports:\n/apps/shop/releases/older:/app\n")
        self.deploy()
        self.assertEqual((self.read("app"), self.read("apps/shop/compose.yml").split()[1]), ("old ok", "old"))

    def test_database_was_being_stopped(self):
        """Публикацию остановили, пока Docker пересоздавал базу: одного запуска мало, и без неё возврат не закончен."""
        self.write("nodb", "")
        self.write("app-backup.sh", "#!/bin/sh\n")
        os.chmod(os.path.join(self.t, "app-backup.sh"), 0o755)
        self.write("apps/shop/compose.yml", "image: old\n    ports:\n  db:\n")
        stubs = 'DB_ENABLED=1 RECIPES_DIR=$T CUT=1; start_again() { echo "снова: $*" >>"$T/calls"; CUT=0; %s; }; app_back() { echo "CUT=$CUT" >>"$T/calls"; }; SWAPPED=1'
        self.deploy(STUBS=stubs % "true")
        self.assertIn("снова: compose up -d --no-deps db\nCUT=1", self.read("calls"))
        self.assertNotIn("recover", self.read("calls").split("снова")[1])
        self.assertIn("сервер будет пробовать", self.deploy(journal=True, STUBS=stubs % "return 1"))
        self.assertEqual(self.read("unfinished/shop"), "phase=start")

    def test_pause_that_could_not_be_lifted(self):
        self.write("unfinished/shop", "phase=paused\ncontainers=abc\n")
        out = self.deploy(journal=True, STUBS="docker() { echo true; }")
        self.assertIn("осталось на паузе после копии", out)
        self.assertEqual((self.read("app"), self.read("unfinished/shop").split()[0]), ("old ok", "phase=paused"))


class DiagnoseTest(unittest.TestCase):
    def test_copy_is_named_when_the_base_does_not_start(self):
        """Прежняя база не открыла файлы, а вернуть данные служба не смогла: дальше решает человек, и ему нужна команда."""
        with open(os.path.join(RECIPES, "healthcheck.sh"), encoding="utf-8") as f:
            func = re.search(r"^diagnose\(\) \{\n.*?^\}$", f.read(), re.S | re.M).group(0)
        with tempfile.TemporaryDirectory() as tmp:
            for journal, named in (("", True), ("phase=start\n", False)):
                with self.subTest(journal=journal):
                    os.makedirs(os.path.join(tmp, "unfinished"), exist_ok=True)
                    if journal:
                        with open(os.path.join(tmp, "unfinished/shop"), "w", encoding="utf-8") as f:
                            f.write(journal)
                    out = subprocess.run(["bash", "-c", func + """
APPS_ROOT=$T/apps UNFINISHED_DIR=$T/unfinished; has_parts() { :; }; parts_down() { echo "служба db: падает"; }; parts_kept() { echo before-deploy/1; }
diagnose shop"""], env={**os.environ, "T": tmp}, capture_output=True, text=True, timeout=20)
                    self.assertIn("служба db: падает", out.stdout, out.stderr)
                    self.assertEqual("sudo airlokctl backup restore shop before-deploy/1" in out.stdout, named)


@unittest.skipUnless(server_shell(), "нужен bash 4+, как на сервере")
class StartAgainTest(unittest.TestCase):
    """Обрыв застал Docker посреди остановки контейнера: до её конца он числится работающим, и запуск его пропускает."""

    # dying — на каком вопросе о контейнере он остановится; gone — его пересоздали; silent — Docker не отвечает; refused — новый контейнер не занял порт.
    DOCKER = """
echo "$*" >>"$T/docker"
case $* in
"ps -aq "*) [ ! -e "$T/refused" ] || echo new ;;
*State.Error*) echo new ;;
"rm -f new") rm "$T/refused" ;;
"ps "*) printf 'old\\tshop-app-1\\t%s\\n' "$T/apps/shop" ;;
*StopTimeout*) echo "${STOP:-<nil>}" ;;
info) [ ! -e "$T/silent" ] ;;
"inspect "*)
	[ -e "$T/gone" ] && exit 1
	n=$(cat "$T/dying"); echo $((n - 1)) >"$T/dying"
	[ "$n" = 1 ] && echo false >"$T/works"
	echo "old $(cat "$T/works")"
	;;
esac
"""

    def start(self, dying=0, cut=1, up="", ends="работает: true, код 0, CUT=0", stop=""):
        with tempfile.TemporaryDirectory() as t:
            fakes = Fakes(t, {"docker": self.DOCKER})
            for name, text in (("dying", str(dying)), ("works", "true")):
                with open(os.path.join(t, name), "w", encoding="utf-8") as f:
                    f.write(text)
            script = """
source "$1"
APP_DIR=$T/apps/shop CUT=$2 SECONDS=0
sleep() { SECONDS=$((SECONDS + 1)); }
tries=0
up() { echo "запуск"; tries=$((tries + 1)); eval "$1"; echo true >"$T/works"; }
start_again up "$3" && code=0 || code=$?
echo "работает: $(cat "$T/works"), код $code, CUT=$CUT"
echo "$SECONDS"
"""
            out = subprocess.run(["bash", "-c", script, "bash", LIB, str(cut), up], env={**fakes.env(t), "STOP": stop}, capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            *said, waited = out.stdout.splitlines()
            self.assertEqual(said[-1], ends)
            return said.count("запуск"), int(waited), lines(os.path.join(t, "docker"))

    def test_stops_after_the_start(self):
        for dying in (2, 3, 9):
            with self.subTest(dying=dying):
                self.assertEqual(self.start(dying)[0], 2)

    def test_keeps_working(self):
        starts, waited, _ = self.start()
        self.assertEqual(starts, 1)
        self.assertGreaterEqual(waited, 13, "срок остановки у Docker — 10 секунд")
        self.assertGreaterEqual(self.start(stop="30")[1], 33, "а если автор задал свой, ждём его")

    def test_was_stopped_or_recreated(self):
        for case in ({"dying": 1}, {"up": ': >"$T/gone"'}):
            with self.subTest(case):
                starts, waited, _ = self.start(**case)
                self.assertEqual(starts, 1)
                self.assertLess(waited, 3, "ждать некого")

    def test_nothing_was_cut(self):
        self.assertEqual(self.start(dying=1, cut=0), (1, 0, []))

    def test_first_start_is_refused(self):
        """Сайт ждал базу, а она в этот миг погасла: сдаться здесь — значит счесть целую базу сломанной и вернуть данные из копии."""
        self.assertEqual(self.start(dying=3, up="((tries > 1)) || return 1")[0], 2)

    def test_leftovers_are_in_the_way(self):
        """Прежний контейнер уже не тот, а запуску помешали остатки оборванного docker compose."""
        self.assertEqual(self.start(up=': >"$T/gone"; ((tries > 1)) || return 1')[0], 2)

    def test_port_was_taken(self):
        """Контейнер, который не смог занять порт, Docker со второй попытки запустил бы без сети: он «работает», а сайт не отвечает."""
        up = '[[ ! -e $T/refused ]] || { echo "без сети"; return 1; }; ((tries > 1)) || { : >"$T/refused"; return 1; }'
        for case in ({"dying": 3}, {"up": ': >"$T/gone"; '}):
            with self.subTest(case):
                self.assertEqual(self.start(dying=case.get("dying", 0), up=case.get("up", "") + up)[0], 2)

    def test_ready_container_is_not_removed(self):
        """После копии поднимаем эти самые контейнеры: удалённый пропал бы насовсем, а отказавший Docker во второй раз запустил бы без сети."""
        script = """source "$1"; APP_DIR=/srv/apps/shop; drop_unstarted() { echo "убрали $1"; }
docker() { if [[ $1 == inspect ]]; then printf 'old\\n\\n'; else echo "$*"; fi; }; start_clean start_stopped old refused; start_clean echo up"""
        out = subprocess.run(["bash", "-c", script, "bash", LIB], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.stdout, "start old\nубрали shop\nup\n", out.stderr)

    def test_volume_declared_by_the_image(self):
        """Имя такого тома знает только контейнер. Удалить отказавший до того, как есть новый, — открыть сайт без данных."""
        docker = """echo "$*" >>"$T/calls"
case $* in "ps "*) printf 'c1\nc2\nc3\nc4\n' ;; "inspect "*) printf 'c1 app\nc2 app\nc3 \nc4 db\n' ;; esac
"""
        script = """source "$1"; APP_DIR=$T/apps/shop
has_parts() { [[ $1 == shop && $KIND == parts ]]; }
compose() { echo "compose $*" >>"$T/calls"; [[ $KIND != broken ]]; }
start_clean echo "запуск"
"""
        replace = "compose up --no-start --force-recreate --no-deps app db"
        for kind, want in (("plain", (0, "запуск", ["rm -f c3", replace])), ("broken", (1, "", ["rm -f c3", replace])), ("parts", (0, "запуск", ["rm -f c1 c2 c3 c4"]))):
            with self.subTest(kind), tempfile.TemporaryDirectory() as t:
                out = subprocess.run(["bash", "-c", script, "bash", LIB], env={**Fakes(t, {"docker": docker}).env(t), "KIND": kind}, capture_output=True, text=True, timeout=30)
                calls = [line for line in lines(os.path.join(t, "calls")) if not line.startswith(("ps ", "inspect "))]
                self.assertEqual((out.returncode, out.stdout.strip(), calls), want, out.stderr)

    def test_does_not_start_at_all(self):
        starts, waited, _ = self.start(up="return 1", ends="работает: true, код 1, CUT=1")
        self.assertEqual(starts, 2)
        self.assertGreaterEqual(waited, 13)

    def test_long_refusal_is_not_repeated(self):
        """docker compose четверть часа ждал базу, которая не поднимается: ждать ещё столько же незачем."""
        self.assertEqual(self.start(up="SECONDS=$((SECONDS + 900)); return 1", ends="работает: true, код 1, CUT=1")[0], 1)

    def test_docker_is_restarted_meanwhile(self):
        """Молчание Docker — не «контейнеры пересозданы»: сказав «готово», служба возврата бросила бы приложение лежать."""
        self.start(up=': >"$T/gone"; : >"$T/silent"', ends="работает: true, код 1, CUT=1")

    def test_success_in_the_exit_trap(self):
        """Голый return в ловушке выхода отдаёт код, с которым рецепт завершался, и удачный возврат выглядел бы неудачным."""
        for phase, back in (("paused", "unpause_app"), ("paused", "settle"), ("unpacking", "settle")):
            with self.subTest(phase=phase, back=back), tempfile.TemporaryDirectory() as t:
                script = f"""
source "$1"
{func(DATA, "settle_rest")}{func(DATA, "settle")}
NAME=shop APP_DIR=$T/app STAGE=$T/stage UNFINISHED_DIR=$T; echo phase={phase} >"$T/shop"
docker() {{ :; }}; clean_work() {{ :; }}; app_rm() {{ :; }}; sync() {{ :; }}
trap '{back} && echo вернули' EXIT
exit 3
"""
                out = subprocess.run(["bash", "-c", script, "bash", LIB], env={**os.environ, "T": t}, capture_output=True, text=True, timeout=30)
                self.assertEqual((out.returncode, out.stdout.strip(), os.path.exists(os.path.join(t, "shop"))), (3, "вернули", False), out.stderr)

    def test_who_was_cut(self):
        """Служба возврата знает, что работу оборвали, и обычное приложение запускает с этой проверкой."""
        script = f"""
source "$1"
{func(DATA, "recover")}{func(DATA, "start_app")}
NAME=shop APP_DIR=$T UNFINISHED_DIR=$T; : >"$T/shop"
app_lock() {{ :; }}; has_parts() {{ return 1; }}; drop_unstarted() {{ [[ $READY == 1 ]]; }}; start_cron_timers() {{ :; }}
settle() {{ start_app; }}; start_again() {{ echo "CUT=$CUT: $*"; }}
recover
"""
        for ready, want in (("1", (0, "CUT=1: compose up -d")), ("0", (1, ""))):
            with self.subTest(ready=ready), tempfile.TemporaryDirectory() as t:
                out = subprocess.run(["bash", "-c", script, "bash", LIB], env={**os.environ, "T": t, "READY": ready}, capture_output=True, text=True, timeout=30)
                self.assertEqual((out.returncode, next((line for line in out.stdout.splitlines() if line.startswith("CUT=")), "")), want, out.stderr)


@unittest.skipUnless(server_shell(), "нужен bash 4+, как на сервере")
class RestartCutTest(unittest.TestCase):
    """Перезапуск обычного приложения: пока Docker его останавливает, в журнале есть запись для службы возврата."""

    SCRIPT = """
source <(sed 's/^main "$@"$//; s#$(dirname "$0")#'"$R"'#' "$R/app-restart.sh")
APPS_ROOT=$T/apps UNFINISHED_DIR=$T/unfinished
need_root() { :; }; detach() { :; }; app_lock() { :; }; job_outcome() { :; }; has_parts() { return 1; }; start_cron_timers() { :; }; recover_later() { echo "служба ждёт"; }
docker() { [[ -z $AGE ]] || echo "$AGE" >"$T/age"; [[ ! -e $T/no-docker ]]; }; docker_age() { cat "$T/age"; }; release_health() { :; }; wait_started() { [[ ! -e $T/silent ]]; }; app_tail() { echo "в логе"; }; sync() { :; }
compose() { echo "$*: $(unfinished phase)"; [[ $* != "$FAILS" ]] || return "$FAILS_WITH"; }
main shop
"""

    def restart(self, code=0, was="", fails="", silent=False, docker=True, fails_with=1, age=""):
        with tempfile.TemporaryDirectory() as t:
            for folder in ("apps/shop/shared", "apps/shop/releases/r1", "unfinished"):
                os.makedirs(os.path.join(t, folder))
            for name, text in (("apps/shop/compose.yml", "    ports:\n"), ("apps/shop/shared/port", "3100\n"), ("unfinished/shop", was), ("silent", "" if silent else None),
                               ("no-docker", None if docker else ""), ("age", "1\n")):
                if text is not None and (text or name != "unfinished/shop"):
                    with open(os.path.join(t, name), "w", encoding="utf-8") as f:
                        f.write(text)
            os.symlink(os.path.join(t, "apps/shop/releases/r1"), os.path.join(t, "apps/shop/current"))
            env = {**os.environ, "T": t, "R": os.path.abspath(RECIPES), "FAILS": fails, "FAILS_WITH": str(fails_with), "AGE": age, "AIRLOK_PANEL_ENV": ""}
            out = subprocess.run(["bash", "-c", self.SCRIPT], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, code, out.stdout + out.stderr)
            return out.stdout, os.path.exists(os.path.join(t, "unfinished/shop"))

    def test_journal_covers_the_start(self):
        out, left = self.restart()
        self.assertIn("служба ждёт\nup -d --force-recreate --no-deps app: start\nup -d: start\n", out)
        self.assertFalse(left)

    def test_refused_start_is_not_repeated(self):
        """Человек уже знает, что не запустилось, и исправит: раз в минуту запускать то же самое незачем. Если служба не пробовала и раньше."""
        for fails in ("up -d --force-recreate --no-deps app", "up -d"):
            with self.subTest(fails):
                self.assertFalse(self.restart(1, fails=fails)[1])
                self.assertTrue(self.restart(1, was="phase=start\n", fails=fails)[1])

    def test_docker_went_away(self):
        """Docker перезапустили или убили саму команду: контейнер остановлен по просьбе, и без записи его никто бы не поднял."""
        self.assertTrue(self.restart(1, fails="up -d", docker=False)[1])
        self.assertTrue(self.restart(1, fails="up -d --force-recreate --no-deps app", fails_with=137)[1])
        self.assertTrue(self.restart(1, fails="up -d", age="2")[1], "пока Docker перезапускается, вопрос ему ждёт ответа и не отказывает")

    def test_started_but_silent(self):
        self.assertFalse(self.restart(1, was="phase=start\n", silent=True)[1])


class DetachTest(unittest.TestCase):
    """detach: рецепт идёт службой systemd; прервали ожидание — служба останавливается, если не доводит дело."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name
        os.makedirs(os.path.join(self.t, "systemd"))
        self.fakes = Fakes(self.t, {
            "systemd-run": 'printf "%s\\n" "$@" >"$T/run-args"\n: >"$T/client"\n'
                           '[ -e "$T/slow" ] && exec /bin/sleep 5\nexit "$(cat "$T/rc" 2>/dev/null || echo 0)"\n',
            "systemctl": 'echo "$*" >>"$T/systemctl"\n[ "$1" = is-active ] && [ -e "$T/active" ] && exit 0\n[ "$1" = is-active ] && exit 3\nexit 0\n',
        })
        self.addCleanup(lambda: subprocess.run(["pkill", "-f", "sleep 5"], capture_output=True))

    def start(self, keep="job_finishing"):
        detach = func(LIB_SRC, "detach").replace("/run/systemd/system", os.path.join(self.t, "systemd"))
        script = f"""
source "$1"
{detach}
JOBS_DIR=$T/jobs
AIRLOK_APP_NAME=shop AIRLOK_RELEASE_TITLE="Новая главная" AIRLOK_GITHUB_TOKEN=secret AIRLOK_APP_DOMAIN="" AIRLOK_JOB_ID=cmd-1
export AIRLOK_APP_NAME AIRLOK_RELEASE_TITLE AIRLOK_GITHUB_TOKEN AIRLOK_APP_DOMAIN AIRLOK_JOB_ID
detach airlok-publish-shop {keep} /opt/airlok/recipes/app-deploy.sh /tmp/src || echo "без systemd"
"""
        return subprocess.Popen(["bash", "-c", script, "bash", LIB], env=self.fakes.env(self.t),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_runs_as_unit_and_passes_exit_code(self):
        with open(os.path.join(self.t, "rc"), "w") as f:
            f.write("7")
        proc = self.start()
        proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 7, "итог службы — итог рецепта")
        args = lines(os.path.join(self.t, "run-args"))
        self.assertIn("--unit=airlok-publish-shop", args)
        self.assertIn("--pipe", args)
        self.assertIn("--property=After=docker.service", args, "при выключении сервера смену версии надо успеть закончить")
        self.assertIn("--setenv=AIRLOK_DETACHED=1", args)
        self.assertIn("--setenv=AIRLOK_APP_NAME=shop", args)
        self.assertIn("--setenv=AIRLOK_RELEASE_TITLE=Новая главная", args)
        self.assertFalse(any("TOKEN" in a for a in args), "окружение службы видно всем — токена там нет")
        self.assertEqual(args[args.index("--") + 1:], ["/opt/airlok/recipes/app-deploy.sh", "/tmp/src"])
        self.assertIn("--setenv=AIRLOK_EMPTY=AIRLOK_APP_DOMAIN", args, "пустую переменную systemd не передал бы")
        self.assertEqual(lines(os.path.join(self.t, "jobs", "airlok-publish-shop.owner")), ["cmd-1"], "чья служба — для итога после перезапуска агента")

    def test_empty_variables_restored_in_unit(self):
        out = subprocess.run(["bash", "-c", 'source "$1"; echo "domain=[${AIRLOK_APP_DOMAIN+set}] marker=[${AIRLOK_EMPTY-}]"', "bash", LIB],
                             env={**os.environ, "AIRLOK_EMPTY": "AIRLOK_APP_DOMAIN,PATH"}, capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "domain=[set] marker=[]", "свой домен убрали в дашборде — в службе он тоже пустой")

    def interrupt(self, phase="", **kw):
        open(os.path.join(self.t, "slow"), "w").close()
        proc = self.start(**kw)
        wait_file(os.path.join(self.t, "client"))
        if phase:
            # Шаг отмечает уже сама служба: detach перед её запуском стирает прежние отметки.
            with open(os.path.join(self.t, "jobs", "airlok-publish-shop.phase"), "w") as f:
                f.write(phase + "\n")
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 143)
        return lines(os.path.join(self.t, "systemctl"))

    def test_interrupted_before_switch_stops_unit(self):
        self.assertIn("stop --no-block airlok-publish-shop", self.interrupt(phase="build"))

    def test_interrupted_during_switch_keeps_unit(self):
        self.assertNotIn("stop --no-block airlok-publish-shop", self.interrupt(phase="finish"))

    def test_restart_is_always_finished(self):
        self.assertNotIn("stop --no-block airlok-publish-shop", self.interrupt(keep="true"))

    def test_busy_unit(self):
        open(os.path.join(self.t, "active"), "w").close()
        proc = self.start()
        _, err = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ещё не закончил", err)
        self.assertFalse(os.path.exists(os.path.join(self.t, "run-args")))

    def test_inside_unit_runs_inline(self):
        script = 'source "$1"\n' + func(LIB_SRC, "detach") + 'AIRLOK_DETACHED=1; detach u true echo x || echo inline'
        out = subprocess.run(["bash", "-c", script, "bash", LIB], env=self.fakes.env(self.t), capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "inline")


class ReleaseCleanupTest(unittest.TestCase):
    def test_unfinished_releases(self):
        with tempfile.TemporaryDirectory() as t:
            rel = os.path.join(t, "app", "releases")
            for name in ("old", "cur", "broken", "built"):
                os.makedirs(os.path.join(rel, name))
            for name in ("cur", "broken"):
                open(os.path.join(rel, name + ".building"), "w").close()
            os.symlink(os.path.join(rel, "cur"), os.path.join(t, "app", "current"))
            script = func(DEPLOY, "drop_unfinished") + 'APP_DIR=$1/app; drop_unfinished'
            subprocess.run(["bash", "-c", script, "bash", t], check=True)
            self.assertEqual(sorted(os.listdir(rel)), ["built", "cur", "old"], "работающий релиз не трогаем, даже помеченный")


class AgentStopTest(unittest.TestCase):
    """Итог команды, которую оборвала остановка службы агента."""

    def run_sh(self, body, active=False):
        with tempfile.TemporaryDirectory() as t:
            funcs = "".join(func(AGENT, n) for n in ("stop_current", "sent_already", "job_pending", "resume_later", "resume_jobs"))
            script = f"""
set -u
T={t}
RUN_DIR=$T STATE_DIR=$T RESUME=$T/resume JOBS_DIR=$T/jobs DEPLOY_TIMEOUT=60 CUR_ID="" CUR_KIND="" CUR_APP="" CUR_LOG=""
{const(AGENT, "STOP_MESSAGE")}
send_result() {{ echo "result $1 $2 msg=[$3] log=${{4:-}} stages=${{5:-}} stop=${{LONG_STOP:-0}} kind=${{CMD_KIND:-}}" >>$T/events; echo "$1" >>$T/sent; }}
refuse() {{ echo "refuse $1 $2 $3" >>$T/events; }}
systemctl() {{ echo "systemctl $*" >>$T/events; {"return 0" if active else "return 3"}; }}
sleep() {{ :; }}
mkdir -p $T/jobs
{funcs}
{body}
cat $T/events 2>/dev/null; echo "resume=[$(cat $T/resume 2>/dev/null)]"
"""
            out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            return [line for line in out.stdout.splitlines() if not line.startswith("команда")]

    def test_quick_command_gets_interrupted_result(self):
        out = self.run_sh(f"CUR_ID={CID} CUR_KIND=remove CUR_APP=shop CUR_LOG=/l; stop_current")
        self.assertIn(f"result {CID} failed msg=[] log=/l stages= stop=1 kind=remove", out)

    def test_restart_finishing_in_its_unit_is_resumed(self):
        out = self.run_sh(f"echo {CID} >$T/jobs/airlok-restart-shop.owner; CUR_ID={CID} CUR_KIND=restart CUR_APP=shop CUR_LOG=/l; stop_current", active=True)
        self.assertFalse(any(line.startswith("result") for line in out), "итог — после перезапуска, настоящий")
        self.assertIn(f"resume=[{CID} restart airlok-restart-shop /l]", out)

    def test_restart_that_just_finished_keeps_its_result(self):
        """Служба успела закончить сама, пока агент останавливался: итог — её, а не «прервано»."""
        body = f'echo {CID} >$T/jobs/airlok-restart-shop.owner; printf "success\\n\\n" >$T/jobs/airlok-restart-shop.outcome; CUR_ID={CID} CUR_KIND=restart CUR_APP=shop CUR_LOG=/l; stop_current'
        out = self.run_sh(body)
        self.assertFalse(any(line.startswith("result") for line in out), out)
        self.assertIn(f"resume=[{CID} restart airlok-restart-shop /l]", out)
        body = f'echo {CID} >$T/jobs/airlok-restart-shop.owner; printf "interrupted\\n\\n" >$T/jobs/airlok-restart-shop.outcome; CUR_ID={CID} CUR_KIND=restart CUR_APP=shop CUR_LOG=/l; stop_current'
        self.assertIn(f"result {CID} failed msg=[] log=/l stages= stop=1 kind=restart", self.run_sh(body), "оборванную службу ждать незачем")

    def test_other_commands_unit_is_not_ours(self):
        """Итог прошлой публикации или идущая публикация из очереди webhook — не итог этой команды:
        она до своей службы не дошла, поэтому «прервано»."""
        body = (f'echo {CID2} >$T/jobs/airlok-restart-shop.owner; printf "success\\n\\n" >$T/jobs/airlok-restart-shop.outcome; '
                f'CUR_ID={CID} CUR_KIND=restart CUR_APP=shop CUR_LOG=/l; stop_current')
        self.assertIn(f"result {CID} failed msg=[] log=/l stages= stop=1 kind=restart", self.run_sh(body))
        body = f': >$T/jobs/airlok-restart-shop.owner; CUR_ID={CID} CUR_KIND=restart CUR_APP=shop CUR_LOG=/l; stop_current'
        out = self.run_sh(body, active=True)
        self.assertIn(f"result {CID} failed msg=[] log=/l stages= stop=1 kind=restart", out, "служба из очереди webhook")
        self.assertIn("resume=[]", out)

    def test_special_kinds(self):
        out = self.run_sh(f"CUR_ID={CID} CUR_KIND=db_query; stop_current")
        self.assertTrue(any(line.startswith(f"refuse {CID} db_query прервано") for line in out), "запрос к базе ждёт ответа на своей ручке")
        out = self.run_sh(f"CUR_ID={CID} CUR_KIND=os_upgrade; stop_current")
        self.assertFalse(any(line.startswith(("result", "refuse")) for line in out), "итог обновления системы отправит resume_os_job")

    def test_result_already_sent(self):
        out = self.run_sh(f"echo {CID} >$T/sent; CUR_ID={CID} CUR_KIND=update; stop_current")
        self.assertFalse(any(line.startswith("result") for line in out), "второй итог, «прервано», не нужен")

    def test_resume_sends_real_result(self):
        body = (f'printf "success\\n\\n" >$T/jobs/airlok-publish-shop.outcome; resume_later {CID} deploy airlok-publish-shop /log; '
                f'resume_later {CID2} restart airlok-restart-blog /side; rm -f $T/events; resume_jobs')
        out = self.run_sh(body)
        results = [line for line in out if line.startswith("result")]
        self.assertEqual(len(results), 2, out)
        self.assertTrue(results[0].startswith(f"result {CID} success msg=[] log=/log stages="), results[0])
        self.assertTrue(results[0].endswith("command.stages stop=0 kind=deploy"))
        self.assertTrue(results[1].startswith(f"result {CID2} failed msg=[прервано"), "служба кончилась без итога — её оборвали")
        self.assertIn("resume=[]", out)


@unittest.skipUnless(server_shell() and shutil.which("flock") and shutil.which("setsid"), "нужны bash 4+, flock и setsid, как на сервере")
class AgentHandleStopTest(unittest.TestCase):
    """Настоящий handle и stop_agent: TERM разом всей службе, как от systemd."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name
        with open(os.path.join(self.t, "approvals.py"), "w") as f:
            f.write("import sys\nsys.exit(0)\n")

    def run_agent(self, cmd, stubs, recipe):
        with open(os.path.join(self.t, "cmd.json"), "w") as f:
            json.dump(cmd, f)
        with open(os.path.join(self.t, "recipe.sh"), "w") as f:
            f.write("#!/bin/bash\n" + recipe)
        os.chmod(os.path.join(self.t, "recipe.sh"), 0o755)
        names = test_agent.HANDLE_FUNCS + ("send_result", "result_file", "uptime_cs", "result_age", "flush_results", "stream_progress",
                                           "run_deploy", "run_restart", "job_pending", "refuse")
        script = f"""
source "$1"
set +e
{test_agent.agent_globals(self.t)}
T={self.t}
RECIPES_DIR=$T POLICY_CONF=$T/policy STOP_GRACE=2
audit() {{ :; }}
dashboard_fetch() {{ [[ $2 == */result ]] && {{ echo "${{2}}" >>$T/posts; cp "${{4#@}}" "$T/result-$(wc -l <$T/posts | tr -d ' ').json"; }}; echo 204; }}
{stubs}
{test_agent.agent_funcs(*names)}
trap stop_agent TERM
handle $T/cmd.json
wait_long
"""
        proc = subprocess.Popen(["bash", "-c", script, "bash", LIB], env={**os.environ, "PARSE_PY": test_agent.PARSE_PY,
                                "PAYLOAD_PY": PAYLOAD_PY}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                start_new_session=True)
        wait_file(os.path.join(self.t, "started"))
        # Как systemd: TERM всем процессам службы разом, и тем, кого timeout увёл в свою группу.
        subprocess.run(["pkill", "-TERM", "-s", str(proc.pid)], check=True)
        out, err = proc.communicate(timeout=30)
        bodies = []
        for i in range(1, len(lines(os.path.join(self.t, "posts"))) + 1):
            with open(os.path.join(self.t, "result-%d.json" % i), encoding="utf-8") as f:
                bodies.append(json.load(f))
        return lines(os.path.join(self.t, "posts")), bodies, out + err

    def test_quick_restart_interrupted(self):
        stubs = 'RECIPES_DIR=$T; ln -sf $T/recipe.sh $T/app-restart.sh\n'
        posts, bodies, out = self.run_agent({"id": CID, "kind": "restart", "restart": {"app": "shop"}}, stubs,
                                            ': >"$(dirname "$0")/started"\nexec sleep 30\n')
        self.assertEqual(posts, [f"/agent/v1/commands/{CID}/result"], out)
        self.assertEqual(bodies[0]["status"], "failed")
        self.assertIn("прервано", bodies[0]["message"])

    def test_restart_of_one_service(self):
        stubs = 'RECIPES_DIR=$T; ln -sf $T/recipe.sh $T/app-restart.sh\n'
        posts, bodies, out = self.run_agent({"id": CID, "kind": "restart_part", "restart_part": {"app": "shop", "part": "worker"}}, stubs,
                                            'echo "$*" >"$(dirname "$0")/args"\n: >"$(dirname "$0")/started"\nexec sleep 30\n')
        self.assertEqual((posts, bodies[0]["status"]), ([f"/agent/v1/commands/{CID}/result"], "failed"), out)
        self.assertEqual(lines(os.path.join(self.t, "args")), ["shop worker"])

    def test_deploy_interrupted_once_and_no_stray_sleep(self):
        stubs = 'ln -sf $T/recipe.sh $T/github-deploy.sh\nSTOP_GRACE=37\n'
        recipe = ': >"$(dirname "$0")/started"\ntrap "sleep 0.5; exit 1" TERM\nsleep 30 & wait\n'
        posts, bodies, out = self.run_agent({"id": CID, "kind": "deploy", "deploy": {"app": "shop", "repo": "acme/shop", "sha": "a" * 40}},
                                            stubs, recipe)
        self.assertEqual(posts, [f"/agent/v1/commands/{CID}/result"], "итог «прервано» — один раз: " + out)
        self.assertIn("прервано", bodies[0]["message"])
        time.sleep(0.5)
        stray = subprocess.run(["pgrep", "-f", "sleep 37"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(stray, "", "sleep убийцы рецепта не остаётся висеть в службе")


class RemoveLeftoversTest(unittest.TestCase):
    """app-remove.sh: журналы nginx, по которым приложение снова появилось бы в дашборде, и копия репозитория."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name
        for d in ("apps/shop/shared", "apps/blog/shared", "git", "github", "log"):
            os.makedirs(os.path.join(self.t, d))
        # rm без --one-file-system: его нет в BSD rm.
        self.fakes = Fakes(self.t, {"rm": 'for a; do [ "$a" = --one-file-system ] || set -- "$@" "$a"; shift; done\nexec /bin/rm "$@"\n'})

    def run_fn(self, name, body):
        text = func(REMOVE, name)
        for old, new in (("/var/lib/airlok/git", "$T/git"), ("/etc/airlok/github", "$T/github"), ("/var/log/nginx", "$T/log"),
                         ("/etc/nginx", "$T/nginx"), ("/etc/ssl/airlok", "$T/ssl")):
            text = text.replace(old, new)
        script = f"""
source "$1"
T={self.t}
APPS_ROOT=$T/apps NAME=shop APP_DIR=$T/apps/shop
{const(REMOVE, "DOMAIN_RE")}nginx_lock() {{ :; }}
nginx_unlock() {{ :; }}
{text}
{body}
"""
        out = subprocess.run(["bash", "-c", script, "bash", LIB], capture_output=True, text=True, env=self.fakes.env(self.t))
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def touch(self, *names):
        for name in names:
            path = os.path.join(self.t, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write("acme__shop\n" if name.endswith("git.slug") else "")

    def test_logs_removed(self):
        self.touch("log/airlok-shop.access.log", "log/airlok-shop.access.log.1", "log/airlok-shop.visits.log.2.gz",
                   "log/airlok-shop-2.access.log", "log/airlok-shopx.visits.log")
        self.run_fn("remove_site", "remove_site")
        self.assertEqual(sorted(os.listdir(os.path.join(self.t, "log"))), ["airlok-shop-2.access.log", "airlok-shopx.visits.log"])

    def test_git_cache(self):
        os.makedirs(os.path.join(self.t, "git", "acme__shop.git"))
        self.touch("apps/shop/shared/git.slug", "apps/blog/shared/git.slug")
        self.run_fn("remove_git_cache", "remove_git_cache")
        self.assertTrue(os.path.isdir(os.path.join(self.t, "git", "acme__shop.git")), "из того же репозитория публикуется blog")
        os.remove(os.path.join(self.t, "apps", "blog", "shared", "git.slug"))
        os.makedirs(os.path.join(self.t, "github", "acme__shop"))
        self.run_fn("remove_git_cache", "remove_git_cache")
        self.assertTrue(os.path.isdir(os.path.join(self.t, "git", "acme__shop.git")), "репозиторий настроен на сервере руками")
        os.rmdir(os.path.join(self.t, "github", "acme__shop"))
        self.run_fn("remove_git_cache", "remove_git_cache")
        self.assertFalse(os.path.exists(os.path.join(self.t, "git", "acme__shop.git")))

    def test_unknown_repo_left(self):
        os.makedirs(os.path.join(self.t, "git", "acme__shop.git"))
        self.run_fn("remove_git_cache", "remove_git_cache")
        self.assertTrue(os.path.isdir(os.path.join(self.t, "git", "acme__shop.git")), "приложение старой публикации репозитория не помнит")


if __name__ == "__main__":
    unittest.main()
