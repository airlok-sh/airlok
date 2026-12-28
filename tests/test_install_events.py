"""Ход установки в дашборд: install.sh целиком, с поддельными рецептами и дашбордом на localhost.

python3 -m unittest tests/test_install_events.py
"""
import http.server
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SCRIPTS = {name: os.path.join(ROOT, name) for name in ("install.sh", "recipes/lib.sh", "recipes/server-base.sh", "recipes/notify.sh")}
KEY = "K3VQ7M2XJ5TB4ZC6WN2YRA5HDE"
TOKEN = "airlok_srv_" + "a" * 43

# Таблица из docs/agent-api.md бэкенда (stepReasons в internal/install/event.go): незнакомый шаг или код он отвергнет.
SETUP = {"docker_snap", "docker_no_compose", "apt_busy", "apt_failed", "docker_start"}
SYSTEM = {"ufw_failed", "nginx_config", "nginx_conflict", "apt_failed"}
CONTRACT = {
    "start": {"not_root", "os_unsupported", "bad_option"},
    "preflight": {"os_version", "low_memory", "low_disk", "ports_busy", "iptables_rules"},
    "token": {"token_empty", "token_format", "token_rejected", "token_other_server", "dashboard_unreachable"},
    "fetch": {"apt_busy", "apt_failed", "github_unreachable", "bad_signature", "dir_not_git"},
    "packages": SETUP, "docker": SETUP,
    "firewall": SYSTEM, "nginx": SYSTEM, "certbot": SYSTEM,
    "connect": {"token_rejected", "dashboard_unreachable", "service_failed"},
}
ANY = {"interrupted", "unknown"}
OWNERS = {"apache2", "caddy", "traefik", "docker-proxy", "x-ui", "xray", "other"}
MINIMAL = {"install_id", "run", "step", "status", "reason"}
FACTS = {"os", "os_version", "mem_mb", "disk_mb"}

BASE = """#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
watch_exit
env >"$STATE/recipe-env"
[[ -z ${BASE_PACKAGES:-} ]] || eval "$BASE_PACKAGES"
if [[ $1 == letsencrypt ]]; then
	[[ -z ${BASE_CERTBOT:-} ]] || eval "$BASE_CERTBOT"
	exit 0
fi
step Docker
install_mark step docker
[[ -z ${BASE_DOCKER:-} ]] || eval "$BASE_DOCKER"
install_mark step firewall
install_mark step nginx
"""
NOTIFY = """#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
read -r token
[[ -z ${NOTIFY:-} ]] || eval "$NOTIFY"
"""


class Dashboard(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.events, self.raw, self.token_code, self.code, self.delay = [], [], 204, 204, 0
        self.install_id = None
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.server_port


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        code = self.server.token_code
        if self.path == "/install/v1/events":
            self.server.raw.append((dict(self.headers), body.decode()))
            self.server.events.append(json.loads(body))
            time.sleep(self.server.delay)
            code = self.server.code
        else:
            self.server.install_id = self.headers.get("X-Airlok-Install")
        try:
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except OSError:
            pass

    def log_message(self, *args):
        pass


class InstallCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.dash = Dashboard()
        self.addCleanup(self.dash.server_close)
        self.addCleanup(self.dash.shutdown)
        for d in ("bin", "etc/airlok", "etc/nginx", "opt", "proc", "run", "var/lib"):
            os.makedirs(os.path.join(self.tmp, d))
        self.os_release()
        self.write("proc/meminfo", "MemTotal: 2048000 kB\n")
        self.fake("df", "printf 'Filesystem 1M Used Available\\n/dev/sda 1 1 20000 1 /\\n'")
        self.fake("ss", "exit 0")
        self.fake("dpkg-query", "exit 0")
        self.origin = os.path.join(self.tmp, "origin")
        os.makedirs(os.path.join(self.origin, "recipes"))
        shutil.copy(SCRIPTS["recipes/lib.sh"], os.path.join(self.origin, "recipes"))
        self.write("origin/recipes/server-base.sh", BASE, 0o755)
        self.write("origin/recipes/notify.sh", NOTIFY, 0o755)
        self.write("origin/recipes/ai-agent.sh", '#!/usr/bin/env bash\nsource "$(dirname "$0")/lib.sh"\ndie_as apt_failed "не вышло"\n', 0o755)
        self.write("origin/recipes/strict.py", "")
        self.write("origin/recipes/airlokctl.py", "")
        for args in (("init", "-q", "-b", "main"), ("add", "-A"), ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")):
            subprocess.run(["git", *args], cwd=self.origin, check=True, capture_output=True)
        self.script = self.patched()

    def write(self, name, text, mode=0o644):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, mode)

    def fake(self, name, body):
        self.write("bin/" + name, "#!/bin/bash\n%s\n" % body, stat.S_IRWXU)

    def os_release(self, id_="ubuntu", version="24.04"):
        self.write("etc/os-release", 'ID=%s\nPRETTY_NAME="%s %s"\nVERSION_ID="%s"\n' % (id_, id_, version, version))

    def patched(self, *pairs):
        with open(SCRIPTS["install.sh"], encoding="utf-8") as f:
            s = f.read()
        # Ключи релизов убираем: подпись проверяет test_update.py.
        s = re.sub(r"(release_signers\(\) \{\n\tcat <<'EOF'\n).*?EOF\n", r"\1EOF\n", s, flags=re.S)
        for path in ("/etc/airlok", "/etc/nginx", "/etc/os-release", "/opt/airlok", "/proc/meminfo", "/run/airlok-install", "/var/lib/airlok"):
            self.assertIn(path, s)
            s = s.replace(path, self.tmp + path)
        for old, new in (("[[ $EUID -eq 0 ]]", "[[ ${FAKE_UID:-0} -eq 0 ]]"), ("command -v git ", "command -v ${FAKE_GIT:-git} "), *pairs):
            self.assertEqual(s.count(old), 1, old)
            s = s.replace(old, new)
        return s

    def start(self, *opts, dashboard=None, token=TOKEN, env=None):
        args = ["bash", "-c", self.script, "install", dashboard or self.dash.url, *opts]
        full = {**os.environ, "AIRLOK_REPO": self.origin, "AIRLOK_INSTALL_ID": KEY, "STATE": self.tmp, "no_proxy": "*",
                "PATH": os.path.join(self.tmp, "bin") + os.pathsep + os.environ["PATH"], **(env or {})}
        self.write("token", token + "\n")
        with open(os.path.join(self.tmp, "token")) as stdin:
            return subprocess.Popen(args, env=full, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                    start_new_session=True, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))

    def install(self, *opts, **kw):
        p = self.start(*opts, **kw)
        out, err = p.communicate(timeout=60)
        self.assertEqual(self.alive(p), [], "после выхода не осталось процессов")
        for e in self.dash.events:
            self.check_event(e)
        return p.returncode, out, err

    def alive(self, p):
        out = subprocess.run(["ps", "-Ao", "pgid=,stat=,args="], capture_output=True, text=True).stdout.splitlines()
        return [line for line in out if line.split()[0] == str(p.pid) and not line.split()[1].startswith("Z")]

    def check_event(self, e):
        self.assertLessEqual(set(e), MINIMAL | FACTS | {"duration_sec", "port_owner"}, e)
        self.assertEqual(e["install_id"], KEY)
        self.assertIsInstance(e["run"], int)
        self.assertIn(e["step"], CONTRACT)
        self.assertIn(e["status"], ("started", "done", "failed"))
        if e["status"] == "failed":
            self.assertIn(e["reason"], CONTRACT[e["step"]] | ANY)
        else:
            self.assertNotIn("reason", e)
        if "port_owner" in e:
            self.assertEqual(e["reason"], "ports_busy")
            self.assertIn(e["port_owner"], OWNERS)

    def seen(self):
        return {(e["step"], e["status"]) for e in self.dash.events}

    def failures(self):
        return [(e["step"], e["reason"]) for e in self.dash.events if e["status"] == "failed"]


class ProgressTest(InstallCase):
    def test_success(self):
        code, out, err = self.install("--letsencrypt", "me@example.ru")
        self.assertEqual((code, err), (0, ""))
        steps = ["start", "preflight", "token", "fetch", "packages", "docker", "firewall", "nginx", "certbot", "connect"]
        self.assertEqual(self.seen(), {(s, st) for s in steps for st in ("started", "done")})
        self.assertEqual(len(self.dash.events), 20)
        self.assertEqual(self.dash.install_id, KEY)
        self.assertEqual(len({e["run"] for e in self.dash.events}), 1, "один номер на весь запуск")
        for e in self.dash.events:
            self.assertEqual({k: e[k] for k in FACTS}, {"os": "ubuntu", "os_version": "24.04", "mem_mb": 2000, "disk_mb": 20000})
            self.assertEqual("duration_sec" in e, e["status"] == "done")
        self.assertEqual(out.count("AIRLOK_TELEMETRY=off"), 1)

    def test_nothing_private_leaves_or_leaks(self):
        self.dash.delay = 1
        _, out, err = self.install("--letsencrypt", "me@example.ru", env={
            "BASE_DOCKER": 'sleep 0.3; ps -Ao pgid=,args= | awk -v g="$(ps -o pgid= -p $$)" "\\$1 == g" >"$STATE/ps"; echo "hostname $(hostname)"; false'})
        host = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()
        for headers, body in self.dash.raw:
            sent = json.dumps(headers) + body
            for secret in (TOKEN, "example.ru", host, self.tmp, "Ошибка"):
                self.assertNotIn(secret, sent)
        with open(os.path.join(self.tmp, "ps"), encoding="utf-8", errors="replace") as f:
            ps = f.read()
        self.assertIn("/install/v1/events", ps, "отправка ещё шла")
        self.assertEqual([line for line in ps.splitlines() if KEY in line], [])
        with open(os.path.join(self.tmp, "recipe-env"), encoding="utf-8") as f:
            self.assertNotIn(KEY, f.read(), "рецептам и apt номер не достаётся")
        self.assertNotIn(KEY, out + err)
        left = subprocess.run(["grep", "-rl", KEY, self.tmp], capture_output=True, text=True).stdout
        self.assertEqual(left, "")
        self.assertEqual(os.listdir(os.path.join(self.tmp, "run")), [])

    def test_second_run_has_bigger_number(self):
        self.install(env={"BASE_DOCKER": "exit 1"})
        first = self.dash.events[0]["run"]
        self.dash.events.clear()
        time.sleep(1)
        self.assertEqual(self.install()[0], 0)
        self.assertGreater(self.dash.events[0]["run"], first)
        self.assertIn(("connect", "done"), self.seen())

    def test_failure_after_connect_is_not_failure_of_install(self):
        self.assertEqual(self.install("--ai", "claude")[0], 0)
        self.assertEqual(self.failures(), [])
        self.assertIn(("connect", "done"), self.seen())

    def test_panel_comes_last_and_does_not_break_the_install(self):
        self.write("origin/recipes/airlokctl.py", '#!/bin/bash\necho "airlokctl $*"\nexit "${PANEL_CODE:-0}"\n', 0o755)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "panel"], cwd=self.origin, check=True)
        self.assertNotIn("airlokctl panel", self.install()[1])
        code, out, err = self.install("--panel")
        self.assertEqual((code, err, out.splitlines()[-1]), (0, "", "airlokctl panel install"))
        code, _, err = self.install("--panel", env={"PANEL_CODE": "1"})
        self.assertEqual(code, 0)
        self.assertIn("остальное готово", err)
        self.assertEqual(self.failures(), [])

    def test_long_step_shows_signs_of_life(self):
        self.script = self.patched(("SECONDS - sent < 45", "SECONDS - sent < 1"), ("read -r -t 5 what", "read -r -t 1 what"))
        self.assertEqual(self.install(env={"BASE_DOCKER": "sleep 4"})[0], 0)
        beats = [e for e in self.dash.events if (e["step"], e["status"]) == ("docker", "started")]
        self.assertGreaterEqual(len(beats), 3)

    def test_nobody_reports_while_waiting_for_token(self):
        self.script = self.patched(("SECONDS - sent < 45", "SECONDS - sent < 1"), ("read -r -t 5 what", "read -r -t 1 what"),
                                   ("\t\tread -r token || true\n", "\t\tsleep 3; read -r token || true\n"))
        self.install()
        self.assertEqual(len([e for e in self.dash.events if (e["step"], e["status"]) == ("token", "started")]), 1)


class FailureTest(InstallCase):
    """Каждый отказ приходит со своим шагом и кодом, а код выхода и текст ошибки остаются прежними."""

    def refused(self, step, reason, *opts, code=1, owner=None, **kw):
        self.dash.events.clear()
        got, _, err = self.install(*opts, **kw)
        self.assertEqual(self.failures(), [(step, reason)], err)
        failed = [e for e in self.dash.events if e["status"] == "failed"][0]
        self.assertEqual(failed.get("port_owner"), owner)
        self.assertEqual(got, code)
        shutil.rmtree(os.path.join(self.tmp, "opt", "airlok"), ignore_errors=True)
        kw["env"] = {**(kw.get("env") or {}), "AIRLOK_TELEMETRY": "off"}
        quiet = self.install(*opts, **kw)
        # Про kill -9 bash сообщает сам, с номером процесса.
        self.assertEqual((quiet[0], re.sub(r": +\d+ ", ": ", quiet[2])), (got, re.sub(r": +\d+ ", ": ", err)), "без отправки — то же самое")
        shutil.rmtree(os.path.join(self.tmp, "opt", "airlok"), ignore_errors=True)

    def test_start(self):
        self.refused("start", "not_root", env={"FAKE_UID": "1000"})
        self.refused("start", "bad_option", "--foo")
        self.refused("start", "bad_option", "--letsencrypt", "не-email")
        self.refused("start", "bad_option", "--ai", "gpt")
        self.refused("start", "bad_option", "--ai-sudo")
        self.refused("start", "bad_option", "--allow-repo")
        self.os_release("almalinux", "9.7")
        self.refused("start", "os_unsupported")
        self.assertEqual({(e["os"], e["os_version"]) for e in self.dash.events}, {("almalinux", "9.7")})

    def test_odd_system_facts_are_not_sent(self):
        self.write("etc/os-release", 'ID=\'a"b\'\nVERSION_ID="12 (x)"\n')
        self.refused("start", "os_unsupported")
        self.assertNotIn("os", self.dash.events[0])
        self.os_release("arch", "rolling")
        self.refused("start", "os_unsupported")
        self.assertEqual(self.dash.events[0]["os"], "arch")
        self.assertNotIn("os_version", self.dash.events[0])

    def test_preflight(self):
        for name, version in (("ubuntu", "20.04"), ("debian", "12")):
            self.os_release(name, version)
            self.refused("preflight", "os_version")
            self.assertEqual({(e["os"], e["os_version"]) for e in self.dash.events}, {(name, version)})
        self.os_release()
        self.fake("ss", "echo 'LISTEN 0 511 *:80 *:* users:((\"my-secret-app\",pid=8,fd=4))'")
        self.refused("preflight", "ports_busy", owner="other")
        self.fake("ss", "echo 'LISTEN 0 511 *:443 *:* users:((\"caddy\",pid=8,fd=4))'")
        self.refused("preflight", "ports_busy", owner="caddy")
        self.fake("df", "printf 'x\\n/dev/sda 1 1 3000 1 /\\n'")
        self.refused("preflight", "low_disk")
        self.write("proc/meminfo", "MemTotal: 500000 kB\n")
        self.refused("preflight", "low_memory")

    def test_token(self):
        self.refused("token", "token_empty", token="")
        self.refused("token", "token_format", token="ghp_123")
        self.dash.token_code = 401
        self.refused("token", "token_rejected")
        self.dash.token_code = 409
        self.refused("token", "token_other_server")

    def test_fetch(self):
        env = {"FAKE_GIT": "no-such-git"}
        self.fake("apt-get", "echo 'E: Failed to fetch'; exit 100")
        self.refused("fetch", "apt_failed", env=env)
        self.script = self.patched(("SECONDS + 600", "SECONDS"))
        self.fake("apt-get", "echo 'E: Could not get lock'; exit 100")
        self.refused("fetch", "apt_busy", env=env)
        self.refused("fetch", "github_unreachable", env={"AIRLOK_REPO": self.tmp + "/nowhere"})
        self.write("etc/airlok/allowed_signers", "release@airlok.ru ssh-ed25519 AAAA\n")
        self.refused("fetch", "bad_signature")
        os.makedirs(os.path.join(self.tmp, "opt/airlok"))
        self.write("opt/airlok/file", "")
        code = self.install()[0]
        self.assertEqual((code, self.failures()[-1]), (1, ("fetch", "dir_not_git")))

    def test_recipes(self):
        # Что каждый отказ server-base.sh и notify.sh пишет этот код, проверяет test_server_base.py и test_every_code_is_known.
        self.refused("preflight", "low_disk", env={"BASE_PACKAGES": 'die_as preflight/low_disk "мало места"'})
        for reason in sorted(SETUP):
            self.refused("packages", reason, env={"BASE_PACKAGES": "die_as %s причина" % reason})
        self.refused("docker", "docker_start", env={"BASE_DOCKER": "die_as docker_start причина"})
        self.refused("docker", "unknown", env={"BASE_DOCKER": "false"})
        self.refused("nginx", "nginx_config", env={"BASE_DOCKER": "install_mark step nginx; die_as nginx_config причина"})
        self.refused("certbot", "apt_failed", "--letsencrypt", env={"BASE_CERTBOT": "die_as apt_busy причина"})
        self.refused("connect", "service_failed", env={"NOTIFY": "die_as service_failed причина"})
        self.refused("connect", "dashboard_unreachable", env={"NOTIFY": "die_as dashboard_unreachable причина"})
        self.refused("docker", "unknown", code=137, env={"BASE_DOCKER": "kill -9 $$"})

    def test_mistake_in_allowed_repo(self):
        # Репозиторий разбирает strict.py, а он запускается только после пакетов.
        self.write("origin/recipes/strict.py", "import sys\nsys.exit('Ошибка: не похоже на репозиторий')\n")
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "x"], cwd=self.origin, check=True)
        self.refused("start", "bad_option", "--strict", "--allow-repo", "me")

    def test_clock_moved_back(self):
        self.script = self.patched(('((SECONDS < began))', '((SECONDS - 600 < began))'))
        self.refused("docker", "docker_start", env={"BASE_DOCKER": "die_as docker_start причина"})
        self.assertFalse([e for e in self.dash.events if "duration_sec" in e])

    def test_old_recipes_without_marks(self):
        self.refused("packages", "unknown", env={"BASE_PACKAGES": "exit 1"})

    def test_unknown_marks_are_ignored(self):
        self.refused("docker", "unknown", env={"BASE_DOCKER": "install_mark step 'a\"b'; install_mark чушь; install_mark; exit 1"})


class StrictTest(InstallCase):
    def minimal(self):
        self.assertTrue(self.dash.events)
        for e in self.dash.events:
            self.assertLessEqual(set(e), MINIMAL, "в строгом режиме — только шаг, статус и код")
        self.dash.events.clear()

    def test_flag(self):
        code, out, _ = self.install("--strict", "--allow-repo", "me/repo")
        self.assertEqual(code, 0)
        self.assertIn(": только шаг и код ошибки.", out)
        self.assertIn(("connect", "done"), self.seen())
        self.minimal()

    def test_command_with_mistake_is_strict_too(self):
        for opts in (("--foo", "--strict"), ("--strict=1",), ("--allow-repo", "me/repo")):
            self.assertEqual(self.install(*opts)[0], 1)
            self.assertEqual(self.failures(), [("start", "bad_option")])
            self.minimal()

    def test_busy_port_owner_stays_on_server(self):
        self.fake("ss", "echo 'LISTEN 0 511 *:443 *:* users:((\"caddy\",pid=8,fd=4))'")
        self.install("--strict")
        self.assertEqual(self.failures(), [("preflight", "ports_busy")])
        self.minimal()

    def test_server_already_strict(self):
        for policy in ("AIRLOK_MODE=strict\n", "AIRLOK_MODE = normal\n", ""):
            self.write("etc/airlok/policy.env", policy)
            self.install()
            self.minimal()

    def profile(self, *opts, policy=None, knows=True):
        """Что install.sh передал strict.py: рецепт пишет свои аргументы в файл."""
        self.script = self.patched(("! -e /usr/local/bin/airlokctl", "! -e " + self.origin))
        shutil.rmtree(os.path.join(self.tmp, "opt/airlok"), ignore_errors=True)
        path = os.path.join(self.tmp, "etc/airlok/policy.env")
        if policy is None:
            subprocess.run(["rm", "-f", path], check=True)
        else:
            self.write("etc/airlok/policy.env", policy)
        self.write("strict-args", "")
        self.write("origin/recipes/strict.py", "%s\nimport os, sys\nopen(os.environ['STATE'] + '/strict-args', 'w').write(' '.join(sys.argv[1:]))\n"
                   % ("# --profile" if knows else ""))
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "x", "--allow-empty"], cwd=self.origin, check=True)
        code, out, err = self.install(*opts)
        self.minimal() if "--strict" in opts or "--profile" in opts else self.dash.events.clear()
        with open(os.path.join(self.tmp, "strict-args"), encoding="utf-8") as f:
            return code, f.read(), out + err

    def test_profile_reaches_strict_py(self):
        for name in ("closed", "confirm"):
            self.assertEqual(self.profile("--strict", "--profile", name)[:2], (0, "enable --profile " + name))
        self.assertEqual(self.profile("--strict", "--profile", "confirm", "--allow-repo", "me/repo")[:2],
                         (0, "enable --profile confirm --allow-repo me/repo"))

    def test_command_without_profile_works_as_before(self):
        self.assertEqual(self.profile()[:2], (0, ""))
        self.assertEqual(self.profile("--strict")[:2], (0, "enable"))
        self.assertEqual(self.profile("--strict", knows=False)[:2], (0, "enable"))

    def test_second_run_keeps_rules_of_server(self):
        code, args, out = self.profile("--strict", "--profile", "confirm", policy="AIRLOK_MODE=strict\nPROFILE=closed\n")
        self.assertEqual((code, args), (0, "enable"))
        self.assertIn("правила остались прежними", out)
        self.assertEqual(self.profile("--strict", "--profile", "confirm", policy="AIRLOK_MODE=normal\n")[:2], (0, "enable --profile confirm"))

    def test_mistake_in_profile(self):
        for opts in (("--strict", "--profile"), ("--strict", "--profile", "custom"), ("--strict", "--profile", "--allow-repo"), ("--profile", "confirm")):
            code, args, _ = self.profile(*opts)
            self.assertEqual((code, args), (1, ""), opts)
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "opt/airlok")), opts)

    def test_old_recipes_do_not_know_profile(self):
        code, args, out = self.profile("--strict", "--profile", "confirm", knows=False)
        self.assertEqual((code, args), (1, ""))
        self.assertIn("recipes/update.sh", out)
        self.assertNotIn("Docker", out, "до пакетов дело не дошло")

    def test_careful_events_do_not_turn_strict_mode_on(self):
        # Осторожность — только в том, что отправляется. Без строгого режима --allow-repo — ошибка.
        for policy, code in (("AIRLOK_MODE=normal\n", 1), ("AIRLOK_MODE=strict\n", 0)):
            self.write("etc/airlok/policy.env", policy)
            self.assertEqual(self.install("--allow-repo", "me/repo")[0], code, policy)


class OffTest(InstallCase):
    def quiet(self, *opts, **kw):
        code, out, err = self.install(*opts, **kw)
        self.assertEqual((code, self.dash.raw, self.dash.install_id), (0, [], None), err)
        self.assertNotIn("AIRLOK_TELEMETRY", out)

    def test_off(self):
        for value in ("off", "OFF", "0", "no"):
            self.quiet(env={"AIRLOK_TELEMETRY": value})
        self.quiet("--strict", "--allow-repo", "me/repo", env={"AIRLOK_TELEMETRY": "off"})

    def test_empty_value_means_on(self):
        self.install(env={"AIRLOK_TELEMETRY": ""})
        self.assertTrue(self.dash.events)

    def test_without_number(self):
        for key in ("", KEY.lower(), KEY[:-1], KEY + "A", KEY[:-1] + '"', KEY[:-1] + "1"):
            self.quiet(env={"AIRLOK_INSTALL_ID": key, "AIRLOK_INSTALL_FD": "1"})


class NetworkTest(InstallCase):
    """Отправка не влияет на установку: тот же вывод, тот же код, почти то же время."""

    def same(self, limit, *opts, **kw):
        off = self.timed(*opts, **{**kw, "env": {**kw.get("env", {}), "AIRLOK_TELEMETRY": "off"}})
        shutil.rmtree(os.path.join(self.tmp, "opt", "airlok"), ignore_errors=True)
        on = self.timed(*opts, **kw)
        shutil.rmtree(os.path.join(self.tmp, "opt", "airlok"), ignore_errors=True)
        line = [s for s in on[0][1].splitlines(True) if "AIRLOK_TELEMETRY=off" in s]
        self.assertEqual(len(line), 1)
        self.assertEqual((on[0][0], on[0][1].replace(line[0], ""), on[0][2]), off[0])
        self.assertLess(on[1] - off[1], limit)
        return on[0][0]

    def timed(self, *opts, **kw):
        began = time.monotonic()
        code, out, err = self.install(*opts, **kw)
        took = time.monotonic() - began
        return (code, out, re.sub(r"after \d+ ms", "after N ms", err)), took

    def test_old_dashboard(self):
        self.dash.code = self.dash.token_code = 404
        self.assertEqual(self.same(1.5), 0)
        self.assertEqual(self.same(1.5, "--foo"), 1)

    def test_slow_dashboard(self):
        self.dash.delay = 20
        self.assertEqual(self.same(4), 0)
        self.assertEqual(self.same(4, env={"BASE_DOCKER": "exit 7"}), 7)

    def test_no_network(self):
        self.assertEqual(self.same(1.5, dashboard="http://127.0.0.1:9"), 1)

    def test_no_curl(self):
        self.script = self.patched(("\tcommand -v curl >/dev/null || return 0\n\t# До разбора", "\tcommand -v no-such-curl >/dev/null || return 0\n\t# До разбора"))
        code, out, _ = self.install()
        self.assertEqual((code, self.dash.raw), (0, []))
        self.assertNotIn("AIRLOK_TELEMETRY", out)

    def test_no_place_for_channel(self):
        self.fake("mktemp", "exit 1")
        code, out, _ = self.install()
        self.assertEqual((code, self.dash.raw), (0, []))
        self.assertNotIn("AIRLOK_TELEMETRY", out)


class InterruptTest(InstallCase):
    """Установку обрывают посреди рецепта и внутри $(…): там bash ведёт себя по-разному."""

    WAIT = 'touch "$STATE/reached"; sleep 5'
    CLONE = '[[ " $* " != *" clone "* ]] || { %s; }; exec %s "$@"' % (WAIT, shutil.which("git"))
    TOKEN = '[[ " $* " != *" -K "* ]] || { %s; }; exec %s "$@"' % (WAIT, shutil.which("curl"))

    def stop(self, sig, group, telemetry="on"):
        self.dash.events.clear()
        shutil.rmtree(os.path.join(self.tmp, "opt", "airlok"), ignore_errors=True)
        shutil.rmtree(os.path.join(self.tmp, "opt", "airlok.new"), ignore_errors=True)
        reached = os.path.join(self.tmp, "reached")
        p = self.start(env={"BASE_DOCKER": self.WAIT, "AIRLOK_TELEMETRY": telemetry})
        end = time.time() + 20
        while not os.path.exists(reached):
            self.assertLess(time.time(), end)
            time.sleep(0.02)
        time.sleep(0.2)
        began = time.monotonic()
        (os.killpg if group else os.kill)(p.pid, sig)
        code = p.wait(timeout=20)
        took = time.monotonic() - began
        left = self.alive(p)
        os.remove(reached)
        p.stdout.close()
        p.stderr.close()
        # Для shell убитый сигналом и вышедший с 128+N — одно и то же.
        return p, 128 - code if code < 0 else code, took, left

    def interrupted(self, step, sig, times=1):
        plain = self.stop(sig, group=True, telemetry="off")[1]
        self.assertEqual(plain, 128 + sig)
        for _ in range(times):
            _, code, took, left = self.stop(sig, group=True)
            self.assertEqual((self.failures(), code, left), ([(step, "interrupted")], plain, []), sig)
            self.assertLess(took, 3, "умирает сразу, а не в конце шага")

    def test_in_recipe(self):
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            self.interrupted("docker", sig)

    def test_while_token_is_checked(self):
        self.fake("curl", self.TOKEN)
        self.interrupted("token", signal.SIGINT)
        self.interrupted("token", signal.SIGHUP, times=8)

    def test_while_cloning(self):
        self.fake("git", self.CLONE)
        # С ключами, как на настоящем сервере.
        self.write("etc/airlok/allowed_signers", "release@airlok.ru ssh-ed25519 AAAA\n")
        self.interrupted("fetch", signal.SIGINT)
        self.interrupted("fetch", signal.SIGTERM)
        self.interrupted("fetch", signal.SIGHUP, times=8)

    def test_second_signal_does_not_cut_outcome(self):
        self.dash.delay = 1
        for first, second, pause in ((signal.SIGHUP, signal.SIGTERM, 0.3), (signal.SIGHUP, signal.SIGTERM, 0), (signal.SIGINT, signal.SIGINT, 0.3)):
            self.dash.events.clear()
            shutil.rmtree(os.path.join(self.tmp, "opt", "airlok"), ignore_errors=True)
            p = self.start(env={"BASE_DOCKER": self.WAIT})
            while not os.path.exists(os.path.join(self.tmp, "reached")):
                time.sleep(0.02)
            os.killpg(p.pid, first)
            time.sleep(pause)
            os.killpg(p.pid, second)
            # Успел ли установщик выйти сам до TERM, зависит от загрузки машины; итог обязан дойти и так, и так.
            self.assertIn(p.wait(timeout=20), (128 + first, -second))
            deadline = time.time() + 10
            while self.alive(p) and time.time() < deadline:
                time.sleep(0.1)
            self.assertEqual((self.failures(), self.alive(p)), ([("docker", "interrupted")], []))
            os.remove(os.path.join(self.tmp, "reached"))
            p.stdout.close()
            p.stderr.close()

    def test_term_only_to_installer(self):
        p, code, took, _ = self.stop(signal.SIGTERM, group=False)
        self.assertEqual(code, 128 + signal.SIGTERM)
        self.assertLess(took, 3)
        self.assertEqual(self.failures(), [("docker", "interrupted")])
        time.sleep(5)
        self.assertEqual(self.alive(p), [])

    def test_stuck_sender_does_not_hold_installer(self):
        self.script = self.patched(("\t\tend) break ;;\n", "\t\tend) sleep 30 ;;\n"))
        p = self.start("--foo")
        began = time.monotonic()
        self.assertEqual(p.wait(timeout=20), 1)
        self.assertLess(time.monotonic() - began, 6)
        os.killpg(p.pid, signal.SIGKILL)
        p.stdout.close()
        p.stderr.close()

    def test_kill_leaves_no_sender(self):
        self.script = self.patched(("read -r -t 5 what", "read -r -t 1 what"))
        p, code, _, _ = self.stop(signal.SIGKILL, group=False)
        self.assertEqual(code, 128 + signal.SIGKILL)
        time.sleep(6)
        self.assertEqual(self.alive(p), [])
        self.assertEqual(self.failures(), [("docker", "interrupted")])


class ContractTest(unittest.TestCase):
    """Каждая отметка в установщике и рецептах — из таблицы контракта."""

    def test_every_code_is_known(self):
        codes, steps = set(), set()
        for name, path in SCRIPTS.items():
            with open(path, encoding="utf-8") as f:
                s = f.read()
            steps |= set(re.findall(r"install_mark step (\S+)", s))
            found = set(re.findall(r'\bdie_as "?([a-z_/0-9]+)', s)) | set(re.findall(r"\b(?:token_)?code=([a-z_]+(?:/[a-z_]+)?)\b", s))
            codes |= found - {"yes", "no"}
        self.assertEqual(steps, set(CONTRACT))
        known = set().union(*CONTRACT.values())
        for code in codes:
            step, _, reason = code.rpartition("/")
            self.assertIn(reason, CONTRACT[step] if step else known, code)
        self.assertEqual({c.rpartition("/")[2] for c in codes}, known, "каждому коду контракта соответствует отказ")


if __name__ == "__main__":
    unittest.main()
