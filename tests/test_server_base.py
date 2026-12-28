"""server-base.sh и install.sh: apt занят, повторный запуск не переписывает настройки сервера.

python3 -m unittest discover tests
"""
import contextlib
import grp
import hashlib
import importlib.util
import io
import json
import os
import re
import signal
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
LIB = os.path.join(RECIPES, "lib.sh")
with open(os.path.join(RECIPES, "server-base.sh"), encoding="utf-8") as f:
    SRC = f.read()
with open(os.path.join(RECIPES, "..", "install.sh"), encoding="utf-8") as f:
    INSTALL_SRC = f.read()

spec = importlib.util.spec_from_file_location("serverbase", os.path.join(RECIPES, "serverbase.py"))
serverbase = importlib.util.module_from_spec(spec)
spec.loader.exec_module(serverbase)


def func(*names, src=SRC):
    """Текст функций server-base.sh: многострочных и в одну строку."""
    out = []
    for name in names:
        m = re.search(r"^%s\(\) \{\n.*?\n\}\n" % name, src, re.M | re.S) or re.search(r"^%s\(\) \{.*\}\n" % name, src, re.M)
        out.append(m.group(0))
    return "\n".join(out)


# Настоящие die и отметки install.sh; отметки идут в stdout, где их видно тесту.
DIE = func("die", "install_mark", "die_as", src=INSTALL_SRC)
MARKS = {"AIRLOK_INSTALL_FD": "1"}
SYSTEMS = re.search(r'^SUPPORTED_OS=".*"\n', INSTALL_SRC, re.M).group()
INSTALL_GIT = func("apt_reason", "apt_repair", "install_git", src=INSTALL_SRC)
FUNC = func("apt_install", "apt_repair", "apt_reason", "apt_update", "apt_lists_fresh")
# conf_set пишет через install -D, которого нет в BSD install на macOS.
PORTABLE_WRITE = ('write_if_changed() { local tmp; tmp=$(mktemp); cat >"$tmp"; '
                  'if [[ -f $1 ]] && cmp -s "$tmp" "$1"; then rm -f "$tmp"; return 1; fi; mv "$tmp" "$1"; }')


class AptCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bin = os.path.join(tmp.name, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(tmp.name, "apt.log")
        self.calls = os.path.join(tmp.name, "calls")
        self.fake("dpkg", "exit 0")
        # Без записи в calls: опрос состояния пакетов тестам не интересен.
        path = os.path.join(self.bin, "dpkg-query")
        with open(path, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n")
        os.chmod(path, 0o755)
        os.symlink("/usr/bin/env", os.path.join(self.bin, "sudo"))

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write('#!/bin/bash\necho "%s $*" >>"%s"\n%s\n' % (name, self.calls, body))
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    def called(self):
        with open(self.calls, encoding="utf-8") as f:
            return f.read().splitlines()


class AptInstallTest(AptCase):
    def setUp(self):
        super().setUp()
        self.stamp = os.path.join(os.path.dirname(self.bin), "state", "apt-lists.stamp")

    def install(self, wait=600):
        script = ('source "$1"; eval "$2"; APT_LOG=$3 APT_LOCK_WAIT=$4 APT_STAMPS=("$5") APT_FRESH_MINUTES=10; sleep() { :; }; '
                  'apt_install certbot certbot; echo done')
        return subprocess.run(["bash", "-c", script, "bash", LIB, FUNC, self.log, str(wait), self.stamp], capture_output=True,
                              text=True, env={**os.environ, **MARKS, "PATH": self.bin + os.pathsep + os.environ["PATH"]})

    def fresh_stamp(self, age=0):
        os.makedirs(os.path.dirname(self.stamp), exist_ok=True)
        open(self.stamp, "w").close()
        t = time.time() - age
        os.utime(self.stamp, (t, t))

    def test_update_leaves_stamp(self):
        self.fake("python3", "exit 0")
        self.fake("apt-get", "exit 0")
        self.assertEqual(self.install().stdout, "done\n")
        self.assertTrue(os.path.exists(self.stamp))

    def test_fresh_lists_are_not_downloaded_again(self):
        self.fresh_stamp()
        self.fake("python3", "exit 0")
        self.fake("apt-get", "exit 0")
        self.assertEqual(self.install().stdout, "done\n")
        self.assertEqual([c for c in self.called() if c.startswith("apt-get")], ["apt-get install -y -qq certbot"])

    def test_old_lists_are_downloaded(self):
        self.fresh_stamp(age=3600)
        self.fake("python3", "exit 0")
        self.fake("apt-get", "exit 0")
        self.install()
        self.assertEqual([c.split()[1] for c in self.called() if c.startswith("apt-get")], ["update", "install"])

    def test_failure_with_fresh_lists_is_retried_with_update(self):
        self.fresh_stamp()
        self.fake("python3", "exit 0")
        self.fake("apt-get", 'grep -q "apt-get update" "%s" && exit 0\n'
                  "echo 'E: Unable to locate package certbot'; exit 100" % self.calls)
        out = self.install()
        self.assertEqual(out.stdout, "done\n", out.stderr)
        self.assertEqual([c.split()[1] for c in self.called() if c.startswith("apt-get")], ["install", "update", "install"])

    def test_waits_for_lock_before_apt(self):
        self.fake("python3", "exit 0")
        self.fake("apt-get", "exit 0")
        out = self.install()
        self.assertEqual(out.stdout, "done\n", out.stderr)
        calls = self.called()
        self.assertTrue(calls[0].startswith("python3 ") and calls[0].endswith("wait-lock 600"), calls[0])
        self.assertEqual([c.split()[0] for c in calls[1:]], ["apt-get", "dpkg", "apt-get"])

    def test_timeout_is_explained_and_apt_does_not_run(self):
        self.fake("python3", "exit 3")
        self.fake("apt-get", "exit 0")
        out = self.install()
        self.assertEqual(out.returncode, 1)
        self.assertIn("занята другой установкой уже 10 мин", out.stderr)
        self.assertTrue(out.stdout.endswith("fail apt_busy\n"), out.stdout)
        self.assertFalse([c for c in self.called() if c.startswith("apt-get")])

    def test_lock_taken_after_check_is_retried(self):
        self.fake("python3", "exit 0")
        self.fake("apt-get", 'grep -q "wait-lock" "%s" && [[ $(grep -c "^python3" "%s") -ge 2 ]] && exit 0\n'
                  "echo 'E: Could not get lock /var/lib/apt/lists/lock'; exit 100" % (self.calls, self.calls))
        out = self.install()
        self.assertEqual(out.stdout, "done\n", out.stderr)
        self.assertEqual(len([c for c in self.called() if c.startswith("python3")]), 2)

    def test_lock_still_taken_at_deadline_is_explained(self):
        self.fake("python3", "exit 0")
        self.fake("apt-get", "echo 'E: Unable to acquire the dpkg frontend lock'; exit 100")
        out = self.install(wait=0)
        self.assertEqual(out.returncode, 1)
        self.assertIn("занята другой установкой", out.stderr)
        self.assertEqual(out.stdout, "fail apt_busy\n")

    def test_other_apt_failure_points_to_log(self):
        self.fake("python3", "exit 0")
        self.fake("apt-get", "echo 'E: Failed to fetch'; exit 100")
        out = self.install()
        self.assertEqual(out.returncode, 1)
        self.assertIn("не удалось установить certbot: пакеты не скачались", out.stderr)
        self.assertEqual(out.stdout, "fail apt_failed\n")
        self.assertIn(self.log, out.stderr)
        self.assertEqual(len([c for c in self.called() if c.startswith("python3")]), 1, "сбой не из-за блокировки не повторяем")

    def test_interrupted_install_is_finished_first(self):
        self.fake("python3", "exit 0")
        self.fake("apt-get", "exit 0")
        self.assertEqual(self.install().stdout, "done\n")
        self.assertEqual([c for c in self.called() if not c.startswith("python3")],
                         ["apt-get update -qq", "dpkg --force-confdef --force-confold --configure -a", "apt-get install -y -qq certbot"])

    def test_missing_dependencies_are_fetched_without_removing_packages(self):
        self.fake("python3", "exit 0")
        self.fake("dpkg", "echo 'dpkg: dependency problems prevent configuration'; exit 1")
        self.fake("apt-get", "exit 0")
        self.assertEqual(self.install().stdout, "done\n")
        self.assertIn("apt-get install -y -qq --no-remove --fix-broken", self.called())

    def test_half_unpacked_package_is_reinstalled(self):
        self.fake("python3", "exit 0")
        self.fake("apt-get", "exit 0")
        self.fake("dpkg-query", "printf 'ok bash\\nreinstreq distro-info-data\\nreinstreq nginx\\n'")
        self.assertEqual(self.install().stdout, "done\n")
        calls = self.called()
        repair = calls.index("apt-get install -y -qq --no-remove --reinstall distro-info-data nginx")
        self.assertLess(repair, calls.index("dpkg --force-confdef --force-confold --configure -a"))

    def test_dpkg_lock_is_waited_for(self):
        self.fake("python3", "exit 0")
        self.fake("dpkg", "echo 'dpkg: error: dpkg frontend lock was locked by another process with pid 7'; exit 2")
        self.fake("apt-get", '[[ $(grep -c "install -y -qq certbot" "%s") -ge 2 || $1 == update ]] && exit 0; exit 100' % self.calls)
        out = self.install()
        self.assertEqual(out.stdout, "done\n", out.stderr)

    def test_failed_check_does_not_stop_install(self):
        self.fake("python3", "exit 127")
        self.fake("apt-get", "exit 0")
        self.assertEqual(self.install().stdout, "done\n")


class InstallGitTest(AptCase):
    def install(self, func=INSTALL_GIT):
        script = 'sleep() { :; }; eval "$1"; install_git; echo done'
        return subprocess.run(["bash", "-c", script, "bash", DIE + func], capture_output=True, text=True,
                              env={**os.environ, **MARKS, "PATH": self.bin + os.pathsep + os.environ["PATH"]})

    def test_installs_when_apt_is_free(self):
        self.fake("apt-get", "exit 0")
        self.assertEqual(self.install().stdout, "done\n")
        self.assertEqual(self.called(), ["apt-get update -qq", "dpkg --force-confdef --force-confold --configure -a", "apt-get install -y -qq git"])

    def test_retries_while_apt_is_busy(self):
        self.fake("apt-get", '[[ $(grep -c update "%s") -ge 3 ]] && exit 0\n'
                  "echo 'E: Could not get lock /var/lib/apt/lists/lock'; exit 100" % self.calls)
        out = self.install()
        self.assertIn("ждём", out.stdout)
        self.assertEqual(out.stdout.count("ждём"), 1, "просим подождать один раз")
        self.assertTrue(out.stdout.endswith("done\n"), out.stderr)

    def test_gives_up_when_deadline_passes(self):
        self.fake("apt-get", "echo 'E: Unable to acquire the dpkg frontend lock'; exit 100")
        out = self.install(func=INSTALL_GIT.replace("SECONDS + 600", "SECONDS"))
        self.assertEqual(out.returncode, 1)
        self.assertIn("занята другой установкой уже 10 мин", out.stderr)
        self.assertTrue(out.stdout.endswith("fail apt_busy\n"), out.stdout)

    def test_other_failure_is_not_retried(self):
        self.fake("apt-get", "echo 'E: Failed to fetch'; exit 100")
        out = self.install()
        self.assertEqual(out.returncode, 1)
        self.assertIn("не удалось поставить git: пакеты не скачались", out.stderr)
        self.assertEqual(out.stdout, "fail apt_failed\n")
        self.assertEqual(len(self.called()), 1)


class AptReasonTest(unittest.TestCase):
    def reason(self, text):
        return subprocess.run(["bash", "-c", 'eval "$1"; apt_reason "$2"', "bash", func("apt_reason"), text],
                              capture_output=True, text=True, check=True).stdout

    def test_known_causes_have_advice(self):
        for text, want in (
            ("E: You don't have enough free space in /var/cache/apt/archives/.", "кончилось место"),
            ("dpkg: error: failed to write: No space left on device", "кончилось место"),
            ("Temporary failure resolving 'archive.ubuntu.com'", "нет интернета"),
            ("E: Unable to locate package docker.io", "universe"),
            ("The following packages have unmet dependencies:", "--fix-broken install"),
            ("fork: Cannot allocate memory", "не хватило памяти"),
            ("что-то новое", "в строках выше"),
        ):
            out = self.reason(text)
            self.assertIn(want, out, text)
            self.assertIn("запустите команду ещё раз", out, text)


class CheckServerTest(AptCase):
    """Проверки до установки: подходит ли сервер."""
    SHARED = ("check_os", "os_title", "os_names", "check_resources", "port_program", "port_owner", "port_busy", "docker_holder", "swarm_worker", "swarm_service", "apt_reason", "apt_repair",
              "pkg_installed", "iptables_package", "check_firewall")

    def setUp(self):
        super().setUp()
        self.root = os.path.dirname(self.bin)
        self.started = os.path.join(self.root, "setup-started")
        self.os_release("ubuntu", "24.04", "Ubuntu 24.04.3 LTS")
        self.server()
        self.fake("docker", "exit 1")
        self.fake("dpkg-query", "exit 1")

    def os_release(self, id_, version, name):
        with open(os.path.join(self.root, "os-release"), "w", encoding="utf-8") as f:
            f.write('ID=%s\nPRETTY_NAME="%s"\n%s' % (id_, name, 'VERSION_ID="%s"\n' % version if version else ""))

    def server(self, mem=2000, disk=20000, ss=""):
        with open(os.path.join(self.root, "meminfo"), "w", encoding="utf-8") as f:
            f.write("MemTotal: %d kB\n" % (mem * 1024))
        self.fake("df", "printf 'Filesystem 1M Used Available\\n/dev/sda 1 1 %d 1 /\\n'" % disk)
        self.fake("ss", "printf '%%s\\n' '%s'" % ss if ss else "exit 0")

    def check(self):
        funcs = func(*self.SHARED, src=INSTALL_SRC).replace("/etc/os-release", self.root + "/os-release") \
            .replace("/proc/meminfo", self.root + "/meminfo").replace("/var/lib/airlok/setup-started", self.started)
        script = 'set -euo pipefail; eval "$1"; check_os; check_resources; check_firewall; echo "$SERVER_FACTS"'
        return subprocess.run(["bash", "-c", script, "bash", DIE + SYSTEMS + funcs], capture_output=True, text=True,
                              env={**os.environ, **MARKS, "PATH": self.bin + os.pathsep + os.environ["PATH"]})

    def refused(self, code, *parts):
        out = self.check()
        self.assertEqual(out.stdout, "fail %s\n" % code)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertEqual(out.stderr.count("\n"), 1, "причина — одной строкой: " + out.stderr)
        for part in parts:
            self.assertIn(part, out.stderr)

    def test_same_functions_in_installer_and_recipe(self):
        for name in self.SHARED:
            self.assertEqual(func(name, src=INSTALL_SRC), func(name), name)
        with open(LIB, encoding="utf-8") as f:
            lib = f.read()
        for name in ("install_mark", "die_as"):
            self.assertEqual(func(name, src=INSTALL_SRC), func(name, src=lib), name)

    def test_good_server(self):
        out = self.check()
        self.assertEqual(out.stdout, "Ubuntu 24.04, 2000 МБ памяти, 20000 МБ на диске\n", out.stderr)

    def test_debian(self):
        self.os_release("debian", "13", "Debian GNU/Linux 13 (trixie)")
        self.assertEqual(self.check().stdout, "Debian 13, 2000 МБ памяти, 20000 МБ на диске\n")
        self.fake("dpkg-query", '[[ $3 != netfilter-persistent ]] || printf "ii "')
        self.refused("preflight/iptables_rules", "netfilter-persistent")

    def test_recipe_takes_the_list_from_the_installer(self):
        line = re.search(r"^SUPPORTED_OS=.*\n", SRC, re.M).group()
        for folder, want in ((RECIPES, SYSTEMS), ("/nonexistent/recipes", 'SUPPORTED_OS=""\n')):
            out = subprocess.run(["bash", "-c", 'set -euo pipefail; RECIPES_DIR=$1; %secho "SUPPORTED_OS=\\"$SUPPORTED_OS\\""' % line, "bash", os.path.realpath(folder)],
                                 capture_output=True, text=True)
            self.assertEqual((out.returncode, out.stdout), (0, want), out.stderr)

    def test_advice_without_sudo(self):
        os.unlink(os.path.join(self.bin, "sudo"))
        for tool in ("awk", "sed", "grep", "bash"):
            os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        script = 'PATH=$2; eval "$1"; die_as start/x "sudo не ответил: выполните sudo a && b | sudo tee c (sudo d). --ai-sudo и --ai-bypass, через sudo"'
        with open(LIB, encoding="utf-8") as f:
            colors = 'C_RED="" C_0="";' + func("die", "install_mark", "die_as", src=f.read())
        for source in (DIE, colors):
            out = subprocess.run([shutil.which("bash"), "-c", script, "bash", source, self.bin], capture_output=True, text=True)
            self.assertEqual(out.stderr, "Ошибка: sudo не ответил: выполните a && b | tee c (d). --ai-sudo и --ai-bypass, через sudo\n")

    def test_other_system_is_named(self):
        self.os_release("debian", "12", "Debian GNU/Linux 12 (bookworm)")
        self.refused("preflight/os_version", "Airlok ставится на Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04 и Debian 13, а здесь Debian GNU/Linux 12 (bookworm) — в ней слишком старый Docker Compose: переустановите")
        self.os_release("debian", "", "Debian GNU/Linux forky/sid")
        self.refused("preflight/os_version", "а здесь Debian GNU/Linux forky/sid: переустановите")
        self.os_release("ubuntu", "20.04", "Ubuntu 20.04.6 LTS")
        self.refused("preflight/os_version", "а здесь Ubuntu 20.04.6 LTS")
        self.os_release("ubuntu", "24.0", "Ubuntu 24.0")
        self.refused("preflight/os_version")
        self.os_release("arch", "", "Arch Linux")
        self.refused("start/os_unsupported", "а здесь Arch Linux")

    def test_small_server(self):
        self.server(mem=480)
        self.refused("preflight/low_memory", "а здесь 480 МБ", "увеличьте память")
        self.server(disk=3000)
        self.refused("preflight/low_disk", "а здесь 3000 МБ", "увеличьте диск")

    def test_interrupted_install_does_not_fail_on_disk_it_used_itself(self):
        self.server(disk=3000)
        open(self.started, "w").close()
        self.assertEqual(self.check().returncode, 0)

    def test_busy_port_names_program(self):
        line = 'LISTEN 0 511 %s 0.0.0.0:* users:(("%s",pid=812,fd=4),("%s",pid=813,fd=4))'
        for prog, owner, addr, want in (
            ("apache2", "apache2", "*:80", ("порт 80 ", "Apache", "systemctl disable --now apache2")),
            ("caddy", "caddy", "[::]:443", ("порт 443 ", "Caddy")),
            ("docker-proxy", "docker-proxy", "0.0.0.0:80", ("контейнер Docker", "publish=80")),
            ("dockerd", "docker-proxy", "*:443", ("контейнер Docker", "publish=443")),
            ("xray-linux-amd6", "xray", "*:443", ("VPN (xray-linux-amd6)", "другой порт")),
            ("3x-ui", "x-ui", "*:443", ("VPN (3x-ui)",)),
            ("traefik", "traefik", "*:443", ("программа traefik",)),
            ("lighttpd", "other", "0.0.0.0:80", ("программа lighttpd",)),
        ):
            self.server(ss=line % (addr, prog, prog))
            self.refused("preflight/ports_busy " + owner, *want)
            self.assertNotIn("pid=", self.check().stderr, "сырой вывод ss человеку не показываем")
        self.server(ss="LISTEN 0 511 0.0.0.0:80 0.0.0.0:*")
        self.refused("preflight/ports_busy other", "другая программа", "ss -tlnp")

    def test_rules_of_the_person_are_named_before_the_token(self):
        self.fake("dpkg-query", '[[ $3 != iptables-persistent ]] || printf "ii "')
        self.refused("preflight/iptables_rules", "iptables-persistent", "FIREWALL=off")

    def test_nginx_does_not_block(self):
        self.server(ss='LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1,fd=6))')
        self.assertEqual(self.check().returncode, 0)


class TempFolderTest(AptCase):
    def test_projects_are_not_unpacked_into_memory(self):
        for fstype, preset, want in (("tmpfs", None, "/var/tmp"), ("", None, ""), ("tmpfs", "/own", "/own")):
            self.fake("findmnt", "echo '%s'" % fstype)
            env = {**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], "TMPDIR": preset or ""}
            out = subprocess.run(["bash", "-c", 'source "$1"; echo "${TMPDIR:-}"', "bash", LIB], capture_output=True, text=True, env=env)
            self.assertEqual(out.stdout.strip(), want, (fstype, preset, out.stderr))


class TokenTest(AptCase):
    """Токен проверяется до установки, а не через несколько минут."""
    GOOD = "airlok_srv_" + "a" * 43

    def token(self, value, code=204, body="", install_id=""):
        # curl печатает код ответа по -w, а свою ошибку — в stderr.
        self.fake("curl", "cat >'%s/stdin'; %s printf '\\n%s\\n'" % (os.path.dirname(self.bin), body, code))
        script = ('set -euo pipefail; sleep() { :; }; eval "$1"; '
                  'dashboard=https://d.ru token=$2 install_id=$3; token_ok || die_as "$token_code" "$token_problem"')
        return subprocess.run(["bash", "-c", script, "bash", DIE + func("token_ok", src=INSTALL_SRC), value, install_id], capture_output=True, text=True,
                              env={**os.environ, **MARKS, "PATH": self.bin + os.pathsep + os.environ["PATH"]})

    def curls(self):
        return [c for c in self.called() if c.startswith("curl")] if os.path.exists(self.calls) else []

    def sent(self):
        with open(os.path.join(os.path.dirname(self.bin), "stdin"), encoding="utf-8") as f:
            return f.read()

    def test_accepted(self):
        out = self.token(self.GOOD)
        self.assertEqual((out.returncode, out.stderr), (0, ""))
        self.assertIn("токен принят", out.stdout)
        self.assertNotIn(self.GOOD, "".join(self.curls()), "токена нет в аргументах: они видны в ps")
        self.assertIn('url = "https://d.ru/install/v1/token"', self.sent())
        self.assertIn("Authorization: Bearer " + self.GOOD, self.sent())
        self.assertNotIn("X-Airlok-Install", self.sent())

    def test_other_server(self):
        key = "K3VQ7M2XJ5TB4ZC6WN2YRA5HDE"
        out = self.token(self.GOOD, code=409, install_id=key)
        self.assertEqual((out.returncode, out.stdout), (1, "fail token_other_server\n"))
        self.assertIn("это токен другого сервера", out.stderr)
        self.assertIn('header = "X-Airlok-Install: %s"' % key, self.sent())
        self.assertNotIn(key, "".join(self.curls()), "номера нет в аргументах")

    def test_wrong_format_is_refused_without_network(self):
        for bad in ("", "airlok_srv_short", "sudo bash -c", "ghp_" + "a" * 40, self.GOOD + '"'):
            out = self.token(bad)
            self.assertEqual(out.returncode, 1, bad)
            self.assertIn("токен", out.stderr)
            self.assertEqual(out.stdout, "fail %s\n" % ("token_format" if bad else "token_empty"))
        self.assertEqual(self.curls(), [])

    def test_rejected(self):
        out = self.token(self.GOOD, code=401)
        self.assertEqual(out.returncode, 1)
        self.assertIn("Выпустить новую команду", out.stderr)
        self.assertEqual(out.stdout, "fail token_rejected\n")
        self.assertEqual(len(self.curls()), 1)

    def test_old_dashboard_and_its_failures_do_not_stop_install(self):
        for code in (404, 200, 429, 502):
            out = self.token(self.GOOD, code=code)
            self.assertEqual((out.returncode, out.stdout, out.stderr), (0, "", ""), code)

    def test_no_connection(self):
        out = self.token(self.GOOD, code="000", body="echo 'curl: (6) Could not resolve host: d.ru' >&2;")
        self.assertEqual(out.returncode, 1)
        self.assertIn("не может связаться с дашбордом https://d.ru (curl: (6) Could not resolve host: d.ru)", out.stderr)
        self.assertEqual(out.stdout, "fail dashboard_unreachable\n")
        self.assertEqual(len(self.curls()), 3)


class PreflightTest(AptCase):
    """Те же проверки в рецепте: у обновления агента их почти нет, а правила файрвола смотрит только он."""

    def setUp(self):
        super().setUp()
        self.root = os.path.dirname(self.bin)
        self.os_release("24.04")
        self.put("meminfo", "MemTotal: %d kB\n" % (2000 * 1024))
        self.fake("df", "printf 'Filesystem 1M Used Available\\n/dev/sda 1 1 20000 1 /\\n'")
        self.fake("ss", "exit 0")
        self.fake("dpkg-query", '[[ $3 == "${KEEPS:-}" ]] && printf "${STATE:-ii }"')
        self.fake("docker", "exit 1")

    def put(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as f:
            f.write(text)

    def os_release(self, version, name="ubuntu"):
        self.put("os-release", 'ID=%s\nVERSION_ID="%s"\n' % (name, version))

    def run_funcs(self, names, command, **env):
        funcs = func(*names).replace("/etc/os-release", self.root + "/os-release").replace("/proc/meminfo", self.root + "/meminfo") \
            .replace("/etc/airlok", self.root).replace("/etc/nginx", self.root).replace("/var/lib/airlok", self.root)
        script = 'source "$1"; eval "$2"; DASHBOARD_CONF=$3/dashboard.env SERVER_CONF=$3/server.env; ' + command
        return subprocess.run(["bash", "-c", script, "bash", LIB, funcs, self.root], capture_output=True, text=True,
                              env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], **env})

    def preflight(self, first_run="yes", **env):
        return self.run_funcs((*CheckServerTest.SHARED, "preflight"), SYSTEMS.strip() + "; FIRST_RUN=%s; preflight" % first_run, **env)

    def test_good_server(self):
        out = self.preflight()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("Ubuntu 24.04, 2000 МБ памяти, 20000 МБ на диске", out.stdout)

    def test_busy_port(self):
        line = 'LISTEN 0 4096 0.0.0.0:%d 0.0.0.0:* users:(("%s",pid=812,fd=4))'
        self.fake("ss", "echo '%s'; echo '%s'" % (line % (80, "nginx"), line % (443, "docker-proxy")))
        out = self.preflight()
        self.assertEqual(out.returncode, 1)
        for part in ("порт 443 ", "publish=443", "docker update --restart no ИМЯ, затем sudo docker stop ИМЯ"):
            self.assertIn(part, out.stderr)
        self.assertEqual(self.preflight("no").returncode, 0, "обновлению занятый порт не мешает")
        self.fake("ss", "echo '%s'" % (line % (443, "dockerd")))
        self.assertIn("publish=443", self.preflight().stderr, "без docker-proxy порт держит сам Docker")
        self.fake("ss", "echo '%s'" % (line % (80, "caddy")))
        self.assertIn("веб-сервер Caddy", self.preflight().stderr)
        self.fake("ss", "echo '%s'" % (line % (80, "nginx")))
        self.assertEqual(self.preflight().returncode, 0)

    def test_port_of_swarm_service(self):
        """docker stop тут не помогает: Swarm запускает задачу заново."""
        for holder, answer in (("docker-proxy", '[[ $1 != ps ]] || echo web'),
                               ("dockerd", 'case "$1 $2" in "service ls") echo id1; echo id2 ;; "service inspect") [[ $* == *"PublishedPort 443"*tcp*id1*id2 ]] && echo web ;; esac')):
            with self.subTest(holder=holder):
                self.fake("ss", """echo 'LISTEN 0 4096 *:443 *:* users:(("%s",pid=812,fd=4))'""" % holder)
                self.fake("docker", answer)
                err = self.preflight().stderr
                for part in ("порт 443 ", "Swarm web", "docker service scale web=0", "docker service rm web"):
                    self.assertIn(part, err)
                self.assertNotIn("docker stop", err)

    def test_port_of_swarm_on_a_worker_node(self):
        self.fake("ss", """echo 'LISTEN 0 4096 *:80 *:* users:(("dockerd",pid=812,fd=4))'""")
        info = 'case "$*" in info*) echo "active false" ;; '
        manager = "только на управляющем сервере"
        self.fake("docker", info + "ps*) ;; *) exit 1 ;; esac")
        self.assertRegex(self.preflight().stderr, "служба Docker Swarm. Остановить её можно %s.*scale ИМЯ=0" % manager)
        self.fake("docker", info + "'ps -q'*) echo c1 ;; ps*) echo web ;; *) exit 1 ;; esac")
        self.assertRegex(self.preflight().stderr, "служба Docker Swarm web. Остановить её можно %s.*scale web=0" % manager)
        self.fake("docker", info + "'ps -q'*) echo c1 ;; ps*) echo ;; *) exit 1 ;; esac")
        self.assertIn("занимает контейнер Docker", self.preflight().stderr, "обычный контейнер на том же сервере")

    def test_rules_of_the_person_are_not_lost(self):
        for package in ("iptables-persistent", "netfilter-persistent"):
            out = self.preflight(KEEPS=package)
            self.assertEqual(out.returncode, 1, out.stdout)
            for part in (package, "FIREWALL=off", "/etc/iptables"):
                self.assertIn(part, out.stderr)
            self.assertIn(package, self.preflight(KEEPS=package, STATE="hi ").stderr, "заморожен через apt-mark hold")
            self.assertEqual(self.preflight(KEEPS=package, STATE="rc ").returncode, 0, "удалён, остались настройки")
            self.assertEqual(self.preflight(KEEPS=package, AIRLOK_FIREWALL="off").returncode, 0)
            self.assertEqual(self.preflight("no", KEEPS=package).returncode, 0, "обновление агента не останавливается")
        self.put("server.env", "FIREWALL=off\n")
        self.assertEqual(self.preflight(KEEPS="iptables-persistent").returncode, 0, "человек уже отказался от ufw")
        os.unlink(os.path.join(self.root, "server.env"))
        self.os_release("22.04")
        self.assertEqual(self.preflight(KEEPS="iptables-persistent").returncode, 0, "там ufw с ними уживается")

    def test_choice_of_firewall_is_not_an_installation(self):
        for state, want in ((None, False), ("FIREWALL=off\n", False), ("FIREWALL=airlok\n", True), ("FIREWALL=off\nLETSENCRYPT=1\n", True)):
            if state is not None:
                self.put("server.env", state)
            self.assertEqual(self.run_funcs(("installed_before",), "installed_before").returncode == 0, want, state)


OURS = {"log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}, "live-restore": True}
# daemon.json, который писал server-base.sh прежних версий.
OLD_AIRLOK = {**OURS, "no-new-privileges": True}


class DaemonMergeTest(unittest.TestCase):
    def test_empty_gets_log_rotation_and_live_restore(self):
        self.assertEqual(serverbase.merge_daemon({}), OURS)
        self.assertEqual(serverbase.merge_daemon({}, no_new_privileges=True), OLD_AIRLOK)

    def test_own_settings_are_kept(self):
        conf = {"data-root": "/mnt/docker", "registry-mirrors": ["https://mirror.gcr.io"], "dns": ["1.1.1.1"]}
        self.assertEqual(serverbase.merge_daemon(conf), {**conf, **OURS})
        self.assertNotIn("log-opts", conf, "аргумент не меняется")

    def test_own_log_driver_is_not_touched(self):
        conf = {"log-driver": "journald"}
        self.assertEqual(serverbase.merge_daemon(conf), {"log-driver": "journald", "live-restore": True})

    def test_own_log_opts_win(self):
        merged = serverbase.merge_daemon({"log-opts": {"max-size": "100m"}})
        self.assertEqual(merged["log-opts"], {"max-size": "100m", "max-file": "3"})

    def test_explicit_live_restore_off_and_swarm(self):
        self.assertFalse(serverbase.merge_daemon({"live-restore": False})["live-restore"])
        self.assertNotIn("live-restore", serverbase.merge_daemon({}, swarm=True), "в swarm Docker с live-restore не стартует")

    def test_keys_set_by_dockerd_flags_are_skipped(self):
        flags = "{ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd --log-driver=journald --live-restore -H fd:// }"
        self.assertEqual(serverbase.merge_daemon({}, flags), {})

    def test_existing_no_new_privileges_stays(self):
        self.assertEqual(serverbase.merge_daemon(OLD_AIRLOK), OLD_AIRLOK)


class DaemonFileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "docker", "daemon.json")

    def write(self, text, mode=0o644):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(self.path, mode)

    def read(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read()

    def merge(self, **kw):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return serverbase.daemon_json(self.path, kw.get("flags", ""), kw.get("swarm", False), kw.get("nnp", False))

    def test_missing_file_is_created_and_second_run_changes_nothing(self):
        self.assertEqual(self.merge(), 0)
        self.assertEqual(json.loads(self.read()), OURS)
        before = self.read()
        self.assertEqual(self.merge(), serverbase.EXIT_UNCHANGED)
        self.assertEqual(self.read(), before)

    def test_mirrors_and_mode_survive(self):
        self.write('{"registry-mirrors": ["https://mirror.gcr.io"], "data-root": "/mnt/docker"}', 0o600)
        self.assertEqual(self.merge(), 0)
        conf = json.loads(self.read())
        self.assertEqual(conf["registry-mirrors"], ["https://mirror.gcr.io"])
        self.assertEqual(conf["data-root"], "/mnt/docker")
        self.assertEqual(conf["log-opts"], OURS["log-opts"])
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_old_airlok_file_is_left_alone(self):
        text = '{\n  "log-driver": "json-file",\n  "log-opts": { "max-size": "10m", "max-file": "3" },\n  "no-new-privileges": true,\n  "live-restore": true\n}\n'
        self.write(text)
        self.assertEqual(self.merge(), serverbase.EXIT_UNCHANGED)
        self.assertEqual(self.read(), text, "форматирование не меняем, Docker не перезапускается")

    def test_broken_json_is_not_touched(self):
        for text in ('{"data-root": "/mnt/docker",}', '["not", "object"]'):
            self.write(text)
            self.assertEqual(self.merge(), serverbase.EXIT_NOT_JSON)
            self.assertEqual(self.read(), text)


SS_TCP = """LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*
LISTEN 0 511 0.0.0.0:80 0.0.0.0:*
LISTEN 0 4096 127.0.0.1:3000 0.0.0.0:*
LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*
LISTEN 0 4096 [::1]:5432 [::]:*
LISTEN 0 4096 [::ffff:127.0.0.1]:6379 *:*
LISTEN 0 4096 *:8443 *:*
LISTEN 0 4096 [::]:22 [::]:*
LISTEN 0 4096 203.0.113.5:2053 0.0.0.0:*
LISTEN 0 4096 0.0.0.0:5355 0.0.0.0:*
LISTEN 0 4096 [::]:5355 [::]:*
"""
SS_UDP = """UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*
UNCONN 0 0 127.0.0.54:53 0.0.0.0:*
UNCONN 0 0 [fe80::1%eth0]:546 [::]:*
UNCONN 0 0 [::]:51820 [::]:*
UNCONN 0 0 0.0.0.0:5355 0.0.0.0:*
UNCONN 0 0 203.0.113.5%eth0:68 0.0.0.0:*
UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*
"""


class PortsTest(unittest.TestCase):
    def test_ssh_ports_from_sshd_and_socket(self):
        sshd = "port 22\nport 2222\nlistenaddress 0.0.0.0:2200\naddressfamily any\n"
        self.assertEqual(serverbase.ssh_ports(sshd, "[::]:2222 (Stream) 0.0.0.0:2022 (Stream)"), [22, 2022, 2200, 2222])
        self.assertEqual(serverbase.ssh_ports("", ""), [22], "без sshd -T не закрываем стандартный порт")

    def test_listening_ports_skip_localhost_and_system_services(self):
        """5355 на чистой Debian 13 слушает systemd-resolved, 68 — получатель адреса по DHCP: снаружи они не нужны никому."""
        self.assertEqual(serverbase.listening_ports(SS_TCP, SS_UDP),
                         ["22/tcp", "80/tcp", "2053/tcp", "8443/tcp", "51820/udp"])
        self.assertEqual(serverbase.listening_ports("LISTEN 0 5 0.0.0.0:68 0.0.0.0:*\n", "UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n"), ["53/udp", "68/tcp"],
                         "программы человека на тех же номерах остаются")


class FirewallTest(AptCase):
    def setUp(self):
        super().setUp()
        self.conf = os.path.join(os.path.dirname(self.bin), "server.env")
        self.status = os.path.join(os.path.dirname(self.bin), "ufw-status")
        self.fake("ufw", '[[ $1 == status ]] && cat "%s"; exit 0' % self.status)
        self.fake("sshd", "printf 'port 22\\nport 2222\\n'")
        self.fake("systemctl", "echo inactive; exit 3")
        self.fake("ss", 'case "$*" in *-tln*) printf %%s "%s" ;; *-uln*) printf %%s "%s" ;; esac' % (SS_TCP, SS_UDP))

    def run_firewall(self, first_run, active=False, state=None, setup="", **env):
        with open(self.status, "w") as f:
            f.write("Status: active\n\nTo Action From\n" if active else "Status: inactive\n")
        if state:
            with open(self.conf, "w") as f:
                f.write("LETSENCRYPT=1\nFIREWALL=%s\n" % state)
        script = 'source "$1"; eval "$2"; %s; SERVER_CONF=$3 FIRST_RUN=$4 SERVER_OS=ubuntu-24.04; %s firewall' % (PORTABLE_WRITE, setup)
        out = subprocess.run(["bash", "-c", script, "bash", LIB, func("firewall", "ufw_run", "docker_ports", "pkg_installed", "iptables_package"), self.conf, "yes" if first_run else "no"],
                             capture_output=True, text=True, env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], **env})
        self.assertEqual(out.returncode, 0, out.stderr)
        return out

    def ufw(self):
        return [c[len("ufw "):] for c in self.called() if c.startswith("ufw ") and c != "ufw status"]

    def state(self):
        with open(self.conf) as f:
            return f.read()

    def test_first_run_keeps_listening_ports_open(self):
        out = self.run_firewall(first_run=True)
        calls = self.ufw()
        allowed = [c.split()[1] for c in calls if c.startswith("allow ")]
        self.assertEqual(allowed, ["22/tcp", "2222/tcp", "80/tcp", "443/tcp", "2053/tcp", "8443/tcp", "51820/udp"])
        self.assertEqual(calls[-3:], ["default deny incoming", "default allow outgoing", "--force enable"], "сначала разрешаем, потом включаем")
        self.assertIn("51820/udp", out.stdout)
        self.assertEqual(self.state(), "FIREWALL=airlok\n")

    def test_second_firewall_is_named(self):
        self.assertNotIn("nftables", self.run_firewall(first_run=True).stdout)
        os.remove(self.conf)
        self.fake("systemctl", '[[ $* == "is-enabled -q nftables" ]]')
        self.assertIn("не перезапускайте её: она сотрёт правила ufw и Docker", self.run_firewall(first_run=True).stdout)

    def test_first_run_with_no_firewall_option(self):
        self.run_firewall(first_run=True, AIRLOK_FIREWALL="off")
        self.assertEqual(self.ufw(), [])
        self.assertEqual(self.state(), "FIREWALL=off\n")

    def test_server_without_ufw(self):
        # ufw бывает на машине, где идут тесты: рецепт не должен его увидеть.
        no_ufw = 'ufw() { return 127; }; command() { [[ $* != "-v ufw" ]] && builtin command "$@"; };'
        self.fake("dpkg-query", '[[ $3 == "${KEEPS:-}" ]] && printf "ii "')
        for first_run in (True, False):
            out = self.run_firewall(first_run, setup=no_ufw, AIRLOK_FIREWALL="off")
            self.assertIn("ufw на сервере нет, Airlok его не ставит", out.stdout)
            self.assertIn("80 и 443", out.stdout)
            self.assertIn("sudo apt-get install -y ufw && sudo ufw allow 22/tcp && sudo ufw allow 2222/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp && "
                          "sudo ufw enable. Остальное ufw закроет, а сейчас слушают ещё 2053/tcp, 8443/tcp, 51820/udp: те, что нужны снаружи, откройте до включения", out.stdout)
            self.assertEqual(self.state(), "FIREWALL=off\n")
        out = self.run_firewall(False, setup=no_ufw, KEEPS="iptables-persistent")
        self.assertIn("ufw на сервере нет", out.stdout)
        self.assertNotIn("apt-get install", out.stdout, "ufw удалил бы пакет с правилами человека")

    def test_ports_of_containers_are_not_promised_to_be_closed(self):
        tcp = SS_TCP + "\nLISTEN 0 4096 0.0.0.0:5432 0.0.0.0:*\n"
        both = ('tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:((\\"docker-proxy\\",pid=9,fd=4))\ntcp LISTEN 0 4096 [::]:5432 [::]:* users:((\\"docker-proxy\\",pid=8,fd=4))\n'
                'tcp LISTEN 0 4096 127.0.0.1:3100 0.0.0.0:* users:((\\"docker-proxy\\",pid=7,fd=4))\n')
        self.fake("ss", 'case "$*" in *-tulnp*) printf %%s "%s" ;; *-tln*) printf %%s "%s" ;; *-uln*) printf %%s "%s" ;; esac' % (both, tcp, SS_UDP))
        out = self.run_firewall(first_run=False).stdout
        self.assertIn("Порты контейнеров (5432/tcp) ufw не закрывает", out)
        self.assertIn("слушают ещё 2053/tcp, 8443/tcp, 51820/udp:", out)

    def test_update_does_not_enable_ufw_turned_off_by_human(self):
        for state in (None, "airlok"):
            out = self.run_firewall(first_run=False, state=state)
            self.assertEqual(self.ufw(), [])
            self.assertIn("FIREWALL=off\n", self.state())
            self.assertIn("не включает", out.stdout)
            self.assertIn("включить: sudo ufw allow 22/tcp && sudo ufw allow 2222/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp && sudo ufw enable. ", out.stdout)
            self.assertNotIn("allow 8443", out.stdout, "порт, который закрывали правила человека, готовая команда не открывает")
        self.assertIn("LETSENCRYPT=1\n", self.state(), "другие настройки сервера остаются")

    def test_active_ufw_only_gets_ssh_and_web_ports(self):
        self.run_firewall(first_run=False, active=True)
        self.assertEqual(self.ufw(), ["allow 22/tcp", "allow 2222/tcp", "allow 80/tcp", "allow 443/tcp"])
        self.assertEqual(self.state(), "FIREWALL=airlok\n")

    def test_active_ufw_keeps_recorded_state(self):
        self.run_firewall(first_run=False, active=True, state="off")
        self.assertIn("FIREWALL=off\n", self.state())

    def test_ufw_failure_is_explained(self):
        self.fake("ufw", '[[ $1 == status ]] && exit 0; [[ $1 == --force ]] || exit 0; printf "ERROR: problem running ufw-init\\niptables: No chain\\n" >&2; exit 1')
        script = 'source "$1"; eval "$2"; %s; SERVER_CONF=$3 FIRST_RUN=yes; firewall' % PORTABLE_WRITE
        out = subprocess.run(["bash", "-c", script, "bash", LIB, func("firewall", "ufw_run"), self.conf], capture_output=True, text=True,
                             env={**os.environ, **MARKS, "PATH": self.bin + os.pathsep + os.environ["PATH"]})
        self.assertEqual(out.returncode, 1)
        self.assertIn("(ufw --force enable: iptables: No chain)", out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "fail ufw_failed")
        self.assertIn("FIREWALL=off", out.stderr)
        self.assertFalse(os.path.exists(self.conf), "ufw не записан включённым: повторный запуск попробует снова")


class SwapTest(AptCase):
    def swap(self, swapon="exit 0", existing=False):
        root = os.path.dirname(self.bin)
        self.file, self.fstab = os.path.join(root, "swapfile"), os.path.join(root, "fstab")
        open(self.fstab, "w").close()
        if existing:
            open(self.file, "w").close()
        self.fake("awk", '[[ $1 == *MemTotal* ]] && echo 1000 || echo 0')
        self.fake("fallocate", 'touch "$3"')
        # mkswap из Ubuntu 22.04 (util-linux 2.37) не знает -q и останавливается.
        self.fake("mkswap", "[[ $1 != -* ]] || { echo \"mkswap: invalid option -- '${1#-}'\" >&2; exit 1; }; echo 'Setting up swapspace version 1'")
        self.fake("swapon", swapon)
        funcs = func("swap", "make_swap").replace("/etc/fstab", self.fstab).replace(" /swapfile", " " + self.file)
        return subprocess.run(["bash", "-c", 'source "$1"; eval "$2"; swap; echo дальше', "bash", LIB, funcs], capture_output=True, text=True,
                              env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"]})

    def test_created(self):
        out = self.swap().stdout
        self.assertIn("создан swap", out)
        self.assertNotIn("Setting up", out)
        with open(self.fstab) as f:
            self.assertIn("none swap sw 0 0", f.read())

    def test_failure_is_a_warning(self):
        out = self.swap("echo 'swapon: /swapfile: swapon failed: Operation not permitted' >&2; exit 255")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("swap не создался (swapon: /swapfile: swapon failed: Operation not permitted)", out.stdout)
        self.assertTrue(out.stdout.endswith("дальше\n"))
        self.assertFalse(os.path.exists(self.file), "2 ГБ на диске не остаются")
        self.assertEqual(os.path.getsize(self.fstab), 0)

    def test_file_that_was_there_is_not_removed(self):
        self.swap("exit 255", existing=True)
        self.assertTrue(os.path.exists(self.file))


class ExplainExitTest(unittest.TestCase):
    def run_step(self, body):
        return subprocess.run(["bash", "-c", 'source "$1"; watch_exit; step Docker; eval "$2"', "bash", LIB, body],
                              capture_output=True, text=True,
                              # В фоне SIGINT игнорируется, и trap на него в дочернем bash не встал бы.
                              preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))

    def test_silent_failure_names_step(self):
        out = self.run_step("false")
        self.assertEqual(out.returncode, 1)
        self.assertIn("шаг «Docker» не закончился (код 1)", out.stderr)

    def test_interrupted_run_says_to_repeat(self):
        for sig in ("INT", "HUP"):
            out = self.run_step("kill -%s $$; sleep 5" % sig)
            self.assertIn("прервано на шаге «Docker»: запустите ту же команду ещё раз", out.stderr)

    def test_known_reason_and_success_are_not_repeated(self):
        self.assertEqual(self.run_step("die причина").stderr, "Ошибка: причина\n")
        self.assertEqual(self.run_step("exit 0").stderr, "")


class SwapTest(AptCase):
    def swap(self, swapon="exit 0", existing=False):
        root = os.path.dirname(self.bin)
        self.file, self.fstab = os.path.join(root, "swapfile"), os.path.join(root, "fstab")
        open(self.fstab, "w").close()
        if existing:
            open(self.file, "w").close()
        self.fake("awk", '[[ $1 == *MemTotal* ]] && echo 1000 || echo 0')
        self.fake("fallocate", 'touch "$3"')
        # mkswap из Ubuntu 22.04 (util-linux 2.37) не знает -q и останавливается.
        self.fake("mkswap", "[[ $1 != -* ]] || { echo \"mkswap: invalid option -- '${1#-}'\" >&2; exit 1; }; echo 'Setting up swapspace version 1'")
        self.fake("swapon", swapon)
        funcs = func("swap", "make_swap").replace("/etc/fstab", self.fstab).replace(" /swapfile", " " + self.file)
        return subprocess.run(["bash", "-c", 'source "$1"; eval "$2"; swap; echo дальше', "bash", LIB, funcs], capture_output=True, text=True,
                              env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"]})

    def test_created(self):
        out = self.swap().stdout
        self.assertIn("создан swap", out)
        self.assertNotIn("Setting up", out)
        with open(self.fstab) as f:
            self.assertIn("none swap sw 0 0", f.read())

    def test_failure_is_a_warning(self):
        out = self.swap("echo 'swapon: /swapfile: swapon failed: Operation not permitted' >&2; exit 255")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("swap не создался (swapon: /swapfile: swapon failed: Operation not permitted)", out.stdout)
        self.assertTrue(out.stdout.endswith("дальше\n"))
        self.assertFalse(os.path.exists(self.file), "2 ГБ на диске не остаются")
        self.assertEqual(os.path.getsize(self.fstab), 0)

    def test_file_that_was_there_is_not_removed(self):
        self.swap("exit 255", existing=True)
        self.assertTrue(os.path.exists(self.file))


class NginxTest(AptCase):
    """web с подставным nginx: он, как настоящий, не принимает вторую server_tokens на уровне http и печатает настройки по -T."""
    NGINX = """refuse() { echo "nginx: [emerg] 51#51: $1" >&2; echo 'nginx: configuration file test failed' >&2; exit 1; }
files() {
  echo "$ETC/nginx.conf"
  for f in $(cat "$ETC/nginx.conf" "$ETC/conf.d/zz-airlok-sites.conf" 2>/dev/null | sed -n 's/^ *include \\(.*\\);$/\\1/p' | sed "s#^[^/]#$ETC/&#"); do
    [ ! -f "$f" ] || echo "$f"
  done
}
[ ! -e "$ETC/broken" ] || refuse "$(cat "$ETC/broken")"
[ "$(files | xargs grep -h '^ *server_tokens' | wc -l)" -lt 2 ] || refuse '"server_tokens" directive is duplicate in '"$ETC/conf.d/hard.conf:1"
[ "$(files | xargs grep -h 'default_server;' | wc -l)" -lt 2 ] || refuse 'a duplicate default server for 0.0.0.0:80'
[ "$1" != -T ] || for f in $(files); do echo "# configuration file $f:"; cat "$f"; echo; done"""
    # enable --now в Ubuntu 24.04 (systemd 255) отвечает успехом, и когда служба не запустилась, в 22.04 и 26.04 — ошибкой.
    SYSTEMCTL = """start() { [ -e "$ROOT/active" ] || { [ ! -e "$ROOT/port-is-busy" ] && nginx -t 2>/dev/null && : >"$ROOT/active"; }; }
case "$1" in
is-active) [ -e "$ROOT/active" ] || exit 3 ;;
enable) start || exit %d ;;
reload-or-restart) if [ -e "$ROOT/active" ]; then nginx -t 2>/dev/null; else start; fi || exit 1 ;;
esac"""
    CONF = "user %s;\nhttp {\n    include %s/conf.d/*.conf;\n%s}\n"

    def setUp(self):
        super().setUp()
        self.root = os.path.dirname(self.bin)
        self.etc, self.pending = os.path.join(self.root, "nginx"), os.path.join(self.root, "state", "nginx-pending")
        for d in ("conf.d", "snippets", "sites-enabled"):
            os.makedirs(os.path.join(self.etc, d))
        self.ubuntu()
        self.fake("nginx", "ETC=%s\n%s" % (self.etc, self.NGINX))
        self.systemd(255)
        self.put("../active", "")
        self.fake("usermod", "exit 0")
        self.fake("id", "echo nginx")
        self.fake("ss", "exit 0")
        self.fake("python3", '[[ $2 != nginx-uploads ]] || exit 10; exec %s "$@"' % sys.executable)

    def systemd(self, version):
        self.fake("systemctl", "ROOT=%s\n%s" % (self.root, self.SYSTEMCTL % (version != 255)))

    def active(self):
        return os.path.exists(os.path.join(self.root, "active"))

    def ubuntu(self, extra=""):
        self.put("nginx.conf", self.CONF % ("www-data", self.etc, "    include %s/sites-enabled/*;\n%s" % (self.etc, extra)))

    def uploads(self, body):
        """Что сделает nginx-uploads с сайтами."""
        self.fake("python3", '[[ $2 != nginx-uploads ]] || { cd "%s"; %s; exit; }; exec %s "$@"' % (self.etc, body, sys.executable))

    def put(self, name, text):
        with open(os.path.join(self.etc, name), "w") as f:
            f.write(text)

    def files(self):
        found = {}
        for folder, _, names in os.walk(self.etc):
            for name in names:
                with open(os.path.join(folder, name)) as f:
                    found[os.path.relpath(os.path.join(folder, name), self.etc)] = f.read()
        return found

    def web(self, log_format='write_if_changed /etc/nginx/conf.d/airlok-log.conf 0644 <<<"log_format airlok x;"'):
        script = ('source "$1"; %s; CALLS=$3; nginx_lock() { echo lock >>"$CALLS"; }; nginx_unlock() { echo unlock >>"$CALLS"; }; default_site_pristine() { :; }; no_site() { return 1; }; '
                  'eval "$2"; NGINX_WHY="посмотрите причину" NGINX_PENDING=$4; web; [[ -z $(trap -p) ]] || die "остались перехваты сигналов"' % PORTABLE_WRITE)
        names = [name for name in re.findall(r"^(\w+)\(\) \{", SRC, re.M) if name.startswith("nginx_")] + ["same_file", "web_ports_busy", "web"]
        funcs = "ensure_log_format() { %s; }\n" % log_format + func(*names)
        funcs = funcs.replace("/etc/nginx", self.etc).replace("/var/www", os.path.join(self.root, "www"))
        open(self.calls, "w").close()
        out = subprocess.run(["bash", "-c", script, "bash", LIB, funcs, self.calls, self.pending], capture_output=True, text=True,
                             env={**os.environ, **MARKS, "PATH": self.bin + os.pathsep + os.environ["PATH"], "TMPDIR": self.root})
        self.assertEqual([name for name in os.listdir(self.root) if name.startswith("tmp")], [], "копии настроек убраны")
        self.assertEqual(self.called()[0], "lock", "настройки правим только под замком")
        return out

    def works(self, **kwargs):
        out = self.web(**kwargs)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.called()[-1], "unlock")
        return out

    def reverted(self, code=1, **kwargs):
        before = self.files()
        out = self.web(**kwargs)
        self.assertEqual(out.returncode, code, out.stdout + out.stderr)
        self.assertEqual(self.files(), before, "остановились — вернули как было")
        return out

    def refused(self, *parts, reason="nginx_config", **kwargs):
        out = self.reverted(**kwargs)
        self.assertEqual(out.stdout.splitlines()[-1], "fail " + reason)
        for part in parts:
            self.assertIn(part, out.stderr)
        self.assertNotIn("systemctl reload-or-restart nginx", self.called())

    def test_clean_server(self):
        self.works()
        self.assertEqual(sorted(self.files()), ["conf.d/00-airlok.conf", "conf.d/airlok-log.conf", "nginx.conf", "snippets/airlok-security-headers.conf"])
        self.assertIn("systemctl reload-or-restart nginx", self.called())
        before = self.files()
        self.works()
        self.assertEqual(self.files(), before)
        self.assertNotIn("systemctl reload-or-restart nginx", self.called(), "ничего не изменилось — nginx не трогаем")

    def test_rejected_config_is_explained_and_checked_again(self):
        self.put("broken", 'unknown directive "foo" in /etc/nginx/sites-enabled/my:3')
        for _ in range(2):
            self.refused('не принимает настройки (unknown directive "foo" in /etc/nginx/sites-enabled/my:3)')
        os.unlink(os.path.join(self.etc, "broken"))
        self.works()

    def test_someone_elses_server_tokens(self):
        for where in ("conf.d/hard.conf", "nginx.conf"):
            with self.subTest(where=where):
                self.setUp()
                if where == "nginx.conf":
                    self.ubuntu("server_tokens build;\n")
                else:
                    self.put(where, "server_tokens off;\n")
                theirs = self.files()[where]
                self.works()
                self.assertNotIn("conf.d/00-airlok.conf", self.files())
                self.assertEqual(self.files()[where], theirs)

    def test_previous_version_left_nginx_broken(self):
        self.put("conf.d/hard.conf", "server_tokens off;\n")
        self.put("conf.d/00-airlok.conf", "server_tokens off;\n")
        self.works()
        self.assertNotIn("conf.d/00-airlok.conf", self.files())
        self.assertIn("conf.d/hard.conf", self.files())
        self.assertIn("systemctl reload-or-restart nginx", self.called())

    def test_healed_line_does_not_come_back(self):
        self.put("conf.d/hard.conf", "server_tokens off;\n")
        self.put("conf.d/00-airlok.conf", "server_tokens off;\n")
        self.assertEqual(self.web(log_format="echo мешает >/etc/nginx/broken").returncode, 1)
        self.assertNotIn("conf.d/00-airlok.conf", self.files())

    def test_only_server_tokens_are_added(self):
        self.works()
        os.unlink(os.path.join(self.etc, "conf.d", "00-airlok.conf"))
        self.works()
        self.assertIn("conf.d/00-airlok.conf", self.files())
        self.assertIn("systemctl reload-or-restart nginx", self.called())

    def test_default_server_added_later(self):
        """Человек добавил свой default_server, и мешает теперь наш файл, а не его."""
        self.works()
        self.put("conf.d/airlok-no-site.conf", "server { listen 80 default_server; }\n")
        self.put("conf.d/hard.conf", "server { listen 80 default_server; }\n")
        self.assertNotIn("ошибка", self.works().stdout)
        self.assertNotIn("conf.d/airlok-no-site.conf", self.files())
        self.assertIn("conf.d/hard.conf", self.files())
        self.assertIn("systemctl reload-or-restart nginx", self.called())

    def test_both_our_files_in_the_way(self):
        for name in ("00-airlok.conf", "hard.conf"):
            self.put("conf.d/" + name, "server_tokens off;\n")
        for name in ("airlok-no-site.conf", "mine.conf"):
            self.put("conf.d/" + name, "server { listen 80 default_server; }\n")
        self.works()
        self.assertEqual(sorted(name for name in self.files() if name.startswith("conf.d/")), ["conf.d/airlok-log.conf", "conf.d/hard.conf", "conf.d/mine.conf"])

    def test_settings_nginx_has_not_read_yet(self):
        """Обновление записало настройки, а nginx их не перечитал: следующее не считает дело сделанным."""
        self.works()
        self.assertFalse(os.path.exists(self.pending))
        self.works()
        self.assertNotIn("systemctl reload-or-restart nginx", self.called(), "ничего не изменилось — nginx не трогаем")
        open(self.pending, "w").close()
        self.works()
        self.assertIn("systemctl reload-or-restart nginx", self.called())
        self.assertFalse(os.path.exists(self.pending))

    def test_our_files_are_not_to_blame(self):
        self.put("conf.d/hard.conf", "server_tokens off;\nserver_tokens off;\n")
        self.put("conf.d/00-airlok.conf", "server_tokens off;\n")
        self.refused("server_tokens")

    def test_line_nginx_does_not_want(self):
        """Разбор настроек мог ошибиться: из-за одной строки не останавливаемся."""
        self.fake("python3", '[[ $2 != nginx-uploads && $2 != nginx-has ]] || exit 10; exec %s "$@"' % sys.executable)
        self.put("conf.d/hard.conf", "server_tokens off;\n")
        self.works()
        self.assertNotIn("conf.d/00-airlok.conf", self.files())

    def test_line_that_works_stays(self):
        self.put("conf.d/00-airlok.conf", "server_tokens off;\n")
        self.put("conf.d/hard.conf", "server { include %s/snippets/mine.conf; }\n" % self.etc)
        self.put("snippets/mine.conf", "server_tokens off;\n")
        self.works()
        self.assertIn("conf.d/00-airlok.conf", self.files())

    def test_update_survives_broken_settings(self):
        self.works()
        self.put("broken", "мешает my")
        before = self.files()
        out = self.works()
        self.assertIn("в настройках nginx ошибка", out.stdout)
        self.assertIn("Сайты пока работают на прежних", out.stdout)
        self.assertEqual(self.files(), before)
        self.assertNotIn("systemctl reload-or-restart nginx", self.called())
        self.put("conf.d/airlok-log.conf", "# прежний формат\n")
        before = self.files()
        self.assertIn("в настройках nginx ошибка", self.works().stdout, "новая версия хотела поменять формат лога")
        self.assertEqual(self.files(), before)
        os.unlink(os.path.join(self.root, "active"))
        for version in (249, 255, 259):
            with self.subTest(systemd=version):
                self.systemd(version)
                out = self.works()
                self.assertIn("nginx не работает, и сайты не открываются", out.stdout)
                self.assertNotIn("Сайты пока работают", out.stdout)

    def test_our_edits_are_taken_back(self):
        self.put("snippets/airlok-security-headers.conf", "# прежний\n")
        os.symlink("../sites-available/default", os.path.join(self.etc, "sites-enabled", "default"))
        os.makedirs(os.path.join(self.etc, "sites-available"))
        self.put("sites-available/default", "server {}\n")
        self.fake("nginx", 'ETC=%s\n! grep -qs плохой "$ETC/conf.d/airlok-log.conf" || { echo "nginx: [emerg] мешает log_format" >&2; exit 1; }\n%s' % (self.etc, self.NGINX))
        self.refused("не сочетаются с вашими настройками nginx (мешает log_format)", "вернули всё как было", reason="nginx_conflict",
                     log_format="echo плохой >/etc/nginx/conf.d/airlok-log.conf")
        self.assertEqual(os.readlink(os.path.join(self.etc, "sites-enabled", "default")), "../sites-available/default")

    def test_changed_site_is_taken_back_and_others_are_not_touched(self):
        os.makedirs(os.path.join(self.etc, "sites-available"))
        self.put("sites-available/airlok-shop.conf", "# shop\n")
        self.put("sites-available/airlok-blog.conf", "# blog\n")
        blog = os.path.join(self.etc, "sites-available", "airlok-blog.conf")
        untouched = os.stat(blog).st_ino
        # TERM приходит, когда прежний файл уже пора ставить на место.
        self.fake("cp", 'case "$2" in */tmp.*/airlok-shop.conf) kill -TERM $PPID ;; esac; exec /bin/cp "$@"')
        self.uploads('echo "# правка" >sites-available/airlok-shop.conf; echo shop')
        self.fake("nginx", 'ETC=%s\n! grep -q правка "$ETC/sites-available/airlok-shop.conf" || { echo "nginx: [emerg] мешает правка" >&2; exit 1; }\n%s' % (self.etc, self.NGINX))
        self.refused("мешает правка", reason="nginx_conflict")
        self.assertEqual(os.stat(blog).st_ino, untouched)

    def test_interrupted_step_leaves_nothing(self):
        for signal, code in (("TERM", 143), ("INT", 130), ("HUP", 129), ("PIPE", 141)):
            with self.subTest(signal=signal):
                self.reverted(code, log_format="echo x >/etc/nginx/conf.d/airlok-log.conf; kill -%s $$" % signal)

    def test_signal_while_the_saved_files_are_removed(self):
        os.makedirs(os.path.join(self.etc, "sites-available"))
        self.put("sites-available/airlok-shop.conf", "# shop\n")
        self.works()
        self.fake("rm", 'case "$*" in "-rf "*/tmp.*) kill -TERM $PPID ;; esac; exec /bin/rm "$@"')
        self.reverted(-signal.SIGTERM)

    def test_nginx_org_gets_a_folder_and_own_file(self):
        self.put("nginx.conf", self.CONF % ("nginx", self.etc, ""))
        os.rmdir(os.path.join(self.etc, "sites-enabled"))
        theirs = self.files()["nginx.conf"]
        self.works()
        self.assertEqual(self.files()["nginx.conf"], theirs)
        self.assertEqual(self.files()["conf.d/zz-airlok-sites.conf"], "include %s/sites-enabled/airlok-*.conf;\n" % self.etc)
        self.assertTrue(os.path.isdir(os.path.join(self.etc, "sites-enabled")))
        self.assertIn("usermod -aG www-data nginx", self.called())
        self.fake("id", "echo nginx www-data")
        self.put("sites-enabled/airlok-shop.conf", "# shop\n")
        self.works()
        self.assertIn("conf.d/zz-airlok-sites.conf", self.files(), "сайт nginx читает только через этот файл")
        self.assertNotIn("usermod -aG www-data nginx", self.called())
        self.assertNotIn("systemctl reload-or-restart nginx", self.called())
        self.ubuntu()
        self.works()
        self.assertNotIn("conf.d/zz-airlok-sites.conf", self.files(), "папку подключил сам человек: дважды одни сайты не читаем")

    def test_person_connected_the_folder_to_nginx_org(self):
        self.works()
        self.put("nginx.conf", self.CONF % ("nginx", self.etc, "    include %s/sites-enabled/*;\n" % self.etc))
        self.works()
        self.assertIn("usermod -aG www-data nginx", self.called())
        self.assertIn("systemctl reload-or-restart nginx", self.called(), "группу рабочие процессы получат после перечитывания")
        self.assertTrue(os.path.isdir(os.path.join(self.root, "www", "html")))

    def test_folder_connected_in_an_unusual_way(self):
        os.makedirs(os.path.join(self.etc, "sites-available"))
        os.symlink("sites-enabled", os.path.join(self.etc, "sites"))
        for mask in ("%s//sites-enabled/*" % self.etc, "%s/./sites-enabled/[^.]*" % self.etc, "%s/sites-available/*.conf" % self.etc,
                     "%s/sites/*" % self.etc):
            with self.subTest(mask=mask):
                self.put("nginx.conf", self.CONF % ("nginx", self.etc, "    include %s;\n" % mask))
                self.works()
                self.assertNotIn("conf.d/zz-airlok-sites.conf", self.files())

    def test_sites_nginx_already_reads(self):
        """По маске не понять, но опубликованный сайт nginx уже читает."""
        self.put("sites-enabled/airlok-shop.conf", "# shop\n")
        self.put("nginx.conf", self.CONF % ("nginx", self.etc, "    include %s/sites-enabled/airlok-shop.conf;\n" % self.etc))
        self.works()
        self.assertNotIn("conf.d/zz-airlok-sites.conf", self.files())
        self.put("sites-enabled/airlok-blog.conf", "# blog\n")
        self.works()
        self.assertIn("conf.d/zz-airlok-sites.conf", self.files(), "второй сайт сам по себе не подключится")

    def test_folder_connected_but_missing(self):
        """Маску без папки nginx принимает, а публикации без папки некуда положить ссылку."""
        os.rmdir(os.path.join(self.etc, "sites-enabled"))
        for mask in ("sites-available/*.conf", "sites-enabled/*"):
            with self.subTest(mask=mask):
                self.put("nginx.conf", self.CONF % ("nginx", self.etc, "    include %s/%s;\n" % (self.etc, mask)))
                self.works()
                self.assertNotIn("conf.d/zz-airlok-sites.conf", self.files())
                for folder in ("sites-available", "sites-enabled"):
                    self.assertTrue(os.path.isdir(os.path.join(self.etc, folder)))

    def test_old_site_does_not_take_the_domain_back(self):
        """nginx сайт Airlok не читал, и человек устроил на этом домене свой: обновление его не подменяет."""
        os.mkdir(os.path.join(self.etc, "vhosts"))
        self.put("nginx.conf", self.CONF % ("nginx", self.etc, "    include %s/vhosts/*.conf;\n" % self.etc))
        self.put("snippets/airlok-security-headers.conf", "# сервер настроили раньше\n")
        self.put("vhosts/shop.conf", "server { listen 80; server_name www.example.ru shop.example.ru; }\n")
        for name in ("shop", "blog"):
            self.put("sites-enabled/airlok-%s.conf" % name, "server {\n    listen 80;\n    server_name %s.example.ru;\n}\n" % name)
        out = self.works()
        self.assertIn("домен shop.example.ru обслуживает ваш сайт nginx %s/vhosts/shop.conf" % self.etc, out.stdout)
        self.assertIn("sudo ln -s {0}/sites-available/airlok-shop.conf {0}/sites-enabled/airlok-shop.conf".format(self.etc), out.stdout)
        self.assertNotIn("sites-enabled/airlok-shop.conf", self.files())
        self.assertIn("sites-enabled/airlok-blog.conf", self.files(), "остальные сайты подключаются")
        self.assertIn("conf.d/zz-airlok-sites.conf", self.files())
        self.assertIn("%s/vhosts/shop.conf nginx читает позже сайтов Airlok" % self.etc, out.stdout)
        self.assertNotIn("читает позже", self.works().stdout, "об этом говорим один раз")

    def test_include_of_a_site_named_app(self):
        self.put("nginx.conf", self.CONF % ("nginx", self.etc, "    include %s/sites-enabled/airlok-app.conf;\n" % self.etc))
        for name in ("app", "blog"):
            self.put("sites-enabled/airlok-%s.conf" % name, "# %s\n" % name)
        self.works()
        self.assertIn("conf.d/zz-airlok-sites.conf", self.files(), "подключён один сайт, а не папка")

    def test_old_sites_do_not_meet_a_busy_port(self):
        """nginx -t занятый порт не замечает, но при следующем запуске nginx не поднялся бы вместе с сайтами человека."""
        self.put("nginx.conf", self.CONF % ("nginx", self.etc, ""))
        self.put("snippets/airlok-security-headers.conf", "# сервер настроили раньше\n")
        self.put("sites-enabled/airlok-shop.conf", "# shop\n")
        self.fake("ss", """echo 'LISTEN 0 511 *:80 users:(("nginx",pid=7,fd=6))'; echo 'LISTEN 0 4096 *:443 users:(("xray",pid=9,fd=3))'""")
        out = self.works()
        self.assertRegex(out.stdout, "сайты Airlok не подключены к nginx: порт 80 или 443 занимает другая программа .*xray")
        self.assertNotIn("conf.d/zz-airlok-sites.conf", self.files())
        self.fake("ss", """echo 'LISTEN 0 511 *:80 users:(("nginx",pid=7,fd=6))'""")
        self.works()
        self.assertIn("conf.d/zz-airlok-sites.conf", self.files())

    def test_conf_d_connected_by_relative_path(self):
        self.put("nginx.conf", "user nginx;\nhttp {\n    include ./conf.d/*.conf;\n    include ./sites-enabled/*;\n}\n")
        self.works()

    def test_webroot_is_open_to_nginx(self):
        www = os.path.join(self.root, "www", "html")
        self.addCleanup(os.umask, os.umask(0o077))
        self.works()
        for folder in (www, os.path.dirname(www)):
            self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o755)
        os.chmod(www, 0o700)
        self.works()
        self.assertEqual(stat.S_IMODE(os.stat(www).st_mode), 0o700, "права папки человека не меняем")

    def test_nginx_that_does_not_read_conf_d(self):
        self.put("nginx.conf", "user nginx;\nhttp {\n}\n")
        self.refused("не читает папку", "внутри блока http", reason="nginx_conflict")
        self.put("snippets/airlok-security-headers.conf", "# сервер настроили раньше, на нём одни боты\n")
        self.assertIn("не читает папку", self.works().stdout, "обновление агента не падает")

    def test_old_sites_nginx_never_read(self):
        """Файлы в sites-enabled остались, а nginx.conf их не подключал: негодный не останавливает обновление."""
        self.put("nginx.conf", self.CONF % ("nginx", self.etc, ""))
        self.put("snippets/airlok-security-headers.conf", "# сервер настроили раньше\n")
        self.fake("nginx", 'ETC=%s\n[ ! -e "$ETC/conf.d/zz-airlok-sites.conf" ] || { echo "nginx: [emerg] cannot load certificate" >&2; exit 1; }\n%s' % (self.etc, self.NGINX))
        self.assertIn("сайты Airlok не подключены", self.works().stdout)
        self.assertNotIn("conf.d/zz-airlok-sites.conf", self.files())
        os.unlink(os.path.join(self.etc, "snippets", "airlok-security-headers.conf"))
        self.refused("не сочетаются с вашими настройками nginx (cannot load certificate)", reason="nginx_conflict")

    def test_dead_nginx_is_explained(self):
        for version in (249, 255, 259):
            with self.subTest(systemd=version):
                self.setUp()
                self.systemd(version)
                os.unlink(os.path.join(self.root, "active"))
                self.put("../port-is-busy", "")
                self.assertIn("nginx не запускается", self.reverted().stderr)
                self.assertIn("nginx не запускается", self.reverted().stderr, "повторная установка — ещё не обновление")
                os.unlink(os.path.join(self.root, "port-is-busy"))
                self.works()
                os.unlink(os.path.join(self.root, "active"))
                self.works()
                self.assertTrue(self.active(), "остановленный nginx запускаем")
                os.unlink(os.path.join(self.root, "active"))
                self.put("../port-is-busy", "")
                out = self.works()
                self.assertIn("nginx не запустился", out.stdout, "обновление агента не падает")
                self.assertNotIn("готовы", out.stdout)


class HttpDirectivesTest(unittest.TestCase):
    def has(self, text, *args, cmd="nginx-has", path="/etc/nginx/conf.d/my.conf"):
        out = subprocess.run([sys.executable, os.path.join(RECIPES, "serverbase.py"), cmd, *args], capture_output=True, text=True,
                             input="# configuration file %s:\n%s\n" % (path, text))
        self.assertIn(out.returncode, (0, 10), out.stderr)
        return out.returncode == 0

    def test_only_http_level_counts(self):
        for text, want in (
            ("server_tokens off;", True), ("http { gzip on; server_tokens build; }", True), ("  server_tokens\n off ;", True),
            ("map $a ${b} { default 1; } server_tokens off;", True), ('log_format x \'{"a": "$b"}\' "}"; server_tokens off;', True),
            ("server { location ~ ^/a\\{ { return 200; } }\nserver_tokens off;", True),
            ("# server_tokens off;", False), ("http { server { server_tokens off; } }", False), ("server { location / { } server_tokens off; }", False),
            ("add_header X server_tokens; more on;", False), ("", False),
        ):
            self.assertEqual(self.has(text, "server_tokens"), want, text)
        self.assertFalse(self.has("server_tokens off;", "server_tokens", path="/etc/nginx/conf.d/00-airlok.conf"), "своя строка")

    def test_include_that_takes_our_sites(self):
        site = "/etc/nginx/sites-enabled/airlok-app.conf"
        for path, want in (("/etc/nginx/sites-enabled/*", True), ("sites-enabled/*.conf", True), ('"/etc/nginx/sites-enabled/*.conf"', True),
                           ("/etc/nginx//sites-enabled/*", True), ("./sites-enabled/[^.]*", True), ("../nginx/sites-enabled/[!.]*", True),
                           ("/etc/nginx/sites-enabled/[^a]*", False), ("/etc/nginx/sites-enabled/shop.conf", False), ("/etc/nginx/*.conf", False),
                           ("/etc/nginx/conf.d/*.conf", False)):
            self.assertEqual(self.has("http { include %s; }" % path, site, cmd="nginx-includes"), want, path)
        self.assertFalse(self.has("http { server { include /etc/nginx/sites-enabled/*; } }", site, cmd="nginx-includes"))
        self.assertTrue(self.has("include /etc/nginx/sites-available/*;", site, "/etc/nginx/sites-available/airlok-app.conf", cmd="nginx-includes"))

    def test_files_nginx_reads(self):
        log = "/etc/nginx/conf.d/airlok-log.conf"
        for path, want in ((log, True), ("/etc/nginx/./conf.d/airlok-log.conf", True), ("/etc/nginx/sites-enabled/airlok-log.conf", False)):
            self.assertEqual(self.has("", log, cmd="nginx-reads", path=path), want, path)


class SitesAfterTest(unittest.TestCase):
    ZZ = "/etc/nginx/conf.d/zz-airlok-sites.conf"

    def late(self, conf, **files):
        dump = "# configuration file /etc/nginx/nginx.conf:\nhttp {\n%s\n}\n" % conf
        for name, text in files.items():
            dump += "# configuration file /etc/nginx/%s.conf:\n%s\n" % (name.replace("_", "/"), text)
        return serverbase.sites_after(dump, self.ZZ)

    def test_who_is_read_later(self):
        site = "server { listen 80; server_name my.example.ru; }"
        main, vhost = "/etc/nginx/nginx.conf", "/etc/nginx/vhosts/my.conf"
        self.assertEqual(self.late("include conf.d/*.conf;\n%s" % site), main)
        self.assertEqual(self.late("include /etc/nginx/conf.d/*.conf; include vhosts/*.conf;", vhosts_my=site), vhost)
        self.assertEqual(self.late("%s\ninclude conf.d/*.conf;" % site), "", "сайт человека раньше")
        self.assertEqual(self.late("include vhosts/*.conf; include conf.d/*.conf;", vhosts_my=site, **{"conf.d_a": site}), "")
        self.assertEqual(self.late("include conf.d/*.conf;\n%s" % site.replace("80", "80 default_server")), "", "отвечать назначен сайт человека")
        self.assertEqual(self.late("include conf.d/*.conf;\n%s" % site.replace("80", "8080")), "")
        self.assertEqual(self.late("include conf.d/*.conf; include mime.types; include sites-enabled/*;", **{"sites-enabled_airlok-shop": site}), "")


class BruteforceTest(AptCase):
    def setUp(self):
        super().setUp()
        root = os.path.dirname(self.bin)
        self.conf = os.path.join(root, "airlok-sshd.conf")
        self.auth = os.path.join(root, "auth.log")
        self.active = os.path.join(root, "active")
        self.fake("systemctl", '[[ $1 == is-active ]] && [[ -e "%s" ]]' % self.active)
        # На macOS нет dpkg: для «lt» хватает sort -V.
        self.fake("dpkg", '[[ $3 == lt && $2 != "$4" && $(printf "%s\\n" "$2" "$4" | sort -V | head -1) == "$2" ]]')

    def run_bruteforce(self, version, active=True):
        self.fake("fail2ban-client", "echo 'Fail2Ban v%s'" % version)
        if active:
            open(self.active, "w").close()
        script = 'source "$1"; eval "$2"; sleep() { :; }; F2B_SSHD_CONF=$3 AUTH_LOG=$4; bruteforce'
        out = subprocess.run(["bash", "-c", script, "bash", LIB, func("bruteforce"), self.conf, self.auth], capture_output=True,
                             text=True, env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"]})
        self.assertEqual(out.returncode, 0, out.stderr)
        return out

    def test_old_fail2ban_without_auth_log_reads_journal(self):
        out = self.run_bruteforce("0.11.2")
        with open(self.conf) as f:
            self.assertEqual(f.read(), "[sshd]\nbackend = systemd\n")
        self.assertIn("systemctl restart fail2ban", self.called())
        self.assertIn("fail2ban включён", out.stdout)

    def test_auth_log_or_new_fail2ban_keep_package_defaults(self):
        self.run_bruteforce("1.0.2")
        open(self.auth, "w").close()
        self.run_bruteforce("0.11.2")
        self.assertFalse(os.path.exists(self.conf))
        self.assertNotIn("systemctl restart fail2ban", self.called())

    def test_own_jail_file_is_not_overwritten(self):
        with open(self.conf, "w") as f:
            f.write("[sshd]\nenabled = false\n")
        self.run_bruteforce("0.11.2")
        with open(self.conf) as f:
            self.assertEqual(f.read(), "[sshd]\nenabled = false\n")

    def test_dead_fail2ban_is_reported(self):
        out = self.run_bruteforce("1.0.2", active=False)
        self.assertIn("fail2ban не запустился", out.stdout)
        self.assertNotIn("fail2ban включён", out.stdout)


class DockerDaemonTest(AptCase):
    def setUp(self):
        super().setUp()
        self.path = os.path.join(os.path.dirname(self.bin), "daemon.json")
        self.fake("systemctl", '[[ $1 == show ]] && echo "{ argv[]=/usr/bin/dockerd -H fd:// }"\n'
                  '[[ $1 == is-active && -n ${DOCKER_DOWN:-} ]] && exit 3\n'
                  '[[ "$*" == "restart docker" && -n ${RESTART_FAILS:-} ]] && { (( RESTART_FAILS > $(grep -cx "systemctl restart docker" "$DOCKER_CALLS") - 1 )) && exit 1; }\n[[ $1 == reload ]] && touch "$RELOADED"\nexit 0')
        self.fake("docker", 'case "$*" in\n'
                  '*LiveRestoreEnabled*) [[ -n ${LIVE_RESTORE:-} || ( -e $RELOADED && -z ${NO_LIVE_RESTORE:-} ) ]] && echo true || echo false ;;\n'
                  '*Swarm*) echo inactive ;;\n"ps -aq") printf %s "${CONTAINERS:-}" ;;\n"ps -q") printf %s "${RUNNING:-}" ;;\nesac')

    def run_daemon(self, first_run=False, **env):
        funcs = func("docker_daemon", "docker_socket", "docker_apply", "live_restore_on").replace("/etc/docker/daemon.json", self.path)
        script = 'source "$1"; eval "$2"; sleep() { :; }; FIRST_RUN=$3; docker_daemon'
        return subprocess.run(["bash", "-c", script, "bash", LIB, funcs, "yes" if first_run else "no"], capture_output=True, text=True,
                              env={**os.environ, **MARKS, "PATH": self.bin + os.pathsep + os.environ["PATH"],
                                   "RELOADED": self.path + ".reloaded", "DOCKER_CALLS": self.calls, **env})

    def write(self, conf):
        with open(self.path, "w") as f:
            json.dump(conf, f)

    def read(self):
        with open(self.path) as f:
            return json.load(f)

    def systemctl(self):
        return [c for c in self.called() if c.startswith("systemctl ") and c.split()[1] not in ("show", "is-active")]

    def test_merges_and_restarts_once(self):
        self.write({"data-root": "/mnt/docker"})
        out = self.run_daemon()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.read(), {"data-root": "/mnt/docker", **OURS})
        self.assertIn("systemctl restart docker", self.systemctl())
        os.remove(self.calls)
        self.assertEqual(self.run_daemon().returncode, 0)
        self.assertNotIn("systemctl restart docker", self.systemctl(), "без изменений Docker не перезапускаем")

    def test_clean_server_gets_no_new_privileges(self):
        self.assertEqual(self.run_daemon(first_run=True).returncode, 0)
        self.assertEqual(self.read(), OLD_AIRLOK)

    def test_server_with_containers_does_not(self):
        self.assertEqual(self.run_daemon(first_run=True, CONTAINERS="c0ffee\n").returncode, 0)
        self.assertEqual(self.read(), OURS)

    def test_failed_restart_restores_file(self):
        self.write({"data-root": "/mnt/docker"})
        out = self.run_daemon(RESTART_FAILS="1")
        self.assertEqual(out.returncode, 1)
        self.assertIn("не запустился с дополненным", out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "fail docker_start")
        self.assertEqual(self.read(), {"data-root": "/mnt/docker"})

    def test_docker_broken_before_us_is_not_blamed_on_the_file(self):
        out = self.run_daemon(RESTART_FAILS="9")
        self.assertEqual(out.returncode, 1)
        self.assertIn("дело не в", out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "fail docker_start")
        self.assertFalse(os.path.exists(self.path))

    def test_socket_left_from_removed_docker_is_revived_first(self):
        self.assertEqual(self.run_daemon(DOCKER_DOWN="1").returncode, 0)
        self.assertEqual(self.systemctl()[:3], ["systemctl reset-failed docker.service docker.socket", "systemctl restart docker.socket",
                                                "systemctl restart docker"])

    def test_working_docker_socket_is_not_touched(self):
        self.assertEqual(self.run_daemon().returncode, 0)
        self.assertFalse([c for c in self.systemctl() if "docker.socket" in c])

    def test_running_containers_survive_via_live_restore(self):
        self.write({"data-root": "/mnt/docker"})
        self.assertEqual(self.run_daemon(RUNNING="c0ffee\n").returncode, 0)
        self.assertEqual(self.systemctl()[:2], ["systemctl reload docker", "systemctl restart docker"])

    def test_no_restart_when_live_restore_is_off(self):
        self.write({"live-restore": False})
        out = self.run_daemon(RUNNING="c0ffee\n", NO_LIVE_RESTORE="1")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertNotIn("systemctl restart docker", self.systemctl(), "иначе контейнеры остановятся")
        self.assertIn("после перезапуска Docker", out.stdout)

    def test_broken_file_is_left_and_docker_not_restarted(self):
        with open(self.path, "w") as f:
            f.write("{oops")
        out = self.run_daemon()
        self.assertEqual(out.returncode, 0, out.stderr)
        with open(self.path) as f:
            self.assertEqual(f.read(), "{oops")
        self.assertNotIn("systemctl restart docker", self.systemctl())


class DockerPackagesTest(AptCase):
    def setUp(self):
        super().setUp()
        self.fake("dpkg-query", 'for p in ${INSTALLED:-}; do [[ $p == "${@: -1}" ]] && { printf "${STATE:-ii }"; exit 0; }; done; exit 1')
        self.fake("apt-cache", 'for p in ${CANDIDATES:-}; do [[ $p == "$2" ]] && { printf "%s:\\n  Candidate: 5:27.3.1-1\\n" "$2"; exit 0; }; done\n'
                  'printf "%s:\\n  Candidate: (none)\\n" "$2"')

    def docker(self, works="compose buildx"):
        self.fake("docker", 'for c in %s; do [[ $1 == "$c" ]] && exit 0; done; exit 1' % works)

    def packages(self, snap=False, **env):
        # Только заглушки: настоящий docker на машине с тестами не должен попасть в выбор.
        os.symlink(shutil.which("dirname"), os.path.join(self.bin, "dirname"))
        snap_docker = os.path.join(os.path.dirname(self.bin), "snap-docker")
        if snap:
            open(snap_docker, "w").close()
        funcs = func("pkg_installed", "apt_candidate", "docker_packages").replace("/snap/bin/docker", snap_docker)
        script = 'source "$1"; eval "$2"; SERVER_OS=${SERVER_OS:-ubuntu-24.04}; docker_packages; echo "${DOCKER_PKGS[*]:-}|${DOCKER_NOTE}"'
        return subprocess.run([shutil.which("bash"), "-c", script, "bash", LIB, funcs],
                              capture_output=True, text=True, env={**os.environ, **MARKS, "PATH": self.bin, **env})

    def test_clean_server_gets_ubuntu_docker(self):
        self.assertEqual(self.packages().stdout, "docker.io docker-compose-v2 docker-buildx|docker\n")

    def test_debian_names_packages_differently(self):
        self.assertEqual(self.packages(SERVER_OS="debian-13").stdout, "docker.io docker-cli docker-compose docker-buildx|docker\n")

    def test_docker_io_keeps_getting_compose_and_buildx(self):
        self.docker()
        self.assertEqual(self.packages(INSTALLED="docker.io").stdout, "docker.io docker-compose-v2 docker-buildx|docker\n")

    def test_snap_docker_blocks_adding_docker_io(self):
        out = self.packages(snap=True)
        self.assertEqual(out.returncode, 1)
        self.assertIn("Docker стоит из snap", out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "fail docker_snap")

    def test_snap_docker_in_path_is_not_taken_for_own_docker(self):
        # Под sudo /snap/bin в PATH: snap-версия отвечает на command -v docker и умеет compose.
        self.docker()
        out = self.packages(snap=True)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn("Docker стоит из snap", out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "fail docker_snap")

    def test_snap_next_to_installed_docker_io_does_not_stop_update(self):
        self.docker()
        out = self.packages(snap=True, INSTALLED="docker.io")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue(out.stdout.endswith("docker.io docker-compose-v2 docker-buildx|docker\n"))
        self.assertIn("snap", out.stdout)

    def install_packages(self, installed, state="", setup="", **env):
        self.docker()
        conf = os.path.join(os.path.dirname(self.bin), "server.env")
        with open(conf, "w") as f:
            f.write(state)
        funcs = func("pkg_installed", "apt_candidate", "docker_packages", "iptables_package", "needs_ufw", "packages").replace("/snap/bin/docker", "/nonexistent")
        script = ('source "$1"; eval "$2"; write_if_changed() { cat >/dev/null; return 1; }; ' + setup +
                  'apt_install() { echo "apt_install $*"; }; SERVER_OS=${SERVER_OS:-ubuntu-24.04} SERVER_CONF=$3; packages')
        return subprocess.run(["bash", "-c", script, "bash", LIB, funcs, conf], capture_output=True, text=True,
                              env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], "INSTALLED": installed, **env})

    def test_installed_packages_do_not_touch_apt(self):
        everything = "docker.io docker-compose-v2 docker-buildx nginx fail2ban unattended-upgrades python3-yaml openssl rsync ufw"
        out = self.install_packages(everything)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertNotIn("apt_install", out.stdout, "обновление агента не скачивает списки пакетов зря")
        self.assertNotIn("apt_install", self.install_packages(everything, STATE="hi ").stdout, "замороженный пакет apt обновлять отказался бы")
        out = self.install_packages(everything.replace(" rsync", ""), STATE="hi ")
        self.assertIn("apt_install пакеты rsync\n", out.stdout, "рядом с замороженными просим только недостающее")

    def test_sudo_for_advice(self):
        everything = "docker.io docker-cli docker-compose docker-buildx nginx fail2ban unattended-upgrades python3-yaml openssl rsync ufw nftables"
        self.assertNotIn("apt_install", self.install_packages(everything, SERVER_OS="debian-13").stdout)
        # sudo бывает на машине, где идут тесты: рецепт не должен его увидеть.
        no_sudo = 'command() { [[ $* != "-v sudo" ]] && builtin command "$@"; };'
        self.assertIn("apt_install пакеты sudo\n", self.install_packages(everything, setup=no_sudo, SERVER_OS="debian-13").stdout)

    def test_ban_works_on_debian(self):
        others = "docker.io docker-cli docker-compose docker-buildx nginx fail2ban unattended-upgrades python3-yaml openssl rsync ufw"
        self.assertIn("apt_install пакеты nftables\n", self.install_packages(others, SERVER_OS="debian-13").stdout)

    def test_ufw_is_not_forced(self):
        others = "docker.io docker-compose-v2 docker-buildx nginx fail2ban unattended-upgrades python3-yaml openssl rsync"
        self.assertIn(" ufw\n", self.install_packages(others).stdout)
        for why in ({"AIRLOK_FIREWALL": "off"}, {"state": "FIREWALL=off\n"}, {"installed": others + " iptables-persistent", "state": "FIREWALL=airlok\n"}):
            out = self.install_packages(**{"installed": others, **why})
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertNotIn("apt_install", out.stdout, why)
            self.assertNotIn("ufw", out.stdout, why)

    def test_docker_ce_is_left_alone(self):
        self.docker()
        self.assertEqual(self.packages(INSTALLED="docker-ce containerd.io").stdout, "|Docker CE оставлен как был\n")

    def test_docker_ce_gets_missing_plugins_from_its_repo(self):
        self.docker(works="")
        out = self.packages(INSTALLED="docker-ce", CANDIDATES="docker-compose-plugin")
        self.assertEqual(out.stdout, "docker-compose-plugin|Docker CE оставлен как был\n", "buildx без кандидата не ставим")

    def test_docker_ce_without_compose_anywhere(self):
        self.docker(works="")
        out = self.packages(INSTALLED="docker-ce")
        self.assertEqual(out.returncode, 1)
        self.assertIn("docker-compose-plugin", out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "fail docker_no_compose")

    def test_unknown_docker_without_compose(self):
        self.docker(works="")
        out = self.packages()
        self.assertEqual(out.returncode, 1)
        self.assertIn("Второй Docker рядом ставить не будем", out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "fail docker_no_compose")

    def test_unknown_docker_with_compose(self):
        self.docker()
        self.assertEqual(self.packages().stdout, "|Docker оставлен как был\n")


class DefaultSiteTest(AptCase):
    PACKAGE = "server {\n\tlisten 80 default_server;\n\troot /var/www/html;\n}\n"

    def setUp(self):
        super().setUp()
        root = os.path.dirname(self.bin)
        self.nginx = os.path.join(root, "nginx")
        self.www = os.path.join(root, "www")
        os.makedirs(os.path.join(self.nginx, "sites-available"))
        os.makedirs(os.path.join(self.nginx, "sites-enabled"))
        os.makedirs(self.www)
        self.site = os.path.join(self.nginx, "sites-available", "default")
        with open(self.site, "w") as f:
            f.write(self.PACKAGE)
        os.symlink(self.site, os.path.join(self.nginx, "sites-enabled", "default"))
        open(os.path.join(self.www, "index.nginx-debian.html"), "w").close()
        md5 = hashlib.md5(self.PACKAGE.encode()).hexdigest()
        self.fake("dpkg", 'echo "nginx-common: $2"')
        self.fake("dpkg-query", 'printf " /etc/nginx/nginx.conf 0123\\n %s %s\\n"' % (os.path.realpath(self.site), md5))

    def pristine(self):
        funcs = func("default_site_pristine").replace("/etc/nginx", os.path.realpath(self.nginx)).replace("/var/www/html", self.www)
        out = subprocess.run(["bash", "-c", 'eval "$1"; default_site_pristine', "bash", funcs], capture_output=True, text=True,
                             env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"]})
        return out.returncode == 0

    def test_package_default_is_removable(self):
        self.assertTrue(self.pristine())

    def test_edited_default_stays(self):
        with open(self.site, "a") as f:
            f.write("# VPN fallback\n")
        self.assertFalse(self.pristine())

    def test_own_files_in_www_stay(self):
        open(os.path.join(self.www, "index.html"), "w").close()
        self.assertFalse(self.pristine())


@unittest.skipUnless(subprocess.run(["install", "--version"], capture_output=True).returncode == 0, "нужны GNU coreutils, как на сервере")
class NoSiteTest(AptCase):
    """Домен без сайта не достаётся первому приложению по алфавиту."""

    def setUp(self):
        super().setUp()
        self.root = os.path.dirname(self.bin)
        self.conf = os.path.join(self.root, "etc/nginx/conf.d/airlok-no-site.conf")
        # nginx -T печатает файлы с заголовком, как настоящий; nginx-fails — не принимает конфиг.
        self.fake("nginx", f"""cd {self.root}
case $1 in
-v) echo "nginx version: nginx/${{NGINX:-1.24.0}} (Ubuntu)" >&2 ;;
-T) $0 -t || exit 1; cat person.conf 2>/dev/null; [ ! -f {self.conf} ] || {{ echo "# configuration file {self.conf}:"; cat {self.conf}; }} ;;
-t) [ ! -e nginx-fails ] && ! {{ [ -f {self.conf} ] && grep -qE 'listen (80|443|0\\.0\\.0\\.0|\\[::\\]).* default' person.conf 2>/dev/null; }} ;;
esac""")
        self.fake("dpkg", '[[ $(printf "%s\\n" "$2" "$4" | sort -V | head -1) == "$4" ]]')

    def run_it(self, person="", **env):
        with open(os.path.join(self.root, "person.conf"), "w") as f:
            f.write("# configuration file /etc/nginx/sites-enabled/my:\n" + person)
        with open(LIB, encoding="utf-8") as f:
            text = re.search(r"^no_site\(\) \{\n.*?^\}\n", f.read(), re.S | re.M).group(0).replace("=/etc/", f"={self.root}/etc/")
        out = subprocess.run(["bash", "-c", 'source "$1"; eval "$2"; if no_site; then echo CHANGED; fi', "bash", LIB, text], capture_output=True, text=True,
                             env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], **env})
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stderr, "")
        return out.stdout

    def text(self):
        if not os.path.exists(self.conf):
            return ""
        with open(self.conf) as f:
            return f.read()

    def test_closes_both_ports_once(self):
        self.assertEqual(self.run_it(), "CHANGED\n")
        for line in ("listen 80 default_server;", "listen [::]:80 default_server;", "listen 443 ssl http2 default_server;", "listen [::]:443 ssl http2 default_server;"):
            self.assertIn(f"    {line}\n", self.text())
        self.assertEqual(self.text().count("return 444;"), 2)
        self.assertEqual(os.stat(os.path.join(self.root, "etc/ssl/airlok/_none.key")).st_mode & 0o777, 0o600)
        self.assertEqual(self.run_it(), "", "второй раз менять нечего")
        self.assertEqual(self.run_it(NGINX="1.28.0"), "CHANGED\n", "сервер обновили до Ubuntu 26.04")
        self.assertIn("    listen 443 ssl default_server;\n    listen [::]:443 ssl default_server;\n    http2 on;\n", self.text())

    def test_default_server_of_the_person_stays(self):
        self.run_it()
        self.assertEqual(self.run_it("server {\n  listen 0.0.0.0 default;\n  listen [::] default;\n  listen 443 ssl default_server;\n  listen [::]:443 ssl default_server;\n}\n"), "CHANGED\n")
        self.assertEqual(self.text(), "")
        self.assertEqual(self.run_it("server { listen 80; listen [::]:80; listen 443 ssl; listen [::]:443 ssl; }\n"), "")

    def test_first_site_of_the_person_stays(self):
        """Без default_server nginx отдаёт чужие домены первому сайту: если это сайт человека, так и остаётся."""
        mine = "server { listen 80; listen [::]:80; root /srv/my; }  # listen 443;\n#server { listen 443; }\n"
        shop = "# configuration file /etc/nginx/sites-enabled/airlok-shop.conf:\nserver {\n    listen 80;\n    listen [::]:80;\n    listen 443 ssl;\n    server_name shop.ru;\n}\n"
        self.run_it(mine + shop)
        self.assertNotIn("listen 80", self.text())
        self.assertIn("    listen 443 ssl http2 default_server;\n    listen [::]:443 ssl http2 default_server;\n", self.text())
        self.assertEqual(self.run_it(shop + "# configuration file /etc/nginx/sites-enabled/my:\n" + mine), "CHANGED\n", "первым стало приложение")
        self.assertIn("    listen 80 default_server;\n    listen [::]:80 default_server;\n", self.text())

    def test_each_address_on_its_own(self):
        self.run_it("server {\n  listen *:80;\n  listen 1.2.3.4:443 ssl default_server;\n  listen [::]:443 ssl;\n}\n")
        self.assertEqual([line.strip() for line in self.text().splitlines() if "listen" in line], ["listen [::]:80 default_server;", "listen 443 ssl http2 default_server;"])

    def test_nginx_refuses(self):
        self.run_it()
        was = self.text()
        fails = os.path.join(self.root, "nginx-fails")
        open(fails, "w").close()
        self.assertIn("оставили как было", self.run_it(NGINX="1.28.0"))
        self.assertEqual(self.text(), was)
        os.unlink(self.conf)
        out = self.run_it()
        self.assertIn("оставили как было", out)
        self.assertNotIn("CHANGED", out)
        self.assertEqual(self.text(), "")

    def test_web_runs_it_before_the_check(self):
        text = func("web")
        self.assertLess(text.index("rm -f /etc/nginx/sites-enabled/default"), text.index("no_site && changed=yes"))
        self.assertLess(text.index("nginx_sites && changed=yes"), text.index("no_site && changed=yes"))
        self.assertLess(text.index("no_site && changed=yes"), text.index("nginx_test yes"))


class DomainFreeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.etc = tmp.name
        for folder in ("bin", "sites-enabled", "sites-available", "conf.d", "vhosts"):
            os.mkdir(os.path.join(self.etc, folder))
        self.nginx("exit 1")

    def put(self, name, text):
        with open(os.path.join(self.etc, name), "w", newline="") as f:
            f.write(text)

    def nginx(self, script):
        self.put("bin/nginx", "#!/bin/bash\n%s\n" % script)
        os.chmod(os.path.join(self.etc, "bin", "nginx"), 0o755)

    def nginx_reads(self, *names):
        self.nginx('[[ $1 == -T ]] || exit 1; cd "%s"; for f in %s; do echo "# configuration file $PWD/$f:"; cat "$f"; echo; done' % (self.etc, " ".join(names)))

    def check(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            text = func("ensure_domain_free", src=f.read()).replace("/etc/nginx", self.etc)
        return subprocess.run(["bash", "-c", 'source "$1"; eval "$2"; APP_NAME=shop APP_DOMAIN=shop.example.ru; ensure_domain_free; echo "held=${DOMAIN_HELD:-}"', "bash", LIB, text],
                              capture_output=True, text=True, env={**os.environ, "PATH": os.path.join(self.etc, "bin") + os.pathsep + os.environ["PATH"]})

    def taken(self):
        out = self.check()
        self.assertEqual(out.returncode != 0, "домен shop.example.ru уже" in out.stderr, out.stderr)
        self.assertNotIn("внимание", out.stdout)
        return out.returncode != 0

    def test_domain_of_another_site(self):
        self.assertFalse(self.taken())
        for text, want in (
            ("server {\n    server_name www.my.example.ru Shop.example.ru;\n}\n", True),
            ("server { listen 80; server_name shop.example.ru; }", True),
            ("server {\n    server_name my.example.ru\n        shop.example.ru;\n}\n", True),
            ("server {\r\n    listen 443 ssl;\r\n    server_name shop.example.ru;\r\n}\r\n", True),
            ("server { server_name .shop.example.ru; }", True),
            ("server { server_name 'shop.example.ru'; }", True),
            ("server { listen [::]:80; location / { return 200; } server_name shop.example.ru; }", True),
            ("server { listen 203.0.113.5; server_name shop.example.ru; }", True),
            ("server { listen 8081; listen 443 ssl; server_name shop.example.ru; }", True),
            ("server {\n    listen 8081;\n    server_name shop.example.ru;\n}\n", False),
            ("server { listen 203.0.113.5:8080; listen [::]:8080; listen unix:/run/my.sock; server_name shop.example.ru; }", False),
            ("server { listen 8081; server_name shop.example.ru; }\nserver { listen 80; server_name my.example.ru; }", False),
            ("server {\n    server_name my.example.ru; # раньше shop.example.ru\n}\n", False),
            ("server {\n    # server_name shop.example.ru;\n    server_name my.example.ru;\n}\n", False),
            ("server { server_name .example.ru *.example.ru ~^shop; }", False),
            ("upstream shop { server shop.example.ru; }", False),
        ):
            for name in ("sites-enabled/my", "conf.d/my.conf"):
                with self.subTest(name=name, text=text):
                    self.put(name, text)
                    self.assertEqual(self.taken(), want)
                    os.unlink(os.path.join(self.etc, name))

    def test_sites_outside_the_usual_folders(self):
        for name in ("nginx.conf", "vhosts/my.conf"):
            with self.subTest(name=name):
                self.put(name, "http { server { server_name shop.example.ru; } }" if name == "nginx.conf" else "server { server_name shop.example.ru; }")
                self.nginx_reads(name)
                self.assertTrue(self.taken())
        self.put("sites-enabled/draft", "server { server_name shop.example.ru; }")
        self.put("nginx.conf", "http { }")
        self.nginx_reads("nginx.conf")
        self.assertFalse(self.taken(), "файл лежит, но nginx его не читает")

    def test_comments_not_in_utf8(self):
        with open(os.path.join(self.etc, "vhosts", "my.conf"), "wb") as f:
            f.write("# мой сайт\n".encode("cp1251") + b"server { server_name shop.example.ru; }")
        self.nginx_reads("vhosts/my.conf")
        self.assertTrue(self.taken())

    def test_own_site_connected_by_the_person(self):
        self.put("sites-available/airlok-shop.conf", "server { server_name shop.example.ru; }")
        for link in ("conf.d/airlok-shop.conf", "conf.d/my-shop.conf"):
            with self.subTest(link=link):
                os.symlink("../sites-available/airlok-shop.conf", os.path.join(self.etc, link))
                self.nginx_reads(link)
                self.assertFalse(self.taken(), "приложение не занимает домен само у себя")
                os.unlink(os.path.join(self.etc, link))
        self.put("conf.d/airlok-blog.conf", "server { server_name shop.example.ru; }")
        self.nginx_reads("conf.d/airlok-blog.conf")
        self.assertIn("rm %s/conf.d/airlok-blog.conf" % self.etc, self.check().stderr, "путь настоящий")

    def test_person_took_the_published_site_over(self):
        self.put("sites-available/airlok-shop.conf", "server { server_name shop.example.ru; }")
        self.put("conf.d/shop.conf", "server { server_name shop.example.ru www.example.ru; }")
        self.nginx_reads("conf.d/shop.conf")
        out = self.check()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("указан и в сайте nginx %s/conf.d/shop.conf" % self.etc, out.stdout)
        self.assertEqual(out.stdout.splitlines()[-1], "held=%s/conf.d/shop.conf" % self.etc)

    def test_domain_changed_after_publication(self):
        self.put("conf.d/my.conf", "server { server_name shop.example.ru; }")
        self.put("sites-enabled/airlok-shop.conf", "server {\n    server_name old.example.ru;\n}\n")
        self.assertTrue(self.taken(), "на новом домене ответил бы сайт человека")

    def test_published_site_is_not_stopped(self):
        self.put("sites-enabled/airlok-shop.conf", "server {\n    server_name shop.example.ru;\n}\n")
        self.assertFalse(self.taken())
        for name in ("sites-enabled/my", "conf.d/my.conf"):
            with self.subTest(name=name):
                self.put(name, "server { server_name shop.example.ru; }")
                out = self.check()
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn("указан и в сайте nginx %s" % os.path.join(self.etc, name), out.stdout)


class SiteTest(AptCase):
    """nginx_site: сайт появляется, только когда на него есть ссылка в sites-enabled."""

    def setUp(self):
        super().setUp()
        self.etc = os.path.join(os.path.dirname(self.bin), "etc")
        os.makedirs(os.path.join(self.etc, "nginx", "sites-available"))
        self.link = os.path.join(self.etc, "nginx", "sites-enabled", "airlok-shop.conf")
        self.site = os.path.join(self.etc, "nginx", "sites-available", "airlok-shop.conf")
        self.fake("openssl", "exit 0")
        self.fake("systemctl", "exit 0")
        self.fake("dpkg", "exit 1")

    def publish(self, accepts=True, held="", reads=True):
        self.fake("nginx", '[[ $1 != -t ]] || exit %d\n[[ $1 != -T ]] || echo "# configuration file %s:"' % (not accepts, self.link if reads else "/etc/nginx/nginx.conf"))
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            text = re.search(r"^nginx_site\(\) \{\n.*?^EOF\n.*?^\}\n", f.read(), re.M | re.S).group(0).replace("/etc/", self.etc + "/")
        text = text.replace("/var/log/nginx", self.etc)
        open(self.calls, "w").close()
        setup = ("DOMAIN_HELD='%s'; stage() { :; };" % held +
                 "  chmod() { :; }; le_enabled() { return 1; }; ensure_log_format() { return 1; }; no_site() { return 1; }; UPLOADS_ENABLED=0 UPLOADS_PUBLIC=0 "
                 "APP_NAME=shop APP_DOMAIN=shop.example.ru APP_PORT=3100 UPLOAD_MAX_MB=10 APP_DIR=/srv/apps/shop")
        return subprocess.run(["bash", "-c", 'source "$1"; %s; eval "$2"; %s; nginx_site' % (PORTABLE_WRITE, setup), "bash", LIB, text],
                              capture_output=True, text=True, env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"]})

    def test_link_is_restored(self):
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(os.readlink(self.link), self.site)
        self.assertEqual(self.publish().returncode, 0)
        self.assertNotIn("systemctl reload nginx", self.called(), "ничего не изменилось")
        os.unlink(self.link)
        out = self.publish()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(os.readlink(self.link), self.site, "файл сайта остался от публикации, которая не дошла до ссылки")
        self.assertIn("systemctl reload nginx", self.called())

    def test_site_turned_off_by_the_person(self):
        self.publish()
        os.unlink(self.link)
        open(os.path.join(self.etc, "airlok-shop.access.log"), "w").close()
        out = self.publish(reads=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertFalse(os.path.lexists(self.link), "nginx этот сайт уже отдавал — значит, его отключили")
        self.assertIn("сайт приложения отключён: ссылки %s нет" % self.link, out.stdout)
        self.assertNotIn("✓ https://", out.stdout)

    def test_site_the_person_serves_himself(self):
        self.publish()
        os.unlink(self.link)
        out = self.publish(held="/etc/nginx/conf.d/shop.conf")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertFalse(os.path.lexists(self.link), "человек отключил наш сайт и ведёт домен сам")
        self.assertIn("обслуживает ваш сайт nginx /etc/nginx/conf.d/shop.conf", out.stdout)
        self.assertNotIn("https://", out.stdout)

    def test_site_nginx_does_not_read(self):
        out = self.publish(reads=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("nginx не читает сайты Airlok", out.stdout)
        self.assertNotIn("✓ https://", out.stdout)

    def test_refused_site_is_not_left_connected(self):
        self.publish()
        os.unlink(self.link)
        out = self.publish(accepts=False)
        self.assertEqual(out.returncode, 1)
        self.assertIn("nginx не принял", out.stderr)
        self.assertFalse(os.path.lexists(self.link))
        self.assertTrue(os.path.exists(self.site))


def site_with_uploads(app_dir):
    """Конфиг сайта из шаблона app-deploy.sh с публичными загрузками png."""
    with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
        src = f.read()
    tpl = re.search(r'write_if_changed "/etc/nginx/sites-available/airlok-\$\{APP_NAME\}\.conf" 0644 <<EOF && changed=yes\n(.*?)\nEOF\n',
                    src, re.S).group(1).replace("$(tls_listen)", "    listen 443 ssl;")
    block = re.search(r'\t\tuploads_block="\n(.*?)"\n', src, re.S).group(1) + "\n        return 404;\n    }"
    values = {"APP_NAME": "shop", "APP_DOMAIN": "shop.example.ru", "APP_PORT": "3100", "cert": "/c", "key": "/k",
              "UPLOAD_MAX_MB": "10", "APP_DIR": app_dir}
    values["uploads_block"] = "\n" + re.sub(r"\$\{(\w+)\}", lambda m: values[m.group(1)], block)
    out = re.sub(r"\$\{(\w+)\}", lambda m: values[m.group(1)], tpl)
    return out.replace("\\$", "$").replace("\\\\", "\\")


class UploadsSymlinksTest(unittest.TestCase):
    APP_DIR = "/srv/apps/shop"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.new = site_with_uploads(self.APP_DIR)
        self.old = self.new.replace("        " + serverbase.uploads_symlinks_line(self.APP_DIR) + "\n", "")
        self.nginx_ok = True
        self.calls = []

    def runner(self, args, **_):
        self.calls.append(args)
        return subprocess.CompletedProcess(args, 0 if self.nginx_ok else 1, "", "bad directive")

    def site(self, name, text):
        path = os.path.join(self.dir, "airlok-%s.conf" % name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def apply(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = serverbase.nginx_uploads(os.path.join(self.dir, "airlok-*.conf"), self.runner)
        return rc, out.getvalue()

    def read(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    def test_template_forbids_foreign_symlinks(self):
        self.assertIn("        alias /srv/apps/shop/shared/uploads/;\n        disable_symlinks if_not_owner from=/srv/apps/shop/shared/uploads;\n",
                      self.new)
        self.assertNotEqual(self.old, self.new)

    def test_old_site_gets_the_template_line(self):
        self.assertEqual(serverbase.with_uploads_symlinks(self.old), self.new)
        self.assertEqual(serverbase.with_uploads_symlinks(self.new), self.new)

    def test_site_without_uploads_is_left(self):
        text = self.old.replace("location /uploads/ {", "location /files/ {")
        self.assertEqual(serverbase.with_uploads_symlinks(text), text)

    def test_hand_edited_site_is_skipped(self):
        self.assertIsNone(serverbase.with_uploads_symlinks(self.old.replace("        alias /srv", "        root /srv")))
        twice = self.old.replace("    location / {", "    location /uploads/ {\n    }\n    location / {")
        self.assertIsNone(serverbase.with_uploads_symlinks(twice))

    def test_apply_once_and_reload_needed(self):
        shop = self.site("shop", self.old)
        plain = self.site("blog", "server {}\n")
        odd = self.site("odd", self.old.replace("        alias /srv", "        root /srv"))
        self.assertEqual(self.apply(), (0, "shop\n"))
        self.assertEqual(self.read(shop), self.new)
        self.assertEqual(self.read(plain), "server {}\n")
        self.assertNotIn("disable_symlinks", self.read(odd))
        self.assertEqual(self.calls, [["nginx", "-t", "-q"]])
        self.assertEqual(self.apply(), (serverbase.EXIT_UNCHANGED, ""))
        self.assertEqual(len(self.calls), 1, "второй проход nginx не трогает")

    def test_rejected_config_is_restored(self):
        shop = self.site("shop", self.old)
        os.chmod(shop, 0o640)
        self.nginx_ok = False
        self.assertEqual(self.apply()[0], serverbase.EXIT_NGINX_FAILED)
        self.assertEqual(self.read(shop), self.old)
        self.assertEqual(stat.S_IMODE(os.stat(shop).st_mode), 0o640)
        self.assertEqual(sorted(os.listdir(self.dir)), ["airlok-shop.conf"], "временных файлов не осталось")


class UploadsGroupTest(unittest.TestCase):
    def setUp(self):
        groups = [g for g in os.getgroups() if g != os.getegid()]
        if not groups:
            self.skipTest("нужна вторая группа пользователя")
        self.gid = groups[0]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = os.path.join(tmp.name, "uploads")
        os.makedirs(os.path.join(self.top, "a", "b"))
        for name in ("x.png", "a/y.png", "a/b/z.png"):
            open(os.path.join(self.top, name), "w").close()
        self.outside = os.path.join(tmp.name, "secret.png")
        open(self.outside, "w").close()
        os.symlink(self.outside, os.path.join(self.top, "link.png"))
        os.symlink(tmp.name, os.path.join(self.top, "a", "up"))

    def run_group(self):
        serverbase.uploads_group(self.top, grp.getgrgid(self.gid).gr_name)

    def test_regroups_everything_inside_without_following_links(self):
        before = os.stat(self.outside).st_gid
        parent = os.stat(os.path.dirname(self.top))
        self.run_group()
        for root, dirs, files in os.walk(self.top):
            for name in files + dirs:
                path = os.path.join(root, name)
                if not os.path.islink(path):
                    self.assertEqual(os.lstat(path).st_gid, self.gid, path)
            st = os.stat(root)
            self.assertEqual(st.st_gid, self.gid, root)
            self.assertTrue(st.st_mode & stat.S_ISGID, root)
        self.assertEqual(os.stat(self.outside).st_gid, before, "файл по ссылке не тронут")
        after = os.stat(os.path.dirname(self.top))
        self.assertEqual((after.st_gid, after.st_mode), (parent.st_gid, parent.st_mode), "каталог по ссылке не тронут")


class SSHHardeningTest(AptCase):
    def setUp(self):
        super().setUp()
        root = os.path.dirname(self.bin)
        self.keys = os.path.join(root, "authorized_keys")
        with open(self.keys, "w") as f:
            f.write("ssh-ed25519 AAAA user@laptop\n")
        self.units = os.path.join(root, "systemd")
        os.makedirs(self.units)
        self.unit = os.path.join(self.units, "airlok-ssh-guard.service")
        self.dropin = os.path.join(root, "00-airlok.conf")
        self.pending = os.path.join(root, "state", "ssh-pending")
        self.rollback = os.path.join(root, "rollback")
        self.sshd_run = os.path.join(root, "run-sshd")
        self.reread = os.path.join(root, "reread")
        # Папки sshd нет во всех тестах: так на Ubuntu 24.04 после перезагрузки, пока по SSH никто не подключался.
        self.fake("sshd", '[[ -d "%s" ]] || { echo "Missing privilege separation directory" >&2; exit 255; }\n'
                  '[[ $1 == -t ]] && exit "${SSHD_T_RC:-0}"\n'
                  'printf "%%b\\n" "${SSHD_CONF:-passwordauthentication yes\\npermitrootlogin yes}"' % self.sshd_run)
        # IDLE — служба ssh не запущена: reload тогда падает, а команды с try- ничего не делают.
        self.fake("systemctl", 'case $1 in\nstop) [[ -n ${TIMER:-} ]] ;;\nis-enabled) exit "${ENABLED_RC:-1}" ;;\n'
                  'enable) exit "${ENABLE_RC:-0}" ;;\nreload | try-reload-or-restart)\n'
                  '[[ -z ${IDLE:-} ]] || { [[ $1 == try-* ]]; exit; }\n'
                  '{ [[ -e "%s" ]] && echo closed || echo open; } >>"%s" ;;\nesac' % (self.dropin, self.reread))
        self.fake("systemd-run", 'printf %%s "${@: -1}" >"%s"' % self.rollback)

    def run_ssh(self, command, **env):
        funcs = func("authorized_keys_present", "ssh_guard", "ssh_hardening", "confirm_ssh", "ssh_open") \
            .replace("/root/.ssh/authorized_keys", self.keys).replace("/etc/systemd/system", self.units)
        script = ('source "$1"; eval "$2"; %s; need_root() { :; }; SSH_DROPIN=$3 SSH_PENDING=$4 SSHD_RUN=$5 '
                  'SSH_ROLLBACK_UNIT=airlok-ssh-rollback SSH_GUARD_UNIT=airlok-ssh-guard.service SSH_ROLLBACK_SECONDS=180; "$6"'
                  % PORTABLE_WRITE)
        base = {k: v for k, v in os.environ.items() if k not in ("SUDO_USER", "AIRLOK_SSH_USER")}
        return subprocess.run(["bash", "-c", script, "bash", LIB, funcs, self.dropin, self.pending, self.sshd_run, command],
                              capture_output=True, text=True, env={**base, "PATH": self.bin + os.pathsep + os.environ["PATH"], **env})

    def guard(self):
        with open(self.unit, encoding="utf-8") as f:
            return dict(line.split("=", 1) for line in f.read().splitlines() if "=" in line)

    def close(self, **env):
        out = self.run_ssh("ssh_hardening", **env)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out

    def roll_back(self, **env):
        with open(self.rollback) as f:
            subprocess.run(["sh", "-c", f.read()], check=True, env={**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], **env})

    def test_closing_leaves_mark_that_survives_reboot(self):
        before = int(time.time())
        self.close()
        self.assertTrue(os.path.exists(self.dropin))
        with open(self.pending) as f:
            self.assertGreaterEqual(int(f.read()), before + 180)
        self.assertIn("systemctl enable --quiet airlok-ssh-guard.service", self.called())
        unit = self.guard()
        self.assertEqual(unit["ConditionPathExists"], self.pending)
        self.assertEqual(unit["DefaultDependencies"], "no", "иначе Before=ssh.socket даёт цикл через basic.target")
        self.assertEqual(unit["Before"].split(), ["ssh.service", "ssh.socket"])
        self.assertEqual(unit["WantedBy"], "multi-user.target")

    def test_guard_at_boot_returns_password(self):
        self.close()
        subprocess.run(self.guard()["ExecStart"].split(), check=True)
        self.assertFalse(os.path.exists(self.dropin))
        self.assertFalse(os.path.exists(self.pending))

    def test_timer_rollback_removes_mark(self):
        self.close()
        self.roll_back()
        self.assertFalse(os.path.exists(self.dropin))
        self.assertFalse(os.path.exists(self.pending))

    def test_running_sshd_rereads_every_change(self):
        self.close()
        self.roll_back()
        self.close()
        self.assertEqual(self.run_ssh("ssh_open").returncode, 0)
        with open(self.reread) as f:
            self.assertEqual(f.read().split(), ["closed", "open", "closed", "open"])

    def test_nobody_connected_since_boot(self):
        self.close(IDLE="1")
        self.assertTrue(os.path.exists(self.dropin))
        self.roll_back(IDLE="1")
        self.assertFalse(os.path.exists(self.dropin))
        self.close(IDLE="1")
        out = self.run_ssh("ssh_open", IDLE="1")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("вход по паролю открыт", out.stdout)
        self.assertFalse(os.path.exists(self.dropin))

    def test_confirm_removes_mark_and_keeps_closed(self):
        self.close()
        out = self.run_ssh("confirm_ssh", TIMER="1")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertFalse(os.path.exists(self.pending))
        self.assertTrue(os.path.exists(self.dropin))

    def test_confirm_without_timer_keeps_mark(self):
        self.close()
        self.assertEqual(self.run_ssh("confirm_ssh").returncode, 0)
        self.assertTrue(os.path.exists(self.pending), "откат не ставился или уже прошёл: закреплять нечего")

    def test_open_removes_mark(self):
        self.close()
        out = self.run_ssh("ssh_open")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertFalse(os.path.exists(self.pending))
        self.assertFalse(os.path.exists(self.dropin))

    def test_guard_is_not_rewritten_on_next_closing(self):
        self.close()
        self.assertIn("systemctl daemon-reload", self.called())
        os.remove(self.calls)
        self.assertEqual(self.run_ssh("ssh_hardening", ENABLED_RC="0").returncode, 0)
        calls = self.called()
        self.assertNotIn("systemctl daemon-reload", calls)
        self.assertFalse([c for c in calls if c.startswith("systemctl enable")])

    def test_rejected_config_leaves_nothing(self):
        out = self.run_ssh("ssh_hardening", SSHD_T_RC="1")
        self.assertEqual(out.returncode, 1)
        self.assertFalse(os.path.exists(self.dropin))
        self.assertFalse(os.path.exists(self.pending))

    def test_no_guard_no_closing(self):
        out = self.run_ssh("ssh_hardening", ENABLE_RC="1")
        self.assertEqual(out.returncode, 1)
        self.assertIn("вход по паролю не трогали", out.stderr)
        self.assertFalse(os.path.exists(self.dropin))
        self.assertFalse(os.path.exists(self.pending))
        self.assertFalse(os.path.exists(self.rollback))

    def test_already_closed_needs_no_guard(self):
        out = self.run_ssh("ssh_hardening", SSHD_CONF="passwordauthentication no\\npermitrootlogin without-password")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("уже настроен", out.stdout)
        self.assertFalse(os.path.exists(self.unit))
        self.assertFalse(os.path.exists(self.pending))


if __name__ == "__main__":
    unittest.main()
