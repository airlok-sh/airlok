"""Осмотр сервера: готовность к Airlok и порядок в отчёте. Запуск: python3 -m unittest discover tests"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_checkup  # noqa: E402
from test_checkup_access import AccessServer, Info, container, ss  # noqa: E402
from test_checkup_data import FindingsTest  # noqa: E402

import checkup  # noqa: E402
from checkup import Evidence, Finding, Skip, Space  # noqa: E402

MB = 2 ** 20
NGINX = {"/etc/nginx/nginx.conf": "http { include /etc/nginx/conf.d/*.conf; }"}


def recipe(name):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", name), encoding="utf-8") as f:
        return f.read()


INSTALL, SERVER_BASE, NOTIFY = recipe("install.sh"), recipe("recipes/server-base.sh"), recipe("recipes/notify.sh")


def functions(source, *names):
    """Текст функций рецепта: многострочных и в одну строку."""
    return "\n".join((re.search(r"^%s\(\) \{\n.*?\n\}\n" % name, source, re.M | re.S) or re.search(r"^%s\(\) \{.*\}\n" % name, source, re.M)).group() for name in names)


DIE = functions(INSTALL, "die", "install_mark", "die_as")


def os_release(name="ubuntu", version="24.04", pretty="Ubuntu 24.04.3 LTS"):
    return 'PRETTY_NAME="%s"\nID=%s\nVERSION_ID="%s"\n' % (pretty, name, version)


DEBIAN = os_release("debian", "13", "Debian GNU/Linux 13 (trixie)")
# Список систем и функции, которые из него берут названия.
SYSTEMS = re.search(r'^SUPPORTED_OS=.*', INSTALL, re.M).group()
NAMES = ("os_title", "os_names")


class ReadyServer(AccessServer):
    """Чистый сервер, к которому установка готова."""

    def __init__(self, containers=(), sockets=(), packages=(), memory=2048, disk=20000, swap=1, release=None, there=(), compose="Docker Compose version v2.40\n", docker=True, **changes):
        self.packages = packages
        programs = dict({"apt-cache": "docker-compose-plugin:\n  Candidate: (none)\n"}, **changes.pop("programs", {}))
        if docker and (containers or packages):
            def answer(args):
                if args[1] == "compose":
                    return compose
                if args[1] == "ps":
                    return "\n".join(c["Id"] for c in containers)
                return checkup.json.dumps(list(containers))
            programs.setdefault("docker", answer)
        texts = dict({"/etc/os-release": release or os_release(), "/proc/meminfo": "MemTotal: %d kB\nMemAvailable: 500000 kB\nSwapTotal: %d kB\n" % (memory * 1024, swap * 1024)},
                     **changes.pop("texts", {}))
        super().__init__(containers, sockets, programs=programs, texts=texts, spaces={"/": Space(0, disk * MB, 0, 0, False)},
                         stats=dict({"/run/systemd/system": Info()}, **{path: Info() for path in there}), **changes)

    def start(self, args, seconds):
        if args[0] == "dpkg-query":
            return (0, "ii ", "") if args[-1] in self.packages else (1, "", "no packages found")
        return super().start(args, seconds)


class ConnectTest(FindingsTest):
    def connect(self, server):
        self.look("connect", server)
        self.assertEqual((self.last["findings"], self.last["checked"]), ([], []))
        found = self.last["connect"]
        for text in [part for b in found["blockers"] for part in (b["detail"], b["fix"])] + [w["detail"] for w in found["warnings"]] + found["changes"]:
            self.assertEqual(checkup.clean(text), text, "очистка испортила наш собственный текст")
        self.shown = " ".join(checkup.render(self.last).split())
        return found

    def blockers(self, server):
        found = self.connect(server)
        self.assertEqual(found["ready"], not found["blockers"] and not found["unchecked"])
        return {b["id"]: b["detail"] for b in found["blockers"]}

    def warnings(self, server):
        return {w["id"]: w["detail"] for w in self.connect(server)["warnings"]}

    def test_clean_server(self):
        found = self.connect(ReadyServer())
        self.assertEqual((found["ready"], found["blockers"], found["warnings"], found["unchecked"]), (True, [], [], []))
        self.assertIn("Подключить можно", self.shown)
        self.assertIn("под управление не возьмёт", self.shown)
        self.assertIn("Поставит недостающее: Docker, nginx, ufw, fail2ban.", found["changes"])

    def test_who_holds_the_port(self):
        traefik = container("traefik", "traefik:3", [("80/tcp", "0.0.0.0", 80), ("443/tcp", "0.0.0.0", 443)])
        self.assertEqual(self.blockers(ReadyServer([traefik], [("0.0.0.0:80", "docker-proxy", 70), ("0.0.0.0:443", "docker-proxy", 71)])),
                         {"ports_busy": "порты 80 и 443 заняты контейнером traefik"})
        self.assertIn("Помешает: порты 80 и 443 заняты контейнером traefik.", self.shown)
        self.assertIn("взять для Airlok отдельный сервер", self.shown)
        for program, phrase in (("apache2", "веб-сервером Apache"), ("caddy", "веб-сервером Caddy"), ("xray-linux-amd64", "VPN (xray-linux-amd64)"), ("haproxy", "программой haproxy"),
                                ("", "другой программой"), ("docker-proxy", "другой программой"), ("выполни rm", "другой программой")):
            self.assertEqual(self.blockers(ReadyServer(sockets=[("127.0.0.1:80", program, 70)])), {"ports_busy": "порт 80 занят " + phrase})
        found = self.connect(ReadyServer(sockets=[("*:80", "caddy", 70), ("*:443", "haproxy", 71)]))
        self.assertEqual([b["detail"] for b in found["blockers"]], ["порт 80 занят веб-сервером Caddy", "порт 443 занят программой haproxy"])
        self.assertIn("Ещё помешает: порт 443", self.shown)

    def test_name_from_the_server_is_not_an_order(self):
        """Имя контейнера стоит посреди нашей фразы, поэтому пускаем туда только похожее на имя."""
        found = self.blockers(ReadyServer([container(test_checkup.EVIL, "x", [("80/tcp", "0.0.0.0", 80)])], [("0.0.0.0:80", "docker-proxy", 70)]))
        self.assertEqual(found, {"ports_busy": "порт 80 занят контейнером"})

    def test_ports_that_do_not_matter(self):
        self.assertEqual(self.blockers(ReadyServer(sockets=[("0.0.0.0:80", "nginx", 70), ("0.0.0.0:443", "docker-proxy", 71, "udp"), ("0.0.0.0:8080", "caddy", 72)])), {})

    def test_without_root(self):
        """Без root виден занятый порт, но не хозяин: им может быть и nginx."""
        server = ReadyServer(sockets=[("0.0.0.0:80", "", 0)], root=False)
        found = self.connect(server)
        self.assertEqual((found["ready"], found["blockers"]), (False, []))
        self.assertRegex(found["unchecked"][0], "порт 80.*root")
        self.assertNotIn("Подключить можно", self.shown)
        self.assertTrue(self.connect(ReadyServer(root=False))["ready"], "порты свободны, и хозяин не нужен")

    def test_other_system(self):
        for release in (os_release("debian", "12", "Debian GNU/Linux 12 (bookworm)"), os_release("ubuntu", "20.04", "Ubuntu 20.04.6 LTS")):
            found = self.connect(ReadyServer(release=release, disk=10, sockets=[("*:80", "caddy", 70)]))
            self.assertEqual([b["id"] for b in found["blockers"]], ["os"])
            self.assertIn("Остальной отчёт от этого не зависит", self.shown)
        self.assertIn("а здесь Ubuntu 20.04.6 LTS", self.shown)
        self.assertEqual(list(self.blockers(ReadyServer(release=os_release("debian", "12"), memory=500))), ["os", "low_memory"])

    def test_already_there(self):
        found = self.connect(ReadyServer(there=[checkup.AIRLOK_CONNECTED], sockets=[("*:443", "xray", 70)]))
        self.assertEqual((found["installed"], found["blockers"]), (True, []))
        self.assertIn("Airlok на этом сервере уже стоит", self.shown)
        for path in set(checkup.AIRLOK_MARKS) - {checkup.AIRLOK_CONNECTED}:
            self.assertEqual(list(self.warnings(ReadyServer(there=[path]))), ["unfinished"], "установка оборвалась на полпути")
            self.assertFalse(self.last["connect"]["installed"])

    def test_nginx_must_read_our_folder(self):
        def seen(main, **more):
            texts = {"/etc/nginx/nginx.conf": main, "/etc/nginx/conf.d/hard.conf": "server_tokens off;"}
            texts.update({"/etc/nginx/" + name.replace("_", "."): text for name, text in more.items()})
            return list(self.blockers(ReadyServer(texts=texts, there=list(texts))))
        for main in ("http { include /etc/nginx/conf.d/*.conf; }", "http { include conf.d/*; }", "http { include http.conf; }"):
            self.assertEqual(seen(main, http_conf="include /etc/nginx/conf.d/*.conf;"), [], main)
        for main in ("http { }", "http { include /etc/nginx/conf.d/hard.conf; }", "http { include /etc/nginx/*.conf; }", "http { server { include /etc/nginx/conf.d/*.conf; } }", "include /etc/nginx/conf.d/*.conf;"):
            self.assertEqual(seen(main), ["nginx_conflict"], main)

    def test_rules_of_the_person(self):
        for name in ("iptables-persistent", "netfilter-persistent"):
            found = self.connect(ReadyServer(packages=[name], docker=False))
            self.assertEqual([b["id"] for b in found["blockers"]], ["iptables_rules"])
            self.assertIn("--no-firewall", found["blockers"][0]["fix"])
        self.assertEqual(self.blockers(ReadyServer(packages=["iptables-persistent"], texts={"/etc/airlok/server.env": "FIREWALL=off\n"}, there=["/etc/airlok/server.env"], docker=False)), {})
        self.assertEqual(self.blockers(ReadyServer(packages=["iptables-persistent"], release=os_release(version="22.04"), docker=False)), {}, "в 22.04 они уживаются")

    def test_kubernetes(self):
        for args in (["/usr/bin/kubelet", "--config=/var/lib/kubelet/config.yaml"], ["/usr/local/bin/k3s server"], ["/usr/local/bin/k3s", "server"]):
            self.assertEqual(list(self.blockers(ReadyServer(rows=[(90, args, "")]))), ["kubernetes"])

    def test_folder(self):
        self.assertEqual(list(self.blockers(ReadyServer(there=["/opt/airlok"], texts={"/opt/airlok/notes.txt": ""}))), ["dir_not_git"])
        self.assertEqual(self.blockers(ReadyServer(there=["/opt/airlok"], texts={"/opt/airlok/.git/HEAD": ""})), {})

    def test_no_systemd(self):
        server = ReadyServer()
        server.stats = {}
        self.assertEqual(list(self.blockers(server)), ["no_systemd"])

    def test_unanswered(self):
        found = self.connect(ReadyServer(programs={"ss": Skip("timeout", "ss")}))
        self.assertEqual((found["ready"], found["unchecked"]), (False, ["порты 80 и 443 (не успели)"]))
        empty = checkup.assemble([], True, 1)["connect"]
        self.assertFalse(empty["ready"])
        self.assertTrue(empty["unchecked"], "до проверки не дошло — это не «можно»")

    def test_warnings(self):
        busy, steady = container("shop", "me/shop", RestartPolicy={"Name": "no"}), container("shop", "me/shop")
        for expected, server in (
            ("firewalld", ReadyServer(rows=[(90, ["/usr/bin/python3", "-s", "/usr/sbin/firewalld"], "")])),
            ("nginx_config", ReadyServer(there=["/etc/nginx/nginx.conf", "/etc/nginx/sites-enabled"], texts=NGINX)),
            ("docker_restart", ReadyServer([busy], packages=["docker.io"])),
            ("vpn", ReadyServer(sockets=[("0.0.0.0:51820", "", "", "udp")], programs={"iptables -t filter -S": "-P INPUT ACCEPT\n"})),
            ("container", ReadyServer(texts={"/run/systemd/container": "lxc"})),
        ):
            self.assertEqual(list(self.warnings(server)), [expected])
            self.assertTrue(self.last["connect"]["ready"])
        self.assertEqual(self.warnings(ReadyServer([steady], packages=["docker.io"])), {}, "поднимется сам")
        self.assertEqual(self.warnings(ReadyServer([busy], packages=[*checkup.AIRLOK_DOCKER["ubuntu"], *checkup.AIRLOK_PACKAGES])), {}, "ставить нечего, и Docker не обновится")
        debian = [*checkup.AIRLOK_DOCKER["debian"], *checkup.AIRLOK_PACKAGES]
        self.assertEqual(self.warnings(ReadyServer([busy], packages=debian, release=DEBIAN)), {}, "в Debian пакеты Docker называются иначе")
        self.assertEqual(list(self.warnings(ReadyServer([busy], packages=debian))), ["docker_restart"])

        foreign = self.connect(ReadyServer(there=["/etc/nginx/nginx.conf"], texts=NGINX))
        self.assertTrue(foreign["ready"], "папку для сайтов установка заведёт сама")
        self.assertIn("sites-enabled", " ".join(foreign["changes"]))

    def test_changes(self):
        clean = " ".join(self.connect(ReadyServer(swap=0))["changes"])
        self.assertIn("Включит файрвол ufw", clean)
        self.assertIn("подкачки", clean)
        lived_in = " ".join(self.connect(ReadyServer(packages=checkup.AIRLOK_PACKAGES + ("docker.io",), texts=dict(NGINX, **{"/etc/ufw/ufw.conf": "ENABLED=yes\n", "/usr/sbin/ufw": ""}),
                                                    there=["/etc/nginx/nginx.conf"]))["changes"])
        self.assertNotIn("Включит файрвол", lived_in)
        self.assertIn("права root через sudo", clean)
        self.assertNotIn("права root через sudo", lived_in)
        self.assertNotIn("недостающее", lived_in)
        self.assertNotIn("подкачки", lived_in)
        self.assertIn("рядом с вашими сайтами", lived_in)


class RecipesTest(FindingsTest):
    """Условия осмотра — те же, что у установки. Поменялся рецепт — упадёт здесь, а не у человека на сервере."""

    # Причина остановки → помеха в осмотре или почему её не узнать заранее.
    CODES = {
        "start/os_unsupported": "os", "preflight/os_version": "os", "preflight/low_memory": "low_memory", "preflight/low_disk": "low_disk", "preflight/ports_busy": "ports_busy",
        "docker_no_compose": "docker_no_compose", "docker_snap": "docker_snap", "dir_not_git": "dir_not_git",
        "preflight/iptables_rules": "iptables_rules", "nginx_conflict": "nginx_conflict",
        # Ошибки в настройках nginx видит только он сам, а при проверке он пишет на диск: об этом предупреждаем.
        "nginx_config": None,
        # Так бывает на OpenVZ и LXC: об этом предупреждаем.
        "ufw_failed": None,
        # Без systemd Docker не запустится, а об упавшем отчёт говорит и так.
        "docker_start": "no_systemd",
        # Сеть. Осмотр в неё не ходит, и отчёт это говорит.
        "github_unreachable": None, "dashboard_unreachable": None, "bad_signature": None,
        # Видно только во время установки.
        "apt_busy": None, "apt_failed": None, "service_failed": None,
        # Дело в команде или токене, а не в сервере.
        "not_root": None, "bad_option": None, "start/bad_option": None, "token_rejected": None,
    }

    # Установка здесь не остановится, но сломает то, что работает.
    OWN = {"kubernetes"}

    def test_every_refusal_is_known(self):
        code = r'\bdie_as "?([a-z_/]+)'
        found = set(re.findall(code, SERVER_BASE + INSTALL + NOTIFY)) | set(re.findall(r"\bcode=((?:start|preflight)/\w+)", SERVER_BASE))
        self.assertEqual(found, set(self.CODES), "у установки появилась или пропала причина остановиться: решите, видит ли её осмотр")
        named = set(re.findall(r'(?:blocker\(|yield blocker\()"(\w+)"', test_checkup.SourceTest.SOURCE))
        self.assertEqual(named, set(filter(None, self.CODES.values())) | self.OWN)
        self.assertIn("nginx не читает папку /etc/nginx/conf.d", SERVER_BASE)

    def refusal(self, names, run, **env):
        """На чём остановился бы рецепт: настоящие функции, подставной сервер."""
        source = functions(SERVER_BASE, *names)
        for path, name in (("/etc/os-release", "OS_RELEASE"), ("/proc/meminfo", "MEMINFO"), ("/var/lib/airlok/setup-started", "STARTED"), ("/snap/bin/docker", "SNAP")):
            source = source.replace(path, '"$%s"' % name)
        fakes = ('df() { printf "head\\n/dev/sda1 1 1 %s 1 /\\n" "$DISK"; }; ss() { printf "%s" "$SS"; }; pkg_installed() { [[ " $PACKAGES " == *" $1 "* ]]; }; '
                 'command() { [[ -n $DOCKER ]]; }; docker() { [[ -n $COMPOSE ]]; }; apt_candidate() { [[ -n $CANDIDATE ]]; }; note() { :; }; ')
        done = subprocess.run(["bash", "-c", "%s\n%s\n%s\n%s" % (DIE, source, fakes, run)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=dict({"PATH": os.environ["PATH"], "AIRLOK_INSTALL_FD": "1", "LC_ALL": "C"}, **env))
        mark = re.search(r"^fail (\S+)", done.stdout.decode("utf-8", "replace"), re.M)
        self.assertEqual(done.returncode != 0, mark is not None, done.stderr.decode("utf-8", "replace"))
        return self.CODES[mark.group(1)] if mark else None

    def seen(self, server):
        self.look("connect", server)
        return next((b["id"] for b in self.last["connect"]["blockers"]), None)

    def file(self, text):
        name = os.path.join(self.folder, "f%d" % len(os.listdir(self.folder)))
        with open(name, "w", encoding="utf-8") as f:
            f.write(text)
        return name

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def test_system(self):
        for name, version in (("ubuntu", "22.04"), ("ubuntu", "24.04"), ("ubuntu", "26.04"), ("ubuntu", "20.04"), ("ubuntu", "25.10"), ("ubuntu", "28.04"), ("debian", "11"), ("debian", "12"), ("debian", "13"), ("debian", "14"), ("almalinux", "9.7")):
            text = os_release(name, version)
            with self.subTest(name=name, version=version):
                self.assertEqual(self.seen(ReadyServer(release=text)), self.refusal(["check_os", *NAMES], SYSTEMS + "; check_os", OS_RELEASE=self.file(text)))

    def test_same_systems(self):
        done = subprocess.run(["bash", "-c", "%s\n%s\nos_names" % (SYSTEMS, functions(INSTALL, *NAMES))], stdout=subprocess.PIPE, check=True)
        self.assertEqual(done.stdout.decode().strip(), "%s и %s" % (", ".join(checkup.AIRLOK_SYSTEMS[:-1]), checkup.AIRLOK_SYSTEMS[-1]))
        for name, packages in checkup.AIRLOK_DOCKER.items():
            self.assertIn("DOCKER_PKGS=(%s)" % " ".join(packages), SERVER_BASE, name)

    def test_resources_and_ports(self):
        rows = [("0.0.0.0:80", "nginx", 1)], [("0.0.0.0:80", "caddy", 1)], [("[::]:443", "xray", 1)], [("127.0.0.1:443", "node", 1)], [("0.0.0.0:80", "", 1)]
        for memory, disk, started, sockets in [(699, 20000, False, ()), (700, 20000, False, ()), (2048, 4999, False, ()), (2048, 5000, False, ()), (2048, 100, True, ())] + [
                (2048, 20000, False, row) for row in rows]:
            with self.subTest(memory=memory, disk=disk, started=started, sockets=sockets):
                there = ["/var/lib/airlok/setup-started"] if started else []
                expected = self.refusal(["check_resources", "os_title", "port_program", "port_owner", "port_busy"], "check_resources", MEMINFO=self.file("MemTotal: %d kB\n" % (memory * 1024)),
                                        DISK=str(disk), STARTED=self.file("") if started else "/nonexistent", SS=ss(*sockets).replace("tcp ", ""), SERVER_OS="ubuntu-24.04")
                self.assertEqual(self.seen(ReadyServer(memory=memory, disk=disk, there=there, sockets=sockets)), expected)
        self.assertIn("'( sport = :80 or sport = :443 )'", SERVER_BASE, "других портов установка не проверяет")

    def test_firewall_rules(self):
        for system in re.findall(r"[a-z]+-[\d.]+", SYSTEMS):
            name, version = system.split("-")
            for package in ("", "iptables-persistent", "netfilter-persistent"):
                with self.subTest(system=system, package=package):
                    expected = self.refusal(["iptables_package", "check_firewall"], 'dpkg-query() { [[ $3 != "$PACKAGES" ]] || printf "ii "; }; check_firewall',
                                            SERVER_OS=system, PACKAGES=package or "none")
                    self.assertEqual(self.seen(ReadyServer(release=os_release(name, version), packages=[package], docker=False)), expected)

    def test_docker(self):
        every = [(packages, snap, there, compose, candidate) for packages in ((), ("docker.io",), ("docker-ce",)) for snap in (False, True) for there in (False, True)
                 for compose in (False, True) for candidate in (False, True) if there or not (packages or compose)]
        for packages, snap, there, compose, candidate in every:
            with self.subTest(packages=packages, snap=snap, there=there, compose=compose, candidate=candidate):
                expected = self.refusal(["docker_packages"], "docker_packages", SERVER_OS="ubuntu-24.04", PACKAGES=" ".join(packages), SNAP=self.file("") if snap else "/nonexistent",
                                        DOCKER="1" if there or snap else "", COMPOSE="1" if compose else "", CANDIDATE="1" if candidate else "")
                answer = {"docker": "Docker Compose version v2" if compose else ""} if there else {}
                policy = "  Candidate: %s\n" % ("2.40" if candidate else "(none)")
                server = ReadyServer(packages=packages, docker=False, there=["/snap/bin/docker"] if snap else [], programs=dict({"apt-cache": policy}, **answer))
                self.assertEqual(self.seen(server), expected)

    def test_what_is_told_about_the_installation(self):
        marks = re.findall(r"/etc/\S+", functions(INSTALL, "installed_before"))
        self.assertEqual(set(marks), set(checkup.AIRLOK_MARKS))
        listed = re.search(r'pkgs=\("\$\{DOCKER_PKGS\[@\]\}" ([^)]*)\)', SERVER_BASE).group(1).split()
        self.assertEqual({"ufw", *listed[:2]}, set(checkup.AIRLOK_PACKAGES))
        self.assertIn("swap > 0 || mem >= %d" % checkup.SWAP_BELOW_MB, SERVER_BASE)
        self.assertIn("ufw_run --force enable", SERVER_BASE)
        self.assertIn("--no-firewall) export AIRLOK_FIREWALL=off", INSTALL)
        self.assertIn("firewall-ports --listening", SERVER_BASE, "всё, что слушает, остаётся открытым")
        self.assertIn('server-base.sh" --skip-ssh', INSTALL, "вход по SSH сама не меняет")


class OrderTest(FindingsTest):
    def test_urgent_first(self):
        def found(server):
            for name in ("services.failed", "updates.manual", "backup.none", "port.db_open", "malware.process", "ssh.password"):
                yield Finding(name, "high", name, "Риск.", "Совет.", [Evidence("x", name)])
            yield Finding("disk.full", "crit", "Диск", "Риск.", "Совет.")
        report = self.report(AccessServer(), checkup.Check("all", "Всё", found))
        self.assertEqual([f["id"] for f in report["findings"]],
                         ["disk.full", "malware.process", "port.db_open", "ssh.password", "backup.none", "updates.manual", "services.failed"])

    def test_every_finding_has_a_place(self):
        source = test_checkup.SourceTest.SOURCE
        ids = set(re.findall(r'(?:Finding|Question)\(\s*"([a-z0-9_]+\.[a-z0-9_]+)"', source))
        self.assertGreater(len(ids), 40)
        self.assertEqual({name for name in ids if not name.startswith(checkup.ORDER)}, set())

    def test_long_advice_is_told_once(self):
        def found(server):
            for name in ("docker.privileged", "docker.logs"):
                yield Finding(name, "high", name, "Риск. " + checkup.HOSTER, checkup.RECREATE + " Потом %s." % name)
        report = self.report(AccessServer(), checkup.Check("all", "Всё", found))
        self.assertTrue(all(checkup.RECREATE in f["fix"] for f in report["findings"]), "в JSON каждый совет полный")
        text = " ".join(checkup.render(report).split())
        self.assertEqual((text.count(checkup.RECREATE), text.count(checkup.HOSTER)), (1, 1))
        self.assertIn("как в пункте 1", text)


if __name__ == "__main__":
    unittest.main()
