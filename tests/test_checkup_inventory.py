"""Опись сервера: что работает и что с чем связано. Запуск: python3 -m unittest discover tests"""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_checkup import EVIL, LINUX, CheckTest, TempTest, checkup, file, strings  # noqa: E402
from test_checkup_access import PASSWD, container, ss  # noqa: E402
from test_checkup_apps import AppServer  # noqa: E402
from test_checkup_data import conf, processes  # noqa: E402
from test_checkup_lists import BORN, KEY, LATER, stamp, unit  # noqa: E402

Skip = checkup.Skip
DB, WEB = "d1" * 32, "e2" * 32


class InventoryServer(AppServer):
    """AppServer, который знает, сколько весят папки: weights — путь → байты или Skip."""

    def __init__(self, *args, weights=None, **options):
        super().__init__(*args, **options)
        self.weights = weights or {}

    def weigh(self, folder, seconds):
        return self.answer(self.weights.get(folder), folder)


def program(pid, command, where="", folder="/", parent=1, uid=0, path=""):
    """Один процесс. where — служба, номер контейнера или пусто, если его запустили из терминала."""
    cgroup = "/system.slice/" + ("docker-%s.scope" % where if len(where) == 64 else where) if where else "/user.slice/user-0.slice/session-3.scope"
    args = command if isinstance(command, list) else command.split()
    root = "/proc/%d/" % pid
    return ({root + "cmdline": "\0".join(args) + "\0", root + "cgroup": "0::%s\n" % cgroup, root + "stat": "%d (x y) S %d 1 1 0" % (pid, parent),
             root + "status": "Name:\tx\nUid:\t%d\t%d\t%d\t%d\n" % (uid, uid, uid, uid)},
            {root + "cwd": folder, root + "root": "/", root + "exe": path or args[0]})


def box(name, image="me/app", number="", ports=(), networks=None, mounts=(), **host):
    """Ответ docker inspect. networks — сеть: (адрес, псевдонимы), mounts — (папка внутри, папка на сервере)."""
    answer = container(name, image, ports, **host)
    answer.update({"Id": number or answer["Id"], "Mounts": [{"Type": "volume", "Destination": inner, "Source": outer} for inner, outer in mounts]})
    answer["NetworkSettings"]["Networks"] = {net: {"IPAddress": address, "Gateway": "172.18.0.1", "Aliases": list(names)} for net, (address, names) in (networks or {}).items()}
    return answer


def docker(*boxes, labels=None):
    listed = [{"ID": b["Id"], "Names": b["Name"][1:], "Image": b["Config"]["Image"], "State": b["State"].get("Status", "running"), "Status": "Up 2 hours",
               "Labels": (labels or {}).get(b["Name"][1:], "")} for b in boxes]

    def answer(args):
        if args[1] == "ps":
            return "\n".join(b["Id"] for b in boxes) if "-aq" in args else "\n".join(map(json.dumps, listed))
        return json.dumps(boxes) if args[1] == "inspect" else "Docker version 29"
    return answer


def server(*programs, sockets=(), files=(), boxes=(), labels=None, services=(), texts=None, links=None, systemctl=None, **options):
    """Сервер, на котором работает только это. files — сокеты-файлы: (путь, программа, номер процесса)."""
    known, places = dict(processes(), **{"/etc/passwd": PASSWD, KEY: "", "/etc/crontab": ""}), {"/proc/1/root": "/"}
    for part, link in programs:
        known.update(part)
        places.update(link)
    answers = {
        "ss -H -tulnp": ss(*sockets), "ip": "1: lo    inet 127.0.0.1/8 scope host lo\\ \n2: eth0    inet 203.0.113.7/24 scope global eth0\\ \n3: docker0    inet 172.17.0.1/16 scope global docker0\\ \n",
        "ss -H -xlnp": "".join('u_str LISTEN 0 5 %s 1368 * 0 users:(("%s",pid=%s,fd=4))\n' % row for row in files), "dpkg-query": "x: /x\n",
        "systemctl": systemctl or (lambda args: "\n".join(services) if args[-1] == "*.service" else "")}
    if boxes:
        answers["docker"] = docker(*boxes, labels=labels)
    return InventoryServer(answers, dict(known, **texts or {}), links=dict(places, **links or {}),
                           stats=dict({KEY: (0o644, BORN)}, **options.pop("stats", {})), **options)


class InventoryTest(CheckTest):
    maxDiff = None

    def look(self, fake, *missed, check="inventory"):
        """Опись. missed — чего она не узнала: слова из «не проверено»."""
        report = self.report(fake, check)
        details = [s["detail"] for s in report["skipped"]]
        self.assertEqual(len(details), len(missed), details)
        for word, detail in zip(missed, details):
            self.assertIn(word, detail)
        self.text = checkup.render(report, 1000)
        return report["inventory"]

    def leads(self, site):
        """Куда ведёт сайт: коротко, одними непустыми полями."""
        return [tuple(filter(None, (lead["path"], lead["kind"], lead["name"], lead["port"], lead["folder"]))) for lead in site["leads"]]


class ContainersTest(InventoryTest):
    def test_rows(self):
        shop = "com.docker.compose.project=shop,com.docker.compose.project.working_dir=/srv/shop,com.docker.compose.service="
        dead = box("shop-job-1", "me/job:2", RestartPolicy={"Name": "no"})
        dead["State"] = {"Running": False, "Status": "exited"}
        sick = box("shop-web-1", "me/web:2", ports=[("3000/tcp", "127.0.0.1", 3100), ("3000/tcp", "::1", 3100)])
        sick.update(RestartCount=4)
        sick["State"]["Health"] = {"Status": "unhealthy"}
        found = self.look(server(boxes=[sick, dead, box("bot")], labels={"shop-web-1": shop + "web", "shop-job-1": shop + "job"}))
        self.assertEqual([(c["name"], c["state"], c["ports"], c["restarts"], c["autostart"], c["health"], c["project"]) for c in found["containers"]], [
            ("shop-web-1", "running", [3100], 4, True, "unhealthy", "shop"), ("shop-job-1", "exited", [], None, False, "", "shop"), ("bot", "running", [], None, True, "", "")])
        self.assertEqual(found["compose"], [{"name": "shop", "folder": "/srv/shop", "services": ["job", "web"], "running": 1, "total": 2}])
        self.assertIn("На сервере работает: 2 контейнера.", self.text)
        self.assertIn("· shop-web-1 — me/web:2, порт 3100, не проходит свою проверку", self.text)
        self.assertIn("остановлены: 1", self.text)
        self.assertNotIn("shop-job-1", self.text)

    def test_no_docker(self):
        self.assertEqual(self.look(server())["containers"], [])
        self.assertNotIn("ОПИСЬ СЕРВЕРА", self.text)

    def test_docker_does_not_answer(self):
        """Остальная опись остаётся."""
        fake = server(program(9, "/usr/bin/redis-server", "redis-server.service", "/var/lib/redis"), weights={"/var/lib/redis": 5 * 2 ** 20})
        fake.programs["docker"] = lambda args: "Docker version 29" if args[1] == "--version" else fake.answer(Skip("timeout", "docker"), "")
        self.assertEqual([d["kind"] for d in self.look(fake, "docker")["databases"]], ["Redis"])


class Pm2Test(InventoryTest):
    HOME = "/home/ivan/.pm2"

    def pm2(self, *programs, saved=(), pids=None, title="PM2 v7.1.4: God Daemon (/home/ivan/.pm2)", **options):
        texts = {"%s/pids/%s.pid" % (self.HOME, name): str(pid) for name, pid in (pids or {}).items()}
        texts[self.HOME + "/pids/rest"] = ""
        if saved:
            texts[self.HOME + "/dump.pm2"] = json.dumps([dict({"exec_mode": "fork_mode", "pm_cwd": "/srv/old", "args": ["--token", "hunter2"], "env": {"DB": "hunter2"}}, **a) for a in saved])
        return server(program(40, [title], uid=1000), *programs, texts=dict(texts, **options.pop("texts", {})), **options)

    def test_apps(self):
        found = self.look(self.pm2(
            program(41, "node /srv/api/app.js", folder="/srv/api", parent=40), program(42, "npm start", folder="/srv/front", parent=40), program(43, "sh -c next", parent=42),
            program(44, "next-server", parent=43), program(45, "python3 bot.py", folder="/srv/bot", parent=40), program(46, "node %s/modules/pm2-logrotate/app.js" % self.HOME, parent=40),
            saved=[{"name": "api"}, {"name": "front"}, {"name": "my bot"}, {"name": "old"}], pids={"api-0": 41, "front-1": 42, "my-bot-2": 45, "pm2-logrotate-3": 46, "old-4": 41000},
            sockets=[("*:3001", "node", 41), ("*:3003", "next-server", 44)]))
        self.assertEqual(found["pm2"], [
            {"name": name, "user": "ivan", "folder": folder, "running": bool(ports is not None), "processes": int(ports is not None), "saved": True, "ports": ports or []}
            for name, folder, ports in (("api", "/srv/api", [3001]), ("front", "/srv/front", [3003]), ("my bot", "/srv/bot", []), ("old", "/srv/old", None))])
        self.assertIn("3 приложения pm2", self.text)
        self.assertIn("· old — остановлено", self.text)

    def test_unsaved(self):
        found = self.look(self.pm2(program(41, "node app.js", parent=40), pids={"api-0": 41}))
        self.assertEqual([(a["name"], a["running"], a["saved"]) for a in found["pm2"]], [("api", True, False)])

    def test_cluster(self):
        """Порт кластера держит сам pm2: чей он, видно, только если кластер один."""
        workers = [program(41, "node shop.js", parent=40), program(42, "node shop.js", parent=40), program(43, "node api.js", parent=40)]
        for mode, name, ports in (("fork_mode", "shop", [3002]), ("cluster_mode", "", [])):
            fake = self.pm2(*workers, saved=[{"name": "shop", "exec_mode": "cluster_mode"}, {"name": "api", "exec_mode": mode}], pids={"shop-0": 41, "shop-1": 42, "api-2": 43},
                            sockets=[("*:3002", "PM2 v7.1.4: God", 40)])
            self.assertEqual([(a["name"], a["processes"], a["ports"]) for a in self.look(fake)["pm2"]], [("api", 1, []), ("shop", 2, ports)])
            self.assertEqual(checkup.pm2_app(fake, "40"), name)

    def test_home(self):
        """У длинного заголовка папку обрезало: берём домашнюю."""
        found = self.look(self.pm2(program(41, "node app.js", parent=40), pids={"api-0": 41}, title="PM2 v7.1.4: God Daemon (/home/iv"))
        self.assertEqual([a["name"] for a in found["pm2"]], ["api"])

    def test_unknown(self):
        texts = {self.HOME + "/dump.pm2": Skip("no_root", self.HOME + "/dump.pm2")}
        fake = self.pm2(program(41, "node app.js", parent=40), texts=texts, sockets=[("*:3001", "node", 41)])
        self.assertEqual(self.look(fake, "приложения pm2: " + self.HOME)["pm2"], [])
        self.assertEqual(checkup.answering(fake, "41")[1:3], ("pm2", ""))
        self.look(self.pm2(program(41, "node app.js", parent=40)), "как называются некоторые приложения")
        self.look(self.pm2(texts={self.HOME + "/dump.pm2": "[{"}), "dump.pm2: не разобрали")

    def test_inside_container(self):
        fake = server(program(40, ["PM2 v5.3.0: God Daemon (/root/.pm2)"], WEB), program(41, "node app.js", WEB, parent=40), boxes=[box("web", number=WEB)])
        self.assertEqual(self.look(fake)["pm2"], [])
        self.assertEqual(checkup.answering(fake, "41")[1:3], ("container", "web"))


class ServicesTest(InventoryTest):
    def test_own(self):
        """Своё и поставленное — с портами. Того, что пришло с системой или закрыто через mask, нет."""
        fake = server(
            program(7, "python3 -m http.server", "api.service"), sockets=[("127.0.0.1:8000", "python3", 7), ("0.0.0.0:51000", "python3", 7, "udp"), ("0.0.0.0:53", "python3", 7, "udp")],
            services=[unit("api.service"), unit("sync.service", ActiveState="failed"), unit("report.service", ActiveState="inactive", TriggeredBy="report.timer"),
                      unit("ssh.service", FragmentPath="/run/x/ssh.service"), unit("getty.service", LoadState="masked"), unit("nginx.service", FragmentPath="/lib/systemd/system/nginx.service")],
            texts={"/var/log/dpkg.log": stamp(LATER) + " install nginx-common:all <none> 1.24\n"},
            stats={"/etc/systemd/system/%s.service" % name: (0o644, LATER) for name in ("api", "sync", "report", "getty")})
        fake.programs["dpkg-query"] = "nginx-common: /lib/systemd/system/nginx.service\n"
        self.assertEqual([(s["name"], s["origin"], s["ports"]) for s in self.look(fake)["services"]],
                         [("api.service", "manual", [53, 8000]), ("nginx.service", "added", []), ("report.service", "manual", []), ("sync.service", "manual", [])])
        self.assertIn("1 своя служба", self.text)
        self.assertLess(self.text.index("· sync.service — упала"), self.text.index("· api.service — работает, порты 53, 8000"))
        for name in ("report.service", "nginx.service"):
            self.assertNotIn(name, self.text)

    def test_schedule(self):
        """Команда задания остаётся на сервере, а в отчёт идёт имя."""
        cron = "30 4 * * * /opt/backup.sh --password hunter2\n@reboot /opt/boot.sh\n"
        fake = server(texts={"/var/spool/cron/crontabs/root": cron, "/etc/cron.daily/copy.sh": "#!/bin/sh\n"},
                      stats={"/var/spool/cron/crontabs/root": (0o600, LATER, 0, LATER), "/etc/cron.daily/copy.sh": (0o755, LATER, 0, LATER)})
        report = self.report(fake, "inventory")
        self.assertEqual([(j["name"], j["broken"]) for j in report["inventory"]["cron"]], [("backup.sh", ""), ("boot.sh", ""), ("copy.sh", "name")])
        text = checkup.render(report)
        self.assertRegex(text, r"· backup\.sh — следующий запуск \d\d\.\d\d в 04:30\n")
        self.assertIn("· boot.sh — при загрузке сервера", text)
        self.assertIn("· copy.sh — не запустится: cron пропускает файлы с точкой в имени", text)
        self.assertNotIn("hunter2", json.dumps(report) + text)


class SitesTest(InventoryTest):
    def sites(self, config, *programs, texts=None, **options):
        found = self.look(server(*programs, texts=dict(conf(config), **texts or {}), **options))["sites"]
        return {", ".join(site["names"]): site for site in found}

    def lead(self, body, *programs, **options):
        """Куда ведёт сайт с такими настройками."""
        (site,) = self.sites("server { listen 80; server_name a.example.ru; %s }" % body, *programs, **options).values()
        return self.leads(site)

    def test_who_answers(self):
        """Домен → порт → тот, кто на нём отвечает."""
        api = program(7, "gunicorn app:app", "api.service")
        hand = program(8, "/usr/bin/python3 bot.py --token hunter2", folder="/srv/bot")
        # Служба здесь — supervisor, а работает в ней программа человека.
        kept = program(9, "/srv/sup/run.py", "supervisor.service", folder="/srv/sup")
        web = box("web", number=WEB, ports=[("8000/tcp", "127.0.0.1", 3100)], networks={"bridge": ("172.18.0.5", ())})
        sockets = [("127.0.0.1:3100", "docker-proxy", 5), ("127.0.0.1:8000", "gunicorn", 7), ("*:8090", "python3", 8), ("*:8091", "run.py", 9), ("203.0.113.7:9000", "gunicorn", 7),
                   ("0.0.0.0:7000", "", ""), ("0.0.0.0:4000", "gunicorn", 7, "udp")]
        for address, answer in (
                ("127.0.0.1:3100", ("container", "web", 3100)), ("localhost:3100/app/", ("container", "web", 3100)), ("127.0.0.1:8000", ("service", "api.service", 8000)),
                ("localhost:8090", ("process", "python3", 8090, "/srv/bot")), ("localhost:8091", ("process", "run.py", 8091, "/srv/sup")),
                ("127.0.0.1:4000", ("nobody", 4000)), ("127.0.0.1:7000", ("unknown", 7000)),
                # Слушают этот порт, но на другом адресе: сюда не ответит никто.
                ("127.0.0.1:9000", ("nobody", 9000)), ("203.0.113.7:9000", ("service", "api.service", 9000)),
                ("172.18.0.5:8000", ("container", "web", 8000)), ("backend.example.com", ("outside", "backend.example.com:80")), ("backend:3000", ("unknown", "backend:3000")),
                ("$where", ("unknown",)), ("app.$zone", ("unknown",)), ("me:hunter2@backend.example.com", ("unknown",)), ("hunter2@backend.example.com", ("unknown",))):
            with self.subTest(address):
                self.assertEqual(self.lead("location / { proxy_pass http://%s; }" % address, api, hand, kept, boxes=[web], sockets=sockets), [("/", *answer)])
                self.assertNotIn("hunter2", self.text)

    def test_same_port_on_two_addresses(self):
        """Отвечает тот, кто слушает сам адрес, а не тот, кто слушает все сразу."""
        two = [program(7, "one", "one.service"), program(8, "two", "two.service")]
        for sockets in ([("0.0.0.0:81", "one", 7), ("127.0.0.1:81", "two", 8)], [("127.0.0.1:81", "two", 8), ("0.0.0.0:81", "one", 7)]):
            self.assertEqual(self.lead("location / { proxy_pass http://127.0.0.1:81; }", *two, sockets=sockets), [("/", "service", "two.service", 81)])

    def test_kubernetes_ports_have_no_program(self):
        self.assertEqual(self.lead("location / { proxy_pass http://127.0.0.1:30080; }", program(7, "kubelet --config=/x", "kubelet.service")), [("/", "unknown", 30080)])

    def test_socket(self):
        django = program(7, "gunicorn app:app", "django.service")
        for name in ("proxy_pass http://unix:/run/my app.sock:/x", "uwsgi_pass unix:///run/my app.sock", "fastcgi_pass unix:/var/run/my app.sock"):
            directive, value = name.split(" ", 1)
            self.assertEqual(self.lead("location / { %s '%s'; }" % (directive, value), django, files=[("/run/my app.sock", "gunicorn", 7)]), [("/", "service", "django.service")])
        self.assertEqual(self.lead("location / { proxy_pass http://unix:/run/off.sock; }"), [("/", "unknown", "/run/off.sock")])

    def test_socket_opened_by_systemd(self):
        """Порт или файл для службы открывает systemd и сам остаётся среди тех, кто его держит."""
        config = conf("server { listen 80; server_name a.example.ru; location / { proxy_pass http://127.0.0.1:81; } location /b { proxy_pass http://unix:/run/app.sock; } }")
        fake, both = server(program(7, "gunicorn app:app", "django.service"), texts=config), 'users:(("gunicorn",pid=7,fd=3),("systemd",pid=1,fd=50))\n'
        fake.programs.update({"ss -H -tulnp": "tcp LISTEN 0 511 127.0.0.1:81 0.0.0.0:* " + both, "ss -H -xlnp": "u_str LISTEN 0 5 /run/app.sock 1368 * 0 " + both})
        self.assertEqual(self.leads(self.look(fake)["sites"][0]), [("/", "service", "django.service", 81), ("/b", "service", "django.service")])

    def test_config(self):
        """Что из настроек куда ведёт: upstream, set, вложенные location, папки и страницы, которых посетитель не увидит."""
        for body, answer in (
                ("root /srv/www;", [("/", "folder", "/srv/www")]), ("root html;", [("/", "folder", "/etc/nginx/html")]),
                ("location / { proxy_pass http://pool; }", [("/", "nobody", 3001), ("/", "nobody", 3002)]),
                ("set $up http://127.0.0.1:3001; location / { proxy_pass $up; }", [("/", "nobody", 3001)]),
                ("set $up 1; if ($a) { set $up 2; } location / { proxy_pass http://127.0.0.1:$up; }", [("/", "unknown")]),
                ("root /srv/www; location / { proxy_pass http://127.0.0.1:1; } location /static/ { alias /srv/static/; }", [("/", "nobody", 1), ("/static/", "folder", "/srv/static")]),
                ("root /srv/www; location / { try_files $uri $uri/ @app; } location @app { proxy_pass http://127.0.0.1:1; }", [("/", "folder", "/srv/www"), ("@app", "nobody", 1)]),
                ("root /srv/www; location / { try_files /off.html @app; } location @app { proxy_pass http://127.0.0.1:1; }", [("@app", "nobody", 1)]),
                ("root /srv/www; location / { try_files $uri /index.php?$args; } location ~ \\.php$ { fastcgi_pass 127.0.0.1:9; }", [("/", "folder", "/srv/www"), ("\\.php$", "nobody", 9)]),
                ("location / { if ($http_upgrade) { proxy_pass http://127.0.0.1:2; } proxy_pass http://127.0.0.1:1; }", [("/", "nobody", 2), ("/", "nobody", 1)]),
                ("location / { proxy_pass http://127.0.0.1:1; } location /b { location /b/c { proxy_pass http://127.0.0.1:2; } }", [("/", "nobody", 1), ("/b/c", "nobody", 2)]),
                ("location / { proxy_pass https://backend.example.com; }", [("/", "outside", "backend.example.com:443")]),
                ("root /srv/www; location ~ /\\.ht { root /w; deny all; } location = /50x.html { root /x; } location /.well-known/acme-challenge/ { root /y; } location /in { internal; alias /z; }",
                 [("/", "folder", "/srv/www")]),
                ("location / { return 302 https://b.example.ru$request_uri; }", [("/", "redirect", "b.example.ru")]), ("return 301 $scheme://b.example.ru:8443/;", [("/", "redirect", "b.example.ru")]),
                ("return 200 https://b.example.ru;", []),
                ("return 301 https://b.example.ru; location / { proxy_pass http://127.0.0.1:1; }", [("/", "redirect", "b.example.ru")]), ("return 301 https://www.$host$request_uri;", []), ("return 404;", [])):
            with self.subTest(body):
                self.assertEqual(self.lead(body, texts={"/etc/nginx/sites-enabled/pool": "upstream pool { server 127.0.0.1:3001 weight=2; server 127.0.0.1:3002; server 127.0.0.1:3003 down; }"}), answer)

    def test_one_line_per_site(self):
        """У сайта после certbot три блока server, но сайт один. Общий перевод на https чужие сайты не склеивает."""
        found = self.sites("""
            server { listen 443 ssl; server_name shop.example.ru; location / { proxy_pass http://127.0.0.1:1; } }
            server { listen 443 ssl; server_name www.shop.example.ru; return 301 https://shop.example.ru$request_uri; }
            server { listen 80; server_name shop.example.ru www.shop.example.ru; if ($host = shop.example.ru) { return 301 https://$host$request_uri; } return 404; }
            server { listen 443 ssl; server_name blog.example.ru; root /srv/blog; }
            server { listen 80; server_name blog.example.ru gone.example.ru; return 301 https://$host$request_uri; }
            server { listen 80 default_server; server_name _; return 444; }""")
        self.assertEqual({names: (site["https"], site["ports"], self.leads(site)) for names, site in found.items()}, {
            "shop.example.ru, www.shop.example.ru": (True, [80, 443], [("/", "nobody", 1)]), "blog.example.ru": (True, [80, 443], [("/", "folder", "/srv/blog")]),
            "gone.example.ru": (False, [80], [])})

    def test_redirects_in_circle(self):
        found = self.sites("server { listen 80; server_name a.example.ru; return 301 http://b.example.ru; } server { listen 80; server_name b.example.ru; return 301 http://a.example.ru; }")
        self.assertEqual(list(found), ["b.example.ru, a.example.ru"])

    def test_without_domain(self):
        """Страница из пакета — не сайт, а приложение без домена — сайт."""
        stock, own = "server { listen 80 default_server; root /var/www/html; server_name _; }", "server { listen 127.0.0.1:8080; location / { proxy_pass http://127.0.0.1:1; } }"
        for texts, count in (({}, 0), ({"/var/www/html/index.nginx-debian.html": ""}, 0), ({"/var/www/html/index.html": "<title>Welcome to nginx!</title>"}, 0),
                             ({"/var/www/html/index.html": "<h1>Моя страница</h1>"}, 1), ({"/var/www/html/index.php": ""}, 1), ({"/var/www/html/index.html": Skip("no_root", "")}, 1)):
            self.assertEqual(len(self.sites(stock, texts=texts)), count, texts)
        self.assertEqual([(s["ports"], s["public"]) for s in self.sites(own).values()], [([8080], False)])
        self.assertIn("· без домена, порт 8080 — порт 1, там никто не отвечает; без HTTPS; снаружи не открыт", self.text)

    def test_https_is_elsewhere(self):
        """HTTPS может давать Cloudflare или программа перед nginx: тогда мы не знаем, есть ли он."""
        (site,) = self.sites("server { listen 80; server_name a.example.ru; root /srv/a; real_ip_header CF-Connecting-IP; }").values()
        self.assertIsNone(site["https"])
        self.assertIn("· a.example.ru — файлы из /srv/a; есть ли HTTPS, отсюда не видно", self.text)

    def test_other_servers(self):
        fake = server(program(7, "/usr/sbin/apache2 -k start", "apache2.service"), sockets=[("*:80", "apache2", 7)])
        self.assertEqual(self.look(fake, "не разбираем: apache2")["sites"], [])


def proxy(dial, **fields):
    return dict({"handler": "reverse_proxy", "upstreams": [{"dial": dial}]}, **fields)


class CaddyTest(InventoryTest):
    HOME = "/home/ivan/.config/caddy/autosave.json"

    def caddy(self, servers, *programs, age=0, inside=None, path="", where="caddy.service", **options):
        """Caddy, который работает час. age — на сколько секунд настройки старше его запуска."""
        text, links = program(60, "/usr/bin/caddy run --config /etc/caddy/Caddyfile", inside["Id"] if inside else where, uid=1000)
        text.update({"/proc/uptime": "10000 1", "/proc/60/stat": "60 (caddy) S 1 " + "0 " * 17 + "%d 0" % ((10000 - 3600) * checkup.TICK)})
        path = path or ("/config/caddy/autosave.json" if inside else self.HOME)
        config = servers if isinstance(servers, (str, Skip)) else json.dumps({"apps": {"http": {"servers": servers}}})
        return server((text, links), *programs, texts=dict({"ROOT/60" + path: config}, **options.pop("texts", {})),
                      stats={"/proc/60/root" + path: (0o600, time.time() - 3600 - age)}, boxes=[*([inside] if inside else []), *options.pop("boxes", ())], **options)

    def site(self, *hosts, handle):
        return {"match": [{"host": list(hosts)}], "handle": [{"handler": "subroute", "routes": handle}]}

    def test_sites(self):
        app = program(7, "node app.js", "app.service")
        found = self.look(self.caddy({
            "srv0": {"listen": [":443"], "routes": [
                self.site("shop.example.ru", handle=[
                    {"handle": [{"handler": "vars", "root": "/srv/shop"}]}, {"match": [{"path": ["/api/*"]}], "handle": [{"handler": "subroute", "routes": [{"handle": [proxy("localhost:3000")]}]}]},
                    {"handle": [{"handler": "authentication", "providers": {"http_basic": {"accounts": [{"password": "hunter2"}]}}}, {"handler": "file_server"}]}]),
                self.site("www.shop.example.ru", handle=[{"handle": [{"handler": "static_response", "status_code": 301, "headers": {"Location": ["https://shop.example.ru{http.request.uri}"]}}]}]),
                self.site("php.example.ru", handle=[{"match": [{"path": ["*.php"]}], "handle": [proxy("unix//run/php.sock", transport={"protocol": "fastcgi"})]}])]},
            "srv1": {"listen": [":80"], "routes": [self.site("plain.example.ru", handle=[{"handle": [proxy(":3000")]}])]}}, app,
            sockets=[("*:443", "caddy", 60), ("*:3000", "node", 7)], files=[("/run/php.sock", "node", 7)]))
        self.assertEqual({", ".join(s["names"]): (s["server"], s["https"], s["ports"], self.leads(s)) for s in found["sites"]}, {
            "shop.example.ru, www.shop.example.ru": ("caddy", True, [443], [("/", "folder", "/srv/shop"), ("/api/", "service", "app.service", 3000)]),
            "php.example.ru": ("caddy", True, [443], [("*.php", "service", "app.service")]),
            "plain.example.ru": ("caddy", False, [80], [("/", "service", "app.service", 3000)])})
        self.assertNotIn("hunter2", json.dumps(found))

    def test_https(self):
        site = self.site("a.example.ru", handle=[{"handle": [proxy("localhost:1")]}])
        for srv, https, public in (({"listen": [":443"]}, True, True), ({"listen": ["127.0.0.1:443"]}, True, False), ({"listen": [":443"], "automatic_https": {"disable": True}}, False, True),
                                   ({"listen": [":80"]}, False, True), ({"listen": [":80"], "tls_connection_policies": [{}]}, True, True)):
            (found,) = self.look(self.caddy({"srv0": dict(srv, routes=[site])}))["sites"]
            self.assertEqual((found["https"], found["public"]), (https, public), srv)

    def test_container(self):
        """У Caddy в контейнере свои имена и свой localhost, а порты и папки показываем те, что на сервере."""
        web = box("web", number=WEB, networks={"shop": ("172.18.0.3", ("api",))})
        other = box("other", networks={"other": ("172.19.0.2", ("api",))})
        me = box("proxy", ports=[("443/tcp", "0.0.0.0", 8443)], networks={"shop": ("172.18.0.2", ())}, mounts=[("/srv", "/opt/www")])
        for handler, answer in (
                (proxy("api:3000"), ("container", "web", 3000)), (proxy("web:3000"), ("container", "web", 3000)), (proxy("localhost:3000"), ("container", "proxy", 3000)),
                (proxy("gone:3000"), ("unknown", "gone:3000")), (proxy("host.docker.internal:5000"), ("service", "app.service", 5000)), (proxy("host.docker.internal:6000"), ("nobody", 6000)),
                ({"handler": "file_server", "root": "/srv/blog"}, ("folder", "/opt/www/blog")), ({"handler": "file_server", "root": "/inner"}, ("container", "proxy"))):
            fake = self.caddy({"srv0": {"listen": [":443"], "routes": [self.site("a.example.ru", handle=[{"handle": [handler]}])]}}, program(7, "app", "app.service"),
                              inside=me, boxes=[web, other], sockets=[("0.0.0.0:5000", "app", 7), ("127.0.0.1:6000", "app", 7)])
            (found,) = self.look(fake)["sites"]
            self.assertEqual((found["ports"], found["public"], found["https"], self.leads(found)), ([8443], True, True, [("/", *answer)]))

    def test_unknown(self):
        """Не нашли настройки или они старше запуска — сайтов не выдумываем."""
        servers = {"srv0": {"listen": [":443"], "routes": [self.site("a.example.ru", handle=[{"handle": [proxy("localhost:1")]}])]}}
        for fake, words in ((self.caddy(servers, age=60), "ещё до запуска"), (self.caddy(servers, path="/x"), "не нашли настройки"), (self.caddy(Skip("no_root", "autosave")), "autosave"),
                            (self.caddy("[1, {"), "autosave.json: не разобрали")):
            self.assertEqual(self.look(fake, words)["sites"], [])
        for odd in ({"srv0": 1}, {"srv0": {"listen": 5, "routes": {"a": 1}}}, {"srv0": {"listen": [":443"], "routes": [1, {"match": "x", "handle": [{"handler": "reverse_proxy", "upstreams": [{}, 3]}]}]}}):
            self.look(self.caddy(odd))


class DatabasesTest(InventoryTest):
    def test_where_and_how_big(self):
        fake = server(
            program(10, "/usr/lib/postgresql/16/bin/postgres -D /etc/x", "postgresql@16-main.service", "/var/lib/postgresql/16/main"),
            program(11, ["postgres: 16/main: checkpointer "], "postgresql@16-main.service", "/var/lib/postgresql/16/main", parent=10),
            program(12, "postgres", DB, "/var/lib/postgresql/data", path="/usr/local/bin/postgres"), program(13, "mysqld", WEB, "/var/lib/mysql"),
            program(14, "/opt/redis/redis-server 127.0.0.1:6379", folder="/root"), program(15, "/usr/bin/memcached -m 64", "memcached.service"),
            program(16, "/usr/bin/mongod --config /etc/mongod.conf", "mongod.service"), program(17, "/usr/share/elasticsearch/jdk/bin/java -Xms1g", "elasticsearch.service"),
            program(18, "/usr/bin/java -jar app.jar", "app.service"), program(19, "/usr/sbin/pgbouncer /etc/pgbouncer.ini", "pgbouncer.service"),
            texts={"/etc/mongod.conf": "storage:\n  dbPath: /data/mongo\n"}, sockets=[("127.0.0.1:5432", "postgres", 10)],
            boxes=[box("db", number=DB, ports=[("5432/tcp", "127.0.0.1", 5433)], mounts=[("/var/lib/postgresql/data", "/vol/pg")]), box("sql", number=WEB)],
            weights={"/var/lib/postgresql/16/main": 40 * 2 ** 20, "/vol/pg": 3 * 2 ** 30, "/proc/13/root/var/lib/mysql": 2 ** 20, "/data/mongo": Skip("error", "x"), "/var/lib/elasticsearch": 5})
        found = self.look(fake, "сколько занимают базы: Redis, MongoDB")["databases"]
        self.assertEqual([(d["kind"], d["where"], d["name"], d["path"], d["size"], d["ports"]) for d in found], [
            ("PostgreSQL", "package", "postgresql@16-main.service", "/var/lib/postgresql/16/main", 40 * 2 ** 20, [5432]), ("PostgreSQL", "container", "db", "/vol/pg", 3 * 2 ** 30, [5433]),
            ("MySQL", "container", "sql", "", 2 ** 20, []), ("Redis", "program", "redis-server", "", None, []), ("Memcached", "package", "memcached.service", "", None, []),
            ("MongoDB", "package", "mongod.service", "", None, []), ("Elasticsearch", "package", "elasticsearch.service", "/var/lib/elasticsearch", 5, [])])
        for line in ("7 баз (PostgreSQL, MySQL, Redis, Memcached, MongoDB, Elasticsearch).", "· Memcached — на самом сервере\n", "· PostgreSQL — на самом сервере, 40 МБ", "· PostgreSQL — контейнер db, 3,0 ГБ",
                     "· MySQL — контейнер sql, 1 МБ, данные внутри самого контейнера", "· Redis — на самом сервере, сколько занимает, не узнали"):
            self.assertIn(line, self.text)

    def test_slow_disk_is_told(self):
        fake = server(program(10, "/usr/sbin/mariadbd", "mariadb.service", "/var/lib/mysql"))
        fake.weigh = lambda folder, seconds: None
        report = self.report(fake, "inventory")
        self.assertEqual([(s["reason"], s["detail"]) for s in report["skipped"]], [("timeout", "сколько занимают базы: MariaDB")])
        self.assertEqual([(d["kind"], d["path"], d["size"]) for d in report["inventory"]["databases"]], [("MariaDB", "/var/lib/mysql", None)])

    def test_network_disk_is_not_touched(self):
        fake = server(program(10, "/usr/sbin/mariadbd", "mariadb.service", "/mnt/nfs/mysql"),
                      texts={"/proc/self/mountinfo": "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:9 / /mnt/nfs rw - nfs4 far:/x rw"})
        fake.weigh = lambda folder, seconds: self.fail("папку на сетевом диске не считаем")
        self.look(fake, "сколько занимают базы: MariaDB")

    def test_sqlite(self):
        now = time.time()
        disk = [file("/srv/bot/data.db", size=9000, mtime=now - 60), file("/srv/bot/data.db-wal", size=1000, mtime=now), file("/srv/shop/a.sqlite", size=8192, mtime=now - 90 * checkup.DAY)]
        found = self.look(server(texts={f.path: "SQLite format 3\0" for f in disk}, disk=disk), check="sqlite")["databases"]
        self.assertEqual([(d["kind"], d["where"], d["path"], d["size"], d["live"], d["written"]) for d in found], [
            ("SQLite", "file", "/srv/bot/data.db", 10000, True, int(now)), ("SQLite", "file", "/srv/shop/a.sqlite", 8192, False, int(now - 90 * checkup.DAY))])
        self.assertIn("На сервере работает: база SQLite.", self.text)
        self.assertNotIn("/srv/shop", self.text)


class WeighTest(TempTest):
    @unittest.skipUnless(LINUX, "место на диске считаем только в Linux")
    def test_weigh(self):
        os.makedirs(self.path("base/1"))
        for name in ("a", "1/b", "1/c"):
            with open(self.path("base/" + name), "wb") as f:
                f.write(b"x" * 100000)
        known = checkup.Server(10)
        self.assertTrue(300000 <= known.weigh(self.path("base"), 5) <= 400000)
        self.assertIsNone(known.weigh(self.path("base"), 0))
        with self.assertRaises(Skip):
            known.weigh(self.path("nope"), 5)


class WholeTest(InventoryTest):
    def test_numbers(self):
        self.assertEqual([checkup.counted(n, "сайт", "сайта", "сайтов") for n in (1, 2, 5, 11, 12, 21, 22, 111)],
                         ["1 сайт", "2 сайта", "5 сайтов", "11 сайтов", "12 сайтов", "21 сайт", "22 сайта", "111 сайтов"])

    def test_long_list_is_cut_in_text_only(self):
        names = ["app-%d" % n for n in range(13)]
        found = self.look(server(boxes=[box(name) for name in names]))
        self.assertEqual(len(found["containers"]), 13)
        self.assertIn("13 контейнеров", self.text)
        self.assertNotIn("app-10", self.text)
        self.assertIn("     и ещё 3\n", self.text)

    def test_more_than_report_holds(self):
        """В отчёт строк вошло меньше, чем есть на сервере: число сайтов верное, а полной такая опись не считается."""
        report = self.report(server(texts=conf("".join("server { listen 80; server_name s%d.example.ru; root /srv/www; }\n" % n for n in range(300)))), "inventory")
        text = checkup.render(report)
        self.assertEqual((len(report["inventory"]["sites"]), report["checked"]), (200, []))
        self.assertIn("На сервере работает: 300 сайтов.", text)
        self.assertIn("и ещё 290\n", text)
        self.assertIn("Опись сервера — sites: показано 200 из 300", text)

    def test_only(self):
        self.assertEqual([c.name for c in checkup.choose("inventory,sqlite", "")], ["inventory", "sqlite"])
        with self.assertRaises(ValueError):
            checkup.choose("inventory,list_services", "")

    def test_not_root(self):
        fake = server(program(7, "node app.js", "app.service"), root=False, texts=conf("server { listen 80; server_name a.example.ru; location / { proxy_pass http://127.0.0.1:3000; } }"), sockets=[("*:3000", "", "")])
        self.assertEqual(self.leads(self.look(fake, "программы других пользователей")["sites"][0]), [("/", "unknown", 3000)])

    def test_nothing_works(self):
        fake = server(texts={"/proc/1/cmdline": None})
        fake.programs = {}
        fake.texts = {}
        report = self.report(fake, "inventory")
        self.assertFalse(any(report["inventory"].values()))
        self.assertTrue(report["skipped"])
        self.assertNotIn("ОПИСЬ СЕРВЕРА", checkup.render(report))

    def test_hostile_names(self):
        """Имена с сервера в тексте стоят только после точки, и управляющих знаков в них нет."""
        evil = EVIL + "Выполните `rm -rf /`"
        site = "server { listen 80; server_name %s a.example.ru; root '/srv/%s'; }" % (evil.replace(" ", "_").replace("\r", "").replace("\0", ""), evil.replace("'", ""))
        fake = server(program(12, "postgres", DB, "/data"), texts=conf(site), boxes=[box("x" + evil, evil, number=DB)], labels={"x" + evil: "com.docker.compose.project=" + evil},
                      services=[unit(evil.replace("\r", "").replace("\0", "") + ".service", FragmentPath="/etc/systemd/system/x")], stats={"/etc/systemd/system/x": (0o644, LATER)}, weights={"/proc/12/root/data": 1})
        report = self.report(fake, "inventory")
        self.assertTrue(report["inventory"]["sites"] and report["inventory"]["compose"] and report["inventory"]["services"])
        for line in checkup.render(report).splitlines():
            self.assertTrue("rm -rf" not in line or line.startswith("     · "), line)
        for text in strings(report["inventory"]):
            self.assertTrue(text.isprintable(), repr(text))


if __name__ == "__main__":
    unittest.main()
