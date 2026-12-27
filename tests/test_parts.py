"""Приложение из compose целиком: parts.py (данные) и parts.sh (публикация, откат, перезапуск) с поддельным Docker."""
import copy
import gzip
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
sys.path.insert(0, RECIPES)

import composefile  # noqa: E402
import dockerfile  # noqa: E402
import manifest  # noqa: E402
import parts  # noqa: E402
import secretmask  # noqa: E402
import volumes  # noqa: E402

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
COMPOSE = {"services": {
    "web": {"build": ".", "ports": ["8000:8080"], "environment": {"TOKEN": "${TOKEN:-t0ken-v-koде}"}, "volumes": ["./data:/data"], "depends_on": ["db"]},
    "worker": {"build": ".", "command": "python worker.py"},
    "db": {"image": "postgres:16", "environment": {"POSTGRES_PASSWORD": "parol-bazy-123"}, "volumes": ["pg:/var/lib/postgresql/data"]}},
    "volumes": {"pg": {}}}


PASSWD = "root:x:0:0:root:/root:/bin/sh\nnode:x:1000:1000::/home/node:/bin/sh\nworker:x:1001:1001::/app:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n"


class Data(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root, self.work, self.files = (os.path.join(tmp.name, name) for name in ("code", "work", "files"))
        for folder in (self.root, os.path.join(self.root, "data"), self.work, self.files, os.path.join(self.work, "images"), os.path.join(self.work, "writable"), os.path.join(self.work, "passwd")):
            os.makedirs(folder)
        self.write("Dockerfile", "FROM python:3.12\nEXPOSE 8080\nCMD python app.py\n")
        self.write("data/seed.txt", "x")

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as f:
            f.write(text)

    def plan(self, compose, **values):
        self.write("compose.yml", json.dumps(compose, ensure_ascii=False))
        plan = composefile.read(self.root, values, "")
        parts.save(json.dumps(plan), self.work, "plan.json")
        return plan

    def render(self, compose, before=None, configs=None, **values):
        """Весь путь parts.py render: (наш compose.yml, parts.json); предупреждения — в notes."""
        plan = self.plan(compose, **values)
        ready = {s["image"] for s in plan["services"].values() if not s["build"]}
        parts.save("".join(f"{image}\t{image.partition(':')[0]}@sha256:{'a' * 64}\n" for image in sorted(ready)), self.work, "pins")
        for name, service in plan["services"].items():
            parts.save(json.dumps([{"Config": (configs or {}).get(name, {})}]), self.work, "images", f"{name}.json")
            if service["build"]:
                parts.save("/run\n", self.work, "writable", name)
                parts.save(PASSWD, self.work, "passwd", name)
        known = os.path.join(self.work, "known.json")
        parts.save(json.dumps(before or {}), known)
        self.notes = parts.build(self.work, self.files, {"name": "shop", "release": self.root, "release_id": "r2_7", "uid": "990", "gid": "990", "port": "3100", "site_port": "8080",
                                            "memory_mb": "512", "slice": "airlokapps-shop.slice", "tag": "airlok-shop:r2_7", "known": known})
        return parts.load(self.work, "compose.yml"), parts.load(self.work, "parts.json")

    def seen(self, ours):
        """То же, что наш файл, но словами docker compose config."""
        seen = json.loads(json.dumps(ours).replace("$$", "$$"))
        for name, service in seen["services"].items():
            service.setdefault("command", None)
            service.setdefault("networks", {"default": None})
            if "ports" in service:
                service["ports"] = [dict(zip(("host_ip", "published", "target"), port.split(":")), mode="ingress", protocol="tcp") for port in service["ports"]]
            for m in service.get("volumes", []):
                if not m["read_only"]:
                    del m["read_only"]
        seen["volumes"] = {name: {"name": f"shop_{name}"} for name in seen.get("volumes", {})}
        seen["networks"] = {"default": {"name": "shop_default", "ipam": {}}}
        return seen


class PartsTest(Data):
    def test_same_builds_share_an_image(self):
        plan = self.plan(COMPOSE)
        self.assertEqual([(first, names) for first, names, _ in parts.builds(plan)], [("web", ["web", "worker"])])
        ours, _ = self.render(COMPOSE)
        self.assertEqual({ours["services"][name]["image"] for name in ("web", "worker")}, {"airlok-shop:r2_7.web"})
        other = copy.deepcopy(COMPOSE)
        other["services"]["worker"]["build"] = {"context": ".", "args": {"MODE": "worker"}}
        self.assertEqual(len(parts.builds(self.plan(other))), 2, "другие аргументы — другой образ")

    def test_names_do_not_meet(self):
        ours, _ = self.render(COMPOSE)
        self.assertEqual({s["container_name"] for s in ours["services"].values()}, {"shop_web", "shop_worker", "shop_db"})

    def test_ready_images(self):
        plan = self.plan({"services": {"web": {"image": "nginx:latest", "ports": ["80:80"]}, "db": {"image": "mysql"}, "old": {"image": "postgres:16"}}})
        before = {"services": {name: {"built": False, "source": source, "image": source + "@old"} for name, source in (("web", "nginx:latest"), ("db", "mysql"), ("old", "postgres:16"))}}
        self.assertEqual(parts.ready(plan, before, {}), [("nginx:latest", "nginx:latest@old", 0), ("mysql", "mysql@old", 1), ("postgres:16", "postgres:16@old", 3)],
                         "как у docker compose: образ базы сам не обновляется, пока его имя не сменят")
        back = {"services": {name: {**s, "image": s["source"] + "@first"} for name, s in before["services"].items()}}
        self.assertEqual(parts.ready(plan, before, back), [("nginx:latest", "nginx:latest@first", 2), ("mysql", "mysql@old", 1), ("postgres:16", "postgres:16@old", 3)], "базу назад не возвращаем")
        self.assertEqual(parts.ready(plan, {}, {}), [("nginx:latest", "", 0), ("mysql", "", 0), ("postgres:16", "", 0)])

    def test_database_without_version(self):
        for image, want in (("mysql", True), ("mariadb:latest", True), ("bitnami/postgresql:latest", True), ("registry.example.ru:5000/postgres", True),
                            ("getmeili/meilisearch:latest", True), ("neo4j", True), ("mysql:8", False), ("postgres:16-alpine", False), ("mysql@sha256:" + "a" * 64, False), ("nginx:latest", False)):
            self.assertEqual(parts.floating(image), want, image)

    def test_what_is_saved(self):
        ours, saved = self.render(COMPOSE, before={"volumes": ["old_data", "pg"]})
        self.assertEqual((saved["release"], saved["site"], saved["owners"]), ("r2_7", {"service": "web", "port": 8080}, {"dir-data": "app", "pg": "image"}))
        self.assertEqual(saved["volumes"], ["dir-data", "old_data", "pg"], "том службы, которой больше нет, остаётся за приложением")
        self.assertEqual(saved["services"]["db"], {"built": False, "source": "postgres:16", "base": "", "image": "postgres@sha256:" + "a" * 64, "once": False, "store": True})
        self.assertEqual((saved["stores"], saved["uses"]), (["pg"], {"dir-data": ["web"], "pg": ["db"]}))
        self.assertEqual(ours["services"]["db"]["image"], "postgres@sha256:" + "a" * 64, "откат вернёт ровно тот же образ")
        self.assertEqual(os.stat(os.path.join(self.work, "compose.yml")).st_mode & 0o777, 0o600)

    def test_folders_the_image_calls_data(self):
        """VOLUME образа без имени Docker потерял бы вместе с контейнером."""
        ours, saved = self.render(COMPOSE, configs={"db": {"Volumes": {"/var/lib/postgresql/data": {}, "/backup/": {}}}})
        targets = {m["target"]: m["source"] for m in ours["services"]["db"]["volumes"]}
        self.assertEqual(targets["/var/lib/postgresql/data"], "pg")
        self.assertRegex(targets["/backup"], "^anon-db-backup-")
        self.assertIn(targets["/backup"], saved["volumes"])

    def test_volumes(self):
        compose = copy.deepcopy(COMPOSE)
        compose["services"]["web"]["volumes"] += ["/app/node_modules", "pg:/dump:ro"]
        self.render(compose)
        found = {row[0]: row[1:] for row in parts.volumes(self.work)}
        self.assertEqual(found["dir-data"], ("app", "data", 0, 1, "/data", "airlok-shop:r2_7.web"))
        self.assertEqual(found["pg"], ("image", "", 0, 2, "/var/lib/postgresql/data", "postgres@sha256:" + "a" * 64, "/dump", "airlok-shop:r2_7.web"), "владельца задаёт тот, кто в том пишет")
        fresh = [name for name, row in found.items() if row[2]]
        self.assertEqual(len(fresh), 1)
        self.assertTrue(fresh[0].endswith("-r2_7"), "зависимости у каждой сборки свои")

    def test_what_fills_a_volume(self):
        """Docker кладёт в пустой том папку первой созданной службы: приложение раньше nginx, который его ждёт, где бы они ни стояли в файле."""
        self.write("nginx", "")
        compose = {"services": {"proxy": {"build": {"context": ".", "args": {"A": "1"}}, "ports": ["80:80"], "volumes": ["static:/usr/share/nginx/html"], "depends_on": ["app"]},
                                "app": {"build": ".", "volumes": ["static:/app/dist"], "depends_on": ["db"]}, "db": {"image": "postgres:16"}}, "volumes": {"static": {}}}
        self.render(compose)
        self.assertEqual(parts.volumes(self.work)[0][4:], (2, "/app/dist", "airlok-shop:r2_7.app", "/usr/share/nginx/html", "airlok-shop:r2_7.proxy"))
        self.assertEqual(parts.turns(parts.load(self.work, "plan.json")["services"]), {"db": 0, "app": 1, "proxy": 2})

    def test_home_of_the_image(self):
        """Служба работает не от пользователя образа, но данные из его домашней папки обязаны попасть в том."""
        def service(volume, config, **fields):
            ours, _ = self.render({"services": {"web": {"build": ".", "ports": ["80:80"], "volumes": [volume], **fields}}, "volumes": {"x": {}}}, configs={"web": config})
            web = ours["services"]["web"]
            return web["environment"]["HOME"], [m["target"] for m in web["volumes"]], web["environment"].get("PYTHONUSERBASE")
        self.assertEqual(service("x:/home/node/.n8n", {"User": "node"}), ("/tmp", ["/home/node/.n8n", "/tmp/.n8n"], None))
        self.assertEqual(service("x:/root/.app", {}), ("/tmp", ["/root/.app", "/tmp/.app"], None))
        for user, folder in (("1000:1000", "/home/node"), ("1000", "/home/node"), ("worker", "/app")):
            self.assertEqual(service(f"x:{folder}/.app", {"User": user}), ("/tmp", [folder + "/.app", "/tmp/.app"], None), user)
        self.assertEqual(service("x:/home/node/.app", {"User": "worker"}, user="node")[1], ["/home/node/.app", "/tmp/.app"], "пользователь из compose главнее")
        self.assertEqual(service("x:/data", {"Env": ["HOME=/data"]}), ("/data", ["/data"], None), "дом и есть том")
        self.assertEqual(service("x:/data", {"User": "node:node"}), ("/tmp", ["/data"], None))
        self.assertEqual(service("x:/root/.app", {}, environment={"HOME": "/srv"}), ("/srv", ["/root/.app"], None), "так решил автор")
        self.assertEqual(service("x:/data", {"Env": ["PATH=/root/.local/bin:/usr/bin"]}), ("/tmp", ["/data"], "/root/.local"))

    def test_folders_on_the_way_to_a_volume(self):
        """~/.cache над томом Docker завёл бы от root, и программа рядом с томом ничего не записала бы."""
        ours, _ = self.render({"services": {"web": {"build": ".", "ports": ["80:80"], "volumes": ["x:/root/.cache/pip/http"]}}, "volumes": {"x": {}}})
        own = [item for item in ours["services"]["web"]["tmpfs"] if item.startswith("/tmp/")]
        self.assertEqual(own, [f"{path}:size=64m,nosuid,nodev,mode=0755,uid=990,gid=990" for path in ("/tmp/.cache", "/tmp/.cache/pip")])

    def test_whose_home(self):
        for user, want in (("", "/root"), ("0:0", "/root"), ("node", "/home/node"), ("1001:5", "/app"), ("nobody", ""), ("500", "")):
            self.assertEqual(parts.home_of(user, PASSWD), want, user)
        self.assertEqual((parts.home_of("root", ""), parts.home_of("app", "")), ("/root", ""))

    def test_volume_inside_a_folder_of_the_project(self):
        """PHP: код подключён целиком, а uploads внутри него — том. Папку под него Docker создать не сможет: код только для чтения."""
        self.write("index.php", "<?php")
        compose = {"services": {"web": {"image": "php:8-apache", "ports": ["80:80"], "tmpfs": ["/var/www/html/var/cache"], "secrets": [{"source": "key", "target": "/var/www/html/keys/a.pem"}],
                                        "volumes": [".:/var/www/html:ro", "up:/var/www/html/wp/uploads", "up:/srv/other"]}}, "volumes": {"up": {}}, "secrets": {"key": {"file": "./index.php"}}}
        self.render(compose)
        self.assertTrue(all(os.path.isdir(os.path.join(self.root, name)) for name in ("wp/uploads", "var/cache")))
        self.assertTrue(os.path.isfile(os.path.join(self.root, "keys/a.pem")))
        self.assertEqual([os.stat(os.path.join(self.root, name)).st_mode & 0o7777 for name in ("wp/uploads", "var/cache")], [0o755, 0o1777])
        out = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, out)
        os.symlink(out, os.path.join(self.root, "link"))
        web = {"volumes": [{"type": "bind", "source": self.root, "target": "/a"}, {"type": "volume", "source": "x", "target": "/a/link/inner"}]}
        parts.mountpoints({"services": {"web": web}}, self.root)
        self.assertEqual(os.listdir(out), [], "по ссылке наружу не ходим")

    def test_services_to_choose_from(self):
        plan = self.plan({"services": {"web": {"build": ".", "ports": ["80:3000", "9229:9229"]}, "api": {"build": "."}, "db": {"image": "postgres:16"}}})
        for name, config in (("web", {"ExposedPorts": {"3000/tcp": {}}}), ("api", {"ExposedPorts": {"8000/tcp": {}, "53/udp": {}}}), ("db", {})):
            parts.save(json.dumps([{"Config": config}]), self.work, "images", f"{name}.json")
        self.assertEqual(parts.services(plan, self.work), [{"name": "web", "ports": [3000, 9229]}, {"name": "api", "ports": [53, 8000]}])

    def test_port_named_in_dockerfile(self):
        plan = self.plan({"services": {"web": {"build": "."}}})
        for config, want in (({"ExposedPorts": {"8000/tcp": {}}}, (8000, "web", 1)), ({}, (8080, "web", 0))):
            parts.save(json.dumps([{"Config": config}]), self.work, "images", "web.json")
            self.assertEqual(parts.site(plan, self.work), want)

    def test_new_version_of_a_database(self):
        def saved(image):
            return self.render({"services": {"web": COMPOSE["services"]["web"], "db": {"image": image}}})[1]
        self.assertEqual(parts.bases(saved("redis:7.2"), saved("redis:8")), [("db", "redis:7.2", "redis:8")])
        self.assertEqual(parts.bases(saved("redis:8"), saved("redis:8")), [])
        self.assertEqual(parts.bases({}, saved("redis:8")), [])

    def test_other_image_of_a_database(self):
        """Имя в compose прежнее, а образ другой; базу собирают сами; службу переименовали — файлы всё равно откроет другая версия."""
        def saved(name="db", source="mysql:9", image="mysql@sha256:1", base="", store=True):
            return {"services": {name: {"source": source, "image": image, "base": base, "built": not source, "store": store}}, "uses": {"pg": [name]}, "volumes": ["pg"]}

        own = {"source": "", "image": "airlok-shop:1.db", "base": "postgres:16"}
        for was, now, want in (
                (saved(), saved(image="mysql@sha256:2"), [("db", "mysql:9", "mysql:9")]), (saved(), saved(), []),
                (saved(), saved("mysql"), []), (saved(source="mysql:8"), saved("mysql"), [("mysql", "mysql:8", "mysql:9")]),
                (saved(**own), saved(**{**own, "image": "airlok-shop:2.db"}), []), (saved(**own), saved(**{**own, "base": "postgres:17"}), [("db", "postgres:16", "postgres:17")]),
                (saved(source="postgres:16"), saved(**own), []), (saved(source="nginx:1", store=False), saved(source="nginx:2", store=False), [])):
            with self.subTest(was=was, now=now):
                self.assertEqual(parts.bases(was, now), want)

    def test_where_the_site_sends(self):
        plan = self.plan({"services": {"web": {"build": ".", "ports": ["80:80"], "environment": {"APP_URL": "http://localhost:3000", "API": "http://api:5000/v1"}}, "api": {"build": "."}}})
        for url, want in (("http://localhost:3000/", (1, "APP_URL")), ("http://api:5000/login", (1, "API")), ("http://127.0.0.1/", (1, "")), ("https://auth.example.ru/", (0, "")),
                          ("", (0, "")), ("http://[::1", (0, "")), ("https://localhost.example.ru/", (0, ""))):
            self.assertEqual(parts.address(plan, url), want, url)

    def test_owner_of_volumes(self):
        """Том собранной службы отдаёт ей parts.sh. Docker при запуске скопировал бы в пустой том папку образа ещё раз и вернул её владельца."""
        def service(user):
            return {"services": {"web": COMPOSE["services"]["web"], "x": {"image": "example/x:1", "user": user, "volumes": ["x:/data"]}, "db": COMPOSE["services"]["db"]}, "volumes": {"pg": {}, "x": {}}}
        for user, want in (("1000:1000", "1000:1000"), ("472", "472:472"), ("node", "image"), ("0", "0:0")):
            ours, _ = self.render(service(user))
            self.assertEqual({row[0]: row[1] for row in parts.volumes(self.work)}, {"dir-data": "app", "pg": "image", "x": want})
        self.assertEqual({m["source"]: m.get("volume") for s in ours["services"].values() for m in s.get("volumes", [])}, {"dir-data": {"nocopy": True}, "pg": None, "x": None})

    def test_nginx_with_templates(self):
        """Настройки из шаблонов nginx пишет при запуске; не смог — вместо сайта показал бы свою заглушку."""
        os.makedirs(os.path.join(self.work, "templates"), exist_ok=True)
        parts.save("", self.work, "templates", "web")
        ours, saved = self.render(COMPOSE)
        name = next(m["source"] for m in ours["services"]["web"]["volumes"] if m["target"] == "/etc/nginx/conf.d")
        self.assertNotIn(name, saved["volumes"], "своя у каждой сборки")
        self.assertIn((name, 1), [(row[0], row[3]) for row in parts.volumes(self.work)])
        self.assertFalse([m for m in ours["services"]["worker"].get("volumes", []) if m["target"].startswith("/etc")])

    def test_changes_the_app_will_not_see(self):
        _, saved = self.render(COMPOSE)
        self.assertEqual(self.notes, [])
        _, same = self.render(COMPOSE, before=saved)
        self.assertEqual((self.notes, same["seeds"]), ([], saved["seeds"]))
        self.write("data/seed.txt", "y")
        self.render(COMPOSE, before=saved)
        self.assertIn("в папке data есть правки", self.notes[0])
        self.render(COMPOSE, before={"volumes": ["dir-data"]})
        self.assertIn("в папке data есть правки", self.notes[0], "раньше папка была пустой, и том завели без неё")

    def test_waiting_for_health_nobody_checks(self):
        compose = copy.deepcopy(COMPOSE)
        compose["services"]["web"]["depends_on"] = {"db": {"condition": "service_healthy"}}
        with self.assertRaisesRegex(SystemExit, "проверки healthcheck у db нет"):
            self.render(compose)
        self.render(compose, configs={"db": {"Healthcheck": {"Test": ["CMD", "true"]}}})
        compose["services"]["db"]["healthcheck"] = {"test": "true"}
        self.render(compose)

    def test_restart_with_another_image(self):
        self.plan(COMPOSE)
        parts.save("postgres:15\tpostgres@sha256:x\n", self.work, "pins")
        with self.assertRaisesRegex(SystemExit, "у службы db сменился образ, теперь это postgres:16.*опубликуйте приложение заново"):
            parts.refs(self.work)

    def test_secret_files(self):
        compose = {"services": {"web": {"image": "nginx:1.30", "ports": ["80:80"], "secrets": ["key"]}}, "secrets": {"key": {"file": "./key.txt"}}}
        ours, _ = self.render(compose, KEY="ochen-tainyi")
        path = ours["secrets"]["key"]["file"]
        self.assertEqual((os.path.dirname(path), os.stat(path).st_mode & 0o777), (self.files, 0o444))
        again, _ = self.render(compose, KEY="drugoi")
        self.assertNotEqual(again["secrets"]["key"]["file"], path, "прежняя версия ещё читает свой файл")
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), "ochen-tainyi")

    def test_what_logs_must_not_show(self):
        self.write("db.txt", "parol-iz-faila\n")
        plan = self.plan({"services": {"web": {"build": {"context": ".", "args": {"NPM": "npm-iz-args-77"}}, "ports": ["80:80"], "secrets": ["db", "key"],
                                               "environment": {"DB_DSN": "root:dsn-parol-99@tcp(db:3306)/app"}}},
                          "secrets": {"db": {"file": "./db.txt"}, "key": {"environment": "KEY"}}}, KEY="stroka-1\nstroka-2")
        shared = os.path.join(self.files, "shop", "shared")
        os.makedirs(shared)
        parts.save(parts.secrets_env(plan, self.root), shared, "parts.next.env")
        text = secretmask.Mask("shop", root=self.files)("a npm-iz-args-77 b root:dsn-parol-99@tcp(db:3306)/app c parol-iz-faila d stroka-1\nstroka-2")
        self.assertNotRegex(text, "npm-iz|dsn-parol|parol-iz")

    def test_docker_read_the_same(self):
        ours, _ = self.render(COMPOSE)
        self.assertEqual(parts.check(ours, self.seen(ours), [self.root, self.files]), [])

    def test_docker_read_something_else(self):
        os.mkdir(os.path.join(self.root, "conf"))
        self.write("conf/site.conf", "server {}")
        ours, _ = self.render({**COMPOSE, "services": {**COMPOSE["services"], "conf": {"image": "nginx:1.30", "volumes": ["./conf:/etc/nginx/conf.d:ro"]}}})
        web, conf = ("services", "web"), ("services", "conf")
        bind = next(m for m in ours["services"]["conf"]["volumes"] if m["type"] == "bind")
        changes = (
            (web + ("privileged",), True), (web + ("pid",), "host"), (web + ("devices",), ["/dev/sda"]), (web + ("user",), "0"), (web + ("read_only",), False),
            (web + ("cap_add",), ["SYS_ADMIN"]), (web + ("cap_drop",), []), (web + ("security_opt",), []), (web + ("network_mode",), "host"), (web + ("cgroup_parent",), "/"),
            (web + ("image",), "other"), (web + ("networks",), {"default": None, "shop2_default": None}), (web + ("ports",), []),
            (web + ("ports",), [{"host_ip": "0.0.0.0", "published": "3100", "target": 8080}]),
            (conf + ("volumes",), [{**bind, "source": "/etc"}]), (conf + ("volumes",), [{**bind, "read_only": False}]),
            (conf + ("volumes",), [{**bind, "source": self.root + "/../../etc"}]), (("name",), "blog"), (("services", "extra"), {"image": "x"}),
            (("volumes", "pg"), {"name": "blog_pg"}), (("volumes", "pg"), {"name": "shop_pg", "driver_opts": {"device": "/", "o": "bind"}}),
            (("volumes", "pg"), {"name": "shop_pg", "external": True}), (("networks", "default"), {"name": "blog_default", "external": True}),
            (("secrets",), {"x": {"file": "/etc/shadow"}}), (("configs",), {"x": {"external": True}}))
        for path, value in changes:
            seen = self.seen(ours)
            place = seen
            for key in path[:-1]:
                place = place[key]
            place[path[-1]] = value
            with self.subTest(path, value=value):
                self.assertTrue(parts.check(ours, seen, [self.root, self.files]))

    def test_link_out_of_the_release(self):
        """Даже если наш файл совпал с прочитанным, папка обязана остаться внутри выпуска."""
        os.symlink("/etc", os.path.join(self.root, "out"))
        ours = {"name": "shop", "services": {"web": {"image": "x", "volumes": [{"type": "bind", "source": self.root + "/out", "target": "/c", "read_only": True}]}}}
        self.assertIn("web: папка вне приложения", parts.check(ours, self.seen(ours), [self.root]))

    def test_command_line(self):
        self.plan({**COMPOSE, "configs": {"seed": {"file": "data/seed.txt"}}, "services": {**COMPOSE["services"], "worker": {"build": ".", "configs": ["seed"]}}})
        run = lambda *args: subprocess.run([sys.executable, os.path.join(RECIPES, "parts.py"), *args], capture_output=True, text=True)
        self.assertEqual(run("dockerfiles", self.work).stdout, "Dockerfile\n")
        self.assertEqual(run("builds", self.work).stdout.split("\0")[:6], ["web", "", "Dockerfile", "", "", "0"])
        self.assertIn("parol-bazy-123", run("secrets", self.work, self.root).stdout)
        usage = run().stderr
        self.assertTrue(usage.startswith("parts.py builds") and "parts.py get" in usage and "parts.json лежит" not in usage, usage)


class StateTest(unittest.TestCase):
    SAVED = {"site": {"service": "web"}, "done": [], "services": {"web": {"once": False, "built": True, "store": False, "source": ""}, "migrate": {"once": True, "built": True, "store": False, "source": ""}}}

    def trouble(self, web=None, migrate=None, policy="unless-stopped", count=0):
        fine = {"Running": True, "Status": "running", "StartedAt": "2026-12-25T11:00:00.5Z", "ExitCode": 0}
        done = {"Running": False, "Status": "exited", "StartedAt": "2026-12-25T11:00:00Z", "ExitCode": 0}
        containers = [{"Config": {"Labels": {"com.docker.compose.service": name}}, "HostConfig": {"RestartPolicy": {"Name": policy}}, "RestartCount": count, "State": {**state, **(change or {})}}
                      for name, state, change in (("web", fine, web), ("migrate", done, migrate)) if change != "нет"]
        # Разовая команда docker compose run — не служба.
        containers.append({"Config": {"Labels": {"com.docker.compose.service": "web", "com.docker.compose.oneoff": "True"}}, "State": {"Running": False, "ExitCode": 5}})
        return [row[:2] for row in parts.trouble(self.SAVED, containers, NOW)], [row[2] for row in parts.trouble(self.SAVED, containers, NOW)]

    def test_state(self):
        stopped = {"Running": False, "Status": "exited"}
        for change, want in (
            ({}, []), ({"web": "нет"}, [("web", "down")]), ({"web": {**stopped, "ExitCode": 1}}, [("web", "down")]), ({"web": stopped}, [("web", "down")]),
            ({"web": stopped, "policy": "on-failure"}, [("web", "down")]), ({"web": stopped, "policy": "on-failure", "migrate": {"Running": True}}, [("web", "done")]), ({"web": {**stopped, "ExitCode": 1}, "policy": "on-failure"}, [("web", "down")]),
            ({"web": {"Restarting": True, "ExitCode": 1}}, [("web", "down")]), ({"web": {"StartedAt": "2026-12-25T11:59:55Z"}}, [("web", "new")]),
            ({"web": {"Health": {"Status": "unhealthy"}}}, [("web", "unhealthy")]), ({"web": {"Health": {"Status": "starting"}}}, []),
            ({"migrate": {"ExitCode": 1}}, [("migrate", "ended")]), ({"migrate": {"Running": True}}, []), ({"migrate": {"OOMKilled": True}}, [("migrate", "ended")])):
            with self.subTest(change):
                self.assertEqual(self.trouble(**change)[0], want)

    def test_falling_again_and_again(self):
        self.assertEqual(self.trouble(web={"StartedAt": "2026-12-25T11:59:30Z"}, count=2)[0], [("web", "flaps")])
        self.assertEqual(self.trouble(web={"StartedAt": "2026-12-25T11:58:30Z"}, count=2)[0], [], "минуту работает")
        self.assertEqual(self.trouble(migrate={"Restarting": True, "ExitCode": 1})[0], [("migrate", "new")], "миграции пробуют ещё раз")

    def test_never_started(self):
        created = {"Running": False, "Status": "created", "StartedAt": "0001-01-01T00:00:00Z"}
        self.assertEqual(self.trouble(web=created), ([("web", "waiting")], ["не запускалась: ждала другую службу"]))
        for error, want in (('exec: "/start.sh": permission denied', "права на выполнение"), ('exec: "./main": stat ./main: permission denied', "куда службу не пускают"), ("exec /start.sh: no such file or directory", "CRLF"),
                            ('error mounting "x" to rootfs at "/app/up": create mountpoint for "/app/up" mount: mkdirat up: read-only file system', "папку /app/up негде подключить"), ("что-то ещё", "что-то ещё")):
            kinds, reasons = self.trouble(web={**created, "Error": error, "ExitCode": 127})
            self.assertEqual(kinds, [("web", "down")])
            self.assertIn(want, reasons[0])

    def test_torn_publish_leaves_containers_of_finished_services(self):
        """Новую версию оборвали, прежняя вернулась. Закончившим службам Docker успел создать контейнеры, и запускать их никто не будет."""
        created = {"Running": False, "Status": "created", "StartedAt": "0001-01-01T00:00:00Z"}
        self.assertEqual(self.trouble(migrate=created)[0], [("migrate", "waiting")], "ещё не запускалась")
        with mock.patch.dict(self.SAVED, done=["migrate"]):
            self.assertEqual(self.trouble(migrate=created)[0], [])
            self.assertEqual(self.trouble(migrate="нет")[0], [])
            self.assertEqual(self.trouble(migrate={"ExitCode": 1})[0], [("migrate", "ended")])

    def test_nothing_works(self):
        """Бот с restart: "no" упал, и больше служб нет: «готово» тут было бы неправдой."""
        container = {"Config": {"Labels": {"com.docker.compose.service": "bot"}}, "State": {"Status": "exited", "ExitCode": 1}}
        saved = {"site": None, "done": [], "services": {"bot": {"once": True, "built": True, "store": False, "source": ""}}}
        self.assertEqual([row[:2] for row in parts.trouble(saved, [container], NOW)], [("bot", "down")])

    def test_only_the_database_works(self):
        """Бот вышел сам, а Redis работает: без бота приложения нет."""
        def container(name, **state):
            return {"Config": {"Labels": {"com.docker.compose.service": name}}, "HostConfig": {"RestartPolicy": {"Name": "on-failure"}}, "State": {"StartedAt": "2026-12-25T11:00:00Z", **state}}
        saved = {"site": None, "done": [], "services": {"bot": {"once": False, "built": True, "store": False, "source": ""}, "redis": {"once": False, "built": False, "store": True, "source": "redis"}}}
        redis = container("redis", Status="running", Running=True)
        saved["services"]["adminer"] = {"once": False, "built": False, "store": False, "source": "adminer:5"}
        both = [container("bot", Status="exited", ExitCode=0), redis, container("adminer", Status="running", Running=True)]
        self.assertEqual([row[:2] for row in parts.trouble(saved, both, NOW)], [("bot", "down")], "панель базы — тоже не приложение")
        del saved["services"]["adminer"]
        self.assertEqual([row[:2] for row in parts.trouble(saved, [container("bot", Status="exited", ExitCode=0), redis], NOW)], [("bot", "down")])
        young = container("redis", Status="running", Running=True, StartedAt="2026-12-25T11:59:59Z")
        for only, want in (("redis", [("redis", "new")]), ("bot", [("bot", "down")])):
            self.assertEqual([row[:2] for row in parts.trouble(saved, [container("bot", Status="exited", ExitCode=0), young], NOW, only)], want, "спросили об одной службе")
        self.assertEqual(parts.trouble(saved, [container("bot", Status="running", Running=True), redis], NOW), [])
        early = container("bot", Status="running", Running=True)
        early["State"]["StartedAt"] = "2026-12-25T11:59:40Z"
        self.assertEqual([row[:2] for row in parts.trouble(saved, [early, redis], NOW)], [("bot", "new")], "без страницы судить о боте рано")

    def test_search_with_a_setup(self):
        """Сайт — сама программа поиска, а разовая служба её настроила и вышла."""
        def container(name, **state):
            return {"Config": {"Labels": {"com.docker.compose.service": name}}, "HostConfig": {"RestartPolicy": {"Name": "no"}}, "State": {"StartedAt": "2026-12-25T11:00:00Z", **state}}
        saved = {"site": {"service": "search"}, "done": [], "services": {"search": {"once": False, "built": False, "store": True, "source": "getmeili/meilisearch:1"},
                                                                         "setup": {"once": True, "built": False, "store": False, "source": "curlimages/curl"}}}
        self.assertEqual(parts.trouble(saved, [container("search", Status="running", Running=True), container("setup", Status="exited", ExitCode=0)], NOW), [])

    def test_who_has_done_its_work(self):
        done = {"Config": {"Labels": {"com.docker.compose.service": "migrate"}}, "HostConfig": {"RestartPolicy": {"Name": "on-failure"}}, "State": {"Status": "exited", "ExitCode": 0}}
        self.assertEqual(parts.settled(self.SAVED, [done]), ["migrate"])
        later = {**self.SAVED, "done": ["migrate"]}
        self.assertEqual(parts.settled(later, []), ["migrate"], "после отката контейнера уже нет")
        self.assertEqual(parts.get(later, "alive"), ["web"])
        self.assertEqual([row[0] for row in parts.trouble(later, [], NOW)], ["web"])
        self.assertEqual(parts.settled(later, [{**done, "State": {"Status": "created"}}]), ["migrate"], "контейнер создали заново и не запустили")

    def test_worker_the_person_stopped(self):
        """docker compose stop: обработчик вышел без ошибки, но дело его не кончено."""
        def container(name, **state):
            return {"Config": {"Labels": {"com.docker.compose.service": name}}, "HostConfig": {"RestartPolicy": {"Name": "on-failure"}}, "State": {"Status": "exited", "ExitCode": 0, **state}}
        saved = {"site": None, "done": [], "services": {name: {"once": name == "seed", "built": True, "store": False, "source": ""} for name in ("web", "worker", "seed")}}
        stopped = [container("web"), container("worker"), container("seed")]
        self.assertEqual(parts.settled(saved, stopped), ["seed"])
        self.assertEqual(parts.settled({**saved, "done": ["worker"]}, stopped), ["worker", "seed"], "закончил ещё раньше")
        saved["services"]["db"] = {"once": False, "built": False, "store": True, "source": "postgres"}
        self.assertEqual(parts.settled(saved, [*stopped, container("db", Status="running", Running=True)]), ["seed"], "работает одна база")
        works = parts.settled(saved, [container("web", Status="running", Running=True), *stopped[1:]])
        self.assertEqual((works, parts.get({**saved, "done": works}, "idle")), (["worker", "seed"], ["worker"]))

    def test_after_we_stopped_everything(self):
        """held: бот, остановленный нами, с виду не отличается от закончившей службы. О разовой, запущенной уже после этого, её контейнер говорит правду."""
        def container(name, code=0, started="11:00:10"):
            return {"Config": {"Labels": {"com.docker.compose.service": name}}, "HostConfig": {"RestartPolicy": {"Name": "no" if name == "seed" else "on-failure"}},
                    "State": {"Status": "running" if name == "web" else "exited", "Running": name == "web", "ExitCode": code, "StartedAt": f"2026-12-25T{started}.5Z"}}
        held = parts.moment("2026-12-25T11:00:10")
        saved = {"site": None, "services": {name: {"once": name == "seed", "built": True, "store": False, "source": ""} for name in ("web", "worker", "seed")}}
        for done, seed, want in (([], {}, ["seed"]), (["seed"], {"code": 1}, []), ([], {"started": "11:00:09"}, []), (["seed"], {"started": "11:00:09"}, ["seed"])):
            with self.subTest(done=done, seed=seed):
                self.assertEqual(parts.settled({**saved, "done": done}, [container("web"), container("worker"), container("seed", **seed)], held), want)

    def test_reasons(self):
        self.assertEqual(self.trouble(web={"Running": False, "Restarting": True, "ExitCode": 2})[1], ["остановилась с кодом 2 и перезапускается по кругу"])
        saved = {**self.SAVED, "site": None}
        looped = {"Config": {"Labels": {"com.docker.compose.service": "web"}}, "State": {"Status": "restarting", "Restarting": True, "ExitCode": 0}}
        self.assertIn('поставьте ей в compose restart: "no"', parts.trouble(saved, [looped], NOW)[0][2])
        self.assertEqual(self.trouble(web={"Running": False, "OOMKilled": True, "ExitCode": 137})[1], ["не хватило памяти, остановлена системой"])


class ReportTest(unittest.TestCase):
    """Что о службах узнает дашборд."""

    def container(self, name, policy="unless-stopped", count=0, **state):
        return {"Id": f"id-{name}", "Config": {"Labels": {"com.docker.compose.service": name}},
                "HostConfig": {"RestartPolicy": {"Name": policy}}, "RestartCount": count,
                "State": {"Status": "running", "Running": True, "ExitCode": 0, "StartedAt": "2026-12-25T10:00:00.5Z", "FinishedAt": "0001-01-01T00:00:00Z", **state}}

    def report(self, *containers, done=(), **roles):
        saved = {"site": {"service": "web"}, "done": list(done), "services": {
            name: {"once": role == "once", "store": role == "store", "built": role != "store", "source": "postgres:16" if role == "store" else ""} for name, role in {"web": "", **roles}.items()}}
        rows = parts.report(saved, [self.container("web"), *containers], NOW)
        self.assertEqual({key: rows[0][key] for key in ("name", "role", "state")}, {"name": "web", "role": "site", "state": "running"})
        return rows[1] if len(rows) > 1 else rows[0]

    def test_works(self):
        with mock.patch.object(parts, "memory_mb", {41: 84}.get):
            self.assertEqual(self.report(self.container("db", Pid=41), db="store"), {"name": "db", "role": "store", "state": "running", "since": 1798192800, "mem_mb": 84, "image": "postgres:16"})
            self.assertNotIn("mem_mb", self.report(self.container("db", Pid=42), db="store"), "память узнать не удалось")

    def test_states(self):
        ended = {"Running": False, "Status": "exited", "FinishedAt": "2026-12-25T11:13:00Z"}
        for role, state, more, want, since in (
                ("", {**ended, "ExitCode": 1}, {}, "stopped", True), ("", {**ended, "Status": "restarting", "Restarting": True, "ExitCode": 1}, {}, "flapping", False),
                ("", {"StartedAt": "2026-12-25T11:59:30Z"}, {"count": 3}, "flapping", False), ("", {"StartedAt": "2026-12-25T11:59:55Z"}, {}, "starting", True),
                ("", {"Health": {"Status": "unhealthy"}}, {}, "unhealthy", True), ("", {"Running": False, "Status": "created", "StartedAt": "0001-01-01T00:00:00Z"}, {}, "waiting", False),
                ("once", {**ended, "ExitCode": 2}, {"policy": "no"}, "failed", True), ("once", ended, {"policy": "no"}, "finished", True), ("once", {}, {"policy": "no"}, "running", True)):
            with self.subTest(want, state=state):
                got = self.report(self.container("worker", **more, **state), worker=role)
                self.assertEqual((got["state"], "since" in got), (want, since))
                self.assertEqual("why" in got, want not in ("running", "finished"))

    def test_worker_that_left_without_an_error(self):
        """Docker её больше не запустит. Час работы — значит, служба была нужна постоянно, минута — похоже на разовую."""
        ended = {"policy": "on-failure", "Running": False, "Status": "exited"}
        for minute, want in (("11:13", "stopped"), ("10:01", "finished")):
            # Ночная копия и перезапуск записывают такую службу в done, но работать она от этого не начала.
            for done in ((), ("worker",)):
                got = self.report(self.container("worker", **ended, FinishedAt=f"2026-12-25T{minute}:00Z"), done=done, worker="")
                self.assertEqual(got["state"], want)
                self.assertIn("restart: always", got["why"])
        gone = self.report(done=("worker",), worker="")
        self.assertEqual((gone["state"], "restart: always" in gone["why"]), ("finished", True), "контейнера уже нет")
        torn = self.report(self.container("worker", Running=False, Status="created", StartedAt="0001-01-01T00:00:00Z"), done=("worker",), worker="")
        self.assertEqual(torn, gone, "публикацию оборвали: контейнер создан, но не запущен")
        self.assertNotIn("why", self.report(done=("migrate",), migrate="once"))
        self.assertEqual(self.report(worker="")["state"], "stopped")

    def test_falls_every_few_minutes(self):
        """Минуту после запуска такая служба с виду здорова, и о ней не узнали бы никогда."""
        def state(created, started, count, docker_at=0, **more):
            worker = {**self.container("worker", count=count, StartedAt=f"2026-12-25T{started}:00Z", **more), "Created": f"2026-12-25T{created}:00Z"}
            return parts.report({"site": None, "done": [], "services": {"worker": {"once": False, "store": False, "built": True, "source": ""}}}, [worker], NOW, docker_at)[0]
        self.assertEqual(state("10:00", "11:57", 40)["state"], "flapping", "раз в три минуты")
        self.assertIn("уже 40-й раз", state("10:00", "11:57", 40)["why"])
        self.assertEqual(state("10:00", "11:57", 40, Health={"Status": "unhealthy"})["state"], "flapping")
        self.assertEqual(state("10:00", "11:50", 40)["state"], "running", "держится втрое дольше обычного")
        self.assertEqual(state("10:00", "11:57", 2)["state"], "running", "два падения — ещё не круг")
        self.assertEqual(state("01:00", "11:57", 10)["state"], "running", "раз в час")
        self.assertEqual(state("01:00", "11:57", 10, docker_at=parts.moment("2026-12-25T11:27:00"))["state"], "flapping", "после перезагрузки сервера счёт идёт заново")
        self.assertEqual(state("11:00", "11:30", 0)["state"], "running")

    def test_secret_on_the_edge_of_the_cut(self):
        secret = "sk-0123456789abcdefghijklmnopqrstuvwxyz"
        for before in range(150, 200, 7):
            for more in ({"Status": "created"}, {"Status": "restarting", "Restarting": True}):
                with tempfile.TemporaryDirectory() as root:
                    os.makedirs(os.path.join(root, "shop/shared"))
                    with open(os.path.join(root, "shop/shared/parts.json"), "w", encoding="utf-8") as f:
                        json.dump({"site": None, "done": [], "services": {"bot": {"once": False, "store": False, "built": False, "source": f"registry/{secret}:1"}}}, f)
                    bot = self.container("bot", Running=False, ExitCode=127, Error="ы" * before + secret + " хвост", **more)
                    bot["Config"]["Env"] = [f"OPENAI_KEY={secret}"]
                    row = parts.app_report(root, "shop", [bot], NOW)[0]
                self.assertNotIn("sk-0", row["why"] + row["image"])
                self.assertLessEqual(len(row["why"]), 300)
                self.assertIn("Docker не запустил её", row["why"])

    def test_memory_without_file_cache(self):
        files = {"/proc/7/cgroup": "0::/airlok.slice/docker-1.scope\n", "/sys/fs/cgroup/airlok.slice/docker-1.scope/memory.current": "104857600\n",
                 "/sys/fs/cgroup/airlok.slice/docker-1.scope/memory.stat": "anon 1\ninactive_file 20971520\n"}

        def fake(path, **_):
            if path not in files:
                raise FileNotFoundError(path)
            return io.StringIO(files[path])
        with mock.patch("builtins.open", fake):
            self.assertEqual((parts.memory_mb(7), parts.memory_mb(8)), (80, None))


class ModeTest(unittest.TestCase):
    """Когда приложение запускается из compose, а когда — как раньше."""
    DEV = {"services": {"db": {"image": "postgres:16"}, "cache": {"image": "redis"}}}
    DOCKERFILE = "FROM python:3.12\nEXPOSE 8080\nCMD python app.py\n"

    def test_known_volumes(self):
        """В папке с данными появился файл с кодом: приложение остаётся на своём томе."""
        with tempfile.TemporaryDirectory() as folder:
            parts.save(json.dumps({"volumes": ["dir-data"]}), folder, "parts.json")
            os.environ["AIRLOK_KNOWN_PARTS"] = os.path.join(folder, "parts.json")
            self.addCleanup(os.environ.pop, "AIRLOK_KNOWN_PARTS", None)
            self.assertEqual(manifest.kept_volumes(), ["dir-data"])
            os.environ["AIRLOK_KNOWN_PARTS"] = os.path.join(folder, "none.json")
            self.assertEqual(manifest.kept_volumes(), [])

    def settings(self, compose, data=None, built="", **files):
        with tempfile.TemporaryDirectory() as root:
            for name, text in {"compose.yml": json.dumps(compose), **{name.replace("_", "."): text for name, text in files.items()}}.items():
                with open(os.path.join(root, name), "w", encoding="utf-8") as f:
                    f.write(text)
            os.environ["AIRLOK_BUILT_AS"] = built
            self.addCleanup(os.environ.pop, "AIRLOK_BUILT_AS", None)
            return manifest.settings(data, root)

    def stack(self, *args, **files):
        return self.settings(*args, **files)["APP_STACK"]

    def test_new_app(self):
        self.assertEqual(self.stack(COMPOSE, Dockerfile=self.DOCKERFILE), "compose")
        self.assertEqual(self.stack({"services": {"web": {"image": "nginx:1.30", "ports": ["80:80"]}}}), "compose")
        self.assertEqual(self.stack(COMPOSE, {"version": 1, "run": {"port": 8080}}, Dockerfile=self.DOCKERFILE), "docker", "airlok.yml описал приложение сам")
        self.assertEqual(self.stack(COMPOSE, {"version": 1, "app": {"stack": "docker"}}, Dockerfile=self.DOCKERFILE), "docker", "так советует ошибка запуска")
        self.assertEqual(self.stack(COMPOSE, {"version": 1, "app": {"stack": "node"}}, package_json='{"scripts": {"start": "node server.js"}}'), "node")
        worker = self.settings(COMPOSE, {"version": 1, "app": {"name": "shop", "type": "worker"}}, Dockerfile=self.DOCKERFILE)
        self.assertEqual((worker["APP_STACK"], worker["APP_KIND"]), ("compose", "worker"), "а здесь о запуске ни слова")
        self.assertEqual(self.stack(COMPOSE, {"version": 1, "app": {"stack": "compose"}}, Dockerfile=self.DOCKERFILE), "compose")
        self.assertEqual(self.stack(COMPOSE, {"version": 1, "run": {"service": "worker"}}, Dockerfile=self.DOCKERFILE), "compose")

    def test_running_app_does_not_change(self):
        for built, want in (("docker", "docker"), ("compose", "compose")):
            self.assertEqual(self.stack(COMPOSE, None, built, Dockerfile=self.DOCKERFILE), want)
        for data in ({"version": 1, "app": {"stack": "compose"}}, {"version": 1, "run": {"service": "web"}}):
            with self.assertRaisesRegex(manifest.ManifestError, "уже работает без compose"):
                self.settings(COMPOSE, data, "docker", Dockerfile=self.DOCKERFILE)
        with self.assertRaisesRegex(manifest.ManifestError, "другим способом"):
            self.settings(COMPOSE, {"version": 1, "app": {"stack": "docker"}}, "compose", Dockerfile=self.DOCKERFILE)

    def test_folder_does_not_turn_compose_off(self):
        """Папку включили в настройках запуска: остальные службы из-за неё не пропадают."""
        with mock.patch.dict(os.environ, {"AIRLOK_RUN_SETTINGS": '{"data": "/app/data"}'}):
            values = self.settings(COMPOSE, Dockerfile=self.DOCKERFILE)
            self.assertEqual((values["APP_STACK"], values["DATA_ENABLED"], values["DATA_PATHS"]), ("compose", 0, ""))
            self.assertIn("постоянная папка из настроек запуска не нужна: службы compose хранят данные в своих томах", values["RUNTIME_WARNINGS"])
            values = self.settings(self.DEV, go_mod="module x\n\ngo 1.25\n", main_go="package main\n")
            self.assertEqual((values["APP_STACK"], values["DATA_PATHS"]), ("go", "/app/data"), "в compose только базы для разработки")

    def test_service_of_an_app_without_compose(self):
        with mock.patch.dict(os.environ, {"AIRLOK_RUN_SETTINGS": '{"service": "web"}', "AIRLOK_APP_NAME": "shop"}):
            with self.assertRaisesRegex(manifest.ComposeRefused, r'уже работает без compose.* Служба-сайт web выбрана в настройках запуска.* sudo airlokctl settings shop --service ""'):
                self.settings(COMPOSE, None, "docker", Dockerfile=self.DOCKERFILE)
            with self.assertRaises(manifest.ManifestError) as refused:
                self.settings(COMPOSE, {"version": 1, "app": {"stack": "compose"}}, "docker", Dockerfile=self.DOCKERFILE)
            self.assertNotIn("настройках запуска", str(refused.exception), "compose просит сам airlok.yml")

    def test_databases_for_development(self):
        self.assertEqual(self.stack(self.DEV, main_py="print(1)\n", requirements_txt="flask\n", data={"version": 1, "run": {"command": "python main.py"}}), "python")
        self.assertEqual(self.stack(self.DEV, go_mod="module x\n\ngo 1.25\n", main_go="package main\n"), "go")
        with self.assertRaisesRegex(manifest.ManifestError, "Java"):
            self.settings(self.DEV, pom_xml="<project/>")
        with self.assertRaisesRegex(manifest.ManifestError, "Rust"):
            self.settings(self.DEV, Cargo_toml="[package]")

    def test_what_is_left_out(self):
        """Compose не берём, а в нём были данные и ещё одна служба: об этом надо сказать."""
        compose = {"services": {"web": {"build": ".", "command": "npm run dev", "volumes": ["files:/files"]}, "db": {"image": "postgres:16"}}, "volumes": {"files": {}}}
        values = self.settings(compose, Dockerfile=self.DOCKERFILE)
        self.assertEqual(values["APP_STACK"], "docker")
        self.assertIn("Без него не будет папок и томов с данными files. Чтобы запустить его целиком, укажите в airlok.yml app.stack: compose", values["RUNTIME_WARNINGS"])
        warning = self.settings(self.DEV, go_mod="module x\n\ngo 1.25\n", main_go="package main\n")["RUNTIME_WARNINGS"]
        self.assertIn("Без него не будет служб db, cache. Базу Postgres даст сам Airlok: укажите в airlok.yml capabilities.database.enabled: true. Для cache подключите внешний сервис", warning)
        self.assertNotIn("app.stack: compose", warning, "целиком он запустил бы одни базы")
        bases = {"services": {"db": {"image": "postgres:16"}, "redis": {"image": "redis:7"}}}
        self.assertIn("Без него не будет служб db, redis. Базу Postgres", self.settings(bases, Dockerfile=self.DOCKERFILE)["RUNTIME_WARNINGS"], "Dockerfile свой, а базы — только для разработки")
        advice = {"version": 1, "capabilities": {"database": {"enabled": True}}}
        self.assertEqual(self.settings(bases, advice, Dockerfile=self.DOCKERFILE)["DB_ENABLED"], 1, "совет работает")

    def test_two_builds_of_a_running_app(self):
        compose = {"services": {"a": {"build": {"context": ".", "args": {"A": "1"}}}, "b": {"build": {"context": ".", "target": "b"}}}}
        with self.assertRaisesRegex(manifest.ManifestError, "Чтобы запустить все, создайте новое приложение"):
            self.settings(compose, None, "docker", Dockerfile=self.DOCKERFILE)

    def test_what_cannot_run_does_not_stop_the_app(self):
        proxy = {"image": "example/agent:3", "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}
        compose = {**COMPOSE, "services": {"web": COMPOSE["services"]["web"], "db": COMPOSE["services"]["db"], "proxy": proxy}}
        values = self.settings(compose, Dockerfile=self.DOCKERFILE)
        self.assertEqual((values["APP_STACK"], values["DB_ENABLED"]), ("docker", 1))
        self.assertRegex(values["RUNTIME_WARNINGS"], "целиком не запустить: proxy: .*docker.sock.*без остальных служб")
        with self.assertRaisesRegex(manifest.ManifestError, "docker.sock"):
            self.settings({"services": {"proxy": {**proxy, "ports": ["80:80"]}}})
        for data, built in (({"version": 1, "app": {"stack": "compose"}}, ""), (None, "compose")):
            with self.assertRaisesRegex(manifest.ManifestError, "docker.sock"):
                self.settings(compose, data, built, Dockerfile=self.DOCKERFILE)

    def test_settings_without_effect(self):
        with self.assertRaisesRegex(manifest.ManifestError, "run.command, capabilities.database не подействует"):
            self.settings(COMPOSE, {"version": 1, "app": {"stack": "compose"}, "run": {"command": "x"}, "capabilities": {"database": {"enabled": True}}}, Dockerfile=self.DOCKERFILE)

    def test_outbound_network_is_refused(self):
        with self.assertRaisesRegex(manifest.ManifestError, "outbound_network: false пока не поддерживается"):
            self.settings(COMPOSE, {"version": 1, "app": {"stack": "compose"}, "capabilities": {"outbound_network": False}}, Dockerfile=self.DOCKERFILE)


class FrontendTest(unittest.TestCase):
    """Чужая программа сборки прочла бы образы соседних приложений, как бы они ни назывались."""

    def test_official_only(self):
        for text, want in (
            ("FROM x\n", True), ("# syntax=docker/dockerfile:1\nFROM x\n", True), ("#syntax = docker/dockerfile:1.7-labs\nFROM x\n", True),
            ("# просто слова\nFROM x\nRUN echo syntax=evil/x\n", True),
            ("# syntax=evil/dockerfile\nFROM x\n", False), ("# SYNTAX=evil/dockerfile\nFROM x\n", False), ("# escape=`\n# syntax=evil/x\nFROM x\n", False),
            ("\ufeff# syntax=evil/x\nFROM x\n", False), ("#!/bin/x\n# syntax=evil/x\nFROM x\n", False), ("// syntax=evil/x\nFROM x\n", False),
            ('{"syntax": "evil/x"}', False), ("# syntax=docker/dockerfile.evil\nFROM x\n", False), ("# syntax=docker.example.ru/docker/dockerfile\nFROM x\n", False)):
            self.assertEqual(dockerfile.official_frontend(text), want, text)


# Поддельный Docker: состояние в папке $FAKE. bad — «служба выпуск» в строке: такие падают; finish — разовые службы, runs — каждый их запуск; up.N —
# compose.yml каждого запуска.
DOCKER = r'''
import hashlib, json, os, re, sys
F, args = os.environ["FAKE"], sys.argv[1:]
path = lambda *p: os.path.join(F, *p)
read = lambda *p: open(path(*p), encoding="utf-8").read() if os.path.exists(path(*p)) else ""
def write(text, *p):
    with open(path(*p), "w", encoding="utf-8") as f: f.write(text)
with open(path("calls"), "a", encoding="utf-8") as f: f.write(" ".join(args) + "\n")
last = args[-1]
image = last.replace("/", "_")
def service(cid): return json.loads(read("svc", cid.removeprefix("cid-").removeprefix("shop_")))
if args[0] == "info": print("cgroupfs 1")
elif args[0] == "pull":
    if last in read("missing").split(): sys.exit(f"{last}: not found")
    # Под одним именем в реестре со временем лежит другая версия: её номер — в registry.
    digest = last.partition("@")[2] or "sha256:" + hashlib.sha256((last + read("registry")).encode()).hexdigest()
    write(digest, "images", image)
    print("Digest: " + digest)
elif args[0] == "tag":
    if not os.path.exists(path("images", args[1])): sys.exit("No such image")
    write(read("images", args[1]), "images", image)
elif args[:2] == ["image", "inspect"]:
    if not os.path.exists(path("images", image)): sys.exit("No such image")
    same = [n.replace("_", "/") for n in sorted(os.listdir(path("images"))) if "@" not in n and read("images", n) and read("images", n) == read("images", image)]
    print("\\n".join(same) if "RepoTags" in " ".join(args) else last if "-f" in args else json.dumps([{"Config": {}}]))
elif args[0] == "images":
    built = [n.partition(":")[2] for n in sorted(os.listdir(path("images"))) if n.startswith(last + ":")]
    sys.stdout.write("".join(tag + "\n" for tag in built))
elif args[:2] == ["image", "rm"] and os.path.exists(path("images", image)):
    # По точной версии Docker убирает образ со всеми его именами.
    for n in [n for n in os.listdir(path("images")) if "@" in last and read("images", n) == read("images", image)] or [image]: os.remove(path("images", n))
elif args[:2] == ["rm", "-f"]:
    for name in args[2:]: os.path.exists(path("svc", name.removeprefix("shop_"))) and os.remove(path("svc", name.removeprefix("shop_")))
elif args[0] == "ps": sys.stdout.write(read("foreign") if "--format" in args else "cid-db\\n" if "health=unhealthy" in args and read("rested") else "")
elif args[:2] == ["volume", "create"]:
    os.makedirs(path("volumes", last))
    if "airlok.fresh=1" in args: write("", "fresh", last)
elif args[:2] == ["volume", "inspect"]:
    if not os.path.isdir(path("volumes", last)): sys.exit(1)
    print(path("volumes", last))
elif args[:2] == ["volume", "rm"]:
    import shutil
    for name in args[2:]: shutil.rmtree(path("volumes", name), ignore_errors=True)
elif args[:2] == ["volume", "ls"]: sys.stdout.write("".join(n + "\n" for n in os.listdir(path("volumes")) if os.path.exists(path("fresh", n)) or "--filter" not in args))
elif args[0] == "create": sys.exit(0 if "-v" in args else 1)
elif args[0] == "exec":
    if args[1] != read("nginx"): sys.exit('exec: "nginx": executable file not found')
    if read("nginx.error"): sys.exit("nginx: " + read("nginx.error"))
elif args[0] == "inspect" and "FailingStreak" in " ".join(args): print("db " + read("rested"))
elif args[0] == "inspect" and "{{.Id}} {{.State.Running}}" in " ".join(args):
    # Docker доводит остановку, начатую до обрыва.
    left = int(read("dying") or 0)
    write(str(left - 1), "dying")
    print("cid-web", "false" if left == 1 else "true")
elif args[0] == "inspect" and "-f" in args: print("172.18.0.2 ")
elif args[0] == "inspect": print(json.dumps([service(cid) for cid in args[1:]]))
elif args[0] == "compose":
    args, options = args[1:], {}
    while args[0].startswith("-"): options[args[0]] = args[1]; args = args[2:]
    file, names = options["-f"], [a for a in args[1:] if not a.startswith("-") and a not in ("never", "json", "30", "50", "200")]
    ours = json.load(open(file, encoding="utf-8")) if os.path.exists(file) else {"services": {}}
    running = os.listdir(path("svc"))
    if args[0] == "config" and "--services" in args: print("\n".join(ours["services"]))
    elif args[0] == "config":
        for s in ours["services"].values():
            s["ports"] = [dict(zip(("host_ip", "published", "target"), p.split(":"))) for p in s.get("ports", [])]
        ours["volumes"] = {n: {"name": "shop_" + n} for n in ours.get("volumes", {})}
        print(json.dumps(ours))
    elif args[0] == "up":
        for s in ours["services"].values():
            if not os.path.exists(path("images", s["image"].replace("/", "_"))): sys.exit("No such image: " + s["image"])
        write(open(file, encoding="utf-8").read(), f"up.{len([n for n in os.listdir(F) if n.startswith('up.')]) + 1}")
        if read("rested") and any(d["condition"] == "service_healthy" for s in ours["services"].values() for d in s.get("depends_on", {}).values()):
            sys.exit("dependency failed to start: container shop_db is unhealthy")
        for name in running:
            if name not in ours["services"] and "--remove-orphans" in args: os.remove(path("svc", name))
        for name in names or ours["services"]:
            s = ours["services"][name]
            once = name in read("finish").split()
            if once: write(read("runs") + name + "\n", "runs")
            bad = any(line.split()[0] == name and line.split()[1] in s["image"] for line in read("bad").splitlines())
            write(json.dumps({"Config": {"Image": s["image"], "Labels": {"com.docker.compose.service": name}}, "HostConfig": {"RestartPolicy": {"Name": s["restart"].partition(":")[0]}}, "Image": s["image"], "State": {"Status": "exited" if once else "running", "Running": not bad and not once, "Restarting": bad, "ExitCode": int(bad), "StartedAt": "2020-01-01T00:00:00Z"}}), "svc", name)
        write("200" if any(s.get("ports") and service(n)["State"]["Running"] for n, s in ours["services"].items() if os.path.exists(path("svc", n))) else "000", "site")
    elif args[0] == "ps": print("\n".join("cid-" + n for n in names or running))
    elif args[0] in ("down", "rm"):
        for name in names or running: os.path.exists(path("svc", name)) and os.remove(path("svc", name))
    elif args[0] == "logs": print("последние слова:", *names)
'''
FAKES = {"docker": f"exec {sys.executable} -I \"$0.py\" \"$@\"", "curl": 'cat "$FAKE/site"', "sleep": "exit 0"}
PUBLISH = r"""
source "$T/deploy.sh"
APPS_ROOT=$T/apps APP_DIR=$T/apps/shop BASE_STAMPS=$T/stamps JOBS_DIR=$T/jobs PARTS_RUN=$T PARTS_WAIT=4 PARTS_GRACE=1 PARTS_PORT_GRACE=1 PARTS_FIRST_GRACE=1 PARTS_BACK_WAIT=2
APP_NAME=shop APP_USER=root APP_DOMAIN= PUBLISH_UNIT=airlok-publish-shop STARTED=0 RELEASE="" INTERRUPTED=0 BUILD_USER=root
notify() { :; }; report_deploy() { echo "итог: $5 $7"; }; build_limits() { :; }; build_slice() { :; }; slice_cleanup() { :; }; docker_cache() { :; }; heap_works() { :; }
build_image() { printf '%s\n' "$DOCKER_FILE $RUN_IMAGE ${PART_ARGS[*]@Q}" >>"$FAKE/builds"; grep -qs broken "$RELEASE/Dockerfile" && return 1; : >"$FAKE/images/$RUN_IMAGE"; }
[[ $STUBS == *RECIPES_DIR=* ]] || parts_copy() { COPY=""; }
eval "$STUBS"
AIRLOK_BUILT_AS=$(built_as); export AIRLOK_BUILT_AS
parts_work; load_manifest "$T/src"; APP_NAME=shop
[[ $APP_STACK == compose ]] || die "не compose: $APP_STACK"
images
trap 'deploy_finished $?' EXIT; trap on_term TERM INT HUP
job_phase "$PUBLISH_UNIT" build
APP_UID=${UID_APP:-0} APP_GID=${UID_APP:-0} BUILD_UID=0 BUILD_GID=0 APP_PORT=3100
mkdir -p "$APP_DIR/releases" "$APP_DIR/shared"
secrets; base_images; prepare_release "$T/src"; parts_secrets; build; parts_pull; deploy
"""

# Что делает служба airlok-recover.
RECOVER = f"""source <(sed 's/^main .*//; s#$(dirname "$0")#{os.path.abspath(RECIPES)}#' "{os.path.abspath(RECIPES)}/app-data.sh"); APPS_ROOT=$T/apps NAME=shop APP_DIR=$T/apps/shop PARTS_RUN=$T
WORK=$T/work STAGE=$T/none; clean_work() {{ rm -rf "$T/work"; }}; eval "$STUBS"; [[ ! -e $UNFINISHED_DIR/shop ]] || settle"""
RESTART = 'source "$T/deploy.sh"\neval "$STUBS"; APPS_ROOT=$T/apps NAME=shop APP_NAME=shop APP_DIR=$T/apps/shop PARTS_RUN=$T PARTS_WAIT=4 PARTS_GRACE=1; id() { echo 0; }\nparts_restart shop'


# Запустить не вышло, а обработчика, если его вид после остановки записан, уже остановили.
REFUSED = 'parts_up() { mkdir -p "$WORK"; : >"$WORK/up.log"; [[ ! -e $T/stopped ]] || cp "$T/stopped" "$FAKE/svc/worker"; return 1; }'

ONE = RESTART.replace("parts_restart shop", 'eval "$STUBS"; parts_restart_one shop "$SERVICE"')


def server():
    return sys.platform == "linux" and os.getuid() == 0


@unittest.skipUnless(server(), "нужны bash 4+, GNU coreutils и root, как на сервере")
class DeployTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t, self.app = tmp.name, os.path.join(tmp.name, "apps", "shop")
        for folder in ("src/data", "bin", "jobs", "stamps", "fake/svc", "fake/images", "fake/volumes", "fake/fresh", "apps/shop/shared"):
            os.makedirs(os.path.join(self.t, folder))
        for name, text in FAKES.items():
            self.write(f"bin/{name}", "#!/bin/sh\n" + text)
            os.chmod(os.path.join(self.t, "bin", name), 0o755)
        self.write("bin/docker.py", DOCKER)
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            text = f.read().replace('$(dirname "$0")', os.path.abspath(RECIPES))
        self.write("deploy.sh", text.removesuffix('main "$@"\n'))
        self.write("src/Dockerfile", "FROM python:3.12\nEXPOSE 8080\nCMD python app.py\n")
        self.write("src/data/seed.txt", "начальное")
        self.compose(COMPOSE)

    def write(self, name, text):
        with open(os.path.join(self.t, name), "w", encoding="utf-8") as f:
            f.write(text)

    def read(self, name):
        with open(os.path.join(self.t, name), encoding="utf-8") as f:
            return f.read()

    def compose(self, document):
        self.write("src/compose.yml", json.dumps(document, ensure_ascii=False))

    def run_sh(self, script, code=0, **env):
        env = {**os.environ, "PATH": os.path.join(self.t, "bin") + ":" + os.environ["PATH"], "T": self.t, "FAKE": os.path.join(self.t, "fake"), "STUBS": "", **env}
        out = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60, start_new_session=True)
        self.assertEqual(out.returncode, code, out.stdout + out.stderr)
        return out.stdout + out.stderr

    def publish(self, release, code=0, **env):
        return self.run_sh(PUBLISH, code, AIRLOK_RELEASE_ID=release, **env)

    @staticmethod
    def stub(name, body):
        """Подмена функции рецепта; прежняя — под именем real."""
        return f'eval "real() $(declare -f {name} | tail -n +2)"; {name}() {{ {body}; }}' if name != "timeout" else f"timeout() {{ {body}; }}"

    def images(self, name="apps/shop/compose.yml"):
        return {service: spec["image"].rpartition(".")[0] or spec["image"] for service, spec in json.loads(self.read(name))["services"].items()}

    def volumes(self):
        return sorted(os.listdir(os.path.join(self.t, "fake", "volumes")))

    def works_on(self, release):
        """Выпуск — везде один и тот же: ссылка, файл на диске, запись о службах и то, что запущено."""
        self.assertEqual(os.path.basename(os.readlink(os.path.join(self.app, "current"))), release)
        self.assertEqual(self.images()["web"], f"airlok-shop:{release}")
        self.assertEqual(json.loads(self.read("apps/shop/shared/parts.json"))["release"], release)
        self.assertIn(self.images()["web"] + ".", json.loads(self.read("fake/svc/web"))["Image"])

    def nothing_left(self):
        self.assertEqual((self.volumes(), os.listdir(os.path.join(self.t, "fake", "svc"))), ([], []))
        self.assertFalse([name for name in ("compose.yml", "current", "shared/parts.json", "shared/volumes.new") if os.path.lexists(os.path.join(self.app, name))])

    def test_first_and_next(self):
        out = self.publish("r1")
        self.assertIn("все службы работают", out)
        self.works_on("r1")
        self.assertEqual(self.volumes(), ["shop_dir-data", "shop_pg"])
        self.assertEqual(self.read("fake/volumes/shop_dir-data/seed.txt"), "начальное")
        self.assertEqual(len(self.read("fake/builds").splitlines()), 1, "одинаковые службы собираются один раз")
        self.write("fake/volumes/shop_dir-data/seed.txt", "изменил человек")
        self.publish("r2")
        self.works_on("r2")
        self.assertEqual(self.read("fake/volumes/shop_dir-data/seed.txt"), "изменил человек")
        self.assertFalse([name for name in os.listdir(self.t) if name.startswith("airlok-parts")], "папка со значениями переменных удалена")

    def test_killed_in_the_middle(self):
        """Обрыв на любом шаге смены версии: служба airlok-recover возвращает работающую версию, без людей."""
        self.publish("r1")
        for step in ("parts_owners", "parts_install", "parts_up", "parts_wait", "release_works"):
            for after in (False, True):
                with self.subTest(step=step, after=after):
                    # Только при публикации: возвращает прежнюю версию тот же parts_up.
                    body = 'real "$@"; kill -KILL $$' if after else "kill -KILL $$"
                    self.publish("r2", -signal.SIGKILL, STUBS=self.stub(step, body))
                    self.run_sh(RECOVER)
                    self.works_on("r2" if (step, after) == ("release_works", True) else "r1")
                    self.assertFalse(os.path.exists(os.path.join(self.app, "shared/switching")))
                    self.publish("r1")

    def journal(self):
        path = "/var/lib/airlok/unfinished/shop"
        if not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8") as f:
            return f.read().split("\n")[0]

    def marks(self):
        """Чем закончили: журнал, «смену версии оборвали», «службы остановили мы сами»."""
        return (self.journal(), *(os.path.exists(os.path.join(self.app, "shared", name)) for name in ("switching", "held")))

    def with_bot(self):
        """r1, у которой обработчик на просьбу выйти отвечает кодом 0, как разовая служба. Возвращает его вид после остановки."""
        document = copy.deepcopy(COMPOSE)
        document["services"]["worker"] = {"image": "worker:1"}
        self.compose(document)
        self.write("fake/images/worker:1", "")
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        state = json.loads(self.read("fake/svc/worker"))
        state["State"].update(Status="exited", Running=False)
        self.write("stopped", json.dumps(state))

    def bot_works(self):
        self.assertTrue(json.loads(self.read("fake/svc/worker"))["State"]["Running"])
        self.assertEqual(json.loads(self.read("apps/shop/shared/parts.json"))["done"], [])
        self.assertEqual(self.marks(), ("", False, False))

    def job(self, **state):
        """Состояние разовой службы job: меняет его и возвращает, сколько раз её запускали."""
        found = json.loads(self.read("fake/svc/job"))
        found["State"].update(state)
        self.write("fake/svc/job", json.dumps(found))
        return self.read("fake/runs").count("job")

    def with_job(self, awaited=False):
        document = copy.deepcopy(COMPOSE)
        document["services"]["job"] = {"build": ".", "command": "python job.py", "restart": "no", "depends_on": ["db"]}
        if awaited:
            document["services"]["web"]["depends_on"] = {"db": {"condition": "service_started"}, "job": {"condition": "service_completed_successfully"}}
        self.compose(document)
        self.write("fake/finish", "job")
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.assertEqual(json.loads(self.read("apps/shop/shared/parts.json"))["done"], ["job"])

    def test_killed_after_the_new_version_works(self):
        """Службы никто не останавливал. Закончи разовая работу, пока возврат ждёт их остановки, второй запуск вставил бы те же данные ещё раз."""
        self.publish("r1")
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_works", "kill -KILL $$"))
        self.write("fake/calls", "")
        self.write("fake/dying", "2")
        self.run_sh(RECOVER, STUBS="CUT=1")
        self.assertEqual(len([call for call in self.read("fake/calls").splitlines() if " up -d " in call]), 1)
        self.works_on("r2")

    def test_migration_failed_on_the_returned_data(self):
        """Данные вернули, а миграция на них упала: пропусти её перезапуск, новый код работал бы на старой схеме базы."""
        self.with_job(awaited=True)
        start = RECOVER.replace("[[ ! -e $UNFINISHED_DIR/shop ]] || settle", 'volumes_open; volumes_alive; volumes_run all || echo "отказ"')
        stubs = "volumes_open() { APP_NAME=$NAME SHARED=$APP_DIR/shared VOLUMES=$FAKE/volumes; }; " + self.stub("parts_compose_up", 'real "$@"; CUT=1; return 1')
        self.assertIn("отказ", self.run_sh(start, STUBS=stubs))
        self.assertEqual(self.marks(), ("", False, True))
        before = self.job(ExitCode=1, StartedAt="2099-01-01T00:00:00Z")
        self.run_sh(RESTART)
        self.assertEqual(self.job(), before + 1)
        self.assertEqual(self.marks(), ("", False, False))
        self.run_sh(RESTART)
        self.assertEqual(self.job(), before + 1, "со второго раза она прошла")

    def test_old_data_returned_after_a_failed_migration(self):
        """Копия не подошла, и вернулись прежние данные: на них разовая служба своё уже сделала."""
        self.with_job()
        before = self.job(ExitCode=1, StartedAt="2099-01-01T00:00:00Z")
        self.write("journal", "kind=volumes\nphase=replacing\nop=restore\nrun=all\nservices=web db\nstage=airlok-restore\nvolumes=\n")
        shutil.copy(os.path.join(self.t, "journal"), "/var/lib/airlok/unfinished/shop")
        self.run_sh(RECOVER, STUBS="volumes_open() { APP_NAME=$NAME SHARED=$APP_DIR/shared VOLUMES=$FAKE/volumes; }")
        self.assertEqual(self.marks(), ("", False, False))
        self.run_sh(RESTART)
        self.assertEqual((self.read("fake/runs").count("job"), json.loads(self.read("apps/shop/shared/parts.json"))["done"]), (before, ["job"]))

    def test_old_version_is_started_again_later(self):
        """Порт был занят и для новой версии, и для прежней: служба airlok-recover пробует раз в минуту, пока он не освободится."""
        self.publish("r1")
        busy = 'parts_up() { mkdir -p "$WORK"; : >"$WORK/up.log"; rm -f "$FAKE/svc/web"; return 1; }'
        self.assertIn("Сервер будет пробовать запустить её раз в минуту", self.publish("r2", 1, STUBS=busy))
        self.assertEqual(self.journal(), "phase=start")
        self.run_sh(RECOVER, 1, STUBS=busy)
        self.assertEqual(self.journal(), "phase=start")
        self.run_sh(RECOVER)
        self.works_on("r1")
        self.assertEqual(self.journal(), "")

    def test_old_version_was_being_stopped(self):
        """Публикацию убили, пока Docker останавливал прежнюю версию: до конца остановки служба числится работающей, и одного запуска мало."""
        self.publish("r1")
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_install", 'real "$@"; kill -KILL $$'))
        self.write("fake/dying", "3")
        self.write("fake/foreign", f"cid-web\tshop_web\t{self.app}\n")
        self.write("fake/calls", "")
        # Дальше проверяют базы: застав их остановку, служба решила бы, что они не открыли свои файлы.
        out = self.run_sh(RECOVER, STUBS="CUT=1; start_app() { echo 'версию вернули'; }")
        self.assertRegex(out, "(?s)ещё останавливалось после обрыва.*версию вернули")
        self.assertEqual(len([call for call in self.read("fake/calls").splitlines() if " up -d " in call]), 2)
        self.works_on("r1")

    def test_new_version_is_refused_while_another_service_stops(self):
        """Никого не убивали: docker compose отказал из-за одной службы, а другую Docker в это время ещё останавливал."""
        self.publish("r1")
        self.write("fake/dying", "3")
        self.write("fake/foreign", f"cid-web\tshop_web\t{self.app}\n")
        refuse = 'if [[ $* == *" up "* && ! -e $T/refused ]]; then : >"$T/refused"; return 1; fi; command timeout "$@"'
        out = self.publish("r2", 1, STUBS=self.stub("timeout", refuse))
        self.assertRegex(out, "(?s)ещё останавливалось после обрыва.*вернули предыдущую")
        self.works_on("r1")
        self.assertEqual(self.journal(), "")

    def test_restart_killed_in_the_middle(self):
        """Обработчика остановил сам перезапуск, и вышел он с кодом 0: служба возврата не должна счесть его разовым."""
        self.with_bot()
        self.run_sh(RESTART, -signal.SIGKILL, STUBS=self.stub("parts_up", 'cp "$T/stopped" "$FAKE/svc/worker"; kill -KILL $$'))
        self.assertEqual(self.marks(), ("phase=start", False, True))
        self.run_sh(RECOVER, STUBS="CUT=1")
        self.bot_works()

    def test_refused_restart(self):
        """Перезапуск не удался, а бот уже остановлен. Данные из копии восстановить можно, и следующий перезапуск бота поднимет."""
        self.with_bot()
        self.run_sh(RESTART, 1, STUBS=REFUSED)
        self.assertEqual(self.marks(), ("", False, True))
        self.run_sh(RESTART)
        self.bot_works()

    def test_restart_after_a_refused_recovery(self):
        """Публикацию убили, служба возврата прежнюю версию не запустила, а перезапуск — да."""
        self.with_bot()
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_up", "kill -KILL $$"))
        self.run_sh(RECOVER, 1, STUBS=REFUSED)
        self.assertEqual(self.marks(), ("phase=publish", False, True))
        self.run_sh(RESTART)
        self.bot_works()

    def test_refused_start_after_a_restore(self):
        """Данные заменили, а запустить службы не вышло: остановленный для этого бот работу не закончил."""
        self.with_bot()
        start = RECOVER.replace("[[ ! -e $UNFINISHED_DIR/shop ]] || settle", "APP_NAME=shop SHARED=$APP_DIR/shared; volumes_alive; volumes_run alive")
        self.run_sh(start, 1, STUBS=REFUSED)
        self.assertEqual(self.marks(), ("", False, True))
        self.run_sh(start)
        self.bot_works()

    def test_long_refusal(self):
        """docker compose ждал базу, пока не вышло всё время: второй раз столько же не ждём."""
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.write("fake/calls", "")
        self.run_sh(RESTART, 1, STUBS=self.stub("timeout", 'if [[ $* == *" up "* ]]; then echo up >>"$T/ups"; return 124; fi; command timeout "$@"'))
        self.assertEqual(self.read("ups"), "up\n")

    def test_restart_settings_are_newer_than_the_kept_ones(self):
        """Прежняя версия после обрыва не поднялась со старым ключом, а с новым её перезапустили: служба не должна вернуть старый."""
        self.publish("r1")
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_wait", "kill -KILL $$"))
        self.run_sh(RECOVER, 1, STUBS="parts_up() { return 1; }")
        self.assertEqual(self.journal(), "phase=publish")
        self.write("apps/shop/shared/port", "3100")
        self.write("apps/shop/shared/panel.env", "TOKEN=novyi-klyuch\n")
        self.run_sh(RESTART)
        self.assertEqual(self.journal(), "")
        self.run_sh(RECOVER)
        self.works_on("r1")
        self.assertEqual(json.loads(self.read("apps/shop/compose.yml"))["services"]["web"]["environment"]["TOKEN"], "novyi-klyuch")

    def test_worker_stopped_by_a_failed_publication(self):
        """Обработчик по просьбе Docker вышел с кодом 0, а запустить прежнюю версию сразу не удалось: закончившим работу он от этого не стал."""
        self.with_bot()
        self.publish("r2", 1, STUBS=REFUSED)
        self.assertEqual(self.marks(), ("phase=start", False, True))
        self.run_sh(RECOVER)
        self.bot_works()

    def test_removed_after_a_cut_publication(self):
        """Приложение убрали, а журнал публикации остался: снова запускать его нечего."""
        self.publish("r1")
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_wait", "kill -KILL $$"))
        self.remove()
        self.run_sh(RECOVER)
        self.assertEqual((self.journal(), os.listdir(os.path.join(self.t, "fake/svc"))), ("", []))
        self.assertFalse(os.path.exists(os.path.join(self.app, "compose.yml")))

    def test_killed_before_the_change_began(self):
        """Прежняя версия работает, журнала ещё нет — и отметки о смене версии быть не должно: снять её некому."""
        self.publish("r1")
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("publish_begin", "kill -KILL $$"))
        self.works_on("r1")
        self.assertEqual((self.journal(), os.path.exists(os.path.join(self.app, "shared/switching"))), ("", False))

    def test_killed_before_the_new_version_became_current(self):
        """Она уже работала, но current ещё от прежней: том, который она завела, убираем, иначе следующая публикация сочла бы его чужим."""
        self.publish("r1")
        document = copy.deepcopy(COMPOSE)
        document["services"]["web"]["volumes"].append("files:/files")
        document["volumes"]["files"] = {}
        self.compose(document)
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("release_works", "kill -KILL $$"))
        self.run_sh(RECOVER)
        self.works_on("r1")
        self.assertEqual(self.volumes(), ["shop_dir-data", "shop_pg"])
        self.publish("r3")
        self.works_on("r3")
        self.assertEqual(self.volumes(), ["shop_dir-data", "shop_files", "shop_pg"])
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/volumes.new")))

    def test_bot_that_failed_to_become_a_site(self):
        """Есть ли сайт у прежней версии, решает она сама: у бота ждать ответа сайта незачем."""
        bot, worker = {"build": ".", "command": "python bot.py"}, {"build": {"context": ".", "args": {"FOR": "worker"}}, "command": "python worker.py"}
        self.compose({"services": {"bot": bot, "worker": worker}})
        self.publish("r1")
        self.assertIsNone(json.loads(self.read("apps/shop/shared/parts.json"))["site"])
        self.compose({"services": {"bot": {**bot, "ports": ["8000:8080"]}, "worker": worker}})
        self.write("fake/bad", "bot :r2.")
        self.write("apps/shop/shared/port", "3100")
        self.assertIn("вернули предыдущую (r1)", self.publish("r2", 1, STUBS="curl() { printf 000; }"))

    def test_killed_after_the_base_was_converted(self):
        """Прежний образ базы не открывает файлы, которые перевёл новый: служба возвращает и версию, и копию, снятую до него."""
        self.publish("r1")
        self.new_base()
        kill = self.stub("parts_wait", "kill -KILL $$")
        self.publish("r2", -signal.SIGKILL, STUBS=self.copies(self.copied()) + "\n" + kill)
        journal = "/var/lib/airlok/unfinished/shop"
        tried = """parts_proven() { WHY='база не открыла эти файлы'; return 1; }; parts_data_back() { [[ ! -e $UNFINISHED_DIR/shop ]] && [[ $(cat "$BASES") == *rest* ]] && echo "вернули $1"; return $BACK; }; notify() { echo "сообщение: $1"; }"""
        with open(journal, encoding="utf-8") as f:
            cut = f.read()
        out = self.run_sh(RECOVER, 1, STUBS=tried, BACK="1")
        self.assertIn("вернули before-deploy/1\n", out, "журнал публикации на время восстановления снят")
        self.assertRegex(out, "сообщение: .*sudo airlokctl backup restore shop before-deploy/1")
        self.assertFalse(os.path.exists(journal), "раз в минуту данные не восстанавливаем")
        self.assertTrue(os.path.exists(os.path.join(self.app, "shared/keep-copy")))
        with open(journal, "w", encoding="utf-8") as f:
            f.write(cut)
        out = self.run_sh(RECOVER, STUBS=tried, BACK="0")
        self.assertIn("вернули before-deploy/1\n", out)
        self.assertRegex(out, "сообщение: .*Записи, сделанные позже, не сохранились")
        self.assertFalse(os.path.exists(journal))
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/keep-copy")))
        self.works_on("r1")

    def test_killed_and_the_old_base_stops_the_start(self):
        """Сайт ждёт здоровую базу, а она упала на переведённых файлах: docker compose отказывает, и данные надо вернуть всё равно."""
        self.publish("r1")
        self.new_base()
        self.publish("r2", -signal.SIGKILL, STUBS=self.copies(self.copied()) + "\n" + self.stub("parts_wait", "kill -KILL $$"))
        copy_mark = os.path.join(self.app, "shared/keep-copy")
        back = 'parts_data_back() { echo "вернули $1"; return $BACK; }; notify() { :; }; parts_proven() { echo "запускали с $1"; return $PROVEN; }\n' + REFUSED
        for proven in ("2", "0"):
            out = self.run_sh(RECOVER, 1, STUBS=back, PROVEN=proven, BACK="0")
            self.assertRegex(out, r"запускали с \d{10}\n")
            self.assertNotIn("вернули", out)
            self.assertEqual((self.journal(), os.path.exists(copy_mark)), ("phase=publish", True), "отвечать могла и база новой версии")
        shutil.copy("/var/lib/airlok/unfinished/shop", os.path.join(self.t, "cut"))
        self.assertIn("вернули before-deploy/1\n", self.run_sh(RECOVER, 1, STUBS=back, PROVEN="1", BACK="1"))
        self.assertEqual((self.journal(), os.path.exists(copy_mark)), ("phase=start", True), "помешать могло место на диске: запускаем и дальше")
        shutil.copy(os.path.join(self.t, "cut"), "/var/lib/airlok/unfinished/shop")
        out = self.run_sh(RECOVER, STUBS=back, PROVEN="1", BACK="0")
        self.assertIn("ещё сутки: sudo airlokctl backup undo shop", out)
        self.assertEqual((self.journal(), os.path.exists(copy_mark)), ("", False))

    def test_which_base_is_really_broken(self):
        """Служба возврата судит по настоящим контейнерам. Остановленную нами базу и базу без места на диске копией не заменяет."""
        self.publish("r1")
        was = self.images()["db"]
        image = json.loads(self.read("apps/shop/compose.yml"))["services"]["db"]["image"]
        self.new_base()
        self.publish("r2", -signal.SIGKILL, STUBS=self.copies(self.copied()) + "\n" + self.stub("parts_wait", "kill -KILL $$"))
        self.assertNotEqual(self.images()["db"], was)
        broken = {"Status": "restarting", "Running": False, "Restarting": True, "ExitCode": 1, "StartedAt": "2099-01-01T00:00:00Z"}
        stopped = {**broken, "Status": "exited", "Restarting": False, "ExitCode": 0}
        refused = 'parts_up() { mkdir -p "$WORK"; : >"$WORK/up.log"; cp "$T/db" "$FAKE/svc/db"; return 1; }; sleep() { SECONDS=$((SECONDS + 20)); }; notify() { :; }\n'
        back = refused + 'parts_data_back() { echo "вернули $1"; }\n' + self.stub("compose", 'if [[ $1 == logs ]]; then echo "$LOGS"; else real "$@"; fi')
        for state, logs, returned in ((stopped, "", False), (broken, "could not write lock file: No space left on device", False), (broken, "incompatible with server", True)):
            with self.subTest(state=state["Status"], logs=logs):
                self.write("db", json.dumps({**json.loads(self.read("fake/svc/db")), "RestartCount": 6, "State": state, "Config": {"Image": image, "Labels": {"com.docker.compose.service": "db"}}}))
                out = self.run_sh(RECOVER, 0 if returned else 1, STUBS=back, LOGS=logs)
                self.assertEqual("вернули before-deploy/1" in out, returned, out)
                self.assertEqual(self.journal(), "" if returned else "phase=publish")

    def copies(self, backup, data="exit 1"):
        """Рецепты с поддельными копией и восстановлением: их проверяет tests.test_volumes."""
        folder = os.path.join(self.t, "recipes")
        os.makedirs(folder, exist_ok=True)
        for name in os.listdir(RECIPES):
            if not os.path.lexists(os.path.join(folder, name)) and name not in ("app-backup.sh", "app-data.sh"):
                os.symlink(os.path.abspath(os.path.join(RECIPES, name)), os.path.join(folder, name))
        for name, body in (("app-backup.sh", backup), ("app-data.sh", data)):
            self.write(f"recipes/{name}", f'#!/bin/bash\necho "{name} $*" >>"$T/copies"\n{body}\n')
            os.chmod(os.path.join(folder, name), 0o755)
        return f"RECIPES_DIR={folder}"

    def test_base_after_the_pause(self):
        """Копия поставила базу на паузу, и Docker назвал её нездоровой до следующей проверки: ждать её сайту незачем. Настоящий сбой — другое дело."""
        document = copy.deepcopy(COMPOSE)
        document["services"]["db"]["healthcheck"] = {"test": "true", "interval": "5m"}
        document["services"]["web"]["depends_on"] = {"db": {"condition": "service_healthy"}}
        self.compose(document)
        self.publish("r1")
        self.write("fake/rested", "0")
        self.publish("r2")
        self.works_on("r2")
        self.assertIn('"service_healthy"', self.read("apps/shop/compose.yml"), "на диске всё как у автора")
        self.write("fake/rested", "4")
        self.assertIn("container shop_db is unhealthy", self.publish("r3", 1))

    def copied(self, volume="pg"):
        """Поддельная копия перед публикацией: before-deploy/1, 2 и так далее, с описью одного тома."""
        about = volumes.about(os.path.join(self.app, "shared"), "shop", os.path.join(self.t, "fake/volumes"),
                              {"volumes": [{"dir": f"shop_{volume}/_data", "part": "db"}], "missed": []}, "db", "1", False)
        with open(os.path.join(self.t, "copy.tar.gz"), "wb") as f:
            f.write(gzip.compress(volumes.head(about) + bytes(1024)))
        return """n=$(($(cat "$T/n" 2>/dev/null || echo 0) + 1)); echo $n >"$T/n"; dir=$T/apps/shop/shared/backups/before-deploy; mkdir -p "$dir"
cp "$T/copy.tar.gz" "$dir/$n.db.tar.gz"; printf 'stamp before-deploy/%s\\ndb /x\\n' $n >"$AIRLOK_COPY_OUT\""""

    def test_data_stay_when_only_the_site_is_silent(self):
        """Прежняя база работает, а сайт встаёт долго: записанное во время публикации терять не за что."""
        self.publish("r1")
        self.new_base()
        self.write("fake/bad", "web r2\n")
        silent = "parts_proven() { return 0; }; parts_answers() { BACK_TROUBLE='после возврата не отвечает'; return 1; }"
        out = self.publish("r2", 1, STUBS=self.copies(self.copied()) + "\n" + silent)
        self.assertIn("а предыдущая (r1) после возврата не отвечает. Её база работает, данные на месте", out)
        self.assertNotIn("backup restore", out, "данные целы, а совет вернуть копию стёр бы новые записи")
        self.assertNotIn("restore-local", self.read("copies"))
        self.write("fake/bad", "web r3\n")
        out = self.publish("r3", 1, STUBS=self.copies(self.copied()) + "\nparts_proven() { WHY='базы не запустились'; return 2; }")
        self.assertIn("(r1) после возврата работает не вся: базы не запустились. Файлы базы новая версия могла перевести", out)
        self.assertNotIn("restore-local", self.read("copies"), "ещё запускается — не значит, что не открыла")

    def test_new_base_after_a_cut_publication(self):
        """Базу перевела оборванная публикация. Следующая неудачная возвращает копию, снятую до неё, а не свою: в своей файлы уже новые."""
        self.publish("r1")
        self.new_base()
        self.publish("r2", -9, STUBS=self.copies(self.copied()) + "\nparts_wait() { kill -9 $$; }")
        self.write("fake/bad", "web r3\n")
        fell = "parts_proven() { WHY='база не открыла эти файлы'; return 1; }"
        out = self.publish("r3", 1, STUBS=self.copies(self.copied(), "exit 0") + "\n" + fell)
        self.assertIn("у базы db новый образ: был postgres:16, теперь postgres:99", out)
        self.assertIn("app-data.sh restore-local shop before-deploy/1\n", self.read("copies"))
        self.assertNotIn("before-deploy/2\n", self.read("copies"))
        self.works_on("r1")

    def test_restart_after_a_cut_publication_with_a_new_base(self):
        """Прежний образ не открыл бы файлы, которые успел перевести новый: отказ ничего не портит, а перезапуск оставил бы приложение без базы."""
        self.publish("r1")
        self.new_base()
        self.publish("r2", -9, STUBS=self.copies(self.copied()) + "\nparts_wait() { kill -9 $$; }")
        self.write("apps/shop/shared/port", "3100")
        before = self.read("apps/shop/compose.yml")
        self.assertIn("Опубликуйте приложение снова", self.run_sh(RESTART, 1))
        self.assertEqual(self.read("apps/shop/compose.yml"), before)
        self.assertIn("postgres@", self.read("apps/shop/shared/parts.json"))
        self.publish("r3", STUBS=self.copies(self.copied()))
        self.works_on("r3")
        self.run_sh(RESTART)

    def new_base(self):
        document = copy.deepcopy(COMPOSE)
        document["services"]["db"]["image"] = "postgres:99"
        self.compose(document)

    def test_copy_before_new_version(self):
        self.publish("r1", STUBS=self.copies("exit 1"))
        self.assertFalse(os.path.exists(os.path.join(self.t, "copies")), "у первой публикации копировать нечего")
        failed = self.copies('echo "  Ошибка: на диске нет места" >&2; exit 1')
        self.assertIn("копия данных перед публикацией не снялась: на диске нет места", self.publish("r2", STUBS=failed))
        self.works_on("r2")
        self.new_base()
        self.assertIn("Публикация остановлена, работает прежняя версия", self.publish("r3", 1, STUBS=failed))
        self.assertIn("не удалась (она оборвалась), а у базы (db) новый образ", self.publish("r3", 1, STUBS=self.copies("kill -9 $$")))
        partial = self.copied("dir-data") + '; echo "  в копию не вошло: pg (9 ГБ) — на сервере не хватило места"'
        self.assertIn("в ней нет томов базы: pg. Не вошло: pg (9 ГБ) — на сервере не хватило места), а у базы", self.publish("r3", 1, STUBS=self.copies(partial)))
        self.works_on("r2")
        self.publish("r4", STUBS=self.copies(self.copied()))
        self.works_on("r4")
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/keep-copy")))

    def test_data_comes_back_with_the_version(self):
        self.publish("r1")
        self.new_base()
        self.write("fake/bad", "web r2\n")
        # Сайт прежней версии отвечает сразу, а база на новых файлах падает чуть позже.
        answers = "parts_proven() { WHY='база не открыла эти файлы'; return 1; }"
        out = self.publish("r2", 1, STUBS=self.copies(self.copied(), 'touch "$T/restored"') + "\n" + answers)
        self.assertIn("вернули и прежнюю версию (r1), и данные из копии", out)
        self.assertIn("снятой 25.12.2026 в 23:29.", self.run_sh('source "$T/deploy.sh"; echo "снятой $(parts_copied_at before-deploy/20261225-232911)."'))
        self.assertIn("app-data.sh restore-local shop before-deploy/1\n", self.read("copies"))
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/keep-copy")), "данные прежние, и следующая попытка снимет копию заново")
        self.works_on("r1")
        os.unlink(os.path.join(self.t, "restored"))
        self.write("fake/bad", "web r3\n")
        cut = 'mkdir -p /var/lib/airlok/unfinished; echo kind=volumes >/var/lib/airlok/unfinished/shop; exit 1'
        out = self.publish("r3", 1, STUBS=self.copies(self.copied(), cut) + "\n" + answers)
        with open("/var/lib/airlok/unfinished/shop", encoding="utf-8") as f:
            self.assertEqual(f.read(), "kind=volumes\n", "восстановление оборвалось — его доделает служба, и запись о нём не наша")
        os.unlink("/var/lib/airlok/unfinished/shop")
        self.assertIn("работает не вся: база не открыла эти файлы", out)
        self.assertIn("Данные до публикации — в копии: sudo airlokctl backup restore shop before-deploy/2", out)
        self.assertEqual(self.read("apps/shop/shared/keep-copy"), "before-deploy/2\n", "данные вернуть не вышло, и эту копию не вытеснят следующие попытки")

    def test_data_comes_back_though_the_old_version_did_not_start(self):
        """Прежняя база упала на новых файлах, и docker compose отказал сразу. Отметка об обрыве не дала бы вернуть данные."""
        self.publish("r1")
        self.new_base()
        stubs = self.copies(self.copied(), '[[ -e $T/apps/shop/shared/switching ]] && exit 1; touch "$T/restored"')
        broken = "parts_up() { : >\"$WORK/up.log\"; return 1; }; parts_proven() { WHY='база не открыла эти файлы'; return 1; }; parts_answers() { return 0; }"
        self.assertIn("и данные из копии", self.publish("r2", 1, STUBS=stubs + "\n" + broken))
        self.assertTrue(os.path.exists(os.path.join(self.t, "restored")))

    def test_data_did_not_come_back(self):
        """Ни запуск, ни возврат данных не удались: помешать могло место на диске. Копию не забываем, а запускать пробуем и дальше."""
        self.publish("r1")
        self.new_base()
        broken = REFUSED + "; parts_proven() { WHY='база не открыла эти файлы'; return 1; }"
        self.assertIn("backup restore shop before-deploy/1", self.publish("r2", 1, STUBS=self.copies(self.copied()) + "\n" + broken))
        self.assertEqual((self.journal(), os.path.exists(os.path.join(self.app, "shared/keep-copy"))), ("phase=start", True))

    def test_rollback(self):
        self.publish("r1")
        for service in ("web", "worker"):
            with self.subTest(service):
                self.write("fake/bad", f"{service} :r2.")
                out = self.publish("r2", 1)
                self.assertIn(f"служба {service}: остановилась с кодом 1", out)
                self.assertIn("вернули предыдущую (r1)", out)
                self.assertIn("итог: rolled_back", out)
                self.works_on("r1")

    def test_first_failure_leaves_nothing(self):
        self.write("fake/bad", "worker :r1.")
        self.assertNotIn("вернули", self.publish("r1", 1))
        self.nothing_left()
        self.write("fake/bad", "")
        self.publish("r2")
        self.works_on("r2")

    def test_new_service_fails(self):
        self.publish("r1")
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "cache": {"image": "redis:8", "volumes": ["cache:/data"]}}, "volumes": {"pg": {}, "cache": {}}})
        self.write("fake/bad", "cache redis@")
        self.assertIn("служба cache", self.publish("r2", 1))
        self.works_on("r1")
        self.assertEqual(self.volumes(), ["shop_dir-data", "shop_pg"], "том неудачной версии убран, тома рабочей на месте")
        self.assertFalse(os.path.exists(os.path.join(self.t, "fake/svc/cache")))

    def test_failure_before_the_switch(self):
        self.publish("r1")
        ups = len([name for name in os.listdir(os.path.join(self.t, "fake")) if name.startswith("up.")])
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "cache": {"image": "redis:net"}}})
        self.write("fake/missing", "redis:net")
        self.assertIn("образ redis:net не скачался", self.publish("r2", 1))
        self.compose(COMPOSE)
        self.write("src/Dockerfile", "FROM python:3.12\n# broken\n")
        self.assertIn("служба web: сборка по Dockerfile не удалась", self.publish("r3", 1))
        self.write("src/Dockerfile", "# syntax=evil/x\nFROM python:3.12\n")
        self.works_on("r1")
        self.assertEqual(len([name for name in os.listdir(os.path.join(self.t, "fake")) if name.startswith("up.")]), ups, "до смены версии приложение не трогали")

    def test_registry_is_down(self):
        self.publish("r1")
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "proxy": {"image": "nginx:latest"}}})
        self.publish("r2")
        self.write("fake/missing", "nginx:latest postgres:16")
        self.assertIn("обновить не удалось, берём прежний", self.publish("r3"))
        self.works_on("r3")

    def test_new_image_under_the_same_name(self):
        """Docker забывает образ, как только его имя получил другой: откату и перезапуску нужна точная версия."""
        self.publish("r1")
        first = self.images()["db"]
        self.write("fake/registry", "2")
        self.write("fake/bad", "web :r2.")
        self.publish("r2", 1)
        self.works_on("r1")
        self.assertEqual(self.images()["db"], first)
        self.write("fake/bad", "")
        for number in "34":
            self.write("fake/registry", number)
            self.publish("r" + number)
        self.assertEqual(self.images()["db"], first, "образ базы меняется только вместе с именем в compose")

    def test_new_images_push_the_old_ones_out(self):
        document = {**COMPOSE, "services": {**COMPOSE["services"], "proxy": {"image": "nginx:latest"}}}
        self.compose(document)
        self.publish("r1")
        first = self.images()["proxy"]
        for number in "234":
            self.write("fake/registry", number)
            self.publish("r" + number)
        self.assertNotEqual(self.images()["proxy"], first)
        kept = [name for name in os.listdir(os.path.join(self.t, "fake/images")) if name.startswith("nginx")]
        self.assertEqual(len(kept), 3, "имя и две версии: рабочая и та, к которой можно откатиться")
        self.assertNotIn(first, kept)

    def test_image_of_the_owner_keeps_its_name(self):
        self.write("fake/images/postgres:16", "sha256:svoi")
        self.publish("r1")
        self.publish("r2")
        self.assertEqual(self.read("fake/images/postgres:16"), "sha256:svoi")
        self.assertRegex(self.images()["db"], "^postgres@sha256:")
        self.assertFalse(os.path.exists(os.path.join(self.t, "fake/images/airlok-shop:_own")))
        self.assertNotIn("postgres:16\n", self.read("apps/shop/shared/pulled"))

    def test_containers_of_the_owner(self):
        """Человек поднял свой проект под именем приложения: Docker Compose счёл бы его службы лишними и удалил."""
        self.publish("r1")
        self.write("fake/owner", "id1\tshop-mydb-1\t/home/me/shop\n")
        self.assertIn("shop-mydb-1 (из /home/me/shop)", self.publish("r2", 1, STUBS=self.stub("parts_volumes", 'real "$@"; cp "$FAKE/owner" "$FAKE/foreign"')))
        self.works_on("r1")
        self.write("apps/shop/shared/port", "3100")
        self.assertIn("запущенный не Airlok", self.run_sh(RESTART, 1))
        self.assertIn("--remove-orphans", self.read("fake/calls"))
        self.write("fake/calls", "")
        self.write("fake/foreign", "")
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_install", 'real "$@"; cp "$FAKE/owner" "$FAKE/foreign"') + "; parts_wait() { kill -KILL $$; }")
        self.assertRegex(self.read("fake/calls"), " up -d")
        self.assertNotIn("--remove-orphans", self.read("fake/calls"))

    def test_folders_of_dependencies(self):
        """Папка из образа у каждого выпуска своя, старые убираем; похожие по имени тома автора и человека — нет."""
        web = {**COMPOSE["services"]["web"], "volumes": ["/app/node_modules", "deps-data:/store"]}
        document = {**COMPOSE, "services": {**COMPOSE["services"], "web": web}, "volumes": {"pg": {}, "deps-data": {}}}
        self.compose(document)
        self.publish("r1")
        os.makedirs(os.path.join(self.t, "fake/volumes/shop_deps-store"))
        self.compose(COMPOSE)
        self.publish("r2")
        self.publish("r3")
        self.assertEqual(self.volumes(), ["shop_deps-store", "shop_dir-data", "shop_pg", "shop_vol-deps-data"])

    def test_labels_of_an_image(self):
        """Метки образа переходят на контейнер, и чужой образ назвался бы службой соседа."""
        self.publish("r1")
        created = [line for line in self.read("fake/calls").splitlines() if line.startswith("create ")]
        self.assertTrue(created)
        self.assertFalse([line for line in created if "--label com.docker.compose.project=airlok-probe" not in line])

    def test_remove(self):
        with open(os.path.join(RECIPES, "app-remove.sh"), encoding="utf-8") as f:
            self.write("remove.sh", f.read().replace('$(dirname "$0")', os.path.abspath(RECIPES)).removesuffix('main "$@"\n'))
        script = 'source "$T/remove.sh"; APPS_ROOT=$T/apps NAME=shop APP_NAME=shop APP_DIR=$T/apps/shop WITH_DATA=1; stop_containers'
        self.publish("r1")
        self.write("fake/images/airlok-shop-api:r1.web", "sha256:sosed")
        os.makedirs(os.path.join(self.t, "apps/blog/shared"))
        shared = self.images()["db"]
        self.write("apps/blog/shared/parts.json", json.dumps({"services": {"db": {"image": shared}}}))
        self.run_sh(script)
        self.assertEqual(self.volumes(), [])
        self.assertEqual(sorted(os.listdir(os.path.join(self.t, "fake/images"))), ["airlok-shop-api:r1.web", shared], "образы соседей остаются")
        # Первую публикацию оборвали: о своих томах она успела записать только в volumes.new.
        for name in ("compose.yml", "current", "shared/parts.json"):
            os.remove(os.path.join(self.app, name))
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_volumes", 'real "$@"; kill -KILL $$'))
        self.assertEqual(self.volumes(), ["shop_dir-data", "shop_pg"])
        self.run_sh(script)
        self.assertEqual(self.volumes(), [])

    def remove(self, *args):
        with open(os.path.join(RECIPES, "app-remove.sh"), encoding="utf-8") as f:
            self.write("remove.sh", f.read().replace('$(dirname "$0")', os.path.abspath(RECIPES)).removesuffix('main "$@"\n'))
        return self.run_sh(f'source "$T/remove.sh"; APPS_ROOT=$T/apps NAME=shop APP_NAME=shop APP_DIR=$T/apps/shop WITH_DATA=0; app_rm() {{ rm -rf "${{1:?}}"; }}; stop_containers; remove_files')

    def test_data_of_a_publication_that_was_cut(self):
        """Службы первой публикации уже работали и могли накопить данные, хотя сама она до конца не дошла."""
        self.publish("r1", -signal.SIGKILL, STUBS="parts_wait() { kill -KILL $$; }")
        self.run_sh(RECOVER)
        self.write("fake/volumes/shop_pg/base", "заказы")
        self.publish("r2")
        self.assertEqual(self.read("fake/volumes/shop_pg/base"), "заказы")
        self.run_sh("rm -rf $T/apps/shop $T/fake/volumes/* $T/fake/svc/*; mkdir -p $T/apps/shop/shared")
        self.publish("r1", -signal.SIGKILL, STUBS="parts_wait() { kill -KILL $$; }")
        self.run_sh(RECOVER)
        self.write("fake/volumes/shop_pg/base", "заказы")
        self.remove()
        self.assertEqual(self.read("fake/volumes/shop_pg/base"), "заказы", "обещали оставить данные")
        self.write("fake/bad", "web :r2.")
        self.publish("r2", 1)
        self.write("fake/bad", "")
        self.publish("r3")
        self.assertEqual(self.read("fake/volumes/shop_pg/base"), "заказы")

    def test_volume_docker_did_not_remove(self):
        """Том, который не вышло удалить, остаётся своим: иначе следующая публикация назвала бы его чужим."""
        self.write("fake/bad", "web :r1.")
        self.publish("r1", 1, STUBS='docker() { [[ "$1 $2" != "volume rm" ]] || return 1; command docker "$@"; }')
        self.assertEqual(self.volumes(), ["shop_dir-data", "shop_pg"])
        self.publish("r2")
        self.works_on("r2")

    def test_disk_is_full(self):
        self.publish("r1")
        out = self.publish("r2", 1, STUBS=self.stub("put", '[[ $2 != */apps/shop/compose.yml ]] && real "$@"'))
        self.assertIn("проверьте, есть ли место на диске сервера", out)
        self.assertIn("вернули предыдущую (r1)", out)
        self.assertEqual(self.read("apps/shop/shared/parts.json"), self.read("apps/shop/shared/parts.prev.json"))
        self.works_on("r1")
        self.assertIn("не удалось запомнить работающую версию", self.publish("r2", 1, STUBS="put() { return 1; }"))
        self.works_on("r1")

    def test_same_commit_built_again(self):
        """Вторая сборка того же коммита не трогает ни образ, ни папку, на которых приложение работает."""
        self.publish("r1")
        folder = os.stat(os.path.join(self.app, "releases/r1")).st_ino
        again = {"STUBS": 'date() { [[ ${1:-} == +%s ]] && echo 7 || command date "$@"; }'}
        self.write("apps/shop/releases/r1.built", "другие переменные")
        self.write("src/Dockerfile", "FROM python:3.12\n# broken\n")
        self.publish("r1", 1, **again)
        self.assertEqual(sorted(self.releases()), ["r1"], "от неудачной сборки папки не осталось")
        self.write("src/Dockerfile", "FROM python:3.12\nEXPOSE 8080\nCMD python app.py\n")
        self.write("fake/bad", "web :r1_7.")
        self.assertIn("вернули прежние настройки запуска", self.publish("r1", 1, **again))
        self.works_on("r1")
        self.assertEqual(os.stat(os.path.join(self.app, "releases/r1")).st_ino, folder)
        self.write("fake/bad", "")
        self.assertIn("релиз r1 уже собран", self.publish("r1"))
        self.works_on("r1_7")

    def releases(self):
        return [name for name in os.listdir(os.path.join(self.app, "releases")) if os.path.isdir(os.path.join(self.app, "releases", name))]

    def test_failures_do_not_push_out_what_works(self):
        self.publish("r1")
        for number in "2345":
            self.write("fake/bad", f"web :r{number}.")
            self.publish("r" + number, 1)
        self.assertEqual(sorted(self.releases()), ["r1", "r5"], "из неудачных хватит последней: её готовую сборку возьмёт повторная публикация")
        self.assertEqual({name.partition(":")[2] for name in os.listdir(os.path.join(self.t, "fake/images")) if name.startswith("airlok-shop:")}, {"r1.web", "r5.web"})
        self.write("src/Dockerfile", "FROM python:3.12\n# broken\n")
        for number in "6789":
            self.publish("r" + number, 1)
        logs = {name.partition(".")[0] for name in os.listdir(os.path.join(self.app, "releases")) if name.endswith(".build.log")}
        self.assertEqual(logs, {"r1", "r5", "r7", "r8", "r9"})
        self.works_on("r1")

    def test_services_that_run_once(self):
        """Начальные данные вставляем с новой версией, а не при каждом перезапуске и откате."""
        seed = {"build": ".", "command": "python seed.py"}
        web = {**COMPOSE["services"]["web"], "depends_on": {"seed": {"condition": "service_completed_successfully"}}}
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "web": web, "seed": seed}})
        self.write("fake/finish", "seed")
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.run_sh(RESTART)
        os.remove(os.path.join(self.t, "fake/svc/seed"))
        self.run_sh(RESTART)
        self.assertEqual(self.read("fake/runs"), "seed\n", "в том числе после docker container prune")
        self.write("fake/bad", "web :r2.")
        self.assertIn("вернули предыдущую (r1)", self.publish("r2", 1))
        self.assertEqual(self.read("fake/runs"), "seed\nseed\n", "второй раз — с r2, а откат её не запускал")
        self.assertFalse(os.path.exists(os.path.join(self.t, "fake/svc/seed")), "контейнер неудачной версии убран")
        self.run_sh(RESTART)
        self.assertEqual(self.read("fake/runs"), "seed\nseed\n")
        # Публикацию оборвали, когда контейнер разовой службы был создан, но ещё ждал базу.
        self.publish("r3", -signal.SIGKILL, STUBS=self.stub("parts_install", """real "$@"; echo '{"Config": {"Labels": {"com.docker.compose.service": "seed"}}, "State": {"Status": "created"}}' >"$FAKE/svc/seed"; kill -KILL $$"""))
        self.run_sh(RESTART)
        self.run_sh(RESTART)
        self.works_on("r1")
        self.assertEqual(self.read("fake/runs"), "seed\nseed\n")

    def test_volume_follows_the_service(self):
        """Готовый образ пишет в том от своего пользователя, собранный из кода — от пользователя приложения."""
        def service(**how):
            return {"services": {"web": {**how, "ports": ["80:80"], "volumes": ["x:/data"]}}, "volumes": {"x": {}}}
        file = os.path.join(self.t, "fake/volumes/shop_x/base")
        self.write("src/airlok.yml", "version: 1\napp: {stack: compose}\n")
        self.compose(service(image="python:3.12"))
        self.publish("r1")
        self.write("fake/volumes/shop_x/base", "заказы")
        os.chown(os.path.dirname(file), 999, 999)
        os.chown(file, 999, 999)
        self.compose(service(build="."))
        self.write("fake/bad", "web :r2.")
        self.publish("r2", 1, UID_APP="1234")
        self.assertEqual(os.stat(file).st_uid, 999, "вернули прежнюю версию — вернули и файлы")
        self.publish("r2", -signal.SIGKILL, UID_APP="1234", STUBS="parts_up() { kill -KILL $$; }")
        self.assertEqual(os.stat(file).st_uid, 1234)
        self.write("apps/shop/shared/port", "3100")
        self.run_sh(RESTART)
        self.assertEqual(os.stat(file).st_uid, 999, "публикацию оборвали, а перезапуск вернул прежнюю версию")
        self.write("fake/bad", "")
        self.publish("r2", UID_APP="1234")
        self.assertEqual((os.stat(file).st_uid, self.read("fake/volumes/shop_x/base")), (1234, "заказы"))
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/owners.new")))

    def test_rollback_without_the_database(self):
        """Сайт прежней версии отвечает, а её база — нет: «вернули» было бы неправдой."""
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "db": {"image": "redis:7"}}})
        self.publish("r1")
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "db": {"image": "redis:8"}}})
        self.write("fake/bad", "web :r2.\ndb redis@")
        out = self.publish("r2", 1, STUBS="PARTS_BACK_WAIT=0")
        self.assertIn("у базы db новый образ: был redis:7, теперь redis:8", out)
        self.assertRegex(out, r"а предыдущая \(r1\) после возврата работает не вся: служба db: ")
        self.assertIn("итог: failed", out)
        self.assertNotIn("вернули", out)

    def test_way_of_an_app_that_was_removed(self):
        """Данные остались, первая публикация после этого не удалась: приложение всё равно на своей прежней базе."""
        script = ('source "$T/deploy.sh"; APPS_ROOT=$T/apps APP_DIR=$T/apps/shop APP_NAME=shop APP_STACK=docker UPLOADS_ENABLED=0 DATA_ENABLED=0\n'
                  'AIRLOK_BUILT_AS=$(built_as); layout >/dev/null; echo "services: {}" >"$APP_DIR/compose.yml"; built_as')
        self.assertEqual(self.run_sh(script), "")
        self.write("apps/shop/shared/db.env", "X=1\n")
        os.remove(os.path.join(self.app, "compose.yml"))
        self.assertEqual(self.run_sh(script), "", "пароль базы записали, а сама она не появилась")
        os.remove(os.path.join(self.app, "compose.yml"))
        os.mkdir(os.path.join(self.t, "fake/volumes/shop_pgdata"))
        self.assertEqual(self.run_sh(script), "docker\n")
        self.run_sh("rm -rf $T/apps/shop; mkdir -p $T/apps/shop/shared")
        self.assertEqual(self.run_sh(script, AIRLOK_MOVED="1"), "docker\n", "данные ещё едут")
        self.assertEqual(self.run_sh(script), "", "а если не поедут, способ можно сменить")

    def test_image_of_the_owner_when_stopped(self):
        self.write("fake/images/postgres:16", "sha256:svoi")
        self.publish("r1", 143, STUBS=self.stub("docker_pull", 'real "$@"; kill -TERM $$; /bin/sleep 1'))
        self.assertEqual(self.read("fake/images/postgres:16"), "sha256:svoi")

    def test_image_of_a_neighbour_in_the_middle(self):
        """Сосед публикуется прямо сейчас: образ скачал, а службы ещё не записал."""
        self.publish("r1")
        shared = self.images()["db"]
        os.makedirs(os.path.join(self.t, "apps/blog/shared"))
        self.write("apps/blog/shared/pulled", shared + "\n")
        for busy, left in (("blog", True), ("none", False)):
            self.run_sh('source "$T/deploy.sh"; APPS_ROOT=$T/apps APP_NAME=shop APP_DIR=$T/apps/shop; app_busy() { [[ $1 == "$BUSY" ]]; }; '
                        'cp "$APP_DIR/shared/pulled" "$T/list"; drop_pulled all; cp "$T/list" "$APP_DIR/shared/pulled"', BUSY=busy)
            self.assertEqual(os.path.exists(os.path.join(self.t, "fake/images", shared)), left)

    def test_nothing_forgotten_after_removal(self):
        web = {**COMPOSE["services"]["web"], "volumes": ["/app/node_modules", "./data:/data"]}
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "web": web}})
        self.publish("r1")
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "web": web, "cache": {"image": "redis:8", "volumes": ["cache:/data"]}}, "volumes": {"pg": {}, "cache": {}}})
        self.publish("r2", -signal.SIGKILL, STUBS="parts_save() { kill -KILL $$; }")
        self.remove()
        self.assertEqual(self.volumes(), ["shop_cache", "shop_dir-data", "shop_pg"], "папки зависимостей — не данные")
        self.publish("r2")
        self.works_on("r2")

    def test_database_without_version_stays(self):
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "db": {**COMPOSE["services"]["db"], "image": "postgres"}}})
        self.publish("r1")
        first = self.images()["db"]
        self.write("fake/registry", "2")
        self.publish("r2")
        self.assertEqual(self.images()["db"], first)
        os.remove(os.path.join(self.t, "fake/images", first))
        self.write("fake/missing", first)
        self.assertIn("не скачался прежний образ базы", self.publish("r3", 1))
        self.works_on("r2")

    def test_same_image_of_the_owner(self):
        """Владелец раньше сам скачал ту же версию: вместе с точной версией Docker убрал бы и его имя."""
        self.publish("r0")
        pulled = self.read("fake/images/" + self.images()["db"])
        self.run_sh("rm -rf $T/apps/shop $T/fake/volumes/* $T/fake/svc/* $T/fake/images/*; mkdir -p $T/apps/shop/shared")
        self.write("fake/images/postgres:16", pulled)
        self.publish("r1")
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "db": {**COMPOSE["services"]["db"], "image": "postgres:17"}}})
        for release in ("r2", "r3"):
            self.publish(release)
        self.assertEqual(self.read("fake/images/postgres:16"), pulled)

    def test_site_that_redirects_to_itself(self):
        curl = 'curl() { [[ $* == *redirect_url* ]] && echo "https://shop.example.ru$TO" || echo 301; }; ' + self.stub("parts_save", 'APP_DOMAIN=shop.example.ru; real "$@"')
        self.assertIn("сама отправляет посетителей на https", self.publish("r1", 1, STUBS=curl, TO="/"))
        self.publish("r1", STUBS=curl, TO="/login")

    def test_first_failure_names_the_way_out(self):
        self.write("fake/bad", "web :r1.")
        self.assertIn("app.stack: docker", self.publish("r1", 1))

    def test_moved_app(self):
        self.assertIn("не compose: docker", self.publish("r1", 1, AIRLOK_MOVED="1"))

    def test_app_that_never_worked(self):
        """Прежний агент опубликовать его не смог: данных нет, и способ можно сменить."""
        self.write("apps/shop/compose.yml", '{"services": {}}')
        self.write("apps/shop/shared/db.env", "X=1\n")
        self.publish("r1", STUBS='compose() { [[ $1 != down ]] || rm -rf "$FAKE/volumes/shop_pgdata"; docker compose -f "$APP_DIR/compose.yml" "$@"; }; mkdir "$FAKE/volumes/shop_pgdata"')
        self.works_on("r1")
        self.assertEqual(self.volumes(), ["shop_dir-data", "shop_pg"], "пустая база неудачной публикации убрана")
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/db.env")))

    def test_foreign_volume(self):
        os.makedirs(os.path.join(self.t, "fake/volumes/shop_pg"))
        self.assertIn("уже есть том Docker shop_pg, который создал не Airlok", self.publish("r1", 1))
        self.assertEqual(self.volumes(), ["shop_pg"], "чужой остался, свой убран")

    def test_missing_variable(self):
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "web": {**COMPOSE["services"]["web"], "environment": ["DATABASE_URL", "TOKEN=${TOKEN:?}"]}}})
        self.assertIn("не заданы обязательные переменные: DATABASE_URL TOKEN", self.publish("r1", 1))
        self.write("panel", "DATABASE_URL=postgres://a:b@h/d\nTOKEN=znachenie-iz-panel\n")
        out = self.publish("r1", AIRLOK_PANEL_ENV=os.path.join(self.t, "panel"))
        self.assertNotIn("znachenie", out)
        self.assertEqual(json.loads(self.read("apps/shop/compose.yml"))["services"]["web"]["environment"]["TOKEN"], "znachenie-iz-panel")

    def test_strict_mode_keeps_what_services_say(self):
        """Строки служб лежат в журнале публикации на сервере, и следующая неудача не должна показать их дашборду."""
        self.write("fake/bad", "worker :r1.")
        out = self.publish("r1", 1, STUBS="strict_mode() { return 0; }")
        self.assertNotIn("последние слова", out)
        self.assertIn("последние слова", self.read("apps/shop/shared/deploy.log"))
        out = self.publish("r2", 1, STUBS="strict_mode() { return 0; }; " + self.stub("timeout", '[[ $* != *"up -d"* ]] && { command timeout "$@"; return; }; echo нет такой команды; return 1'))
        self.assertIn("нет такой команды", out)
        self.assertNotIn("последние слова", out)

    def test_values_for_logs_follow_the_running_version(self):
        self.write("panel", "TOKEN=pervyi-klyuch-1\n")
        self.publish("r1", AIRLOK_PANEL_ENV=os.path.join(self.t, "panel"))
        self.write("panel", "TOKEN=vtoroi-klyuch-2\n")
        self.write("fake/bad", "web :r2.")
        self.publish("r2", 1, AIRLOK_PANEL_ENV=os.path.join(self.t, "panel"))
        self.assertIn("pervyi", self.read("apps/shop/shared/parts.env"), "после отката работает прежний ключ")
        self.assertIn("vtoroi", self.read("apps/shop/shared/parts.next.env"))
        self.write("fake/bad", "")
        self.publish("r3", AIRLOK_PANEL_ENV=os.path.join(self.t, "panel"))
        self.assertNotIn("pervyi", self.read("apps/shop/shared/parts.env"))
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/parts.next.env")))

    def test_link_out_of_the_project(self):
        self.write("src/airlok.yml", "version: 1\napp: {stack: compose}\n")
        os.symlink("/etc", os.path.join(self.t, "src/conf"))
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "proxy": {"image": "nginx:1.30", "volumes": ["./conf:/etc/nginx/conf.d:ro"]}}})
        self.assertRegex(self.publish("r1", 1), "ссыл")
        self.nothing_left()

    def test_term(self):
        self.publish("r1")
        self.assertIn("публикация прервана до смены версии", self.publish("r2", 143, STUBS="parts_build() { kill -TERM $$; /bin/sleep 1; }"))
        self.works_on("r1")
        self.assertFalse(os.path.exists(os.path.join(self.app, "releases/r2")))
        self.assertIn("доводим её до конца", self.publish("r3", AIRLOK_DETACHED="1", STUBS=self.stub("parts_wait", 'kill -TERM $$; real "$@"')))
        self.works_on("r3")

    def test_cut_during_the_switch(self):
        """KILL в любом месте смены версии: следующая неудачная публикация всё равно возвращает рабочую."""
        self.publish("r1")
        for place in ("parts_save", "parts_install", "parts_up", "parts_wait"):
            with self.subTest(place):
                self.publish("r2", -signal.SIGKILL, STUBS=self.stub(place, 'real "$@"; kill -KILL $$'))
                self.write("fake/bad", "web :r3.")
                self.assertIn("вернули предыдущую (r1)", self.publish("r3", 1))
                self.works_on("r1")
                self.assertEqual(self.volumes(), ["shop_dir-data", "shop_pg"])

    def test_restart(self):
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.write("apps/shop/shared/panel.env", "TOKEN=novoe-znachenie\n")
        self.run_sh(RESTART)
        self.works_on("r1")
        self.assertIn("novoe-znachenie", self.read("apps/shop/compose.yml"))
        self.assertIn("novoe-znachenie", self.read("apps/shop/shared/parts.env"), "новый секрет вырезается из логов")
        self.publish("r2", -signal.SIGKILL, STUBS="parts_up() { kill -KILL $$; }")
        self.run_sh(RESTART)
        self.works_on("r1")

    def one(self, service, code=0, **env):
        return self.run_sh(ONE, code, SERVICE=service, **env)

    def test_restart_of_one_service_is_killed(self):
        """Служба по просьбе Docker вышла с кодом 0 и ждёт замены, а заменить её уже некому: это делает служба возврата."""
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py"}}})
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.one("worker", -signal.SIGKILL, STUBS="parts_up() { kill -KILL $$; }")
        self.assertEqual(self.journal(), "phase=start")
        state = json.loads(self.read("fake/svc/worker"))
        state["State"].update(Status="exited", Running=False)
        self.write("fake/svc/worker", json.dumps(state))
        self.run_sh(RECOVER)
        self.assertTrue(json.loads(self.read("fake/svc/worker"))["State"]["Running"])
        self.assertEqual((self.journal(), os.path.exists(os.path.join(self.app, "shared/held"))), ("", False))

    def test_restart_of_one_service_is_refused(self):
        """Службу остановили, а новый контейнер не создался. Закончившей работу она от этого не стала, и другая служба отметку об этом не снимает."""
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py"}}})
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        state = json.loads(self.read("fake/svc/worker"))
        state["State"].update(Status="exited", Running=False)
        self.write("stopped", json.dumps(state))
        self.one("worker", 1, STUBS='parts_up() { : >"$WORK/up.log"; cp "$T/stopped" "$FAKE/svc/worker"; return 1; }')
        self.one("web")
        self.run_sh(RESTART)
        self.assertTrue(json.loads(self.read("fake/svc/worker"))["State"]["Running"])

    def test_seed_ended_before_a_refused_restart(self):
        """Начальные данные вставились уже после публикации. Перезапуск одной службы не удался, а следующий перезапуск вставил бы их ещё раз."""
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py"}, "job": {"build": ".", "command": "python job.py", "restart": "no"}}})
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        job = json.loads(self.read("fake/svc/job"))
        job["State"].update(Status="exited", Running=False)
        self.write("fake/svc/job", json.dumps(job))
        self.one("worker", 1, STUBS='parts_up() { : >"$WORK/up.log"; return 1; }')
        self.run_sh(RESTART)
        self.assertEqual(json.loads(self.read("apps/shop/shared/parts.json"))["done"], ["job"])
        self.assertFalse(json.loads(self.read("fake/svc/job"))["State"]["Running"])

    def test_restart_of_one_service(self):
        services = {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py", "restart": "on-failure"}}
        self.compose({**COMPOSE, "services": services})
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.write("apps/shop/shared/panel.env", "TOKEN=novoe-znachenie\n")
        self.write("fake/calls", "")
        before = self.read("apps/shop/compose.yml")
        self.one("worker")
        ups = [line for line in self.read("fake/calls").splitlines() if " up " in line]
        self.assertEqual(len(ups), 1)
        self.assertRegex(ups[0], r" up -d --pull never --force-recreate --no-deps worker --remove-orphans$")
        self.assertRegex(self.read("fake/calls"), r"(?m)^ps -aq .*service=worker$", "незапустившиеся контейнеры других служб не убираем")
        self.assertEqual(self.read("apps/shop/compose.yml"), before, "переменные и настройки прежние")
        self.works_on("r1")

    def change(self, service, **state):
        file = f"fake/svc/{service}"
        found = json.loads(self.read(file))
        found["State"].update(state)
        self.write(file, json.dumps(found))

    def test_restart_of_a_service_that_finished_itself(self):
        """Обычный перезапуск её не поднимает, а здесь попросили именно о ней: дальше она снова обязана работать."""
        services = {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py", "restart": "on-failure"}}
        self.compose({**COMPOSE, "services": services})
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.change("worker", Status="exited", Running=False, ExitCode=0)
        self.run_sh(RESTART)
        done = lambda: json.loads(self.read("apps/shop/shared/parts.json"))["done"]
        self.assertIn("worker", done())
        self.one("worker")
        self.assertNotIn("worker", done())
        self.assertTrue(json.loads(self.read("fake/svc/worker"))["State"]["Running"])

    def test_restart_of_one_service_keeps_others_expected(self):
        """Приложение остановили руками и подняли один сайт: о worker это ничего не говорит."""
        services = {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py", "restart": "on-failure"}}
        self.compose({**COMPOSE, "services": services})
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        for name in ("web", "worker"):
            self.change(name, Status="exited", Running=False, ExitCode=0)
        self.one("web")
        self.assertEqual(json.loads(self.read("apps/shop/shared/parts.json"))["done"], [])

    def test_nginx_learns_the_new_address(self):
        """Главная страница отвечает и со старым адресом, поэтому ждать, пока сайт замолчит, нельзя."""
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.write("fake/nginx", "shop_web")
        moved = 'parts_running() { printf "db\\nweb\\nworker\\n"; }; part_address() { if [[ -e $T/moved ]]; then echo 172.18.0.3; else : >"$T/moved"; echo 172.18.0.2; fi; }'
        self.write("fake/calls", "")
        out = self.one("db", STUBS=moved)
        self.assertIn("адрес службы db сменился: nginx в службе web перечитал настройки", out)
        self.assertNotIn("в службе worker", out)
        self.assertNotIn("exec shop_db", self.read("fake/calls"))
        self.write("fake/calls", "")
        self.one("db", STUBS=moved)
        self.assertNotIn("exec ", self.read("fake/calls"), "адрес прежний")
        os.remove(os.path.join(self.t, "moved"))
        self.write("fake/nginx.error", '[emerg] host not found in upstream "mail"')
        self.assertIn('nginx в службе web не перечитал настройки: [emerg] host not found in upstream "mail"', self.one("db", STUBS=moved))
        os.remove(os.path.join(self.t, "moved"))
        self.one("db", STUBS=moved + "; parts_running() { return 1; }")

    def test_restart_of_one_service_is_refused(self):
        services = {**COMPOSE["services"], "seed": {"build": ".", "command": "python seed.py", "restart": "no"}}
        self.compose({**COMPOSE, "services": services})
        self.write("fake/finish", "seed")
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        runs = self.read("fake/runs")
        self.assertIn("служба seed разовая", self.one("seed", 1))
        for name in ("nothing", "we", "."):
            self.assertIn("нет службы", self.one(name, 1))
        for file in ("switching", "moved-out"):
            self.write(f"apps/shop/shared/{file}", "")
            self.assertIn("ещё не вернулось в работу", self.one("web", 1))
            os.remove(os.path.join(self.app, "shared", file))
        journal = "/var/lib/airlok/unfinished/shop"
        for text in ("phase=start", "phase=publish\nprev=r1", "phase=paused\ncontainers=x\nnext=publish\nprev=r1", "kind=volumes\nphase=unpacking"):
            os.makedirs(os.path.dirname(journal), exist_ok=True)
            with open(journal, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            self.assertIn("ещё не вернулось в работу", self.one("web", 1), text)
            os.unlink(journal)
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_wait", "kill -KILL $$"))
        self.write("fake/calls", "")
        self.assertIn("Перезапустите его целиком", self.one("web", 1))
        self.assertNotIn(" up ", self.read("fake/calls"))
        self.assertEqual(self.read("fake/runs"), runs + "seed\n", "разовую запускала только публикация")

    def test_restart_of_one_service_did_not_help(self):
        services = {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py", "restart": "on-failure"},
                    "mail": {"build": ".", "command": "python mail.py", "restart": "always"}}
        self.compose({**COMPOSE, "services": services})
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.write("fake/bad", "worker :r1.\n")
        self.assertIn("Ошибка: служба worker: остановилась с кодом 1 и перезапускается по кругу\n", self.one("worker", 1))
        self.one("mail")
        self.assertIn("Docker не создал контейнер службы mail заново: No such image", self.one("mail", 1, STUBS='parts_compose_up() { echo "No such image" >"$WORK/up.log"; return 1; }'))
        self.change("mail", Status="exited", Running=False, ExitCode=3)
        self.assertIn("заново: No such image", self.one("mail", 1, STUBS='parts_compose_up() { echo "No such image" >"$WORK/up.log"; return 1; }'), "прежний контейнер лежал и до того")
        self.assertIn("что стало со службой mail, узнать не удалось", self.one("mail", 1, STUBS="part_trouble() { return 1; }"))
        self.assertIn("не успела запуститься", self.one("mail", 1, STUBS='part_trouble() { printf "mail\\tnew\\tтолько что запустилась\\n"; }'))

    def test_site_after_the_restart_of_another_service(self):
        """Прокси запомнил прежний адрес службы и отвечает 502: перезапускаем и его. Если сайт не отвечал и до того, служба ни при чём."""
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        lost = 'curl() { [[ -e $T/lost ]] && echo 502 || echo 200; }; parts_compose_up() { [[ ${*: -2:1} == "$KEEPS" ]] && rm -f "$T/lost" || : >"$T/lost"; }'
        out = self.one("db", STUBS=lost, KEEPS="web")
        self.assertIn("сайт после этого не отвечает (код 502): перезапускаем и службу web", out)
        self.assertNotIn("перезапускаем и", self.one("db", STUBS=lost, KEEPS="db"))
        self.assertIn("перезапуск службы web не помог. Перезапустите приложение целиком", self.one("db", 1, STUBS=lost, KEEPS=""))
        self.assertNotIn("перезапускаем и", self.one("db", STUBS=lost, KEEPS=""))
        self.assertIn("служба web запустилась, но сайт не отвечает (код 502)", self.one("web", 1, STUBS=lost, KEEPS=""))

    def test_site_that_answered_at_the_very_end(self):
        """Сайт открылся на последней проверке: перезапуск удался."""
        self.publish("r1")
        self.write("apps/shop/shared/port", "3100")
        self.one("web", STUBS='sleep() { SECONDS=$((SECONDS + 2)); }; site_answers() { LAST_HEALTH_CODE=000; ((SECONDS - since >= PARTS_WAIT)); }')

    def test_app_built_another_way_stays(self):
        os.makedirs(os.path.join(self.app, "shared/data"))
        self.write("apps/shop/shared/data/base.db", "")
        self.assertIn("не compose: docker", self.publish("r1", 1))
        self.write("apps/shop/shared/built_as", "files\n")
        self.assertIn("не compose: python", self.publish("r1", 1, STUBS='printf "flask\\n" >"$T/src/requirements.txt"; printf "from flask import Flask\\napp = Flask(__name__)\\n" >"$T/src/main.py"; rm "$T/src/Dockerfile"'))
        os.remove(os.path.join(self.app, "shared/data/base.db"))
        self.write("src/Dockerfile", "FROM python:3.12\nEXPOSE 8080\nCMD python app.py\n")
        self.publish("r1")
        self.works_on("r1")

    def test_app_that_came_to_life_later(self):
        """Публикация не удалась, а приложение потом поднялось и работает: в его базе уже могут быть данные."""
        self.write("apps/shop/shared/db.env", "X=1\n")
        self.write("apps/shop/compose.yml", "services:\n  app:\n    image: airlok-shop:r1\n")
        os.mkdir(os.path.join(self.t, "fake/volumes/shop_pgdata"))
        script = ('source "$T/deploy.sh"; APPS_ROOT=$T/apps APP_DIR=$T/apps/shop APP_NAME=shop; docker() { case $1 in ps) echo id1 ;; inspect) echo "42 $STATE 172.18.0.2 " ;; *) command docker "$@" ;; esac; }\n'
                  'python3() { printf "%s" "${PORTS:-}"; }; curl() { case "$*" in *172.18.0.2:9100/) echo 404 ;; *) echo 000 ;; esac; }; ago() { date -u -d "$1" +%FT%TZ; }\n'
                  'for STATE in "true false 0 $(ago "1 hour ago") $(ago "10 sec ago")" "true false 9 $(ago "1 hour ago") $(ago "1 hour ago")" "true false 9 $(ago "1 hour ago") $(ago "10 sec ago")" '
                  '"true false 0 $(ago "1 min ago") $(ago "1 min ago")" "false true 9 $(ago "1 hour ago") $(ago "1 hour ago")" "false false 0 $(ago "1 hour ago") $(ago "1 hour ago")"; do echo "[$(built_as)]"; done')
        self.assertEqual(self.run_sh(script).split(), ["[docker]", "[docker]", "[]", "[]", "[]", "[]"])
        for ports, want, why in (("8080 local\n", "[docker]", "бот с портом только для себя"), ("8080 any\n", "[]", "сайт отвечает ошибкой"),
                                 ("8080 any\n9100 any\n", "[docker]", "бот с метриками"), ("", "[docker]", "бот, от которого ждали сайта")):
            self.assertEqual(self.run_sh(script, PORTS=ports).split()[0], want, why)
        os.rmdir(os.path.join(self.t, "fake/volumes/shop_pgdata"))
        self.assertEqual(self.run_sh(script).split()[0], "[]", "данных нет — и терять нечего")

    def test_release_the_containers_work_on(self):
        """Публикацию оборвали после смены версии: службы работают на r2, а current — ещё r1. Новые выпуски не должны удалить r2 из-под них."""
        self.publish("r1")
        self.publish("r2", -signal.SIGKILL, STUBS="parts_wait() { kill -KILL $$; }")
        self.write("src/Dockerfile", "FROM python:3.12\n# broken\n")
        for number in "34":
            self.publish("r" + number, 1)
        self.assertEqual(sorted(self.releases()), ["r1", "r2"])
        self.assertIn("airlok-shop:r2.web", os.listdir(os.path.join(self.t, "fake/images")))

    def test_several_builds_of_a_commit(self):
        """От каждого коммита хватит последней сборки, иначе частые смены переменных вытеснили бы версии для отката."""
        again = 'date() { [[ ${1:-} == +%s ]] && echo "$NOW" || command date "$@"; }'
        self.publish("r1")
        self.publish("r2")
        for number in "3456":
            self.write("apps/shop/releases/r2.built", "другие переменные")
            for name in self.releases():
                self.write(f"apps/shop/releases/{name}.built", "другие переменные")
            self.publish("r2", STUBS=again, NOW=number)
        self.assertIn("r1", self.releases())
        self.assertLessEqual(len(self.releases()), 3, "r1, рабочая сборка r2 и та, к которой можно откатиться")

    def test_back_to_a_version_with_its_images(self):
        """Прошлую версию возвращают из дашборда: ей нужен образ, с которым она работала, а не новый под тем же именем."""
        self.compose({**COMPOSE, "services": {**COMPOSE["services"], "proxy": {"image": "nginx:latest"}}})
        self.publish("r1")
        proxy, db = self.images()["proxy"], self.images()["db"]
        self.write("fake/registry", "2")
        self.publish("r2")
        self.assertNotEqual(self.images()["proxy"], proxy)
        self.assertIn("берём образ, с которым эта версия работала", self.publish("r1"))
        self.works_on("r1")
        self.assertEqual(self.images()["proxy"], proxy)
        self.assertEqual(self.images()["db"], db, "образ базы не менялся: его имя в compose прежнее")
        self.write("fake/registry", "3")
        self.write("fake/bad", "web :r3.")
        self.publish("r2")
        self.publish("r3", 1)
        self.publish("r1")
        self.assertEqual(self.images()["proxy"], proxy, "и после неудачной попытки исправить новую")

    def test_another_folder_of_the_project(self):
        self.publish("r1")
        self.publish("r1")
        self.assertEqual(len(self.read("fake/builds").splitlines()), 1)
        self.publish("r1", AIRLOK_ROOT_DIR="apps/web")
        self.assertEqual(len(self.read("fake/builds").splitlines()), 2, "тот же коммит, но другая папка")

    def test_restart_with_variables_of_airlok_yml(self):
        self.write("src/airlok.yml", "version: 1\nenv: [API_KEY]\n")
        self.assertIn("не заданы обязательные переменные: API_KEY", self.publish("r1", 1))
        self.write("panel", "API_KEY=klyuch-klyuch\n")
        self.publish("r1", AIRLOK_PANEL_ENV=os.path.join(self.t, "panel"))
        self.write("apps/shop/shared/port", "3100")
        self.run_sh(RESTART)
        self.works_on("r1")
        self.write("apps/shop/shared/panel.env", "")
        self.assertIn("не заданы обязательные переменные: API_KEY", self.run_sh(RESTART, 1))

    def test_owners_of_single_files(self):
        """В томе бывают файлы разных пользователей. Новая версия не заработала — у каждого снова прежний хозяин."""
        def service(**how):
            return {"services": {"web": {**how, "ports": ["80:80"], "volumes": ["x:/data"]}}, "volumes": {"x": {}}}
        folder = os.path.join(self.t, "fake/volumes/shop_x")
        owners = lambda: {name: os.lstat(os.path.join(folder, name)).st_uid for name in ("", "in", "in/a", "link")}
        self.write("src/airlok.yml", "version: 1\napp: {stack: compose}\n")
        self.compose(service(image="python:3.12"))
        self.publish("r1")
        os.mkdir(os.path.join(folder, "in"))
        self.write("fake/volumes/shop_x/in/a", "x")
        self.write("outside", "x")
        os.symlink(os.path.join(self.t, "outside"), os.path.join(folder, "link"))
        for name, uid in (("", 999), ("in", 33), ("in/a", 0), ("link", 33)):
            os.lchown(os.path.join(folder, name), uid, uid)
        was = owners()
        self.compose(service(build="."))
        self.write("fake/bad", "web :r2.")
        self.publish("r2", 1, UID_APP="1234", STUBS=self.stub("parts_wait", 'echo новый >"$FAKE/volumes/shop_x/in/b"; real "$@"'))
        self.assertEqual(owners(), was)
        self.assertEqual(os.stat(os.path.join(folder, "in/b")).st_uid, 999, "файл неудачной версии — хозяину тома")
        self.assertEqual(os.stat(os.path.join(self.t, "outside")).st_uid, 0)
        self.assertEqual(os.listdir(os.path.join(self.app, "shared/owners")), ["shop_x=image"])
        os.chown(os.path.join(folder, "in/b"), 33, 33)
        self.publish("r2", 1, UID_APP="1234")
        self.assertEqual(os.stat(os.path.join(folder, "in/b")).st_uid, 33, "прежняя версия успела завести файл между двумя неудачами")
        self.publish("r3", -signal.SIGKILL, UID_APP="1234", STUBS='parts() { [[ $1 != get || $3 != alive ]] || :; python3 "$RECIPES_DIR/parts.py" "$@"; }; chown() { command chown "$@"; kill -KILL $$; }')
        self.write("fake/bad", "web :r4.")
        self.publish("r4", 1, UID_APP="1234")
        self.assertEqual(owners(), was, "оборвали посреди смены владельца, но прежние записаны")
        self.write("fake/bad", "")
        self.publish("r5", UID_APP="1234")
        self.assertEqual(set(owners().values()), {1234})
        self.assertEqual(os.listdir(os.path.join(self.app, "shared/owners")), ["shop_x=app"])

    def test_who_was_done_before_the_cut(self):
        """Смену версии оборвали: службы остановила она сама, а не они закончили своё. После возврата обработчик обязан работать."""
        services = {**COMPOSE["services"], "worker": {"build": ".", "command": "python worker.py", "restart": "on-failure"}}
        self.compose({**COMPOSE, "services": services})
        self.publish("r1")
        stop = ('python3 - <<"E"\nimport json, os\np = os.environ["FAKE"] + "/svc/worker"\ns = json.load(open(p))\ns["State"].update(Status="exited", Running=False, ExitCode=0)\njson.dump(s, open(p, "w"))\nE\n')
        self.publish("r2", -signal.SIGKILL, STUBS=self.stub("parts_owners", stop + "kill -KILL $$"))
        self.assertFalse(json.loads(self.read("fake/svc/worker"))["State"]["Running"])
        self.write("fake/bad", "web :r3.")
        self.assertIn("вернули предыдущую (r1)", self.publish("r3", 1))
        self.assertTrue(json.loads(self.read("fake/svc/worker"))["State"]["Running"])
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/switching")))

    def test_after_a_reboot(self):
        """Обработчик с restart: on-failure при выключении сервера вышел без ошибки, и сам Docker его не поднимет."""
        script = ('source "$T/deploy.sh"; APPS_ROOT=$T/apps APP_NAME=shop APP_DIR=$T/apps/shop; stat() { echo "$BOOT"; }; systemctl() { [[ $STOPPING != 1 ]]; }\n'
                  'docker() { if [[ $1 == ps ]]; then printf "%s\\n" $RUNS; else echo "$*"; fi; }; parts_revive')
        self.assertEqual(self.run_sh(script, BOOT="1", RUNS="web worker", STOPPING="0"), "")
        self.assertEqual(self.run_sh(script, BOOT="1", RUNS="web", STOPPING="1"), "", "сервер выключается")
        self.assertEqual(self.read("apps/shop/shared/running"), "1\nweb\nworker\n")
        out = self.run_sh(script.replace('else echo "$*"', 'else echo "$*" >>"$T/started"'), BOOT="2", RUNS="web", STOPPING="0")
        self.assertEqual((out, self.read("started")), ("", "start shop_worker\n"))
        self.assertEqual(self.run_sh(script, BOOT="2", RUNS="web worker", STOPPING="0"), "")
        self.assertEqual(self.run_sh(script, BOOT="2", RUNS="web", STOPPING="0"), "", "без перезагрузки остановленное не трогаем")

    def test_reboot_in_the_middle_of_the_switch(self):
        """Сервер выключился, когда контейнеры новой версии созданы, а миграции ещё нет: сайт в обход неё не запускаем."""
        self.publish("r1")
        script = ('source "$T/deploy.sh"; APPS_ROOT=$T/apps APP_NAME=shop APP_DIR=$T/apps/shop; stat() { echo "$BOOT"; }; systemctl() { :; }; parts_running() { echo "$RUNS"; }\n'
                  'docker() { [[ $1 != start ]] || echo "$*" >>"$T/started"; }; parts_revive')
        self.run_sh(script, BOOT="1", RUNS="web\nworker")
        for number, (place, started) in enumerate((("parts_save", True), ("parts_install", False)), 2):
            self.publish("r2", -signal.SIGKILL, STUBS=self.stub(place, 'real "$@"; kill -KILL $$'))
            self.run_sh(script, BOOT=str(number), RUNS="web")
            self.assertEqual(os.path.exists(os.path.join(self.t, "started")), started, place)
            if started:
                os.remove(os.path.join(self.t, "started"))
                self.run_sh(script, BOOT=str(number), RUNS="web\nworker")

    def test_site_that_does_not_know_its_address(self):
        web = ('curl() { case "$*" in *redirect_url*) echo "http://127.0.0.1:3100/login" ;; *Host:*) printf "%s" "$NAMED" ;; *-w\ *n*) printf "ok\\n302" ;; *) echo 302 ;; esac; }; ' +
               self.stub("parts_save", 'APP_DOMAIN=shop.example.ru; real "$@"'))
        out = self.publish("r1", STUBS=web, NAMED="DisallowedHost\n400")
        self.assertIn("сайт не принимает адрес https://shop.example.ru", out)
        self.assertNotIn("отправляет посетителей", out, "адрес /login без имени сайта — обычное дело")
        self.assertIn("не принимает адрес", self.publish("r2", STUBS=web, NAMED="Invalid Host header\n200"))
        self.assertNotIn("не принимает адрес", self.publish("r3", STUBS=web, NAMED="ok\n302"))
        # Django без DEBUG отвечает 400 на любой адрес, которого нет в ALLOWED_HOSTS, и на 127.0.0.1 тоже.
        django = web.replace("ok\\n302", "<h1>Bad Request (400)</h1>\\n400").replace("*) echo 302", "*) echo 400")
        self.assertIn("не принимает адрес", self.publish("r4", STUBS=django, NAMED="<h1>Bad Request (400)</h1>\n400"))

    def test_port_the_author_named(self):
        self.publish("r1")
        port = lambda: json.loads(self.read("apps/shop/compose.yml"))["services"]["web"]["ports"]
        silent = 'curl() { case "$*" in *:8080/) echo 000 ;; *) echo 200 ;; esac; }'
        self.write("apps/shop/shared/listen", "8080 9100\n")
        out = self.publish("r2", STUBS=silent)
        self.assertIn("порт 9100", out, "порт в compose назван неверно: рабочий сайт на него не переводим")
        self.assertEqual(port(), ["127.0.0.1:3100:9100"])
        self.assertEqual(self.read("apps/shop/shared/listen"), "8080 9100 sure\n", "минуту названному порту даём только раз")
        self.assertIn("возвращаемся на него", self.publish("r3"), "в прошлый раз сайт не успел, и нашёлся служебный порт")
        self.assertEqual(port(), ["127.0.0.1:3100:8080"])
        self.assertFalse(os.path.exists(os.path.join(self.app, "shared/listen")))
        self.write("apps/shop/shared/listen", "8080 9100 sure\n")
        broken = 'curl() { case "$*" in *redirect_url*) ;; *172.18.0.2:8080/*) echo 200 ;; *) grep -q 3100:8080 "$APP_DIR/compose.yml" && echo 200 || echo 500 ;; esac; }'
        self.assertIn("возвращаемся на него", self.publish("r4", STUBS=broken), "найденный порт отвечает ошибкой, а названный работает")
        self.assertEqual(port(), ["127.0.0.1:3100:8080"])


if __name__ == "__main__":
    unittest.main()
