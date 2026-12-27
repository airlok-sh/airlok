"""Настройки запуска из дашборда: python3 -m unittest discover tests

Путь и порт приходят от дашборда, а подключает их root: проверяем от лица недобросовестного дашборда и такого же проекта.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
sys.path.insert(0, RECIPES)

import runset  # noqa: E402
import strict  # noqa: E402


class CleanTest(unittest.TestCase):
    def test_paths(self):
        for path, want in {"": "", "/app/data": "/app/data", "/app/data/": "/app/data", "/config": "/config", "/usr/src/app/data": "/usr/src/app/data",
                           "/home/node/.n8n": "/home/node/.n8n", "/var/lib/grafana": "/var/lib/grafana", "/var/www/html": "/var/www/html",
                           "/data": "/data", "/data/": "/data", "/data/db": "/data/db", "/database": "/database", "/etcd-data": "/etcd-data"}.items():
            self.assertEqual(runset.clean_path(path), want, path)

    def test_bad_paths(self):
        for path in ("data", "./data", "/app/../etc", "/app/./data", "/app//data", "/", "//", "/app/da ta", "/app/data:ro", "/app/data,x", "/app/$HOME",
                     "/app/данные", "/app/a\nb", "/app/data\n", "/app/a\\b", "/" + "a" * 200, "/app/\0", "-v", None, 5, ["/x"]):
            with self.assertRaises(runset.Bad, msg=repr(path)):
                runset.clean_path(path)

    def test_system_paths(self):
        for path in ("/app", "/etc", "/etc/app", "/proc/1", "/sys", "/dev/shm", "/usr", "/usr/bin", "/usr/local/lib/x", "/var", "/var/run/x", "/run/x",
                     "/tmp/x", "/root/.app", "/home", "/lib64"):
            with self.assertRaisesRegex(runset.Bad, "системная", msg=path):
                runset.clean_path(path)

    def test_empty_fields_are_dropped(self):
        self.assertEqual(runset.clean({"port": 0, "data": "", "service": ""}), {})
        self.assertEqual(runset.clean({"port": 65535, "service": "web-1"}), {"port": 65535, "service": "web-1"})

    def test_bad_values(self):
        for bad in ({"port": -1}, {"port": 65536}, {"port": "80"}, {"port": True}, {"port": 1.5}, {"service": "a b"}, {"service": "-a"}, {"service": "a;b"},
                    {"service": "a\n"}, {"service": "a" * 65}, [], None, "x", 1):
            with self.assertRaises(runset.Bad, msg=repr(bad)):
                runset.clean(bad)

    def test_unknown_field_is_refused(self):
        with self.assertRaisesRegex(runset.Bad, "database.*обновите"):
            runset.clean({"port": 80, "database": True})

    def test_parse(self):
        self.assertEqual(runset.parse('{"port": 80}'), {"port": 80})
        for text in ("", "null", "{", "x" * 5000, json.dumps({"data": "/" + "a" * 5000})):
            with self.assertRaises(runset.Bad, msg=text[:20]):
                runset.parse(text)


class StoreTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.shared = os.path.join(tmp.name, "kuma", "shared")
        os.makedirs(self.shared)
        patcher = mock.patch.object(strict, "APPS_ROOT", tmp.name)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_round_trip(self):
        self.assertEqual(runset.load("kuma"), {})
        runset.save("kuma", {"port": 3001, "data": "/app/data"})
        self.assertEqual(runset.load("kuma"), {"port": 3001, "data": "/app/data"})

    def test_found_port_is_forgotten(self):
        listen = os.path.join(self.shared, "listen")
        with open(listen, "w", encoding="utf-8") as f:
            f.write("3000 9090\n")
        runset.save("kuma", {"port": 3000})
        self.assertFalse(os.path.exists(listen))

    def test_spoiled_file_is_not_empty(self):
        for text in ("", "{", '{"data": "/etc"}', '{"new": 1}'):
            with open(os.path.join(self.shared, "settings.json"), "w", encoding="utf-8") as f:
                f.write(text)
            with self.assertRaisesRegex(runset.Bad, "airlokctl settings kuma", msg=text):
                runset.load("kuma")

    def test_bad_name(self):
        with self.assertRaises(runset.Bad):
            runset.save("../x", {})


class FolderTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.join(tmp.name, "release")
        self.outside = os.path.join(tmp.name, "outside")
        os.makedirs(self.root)
        os.makedirs(self.outside)

    def test_place(self):
        runset.place(self.root, "/var/data")
        runset.place(self.root, "/var/data")
        self.assertTrue(os.path.isdir(os.path.join(self.root, "var", "data")))

    def test_place_does_not_follow_links(self):
        os.symlink(self.outside, os.path.join(self.root, "var"))
        with self.assertRaisesRegex(runset.Bad, "ссылка"):
            runset.place(self.root, "/var/data")
        self.assertEqual(os.listdir(self.outside), [])
        os.symlink(self.outside, os.path.join(self.root, "last"))
        with self.assertRaises(runset.Bad):
            runset.place(self.root, "/last")
        with open(os.path.join(self.root, "file"), "w", encoding="utf-8"):
            pass
        with self.assertRaises(runset.Bad):
            runset.place(self.root, "/file/data")

    def test_code(self):
        self.assertEqual(runset.code_in(self.root), "")
        os.makedirs(os.path.join(self.root, "src"))
        for name in ("db.sqlite3", "photo.jpg", "config.json"):
            with open(os.path.join(self.root, name), "w", encoding="utf-8"):
                pass
        self.assertEqual(runset.code_in(self.root), "")
        with open(os.path.join(self.root, "src", "app.py"), "w", encoding="utf-8"):
            pass
        self.assertEqual(runset.code_in(self.root), "src/app.py")


FOLDER = "/srv/apps/kuma/shared/data"


def volume(name, path):
    return {"Type": "volume", "Name": name, "Source": f"/var/lib/docker/volumes/{name}/_data", "Destination": path}


def bind(path, source=FOLDER):
    return {"Type": "bind", "Source": source, "Destination": path}


class PlanTest(unittest.TestCase):
    def test_volume_becomes_folder(self):
        got = runset.plan(["/app/data"], {"/app/data": {}, "/config": {}}, [volume("v1", "/app/data"), volume("v2", "/config")], "/app", FOLDER)
        self.assertEqual(got, ["from v1 /app/data", "keep v2 /config"])

    def test_switched_off_folder_does_not_come_back(self):
        self.assertEqual(runset.plan([], {"/app/data": {}}, [bind("/app/data")], "/app", FOLDER), ["fresh /app/data"])
        # Compose переносит только то, что образ объявил томом, и трогаем мы только свою папку.
        self.assertEqual(runset.plan([], {}, [bind("/app/data")], "/app", FOLDER), [])
        self.assertEqual(runset.plan([], {"/x": {}}, [bind("/x", "/srv/other")], "/app", FOLDER), [])

    def test_other_path(self):
        self.assertEqual(runset.plan(["/config"], {}, [bind("/app/data")], "/app", FOLDER), ["moved /app/data"])
        got = runset.plan(["/config"], {"/app/data": {}, "/config": {}}, [bind("/app/data"), volume("v2", "/config")], "/app", FOLDER)
        self.assertEqual(got, ["from v2 /config", "moved /app/data", "fresh /app/data"])

    def test_same_folder_again(self):
        self.assertEqual(runset.plan(["/app/data"], {"/app/data": {}}, [bind("/app/data")], "/app", FOLDER), [])

    def test_interrupted_copy_starts_from_the_volume(self):
        got = runset.plan(["/app/data"], {"/app/data": {}}, [bind("/app/data")], "/app", FOLDER, [("v1", "/app/data")])
        self.assertEqual(got, ["from v1 /app/data"])

    def test_path_changed_before_the_copy_was_proven(self):
        got = runset.plan(["/config"], {"/app/data": {}, "/config": {}}, [bind("/app/data")], "/app", FOLDER, [("v1", "/app/data")])
        self.assertEqual(got, ["keep v1 /app/data"])

    def test_volumes_are_always_named(self):
        """Сам Compose не отдаёт новому контейнеру том, если прежнего контейнера нет или путь в VOLUME записан с косой чертой на конце."""
        now = [volume("kuma_data-1", "/app/data"), volume("anonymous", "/config")]
        for declared in ({"/app/data": {}, "/config": {}}, {"/app/data/": {}, "/config/": {}}):
            self.assertEqual(runset.plan([], declared, now, "/app", FOLDER), ["keep kuma_data-1 /app/data", "keep anonymous /config"], declared)
            self.assertEqual(runset.plan(["/app/data"], declared, now, "/app", FOLDER), ["from kuma_data-1 /app/data", "keep anonymous /config"])

    def test_folder_inside_what_is_already_connected(self):
        self.assertEqual(runset.plan(["/data/db"], {"/data": {}}, [volume("v1", "/data")], "/app", FOLDER)[0], "under v1 /data /db")
        self.assertEqual(runset.plan(["/data", "/data/db"], {}, [bind("/data")], "/app", FOLDER), ["under - /data /db"])
        self.assertEqual(runset.plan(["/data", "/data/db"], {"/data/db": {}}, [bind("/data"), volume("v1", "/data/db")], "/app", FOLDER), ["from v1 /data/db"])
        self.assertEqual(runset.plan(["/app/store"], {}, [bind("/app", "/srv/apps/kuma/releases/1")], "/app", FOLDER), [], "код по своему пути")
        self.assertEqual(runset.plan(["/data/db"], {"/data": {}}, [], "/app", FOLDER), [], "первая публикация: закрывать нечего")

    def test_uploads_cover_the_nearest_place(self):
        up = {"uploads": "/data/uploads"}
        self.assertEqual(runset.plan([], {"/data/uploads": {}}, [volume("v1", "/data/uploads"), volume("v2", "/data")], "/app", FOLDER, **up), ["cover v1 /data/uploads /.", "lost v2 /data"])
        self.assertEqual(runset.plan(["/data"], {}, [bind("/data")], "/app", FOLDER, **up), ["cover - /data /uploads"])
        self.assertEqual(runset.plan(["/data"], {}, [bind("/data"), bind("/data/uploads", "/srv/apps/kuma/shared/uploads")], "/app", FOLDER, **up), [], "загрузки уже подключены")
        self.assertEqual(runset.plan(["/data"], {}, [volume("v1", "/data")], "/app", FOLDER), ["from v1 /data"], "загрузок не просили")

    def test_volume_the_new_version_does_not_ask_for(self):
        now = [volume("v1", "/app/data")]
        self.assertEqual(runset.plan([], {}, now, "/app", FOLDER), ["lost v1 /app/data"])
        self.assertEqual(runset.plan(["/app/data"], {}, now, "/app", FOLDER), ["from v1 /app/data"])
        self.assertEqual(runset.plan([], {"/app/data": {}}, now, "/app", FOLDER), ["keep v1 /app/data"])

    def test_volume_from_memory(self):
        old = [volume("v1", "/app/data")]
        self.assertEqual(runset.plan([], {"/app/data": {}}, [], "/app", FOLDER, memory=old), ["keep v1 /app/data"])
        self.assertEqual(runset.plan(["/app/data"], {}, [], "/app", FOLDER, memory=old), ["from v1 /app/data"])
        self.assertEqual(runset.plan([], {}, [], "/app", FOLDER, memory=old), [], "о нём уже предупреждали")
        self.assertEqual(runset.plan(["/app/data"], {}, [bind("/app/data")], "/app", FOLDER, memory=old), [], "главное — подключённое сейчас")

    def test_remember(self):
        old = [{"Type": "volume", "Name": "v1", "Destination": "/app/data"}, {"Type": "volume", "Name": "v2", "Destination": "/config"}]
        got = runset.remember(old, [bind("/app/data"), volume("v3", "/logs")])
        self.assertEqual({m["Destination"]: m["Name"] for m in got}, {"/config": "v2", "/logs": "v3"})

    def test_displaced(self):
        """Имя вытесненного тома больше нигде не записано: его надо сохранить, а о потерянных из виду файлах сказать."""
        old = [volume("v1", "/app/data"), volume("v2", "/config"), volume("v3", "/logs"), volume("v4", "/x")]
        got = runset.displaced(old, [bind("/app/data"), volume("new", "/config"), volume("v3", "/logs")])
        self.assertEqual(got, ["v1 /app/data bind", "v2 /config volume"])

    def test_folder_left_by_the_old_agent(self):
        self.assertEqual(runset.plan([], {"/data": {}}, [bind("/data")], "/app", FOLDER, was_on=False), [])

    def test_code_is_not_hidden(self):
        for path, workdir in (("/srv/app", "/srv/app"), ("/srv/app", "/srv/app/"), ("/srv/app", "/srv/app/src")):
            with self.assertRaisesRegex(runset.Bad, "лежит код", msg=workdir):
                runset.plan([path], {}, [], workdir, FOLDER)
        # Образ сам объявил папку с кодом томом: так устроены Nextcloud и WordPress.
        self.assertEqual(runset.plan(["/var/www/html"], {"/var/www/html": {}}, [], "/var/www/html", FOLDER), [])
        self.assertEqual(runset.plan(["/data"], {}, [], "/data", FOLDER), [])


COMPOSE = """name: kuma
services:
  app:
    image: airlok-kuma:abc
    env_file:
      - path: shared/app.env
    ports: ["127.0.0.1:3000:3001"]
    mem_limit: 512m
"""


class AttachTest(unittest.TestCase):
    def test_volume_is_named(self):
        got = yaml.safe_load(runset.attach(COMPOSE, "v1", "/app/data"))
        (mount,), (key,) = got["services"]["app"]["volumes"], got["volumes"]
        self.assertEqual(mount, f"{key}:/app/data")
        self.assertEqual(got["volumes"][key], {"external": True, "name": "v1"})

    def test_next_to_others(self):
        text = COMPOSE.replace("    ports", "    volumes:\n      - /srv/apps/kuma/shared/uploads:/data/uploads\n    ports") + """  db:
    volumes: ["pgdata:/var/lib/postgresql/data"]
    mem_limit: 256m
volumes:
  pgdata:
"""
        got = yaml.safe_load(runset.attach(text, "v1", "/app/data"))
        self.assertEqual(len(got["services"]["app"]["volumes"]), 2)
        self.assertEqual(got["services"]["db"]["volumes"], ["pgdata:/var/lib/postgresql/data"])
        self.assertEqual(len(got["volumes"]), 2)
        self.assertIsNone(got["volumes"]["pgdata"])

    def test_twice_is_once(self):
        once = runset.attach(COMPOSE, "v1", "/app/data")
        self.assertEqual(runset.attach(once, "v1", "/app/data"), once)

    def test_foreign_file(self):
        with self.assertRaises(runset.Bad):
            runset.attach("services: {}\n", "v1", "/app/data")


class MountsTest(unittest.TestCase):
    def test_own_compose(self):
        text = COMPOSE.replace("    ports", "    volumes:\n      - /srv/apps/kuma/releases/1:/app:ro\n      - /srv/apps/kuma/shared/data:/data\n      - kuma_data-1:/config\n    ports")
        text = runset.attach(text + "volumes:\n  kuma_data-1:\n    external: true\n    name: kuma_data-1\n", "v1", "/app/data")
        got = {m["Destination"]: (m["Type"], m.get("Name") or m["Source"]) for m in runset.mounts_in(text)}
        self.assertEqual(got, {"/app": ("bind", "/srv/apps/kuma/releases/1"), "/data": ("bind", FOLDER), "/config": ("volume", "kuma_data-1"), "/app/data": ("volume", "v1")})
        self.assertEqual(runset.mounts_in(COMPOSE), [])
        self.assertEqual(runset.mounts_in(""), [])


class ReportTest(unittest.TestCase):
    def test_settings_win(self):
        got = runset.report({"port": 3001, "data": "/app/data"}, "docker", port="3001", file_port="8080", file_data="1", paths="/data /app/data",
                            volumes='{"/app/data": {}, "/config": {}}')
        self.assertEqual(got, {"build": "docker", "port": 3001, "data": "/app/data", "settings": {"port": 3001, "data": "/app/data"},
                               "file": {"port": 8080, "data": True}, "volumes": ["/config"]})

    def test_nothing_chosen(self):
        self.assertEqual(runset.report({}, "docker", port="3000", volumes="null"), {"build": "docker", "port": 3000, "settings": {}, "file": {}})
        self.assertEqual(runset.report({}, "files", port="8080", file_data="1", paths="/data")["data"], "/data")

    def test_volume_inside_the_folder_is_not_in_it(self):
        # Docker закрывает папку отдельным томом: файлы оттуда в копии не попадают.
        self.assertEqual(runset.report({}, "docker", file_data="1", paths="/data", volumes='{"/data/db": {}}')["volumes"], ["/data/db"])
        self.assertNotIn("volumes", runset.report({"data": "/data/db"}, "docker", paths="/data/db", volumes='{"/data/db": {}}'))

    def test_volumes(self):
        got = runset.report({}, "docker", volumes='{"/data/": {}, "/data": {}, "/etc/x": {}, "bad": {}, "/a b": {}, "/var/cache/nginx": {}, "/var/log/x": {}}')
        self.assertEqual(got["volumes"], ["/data"])

    def test_volumes_that_cannot_be_the_folder(self):
        volumes = ["/srv", "/home/", "/opt", "/var/www", "/var/lib", "/root/.config", "/config", "/tmp/x", "/run/app", "/var/log", "/var/cache/x", "/a b", "/x/../y"]
        got = runset.report({}, "docker", paths="/opt", volumes=json.dumps(dict.fromkeys(volumes, {})))
        self.assertEqual((got["volumes"], got["stuck"]), (["/config"], ["/home", "/root/.config", "/srv", "/var/lib", "/var/www"]))
        self.assertEqual(runset.failed(got, {"build": "docker"})["stuck"], got["stuck"])
        self.assertEqual(runset.failed(None, {"build": "docker"}, {"/srv": {}})["stuck"], ["/srv"])
        self.assertNotIn("stuck", runset.failed(None, {"build": "docker"}, {"/config": {}}))

    def test_volume_over_the_code_is_not_data(self):
        volumes = '{"/var/www/html": {}, "/srv": {}, "/data": {}, "/config": {}}'
        got = runset.report({}, "docker", volumes=volumes, covers="/var/www/html/")
        self.assertEqual((got["volumes"], got["stuck"]), (["/config", "/data"], ["/srv"]))
        self.assertNotIn("stuck", runset.report({}, "docker", volumes=volumes, covers="/srv"))
        new = json.loads(volumes)
        self.assertEqual(runset.failed(None, {"build": "docker"}, new, (), "/var/www/html")["volumes"], ["/config", "/data"])
        self.assertNotIn("stuck", runset.failed(None, {"build": "docker"}, new, (), "/srv/"))
        self.assertIn("/var/www/html", runset.failed(None, {"build": "docker"}, new)["volumes"])

    def test_folder_is_useless_for_compose(self):
        self.assertNotIn("data", runset.report({"data": "/app/data"}, "compose", port="80"))

    def test_services(self):
        got = runset.report({"service": "web"}, "compose", port="80", service="web", services=json.dumps([{"name": "web", "ports": list(range(1, 20))}, {"name": "db"}]))
        self.assertEqual((got["service"], got["services"][0]["ports"], got["services"][1]), ("web", list(range(1, 11)), {"name": "db", "ports": []}))

    def test_failed(self):
        works = {"build": "docker", "port": 3000, "settings": {}, "file": {}, "volumes": ["/old"]}
        new = {"build": "docker", "port": 1, "data": "/x", "settings": {"data": "/x"}, "file": {"port": 1}, "services": []}
        self.assertEqual(runset.failed(works, new), {"build": "docker", "port": 3000, "settings": {}, "file": {"port": 1}, "volumes": ["/old"], "services": []})
        self.assertEqual(runset.failed(None, new), {"build": "docker", "settings": {}, "file": {"port": 1}, "services": []})

    def test_failed_tells_volumes_of_the_working_version(self):
        """По этому списку дашборд решает, переедут ли данные: папка новой версии ещё не подключена, а прежняя — работает."""
        image = {"/app/data": {}, "/config/": {}}
        works = {"build": "docker", "data": "/app/data", "settings": {"data": "/app/data"}, "file": {}, "volumes": ["/config"]}
        new = {"build": "docker", "data": "/config", "settings": {"data": "/config"}, "file": {}, "volumes": ["/app/data"]}
        got = runset.failed(works, new, image, [bind("/app/data")])
        self.assertEqual((got["data"], got["settings"], got["volumes"]), ("/app/data", {"data": "/app/data"}, ["/config"]))
        # Приложение публиковал агент, который о запуске ещё не рассказывал.
        got = runset.failed(None, new, image)
        self.assertEqual((got.get("data"), got["volumes"]), (None, ["/app/data", "/config"]))
        got = runset.failed(None, new, {"/data": {}, "/config": {}}, [bind("/data")])
        self.assertEqual((got["data"], got["volumes"]), ("/data", ["/config"]))


class CommandTest(unittest.TestCase):
    def run_it(self, *argv, stdin=""):
        return subprocess.run([sys.executable, os.path.join(RECIPES, "runset.py"), *argv], input=stdin, capture_output=True, text=True, check=False)

    def test_clean(self):
        done = self.run_it("clean", stdin='{"port": 3001, "data": "/app/data/"}')
        self.assertEqual((done.returncode, done.stdout), (0, '{"data":"/app/data","port":3001}\n'))
        done = self.run_it("clean", stdin='{"data": "/etc"}')
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertIn("системная", done.stderr)

    def test_report(self):
        done = self.run_it("report", '{"port":80}', "build=files", "port=8080")
        self.assertEqual(json.loads(done.stdout), {"build": "files", "port": 8080, "settings": {"port": 80}, "file": {}})

    def test_report_remembers_when_files_moved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "run.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"build": "docker", "since": "2026-12-27T08:00:00Z"}, f)
            old, new = (json.loads(self.run_it("report", "{}", "build=docker", f"works={path}", *more).stdout)["since"] for more in ([], ["since=2026-12-28T08:00:00Z"]))
        self.assertEqual((old, new), ("2026-12-27T08:00:00Z", "2026-12-28T08:00:00Z"))

    def test_plan(self):
        done = self.run_it("plan", "/x", "null", json.dumps([volume("v", "/x")]), "", FOLDER, "")
        self.assertEqual((done.returncode, done.stdout), (0, "from v /x\n"))

    def test_attach(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "compose.prev.yml")
            with open(path, "w", encoding="utf-8") as f:
                f.write(COMPOSE)
            self.assertEqual(self.run_it("attach", path, "v1", "/app/data").returncode, 0)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), runset.attach(COMPOSE, "v1", "/app/data"))
            self.assertEqual(self.run_it("attach", path, json.dumps([volume("v1", "/app/data"), bind("/data"), volume("v2", "/config")])).returncode, 0)
            with open(path, encoding="utf-8") as f:
                got = {m["Destination"]: m["Name"] for m in runset.mounts_in(f.read())}
            self.assertEqual(got, {"/app/data": "v1", "/config": "v2"})

    def test_remember(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "app.mounts")
            self.assertEqual(self.run_it("remember", path, json.dumps([volume("v1", "/app/data")])).stdout.strip(), "")
            self.assertEqual(self.run_it("names", path, json.dumps([volume("v1", "/app/data"), volume("v2", "/x"), bind("/y")])).stdout.split(), ["v1", "v2"])
            self.assertEqual(self.run_it("remember", path, json.dumps([volume("v2", "/app/data")])).stdout, "v1 /app/data volume\n")
            done = self.run_it("remember", os.path.join(tmp, "нет", "app.mounts"), "[]")
            self.assertEqual(done.returncode, 1)
            self.assertNotIn("Traceback", done.stderr)

    def test_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "run.json")
            self.assertEqual(self.run_it("works", path).stdout, "{}\n")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"settings": {"service": "web"}}, f)
            self.assertEqual(self.run_it("works", path).stdout, '{"service":"web"}\n')

    def test_folder_of_image_is_named(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            known = re.search(r"^run_known\(\) \{.*?^\}", f.read(), re.S | re.M).group()
        script = f"""{known}
note() {{ echo "$1"; }}; docker() {{ echo '{{"/app/data":{{}}}}'; }}; run_report() {{ echo "$RUN"; }}; code_covered() {{ :; }}
RECIPES_DIR=$1 RUN=$2 DATA_ENABLED=0 APP_STACK=docker RUN_IMAGE=x APP_NAME=shop; run_known"""
        for report, said in (({"build": "docker", "volumes": ["/app/data"]}, True), ({"build": "docker", "data": "/app/data"}, False)):
            done = subprocess.run(["bash", "-euc", script, "bash", RECIPES, json.dumps(report)], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual("данные из /app/data в копии не попадают, а записать их туда" in done.stdout, said, done.stdout)


class RunToldTest(unittest.TestCase):
    """app-deploy.sh и lib.sh: рассказ о запуске уходит и с событием, иначе о публикации на самом сервере дашборд не узнал бы."""

    def tell(self, code, *, works=None, run_file=""):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            told = re.search(r"^run_told\(\) \{.*?^\}", f.read(), re.S | re.M).group()
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "shared"))
            with open(os.path.join(tmp, "compose.yml"), "w", encoding="utf-8") as f:
                f.write(COMPOSE)
            if works is not None:
                os.symlink(tmp, os.path.join(tmp, "current"))
                with open(os.path.join(tmp, "shared", "run.json"), "w", encoding="utf-8") as f:
                    json.dump(works, f)
            script = f"""source "$1/lib.sh"; RECIPES_DIR=$1 APP_DIR=$2 APP_STACK=docker COMPOSE_NEW=1 RUN_VOLUMES="" RUN_REPORT=$3 AIRLOK_RUN_FILE=${{4:+$2/$4}}
{told}
DASHBOARD_CONF=/dev/null; report_event() {{ printf "%s\\n" "$1"; }}
run_told {code}; report_deploy shop "" 1 "Заголовок" success 5 "" "$RUN_TOLD"; [[ -z $4 ]] || cat "$2/$4"
"""
            report = json.dumps({"build": "docker", "port": 9, "settings": {"port": 9}, "file": {}})
            done = subprocess.run(["bash", "-c", script, "bash", RECIPES, tmp, report, run_file], capture_output=True, text=True)
        event, *rest = map(json.loads, done.stdout.splitlines())
        return event["deploy"]["run"], rest

    def test_success(self):
        run, _ = self.tell(0, works={"build": "docker", "port": 1, "settings": {}})
        self.assertEqual(run, {"build": "docker", "port": 9, "settings": {"port": 9}, "file": {}})

    def test_failure_keeps_what_works(self):
        run, _ = self.tell(1, works={"build": "docker", "port": 1, "settings": {}})
        self.assertEqual((run["port"], run["settings"]), (1, {}))

    def test_agent_gets_the_same(self):
        run, (told,) = self.tell(1, run_file="run")
        self.assertEqual(run, told)
        self.assertEqual(run["port"], 9, "прежней версии нет — рассказываем о неудачной")


if __name__ == "__main__":
    unittest.main()
