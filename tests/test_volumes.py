"""Копии томов приложения из compose: python3 -m unittest tests.test_volumes

Выбор томов, опись, сверка и распаковка (recipes/volumes.py) — на настоящих папках и настоящем GNU tar. Рецепты (volumes.sh) — с поддельным Docker.
"""
import concurrent.futures
import copy
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

RECIPES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes")
sys.path.insert(0, RECIPES)

import appdata  # noqa: E402
import dockerfile  # noqa: E402
import volumes  # noqa: E402
from tests import test_backup  # noqa: E402

PARTS = {
    "release": "abc123", "site": {"service": "web", "port": 80}, "done": ["migrate"],
    "services": {"web": {"built": True, "source": "", "base": "node:22", "image": "airlok-shop:1.web", "once": False, "store": False},
                 "migrate": {"built": True, "source": "", "base": "node:22", "image": "airlok-shop:1.web", "once": True, "store": False},
                 "cache": {"built": False, "source": "redis:7", "base": "", "image": "redis@sha256:2", "once": False, "store": True},
                 "db": {"built": False, "source": "postgres:16", "base": "", "image": "postgres@sha256:1", "once": False, "store": True}},
    "volumes": ["cache", "files", "gone", "pg"], "stores": ["cache", "pg"], "seeds": {}, "owners": {"files": "app", "pg": "image", "cache": "image"},
    "uses": {"files": ["web"], "pg": ["db"], "cache": ["cache"]},
}
COMPOSE = {"services": {"web": {"environment": {"SECRET_KEY": "ключ", "PORT": "80"}}, "db": {"environment": {"POSTGRES_PASSWORD": "пароль", "POSTGRES_DB": "shop"}}}}
GB = 1 << 30


def container(service, status="running", **more):
    labels = {"com.docker.compose.service": service, "com.docker.compose.project": "shop"}
    state = {"Status": status, "Paused": status == "paused", "Restarting": status == "restarting", **more.pop("state", {})}
    return {"Id": f"id-{service}", "Name": f"/shop-{service}-1", "State": state, "RestartCount": 0, "Config": {"Labels": labels, **more.pop("config", {})}, "Mounts": [], **more}


def tar_of(about, *entries):
    """Архив как у volumes_stream: опись, дальше записи (имя, тип, содержимое или ссылка, владелец, права)."""
    raw = io.BytesIO(volumes.head(about))
    raw.seek(0, 2)
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, value, owner, mode in entries:
            member = tarfile.TarInfo(name)
            member.type, member.mode, (member.uid, member.gid) = kind, mode, owner
            if kind == tarfile.REGTYPE:
                member.size = len(value)
                tar.addfile(member, io.BytesIO(value))
            else:
                member.linkname = value
                tar.addfile(member)
    return gzip.compress(raw.getvalue())


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = folder.name
        self.root, self.app = os.path.join(self.dir, "volumes"), os.path.join(self.dir, "shop")
        self.shared = os.path.join(self.app, "shared")
        os.makedirs(os.path.join(self.shared, "owners"))
        for name in ("cache", "files", "pg"):
            os.makedirs(os.path.join(self.root, f"shop_{name}/_data"))
        self.write("shop_pg/_data/PG_VERSION", "16\n")
        self.known(PARTS)
        self.composed(COMPOSE)

    def known(self, parts):
        volumes.save(parts, os.path.join(self.shared, "parts.json"))

    def composed(self, compose):
        volumes.save(compose, os.path.join(self.app, "compose.yml"))

    def write(self, path, text):
        with open(os.path.join(self.root, path), "w", encoding="utf-8") as f:
            f.write(text)

    def pick(self, kind="local", free=100 * GB):
        return volumes.on_this_disk(self.shared, "shop", self.root, kind, free)

    def about(self, part="db", number="7", halfway=False):
        return volumes.about(self.shared, "shop", self.root, self.pick(), part, number, halfway)

    def archive(self, about, *entries, name="copy.tar.gz"):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(tar_of(about, *entries))
        return path

    def plan(self, op="restore", user=(997, 995), **archives):
        return volumes.plan(self.shared, "shop", self.root, list(user), op, archives)


class ChooseTest(unittest.TestCase):
    def row(self, name, part="data", source="", services=("web",), there=True):
        return {"name": name, "part": part, "dir": f"shop_{name}/_data", "source": source, "services": list(services), "there": there, "linked": False}

    def choose(self, rows, sizes, kind="store", free=100, sqlite=()):
        pick = volumes.choose(rows, {f"shop_{name}/_data": size for name, size in sizes.items()}, set(sqlite), kind, free * GB)
        return pick, [v["name"] for v in pick["volumes"]], {m["name"]: m["why"] for m in pick["missed"]}

    def test_important_first(self):
        rows = [self.row("search", "db", "elasticsearch:8"), self.row("cache", "db", "redis:7"), self.row("pg", "db", "postgres:16"),
                self.row("media"), self.row("app"), self.row("left", services=()), self.row("small")]
        _, took, missed = self.choose(rows, {"search": 3 * GB, "cache": GB, "pg": 5 * GB, "media": 2 * GB, "app": 3 * GB, "left": 1, "small": 1}, sqlite=["app"])
        self.assertEqual((took, missed), (["pg", "cache", "search", "app", "small", "media", "left"], {}))

    def test_big_volume_does_not_take_the_rest_along(self):
        rows = [self.row("media"), self.row("files"), self.row("pg", "db", "postgres:16")]
        pick, took, missed = self.choose(rows, {"media": 41 * GB, "files": GB, "pg": GB})
        self.assertEqual((took, missed), (["pg", "files"], {"media": "too_big"}))
        self.assertEqual(volumes.said_missed(pick, "data"), "media (41,0 ГБ) — больше предела для копии")
        self.assertEqual(volumes.report(pick, "data", 5, "")["missed"], [{"name": "media", "bytes": 41 * GB, "why": "too_big"}])

    def test_local_copy_of_base_is_limited_by_disk_only(self):
        rows, sizes = [self.row("pg", "db", "postgres:16")], {"pg": 40 * GB}
        self.assertEqual(self.choose(rows, sizes)[2], {"pg": "too_big"})
        self.assertEqual(self.choose(rows, sizes, "before-deploy")[1], ["pg"])
        pick, took, missed = self.choose(rows, sizes, "local", 30)
        self.assertEqual((pick["mode"], took, missed), ("none", [], {"pg": "no_space"}))

    def test_way(self):
        rows = [self.row("pg", "db", "postgres:16")]
        self.assertEqual(self.choose(rows, {"pg": 2 * GB}, free=10)[0]["mode"], "raw")
        self.assertEqual(self.choose(rows, {"pg": 2 * GB}, free=3)[0]["mode"], "gzip", "рабочему файлу места нет, а сжатому хватит")

    def test_missing_volume_is_not_a_full_copy(self):
        pick, _, _ = self.choose([self.row("pg", "db", "postgres:16", there=False), self.row("files")], {"files": 1})
        lost = [{"name": "pg", "bytes": 0, "why": "gone"}]
        self.assertEqual(volumes.report(pick, "db", 0, ""), {"part": "db", "status": "failed", "bytes": 0, "reason": "на сервере пропали данные: pg", "what": "volumes", "missed": lost})
        self.assertEqual(volumes.report(pick, "data", 9, "")["status"], "done")
        pick, took, _ = self.choose([self.row("pg", "db", "postgres:16", there=False), self.row("cache", "db", "redis:7")], {"cache": 1})
        self.assertEqual((took, volumes.report(pick, "db", 5, "")["missed"], volumes.said_missed(pick, "db")), (["cache"], lost, "pg — на сервере нет этих данных"))
        pick, _, _ = self.choose([self.row("files")], {"files": 1})
        self.assertEqual(volumes.report(pick, "db", 0, ""), {"part": "db", "status": "absent", "bytes": 0, "reason": "", "what": "volumes"})

    def test_volume_moved_away_by_link(self):
        pick, took, missed = self.choose([{**self.row("media"), "linked": True}, self.row("files")], {"media": 0, "files": 1})
        self.assertEqual((took, missed), (["files"], {"media": "linked"}))
        self.assertIn("вынесена ссылкой на другой диск", volumes.said_missed(pick, "data"))
        self.assertEqual(volumes.report(pick, "data", 1, "")["missed"], [{"name": "media", "bytes": 0, "why": "failed"}])

    def test_when_the_night_is_worth_repeating(self):
        """Дашборд снял копию. Таймер морозит приложение ещё раз, только если на самом сервере поместится больше."""
        def again(sizes, kind="store", free=100, **parts):
            rows = [self.row(name, parts.get(name, "data"), "postgres:16" if name == "pg" else "") for name in sizes]
            return volumes.worth_again(self.choose(rows, sizes, kind, free)[0])

        self.assertFalse(again({"files": GB, "media": 41 * GB}), "медиатека не войдёт и на сервере")
        self.assertFalse(again({"files": 5 * GB, "media": 5 * GB}))
        self.assertTrue(again({"files": GB, "pg": 20 * GB}, pg="db"))
        self.assertTrue(again({"files": GB, "pg": 5 * GB}, free=3, pg="db"))
        pick, _, _ = self.choose([self.row("files"), self.row("media")], {"files": GB, "media": 3 * GB})
        self.assertTrue(volumes.worth_again(volumes.drop(pick, {"shop_media/_data"}, "too_big")), "не поместилась в сжатом виде — это предел хранилища")
        pick, _, _ = self.choose([self.row("pg", "db", there=False), self.row("files")], {"files": 1})
        self.assertFalse(volumes.worth_again(pick))

    def test_failed_part_names_why(self):
        pick, _, _ = self.choose([self.row("files")], {"files": 7})
        self.assertEqual(volumes.report(pick, "data", 0, "службы не остановились"),
                         {"part": "data", "status": "failed", "bytes": 0, "reason": "службы не остановились", "what": "volumes", "missed": [{"name": "files", "bytes": 7, "why": "failed"}]})


class WhoTest(Case):
    def who(self, *containers):
        for c in containers:
            c["Config"]["Labels"].setdefault("com.docker.compose.project.working_dir", self.app)
        return [(row[0], row[2]) for row in volumes.who(self.shared, "shop", containers)]

    def test_order_and_state(self):
        self.assertEqual(self.who(container("web"), container("db"), container("cache", "restarting"), container("migrate", "paused")),
                         [("app", "web"), ("base", "db"), ("stop", "cache")])

    def test_foreign(self):
        mount = {"Type": "volume", "Name": "shop_files", "RW": True}
        mine = {"Id": "x", "Name": "/uploader", "State": {}, "Config": {"Labels": None}, "Mounts": [mount]}
        self.assertEqual(self.who(container("web"))[0][0], "app")
        self.assertEqual(volumes.who(self.shared, "shop", [mine])[0][:3], ("foreign", "x", "uploader"))
        self.assertEqual(volumes.who(self.shared, "shop", [{**mine, "Mounts": [{**mount, "RW": False}]}, {**mine, "Mounts": [{**mount, "Name": "other_files"}]}]), [("reader", "x", "uploader", 0, "")])

    def test_redis_access(self):
        def access(cmd, *env):
            return volumes.cache_access({"Config": {"Cmd": cmd, "Env": list(env)}})

        self.assertEqual(access(["redis-server"]), (6379, ""))
        self.assertEqual(access(["redis-server", "--requirepass", "a b", "--port", "7000"]), ("7000", "a b"))
        self.assertEqual(access(["sh", "-c", 'redis-server --requirepass "$PASS"'], "PASS=секрет"), (6379, "секрет"))
        self.assertEqual(access([], "REDIS_PASSWORD=x"), (6379, "x"))
        self.assertEqual(access(["redis-server", "--port", "1;rm", "--requirepass", "a\nb"]), (6379, ""))


@unittest.skipUnless(sys.platform == "linux", "нужен GNU tar")
class CutTest(Case):
    def tar(self, pick, part="data"):
        path = os.path.join(self.dir, "raw.tar")
        subprocess.run(["tar", "-C", self.root, "-S", "--format=posix", "-cf", path, *(v["dir"] for v in pick["volumes"] if v["part"] == part)], check=True)
        return path

    def seal(self, size, why="slow", log=""):
        """Архив двух томов, оборванный на SIZE байтах, после досмотра: что взято, что нет и что ушло в копию."""
        for name in ("one", "two"):
            os.makedirs(os.path.join(self.root, f"shop_{name}/_data"), exist_ok=True)
            with open(os.path.join(self.root, f"shop_{name}/_data/file"), "wb") as f:
                f.write(os.urandom(100000))
        pick = {"volumes": [{"name": n, "part": "data", "dir": f"shop_{n}/_data", "bytes": 1} for n in ("one", "two")], "missed": []}
        path = self.tar(pick)
        with open(path, "r+b") as f:
            f.truncate(size)
            pick = volumes.seal(pick, "data", f, why, log)
        return [v["name"] for v in pick["volumes"]], {m["name"]: m["why"] for m in pick["missed"]}, self.names(pick, path)

    def names(self, pick, path, part="data"):
        out = io.BytesIO()
        with open(path, "rb") as f:
            volumes.body(pick, part, f, out)
        if not pick["volumes"]:
            return []
        out.seek(0)
        with tarfile.open(fileobj=out) as tar:
            return tar.getnames()

    def test_seal(self):
        one = ["shop_one/_data", "shop_one/_data/file"]
        self.assertEqual(self.seal(150000), (["one"], {"two": "slow"}, one))
        self.assertEqual(self.seal(50000), ([], {"one": "slow", "two": "slow"}, []))
        self.assertEqual(self.seal(0), ([], {"one": "slow", "two": "slow"}, []))

    def test_volume_that_was_not_read(self):
        """tar пишет вместо непрочитанного нули и идёт дальше: испорчен названный им том, а не последний."""
        two = ["shop_two/_data", "shop_two/_data/file"]
        for line in ("shop_one/_data/file: Read error at byte 0, while reading 10240 bytes: Input/output error", "shop_one/_data/file: File shrank by 512 bytes; padding with zeros",
                     "shop_one/_data: Cannot savedir: Input/output error"):
            log = f"tar: {line}\ntar: shop_two/_data/file: file changed as we read it\ntar: Exiting with failure status due to previous errors\n"
            self.assertEqual(self.seal(10**9, "failed", log), (["two"], {"one": "failed"}, two))
        self.assertEqual(self.seal(150000, "slow", f"tar: {line}\n"), ([], {"one": "failed", "two": "slow"}, []))

    def test_tar_really_says_so(self):
        """Жалобы настоящего GNU tar, по которым узнаём испорченный том."""
        out = subprocess.run(["tar", "-C", self.root, "-cf", "/dev/null", "shop_pg/_data", "shop_none/_data"], capture_output=True, text=True, check=False,
                             env={"PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8"})
        self.assertEqual(volumes.unread(["shop_pg/_data", "shop_none/_data"], out.stderr), {"shop_none/_data"}, out.stderr)

    def test_big_file_with_holes(self):
        """У файла больше 8 ГБ GNU tar пишет размер в заголовок pax, и tarfile искал бы следующую запись не там. Дописываем такой же заголовок маленькому."""
        with open(os.path.join(self.root, "shop_pg/_data/big"), "wb") as f:
            f.write(b"A" * 5000)
            f.seek(10 << 20)
            f.write(b"B" * 5000)
        self.write("shop_pg/_data/next", "дальше")
        raw = subprocess.run(["tar", "-C", self.root, "-S", "--format=posix", "-cf", "-", "shop_pg/_data/big", "shop_pg/_data/next"], capture_output=True, check=True).stdout
        pax = tarfile.TarInfo.frombuf(raw[:512], "utf-8", "strict")
        end = 512 + appdata.blocks(pax.size)
        record = f" size={tarfile.TarInfo.frombuf(raw[end:end + 512], 'utf-8', 'strict').size}\n"
        text = raw[512:512 + pax.size] + f"{len(record) + 2}{record}".encode()
        pax.size = len(text)
        path = os.path.join(self.dir, "big.tar.gz")
        with open(path, "wb") as f:
            f.write(gzip.compress(pax.tobuf(tarfile.USTAR_FORMAT) + text + bytes(appdata.blocks(len(text)) - len(text)) + raw[end:]))
        found = []
        with open(path, "rb") as f:
            appdata.each_member(f, lambda tar, member: found.append((member.name, member.size, tar.extractfile(member).read())), lambda: None)
        self.assertEqual([row[:2] for row in found], [("shop_pg/_data/big", (10 << 20) + 5000), ("shop_pg/_data/next", 12)])
        self.assertEqual((found[0][2][:5000], found[0][2][5000:6000], found[0][2][-5000:]), (b"A" * 5000, bytes(1000), b"B" * 5000))

    def test_trim(self):
        pick = self.pick()
        path, file = self.tar(pick, "db"), os.path.join(self.dir, "pick.json")
        volumes.save(pick, file)

        def trim():
            return subprocess.run([sys.executable, os.path.join(RECIPES, "volumes.py"), "trim", file, "db", "too_big"], check=False).returncode

        self.assertEqual(trim(), 0)
        self.assertEqual([v["name"] for v in volumes.load(file)["volumes"] if v["part"] == "db"], ["pg"], "база важнее кэша")
        self.assertEqual({n.split("/")[0] for n in self.names(volumes.load(file), path, "db")}, {"shop_pg"})
        self.assertEqual(trim(), 0)
        found = volumes.load(file)
        self.assertEqual([v["name"] for v in found["volumes"] if v["part"] == "db"], [])
        report = volumes.report(found, "db", 0, "")
        self.assertEqual((report["status"], {m["why"] for m in report["missed"]}), ("too_big", {"too_big"}), "не поместился и последний том: повторять незачем")

    def test_order(self):
        def order(db, data):
            return volumes.order({"volumes": [{"part": "db", "bytes": db}, {"part": "data", "bytes": data}]})
        self.assertEqual((order(100, 10), order(100, 11), order(0, 5)), (["data", "db"], ["db", "data"], ["db", "data"]))


class AboutTest(Case):
    def test_about(self):
        found = self.about()
        self.assertEqual((found["release"], found["copy"], found["part"], found["parts"]), ("abc123", "7", "db", ["db", "data"]))
        row = found["volumes"][-1]
        self.assertEqual((row["name"], row["services"], row["image"], row["source"], row["pg"]), ("pg", ["db"], "postgres@sha256:1", "postgres:16", [16]))
        self.assertEqual([v["name"] for v in self.about("data")["volumes"]], ["files"], "тома, которого нет на диске, нет и в описи")

    def test_secrets_are_not_in_copy(self):
        found = self.about()
        self.assertEqual(sorted(found["secrets"]), ["db/POSTGRES_DB", "db/POSTGRES_PASSWORD", "web/SECRET_KEY"])
        text = json.dumps(found, ensure_ascii=False)
        self.assertNotIn("пароль", text)
        self.assertNotIn("ключ", text)
        self.assertNotEqual(found["secrets"], self.about()["secrets"], "у каждой копии своя соль")

    def test_postgres_18_keeps_files_deeper(self):
        os.unlink(os.path.join(self.root, "shop_pg/_data/PG_VERSION"))
        os.makedirs(os.path.join(self.root, "shop_pg/_data/18/docker"))
        self.write("shop_pg/_data/18/docker/PG_VERSION", "18\n")
        self.assertEqual(self.about()["volumes"][-1]["pg"], [18])

    @unittest.skipUnless(sys.platform == "linux", "нужен mkfifo")
    def test_strange_files_do_not_stop_copy(self):
        os.unlink(os.path.join(self.root, "shop_pg/_data/PG_VERSION"))
        os.mkfifo(os.path.join(self.root, "shop_pg/_data/PG_VERSION"))
        os.mkfifo(os.path.join(self.root, "shop_files/_data/a.db"))
        os.symlink("/etc/passwd", os.path.join(self.root, "shop_files/_data/b.db"))
        self.assertEqual(self.about()["volumes"][-1]["pg"], [])
        self.assertFalse(volumes.has_sqlite(os.path.join(self.root, "shop_files/_data")))

    def test_sqlite(self):
        self.assertFalse(volumes.has_sqlite(os.path.join(self.root, "shop_files/_data")))
        self.write("shop_files/_data/app.db", "SQLite format 3\0данные")
        self.assertTrue(volumes.has_sqlite(os.path.join(self.root, "shop_files/_data")))


class PlanTest(Case):
    def refused(self, text, **kwargs):
        with self.assertRaises(appdata.DataError) as e:
            self.plan(**kwargs)
        self.assertIn(text, str(e.exception))

    def only(self, about, *names):
        return {**about, "parts": [about["part"]], "volumes": [v for v in about["volumes"] if v["name"] in names]}

    def test_same_app(self):
        found, notes = self.plan(db=self.archive(self.only(self.about(), "pg", "cache")))
        row = found["volumes"][-1]
        self.assertEqual((row["name"], row["from"], row["dir"], row["stage"], row["new"]), ("pg", "shop_pg/_data", "shop_pg/_data", "shop_pg/airlok-restore", False))
        self.assertEqual((found["run"], notes), ("alive", []))

    def test_what_to_run(self):
        about = self.only(self.about(), "pg", "cache")
        for change, want in (({"release": "abc123_2"}, "alive"), ({"release": "def456"}, "all"), ({"halfway": True}, "all"), ({"images": {"db": "postgres@sha256:0"}}, "all")):
            with self.subTest(change=change):
                self.assertEqual(self.plan(db=self.archive({**about, **change}))[0]["run"], want)

    def test_other_name(self):
        about = json.loads(json.dumps(self.about()).replace("shop_", "old_").replace('"shop"', '"old"'))
        found, _ = self.plan(db=self.archive(about))
        self.assertEqual((found["volumes"][-1]["from"], found["volumes"][-1]["dir"]), ("old_pg/_data", "shop_pg/_data"))

    def test_other_postgres(self):
        about = self.about()
        about["volumes"][-1]["pg"] = [15]
        self.assertEqual(self.plan(db=self.archive(about))[0]["volumes"][-1]["name"], "pg", "файлы перевела новая версия, а образ у приложения снова прежний")
        about["volumes"][-1]["image"] = "postgres@sha256:0"
        self.refused("PostgreSQL 15", db=self.archive(about))

    def test_postgres_with_other_sorting(self):
        about = self.about()
        row, mine = {**about["volumes"][-1], "uid": 999}, {"pg": [16], "uid": 70, "image": "postgres@sha256:0", "source": "postgres:16-alpine"}
        self.assertIn("по-разному сортирует строки", volumes.fits(row, mine))
        self.assertEqual(volumes.fits(row, {**mine, "uid": 0}), "", "папку новый образ ещё не занял")
        self.assertEqual(volumes.fits(row, {**mine, "uid": 999}), "")

    def test_changed_passwords(self):
        about = self.archive(self.about())
        self.composed({"services": {"web": {"environment": {"SECRET_KEY": "новый"}}, "db": {"environment": {"POSTGRES_PASSWORD": "другой", "POSTGRES_DB": "shop"}}}})
        _, notes = self.plan(db=about)
        self.assertIn("изменились db/POSTGRES_PASSWORD:", notes[0])
        self.assertIn("отличаются значения web/SECRET_KEY", notes[1])
        data = self.archive(self.about("data"), name="data.tar.gz")
        self.refused("другие значения POSTGRES_PASSWORD", op="import", db=about, data=data)

    def test_volumes_that_do_not_match(self):
        about = self.only(self.about("data"), "files")
        extra = {**about["volumes"][0], "name": "old", "dir": "shop_old/_data"}
        _, notes = self.plan(data=self.archive({**about, "volumes": [*about["volumes"], extra]}))
        self.assertIn("тома old есть в копии", notes[0])
        self.refused("нет томов old", op="import", data=self.archive({**about, "volumes": [*about["volumes"], extra]}))
        self.assertTrue(self.plan(op="import", data=self.archive({**about, "volumes": [*about["volumes"], {**extra, "services": []}]}))[1], "том прежней версии никому не нужен")
        self.refused("ни одного тома этого приложения", data=self.archive({**about, "volumes": [extra]}))
        _, notes = self.plan(db=self.archive(self.only(self.about(), "pg")))
        self.assertIn("нет томов cache", notes[0])

    def test_lost_volume_comes_back(self):
        about = self.archive(self.about("data"))
        os.rmdir(os.path.join(self.root, "shop_files/_data"))
        os.rmdir(os.path.join(self.root, "shop_files"))
        row = self.plan(data=about)[0]["volumes"][0]
        self.assertEqual((row["new"], row["uid"], row["gid"]), (True, {str(os.geteuid()): 997}, {str(os.stat(self.root).st_gid): 995}) if row.get("uid") else (True, None, None))

    def test_parts_of_different_copies(self):
        self.refused("в разное время", db=self.archive(self.about()), data=self.archive(self.about("data", number="8"), name="data.tar.gz"))
        self.refused("перепутаны", data=self.archive(self.about()))
        self.refused("пришли не все данные", op="import", db=self.archive(self.about()))
        self.assertIn("восстанавливаются только базы", self.plan(db=self.archive(self.about()))[1][-1])

    def test_not_ours(self):
        path = os.path.join(self.dir, "plain.tar.gz")
        subprocess.run(["tar", "-C", self.root, "-czf", path, "."], check=True)
        self.refused("без compose", db=path)
        with open(path, "wb") as f:
            f.write(b"junk")
        self.refused("повреждён", db=path)

    def test_bad_about(self):
        good = self.about()
        for change in ({"dir": "../etc"}, {"dir": "shop_files/_data"}, {"name": "../x", "dir": "shop_../x/_data"}, {"uid": -1}, {"uid": True}, {"gid": 1 << 32}, {"pg": ["16"]}, {"services": "db"}, {"homes": [1]}):
            about = copy.deepcopy(good)
            about["volumes"][-1].update(change)
            with self.subTest(change=change):
                self.refused("неверная опись", db=self.archive(about))
        self.refused("более новой версией", db=self.archive({**good, "format": 2}))
        for change in ({"volumes": {}}, {"salt": "xx"}, {"secrets": {"a": 1}}, {"secrets": {"a": "ключ"}}, {"halfway": 1}, {"at": -1}, {"parts": "db"}, {"images": []}):
            with self.subTest(change=change):
                self.refused("неверная опись", db=self.archive({**good, **change}))

    def test_everything_we_write_we_can_read(self):
        """Имена, которые пропускает compose: копия с таким томом не должна оказаться невосстановимой."""
        for name in ("pgData", "PG", "my.data_1-x", "0"):
            os.makedirs(os.path.join(self.root, f"shop_{name}/_data"))
            self.known({**PARTS, "volumes": [name], "stores": [], "uses": {name: ["web"]}, "owners": {}})
            self.assertTrue(dockerfile.SERVICE_NAME.fullmatch(name))
            self.assertEqual([v["name"] for v in self.plan(data=self.archive(self.about("data")))[0]["volumes"]], [name])

    def test_hostile_about(self):
        path = os.path.join(self.dir, "deep.tar.gz")
        member = tarfile.TarInfo(appdata.VOLUMES)
        member.size = 900000
        with open(path, "wb") as f:
            f.write(gzip.compress(member.tobuf(tarfile.PAX_FORMAT) + b"[" * member.size + bytes(1024)))
        self.refused("неверная опись", db=path)

    def test_volume_moved_away_by_link(self):
        path = self.archive(self.about("data"))
        os.rename(os.path.join(self.root, "shop_files/_data"), os.path.join(self.dir, "disk"))
        os.symlink(os.path.join(self.dir, "disk"), os.path.join(self.root, "shop_files/_data"))
        self.refused("вынесен ссылкой на другой диск", data=path)

    def test_base_that_went_to_another_folder(self):
        rows = self.plan(db=self.archive(self.about()))[0]["volumes"]
        self.assertEqual(volumes.strayed(rows, self.root), [])
        os.makedirs(os.path.join(self.root, "shop_pg/_data/pgdata"))
        self.write("shop_pg/_data/pgdata/PG_VERSION", "16\n")
        self.assertEqual(volumes.strayed(rows, self.root), ["pg/pgdata"])

    def undo(self):
        return volumes.undo(self.shared, "shop", self.root, [997, 995])

    def test_previous_data_are_from_before_the_first_restore(self):
        for name in ("pg", "files"):
            os.makedirs(os.path.join(self.root, f"shop_{name}/airlok-previous/_data"))

        def keep(op, *names):
            found = volumes.keep(self.shared, self.root, op, [f"shop_{n}" for n in names])
            volumes.save(found, os.path.join(self.shared, "undo.json"))
            return found["release"], [v["name"] for v in found["volumes"]], self.undo()["op"]

        self.assertEqual(keep("restore", "pg"), ("abc123", ["pg"], "undo"))
        self.known({**PARTS, "release": "def456"})
        self.assertEqual(keep("restore", "pg", "files"), ("abc123", ["pg", "files"], "undo"))
        self.assertEqual(keep("undo", "pg", "files"), ("def456", ["pg", "files"], "redo"))
        self.assertEqual(keep("redo", "pg", "files")[2], "undo")
        keep("undo", "pg", "files")
        self.assertEqual(keep("restore", "pg"), ("def456", ["pg"], "undo"), "рядом лежали данные из копии: они никому не нужны")

    @unittest.skipUnless(os.geteuid() == 0, "нужен root")
    def test_previous_files_follow_the_new_owner(self):
        """После восстановления том перешёл к службе с другим пользователем: возвращённые файлы должны достаться ей же."""
        old = os.path.join(self.root, "shop_files/airlok-previous/_data")
        os.makedirs(os.path.join(old, "deep"))
        self.write("shop_files/airlok-previous/_data/deep/a", "1")
        os.symlink("/etc/passwd", os.path.join(old, "link"))
        os.symlink("deep", os.path.join(old, "dir"))
        volumes.save(volumes.keep(self.shared, self.root, "restore", ["shop_files"]), os.path.join(self.shared, "undo.json"))
        self.assertEqual(self.undo()["volumes"][0]["change"], {"uid": {"0": 0}, "gid": {"0": 0}})
        open(os.path.join(self.shared, "owners", "shop_files=image"), "w").close()
        os.chown(os.path.join(self.root, "shop_files/_data"), 70, 71)
        rows = self.undo()["volumes"]
        volumes.reown(rows, self.root)
        self.assertEqual({(os.lstat(os.path.join(old, n)).st_uid, os.lstat(os.path.join(old, n)).st_gid) for n in ("", "deep", "deep/a", "link", "dir")}, {(70, 71)})
        self.assertEqual(os.stat("/etc/passwd").st_uid, 0)

    def test_base_that_is_not_in_the_copy(self):
        after = {"uses": {"pg": ["postgres"], "cache": ["cache"], "new": ["postgres"]}}
        about = self.about()
        self.assertEqual(volumes.uncovered(PARTS, after, [about], ["postgres"]), [])
        self.assertEqual(volumes.uncovered(PARTS, after, [self.only(about, "cache")], ["postgres"]), ["pg"])
        self.assertEqual(volumes.uncovered(PARTS, after, [], ["postgres", "cache"]), ["cache", "pg"])
        self.assertEqual(volumes.uncovered({**PARTS, "volumes": ["files"]}, after, [], ["postgres"]), [], "у базы раньше не было томов")

    def test_owner_change(self):
        def change(was, now):
            base = {"owner": "image", "uid": 999, "gid": 999, "image": "a", "there": True}
            return volumes.owner_change({**base, **was}, {**base, **now}, [991, 990])

        self.assertEqual(change({}, {}), {})
        self.assertEqual(change({}, {"uid": 1001, "gid": 1001, "image": "b"}), {"uid": {"999": 1001}, "gid": {"999": 1001}})
        self.assertEqual(change({}, {"uid": 0, "gid": 0, "image": "b"}), {}, "новый образ папку ещё не занял")
        self.assertEqual(change({"owner": "app", "uid": 997, "gid": 995}, {"owner": "app", "uid": 991, "gid": 990}), {"uid": {"997": 991}, "gid": {"995": 990}})
        self.assertEqual(change({}, {"owner": "app", "uid": 997, "gid": 995}), {"all": [997, 995]})
        self.assertEqual(change({}, {"there": False, "uid": 0, "gid": 0}), {}, "образ займёт папку сам")
        self.assertEqual(change({"owner": "app", "uid": 5, "gid": 6}, {"owner": "app", "there": False, "uid": 0, "gid": 0}), {"uid": {"5": 991}, "gid": {"6": 990}})


class SurplusTest(unittest.TestCase):
    FULL, FILES = {"pg", "files"}, {"files"}

    def surplus(self, rows, new="", keep="", limit=10**6, room=10**6):
        return dict(volumes.surplus([(name, size, has) for name, size, has in rows], ["pg", "files", "gone"], new, keep, limit, room))

    def test_counts(self):
        rows = [(f"202701{day:02}-000000{kind}", 1, self.FULL) for day in range(1, 11) for kind in ("", "-manual")] + [(f"before-deploy/202701{day:02}-000001", 1, self.FULL) for day in range(1, 6)]
        gone = self.surplus(rows)
        self.assertEqual(sorted(gone), ["20270101-000000", "20270101-000000-manual", "20270102-000000", "20270102-000000-manual", "20270103-000000", "20270103-000000-manual",
                                        "before-deploy/20270101-000001", "before-deploy/20270102-000001"])
        self.assertEqual(set(gone.values()), {0})

    def test_copy_without_a_base_is_no_replacement(self):
        """База перестала помещаться: копии с одними файлами не должны вытеснить последние, где она есть."""
        rows = [(f"202701{day:02}-000000", 100, self.FULL if day < 4 else self.FILES) for day in range(1, 15)]
        self.assertEqual({"20270102-000000", "20270103-000000"} & {*self.surplus(rows)}, set())
        gone = self.surplus(rows, limit=1)
        self.assertEqual(sorted({name for name, _, _ in rows} - {*gone}), ["20270102-000000", "20270103-000000", "20270113-000000", "20270114-000000"])

    def test_little_room(self):
        rows = [(f"202701{day:02}-000000", 100, self.FULL) for day in range(1, 6)]
        self.assertEqual(self.surplus(rows, limit=400), {"20270101-000000": 1})
        self.assertEqual(self.surplus(rows, room=150), {"20270101-000000": 1, "20270102-000000": 1})
        self.assertEqual(self.surplus(rows, limit=1, keep="20270101-000000"), {"20270102-000000": 1, "20270103-000000": 1})

    def test_clock_went_back(self):
        rows = [(f"before-deploy/202701{day:02}-000000", 100, self.FULL) for day in range(10, 15)] + [("before-deploy/20270101-000000", 100, self.FULL)]
        self.assertNotIn("before-deploy/20270101-000000", self.surplus(rows, new="before-deploy/20270101-000000", limit=1))


class ProvenTest(unittest.TestCase):
    NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)

    def base(self, name, seconds=60, count=0, status="running", health=None, code=0):
        state = {"StartedAt": (self.NOW - timedelta(seconds=seconds)).isoformat(), "ExitCode": code, "Running": status == "running", **({"Health": {"Status": health}} if health else {})}
        return container(name, status, state=state, RestartCount=count)

    def proven(self, memory=None, cache=None, **db):
        return volumes.proven(PARTS, [self.base("db", **db), self.base("cache", **(cache or db))], self.NOW, memory or {})

    def test_proven(self):
        for want, state in (
                ("ok", {}), ("wait", {"seconds": 20}), ("ok", {"seconds": 1, "health": "healthy"}), ("wait", {"seconds": 60, "health": "starting"}),
                ("ok", {"seconds": 200, "health": "starting"}), ("wait", {"seconds": 20, "health": "unhealthy"}), ("ok", {"health": "unhealthy"}),
                ("wait", {"seconds": 5, "count": 1}), ("ok", {"count": 2}), ("ok", {"count": 9})):
            with self.subTest(state=state):
                self.assertEqual(self.proven(**state)[0], want)
        self.assertEqual(self.proven(seconds=1, health="healthy", count=9, status="restarting")[0], "служба cache остановилась с кодом 0")
        self.assertEqual(self.proven(status="exited", code=1)[0], "служба cache остановилась с кодом 1")
        self.assertEqual(self.proven(seconds=2, count=3)[0], "служба cache остановилась с кодом 0")
        self.assertEqual(volumes.proven(PARTS, [], self.NOW, {})[0], "wait")

    def test_after_a_refused_start(self):
        """docker compose отказал: контейнер мог остаться от другой версии, или остановили его мы. Вернуть копию вместо целых данных хуже, чем подождать."""
        cache = container("cache", state={"StartedAt": (self.NOW - timedelta(seconds=60)).isoformat()}, config={"Image": "redis@sha256:2"})
        since = self.NOW.timestamp() - 30
        for want, state in (
                ("служба db остановилась с кодом 1", {"status": "restarting", "code": 1, "count": 5}), ("служба db остановилась с кодом 2", {"status": "exited", "code": 2}),
                ("ok", {"seconds": 60}), ("wait", {"count": 9}), ("wait", {"status": "exited"}), ("wait", {"status": "exited", "code": 137}),
                ("wait", {"status": "restarting", "code": 143, "count": 5}), ("wait", {"status": "exited", "code": 1, "seconds": 40}),
                ("wait", {"status": "exited", "code": 1, "image": "postgres@sha256:9"}), ("wait", {"seconds": 60, "image": "postgres@sha256:9"}), ("wait", {"status": "exited", "code": 1, "OOMKilled": True}),
                ("wait", {"status": "exited", "code": 1, "Error": "network not found"})):
            with self.subTest(state=state):
                state, extra = dict(state), {key: state[key] for key in ("OOMKilled", "Error") if key in state}
                image = state.pop("image", "postgres@sha256:1")
                db = self.base("db", **{"seconds": 5, **{key: value for key, value in state.items() if key not in extra}})
                db["Config"]["Image"] = image
                db["State"].update(extra)
                self.assertEqual(volumes.proven(PARTS, [db, cache], self.NOW, {}, since)[0], want)
        self.assertEqual(volumes.proven(PARTS, [cache], self.NOW, {}, since)[0], "wait", "контейнера ещё нет")

    def test_one_base_waits_for_another(self):
        """Очередь выходит, пока Postgres проигрывает журнал: её падения — не о файлах."""
        said, memory = self.proven(seconds=20, cache={"seconds": 2, "count": 8})
        self.assertEqual((said, memory["falls"]["cache"]), ("wait", 8))
        said, memory = self.proven(memory, cache={"seconds": 2, "count": 9})
        self.assertEqual(said, "wait", "Postgres уже работает, и очередь запускается последний раз")
        self.assertEqual(self.proven(memory, cache={"seconds": 50, "count": 9})[0], "ok")
        self.assertEqual(self.proven(memory, cache={"seconds": 2, "count": 11})[0], "служба cache остановилась с кодом 0")

    def test_one_time_service_on_an_image_of_a_base(self):
        """mongo-init: со второго раза она выходит с ошибкой «уже сделано»."""
        parts = {**PARTS, "services": {**PARTS["services"], "init": {**PARTS["services"]["db"], "once": True}}}
        rows = [self.base("db"), self.base("cache"), self.base("init", status="exited", code=1)]
        self.assertEqual(volumes.resting(parts, rows), ["init"])
        self.assertEqual(volumes.proven(parts, rows, self.NOW, {"rest": ["init"]})[0], "ok")
        self.assertEqual(volumes.proven(parts, rows, self.NOW, {})[0], "служба init остановилась с кодом 1", "до замены работала, а теперь нет")
        self.assertEqual(volumes.resting(PARTS, [self.base("db", status="exited")]), [], "обычная база обязана работать")


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "владельцев и chroot даёт только root в Linux")
class UnpackTest(Case):
    def about(self):
        found = super().about()
        return {**found, "volumes": found["volumes"][-1:]}

    def unpack(self, path, rows=None, limit=1 << 30):
        """В отдельном процессе: он уходит в chroot."""
        if rows is None:
            rows = self.plan(db=path)[0]["volumes"]
        file = os.path.join(self.dir, "plan.json")
        with open(file, "w", encoding="utf-8") as f:
            json.dump({"volumes": rows}, f)
        return subprocess.run([sys.executable, os.path.join(RECIPES, "volumes.py"), "unpack", file, "db", path, self.root, str(limit)], capture_output=True, text=True, timeout=60)

    def ok(self, out):
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def stage(self, *path):
        return os.path.join(self.root, "shop_pg/airlok-restore/_data", *path)

    def test_real_tar_comes_back_the_same(self):
        data = os.path.join(self.root, "shop_pg/_data")
        os.makedirs(os.path.join(data, "base/1"))
        self.write("shop_pg/_data/base/1/table", "строка\n")
        self.write("shop_pg/_data/.erlang.cookie", "x")
        os.chmod(os.path.join(data, ".erlang.cookie"), 0o400)
        os.link(os.path.join(data, "base/1/table"), os.path.join(data, "hard"))
        os.symlink("/var/run/mysqld/mysqld.sock", os.path.join(data, "mysql.sock"))
        os.mkfifo(os.path.join(data, "pipe"), 0o622)
        os.symlink("../../../../etc/passwd", os.path.join(data, "up"))
        os.link(os.path.join(data, "up"), os.path.join(data, "up2"), follow_symlinks=False)
        os.mkdir(os.path.join(data, "shared"))
        with open(os.path.join(os.fsencode(data), b"\xff\xfe name"), "wb") as f:
            f.write(b"bytes")
        os.makedirs(os.path.join(data, "Отчёты"))
        for name in ("sparse", "Отчёты/база.db", "Отчёты/" + "я" * 110 + ".db"):
            with open(os.path.join(data, name), "wb") as f:
                f.write(b"start")
                f.seek(50 << 20)
                f.write(b"end")
        os.link(os.path.join(data, "Отчёты/база.db"), os.path.join(data, "копия.db"))
        for path, dirs, names in os.walk(data):
            for name in dirs + names:
                os.lchown(os.path.join(path, name), 999, 999)
        os.lchown(os.path.join(data, "base/1/table"), 1234, 0)
        os.chmod(os.path.join(data, "shared"), 0o2770)
        os.chown(data, 999, 999)
        os.chmod(data, 0o1777)
        about = os.path.join(self.dir, appdata.VOLUMES)
        with open(about, "w", encoding="utf-8") as f:
            json.dump(self.about(), f)
        path = os.path.join(self.dir, "real.tar.gz")
        subprocess.run(["tar", "-C", self.dir, "-S", "--numeric-owner", "--format=posix", "-czf", path, appdata.VOLUMES, "-C", self.root, "shop_pg/_data"], check=True)
        self.assertEqual(self.ok(self.unpack(path)), "")

        def look(folder):
            found = {}
            for base, dirs, names in os.walk(os.fsencode(folder)):
                for name in [b"."] + dirs + names:
                    file = os.path.join(base, name)
                    info = os.lstat(file)
                    body = os.readlink(file) if stat.S_ISLNK(info.st_mode) else hashlib.sha256(pathlib.Path(os.fsdecode(file)).read_bytes()).hexdigest() if stat.S_ISREG(info.st_mode) else b""
                    found[os.path.relpath(file, os.fsencode(folder))] = info.st_mode, info.st_uid, info.st_gid, info.st_nlink if not stat.S_ISDIR(info.st_mode) else 0, body
            return found

        self.assertEqual(look(self.stage()), look(data))
        self.assertLess(os.stat(self.stage("sparse")).st_blocks * 512, 1 << 20, "дыра в файле не должна занять место")

    def test_owners_change(self):
        folder, file = tarfile.DIRTYPE, tarfile.REGTYPE
        path = self.archive(self.about(), ("shop_pg/_data", folder, "", (999, 999), 0o700), ("shop_pg/_data/a", file, b"1", (999, 999), 0o600), ("shop_pg/_data/b", file, b"2", (5, 6), 0o600))
        row = self.plan(db=path)[0]["volumes"][0]
        self.ok(self.unpack(path, [{**row, "uid": {"999": 70}, "gid": {"999": 71}}]))
        self.assertEqual([(os.stat(self.stage(n)).st_uid, os.stat(self.stage(n)).st_gid) for n in ("", "a", "b")], [(70, 71), (70, 71), (5, 6)])
        subprocess.run(["rm", "-r", os.path.dirname(self.stage())], check=True)
        self.ok(self.unpack(path, [{**row, "all": [997, 995]}]))
        self.assertEqual({(os.stat(self.stage(n)).st_uid, os.stat(self.stage(n)).st_gid) for n in ("", "a", "b")}, {(997, 995)})

    def test_nothing_gets_outside(self):
        folder, file, link, hard = tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE
        top = ("shop_pg/_data", folder, "", (0, 0), 0o755)
        self.write("shop_files/_data/secret", "чужое")
        for entries, text in (
                ([("shop_pg/_data/../../shop_files/_data/x", file, b"1", (0, 0), 0o644)], "за пределы"),
                ([("shop_pg/_data/l", link, "/shop_files/_data", (0, 0), 0o777), ("shop_pg/_data/l/x", file, b"1", (0, 0), 0o644)], "через файл или ссылку"),
                ([("shop_pg/_data/h", hard, "shop_files/_data/secret", (0, 0), 0o644)], "за пределы тома"),
                ([("shop_pg/_data/h", hard, "shop_pg/_data/none", (0, 0), 0o644)], "в никуда"),
                ([("shop_pg/_data", link, "/shop_files/_data", (0, 0), 0o777)], "вместо папки тома")):
            with self.subTest(text=text):
                out = self.unpack(self.archive(self.about(), top, *entries))
                self.assertNotEqual(out.returncode, 0)
                self.assertIn(text, out.stderr)
                self.assertEqual(sorted(os.listdir(os.path.join(self.root, "shop_files/_data"))), ["secret"])
                subprocess.run(["rm", "-r", os.path.dirname(self.stage())], check=True)

    def test_devices_and_foreign_volumes_are_skipped(self):
        folder, file = tarfile.DIRTYPE, tarfile.REGTYPE
        out = self.ok(self.unpack(self.archive(
            self.about(), ("shop_other/_data", folder, "", (0, 0), 0o755), ("shop_other/_data/x", file, b"1", (0, 0), 0o644),
            ("shop_pg/_data", folder, "", (0, 0), 0o755), ("shop_pg/_data/null", tarfile.CHRTYPE, "", (0, 0), 0o666), ("shop_pg/_data/su", file, b"1", (0, 0), 0o4755))))
        self.assertIn("устройства из копии не восстановлены: _data/null", out)
        self.assertEqual(os.listdir(self.stage()), ["su"])
        self.assertEqual(stat.S_IMODE(os.stat(self.stage("su")).st_mode), 0o755, "чужой setuid на сервер не попадает")
        self.assertEqual(sorted(os.listdir(self.root)), ["shop_cache", "shop_files", "shop_pg"])

    def test_broken_archive(self):
        folder, file = tarfile.DIRTYPE, tarfile.REGTYPE
        top = ("shop_pg/_data", folder, "", (0, 0), 0o755)
        path = self.archive(self.about(), top, ("shop_pg/_data/a", file, os.urandom(300000), (0, 0), 0o644))
        rows = self.plan(db=path)[0]["volumes"]
        self.assertIn("не хватает места", self.unpack(path, rows, 100000).stderr)
        subprocess.run(["rm", "-r", os.path.dirname(self.stage())], check=True)
        with open(path, "r+b") as f:
            f.truncate(200000)
        self.assertIn("повреждён", self.unpack(path, rows).stderr)
        subprocess.run(["rm", "-r", os.path.dirname(self.stage())], check=True)
        self.assertIn("не все тома", self.unpack(self.archive(self.about()), rows).stderr)


# Docker с тремя контейнерами: сайт, база и Redis. Состояние — в $FAKE/docker.json, вызовы — в $FAKE/calls. База запускается, только если в её томе не «битые».
DOCKER = r"""
import fcntl, json, os, signal, subprocess, sys
fake, args = os.environ["FAKE"], sys.argv[1:]
line = " ".join(args)
with open(f"{fake}/calls", "a") as f:
    f.write(line + "\n")
root, app = f"{fake}/docker", os.environ["APP_HOME"]
lock = open(f"{fake}/docker.lock", "w"); fcntl.flock(lock, fcntl.LOCK_EX)
with open(f"{fake}/docker.json") as f:
    state = json.load(f)
def keep():
    with open(f"{fake}/docker.json.new", "w") as f:
        json.dump(state, f)
    os.replace(f"{fake}/docker.json.new", f"{fake}/docker.json")
def value(c):
    try:
        return open(f"{root}/volumes/shop_{state[c]['volume']}/_data/value").read().strip()
    except OSError:
        return ""
def start(c):
    state[c]["status"], state[c]["starts"] = "running", state[c]["starts"] + 1
    if c == "db" and value(c) == "битые":
        state[c]["status"] = "exited"
def full(c):
    s = state[c]
    labels = {"com.docker.compose.project": "shop", "com.docker.compose.service": c, "com.docker.compose.project.working_dir": app} if c in ("web", "db", "cache") else {}
    return {"Id": "id" + c, "Name": f"/shop_{c}", "RestartCount": s["count"], "Config": {"Labels": labels, "Env": [], "Cmd": []},
            "State": {"Status": s["status"], "Paused": s["status"] == "paused", "Restarting": s["status"] == "restarting", "Running": s["status"] in ("running", "paused", "restarting"),
                      "ExitCode": 0, "StartedAt": f"2026-01-01T00:00:{s['starts']:02}Z"},
            "Mounts": [{"Type": "volume", "Name": f"shop_{s['volume']}", "RW": not s.get("reads")}]}
# Рецепту приходит сигнал, а контейнеры ещё останавливаются: погаснут на третьем вопросе о них.
def cut(names):
    if not os.path.exists(f"{fake}/cut"):
        return False
    os.unlink(f"{fake}/cut")
    for c in names: state[c]["dying"] = 3
    keep()
    os.kill(os.getsid(0), signal.SIGTERM)
    return True
live = [c for c in state if state[c]["status"] not in ("exited", "created")]
if args[0] == "info":
    print(root)
elif args[0] == "ps":
    want = [c for c in live if "health=" not in line]
    for word in args:
        if word.startswith("volume="):
            want = [c for c in want if "volume=shop_" + state[c]["volume"] == word]
        if word.startswith("label="):
            want = [c for c in want if c in ("web", "db", "cache")]
    dying = any("dying" in s for s in state.values())
    print("\n".join(f"id{c}\tshop_{c}\t{app}" if "{{.ID}}" in line and dying else ("shop_" if "{{.Names}}" in line else "id") + c for c in want))
elif args[0] == "inspect":
    ids = [a[2:] for a in args[1:] if a.startswith("id")]
    if "-f" not in args:
        print(json.dumps([full(c) for c in ids]))
    for c in ids if "-f" in args else []:
        if "{{.Id}} {{.State.Running}}" in line and state[c].get("dying"):
            state[c]["dying"] -= 1
            if not state[c]["dying"]: state[c]["status"] = "exited"
            keep()
        s = full(c)["State"]
        if ".State.Error" in line or "StopTimeout" in line:
            print("id" + c if ".State.Error" in line else 1)
            continue
        if "{{.Id}} {{.State.Running}}" in line:
            print("id" + c, str(s["Running"]).lower())
            continue
        print(*(["id" + c, str(s["Paused"]).lower(), str(s["Running"]).lower(), s["StartedAt"], state[c]["count"]] if ".State.StartedAt" in line else [str(s["Paused"]).lower()]))
elif args[0] == "stop" and cut(a[2:] for a in args[1:] if a.startswith("id")):
    pass
elif args[0] in ("pause", "unpause", "stop", "start"):
    for c in (a[2:] for a in args[1:] if a.startswith("id")):
        was = state[c]["status"]
        if args[0] == "pause" and was == "running": state[c]["status"] = "paused"
        if args[0] == "unpause" and was == "paused": state[c]["status"] = "running"
        if args[0] == "stop": state[c]["status"] = "exited"
        if args[0] == "start" and was == "exited": start(c)
        if args[0] == "pause" and os.path.exists(f"{fake}/wakes"):
            os.unlink(f"{fake}/wakes"); state["web"]["starts"] += 1
    keep()
elif args[0] == "exec" and os.path.exists(f"{fake}/redis"):
    sys.exit(subprocess.run(args[4:], env={**os.environ, "PATH": f"{fake}/redis:" + os.environ["PATH"]}).returncode)
elif args[0] == "exec":
    open(f"{root}/volumes/shop_cache/_data/value", "w").write("сохранено")
    sys.exit(int(os.path.exists(f"{fake}/no-save")))
elif args[0] == "volume" and args[1] == "create" and os.path.exists(f"{fake}/remembers"):
    print(args[-1])
elif args[0] == "volume" and args[1] == "create":
    os.makedirs(f"{root}/volumes/{args[-1]}/_data")
elif args[0] == "compose":
    if " ps -aq" in line:
        print("\n".join("id" + c for c in ("web", "db", "cache")))
    elif " stop" in line and cut(("web", "db", "cache")):
        pass
    elif " stop" in line:
        for c in ("web", "db", "cache"): state[c]["status"] = "exited"
        if os.path.exists(f"{fake}/joins"): state["reader"] = {"status": "running", "starts": 1, "count": 0, "volume": "pg", "reads": True}
        keep()
    elif " up -d" in line:
        for c in ("db", "cache", "web"):
            if state[c]["status"] == "exited": start(c)
        if os.path.exists(f"{fake}/pgdata") and value("db") == "прежнее":
            os.makedirs(f"{root}/volumes/shop_pg/_data/pgdata", exist_ok=True); open(f"{root}/volumes/shop_pg/_data/pgdata/PG_VERSION", "w").write("16")
        keep()
"""


class Compose(test_backup.Server):
    """Сервер с приложением из compose: сайт с файлами, PostgreSQL и Redis."""

    def __init__(self):
        super().__init__()
        self.volumes, self.shared = os.path.join(self.fake, "docker/volumes"), os.path.join(self.app, "shared")
        for name in ("parts.py", "volumes.py", "composefile.py", "dockerfile.py", "container.py", "envkey.py", "secretmask.py", "detect.py", "manifest.py"):
            os.symlink(os.path.join(RECIPES, name), os.path.join(self.recipes, name))
        # Настоящие ожидания — для настоящих баз; здесь ждать нечего.
        for name, was, now in (("volumes.sh", "|| sleep 1\n", "|| sleep 0\n"), ("volumes.sh", 'sleep "$try"', "sleep 0"), ("volumes.sh", "\t\tsleep 2\n", "\t\tsleep 0.1\n"), ("parts.sh", "\t\twait) sleep 2 ;;\n", "\t\twait) sleep 0.1 ;;\n")):
            path = os.path.join(self.recipes, name)
            text = self.whole(path)
            assert was in text, was
            self.write(path, text.replace(was, now), 0o755)
        self.write(os.path.join(self.root, "bin/docker"), "#!/usr/bin/python3 -I\n" + DOCKER, 0o755)
        curl = test_backup.STUBS["curl"]
        self.write(os.path.join(self.root, "bin/curl"), '#!/bin/bash\n[[ " $* " == *" -K - "* ]] || { [[ " $* " != *http_code* ]] || printf %s "$(cat "$FAKE/code")"; exit 0; }\n' + curl, 0o755)
        self.write(os.path.join(self.root, "bin/id"), '#!/bin/bash\n[[ $2 != app-shop ]] || set -- "$1"\nexec /usr/bin/id "$@"\n', 0o755)
        release = os.path.join(self.app, "releases/abc123")
        os.makedirs(release)
        os.makedirs(os.path.join(self.shared, "owners"))
        os.symlink(release, os.path.join(self.app, "current"))
        volumes.save({**PARTS, "done": [], "services": {k: v for k, v in PARTS["services"].items() if k != "migrate"}, "volumes": ["cache", "files", "pg"]}, os.path.join(self.shared, "parts.json"))
        volumes.save(COMPOSE, os.path.join(self.app, "compose.yml"))
        self.write(os.path.join(self.shared, "port"), "8000")
        self.write(os.path.join(self.fake, "code"), "200")
        self.set("прежнее")
        volumes.save({c: {"status": "running", "starts": 1, "count": 0, "volume": v} for c, v in (("web", "files"), ("db", "pg"), ("cache", "cache"))}, os.path.join(self.fake, "docker.json"))
        self.env["APP_HOME"] = self.app

    def whole(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    def set(self, value):
        for name in ("files", "pg", "cache"):
            os.makedirs(os.path.join(self.volumes, f"shop_{name}/_data"), exist_ok=True)
            self.write(os.path.join(self.volumes, f"shop_{name}/_data/value"), value)

    def files(self, *sub):
        return [name for name in super().files(*sub) if name.endswith(".tar.gz")]

    def docker(self, **change):
        path = os.path.join(self.fake, "docker.json")
        state = volumes.load(path)
        for name, fields in change.items():
            state[name] = {**state.get(name, {}), **fields}
        volumes.save(state, path)
        return {name: c["status"] for name, c in state.items()}

    def calls(self, *kinds):
        """Чем рецепт управлял контейнерами, по порядку."""
        path = os.path.join(self.fake, "calls")
        if not os.path.exists(path):
            return []
        found = [line for line in self.whole(path).splitlines() if line.split()[0] in kinds]
        os.unlink(path)
        return found

    def copy(self, stamp="20270101-000001"):
        """Такая же копия, как у app-backup.sh, только сразу."""
        pick = volumes.on_this_disk(self.shared, "shop", self.volumes, "local", 1 << 40)
        for part in ("db", "data"):
            about = volumes.about(self.shared, "shop", self.volumes, pick, part, "1", False)
            tar = subprocess.run(["tar", "-C", self.volumes, "-cf", "-", *(v["dir"] for v in about["volumes"])], capture_output=True, check=True).stdout
            with open(os.path.join(self.backups, f"{stamp}.{part}.tar.gz"), "wb") as f:
                f.write(gzip.compress(volumes.head(about) + tar, 1))

    @property
    def values(self):
        return [self.read(os.path.join(self.volumes, f"shop_{name}/_data/value")) for name in ("pg", "files")]

    @property
    def left(self):
        found = os.listdir(self.unfinished) if os.path.isdir(self.unfinished) else []
        found += [d for d in (os.path.join(self.root, "lib/move/shop"),) if os.path.exists(d)]
        found += [n for d in (self.backups, os.path.join(self.backups, "before-deploy")) if os.path.isdir(d) for n in os.listdir(d) if n.endswith((".part", ".raw", ".tmp"))]
        return found + [name for name in os.listdir(self.volumes) if os.path.exists(os.path.join(self.volumes, name, "airlok-restore"))]


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "нужны root, GNU tar и renameat2, как на сервере")
class RecipeCase(test_backup.ServerCase):
    def setUp(self):
        self.server = Compose()
        self.addCleanup(self.server.tmp.cleanup)
        self.running = {"web": "running", "db": "running", "cache": "running"}

    def quiet(self, values):
        s = self.server
        self.assertEqual((s.values, s.docker(), s.left), (values, self.running, []))


class CopyTest(RecipeCase):
    def test_order(self):
        s = self.server
        self.ok(s.run("app-backup.sh", "shop"))
        calls = [line.split(" sh -c ")[0] for line in s.calls("pause", "unpause", "exec", "stop", "start")]
        self.assertEqual(calls, ["pause idweb", "exec -e REDISCLI_AUTH idcache", "pause iddb idcache", "unpause iddb idcache idweb"])
        self.assertEqual(s.files(), ["20270101-000001-manual.data.tar.gz", "20270101-000001-manual.db.tar.gz"])
        with tarfile.open(os.path.join(s.backups, s.files()[1])) as tar:
            self.assertEqual([n for n in tar.getnames() if n.endswith("value")], ["shop_pg/_data/value", "shop_cache/_data/value"])
            self.assertEqual(tar.extractfile("shop_cache/_data/value").read().decode(), "сохранено")
        self.assertEqual(s.report(), ("manual", {"db": ("done", ""), "data": ("done", ""), "uploads": ("absent", "")}))
        self.quiet(["прежнее", "прежнее"])

    def test_restarting_service_is_stopped_for_a_while(self):
        s = self.server
        s.docker(web={"status": "restarting"})
        self.ok(s.run("app-backup.sh", "shop"))
        self.assertEqual([c for c in s.calls("stop", "start", "pause")], ["stop idweb", "pause iddb idcache", "start idweb"])
        self.quiet(["прежнее", "прежнее"])

    def test_cut_while_a_service_is_stopping(self):
        """Копию остановили, когда Docker ещё гасил службу, которая ходит по кругу. Поднять её надо после того, как она погаснет."""
        s = self.server
        s.docker(web={"status": "restarting"})
        s.write(os.path.join(s.fake, "cut"), "")
        self.assertEqual(s.run("app-backup.sh", "shop").returncode, 143)
        self.assertEqual([c for c in s.calls("stop", "start")], ["stop idweb", "start idweb", "start idweb"])
        self.quiet(["прежнее", "прежнее"])

    def test_service_that_woke_up(self):
        s = self.server
        wakes = '#!/bin/bash\n[[ -e $FAKE/woke ]] || { %s; touch "$FAKE/wakes"; docker pause idweb; } >/dev/null\nexec /usr/bin/tar "$@"\n'
        s.write(os.path.join(s.root, "bin/tar"), wakes % 'touch "$FAKE/woke"', 0o755)
        self.assertIn("проснулась, пока снималась копия, пробуем ещё раз", self.ok(s.run("app-backup.sh", "shop")).stdout)
        self.quiet(["прежнее", "прежнее"])
        s.write(os.path.join(s.root, "bin/tar"), wakes % ":", 0o755)
        os.unlink(os.path.join(s.fake, "woke"))
        before = s.files()
        self.failed(s.run("app-backup.sh", "shop"), "служба проснулась, пока снималась копия")
        self.assertEqual(s.files(), before)

    def test_mark_from_the_future(self):
        s = self.server
        s.write(os.path.join(s.backups, ".last"), f"{int(time.time()) + 10 * 86400} full\n")
        self.ok(s.run("app-backup.sh", "shop", "--nightly"))
        self.assertEqual(len(s.files()), 2)
        self.assertIn("уже есть", self.ok(s.run("app-backup.sh", "shop", "--nightly")).stdout)

    def test_rotation_keeps_whole_copies(self):
        s = self.server
        for kind, times in (("--nightly", 1), ("--before-deploy", 5), ("", 9)):
            for _ in range(times):
                self.ok(s.run("app-backup.sh", "shop", *filter(None, [kind])))
        self.assertEqual((len(s.files()), len(s.files("before-deploy"))), (2 * (1 + 7), 2 * 3))
        self.assertIn("20270101-000001.db.tar.gz", s.files(), "ручные и предварительные копии ночную не вытесняют")

    def test_second_copy_in_a_night(self):
        s = self.server
        s.write(os.path.join(s.fake, "free"), str(100 << 30))
        out, parts = s.parts(AIRLOK_NIGHTLY="1")
        self.ok(out)
        self.assertEqual({k: v[0] for k, v in parts.items()}, {"db": "done", "data": "done", "uploads": "absent"})
        self.assertEqual(sorted(os.listdir(s.store)), ["data.tar.gz", "db.sql.gz"])
        self.assertIn("уже есть", self.ok(s.run("app-backup.sh", "shop", "--nightly")).stdout)
        self.assertEqual(len(s.files()), 2)

    def test_redis_without_password(self):
        """Настоящий сценарий сохранения с поддельным redis-cli: на пустой пароль он жалуется перед каждым ответом."""
        s = self.server
        os.makedirs(os.path.join(s.fake, "redis"))
        s.write(os.path.join(s.fake, "redis/redis-cli"), """#!/bin/bash
[[ -z ${REDISCLI_AUTH+x} ]] || echo "AUTH failed: ERR AUTH <password> called without any password configured"
case "$*" in
*"CONFIG GET save") printf 'save\\n3600 1\\n' ;;
*"CONFIG GET appendonly") printf 'appendonly\\nno\\n' ;;
*SAVE) echo OK; echo SAVE >>"$FAKE/calls" ;;
esac
""", 0o755)
        self.assertNotIn("не сохранила", self.ok(s.run("app-backup.sh", "shop")).stdout)
        self.assertIn("SAVE", s.calls("SAVE"))

    def test_volume_that_disappeared(self):
        s = self.server
        shutil.rmtree(os.path.join(s.volumes, "shop_pg"))
        out = self.ok(s.run("app-backup.sh", "shop"))
        self.assertIn("в копию не вошло: pg — на сервере нет этих данных", out.stdout)
        self.assertEqual(s.report()[1]["db"][0], "done", "остальные базы сохранены")

    def test_folder_from_environment_is_not_ours(self):
        s = self.server
        mine = os.path.join(s.root, "mine")
        os.makedirs(mine)
        self.ok(s.run("app-backup.sh", "shop", WORK=mine))
        self.assertTrue(os.path.isdir(mine))

    def test_upload_that_failed(self):
        s = self.server
        s.write(os.path.join(s.fake, "no-put-data.tar.gz"), "")
        out, parts = s.parts()
        self.failed(out, "не удалось выгрузить")
        self.assertEqual((parts["db"][0], parts["data"]), ("done", ("failed", "не удалось передать в хранилище Airlok")))
        self.assertEqual(len(s.files()), 2, "на сервере копия осталась целой")

    def change(self, was, now):
        path = os.path.join(self.server.recipes, "volumes.sh")
        text = self.server.whole(path)
        self.assertIn(was, text)
        self.server.write(path, text.replace(was, now), 0o755)

    def test_straight_from_the_disk(self):
        """Рабочему файлу места нет, и копия сжимается, пока приложение заморожено."""
        s = self.server
        self.change("if [[ $mode == raw ]]; then", "if false; then")
        self.ok(s.run("app-backup.sh", "shop"))
        self.assertEqual({k: v[0] for k, v in s.report()[1].items()}, {"db": "done", "data": "done", "uploads": "absent"})
        s.write(os.path.join(s.volumes, "shop_files/_data/photo"), os.urandom(50000).hex())
        self.change("${STORE:-0} && room > STORE_MAX[$1])); then room=${STORE_MAX[$1]}", "1)); then room=20480")
        self.assertIn("в копию не вошло: files (1 МБ) — больше предела для копии", s.run("app-backup.sh", "shop").stdout)
        self.assertEqual(s.report()[1]["data"][0], "too_big", "и повторять незачем")
        self.change("volumes_seconds() { echo ", "volumes_seconds() { echo 0; }; was() { echo ")
        self.failed(s.run("app-backup.sh", "shop"), "не успели за две минуты")
        self.quiet(["прежнее", "прежнее"])

    def test_no_room(self):
        s = self.server
        s.write(os.path.join(s.fake, "free"), "100")
        self.failed(s.run("app-backup.sh", "shop"), "на сервере не хватило места")
        self.quiet(["прежнее", "прежнее"])
        self.assertEqual(s.files(), [])


class RestoreTest(RecipeCase):
    def copied(self):
        self.server.copy()
        self.server.set("новое")

    def test_restore_and_undo(self):
        s = self.server
        self.copied()
        self.assertIn("Готово: данные восстановлены, приложение работает", self.ok(s.run("app-data.sh", "restore-local", "shop")).stdout)
        self.quiet(["прежнее", "прежнее"])
        self.assertIn("Готово: прежние данные возвращены", self.ok(s.run("app-data.sh", "undo", "shop")).stdout)
        self.quiet(["новое", "новое"])
        self.ok(s.run("app-data.sh", "undo", "shop"))
        self.quiet(["прежнее", "прежнее"])
        os.utime(os.path.join(s.shared, "undo.json"), (0, 0))
        self.ok(s.run("app-backup.sh", "shop"))
        self.failed(s.run("app-data.sh", "undo", "shop"), "возвращать нечего")
        self.assertFalse(os.path.exists(os.path.join(s.volumes, "shop_pg/airlok-previous")), "через сутки прежние данные место не занимают")

    def test_second_restore_keeps_what_was_before_the_first(self):
        s = self.server
        s.set("позавчера")
        s.copy("20270101-000001")
        s.set("вчера")
        s.copy("20270101-000002")
        s.set("сегодня")
        self.ok(s.run("app-data.sh", "restore-local", "shop", "20270101-000002"))
        self.assertIn("рядом остались данные, которые были до первого восстановления", self.ok(s.run("app-data.sh", "restore-local", "shop", "20270101-000001")).stdout)
        self.quiet(["позавчера"] * 2)
        self.assertIn("та же команда поставит их снова", self.ok(s.run("app-data.sh", "undo", "shop")).stdout)
        self.quiet(["сегодня"] * 2)
        self.assertIn("Готово: снова поставлены данные из копии, приложение работает. Прежние отложены", self.ok(s.run("app-data.sh", "undo", "shop")).stdout)
        self.quiet(["позавчера"] * 2)
        self.ok(s.run("app-data.sh", "undo", "shop"))
        self.ok(s.run("app-data.sh", "restore-local", "shop", "20270101-000002"))
        self.ok(s.run("app-data.sh", "undo", "shop"))
        self.quiet(["сегодня"] * 2)

    def test_no_room_for_the_journal(self):
        """Распакованное заняло весь диск, и шаг записать некуда. Сначала уходит оно, а службы запускаются всё равно."""
        s = self.server
        s.set("битые")
        self.ok(s.run("app-backup.sh", "shop"))
        s.set("новое")
        path = os.path.join(s.recipes, "volumes.sh")
        s.write(path, s.whole(path).replace("volumes_journal() { ", 'volumes_journal() { [[ $1 != start ]] || return 1; '), 0o755)
        self.failed(s.run("app-data.sh", "restore-local", "shop"), "база не открыла эти файлы")
        self.quiet(["новое"] * 2)

    def test_stopped_after_replacing(self):
        """Данные уже новые: оборванная проверка сайта — не повод сказать «данные остались прежними»."""
        s = self.server
        self.copied()
        hook = {"BASH_ENV": os.path.join(s.root, "hook.sh"), "KILL_SIG": str(int(signal.SIGTERM))}
        out = self.ok(s.run("app-data.sh", "restore-local", "shop", ARM_ON="volumes_site 180", KILL_AT="3", **hook))
        self.assertIn("Готово: данные восстановлены, но проверить, работает ли с ними приложение, не успели", out.stdout)
        self.quiet(["прежнее"] * 2)
        out = s.run("app-data.sh", "undo", "shop", ARM_ON="volumes_stop", KILL_AT="3", **hook)
        self.assertEqual((out.returncode, "Готово" in out.stdout), (143, False), out.stdout)
        self.quiet(["прежнее"] * 2)

    def test_folder_of_volume_was_erased(self):
        """Docker помнит том по имени и папку для него заново не создаёт."""
        s = self.server
        self.copied()
        s.write(os.path.join(s.fake, "remembers"), "")
        shutil.rmtree(os.path.join(s.volumes, "shop_files"))
        self.ok(s.run("app-data.sh", "restore-local", "shop"))
        self.quiet(["прежнее"] * 2)

    def test_base_that_looks_in_another_folder(self):
        s = self.server
        s.write(os.path.join(s.volumes, "shop_pg/_data/PG_VERSION"), "16")
        self.copied()
        s.write(os.path.join(s.fake, "pgdata"), "")
        self.failed(s.run("app-data.sh", "restore-local", "shop"), "завёл новую пустую базу в pg/pgdata")
        self.assertEqual(s.values, ["новое"] * 2)

    def test_all_reasons_are_said(self):
        s = self.server
        self.copied()
        volumes.save({"services": {"web": {}, "db": {"environment": {"POSTGRES_PASSWORD": "другой"}}}}, os.path.join(s.app, "compose.yml"))
        s.write(os.path.join(s.fake, "code"), "000")
        s.write(os.path.join(s.recipes, "volumes.sh"), s.whole(os.path.join(s.recipes, "volumes.sh")).replace("volumes_site 180", "volumes_site 0"), 0o755)
        out = self.ok(s.run("app-data.sh", "restore-local", "shop")).stdout
        self.assertRegex(out, "Готово: данные восстановлены, но сайт с ними не отвечает: сайт не ответил; с тех пор изменились db/POSTGRES_PASSWORD.*Прежние данные целы ещё сутки")

    def test_site_that_does_not_answer(self):
        """Восстановление остаётся: человек мог звать его ради самих данных. Переезд — возвращается."""
        s = self.server
        self.copied()
        s.write(os.path.join(s.fake, "code"), "500")
        for name, was, now in (("volumes.sh", "volumes_site 180", "volumes_site 0"), ("volumes.sh", "volumes_site 300", "volumes_site 0")):
            s.write(os.path.join(s.recipes, name), s.whole(os.path.join(s.recipes, name)).replace(was, now), 0o755)
        out = self.ok(s.run("app-data.sh", "restore-local", "shop"))
        self.assertIn("но сайт с ними не отвечает: сайт отвечает кодом 500. Прежние данные целы ещё сутки", out.stdout)
        self.quiet(["прежнее", "прежнее"])
        self.ok(s.run("app-data.sh", "undo", "shop"))
        s.parts()
        self.failed(s.run("app-data.sh", "import", "shop", AIRLOK_VOLUMES="1"), "приложение не заработало: сайт отвечает кодом 500. Вернули прежние данные")
        self.quiet(["новое", "новое"])

    def test_base_that_does_not_open_files(self):
        s = self.server
        s.set("битые")
        self.ok(s.run("app-backup.sh", "shop"))
        s.set("новое")
        self.failed(s.run("app-data.sh", "restore-local", "shop"), "база не открыла эти файлы")
        self.quiet(["новое", "новое"])

    def test_refused_before_stop(self):
        s = self.server
        self.copied()
        s.calls("stop")
        s.docker(uploader={"status": "running", "starts": 1, "count": 0, "volume": "files"})
        self.failed(s.run("app-data.sh", "restore-local", "shop"), "контейнер, запущенный не Airlok: shop_uploader")
        self.failed(s.run("app-data.sh", "restore-local", "shop", "20260101-000000"), "копии 20260101-000000 на сервере нет")
        self.failed(s.run("app-data.sh", "restore-local", "shop", "../../x"), "некорректное имя копии")
        self.failed(s.run("app-data.sh", "import", "shop"), "не умеет перевозить")
        s.write(os.path.join(s.shared, "switching"), "")
        self.failed(s.run("app-data.sh", "restore-local", "shop"), "публикация или перезапуск оборвались")
        self.assertEqual([c for c in s.calls("stop", "pause", "compose") if " stop" in c or "pause" in c], [])

    def test_reader_does_not_keep_the_app_down(self):
        """Чужая программа копий читает том: до остановки её видно, а появилась позже — возврату она не мешает."""
        s = self.server
        s.docker(backup={"status": "running", "starts": 1, "count": 0, "volume": "pg", "reads": True})
        self.copied()
        s.calls("stop")
        self.failed(s.run("app-data.sh", "restore-local", "shop"), "контейнер, запущенный не Airlok: shop_backup")
        self.assertEqual([c for c in s.calls("stop", "pause", "compose") if " stop" in c], [])
        s.docker(backup={"status": "exited"})
        s.write(os.path.join(s.fake, "joins"), "")
        self.failed(s.run("app-data.sh", "restore-local", "shop"), "контейнер, запущенный не Airlok: shop_reader")
        self.assertEqual((s.values, {name: s.docker()[name] for name in self.running}, s.left), (["новое", "новое"], self.running, []))

    def test_move_cut_while_services_are_stopping(self):
        """Перенос остановили, когда Docker ещё гасил службы: одного запуска мало, до него они не дошли."""
        s = self.server
        s.write(os.path.join(s.fake, "cut"), "")
        self.assertEqual(s.run("app-data.sh", "export", "shop", AIRLOK_VOLUMES="1").returncode, 143)
        self.assertEqual(len([c for c in s.calls("compose") if " up -d" in c]), 2)
        self.quiet(["прежнее", "прежнее"])
        self.assertFalse(os.path.exists(os.path.join(s.shared, "held")))

    def test_bot_after_a_failed_move(self):
        """Боту велели закончить, и он вышел без ошибки. Возврат старого места запускает и его."""
        s = self.server
        path = os.path.join(s.shared, "parts.json")
        parts = volumes.load(path)
        parts["services"]["web"]["once"] = True
        volumes.save(parts, path)
        self.ok(s.run("app-data.sh", "export", "shop", AIRLOK_VOLUMES="1"))
        self.assertTrue(os.path.exists(os.path.join(s.shared, "moved-out")))
        self.ok(s.run("app-data.sh", "resume", "shop"))
        self.assertEqual(volumes.load(path)["done"], [])
        self.assertIn(" web", [c for c in s.calls("compose") if " up " in c][-1])
        self.assertFalse(os.path.exists(os.path.join(s.shared, "moved-out")))

    def test_move(self):
        s = self.server
        path = os.path.join(s.root, "parts")
        self.assertIn("приложение остановлено", self.ok(s.run("app-data.sh", "export", "shop", AIRLOK_VOLUMES="1", AIRLOK_PARTS_FILE=path)).stdout)
        self.assertEqual(set(s.docker().values()), {"exited"})
        found = [json.loads(line) for line in s.read(path).splitlines()]
        self.assertEqual({p["part"]: (p["status"], p["what"]) for p in found}, {"db": ("done", "volumes"), "data": ("done", "volumes")})
        self.assertIn("снова запущено", self.ok(s.run("app-data.sh", "resume", "shop")).stdout)
        s.set("пустое")
        self.assertIn("Готово: данные перенесены, приложение работает", self.ok(s.run("app-data.sh", "import", "shop", AIRLOK_VOLUMES="1")).stdout)
        self.quiet(["прежнее", "прежнее"])

    def test_too_big_to_move(self):
        """Больше предела хранилища: узнаём это, пока службы работают."""
        s = self.server
        path = os.path.join(s.recipes, "volumes.sh")
        s.write(path, re.sub(r"(?m)^SEND_MAX=.*$", "SEND_MAX=1000000", s.whole(path)), 0o755)
        big = os.path.join(s.volumes, "shop_files/_data/big")
        with open(big, "wb") as f:
            f.write(os.urandom(3 << 20))
        self.failed(s.run("app-data.sh", "export", "shop", AIRLOK_VOLUMES="1"), "не переедет часть данных, кроме баз: в сжатом виде больше 5 ГБ")
        self.assertEqual((s.docker(), [c for c in s.calls("compose") if " stop" in c]), (self.running, []))
        self.assertFalse(os.path.exists(os.path.join(s.shared, "moved-out")))
        with open(big, "wb") as f:
            f.write(b"a" * (3 << 20))
        self.ok(s.run("app-data.sh", "export", "shop", AIRLOK_VOLUMES="1"))

    def test_stopped_anywhere(self):
        """Обрыв на любой команде замены: после recover данные либо целиком прежние, либо целиком новые, и службы работают."""
        def attempt(op, sig, at):
            server = Compose()
            with server.tmp:
                server.copy()
                server.set("новое")
                hook = {"BASH_ENV": os.path.join(server.root, "hook.sh"), "ARM_ON": "volumes_alive" if op == "restore-local" else "freeze", "KILL_AT": str(at), "KILL_SIG": str(int(sig))}
                out = server.run("app-backup.sh" if op == "copy" else "app-data.sh", *([] if op == "copy" else [op]), "shop", **hook)
                again = server.run("app-data.sh", "recover", "shop")
                return op, sig, at, out, again, server.values, server.docker(), server.left

        points = [("restore-local", sig, at) for sig, step in ((signal.SIGKILL, 8), (signal.SIGTERM, 15)) for at in range(1, 200, step)] + [("copy", signal.SIGKILL, at) for at in range(1, 90, 11)]
        outcomes = set()
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            for op, sig, at, out, again, values, state, left in pool.map(lambda a: attempt(*a), points):
                with self.subTest(op=op, sig=sig, at=at, log=out.stdout[-300:] + out.stderr[-300:]):
                    self.ok(again)
                    self.assertIn(values, (["прежнее"] * 2, ["новое"] * 2) if op != "copy" else (["новое"] * 2,))
                    self.assertEqual((state, [name for name in left if not re.search(r"\.(part|raw)$", name)]), (self.running, []))
                    outcomes.add((op, values[0]))
        self.assertEqual(outcomes, {("restore-local", "прежнее"), ("restore-local", "новое"), ("copy", "новое")})


if __name__ == "__main__":
    unittest.main()
