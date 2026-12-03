import datetime
import json
import os
import sys
import tempfile
import unittest
import zoneinfo
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes"))
import aiauto  # noqa: E402

UTC = datetime.timezone.utc
MSK = zoneinfo.ZoneInfo("Europe/Moscow")


def at(s):
    return datetime.datetime.strptime(s, "%Y-%m-%d %H:%M").replace(tzinfo=UTC)


class CronTest(unittest.TestCase):
    def test_fields(self):
        c = aiauto.parse_cron("*/15 9-18 * * 1-5")
        self.assertEqual(c[0], {0, 15, 30, 45})
        self.assertEqual(c[1], set(range(9, 19)))
        self.assertEqual(aiauto.parse_cron("@daily")[:2], ({0}, {0}))
        self.assertEqual(aiauto.parse_cron("0 0 * * 7")[4], {0}, "7 — тоже воскресенье")
        for bad in ("* * * *", "60 * * * *", "*/0 * * * *", "a b c d e", "0 25 * * *"):
            with self.assertRaises(ValueError, msg=bad):
                aiauto.parse_cron(bad)

    def test_matches_in_timezone(self):
        c = aiauto.parse_cron("0 9 * * *")
        self.assertTrue(aiauto.matches(c, at("2026-12-03 06:00").astimezone(MSK)), "09:00 по Москве — 06:00 UTC")
        self.assertFalse(aiauto.matches(c, at("2026-12-03 09:00").astimezone(MSK)))

    def test_day_of_month_or_weekday(self):
        c = aiauto.parse_cron("0 0 13 * 5")
        self.assertTrue(aiauto.day_matches(c, datetime.date(2026, 12, 13)), "13-е, хоть и не пятница")
        self.assertTrue(aiauto.day_matches(c, datetime.date(2026, 12, 4)), "пятница, хоть и не 13-е")
        self.assertFalse(aiauto.day_matches(c, datetime.date(2026, 12, 5)))

    def test_next_run(self):
        c = aiauto.parse_cron("30 9 * * 1-5")
        nxt = aiauto.next_run(c, at("2026-12-04 07:00"), MSK)  # пятница, 10:00 по Москве
        self.assertEqual(nxt, datetime.datetime(2026, 12, 7, 9, 30, tzinfo=MSK), "следующий будний — понедельник")
        self.assertIsNone(aiauto.next_run(aiauto.parse_cron("0 0 31 2 *"), at("2026-12-04 07:00"), UTC))


class FilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        os.makedirs(os.path.join(self.home, "projects", "shop"))

    def tearDown(self):
        self.tmp.cleanup()

    def spec(self, name, **fields):
        path = os.path.join(self.home, "automations", name)
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, "automation.json"), "w", encoding="utf-8") as f:
            json.dump(fields, f)

    def test_validate(self):
        v = aiauto.validate(self.home, "x", {"run": "echo hi", "schedule": "0 9 * * *", "timezone": "Europe/Moscow", "project": "shop"})
        self.assertEqual((v["kind"], v["timeout"], v["enabled"], v["title"]), ("script", 30, True, "x"))
        self.assertEqual(aiauto.validate(self.home, "x", {"prompt": "сводка"})["timeout"], 60)
        for bad in ({}, {"run": "a", "prompt": "b"}, {"run": "a", "timezone": "Марс/Олимп"}, {"run": "a", "project": "nope"},
                    {"run": "a", "timeout_minutes": 0}, {"run": "a", "enabled": "yes"}, {"prompt": "a", "model": "gpt"},
                    {"run": "a", "schedule": "каждый день"}):
            with self.assertRaises((ValueError, RuntimeError), msg=bad):
                aiauto.validate(self.home, "x", bad)

    def test_due_once_per_minute_and_no_long_catch_up(self):
        self.spec("daily", run="true", schedule="0 9 * * *", timezone="Europe/Moscow")
        self.spec("off", run="true", schedule="* * * * *", enabled=False)
        self.spec("manual", run="true")
        self.spec("broken", run="true", schedule="nope")
        self.assertEqual(aiauto.due(self.home, at("2026-12-03 05:59")), [])
        self.assertEqual([d["name"] for d in aiauto.due(self.home, at("2026-12-03 06:00"))], ["daily"])
        self.assertEqual(aiauto.due(self.home, at("2026-12-03 06:00")), [], "та же минута — второй раз не запускаем")
        self.assertEqual(aiauto.due(self.home, at("2026-12-04 06:20")), [], "проверок не было сутки — 09:00 уже вне окна в 10 минут")
        with open(os.path.join(self.home, "automations", "README.md"), encoding="utf-8") as f:
            self.assertIn("automation.json", f.read(), "README для Claude агент кладёт сам")

    def test_due_catches_a_missed_minute(self):
        self.spec("daily", run="true", schedule="0 9 * * *", timezone="Europe/Moscow")
        aiauto.due(self.home, at("2026-12-03 05:58"))
        self.assertEqual([d["name"] for d in aiauto.due(self.home, at("2026-12-03 06:02"))], ["daily"], "таймер опоздал на пару минут")

    def test_script_run_and_listing(self):
        self.spec("hello", title="Привет", run='echo "$AUTOMATION"; echo итог; exit 3', schedule="*/5 * * * *")
        with mock.patch.object(aiauto.aiterm, "env_for", return_value={"PATH": os.environ["PATH"], "HOME": self.home}):
            aiauto.run(self.home, "hello", "20261203T090000Z", "default")
        run = aiauto.read_run(self.home, "hello", "20261203T090000Z")
        self.assertEqual((run["status"], run["code"], run["summary"]), ("failed", 3, "итог"))
        with open(os.path.join(self.home, "automations", "hello", "runs", "20261203T090000Z.log"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "hello\nитог\n")
        self.spec("bad", run="a", prompt="b")
        items = {i["name"]: i for i in aiauto.listing(self.home, at("2026-12-03 09:01"))}
        self.assertEqual(items["hello"]["title"], "Привет")
        self.assertEqual(items["hello"]["next_at"], "2026-12-03T09:05:00Z")
        self.assertEqual(items["hello"]["runs"][0]["status"], "failed")
        self.assertNotIn("pid", items["hello"]["runs"][0])
        self.assertIn("ровно одно", items["bad"]["error"])

    def test_script_timeout(self):
        self.spec("slow", run="sleep 5", timeout_minutes=1)
        auto = aiauto.validate(self.home, "slow", {"run": "sleep 5", "timeout_minutes": 1})
        auto["timeout"] = 0.01
        data = {"id": "20261203T090000Z"}
        os.makedirs(aiauto.runs_dir(self.home, "slow"), exist_ok=True)
        with mock.patch.object(aiauto.aiterm, "env_for", return_value={"PATH": os.environ["PATH"], "HOME": self.home}):
            aiauto.run_script(self.home, auto, data, os.path.join(aiauto.runs_dir(self.home, "slow"), "x.log"))
        self.assertEqual(data["status"], "timeout")

    def test_lost_run(self):
        self.assertEqual(aiauto.run_view({"id": "r", "status": "running", "pid": 999999})["status"], "lost")
        self.assertEqual(aiauto.run_view({"id": "r", "status": "running", "pid": os.getpid()})["status"], "running")

    def test_enable_and_remove(self):
        self.spec("job", run="true", schedule="@daily", note="своё поле")
        aiauto.set_enabled(self.home, "job", False)
        raw, _ = aiauto.load_spec(self.home, "job")
        self.assertEqual(raw, {"run": "true", "schedule": "@daily", "note": "своё поле", "enabled": False}, "чужие поля остаются")
        aiauto.remove(self.home, "job")
        self.assertFalse(os.path.exists(os.path.join(self.home, "automations", "job")))
        with self.assertRaises(RuntimeError):
            aiauto.remove(self.home, "job")

    def test_symlinked_spec_is_refused(self):
        os.makedirs(os.path.join(self.home, "automations", "evil"))
        os.symlink("/etc/hostname", os.path.join(self.home, "automations", "evil", "automation.json"))
        self.assertIn("ссылка", aiauto.load_spec(self.home, "evil")[1])

    def test_prune_keeps_recent(self):
        self.spec("p", run="true")
        os.makedirs(aiauto.runs_dir(self.home, "p"))
        for i in range(aiauto.MAX_RUNS_KEPT + 3):
            aiauto.write_run(self.home, "p", {"id": f"202612{i + 1:02d}T000000Z", "status": "success"})
        aiauto.prune(self.home, "p")
        ids = aiauto.run_ids(self.home, "p")
        self.assertEqual(len(ids), aiauto.MAX_RUNS_KEPT)
        self.assertEqual(ids[0], f"202612{aiauto.MAX_RUNS_KEPT + 3:02d}T000000Z")


if __name__ == "__main__":
    unittest.main()
