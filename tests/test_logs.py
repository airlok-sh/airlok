"""Отправка вывода приложений в дашборд: python3 -m unittest discover tests"""
import http.server
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
spec = importlib.util.spec_from_file_location("logs", os.path.join(RECIPES, "logs.py"))
logs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(logs)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class ParseTest(unittest.TestCase):
    def test_docker_timestamps(self):
        ts, ns, text = logs.parse_line("2026-10-27T10:00:00.123456789Z GET / 200\n")
        self.assertEqual((ts, text), ("2026-10-27T10:00:00.123456789Z", "GET / 200"))
        self.assertEqual(ns % 10**9, 123456789)
        # Docker отрезает нули в конце долей секунды: сравнивать строки нельзя.
        self.assertLess(logs.parse_line("2026-10-27T10:00:00.9Z a")[1], logs.parse_line("2026-10-27T10:00:01Z b")[1])
        self.assertEqual(logs.parse_line("2026-10-27T10:00:00.5Z ")[2], "")
        self.assertIsNone(logs.parse_line("не время строка"))

    def test_since_round_trip(self):
        ns = logs.parse_ts("2026-10-27T10:00:00.000000042Z")
        self.assertTrue(logs.docker_since(ns).endswith(".000000042"))

    def test_response(self):
        apps, live = logs.parse_response(json.dumps({"apps": ["blog", "../x", 5], "live": ["blog", "shop"]}))
        self.assertEqual((apps, live), ({"blog"}, {"blog"}), "чужие имена и live без включённых логов отбрасываются")
        self.assertIsNone(logs.parse_response(b"<html>"))
        self.assertIsNone(logs.parse_response(b"[]"))


class BufferTest(unittest.TestCase):
    def test_mask_lifetime(self):
        buf = logs.Buffer()
        with mock.patch.object(logs, "Mask", wraps=logs.Mask) as create:
            first = buf.mask("shop")
            first.add_container("c1", ["TOKEN=old-secret-1234"])
            buf.add("shop", "t", "stdout", "old-secret-1234")
            self.assertEqual(buf.take_batch()[0]["line"], "[скрыто]")
            create.assert_called_once_with("shop")
            buf.keep(set(), {"shop"})
            self.assertIs(buf.mask("shop"), first)
            buf.keep(set())
            self.assertFalse(buf.masks)
            self.assertFalse(buf.tokens)
            fresh = buf.mask("shop")
            self.assertIsNot(fresh, first)
            fresh.add_container("c2", ["TOKEN=new-secret-1234"])
            buf.add("shop", "t", "stdout", "new-secret-1234")
            self.assertEqual(buf.take_batch()[0]["line"], "[скрыто]")

    def test_secrets_are_hidden_before_cutting(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "shop", "shared"))
            with open(os.path.join(root, "shop", "shared", "user.env"), "w", encoding="utf-8") as f:
                f.write("KEY=secret-value-0123\n")
            buf = logs.Buffer()
            buf.masks["shop"] = logs.Mask("shop", root=root)
            buf.add("shop", "t", "stdout", "x" * (logs.MAX_LINE - 5) + "secret-value-0123 хвост")
            buf.add("shop", "t", "stdout", "x" * (logs.MAX_LINE - 7) + "secret-")
            buf.add("shop", "t", "stdout", "короткая secret-")
            buf.add("blog", "t", "stdout", "secret-value-0123")
            lines = [e["line"] for e in buf.take_batch()]
        self.assertEqual(lines[0], "x" * (logs.MAX_LINE - 5) + "[скры", "на обрезе нет половины секрета")
        self.assertEqual(lines[1], "x" * (logs.MAX_LINE - 7) + "[скрыто"[:7])
        self.assertEqual(lines[2:], ["короткая secret-", "secret-value-0123"], "чужое приложение этих переменных не знает")
        self.assertTrue(all(len(line) <= logs.MAX_LINE for line in lines))

    def test_container_env(self):
        with mock.patch.object(logs.subprocess, "run", return_value=mock.Mock(stdout='["KEY=old-value-012345"]\n')):
            self.assertEqual(logs.container_env("c1"), ["KEY=old-value-012345"])
        with mock.patch.object(logs.subprocess, "run", side_effect=logs.subprocess.CalledProcessError(1, "docker")):
            self.assertEqual(logs.container_env("c1"), [])

    def test_rate_limit_reports_skipped(self):
        clock = Clock()
        buf = logs.Buffer(clock)
        for i in range(logs.BURST + 50):
            buf.add("spam", "t", "stdout", str(i))
        buf.add("calm", "t", "stdout", "ok")
        batch = buf.take_batch()
        self.assertEqual(sum(1 for e in batch if e["app"] == "spam" and e["stream"] == "stdout"), logs.BURST)
        note = [e for e in batch if e["stream"] == "system"]
        self.assertEqual(len(note), 1)
        self.assertIn("пропущено строк вывода: 50", note[0]["line"])
        self.assertIn("calm", {e["app"] for e in batch}, "спам одного приложения не мешает другим")
        clock.t += 1
        for _ in range(logs.RATE + 10):
            buf.add("spam", "t", "stdout", "x")
        self.assertEqual(len([e for e in buf.take_batch() if e["stream"] == "stdout"]), logs.RATE, "за секунду пополняется RATE строк")

    def test_batch_limits_and_requeue(self):
        buf = logs.Buffer(Clock())
        line = "x" * 4000
        for _ in range(400):
            buf.add("a", "t", "stdout", line)
        first = buf.take_batch()
        self.assertLessEqual(sum(logs.Buffer.weight(e) for e in first), logs.MAX_BATCH_BYTES)
        self.assertGreater(len(buf), 0)
        buf.requeue(first)
        again = buf.take_batch()
        self.assertEqual(again, first, "неотправленная пачка уходит первой и в том же порядке")

    def test_overflow_drops_oldest(self):
        clock = Clock()
        buf = logs.Buffer(clock)
        line = "y" * logs.MAX_LINE
        n = logs.MAX_BUFFER_BYTES // logs.Buffer.weight({"line": line}) + 10
        for i in range(n):
            # Медленнее лимита строк в секунду: переполняется именно буфер.
            clock.t += 0.01
            buf.add("a", str(i), "stdout", line)
        self.assertLessEqual(buf.size, logs.MAX_BUFFER_BYTES)
        batch = buf.take_batch()
        self.assertNotEqual(batch[0]["ts"], "0", "выброшены самые старые")
        while len(buf):
            batch += buf.take_batch()
        notes = [e["line"] for e in batch if e["stream"] == "system"]
        self.assertEqual(len(notes), 1)
        self.assertIn("не сохранилось строк вывода: 10", notes[0])

    def test_long_line_is_cut(self):
        buf = logs.Buffer(Clock())
        buf.add("a", "t", "stdout", "z" * (logs.MAX_LINE * 2))
        self.assertEqual(len(buf.take_batch()[0]["line"]), logs.MAX_LINE)


class FollowerReadTest(unittest.TestCase):
    def follower(self, after=0):
        # Без docker: читаем подготовленный вывод так же, как вывод docker logs.
        f = logs.Follower.__new__(logs.Follower)
        f.app, f.cid, f.service, f.buf = "blog", "c1", "", logs.Buffer(Clock())
        f.after = {"stdout": after, "stderr": after}
        f.lock = threading.Lock()
        return f

    def test_streams_have_own_boundaries(self):
        f = self.follower()
        f.read(io.BytesIO(b"2026-10-27T10:00:01Z late\n2026-10-27T10:00:02Z later\n"), "stdout")
        f.read(io.BytesIO(b"2026-10-27T10:00:00.5Z early error\n"), "stderr")
        lines = [(e["stream"], e["line"]) for e in f.buf.take_batch()]
        self.assertIn(("stderr", "early error"), lines, "строка stderr раньше прочитанных stdout не теряется")
        self.assertEqual(f.position(), logs.parse_ts("2026-10-27T10:00:02Z"))

    def test_unreadable_variables_do_not_stop_reading(self):
        f = self.follower()
        mask = f.buf.masks["blog"] = mock.Mock(side_effect=[FileNotFoundError(2, "нет файла"), PermissionError(13, "нельзя"), "дальше"])
        f.read(io.BytesIO(b"2026-10-27T10:00:01Z secret-1\n2026-10-27T10:00:02Z secret-2\n2026-10-27T10:00:03Z next\n"), "stdout")
        lines = [e["line"] for e in f.buf.take_batch()]
        self.assertEqual(mask.call_count, 3)
        self.assertEqual(lines[2], "дальше")
        self.assertTrue(all(line.startswith("строка скрыта") for line in lines[:2]), lines)

    def test_since_boundary_is_skipped(self):
        f = self.follower(after=logs.parse_ts("2026-10-27T10:00:01Z"))
        f.service = "db"
        f.read(io.BytesIO(b"2026-10-27T10:00:01Z sent\n2026-10-27T10:00:01.1Z new\nbroken\n"), "stdout")
        self.assertEqual([e["line"] for e in f.buf.take_batch()], ["[db] new"])


class DashboardTest(unittest.TestCase):
    def test_post_reuses_connection(self):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, self.headers["Authorization"], len(body["entries"]), self.client_address[1]))
                out = json.dumps({"apps": ["blog"], "live": []}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            dash = logs.Dashboard("http://127.0.0.1:%d" % srv.server_port, "airlok_srv_x")
            code, data = dash.post([{"app": "blog", "ts": "t", "stream": "stdout", "line": "привет"}])
            self.assertEqual(code, 200)
            self.assertEqual(logs.parse_response(data), ({"blog"}, set()))
            dash.post([])
        finally:
            srv.shutdown()
        self.assertEqual([s[:3] for s in seen], [("/agent/v1/logs", "Bearer airlok_srv_x", 1), ("/agent/v1/logs", "Bearer airlok_srv_x", 0)])
        self.assertEqual(seen[0][3], seen[1][3], "одно соединение на все отправки")

    def test_unreachable(self):
        self.assertEqual(logs.Dashboard("http://127.0.0.1:1", "t").post([]), (0, b""))


class FakeFollower:
    def __init__(self, app, cid, service, after):
        self.app, self.cid, self.service, self.after = app, cid, service, after
        self.dead = self.stopped = False

    def alive(self):
        return not self.dead

    def position(self):
        return self.after

    def stop(self):
        self.stopped = True


class ReconcileTest(unittest.TestCase):
    def test_follows_only_enabled_running_containers(self):
        followers, positions, started = {}, {"c2": 77}, []

        def start(app, cid, service, after):
            started.append((app, cid, service, after))
            return FakeFollower(app, cid, service, after)

        running = {"c1": ("blog", "app"), "c2": ("blog", "db"), "c3": ("shop", "app")}
        logs.reconcile({"blog"}, running, followers, positions, start)
        self.assertEqual(sorted(started), [("blog", "c1", "app", 0), ("blog", "c2", "db", 77)])

        # Выкатка пересоздала контейнер, у shop включили логи, контейнер c2 перезапустился.
        followers["c1"].after = 500
        followers["c2"].dead = True
        old = followers["c1"]
        started.clear()
        logs.reconcile({"blog", "shop"}, {"c2": ("blog", "db"), "c4": ("blog", "app"), "c3": ("shop", "app")}, followers, positions, start)
        self.assertTrue(old.stopped)
        self.assertEqual(positions["c1"], 500)
        self.assertEqual(sorted(followers), ["c2", "c3", "c4"])
        self.assertEqual(sorted(s[1] for s in started), ["c2", "c3", "c4"])

        started.clear()
        followers["c3"].after = 900
        logs.reconcile(set(), {"c3": ("shop", "app")}, followers, positions, start)
        self.assertEqual(followers, {}, "логи выключили — читать перестаём")
        self.assertEqual(started, [])
        self.assertEqual(positions["c3"], 900, "пока дашборд не ответил, место не трогаем")

        logs.reconcile(set(), {"c3": ("shop", "app")}, followers, positions, start, off_since=5000)
        self.assertEqual(positions["c3"], 5000, "выключено — место сдвигается на сейчас")
        logs.reconcile({"shop"}, {"c3": ("shop", "app")}, followers, positions, start, off_since=6000)
        self.assertEqual(started, [("shop", "c3", "app", 5000)], "после включения вывод за выключенное время не досылается")

    def test_oneoff_containers_are_skipped(self):
        out = ("a" * 12 + "\tshop\tapp\tFalse\t/srv/apps/shop\n" + "b" * 12 + "\tshop\tapp\tTrue\t/srv/apps/shop\n"
               + "c" * 12 + "\tshop\tdb\t\t/srv/apps/shop\n" + "d" * 12 + "\t../x\tapp\tFalse\t/srv/apps/../x\n")
        self.assertEqual(logs.parse_ps(out), {"a" * 12: ("shop", ""), "c" * 12: ("shop", "db")},
                         "вывод задач и команды перед запуском приходит через очередь файлов")

    def test_foreign_project_is_skipped(self):
        out = ("a" * 12 + "\tshop\tapp\tFalse\t/srv/apps/shop\n" + "b" * 12 + "\tshop\tdb\tFalse\t/home/u/shop\n"
               + "c" * 12 + "\tshop\tbot\tFalse\t\n" + "d" * 12 + "\tshop\tapp\tFalse\n")
        self.assertEqual(logs.parse_ps(out), {"a" * 12: ("shop", "")},
                         "проект с тем же именем из другой папки человек поднял сам — его вывод не наш")

    def test_spool(self):
        spool_dir = os.path.join(tempfile.mkdtemp(), "spool")
        ts = "2026-10-29T09:00:01.000000000Z"
        logs.spool("shop", [{"ts": ts, "stream": "stdout", "line": "[дайджест] готово"},
                            {"ts": ts, "stream": "evil", "line": "x"}, {"ts": "вчера", "stream": "stdout", "line": "x"},
                            {"ts": ts, "stream": "system", "line": 5}, "строка"], spool_dir)
        logs.spool("blog", [{"ts": ts, "stream": "stdout", "line": "логи выключены"}], spool_dir)
        with open(os.path.join(spool_dir, "broken.json"), "w") as f:
            f.write("{")
        buf = logs.Buffer()
        logs.drain_spool({"shop"}, buf, spool_dir)
        self.assertEqual([(e["app"], e["stream"], e["line"]) for e in buf.take_batch()], [("shop", "stdout", "[дайджест] готово")])
        self.assertEqual(os.listdir(spool_dir), [], "разобранные файлы удаляются, и у приложения с выключенными логами тоже")

        with mock.patch.object(logs, "MAX_SPOOL_FILES", 1):
            logs.spool("shop", [], spool_dir)
            logs.spool("shop", [], spool_dir)
        self.assertEqual(len(os.listdir(spool_dir)), 1, "служба логов не разбирает очередь — она не растёт")

    def test_only_open_windows_in_strict_mode(self):
        opened = logs.parse_ts("2026-12-23T10:00:00Z") // 10**9
        with tempfile.TemporaryDirectory() as spool_dir:
            logs.spool("shop", [{"ts": f"2026-12-23T{t}Z", "stream": "stdout", "line": t} for t in ("09:59:59", "10:00:01")], spool_dir)
            logs.spool("blog", [{"ts": "2026-12-23T10:00:01Z", "stream": "stdout", "line": "blog"}], spool_dir)
            buf, window = logs.Buffer(), {"shop": opened}
            logs.drain_spool(logs.allowed({"shop", "blog"}, window), buf, spool_dir, window)
        self.assertEqual([e["line"] for e in buf.items], ["10:00:01"], "что было до открытия, не уходит")
        self.assertEqual((logs.allowed({"shop"}, None), logs.allowed({"shop"}, {})), ({"shop"}, set()))
        buf.keep(set())
        self.assertEqual((len(buf), buf.size), (0, 0))

    def test_quiet_when_nothing_to_collect(self):
        self.assertEqual(logs.send_every({"blog"}, {"blog"}), logs.LIVE_EVERY)
        self.assertEqual(logs.send_every({"blog"}, set()), logs.IDLE_EVERY)
        pauses = {logs.send_every(set(), set()) for _ in range(20)}
        self.assertTrue(all(logs.QUIET_EVERY <= p <= logs.QUIET_EVERY * 1.5 for p in pauses) and len(pauses) > 1,
                        "логи выключены у всех — дашборд спрашиваем редко и не в одни и те же секунды")
        self.assertEqual(logs.scan_every(set(), True), logs.QUIET_EVERY)
        self.assertEqual(logs.scan_every({"blog"}, True), logs.SCAN_EVERY)
        self.assertEqual(logs.scan_every(set(), False), logs.SCAN_EVERY, "пока дашборд не ответил, смотрим как обычно")

    def test_prune_positions(self):
        now = 10 * logs.KEEP_POSITION_NS
        kept = logs.prune_positions({"old": now - logs.KEEP_POSITION_NS, "new": now - 1}, now)
        self.assertEqual(kept, {"new": now - 1})


if __name__ == "__main__":
    unittest.main()
