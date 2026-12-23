"""Списки служб, заданий, портов, программ и места для панели: python3 -m unittest discover tests"""
import gzip
import json
import os
import stat
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_checkup import EVIL, LINUX, CheckTest, FakeServer, TempTest, checkup, strings  # noqa: E402
from test_checkup_data import DataServer  # noqa: E402

Mount, Packet, Skip = checkup.Mount, checkup.Packet, checkup.Skip

BORN = 1797940000
LATER = BORN + 3600
UINT64 = "18446744073709551615"
KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
SCRIPT = "#!/bin/sh\n"


def stamp(at):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at))


def unit(name, **fields):
    known = dict({"Id": name, "Description": name, "LoadState": "loaded", "ActiveState": "active", "SubState": "running",
                  "UnitFileState": "enabled", "FragmentPath": "/etc/systemd/system/" + name}, **fields)
    return "\n".join(f"{key}={line}" for key, value in known.items() for line in str(value).split("\n")) + "\n"


def server(programs=None, texts=None, stats=None, **options):
    """Сервер, который появился в BORN. nginx поставили через час, остальное пришло с образом."""
    return DataServer(
        dict({"dpkg-query": "nginx-common: /lib/systemd/system/nginx.service\nopenssh-server: /usr/lib/systemd/system/ssh.service\n"
                            "e2fsprogs, other: /etc/cron.d/e2scrub_all\ndiversion by dash from: /etc/cron.d/x\n"}, **programs or {}),
        dict({KEY: "", "/var/log/dpkg.log": f"{stamp(BORN - 9)} install vim:amd64 <none> 9\n{stamp(LATER)} install nginx-common:all <none> 1.24\n"
                                            f"{stamp(LATER)} upgrade openssh-server:amd64 1 2\n"}, **texts or {}),
        stats=dict({KEY: (0o644, BORN)}, **stats or {}), **options)


class ListTest(CheckTest):
    maxDiff = None

    def rows(self, fake, name, section):
        report = self.report(fake, name)
        self.assertEqual(report["skipped"], [])
        return report["inventory"].get(section, [])

    def details(self, fake, name, subject):
        return self.report(fake, *checkup.choose(name, subject))


class ChoiceTest(CheckTest):
    def test_usual_report_has_nothing_new(self):
        chosen = [c.name for c in checkup.choose("", "")]
        self.assertIn("services", chosen)
        self.assertFalse([name for name in chosen if name.startswith(("list_", "show_"))])
        self.assertEqual(set(checkup.assemble([], True, 1)["inventory"]), set(checkup.INVENTORY))

    def test_choice(self):
        self.assertEqual([c.name for c in checkup.choose("list_ports,services,list_ports", "")], ["list_ports", "services"])
        for only, subject in (("nope", ""), ("list_ports,", ""), ("show_process", ""), ("list_ports", "1"), ("", "1"), (EVIL, "")):
            with self.assertRaises(ValueError) as failure:
                checkup.choose(only, subject)
            self.assertEqual(checkup.clean(failure.exception), str(failure.exception), "чужое имя в ошибку не попало")

    def test_cut_is_told(self):
        def many(count, inner=0):
            return [{"item": {"n": n, "list": ["x"] * inner}, "section": "ports"} for n in range(count)]

        for events, limit, shown, details in (
                (many(5), 5, 5, []), (many(6), 5, 5, ["ports: показано 5 из 6"]),
                (many(1, 201), 5, 1, ["ports: внутри строк показаны первые 200"])):
            report = checkup.assemble(events, True, 1, limit)
            self.assertEqual((len(report["inventory"]["ports"]), report["inventory_total"]), (shown, {"ports": len(events)}))
            self.assertEqual([s["detail"] for s in report["skipped"]], details)

    @unittest.skipUnless(LINUX, "осмотр работает только на Linux")
    def test_command(self):
        def run(*args):
            done = subprocess.run([sys.executable, "-I", checkup.__file__, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            return done.returncode, done.stdout.decode()

        code, output = run("--json", "--only", "show_process", "--", str(os.getpid()))
        self.assertEqual(code, 0)
        self.assertIn("python", json.loads(output)["inventory"]["details"][0]["command"])
        self.assertEqual(run("--json", "--only", "nope"), (2, ""))
        self.assertEqual(run("--json", "--only", "show_process"), (2, ""))
        code, output = run("--json", "--only", "show_process", "--", "--json")
        self.assertEqual((code, json.loads(output)["skipped"][0]["reason"]), (0, "absent"))


class ServicesTest(ListTest):
    def services(self, shown, switched_off="", triggers=None, **options):
        show = "systemctl show --all --no-pager --property=" + checkup.UNIT_FIELDS
        about = show + checkup.SERVICE_FIELDS + " -- "
        # nginx поставили на этом сервере, поэтому о нём спросят отдельно, если среди загруженных его нет.
        programs = {about + "*.service": "\n".join(shown), about + "nginx.service": "", about + "bot.service nginx.service": switched_off}
        for names, states in (triggers or {}).items():
            programs[show + "Unit -- " + names] = "\n".join(unit(name, ActiveState=state) for name, state in zip(names.split(), states.split()))
        return {row["name"]: row for row in self.rows(server(programs, **options), "list_services", "services")}

    def test_whose(self):
        found = self.services([
            unit("nginx.service", FragmentPath="/usr/lib/systemd/system/nginx.service"),
            unit("ssh.service", FragmentPath="/usr/lib/systemd/system/ssh.service"), unit("bot.service"), unit("hoster.service"),
            unit("airlok-agent.service"), unit("netplan-ovs.service", FragmentPath="/run/systemd/system/netplan-ovs.service"),
            unit("run-r12.service", FragmentPath="/run/systemd/transient/run-r12.service"), unit("masked.service", FragmentPath="/dev/null"),
            unit("old.service", FragmentPath="/run/systemd/generator.late/old.service", SourcePath="/etc/init.d/old")],
            stats={"/etc/systemd/system/bot.service": (0o644, LATER), "/etc/systemd/system/hoster.service": (0o644, BORN - 100),
                   "/etc/init.d/old": (0o755, LATER), "/run/systemd/transient/run-r12.service": (0o644, LATER)})
        self.assertEqual(found["run-r12.service"]["about"], "", "у запущенного через systemd-run описание — вся его команда")
        self.assertEqual({name.split(".")[0]: (row["origin"], row["package"]) for name, row in found.items()}, {
            "nginx": ("added", "nginx-common"), "ssh": ("system", "openssh-server"), "bot": ("manual", ""), "hoster": ("system", ""),
            "airlok-agent": ("airlok", ""), "netplan-ovs": ("system", ""), "run-r12": ("manual", ""), "masked": ("system", ""), "old": ("manual", "")})

    def test_numbers(self):
        boot = time.time() - time.clock_gettime(time.CLOCK_MONOTONIC)
        found = self.services([
            unit("up.service", NRestarts=3, MemoryCurrent=5877760, MainPID=12, ActiveEnterTimestampMonotonic=8000000, TriggeredBy="up.timer"),
            unit("down.service", ActiveState="failed", SubState="failed", Result="exit-code", ExecMainStatus=203, MemoryCurrent="[not set]", MainPID=0,
                 ActiveEnterTimestampMonotonic=1000000, InactiveEnterTimestampMonotonic=9000000),
            unit("huge.service", MemoryCurrent=UINT64)], triggers={"up.timer": "active"})
        up, down = found["up.service"], found["down.service"]
        self.assertEqual((up["restarts"], up["memory"], up["pid"], up["timer"]), (3, 5877760, 12, "up.timer"))
        self.assertEqual((down["state"], down["result"], down["code"], down["memory"], down["pid"]), ("failed", "exit-code", 203, None, None))
        self.assertAlmostEqual(up["since"], boot + 8, delta=2)
        self.assertAlmostEqual(down["since"], boot + 9, delta=2)
        self.assertEqual((found["huge.service"]["memory"], found["huge.service"]["since"]), (None, None))

    def test_who_starts_it(self):
        """Служба включится сама, если её зовёт другая или работает её таймер."""
        found = self.services([
            unit("weekly.service", TriggeredBy="weekly.timer"), unit("off.service", TriggeredBy="off.timer"), unit("web.service", TriggeredBy="off.path web.socket"),
            unit("db.service", RequiredBy="app.service"), unit("app.service", WantedBy="multi-user.target"), unit("alone.service", WantedBy="", BoundBy="")],
            triggers={"off.path off.timer web.socket weekly.timer": "inactive inactive active active"})
        self.assertEqual({name.split(".")[0]: (row["armed"], row["wanted"]) for name, row in found.items()}, {
            "weekly": ("weekly.timer", False), "off": ("", False), "web": ("web.socket", False), "db": ("", True), "app": ("", True), "alone": ("", False)})

    def test_ghosts(self):
        """Файла службы нет: на неё просто ссылаются или она ещё работает."""
        found = self.services([unit("ghost.service", LoadState="not-found", ActiveState="inactive"), unit("alive.service", LoadState="not-found")])
        self.assertEqual(list(found), ["alive.service"])

    def test_switched_off(self):
        """Выключенное человеком systemd в памяти не держит. Имя, которого у юнита быть не может, в команду не попадёт."""
        off = unit("bot.service", ActiveState="inactive", UnitFileState="disabled")
        texts = {"/etc/systemd/system/" + name: "" for name in ("bot.service", "job@.service", "-x.service", "my bot.service", "x.timer", "multi.wants/y.service")}
        self.assertEqual(self.services([unit("ssh.service")], off, texts=texts)["bot.service"]["autostart"], "disabled")

    def test_without_systemd(self):
        fake = server({"systemctl": (0, "", "System has not been booted with systemd as init system (PID 1). Can't operate.")})
        self.assertEqual([s["reason"] for s in self.report(fake, "list_services")["skipped"]], ["absent"])


CRONTAB = ("SHELL=/bin/sh\nMAILTO = me@example.ru\n# 1 2 3 4 5 root no\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"
           "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n")
DAILY = "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }"
SEND = "cd /srv/bot && PGPASSWORD=hunter2 python3 send.py --token hunter2 >/dev/null 2>&1"


def logged(*lines):
    return "\n".join(json.dumps({"MESSAGE": text, "__REALTIME_TIMESTAMP": str(at * 10**6)}) for at, text in lines)


class ScheduleTest(ListTest):
    TIMERS = unit("backup.timer", FragmentPath="/etc/systemd/system/backup.timer", Description="Копия базы", SubState="waiting", Unit="backup.service",
                  Persistent="yes",
                  RandomizedDelayUSec="1h", TimersCalendar="{ OnCalendar=*-*-* 03:30:00 ; next_elapse=@1 }\n{ OnCalendar=Sun *-*-* 01:00:00 ; next_elapse=@2 }",
                  TimersMonotonic="{ OnBootUSec=15min ; next_elapse=15min }")

    def programs(self, cron="active", timers="", journal="", services="", **more):
        show = "systemctl show --all --no-pager --property=" + checkup.UNIT_FIELDS
        names = " ".join(["cron.service", "crond.service"] + ["backup.service"] * bool(timers))
        return dict({show + checkup.TIMER_FIELDS + " -- *.timer": timers,
                     show + checkup.SERVICE_FIELDS + " -- " + names: unit("cron.service", ActiveState=cron) + "\n" + services,
                     "systemctl list-timers --all --output=json --no-pager":
                         json.dumps([{"unit": "backup.timer", "last": 0, "next": LATER * 10**6 + 5}]), "journalctl": journal}, **more)

    def schedule(self, texts, stats=None, links=None, **programs):
        return {row["name"]: row for row in self.rows(server(self.programs(**programs), texts, stats, links=links), "list_schedule", "cron")}

    def test_cron(self):
        texts = {"/etc/crontab": CRONTAB, "/etc/cron.daily/logrotate": SCRIPT, "/etc/cron.daily/.placeholder": "", "/etc/cron.daily/x.dpkg-new": "",
                 "/etc/cron.d/e2scrub_all": "30 3 * * 0 root test -e /run/systemd/system || /sbin/e2scrub_all\n",
                 "/var/spool/cron/crontabs/bot": f"DB_PASSWORD=hunter2\n*/5 * * * * {SEND}\n@reboot /home/bot/start.sh\n"}
        journal = logged((LATER, "pam_unix(cron:session): session opened"), (LATER - 60, f"(bot) CMD ({SEND})"), (LATER - 360, f"(bot) CMD ({SEND})"),
                         (LATER - 600, f"[77] (root) CMD ({DAILY})"))
        fake = server(self.programs(journal=journal), texts,
                      {"/etc/cron.daily/logrotate": (0o755, 0), "/var/spool/cron/crontabs/bot": (0o600, LATER)})
        rows = {row["name"]: row for row in self.rows(fake, "list_schedule", "cron")}
        self.assertEqual({name: (row["when"], row["user"], row["origin"], row["last"]) for name, row in rows.items()}, {
            "e2scrub_all": (["30 3 * * 0"], "root", "system", None), "send.py": (["*/5 * * * *"], "bot", "manual", LATER - 60),
            "start.sh": (["@reboot"], "bot", "manual", None), "logrotate": (["25 6 * * *"], "root", "system", LATER - 600)})
        self.assertLessEqual(rows["send.py"]["next"] - time.time(), 300)
        self.assertIsNone(rows["start.sh"]["next"])
        self.assertNotIn("hunter2", " ".join(strings(list(rows.values()))))
        self.assertNotIn("--token", " ".join(strings(list(rows.values()))), "команда — только по клику")

        report = self.details(fake, "show_cron", rows["send.py"]["id"])
        command = report["inventory"]["details"][0]["command"]
        self.assertIn("python3 send.py --token ***", command)
        self.assertNotIn("hunter2", command)
        self.assertEqual(self.details(fake, "show_cron", "0" * 16)["skipped"][0]["reason"], "absent")

    def test_will_not_run(self):
        line = "0 3 * * * root /root/backup.sh"
        rows = self.schedule({
            "/etc/crontab": CRONTAB, "/etc/cron.d/backup.sh": line + "\n", "/etc/cron.d/cut": line, "/etc/cron.d/open": line + "\n", "/etc/cron.d/fine": line + "\n",
            "/etc/cron.daily/site.sh": "", "/etc/cron.daily/plain": ""}, {"/etc/cron.d/open": (0o666, 0)})
        self.assertEqual({name: row["broken"] for name, row in rows.items()},
                         {"backup.sh": "name", "cut": "newline", "open": "mode", "fine": "", "site.sh": "name", "plain": "mode"})
        self.assertEqual([name for name, row in rows.items() if row["next"]], ["fine"])
        self.assertEqual(self.schedule({"/etc/cron.d/fine": line + "\n"}, cron="inactive")["fine"]["broken"], "cron")

    def test_mistake_in_a_file(self):
        """Ошибку видно и у соседних строк, и у папок, которые запускает crontab, и там, где заданий не разобрать."""
        passwd = {"/etc/passwd": "root:x:0:0::/root:/bin/sh\n"}
        daily = {"/etc/cron.daily/copy": SCRIPT}
        run = {"/etc/cron.daily/copy": (0o755, 0)}
        rows = self.schedule({**passwd, **daily, "/etc/crontab": CRONTAB + "0 3 * * * /root/backup.sh\n", "/etc/cron.d/lost": "* * * root /srv/a\n"}, run)
        self.assertEqual({name: (row["broken"], row["when"], row["user"]) for name, row in rows.items()}, {
            "backup.sh": ("user", ["0 3 * * *"], ""), "copy": ("crontab", ["25 6 * * *"], "root"), "lost": ("line", [], "")})
        rows = self.schedule({**passwd, **daily, "/etc/crontab": CRONTAB + "hello world\n"}, run)
        self.assertEqual({name: row["broken"] for name, row in rows.items()}, {"crontab": "line", "copy": "crontab"})
        never = self.schedule({**passwd, "/etc/cron.d/night": "* 22-6 * * * root /srv/a\n"})["night"]
        self.assertEqual((never["broken"], never["next"]), ("never", None))

    def test_journal_knows_better(self):
        """Задание запускалось уже после правки файла: значит, cron его понял, что бы мы ни думали о соседней строке."""
        texts = {"/etc/cron.d/two": "0/5 * * * * root /srv/a\n*/5 * * * * root date +\\%F \t> /srv/дата%x\n"}
        journal = logged((LATER, "(root) CMD (date +%F ^I> /srv/\\320\\264\\320\\260\\321\\202\\320\\260)"))
        for changed, expected in ((LATER - 60, ["when", ""]), (LATER + 60, ["when", "line"])):
            fake = server(self.programs(journal=journal), texts, {"/etc/cron.d/two": (0o644, changed)})
            rows = self.rows(fake, "list_schedule", "cron")
            self.assertEqual([row["broken"] for row in rows], expected)
            self.assertEqual([row["last"] for row in rows], [None, LATER])
        fake = server(self.programs(journal=logged((LATER, "(root) CMD (/srv/a)"))), texts)
        self.assertEqual([(row["broken"], row["next"]) for row in self.rows(fake, "list_schedule", "cron")][0], ("", None))

    def test_too_many_runs(self):
        """До редких заданий журнал не дочитали: «не запускалось» утверждать нельзя."""
        texts = {"/etc/cron.d/often": "* * * * * root /srv/a\n", "/etc/cron.d/monthly": "0 0 1 * * root /srv/b\n"}
        for rows, told in ((checkup.CRON_RECORDS, True), (5, False)):
            journal = logged(*[(LATER - 60 * n, "(root) CMD (/srv/a)") for n in range(rows)])
            report = self.report(server(self.programs(journal=journal), texts), "list_schedule")
            self.assertEqual(bool(report["skipped"]), told)

    def test_whom_cron_trusts(self):
        """Чужие файлы, ссылки и конец файла: так ведёт себя настоящий cron на Ubuntu 22.04, 24.04 и 26.04."""
        line, link = "0 3 * * * root /root/backup.sh\n", (stat.S_IFLNK | 0o777, 0)
        texts = {"/etc/cron.d/" + name: line for name in ("link", "foreign", "theirs", "owned", "hidden")}
        texts.update({"/srv/ours": line, "/srv/bobs": line, "/srv/run": SCRIPT, "/srv/data": SCRIPT})
        texts.update({"/etc/cron.d/note": line + "# конец", "/etc/cron.d/spaces": line + "  ", "/etc/cron.d/variable": line + "A=1"})
        texts.update({"/etc/cron.daily/run": SCRIPT, "/etc/cron.daily/data": SCRIPT, "/etc/cron.daily/bare": "pg_dump shop > /a.sql\n", "/etc/cron.daily/binary": "\x7fELF"})
        rows = self.schedule(texts, {
            "/etc/cron.d/link": link, "/etc/cron.d/foreign": link, "/etc/cron.d/theirs": (*link, 1000), "/etc/cron.d/owned": (0o644, 0, 1000),
            "/etc/cron.d/hidden": (0o600, 0), "/srv/bobs": (0o644, 0, 1000), "/etc/cron.daily/run": link, "/etc/cron.daily/data": link, "/srv/run": (0o755, 0),
            "/etc/cron.daily/bare": (0o755, 0), "/etc/cron.daily/binary": (0o755, 0)},
            {"/etc/cron.d/link": "/srv/ours", "/etc/cron.d/foreign": "/srv/bobs", "/etc/cron.d/theirs": "/srv/ours",
             "/etc/cron.daily/run": "/srv/run", "/etc/cron.daily/data": "/srv/data"})
        self.assertEqual({name: row["broken"] for name, row in rows.items()}, {
            "link": "", "foreign": "mode", "theirs": "mode", "owned": "mode", "hidden": "", "note": "", "spaces": "", "variable": "newline",
            "run": "", "data": "mode", "bare": "shebang", "binary": ""})

    def test_personal_crontab(self):
        path, line, link = "/var/spool/cron/crontabs/bot", "0 3 * * * /srv/bot/backup.sh\n", (stat.S_IFLNK | 0o777, 0)
        for text, stats, links, broken in (
                (line, (0o600, 0, 1000), {}, ""), (line, (0o600, 0, 0), {}, ""), (line, (0o600, 0, 1001), {}, "mode"), (line, (0o644, 0, 1000), {}, "mode"),
                (line, link, {path: "/srv/cron"}, "mode"), (line.strip(), (0o600, 0, 1000), {}, "newline")):
            texts = {path: text, "/srv/cron": line, "/etc/passwd": "root:x:0:0::/root:/bin/sh\nbot:x:1000:1000::/srv/bot:/bin/sh\n"}
            self.assertEqual(self.schedule(texts, {path: stats, "/srv/cron": (0o600, 0)}, links)["backup.sh"]["broken"], broken, (text, stats))

    def test_anacron(self):
        rows = self.schedule({"/etc/crontab": CRONTAB, "/etc/cron.daily/logrotate": SCRIPT, "/usr/sbin/anacron": ""}, {"/etc/cron.daily/logrotate": (0o755, 0)})
        self.assertEqual((rows["logrotate"]["when"], rows["logrotate"]["next"]), (["@daily"], None))

    def test_timers(self):
        failed = unit("backup.service", ActiveState="failed")
        row = self.schedule({}, {"/etc/systemd/system/backup.timer": (0o644, LATER)}, timers=self.TIMERS, services=failed)["backup.timer"]
        self.assertEqual(row, {
            "id": "backup.timer", "kind": "timer", "name": "backup.timer", "about": "Копия базы", "user": "", "source": "/etc/systemd/system/backup.timer",
            "when": ["*-*-* 03:30:00", "Sun *-*-* 01:00:00", "OnBootUSec=15min"], "last": None, "next": LATER, "broken": "", "running": False, "failed": True,
            "runs": "backup.service", "spread": "1h", "catch_up": True, "origin": "manual", "package": ""})
        off = self.TIMERS.replace("ActiveState=active", "ActiveState=inactive")
        self.assertEqual(self.schedule({}, timers=off, services=failed)["backup.timer"]["broken"], "off")
        self.assertEqual(self.schedule({}, timers=off.replace("LoadState=loaded", "LoadState=bad-setting"))["backup.timer"]["broken"], "file")
        busy = self.TIMERS.replace("SubState=waiting", "SubState=running")
        self.assertTrue(self.schedule({}, timers=busy, services=failed)["backup.timer"]["running"])

    def test_timer_without_service(self):
        """Таймер есть, а запускать ему нечего. Когда о службах не узнали, не пугаем."""
        self.assertEqual(self.schedule({}, timers=self.TIMERS)["backup.timer"]["broken"], "service")
        off = self.TIMERS.replace("ActiveState=active", "ActiveState=inactive")
        self.assertEqual(self.schedule({}, timers=off)["backup.timer"]["broken"], "service")
        programs = self.programs(timers=self.TIMERS)
        asked = next(command for command in programs if "crond.service" in command)
        for answer in ("", Skip("timeout", "systemctl не ответил")):
            rows = self.report(server({**programs, asked: answer}), "list_schedule")["inventory"]["cron"]
            self.assertEqual([row["broken"] for row in rows], [""])

    def test_old_systemd(self):
        """Без JSON не знаем только времени запусков."""
        fake = server(self.programs(timers=self.TIMERS, **{"systemctl list-timers --all --output=json --no-pager": "NEXT LEFT"}))
        report = self.report(fake, "list_schedule")
        self.assertEqual([row["name"] for row in report["inventory"]["cron"]], ["backup.timer"])
        self.assertEqual([s["reason"] for s in report["skipped"]], ["error"])

    def test_someone_elses_crontab(self):
        fake = server(self.programs(), {"/etc/crontab": CRONTAB}, root=False)
        fake.texts["/var/spool/cron/crontabs/bot"] = Skip("no_root", "/var/spool/cron/crontabs/bot")
        self.assertEqual([s["reason"] for s in self.report(fake, "list_schedule")["skipped"]], ["no_root"])

    def test_names(self):
        for command, name in (
                (SEND, "send.py"), ("flock -n /tmp/x.lock python3 -u /srv/app/send.py --token hunter2", "send.py"), ("/root/run.sh", "run.sh"),
                ("timeout -k 5 60 nice -n 10 /usr/local/bin/backup.sh", "backup.sh"), ("sudo -u www-data php /var/www/artisan schedule:run", "artisan"),
                ("command -v debian-sa1 > /dev/null && debian-sa1 1 1", "debian-sa1"), ("[ -x /usr/bin/certbot ] && certbot renew -q", "certbot"),
                ("PGPASSWORD=hunter2 pg_dump shop | gzip > /a.gz", "pg_dump"), ("node --api-key hunter2 app.js", "node"), ("python3 -c 'print(1)'", "python3"),
                ("curl -fsS https://me:hunter2@example.ru/ping", "curl"), ("", ""), ("echo hunter2", ""),
                # Слова внутри кавычек — не имена программ.
                ('TOKEN="hunter2 & hunter2" /srv/send.sh', "send.sh"), ("PASS='hunter2; hunter2' python3 '/srv/my bot/send all.py'", "send all.py"),
                ("cd /srv && KEY=a\\ hunter2 ./run.sh > /tmp/log 2>&1", "run.sh"), ('PASS="hunter2 | hunter2', ""), ('PASS="hunter2\\', ""), ("2>/dev/null /srv/run.sh </dev/null", "run.sh"),
                ('mysql -e "select 1; hunter2"', "mysql"), ("(/srv/run.sh)&", "run.sh")):
            self.assertEqual(checkup.what_runs(command), name, command)

    def test_next(self):
        now = time.mktime((2026, 12, 22, 18, 30, 30, 0, 0, -1))
        for when, expected in (
                ("*/5 * * * *", "2026-12-22 18:35"), ("30 * * * *", "2026-12-22 19:30"), ("0 3 * * *", "2026-12-23 03:00"), ("30 4 1 * *", "2027-01-01 04:30"),
                ("0 0 29 2 *", "2028-02-29 00:00"), ("0 9 * * mon-fri", "2026-12-23 09:00"), ("0 0 13 * 5", "2026-12-25 00:00"), ("15 10 * * 7", "2026-12-27 10:15"),
                ("0 0 */2 * 1", "2027-01-11 00:00"), ("5-55/10 0,12 * jan *", "2027-01-01 00:05"), ("@weekly", "2026-12-27 00:00"), ("@reboot", None),
                ("10-20/5 * * * *", "2026-12-22 19:10"), ("*/90 * * * *", "2026-12-22 19:00"), ("0 0 * * sun-sat", "2026-12-23 00:00"),
                ("0 0 1 JAN,feb-DEC *", "2027-01-01 00:00"), ("0~59 * * * *", None),
                # Лишнее в конце поля cron пропускает.
                ("31-32-33 * * * *", "2026-12-22 18:31"), ("*/10/2 * * * *", "2026-12-22 18:40"), ("**/10 * * * *", "2026-12-22 18:31"),
                ("0 0 31 2 *", 0), ("5-1 * * * *", 0), ("0 9 * * mon-sun", 0)):
            found = checkup.next_cron(when, now)
            self.assertEqual(time.strftime("%Y-%m-%d %H:%M", time.localtime(found)) if found else found, expected, when)

    def test_mistakes(self):
        """Из-за любой из этих строк настоящий cron пропускает файл целиком."""
        fine = "0 3 * * * root /root/backup.sh\n"
        for line, broken in (
                ("0/5 * * * * root /srv/a", "when"), ("1,2,3/5 * * * * root /srv/a", "when"), ("*/0 * * * * root /srv/a", "when"), ("*/x * * * * root /srv/a", None),
                ("/5 * * * * root /srv/a", "when"), ("99 * * * * root /srv/a", "when"), ("50-70 * * * * root /srv/a", "when"), ("0 24 * * * root /srv/a", "when"),
                ("0 0 0 * * root /srv/a", "when"), ("0 0 * 13 * root /srv/a", "when"), ("0 0 * * 9 root /srv/a", "when"), ("0 0 * * Monday root /srv/a", "when"),
                ("10, * * * * root /srv/a", "when"), (",10 * * * * root /srv/a", "when"), ("5,,10 * * * * root /srv/a", "when"), ("~ * * * * root /srv/a", "when"),
                ("-*/10 * * * * root /srv/a", "when"), ("JAN * * * * root /srv/a", "when"), ("@often root /srv/a", "when"), ("@Daily root /srv/a", "when"),
                ("0 0 * * * /srv/a", "user"), ("0 0 * * * ghost /srv/a", "user"), ("0 0 * * * root:root /srv/a", "user"), ("0 0 * * * root", "line"),
                ("* * * root /srv/a", None), ("* * * root hunter2 | chpasswd", None), ("0 0 * * *", "user"), ("hello world", None), ("A B = 1", None), ("\r", None)):
            jobs, strange = checkup.cron_table(line + "\n" + fine, {"root"})
            self.assertEqual([broken for *_, broken in jobs], ([broken] if broken else []) + ["line"], line)
            self.assertEqual(strange, broken is None, line)
            self.assertNotIn("hunter2", str(jobs))
        for line in ("", "  ", "# 0/5 * * * * x", "A=1", "hello = world", '"A B" = 1', "=1", "MAILTO=\"\"", "0 0 * * * nobody /srv/a", "@reboot root /srv/a", "\t5-1 * * * *\troot\t/srv/a"):
            jobs, strange = checkup.cron_table(line + "\n" + fine, {"root", "nobody"})
            self.assertEqual(([broken for *_, broken in jobs if broken], strange), ([], False), line)
        self.assertEqual(checkup.cron_table("0 0 * * *\n0 3 * * * /srv/a\n"), ([("0 3 * * *", "", "/srv/a", "")], False), "личное расписание")
        self.assertEqual(checkup.cron_table(fine, set())[0], [("0 3 * * *", "root", "/root/backup.sh", "")], "кто есть на сервере, не узнали")
        self.assertEqual(checkup.cron_table("0 3 * * * python3 /srv/a.py --token hunter2\n", {"root"})[0], [("0 3 * * *", "", "python3 /srv/a.py --token hunter2", "user")])


UFW = """-P INPUT DROP
-P FORWARD DROP
-N DOCKER
-N DOCKER-USER
-N ufw-before-input
-N ufw-not-local
-N ufw-user-input
-N ufw-user-limit
-A INPUT -j ufw-before-input
-A FORWARD -j DOCKER-USER
-A FORWARD -o br-shop -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -o br-shop -j DOCKER
-A FORWARD -i br-shop -j ACCEPT
-A DOCKER -d 172.18.0.3/32 ! -i br-shop -o br-shop -p tcp -m tcp --dport 5432 -j ACCEPT
-A DOCKER ! -i br-shop -o br-shop -j DROP
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-not-local -j DROP
-A ufw-user-input -p tcp -m multiport --dports 80,443 -m comment --comment "-j DROP сайты" -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --rsource -j ufw-user-limit
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -s 8.8.4.0/24 -p tcp -m tcp --dport 9000 -j ACCEPT
-A ufw-user-input -s 10.0.0.0/8 -p tcp -m tcp --dport 9001 -j ACCEPT
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
"""
NAT = """-P PREROUTING ACCEPT
-N DOCKER
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER -i docker0 -j RETURN
-A DOCKER ! -i br-shop -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.18.0.3:5432
-A DOCKER -d 127.0.0.1/32 ! -i br-shop -p tcp -m tcp --dport 3100 -j DNAT --to-destination 172.18.0.4:8080
"""
# 0.0.0.0 через 203.0.113.1, 203.0.113.0/24 и 172.18.0.0/16.
ROUTES = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 017100CB 0003 0 0 100 00000000 0 0 0
eth0 007100CB 00000000 0001 0 0 100 00FFFFFF 0 0 0
br-shop 000012AC 00000000 0001 0 0 0 0000FFFF 0 0 0
"""
ADDRESSES = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever preferred_lft forever
2: eth0    inet 203.0.113.7/24 metric 100 brd 203.0.113.255 scope global dynamic eth0\\       valid_lft 55610sec preferred_lft 55610sec
2: eth0    inet6 fe80::e841:aeff:fe80:64e3/64 scope link \\       valid_lft forever preferred_lft forever
4: br-shop    inet 172.18.0.1/16 brd 172.18.255.255 scope global br-shop\\       valid_lft forever preferred_lft forever
"""
ROUTE6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 {:032x} {:08x} 00000001 00000000 {:08x} {:>8}\n"
# У заглушки «дороги нет» назначение тоже нулевое.
NO_IPV6 = ROUTE6.format(0, 0xFFFFFFFF, 0x200200, "lo")
IPV6 = {"/proc/net/ipv6_route": NO_IPV6 + ROUTE6.format(1, 1024, 3, "eth0"),
        "ip": ADDRESSES + "2: eth0    inet6 2a01:4f8:d9:1::7/64 scope global \\       valid_lft forever preferred_lft forever\n"}
CONTAINERS = "\n".join(json.dumps(c) for c in (
    {"ID": "b165c9ac4ec88a1f" * 4, "Names": "shop-db-1", "Image": "postgres:16", "State": "running", "Status": "Up 4 hours", "Ports": "0.0.0.0:5432->5432/tcp",
     "Labels": "com.docker.compose.project=shop,com.docker.compose.service=db,com.docker.compose.project.working_dir=/srv/apps/shop"},
    {"ID": "17d63ddfd3a15375" * 4, "Names": "shop-app-1", "Image": "shop", "State": "exited", "Status": "Exited (1)", "Ports": "127.0.0.1:3100-3102->8080-8082/tcp",
     "Labels": ""}))


def rules(*added_first, text=UFW):
    """Правила ufw, а перед ними — свои."""
    policies, _, chains = text.partition("-A ")
    return policies + "".join(rule + "\n" for rule in added_first) + "-A " + chains


class PortsTest(ListTest):
    def seen(self, text, port, proto="tcp", chain="INPUT", **packet):
        known = dict({"came": "eth0", "address": "203.0.113.7"}, **packet)
        return checkup.exposure(checkup.parse_iptables(text), chain, Packet(proto, port, **known))

    def test_firewall(self):
        for port, proto, expected in ((80, "tcp", "open"), (443, "tcp", "open"), (22, "tcp", "open"), (80, "udp", "closed"), (3000, "tcp", "closed"),
                                      (9000, "tcp", "limited"), (9001, "tcp", "closed"), (68, "udp", "closed"), (5353, "udp", "closed")):
            self.assertEqual(self.seen(UFW, port, proto), expected, (port, proto))
        for rule, expected in (
                ("-A INPUT -p tcp -m tcp --dport 3000:3010 -j ACCEPT", "open"), ("-A INPUT -i eth1 -j ACCEPT", "closed"), ("-A INPUT ! -i lo -j ACCEPT", "open"),
                ("-A INPUT -i eth+ -j ACCEPT", "open"), ("-A INPUT -m set --match-set friends src -j ACCEPT", "limited"),
                ("-A INPUT -m geoip --source-country RU -j ACCEPT", "unknown"), ("-A INPUT -j STRANGE", "unknown"), ("-A INPUT -d 203.0.113.7/32 -j ACCEPT", "open"),
                ("-A INPUT -d 203.0.113.8/32 -j ACCEPT", "closed"), ("-A INPUT -p tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT", "open"),
                ("-A INPUT -m iprange --src-range 8.8.8.8-8.8.8.9 -j ACCEPT", "limited"), ("-A INPUT -m addrtype --src-type UNICAST -j ACCEPT", "open"),
                ("-A INPUT -m conntrack --ctstate DNAT -j ACCEPT", "closed"), ("-A INPUT ! -s 8.8.8.8/32 -j DROP", "limited"), ("-A INPUT -m geoip --source-country CN -j DROP", "closed"),
                ("-A INPUT -p tcp -m connlimit --connlimit-above 20 -j ACCEPT", "closed"),
                # Порт отправителя обычно случайный, но нарочно можно выбрать любой.
                ("-A INPUT -p tcp -m tcp --sport 1024:65535 -j ACCEPT", "open"), ("-A INPUT -p tcp -m tcp --sport 53 -j ACCEPT", "unknown"),
                ("-A INPUT -p tcp -m multiport --sports 80,443 -j DROP", "closed")):
            self.assertEqual(self.seen(rules(rule), 3000), expected, rule)
        for rule, expected in (("-A INPUT -m geoip --source-country CN -j DROP", "unknown"), ("-A INPUT -s 8.8.8.8/32 -j DROP", "open"),
                               ("-A INPUT -m set --match-set bad src -j DROP", "open"), ("-A INPUT -p tcp -m multiport --dports 80 -j REJECT", "closed")):
            self.assertEqual(self.seen(rules(rule), 80), expected, rule)
        self.assertEqual(self.seen("-P INPUT ACCEPT\n", 3000), "open")
        self.assertEqual(self.seen("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --sport 0:1023 -j DROP\n", 3000), "open")
        self.assertEqual(self.seen("-P INPUT ACCEPT\n-A INPUT -i eth0 -j DROP\n", 3000, came=""), "unknown", "карту не узнали")
        self.assertEqual(self.seen("-P INPUT ACCEPT\n-A INPUT -d 203.0.113.7/32 -j DROP\n", 3000, address=""), "unknown", "адрес не узнали")
        self.assertEqual(checkup.exposure(None, "INPUT", Packet("tcp", 80, "eth0")), "unknown")

    def test_docker_user(self):
        db = {"chain": "FORWARD", "address": "172.18.0.3", "leaves": "br-shop", "asked": 5432}
        for own, expected in (
                ([], "open"), (["-A DOCKER-USER -i eth0 -j DROP"], "closed"), (["-A DOCKER-USER -i eth0 ! -s 8.8.8.8/32 -j DROP"], "limited"),
                (["-A DOCKER-USER -s 8.8.8.8/32 -j RETURN", "-A DOCKER-USER -j DROP"], "limited"), (["-A DOCKER-USER -j RETURN"], "open"),
                (["-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 --ctdir ORIGINAL -j DROP"], "closed"),
                (["-A DOCKER-USER -m conntrack --ctstate DNAT -j DROP"], "closed"),
                # Так закрывает порты ufw-docker.
                (["-A DOCKER-USER -s 172.16.0.0/12 -j RETURN", "-A DOCKER-USER -d 172.16.0.0/12 -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP"], "closed")):
            self.assertEqual(self.seen(rules(*own), 5432, **db), expected, own)

    def test_thousands_of_bans(self):
        bans = [f"-A INPUT -s 9.{n >> 8}.{n & 255}.1/32 -p tcp -m multiport --dports 22 -j REJECT --reject-with icmp-port-unreachable" for n in range(20000)]
        started = time.monotonic()
        firewall = checkup.parse_iptables(rules(*bans))
        self.assertEqual([checkup.exposure(firewall, "INPUT", Packet("tcp", port, "eth0", "203.0.113.7")) for port in range(1, 60)].count("open"), 1)
        self.assertLess(time.monotonic() - started, 2)

    def test_nftables(self):
        """Свои правила nftables iptables не показывает, а порт закрывают и они."""
        def table(name, policy, *expr):
            chain = {"family": "inet", "table": name, "name": "in"}
            return [{"table": {"family": "inet", "name": name}}, {"chain": dict(chain, type="filter", hook="input", prio=0, policy=policy)},
                    {"rule": {"family": "inet", "table": name, "chain": "in", "expr": list(expr)}}]
        port = {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 80}}
        banned = {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@bad"}}
        opened = {"iptables -t filter -S": "-P INPUT ACCEPT\n"}
        for tables, expected, firewall in (([], ("open", "open"), "open"), (table("filter", "drop", port, {"accept": None}), ("open", "closed"), "closed"),
                                           (table("f2b-table", "accept", port, banned, {"reject": None}), ("open", "open"), "open")):
            fake = self.network(nft=json.dumps({"nftables": tables}), **opened)
            self.assertEqual(tuple(row["seen"] for row in self.rows(fake, "list_ports", "ports") if row["port"] in (80, 3000)), expected)
            self.assertEqual(self.rows(fake, "list_ports", "facts"), [{"firewall": firewall}])

    SS = """udp UNCONN 0 0 203.0.113.7%eth0:68 0.0.0.0:* users:(("systemd-network",pid=653,fd=21))
udp UNCONN 0 0 [fe80::e841:aeff:fe80:64e3]%eth0:546 [::]:* users:(("systemd-network",pid=653,fd=23))
tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=489,fd=15))
tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=16995,fd=7),("nginx",pid=794,fd=7))
tcp LISTEN 0 511 [::]:80 [::]:* users:(("nginx",pid=16995,fd=8),("nginx",pid=794,fd=8))
tcp LISTEN 0 128 *:22 *:* users:(("sshd",pid=742,fd=3),("systemd",pid=1,fd=99))
tcp LISTEN 0 511 *:3000 *:* users:(("node",pid=900,fd=3))
tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("docker-proxy",pid=1446,fd=7))
tcp LISTEN 0 4096 127.0.0.1:3101 0.0.0.0:* users:(("docker-proxy",pid=1450,fd=7))
tcp LISTEN 0 4096 0.0.0.0:7000 0.0.0.0:* users:(("docker-proxy",pid=1460,fd=7))
tcp LISTEN 0 4096 172.18.0.1:9100 0.0.0.0:* users:(("node_exporter",pid=77,fd=3))
udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*
"""

    def network(self, **changes):
        programs = {"ss": self.SS, "ip": ADDRESSES, "iptables -t filter -S": UFW, "iptables -t nat -S": NAT, "ip6tables -t filter -S": "-P INPUT ACCEPT\n",
                    "ip6tables -t nat -S": "-P PREROUTING ACCEPT\n", "nft": '{"nftables": []}', "docker": CONTAINERS}
        texts = {"/proc/net/route": ROUTES, "/proc/net/ipv6_route": NO_IPV6}
        return server({**programs, **{k: v for k, v in changes.items() if k in programs}}, {**texts, **{k: v for k, v in changes.items() if k in texts}})

    def look(self, listening, **changes):
        """Что сказано о портах: по строке «адрес программа» на каждый."""
        ss = "".join("tcp LISTEN 0 4096 {} 0.0.0.0:* users:((\"{}\",pid=7,fd=7))\n".format(*line.split()) for line in listening)
        return {row["port"]: row for row in self.rows(self.network(ss=ss, **changes), "list_ports", "ports")}

    def test_ports(self):
        rows = {(row["port"], row["proto"]): row for row in self.rows(self.network(), "list_ports", "ports")}
        self.assertEqual({key: row["seen"] for key, row in rows.items()}, {
            (68, "udp"): "closed", (546, "udp"): "private", (53, "tcp"): "local", (80, "tcp"): "open", (22, "tcp"): "open", (3000, "tcp"): "closed",
            (5432, "tcp"): "open", (3101, "tcp"): "local", (7000, "tcp"): "unknown", (9100, "tcp"): "private", (51820, "udp"): "closed"})
        self.assertEqual(rows[80, "tcp"], {
            "port": 80, "proto": "tcp", "addresses": ["0.0.0.0", "::"], "program": "nginx", "pid": 794, "container": "", "docker": False, "seen": "open",
            "only_ipv6": False, "around_firewall": False})
        self.assertEqual((rows[22, "tcp"]["program"], rows[51820, "udp"]["program"], rows[51820, "udp"]["pid"]), ("sshd", "", None))
        self.assertEqual([key[0] for key, row in rows.items() if row["around_firewall"]], [5432])
        self.assertEqual({key[0]: row["container"] for key, row in rows.items() if row["docker"]}, {5432: "shop-db-1", 3101: "shop-app-1", 7000: ""})
        self.assertEqual(self.rows(self.network(), "list_ports", "facts"), [{"firewall": "closed"}])

    def test_forgotten_ipv6(self):
        """ufw закрывает порт для IPv4, а IPv6 никто не закрыл."""
        rows = {row["port"]: row for row in self.rows(self.network(**IPV6), "list_ports", "ports") if row["proto"] == "tcp"}
        self.assertEqual((rows[3000]["seen"], rows[3000]["only_ipv6"]), ("open", True))
        self.assertEqual((rows[80]["seen"], rows[80]["only_ipv6"]), ("open", False))

    def test_rule_for_containers_only(self):
        """Правило пускает на адрес моста Docker, а посторонний приходит на внешний адрес."""
        fake = self.network(**{"iptables -t filter -S": rules("-A INPUT -d 172.16.0.0/12 -p tcp -m tcp --dport 3000 -j ACCEPT")})
        self.assertEqual([row["seen"] for row in self.rows(fake, "list_ports", "ports") if row["port"] == 3000], ["closed"])

    def test_whose_address(self):
        """По одному адресу видно, придёт ли на него посторонний."""
        rows = self.look(["203.0.113.7:81 a", "10.8.0.1:82 a", "[::ffff:127.0.0.1]:83 java", "[::ffff:203.0.113.7]:84 java", "[::1]:85 a", "0.0.0.0%br-shop:86 a",
                          "0.0.0.0%eth0:87 a", "0.0.0.0%lo:88 a", "224.0.0.251:89 a", "[2a01:4f8:d9:1::7]:90 a", "[::]:91 a", "[fd00::1]:92 a"],
                         **dict(IPV6, **{"iptables -t filter -S": "-P INPUT ACCEPT\n"}))
        self.assertEqual({port: row["seen"] for port, row in rows.items()}, {
            81: "open", 82: "private", 83: "local", 84: "open", 85: "local", 86: "private", 87: "open", 88: "local", 89: "private", 90: "open", 91: "open", 92: "private"})
        self.assertEqual(rows[86]["addresses"] + rows[83]["addresses"], ["0.0.0.0%br-shop", "127.0.0.1"])
        self.assertEqual(self.look(["[::]:91 a"])[91]["seen"], "local", "IPv6 в интернет не выходит")

    def test_address_without_a_net(self):
        """У некоторых хостеров маска /32, и сети сервера в таблице дорог нет."""
        lonely = {"/proc/net/route": "\n".join(ROUTES.splitlines()[:2]) + "\n", "ip": ADDRESSES.replace("203.0.113.7/24", "203.0.113.7/32")}
        self.assertEqual(self.look(["203.0.113.7:80 nginx"], **lonely)[80]["seen"], "open")

    def test_without_ip(self):
        fake = self.network(ip=(1, "", "нет такой команды"))
        report = self.report(fake, "list_ports")
        self.assertEqual([s["detail"] for s in report["skipped"]], ["ip завершился с кодом 1"])
        self.assertEqual({row["port"]: row["seen"] for row in report["inventory"]["ports"] if row["port"] in (80, 5432)}, {80: "open", 5432: "open"})

    def test_two_addresses(self):
        """Порт закрыт на одном адресе и открыт на другом."""
        rule = rules("-A INPUT -d 203.0.113.8/32 -p tcp -m tcp --dport 3000 -j ACCEPT")
        second = ADDRESSES + "2: eth0    inet 203.0.113.8/24 scope global secondary eth0\\ \n"
        self.assertEqual([self.look(["0.0.0.0:3000 node"], ip=ip, **{"iptables -t filter -S": rule})[3000]["seen"] for ip in (ADDRESSES, second)], ["closed", "open"])

    def test_docker_without_proxy(self):
        rows = self.look(["0.0.0.0:5432 dockerd", "0.0.0.0:2375 dockerd", "0.0.0.0:7001 dockerd", "0.0.0.0:7002 conmon", "0.0.0.0:80 docker-proxy"])
        self.assertEqual({port: (row["seen"], row["container"], row["docker"]) for port, row in rows.items()}, {
            5432: ("open", "shop-db-1", True), 2375: ("closed", "", False), 7001: ("unknown", "", True), 7002: ("unknown", "", False), 80: ("open", "", True)})

    def test_swarm(self):
        """Порты Docker Swarm держит dockerd, а правила лежат в своей цепочке."""
        nat = NAT.replace("-N DOCKER\n", "-N DOCKER\n-N DOCKER-INGRESS\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER-INGRESS\n") + (
            "-A DOCKER-INGRESS -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.18.0.2:8080\n-A DOCKER-INGRESS -j RETURN\n")
        allowed = rules("-A FORWARD -p tcp -m tcp --dport 8080 -j ACCEPT")
        row = self.look(["*:8080 dockerd"], **{"iptables -t nat -S": nat, "iptables -t filter -S": allowed})[8080]
        self.assertEqual((row["seen"], row["docker"], row["around_firewall"]), ("open", True, True))

    def test_docker_ipv6(self):
        """У сети Docker свой мост и для IPv6. Моста не нашли — не угадываем."""
        nat = "-P PREROUTING ACCEPT\n-N DOCKER\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n-A DOCKER ! -i br-shop -p tcp -m tcp --dport 8080 -j DNAT --to-destination [fd00:18::3]:80\n"
        closed = "-P INPUT DROP\n-P FORWARD DROP\n-A FORWARD -d fd00:18::3/128 ! -i br-shop -o br-shop -p tcp -m tcp --dport 80 -j ACCEPT\n"
        for more, expected in (("4: br-shop    inet6 fd00:18::1/64 scope global \\ \n", "open"), ("", "unknown")):
            changes = dict(IPV6, **{"ip": IPV6["ip"] + more, "ip6tables -t nat -S": nat, "ip6tables -t filter -S": closed})
            self.assertEqual(self.look(["[::]:8080 docker-proxy"], **changes)[8080]["seen"], expected)

    def test_sleeping_docker(self):
        """Остановленный Docker вопросом не будим: сокет держит systemd и запустил бы службу."""
        for state, listed in (("inactive", 0), ("failed", 0), ("active", 2)):
            fake = self.network()
            fake.programs["systemctl show --property=Id,ActiveState -- docker.service docker.socket"] = f"Id=docker.service\nActiveState={state}\n\nId=docker.socket\nActiveState=active\n"
            report = self.report(fake, "list_containers")
            self.assertEqual(len(report["inventory"]["containers"]), listed, state)
            self.assertEqual([args for args in fake.known if args[0] == "docker"] == [], not listed)
            self.assertEqual([s["reason"] for s in report["skipped"]], [] if listed else ["absent"])
            self.assertEqual(self.report(fake, "list_ports")["skipped"], [])

    def test_docker_does_not_answer(self):
        """Порты видны и без Docker, но чьи они — не узнали, и об этом надо сказать."""
        fake = self.network(docker=Skip("timeout", "docker не ответил за 10 с"))
        report = self.report(fake, "list_ports")
        self.assertEqual({row["port"]: row["docker"] for row in report["inventory"]["ports"] if row["port"] in (80, 5432)}, {80: False, 5432: True})
        self.assertEqual([(s["reason"], s["detail"]) for s in report["skipped"]], [("timeout", "чьи порты открыл Docker: docker не ответил за 10 с")])

    def test_unknown_firewall(self):
        denied = {"iptables -t filter -S": (4, "", "iptables v1.8.10 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)"),
                  "nft": (1, "", "Operation not permitted (you must be root)")}
        fake = self.network(**denied)
        fake.is_root = False
        report = self.report(fake, "list_ports")
        self.assertEqual({row["port"]: row["seen"] for row in report["inventory"]["ports"] if row["proto"] == "tcp"},
                         {22: "unknown", 53: "local", 80: "unknown", 3000: "unknown", 3101: "local", 5432: "unknown", 7000: "unknown", 9100: "private"})
        self.assertEqual({s["reason"] for s in report["skipped"]}, {"no_root"})

    def test_containers(self):
        rows = self.rows(self.network(), "list_containers", "containers")
        self.assertEqual(rows[0], {"id": "b165c9ac4ec8", "name": "shop-db-1", "image": "postgres:16", "state": "running", "status": "Up 4 hours",
                                   "project": "shop", "service": "db", "folder": "/srv/apps/shop"})


class ProgramsTest(ListTest):
    PACKAGES = ("installed\tnginx\t1.24.0\t1324\tsmall, powerful, scalable web/proxy server\ninstalled\tnginx-common\t1.24.0\t228\tcommon files\n"
                "installed\tvim\t9\t100\teditor\nconfig-files\thtop\t3\t100\tviewer\ninstalled\tpostgresql\t16\t80\tdatabase\n")

    def test_programs(self):
        old = gzip.compress(f"{stamp(LATER - 60)} install postgresql:all <none> 16\n{stamp(LATER)} install htop:amd64 <none> 3\n".encode())
        texts = {"/var/log/dpkg.log": f"{stamp(LATER)} install nginx:amd64 <none> 1.24\n{stamp(LATER)} install nginx-common:all <none> 1.24\n",
                 "/var/log/dpkg.log.2.gz": os.fsdecode(old), "/var/log/dpkg.log.1": f"{stamp(BORN - 9)} install vim:amd64 <none> 9\n",
                 "/var/lib/apt/extended_states": "Package: nginx-common\nArchitecture: amd64\nAuto-Installed: 1\n\nPackage: nginx\nAuto-Installed: 0\n",
                 "/usr/local/bin/bun": "", "/usr/local/bin/image-tool": "", "/snap/core22/1": "", "/snap/certbot/1": "",
                 "/usr/lib/node_modules/pm2/package.json": '{\n  "name": "pm2",\n  "version": "5.4.3"\n}', "/usr/lib/node_modules/npm/package.json": "{}",
                 "/usr/lib/node_modules/@nestjs/cli/package.json": "{}"}
        stats = {"/usr/local/bin/bun": (0o755, LATER), "/usr/local/bin/image-tool": (0o755, BORN - 5), "/snap/core22": (0o755, LATER),
                 "/snap/certbot": (0o755, LATER), "/usr/lib/node_modules/pm2": (0o755, LATER), "/usr/lib/node_modules/@nestjs/cli": (0o755, LATER)}
        # tar сохранил файлу старое время, а на сервере он появился сегодня.
        texts["/usr/local/bin/unpacked"], stats["/usr/local/bin/unpacked"] = "", (0o755, BORN - 10**6, 0, LATER)
        report = self.report(server({"dpkg-query": self.PACKAGES}, texts, stats), "list_programs")
        self.assertEqual(report["skipped"], [])
        rows = {row["name"]: row for row in report["inventory"]["packages"]}
        self.assertEqual({name: (row["source"], row["version"], row["at"]) for name, row in rows.items()}, {
            "nginx": ("apt", "1.24.0", LATER), "postgresql": ("apt", "16", LATER - 60), "bun": ("local", "", LATER), "certbot": ("snap", "", LATER),
            "pm2": ("npm", "5.4.3", LATER), "@nestjs/cli": ("npm", "", LATER), "unpacked": ("local", "", LATER)})
        self.assertEqual((rows["nginx"]["size"], rows["nginx"]["about"]), (1324 * 1024, "small, powerful, scalable web/proxy server"))
        self.assertEqual(report["inventory"]["facts"], [{"created_at": BORN, "installed": 4, "came_along": 1, "log_full": True}])

    def test_time_zone_was_changed(self):
        """Пакет поставили, пока сервер жил по UTC, а потом часы перевели на местное время."""
        zone, was = "TST-5", os.environ.get("TZ")
        self.addCleanup(time.tzset)
        self.addCleanup(lambda: os.environ.pop("TZ") if was is None else os.environ.update(TZ=was))
        os.environ["TZ"] = zone
        time.tzset()
        for moved, at in ((BORN + 7200, LATER), (BORN - 60, LATER - 5 * 3600)):
            written = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(LATER))
            fake = server({"dpkg-query": self.PACKAGES}, {"/var/log/dpkg.log": f"{written} install nginx:amd64 <none> 1.24\n", "/etc/localtime": ""},
                          {"/etc/localtime": (stat.S_IFLNK | 0o777, moved)})
            found = checkup.added(fake)
            self.assertEqual(found, {"nginx": at} if at >= BORN else {}, moved)

    def test_not_debian(self):
        self.assertEqual(self.report(FakeServer(), "list_programs")["skipped"][0]["reason"], "absent")

    PLAN = """NOTE: This is only a simulation!
Inst libkrb5-3 [1.20.1-6ubuntu2.12] (1.20.1-6ubuntu2.13 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []
Inst linux-image-6.8.0-163-generic (6.8.0-163.163 Ubuntu:24.04/noble-updates [amd64])
Inst openssl [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])
Inst curl [8.5.0-2ubuntu10.6] (8.5.0-2ubuntu10.8 Ubuntu:24.04/noble-updates [amd64])
Conf openssl (3.0.2 Debian-Security:12/stable-security [amd64])
"""
    # Исправление вышло в версии 10.7, а поставится уже следующая, обычная.
    POLICY = """linux-image-6.8.0-163-generic:
  Installed: (none)
  Candidate: 6.8.0-163.163
  Version table:
     6.8.0-163.163 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
curl:
  Installed: 8.5.0-2ubuntu10.6
  Candidate: 8.5.0-2ubuntu10.8
  Version table:
     8.5.0-2ubuntu10.8 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
     8.5.0-2ubuntu10.7 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 8.5.0-2ubuntu10.6 100
        100 /var/lib/dpkg/status
     8.5.0-2ubuntu10 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
"""
    ITSELF = {"apt-config": "LISTS='1'\nSETUP='1'\n", "systemctl": unit("apt-daily.timer") + "\n" + unit("apt-daily-upgrade.timer")}

    def test_updates(self):
        texts = {"/var/lib/apt/periodic/update-success-stamp": "", "/var/lib/apt/lists/x_InRelease": "", "/run/reboot-required": "",
                 "/run/reboot-required.pkgs": "linux-base\nlibc6\nlinux-base\n", "/usr/bin/unattended-upgrade": ""}
        stats = {"/var/lib/apt/periodic/update-success-stamp": (0o644, LATER), "/run/reboot-required": (0o644, LATER + 5)}
        fake = server(dict(self.ITSELF, **{"apt-get": self.PLAN, "apt-cache": self.POLICY}), texts, stats)
        report = self.report(fake, "list_updates")
        self.assertEqual([(row["name"], row["from"], row["to"], row["security"]) for row in report["inventory"]["updates"]], [
            ("libkrb5-3", "1.20.1-6ubuntu2.12", "1.20.1-6ubuntu2.13", True), ("linux-image-6.8.0-163-generic", "", "6.8.0-163.163", False),
            ("openssl", "3.0.1", "3.0.2", True), ("curl", "8.5.0-2ubuntu10.6", "8.5.0-2ubuntu10.8", True)])
        asked = next(args for args in fake.known if args[0] == "apt-cache")
        self.assertEqual(asked[asked.index("--") + 1:], ("linux-image-6.8.0-163-generic", "curl"), "об остальных уже знаем")
        self.assertEqual(report["inventory"]["facts"], [
            {"lists_at": LATER, "reboot": True, "reboot_since": LATER + 5, "reboot_for": ["libc6", "linux-base"], "auto_security": True}])

    def test_updates_itself(self):
        """Автообновления работают, только если есть всё сразу: настройка, программа и оба таймера."""
        def itself(config="LISTS='1'\nSETUP='1'\n", timers=("active", "active"), program=True):
            shown = "\n".join(unit(name, ActiveState=state) for name, state in zip(("apt-daily.timer", "apt-daily-upgrade.timer"), timers))
            return checkup.updates_itself(server({"apt-config": config, "systemctl": shown}, {"/usr/bin/unattended-upgrade" if program else "/usr/bin/apt": ""}))

        self.assertTrue(itself())
        self.assertTrue(itself("ALL='1'\nLISTS='always'\nSETUP='7'\n"))
        for config in ("", "LISTS='1'\n", "LISTS='0'\nSETUP='1'\n", "ALL='0'\nLISTS='1'\nSETUP='1'\n"):
            self.assertFalse(itself(config), config)
        self.assertFalse(itself(timers=("active", "inactive")))
        self.assertFalse(itself(program=False))

    def test_updates_unknown(self):
        """Если apt не ответил, остальное всё равно видно, а список обновлений не «пустой», а неизвестный."""
        report = self.report(server(dict(self.ITSELF, **{"apt-get": (-25, "", ""), "apt-config": "LISTS='1'\nSETUP='0'\n"})), "list_updates")
        self.assertEqual(report["skipped"][0]["detail"], "apt-get хотел записать файл, осмотр ему не дал")
        self.assertEqual((report["inventory"]["facts"][0]["lists_at"], report["inventory"]["facts"][0]["auto_security"]), (None, False))

    def test_apt_is_told_not_to_write(self):
        fake = server({"apt-get": self.PLAN, "apt-cache": self.POLICY})
        self.report(fake, "list_updates")
        for program in ("apt-get", "apt-cache"):
            command = next(args for args in fake.known if args[0] == program and "--version" not in args)
            for option in ("Dir::Cache::pkgcache=", "Dir::Cache::srcpkgcache=", "Dir::Log::Planner=", "Dir::Log::Solver=", "Debug::NoLocking=1"):
                self.assertEqual(command[command.index(option) - 1], "-o")
        self.assertIn("-s", next(args for args in fake.known if args[0] == "apt-get" and "--version" not in args))


class DiskTest(TempTest):
    def measure(self, top="", mounts=(), seconds=10, **limits):
        return checkup.measure(self.path(top) if top else self.top, list(mounts), seconds, **limits)

    def test_sizes(self):
        self.make("home/me/shop/a/b/c/d/big.log", text="x" * 300000)
        self.make("home/me/twin", text="y" * 200000)
        os.link(self.path("home/me/twin"), self.path("home/second"))
        with open(self.path("home/hole"), "wb") as f:
            f.truncate(10**9)
        os.symlink("/", self.path("home/everything"))
        sizes, big, complete = self.measure()
        shop, home = sizes[self.path("home/me/shop")], sizes[self.path("home")]
        self.assertTrue(complete)
        self.assertEqual(big, [])
        self.assertTrue(300000 <= shop < 400000, shop)
        self.assertTrue(500000 <= home < 700000, "файл с двумя именами посчитан один раз, дырка — ни разу: %d" % home)
        self.assertEqual(max(path.count("/") for path in sizes) - self.top.count("/"), 5, "глубже только считаем")

    def test_other_disks(self):
        self.make("srv/own", text="x" * 100000)
        self.make("srv/share/film", text="x" * 900000)
        mounts = [Mount(self.path("srv/share"), "nfs4", "0:50")]
        self.assertLess(self.measure(mounts=mounts)[0][self.top], 300000)

    def test_big_files(self):
        self.make("srv/dump.sql", text="x" * 5000)
        self.make("srv/old.sql", text="x" * 90000)
        for n in range(5):
            self.make("srv/small%d" % n, text="x" * 5000)
        previous = checkup.BIG_FILE, checkup.MAX_BIG_FILES
        checkup.BIG_FILE, checkup.MAX_BIG_FILES = 4096, 3
        self.addCleanup(lambda: [setattr(checkup, name, value) for name, value in zip(("BIG_FILE", "MAX_BIG_FILES"), previous)])
        big = self.measure()[1]
        self.assertEqual((len(big), big[0][1]), (3, self.path("srv/old.sql")))

    def test_out_of_time(self):
        self.make("srv/a", text="x")
        self.assertFalse(self.measure(seconds=-1)[2])

    def test_report(self):
        # Второй диск, он же ещё раз под другим именем, память и сетевая папка.
        mounts = ("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:17 / /data rw - xfs /dev/sdb1 rw\n3 1 8:17 /shop /srv/shop rw - xfs /dev/sdb1 rw\n"
                  "4 1 0:25 / /run rw - tmpfs tmpfs rw\n5 1 0:50 / /mnt/nas rw - nfs4 nas:/ rw\n")
        fake = FakeServer({"docker": '{"Type":"Images","Size":"1.5GB","TotalCount":"3"}\n{"Type":"Build Cache","Size":"0B","TotalCount":"0"}'},
                          {"/proc/self/mountinfo": mounts})
        fake.usage = lambda point: checkup.Space(60 * 2**30, 35 * 2**30, 1000, 900, False, 100 * 2**30)
        fake.sizes = lambda point: (({"/": 60 * 2**30, "/srv": 50 * 2**30, "/srv/tiny": 5}, [(10**9, "/srv/dump.sql", 5.5)], False) if point == "/"
                                    else ({point: 4096}, [], True))
        report = CheckTest.report(self, fake, "list_disk")
        self.assertEqual([(row["kind"], row["path"], row["bytes"]) for row in report["inventory"]["disk"]], [
            ("disk", "/", 60 * 2**30), ("disk", "/data", 60 * 2**30), ("docker", "images", 1500000000), ("docker", "cache", 0), ("folder", "/", 60 * 2**30),
            ("folder", "/srv", 50 * 2**30), ("file", "/srv/dump.sql", 10**9), ("folder", "/data", 4096)])
        self.assertEqual([(s["reason"], s["detail"]) for s in report["skipped"]], [("timeout", "/: посчитали не всё")])

    assertContract = CheckTest.assertContract


class DetailsTest(ListTest):
    LOG = [{"MESSAGE": "Started bot.service", "PRIORITY": "6"}, {"MESSAGE": "DATABASE_URL=postgres://bot:hunter2@db/shop", "PRIORITY": "3"},
           {"MESSAGE": list("Привет".encode()), "PRIORITY": "6"}, {"MESSAGE": None, "PRIORITY": "6"}, {"MESSAGE": EVIL + "конец\u2028ещё"},
           {"MESSAGE": "-----BEGIN " + "RSA PRIVATE KEY-----"}, {"MESSAGE": "hunter2/abc+def"}, {"MESSAGE": "-----END " + "RSA PRIVATE KEY-----"}, {"MESSAGE": "дальше"}]

    def service(self, log, name="bot.service"):
        shown = unit(name, User="bot", WorkingDirectory="!/srv/bot", DropInPaths="/etc/systemd/system/bot.service.d/a.conf",
                     ExecStart="{ path=/usr/bin/node ; argv[]=/usr/bin/node app.js --token hunter2 ; ignore_errors=no ; start_time=[n/a] }")
        lines = "\n".join(json.dumps(dict(row, __REALTIME_TIMESTAMP=str((LATER + n) * 10**6)), ensure_ascii=False) for n, row in enumerate(log))
        return server({"systemctl": shown, "journalctl": lines})

    def test_service(self):
        report = self.details(self.service(self.LOG), "show_service", "bot.service")
        self.assertEqual(report["inventory"]["details"], [{
            "command": "/usr/bin/node app.js --token ***", "user": "bot", "folder": "/srv/bot", "file": "/etc/systemd/system/bot.service",
            "changes": ["/etc/systemd/system/bot.service.d/a.conf"]}])
        log = report["inventory"]["log"]
        self.assertEqual([row["text"] for row in log[:4]], ["Started bot.service", "DATABASE_URL=postgres://***@db/shop", "Привет", "(длинная строка, здесь не видна)"])
        self.assertTrue(log[4]["text"].endswith("ещё"))
        self.assertEqual([row["text"] for row in log[5:]], ["***", "***", "***", "дальше"])
        self.assertEqual((log[0]["at"], log[1]["level"], log[4]["level"]), (LATER, 3, None))
        self.assertNotIn("hunter2", json.dumps(report))

    def test_key_without_beginning(self):
        report = self.details(self.service(self.LOG[6:]), "show_service", "bot.service")
        self.assertEqual([row["text"] for row in report["inventory"]["log"]], ["***", "***", "дальше"])

    def test_names_that_are_not_services(self):
        for name in ("--root=/x.service", "-H.service", "a b.service", "../etc.service", "*.service", "bot.socket", "bot", "x" * 300 + ".service", "бот.service"):
            fake = self.service([])
            self.assertEqual(self.details(fake, "show_service", name)["skipped"][0]["reason"], "absent", name)
            self.assertEqual(fake.known, {}, "до программ имя не дошло")
        fake = server({"systemctl": unit("nope.service", LoadState="not-found", ActiveState="inactive")})
        self.assertEqual(self.details(fake, "show_service", "nope.service")["skipped"][0]["reason"], "absent")

    def test_file_is_gone(self):
        """Файл службы удалили, а она ещё упавшая: журнал нужен."""
        fake = server({"systemctl": unit("gone.service", LoadState="not-found", ActiveState="failed", FragmentPath=""), "journalctl": ""})
        report = self.details(fake, "show_service", "gone.service")
        self.assertEqual((len(report["inventory"]["details"]), report["skipped"]), (1, []))

    def test_process(self):
        fake = FakeServer(texts={"/proc/77/cmdline": "node\0--token\0hunter2\0--port\0003000\0"})
        self.assertEqual(self.details(fake, "show_process", "77")["inventory"]["details"][0]["command"], "node --token *** --port 3000")
        for words, shown in (
                ("sync|--password=my hunter2 pass|--port|1", "sync --password=*** --port 1"), ("sync|--password|my hunter2 pass|--port|1", "sync --password *** --port 1"),
                ("env|PGPASSWORD=my hunter2|pg_dump|shop", "env PGPASSWORD=*** pg_dump shop"), ("sh|-c|run --password=hunter2 && send all", "sh -c run --password=*** && send all"),
                ("bot|--name=Мой бот|--sort key=2", "bot --name=Мой бот --sort key=2")):
            fake = FakeServer(texts={"/proc/77/cmdline": words.replace("|", "\0") + "\0"})
            self.assertEqual(self.details(fake, "show_process", "77")["inventory"]["details"][0]["command"], shown)
        long = "java " + "x" * (checkup.MAX_TEXT - 5)
        self.assertEqual(self.details(FakeServer(texts={"/proc/77/cmdline": long}), "show_process", "77")["inventory"]["details"][0]["command"], long, "команду читают целиком")
        for pid in ("78", "0", "-1", "1/../77", "self", "٧٧"):
            self.assertEqual(self.details(fake, "show_process", pid)["skipped"][0]["reason"], "absent", pid)


if __name__ == "__main__":
    unittest.main()
