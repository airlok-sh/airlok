"""Осмотр сервера: место, память, копии, секреты и сайты. Запуск: python3 -m unittest discover tests"""
import base64
import json
import os
import stat
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_checkup import LINUX, CheckTest, FakeServer, TempTest, file  # noqa: E402

import checkup  # noqa: E402
from checkup import Skip, Space  # noqa: E402

GB = checkup.GB
DAY = checkup.DAY
NOW = time.time()
SHOP, OTHER = "a1" * 32, "b2" * 32
# Собраны из кусков, чтобы файл не принимали за утечку настоящих ключей.
ANTHROPIC = "sk-" + "ant-api03-" + "aB3dE5fGh7" * 4
STRIPE = "sk_" + "live_" + "aB3dE5fGh7" * 3


def jwt(role):
    parts = [{"alg": "HS256", "typ": "JWT"}, {"iss": "supabase", "role": role}]
    return ".".join([base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=") for p in parts] + ["c2lnbmF0dXJlMTIz"])


class DataServer(FakeServer):
    """FakeServer, у которого есть ещё ссылки и место на дисках."""

    def __init__(self, programs=None, texts=None, disk=(), links=None, spaces=None, **options):
        super().__init__(programs, texts, disk, **options)
        self.links, self.spaces = links or {}, spaces or {}

    def start(self, args, seconds):
        answer = self.programs.get(args[0])
        return (0, answer(args), "") if callable(answer) else super().start(args, seconds)

    def read(self, path, limit=checkup.MAX_READ, part=False):
        text = super().read(path, limit)
        return text[:limit] if part else text

    def real(self, path):
        for link, target in self.links.items():
            if path == link or path.startswith(link + "/"):
                return self.answer(target, path) + path[len(link):]
        return path

    def usage(self, point):
        return self.answer(self.spaces.get(point), point)


def processes(*rows):
    """Файлы /proc: (номер, аргументы, номер контейнера). Первый процесс есть на любом сервере."""
    texts = {}
    for pid, args, container in [(1, ["/sbin/init"], ""), *rows]:
        texts["/proc/%s/cmdline" % pid] = "\0".join(args) + "\0"
        texts["/proc/%s/cgroup" % pid] = "0::/system.slice/%s\n" % ("docker-%s.scope" % container if container else "app.service")
    return texts


def docker(**names):
    """Ответы docker ps и docker inspect: имя=номер контейнера."""
    listing = [{"Id": number, "Name": "/" + name.replace("_", "-"), "Config": {"Image": "postgres:16"}, "State": {"Running": True}}
               for name, number in names.items()]
    return lambda args: "\n".join(names.values()) if args[1] == "ps" else json.dumps(listing)


class FindingsTest(CheckTest):
    def look(self, name, server):
        """Находки проверки: id → уровень и места. Вопросы — с уровнем «?»."""
        self.last = self.report(server, name)
        found = {}
        for f in self.last["findings"]:
            found.setdefault(f["id"], (f["level"], []))[1].extend(e["value"] for e in f["evidence"])
        for q in self.last["questions"]:
            found.setdefault(q["id"], ("?", []))[1].extend(e["value"] for e in q["evidence"])
        return found


class DiskTest(FindingsTest):
    def disk(self, used, free, inodes=(1000, 900), point="/", read_only=False, mounts=""):
        texts = {"/proc/self/mountinfo": "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n" + mounts}
        spaces = {"/": Space(GB, 40 * GB, 1000, 900, False)}
        spaces[point] = Space(int(used * GB), int(free * GB), *inodes, read_only)
        return self.look("disk", DataServer(texts=texts, spaces=spaces))

    def test_thresholds_are_the_same_as_in_the_dashboard(self):
        for used, free, level in [
            (84, 16, ""), (85, 15, ""), (90, 9.9, "high"), (84, 16.1, ""), (43, 7, "high"), (94, 6, "high"), (95, 5, "crit"), (950, 50, "crit"),
            (3, 0.9, "crit"), (900, 100, ""), (0, 0, "crit"),
        ]:
            with self.subTest(used=used, free=free):
                self.assertEqual({v[0] for v in self.disk(used, free).values()}, {level} - {""})

    def test_reserved_for_root_is_not_free(self):
        self.assertEqual(checkup.percent(95, 0), 100)
        self.assertEqual(checkup.percent(1, 999), 1)

    def test_small_separate_disk(self):
        """На диске в два гигабайта меньше гигабайта свободно почти всегда."""
        data = "2 1 8:2 / /data rw - ext4 /dev/sdb1 rw\n"
        self.assertEqual(self.disk(1.2, 0.8, point="/data", mounts=data), {})
        self.assertEqual(self.disk(1.8, 0.2, point="/data", mounts=data), {"disk.full": ("crit", ["/data"])})

    def test_boot(self):
        boot = "2 1 8:2 / /boot rw - ext4 /dev/sda2 rw\n"
        self.assertEqual(self.disk(0.3, 0.1, point="/boot", mounts=boot), {})
        self.assertEqual(self.disk(0.39, 0.01, point="/boot", mounts=boot), {"disk.boot_full": ("high", ["/boot"])})

    def test_what_is_not_a_disk(self):
        """Образы snap полны всегда, диск только для чтения не переполнить, а сетевой трогать нельзя."""
        self.assertEqual(self.disk(9, 0, point="/snap/core", mounts="2 1 7:1 / /snap/core ro - squashfs /dev/loop1 ro\n"), {})
        self.assertEqual(self.disk(9, 0, point="/iso", read_only=True, mounts="2 1 7:1 / /iso ro - ext4 /dev/loop1 ro\n"), {})
        self.assertEqual(self.disk(9, 0, point="/nfs", mounts="2 1 0:50 / /nfs rw - nfs4 nas:/ rw\n"), {})
        self.assertEqual(self.disk(9, 0, point="/run", mounts="2 1 0:51 / /run rw - tmpfs tmpfs rw\n"), {})

    def test_same_disk_in_two_places(self):
        self.assertEqual(self.disk(96, 4, mounts="2 1 8:1 /srv /mnt/srv rw - ext4 /dev/sda1 rw\n"), {"disk.full": ("crit", ["/"])})

    def test_inodes(self):
        self.assertEqual(self.disk(1, 40, inodes=(1000, 110)), {})
        self.assertEqual(self.disk(1, 40, inodes=(1000, 90)), {"disk.inodes": ("high", ["/"])})
        self.assertEqual(self.disk(1, 40, inodes=(1000, 10)), {"disk.inodes": ("crit", ["/"])})
        self.assertEqual(set(self.disk(43, 7, inodes=(1000, 0))), {"disk.filling", "disk.inodes"}, "мало места не заслоняет того, что файлов уже не создать")
        self.assertEqual(self.disk(1, 40, inodes=(0, 0)), {}, "у btrfs предела на число файлов нет")

    def test_unanswered(self):
        self.look("disk", DataServer(spaces={"/": Skip("error", "/")}))
        self.assertEqual(self.reasons(self.last), {"disk": "error"})

    def test_percent_does_not_change_the_fingerprint(self):
        prints = []
        for used in 96, 97:
            self.disk(used, 100 - used)
            prints.append(self.last["findings"][0]["fingerprint"])
        self.assertEqual(*prints)


class MemoryTest(FindingsTest):
    def memory(self, total=2000, free=1000, swap=1000, **texts):
        rows = "MemTotal: %d kB\nMemFree: 1 kB\nMemAvailable: %d kB\nSwapTotal: %d kB\n" % (total * 1024, free * 1024, swap * 1024)
        return self.look("memory", DataServer(texts={"/proc/meminfo": rows, **{k.replace("_", "/"): v for k, v in texts.items()}}))

    def test_full(self):
        self.assertEqual(self.memory(free=161), {})
        self.assertEqual(self.memory(free=150), {"memory.full": ("high", ["память"])})
        self.assertEqual(self.last["findings"][0]["confidence"], "likely", "видели только один момент")

    def test_zfs_cache_is_given_back(self):
        self.assertEqual(self.memory(free=150, _proc_spl_kstat_zfs_arcstats="name type data\nsize    4    %d\n" % GB), {})

    def test_swap(self):
        self.assertEqual(self.memory(swap=0), {"memory.no_swap": ("low", ["swap"])})
        self.assertEqual(self.memory(total=8000, free=4000, swap=0), {})
        server = DataServer(texts={"/proc/meminfo": "MemTotal: 2000000 kB\nMemAvailable: 1000000 kB\nSwapTotal: 0 kB\n", "/run/systemd/container": "lxc"})
        self.assertEqual(self.look("memory", server), {}, "в контейнере swap не завести")

    def test_unreadable(self):
        self.look("memory", DataServer(texts={"/proc/meminfo": "MemTotal: 5 kB\n"}))
        self.assertEqual(self.reasons(self.last), {"memory": "error"})


class KilledTest(FindingsTest):
    PLAIN = "%d.000001 vps kernel: Out of memory: Killed process 77 (next-server (v1) total-vm:1kB, anon-rss:1kB\n"
    LIMIT = ("%d.5 vps kernel: oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,oom_memcg=/system.slice/docker-" + SHOP +
             ".scope,task_memcg=/system.slice/docker-" + SHOP + ".scope,task=node,pid=88,uid=0\n"
             "%d.6 vps kernel: Memory cgroup out of memory: Killed process 88 (node) total-vm:1kB\n")

    def log(self, text, **options):
        return self.look("oom", DataServer({"journalctl": text, "docker": docker(shop_app=SHOP)}, **options))

    def test_recent(self):
        self.assertEqual(self.log(self.PLAIN % (NOW - 3600) * 2), {"memory.killed": ("high", ["next-server (v1"])})
        self.assertIn("случаев: 2", self.last["findings"][0]["evidence"][0]["detail"])
        self.assertNotIn("предел", self.last["findings"][0]["evidence"][0]["detail"])

    def test_older_than_a_day(self):
        self.assertEqual(self.log(self.PLAIN % (NOW - 3 * DAY)), {"memory.killed": ("low", ["next-server (v1"])})

    def test_container_is_named(self):
        self.log(self.LIMIT % (NOW - 60, NOW - 60))
        place, = self.last["findings"][0]["evidence"]
        self.assertEqual((place["value"], place["owner"]), ("node", "docker:shop-app"))
        self.assertIn("предел", place["detail"])

    def test_nobody_was_killed(self):
        self.assertEqual(self.log((1, "-- No entries --\n", "")), {})
        self.assertEqual(self.log("%d.1 vps kernel: Out of memory handling is on\n" % NOW), {})
        self.assertEqual(self.last["skipped"], [])

    def test_journal_we_may_not_read(self):
        hint = "Hint: You are currently not seeing messages from other users and the system.\n"
        self.log((0, "", hint), root=False)
        self.assertEqual(self.reasons(self.last), {"oom": "no_root"})
        self.log((1, "", "Compiled without pattern matching support\n"))
        self.assertEqual(self.reasons(self.last), {"oom": "error"})
        self.log((1, "", "journalctl: unrecognized option '--grep'\n"))
        self.assertEqual(self.reasons(self.last), {"oom": "error"})
        self.log((1, "", "No journal files were found.\n"))
        self.assertEqual(self.reasons(self.last), {"oom": "absent"})
        self.log("", texts={"/run/systemd/container": "lxc"})
        self.assertEqual(self.reasons(self.last), {"oom": "absent"})


def postgres(pid=10, container="", tables=("16385",)):
    texts = processes((pid, ["/usr/lib/postgresql/16/bin/postgres", "-D", "/var/lib/postgresql/16/main"], container),
                      (pid + 1, ["postgres: 16/main: checkpointer "], container))
    for table in ("1247", "13455_vm", *tables):
        texts["/proc/%d/cwd/base/5/%s" % (pid, table)] = ""
    return texts


class BackupsTest(FindingsTest):
    TIMERS = "Wed 2026-12-23 00:00:00 UTC 3h left Tue 2026-12-22 00:00:00 UTC 20h ago %s.timer %s.service\n"
    SQLITE = "SQLite format 3\0"
    PASSWD = "root:x:0:0:root:/root:/bin/bash\nme:x:1000:1000::/home/me:/bin/bash\n"

    def backups(self, texts=None, disk=(), programs=None, **options):
        known = {"/etc/passwd": self.PASSWD, **processes(), **(texts or {})}
        return self.look("backups", DataServer({"systemctl": "", **(programs or {})}, known, disk, **options))

    def cron(self, line, disk=(), **files):
        return self.backups({**postgres(), "/var/spool/cron/crontabs/root": line + "\n", **files}, disk)

    def test_none(self):
        self.assertEqual(self.backups(postgres()), {"backup.none": ("high", ["PostgreSQL"])})
        self.assertEqual(self.last["findings"][0]["confidence"], "likely", "копии хостера не видны")

    def test_fresh_database_has_nothing_to_lose(self):
        self.assertEqual(self.backups(postgres(tables=())), {})
        mysql = {"/proc/20/cwd/mysql/user.ibd": "", "/proc/20/cwd/ibdata1": "", "/proc/20/cwd/#innodb_redo/x.ibd": "", "/proc/20/cwd/empty/db.opt": ""}
        server = processes((20, ["/usr/sbin/mariadbd"], ""))
        self.assertEqual(self.backups({**server, **mysql}), {})
        self.assertEqual(self.backups({**server, **mysql, "/proc/20/cwd/shop/orders.ibd": ""}), {"backup.none": ("high", ["MariaDB"])})

    def test_unknown_contents_is_a_question(self):
        self.assertEqual(self.backups(processes((20, ["/usr/bin/mongod", "--auth"], ""))), {"backup.unclear": ("?", ["MongoDB"])})

    def test_word_in_a_comment_is_not_a_copy(self):
        for line in "# backup: pg_dump shop", "0 3 * * * /usr/bin/true # pg_dump backup", "  # 0 3 * * * pg_dump shop > /backup/shop.sql":
            with self.subTest(line=line):
                self.assertIn("backup.none", self.cron(line))
        self.assertIn("backup.none", self.cron("0 3 * * * /root/job.sh", **{"/root/job.sh": "#!/bin/sh\n# потом добавить pg_dump и backup\ntrue\n"}))

    def test_scheduled(self):
        for line in "0 3 * * * pg_dump shop | gzip > /srv/copies/shop.sql.gz", "@daily docker exec db pg_dumpall -U postgres > /srv/all.sql":
            with self.subTest(line=line):
                self.assertEqual(self.cron(line), {"backup.same_server": ("?", ["PostgreSQL"])})
        self.assertEqual(self.cron("0 3 * * * pg_dump shop | rclone rcat s3:copies/shop.sql"), {}, "копия уже в другом месте")

    def test_script_behind_the_command(self):
        script = "#!/bin/bash\npg_dump shop > /srv/shop.sql\naws s3 cp /srv/shop.sql s3://copies/\n"
        for line, path in [
            ("0 3 * * * /srv/shop/copy.sh", "/srv/shop/copy.sh"), ("0 3 * * * cd /srv/shop && ./copy.sh", "/srv/shop/copy.sh"),
            ("0 3 * * * bash ~/copy.sh", "/root/copy.sh"), ("0 3 * * * bash copy.sh >/dev/null 2>&1", "/root/copy.sh"),
            ("0 3 * * * $HOME/bin/copy", "/root/bin/copy"),
        ]:
            with self.subTest(line=line):
                self.assertEqual(self.cron(line, **{path: script}), {})

    def test_timer(self):
        show = "ExecStart={ path=/usr/local/bin/copy ; argv[]=/usr/local/bin/copy ; ignore_errors=no ; start_time=[n/a] }\nId=copy.service\n"
        programs = {"systemctl list-timers --plain --no-legend --no-pager --full": self.TIMERS % ("copy", "copy") + self.TIMERS % (("dpkg-db-backup",) * 2),
                    "systemctl show --property=Id,ExecStart -- copy.service": show}
        self.assertEqual(self.backups({**postgres(), "/usr/local/bin/copy": "pgbackrest backup\n"}, programs=programs), {})

    def test_system_jobs_are_not_copies(self):
        """dpkg-db-backup копирует список пакетов."""
        texts = {**postgres(), "/etc/cron.daily/dpkg": "/usr/libexec/dpkg/dpkg-db-backup\n", "/etc/cron.daily/apt-compat": "exec /usr/lib/apt/apt.systemd.daily\n",
                 "/usr/lib/apt/apt.systemd.daily": "do_cache_backup\n"}
        self.assertIn("backup.none", self.backups(texts, programs={"systemctl": self.TIMERS % (("dpkg-db-backup",) * 2)}))

    def test_unclear_copy_is_a_question(self):
        for line in "0 3 * * * /srv/backup.sh", "0 3 * * * restic backup /srv", "0 3 * * * tar czf /srv/all.tgz /home":
            with self.subTest(line=line):
                self.assertEqual(self.cron(line), {"backup.unclear": ("?", ["PostgreSQL"])})

    def test_dump_of_another_kind(self):
        self.assertNotIn("backup.same_server", self.cron("0 3 * * * mysqldump shop > /srv/shop.sql"))

    def test_only_one_of_two_is_copied(self):
        texts = {**postgres(10, SHOP), **postgres(30, OTHER), "/etc/cron.d/copy": "0 3 * * * root docker exec shop-db pg_dump shop > /srv/shop.sql\n"}
        found = self.backups(texts, programs={"docker": docker(shop_db=SHOP, blog_db=OTHER)})
        self.assertEqual(set(found), {"backup.same_server", "backup.none"})
        owners = {q["id"]: [e["owner"] for e in q["evidence"]] for q in self.last["findings"] + self.last["questions"]}
        self.assertEqual(owners, {"backup.same_server": ["docker:shop-db"], "backup.none": ["docker:blog-db"]})
        texts["/etc/cron.d/copy"] = "0 3 * * * root pg_dump shop > /srv/shop.sql\n"
        self.assertEqual(self.backups(texts, programs={"docker": docker(shop_db=SHOP, blog_db=OTHER)}), {"backup.unclear": ("?", ["PostgreSQL"] * 2)})

    def test_one_script_for_two_databases(self):
        texts = {**postgres(10, SHOP), **postgres(30, OTHER), "/etc/crontab": "0 3 * * * root /opt/dump.sh shop-db\n0 4 * * * root /opt/dump.sh crm-db\n",
                 "/opt/dump.sh": "docker exec $1 pg_dump -U postgres app | curl -T - https://copies.example.com/\n"}
        self.assertEqual(self.backups(texts, programs={"docker": docker(shop_db=SHOP, crm_db=OTHER)}), {})

    def test_name_inside_another_word(self):
        texts = {**postgres(10), **postgres(30, OTHER), "/etc/crontab": "0 3 * * * root pg_dump mydb | curl -T - https://copies.example.com/\n"}
        self.assertEqual(set(self.backups(texts, programs={"docker": docker(db=OTHER)})), {"backup.unclear"})

    def test_docker_that_did_not_answer(self):
        self.assertEqual(self.backups(postgres(), programs={"docker": Skip("error", "docker стоит из snap")}), {"backup.unclear": ("?", ["PostgreSQL"])})
        self.assertEqual(self.reasons(self.last), {"backups": "error"})

    def test_folders_of_at(self):
        self.assertIn("backup.none", self.backups({**postgres(), "/var/spool/cron/atjobs": Skip("error", "не обычный файл"), "/var/spool/cron/atspool": Skip("error")}))
        self.assertEqual(self.last["skipped"], [])

    def test_our_own_command_copies_only_its_app(self):
        show = "ExecStart={ path=/usr/local/sbin/airlok-backup ; argv[]=/usr/local/sbin/airlok-backup shop --nightly ; ignore_errors=no }\nId=airlok-backup@shop.service\n"
        programs = {"systemctl list-timers --plain --no-legend --no-pager --full": self.TIMERS % (("airlok-backup@shop",) * 2),
                    "systemctl show --property=Id,ExecStart -- airlok-backup@shop.service": show, "docker": docker(shop_db_1=SHOP, blog_db_1=OTHER)}
        self.backups({**postgres(10, SHOP), **postgres(30, OTHER), "/usr/local/sbin/airlok-backup": "pg_dump\n"}, programs=programs)
        self.assertEqual([e["owner"] for e in self.last["findings"][0]["evidence"]], ["docker:blog-db-1"])

    def test_files_of_copies(self):
        old, fresh = file("/srv/backups/shop.sql.gz", size=9000, mtime=NOW - 40 * DAY), file("/srv/backups/shop.sql.gz", size=9000, mtime=NOW - DAY)
        self.assertEqual(self.backups(postgres(), [old]), {"backup.none": ("high", ["PostgreSQL"])})
        self.assertIn("последняя копия", self.last["findings"][0]["evidence"][0]["detail"])
        self.assertEqual(self.backups(postgres(), [fresh]), {"backup.unclear": ("?", ["PostgreSQL"])})
        self.assertEqual(self.cron("0 3 * * * pg_dump shop > /srv/backups/shop.sql.gz", [old]), {"backup.late": ("?", ["PostgreSQL"])})
        empty = fresh._replace(size=20)
        self.assertIn("backup.none", self.backups(postgres(), [empty]), "сломанный pg_dump оставляет пустой файл")

    def test_schema_is_not_a_copy(self):
        disk = [file("/srv/shop/schema.sql", size=9000, mtime=NOW), file("/srv/shop/migrations/001_init.sql", size=9000, mtime=NOW)]
        self.assertIn("backup.none", self.backups(postgres(), disk))

    def sqlite(self, path, cron="", when=NOW - DAY, size=20480, more=(), text=None):
        return self.backups({path: text or self.SQLITE, "/etc/crontab": cron + "\n"}, [file(path, size=size, mtime=when), *more])

    def test_sqlite(self):
        self.assertEqual(self.sqlite("/home/me/bot/bot.db"), {"backup.none": ("high", ["/home/me/bot/bot.db"])})
        self.assertEqual(self.sqlite("/var/lib/docker/volumes/n8n/_data/database.sqlite")["backup.none"][0], "high")

    def test_sqlite_copied(self):
        path = "/home/me/bot/bot.db"
        for line in ("0 3 * * * root sqlite3 /home/me/bot/bot.db \".backup '/srv/bot.db'\"", "0 3 * * * root cp /home/me/bot/bot.db /srv/",
                     "0 3 * * * root tar czf /srv/bot.tgz /home/me/bot/", "0 3 * * * me cd /home/me/bot && sqlite3 bot.db .dump > /srv/bot.sql"):
            with self.subTest(line=line):
                self.assertEqual(self.sqlite(path, line), {"backup.same_server": ("?", [path])})
        self.assertIn("backup.none", self.sqlite(path, "0 3 * * * root python3 /home/me/bot/clean.py bot.db"))
        self.assertIn("backup.unclear", self.sqlite(path, "0 3 * * * root cp /etc/hosts /srv/"))

    def test_sqlite_not_worth_a_word(self):
        for path in ("/var/lib/fail2ban/fail2ban.sqlite3", "/var/lib/command-not-found/commands.db", "/home/me/.config/app/state.db", "/srv/shop/tests/data.sqlite",
                     "/srv/backups/bot.db", "/srv/bot/bot-2026-12-20.db", "/usr/share/nginx/geo.db", "/root/.cursor-server/state.db",
                     "/opt/wabot/session/Default/first_party_sets.db"):
            with self.subTest(path=path):
                self.assertEqual(self.sqlite(path), {})
        self.assertEqual(self.sqlite("/srv/a/thumbs.db", text="не база"), {})
        self.assertEqual(self.sqlite("/srv/a/new.db", size=4096), {})

    def test_sqlite_we_are_not_sure_about(self):
        self.assertEqual(self.sqlite("/srv/a/a.db", when=NOW - 100 * DAY), {"backup.unclear": ("?", ["/srv/a/a.db"])})
        self.assertEqual(self.sqlite("/var/lib/vaultwarden/db.sqlite3"), {"backup.unclear": ("?", ["/var/lib/vaultwarden/db.sqlite3"])})
        log = file("/srv/a/a.db-wal", mtime=NOW)
        self.assertEqual(self.sqlite("/srv/a/a.db", when=NOW - 100 * DAY, more=[log]), {"backup.none": ("high", ["/srv/a/a.db"])})

    def test_unseen_schedule_is_not_absence(self):
        self.assertEqual(self.backups(postgres(), programs={"systemctl": Skip("timeout", "systemctl")}), {"backup.unclear": ("?", ["PostgreSQL"])})
        self.assertEqual(self.reasons(self.last), {"backups": "timeout"})

    def test_without_root(self):
        self.assertEqual(self.backups(postgres(), root=False), {})
        self.assertEqual(self.reasons(self.last), {"backups": "no_root"})

    def test_secrets_of_commands_stay_inside(self):
        self.cron("0 3 * * * PGPASSWORD=hunter2 pg_dump shop > /srv/shop.sql; echo hunter2 | mail me")
        self.assertNotIn("hunter2", json.dumps(self.last))


NGINX = processes((50, ["nginx: master process /usr/sbin/nginx -g daemon on;"], ""), (51, ["nginx: worker process"], ""))
NGINX["/proc/50/status"] = "Name:\tnginx\nUid:\t0\t0\t0\t0\n"
NGINX["/proc/51/status"] = "Name:\tnginx\nUid:\t33\t33\t33\t33\n"


def conf(servers, **files):
    """Работающий nginx с такими блоками server."""
    return {**NGINX, "/etc/nginx/nginx.conf": "user www-data;\nevents { worker_connections 768; }\nhttp {\n include sites-enabled/*;\n}\n",
            "/etc/nginx/sites-enabled/shop": servers, **files}


class NginxTest(unittest.TestCase):
    def test_words(self):
        text = """
        # server_tokens off;
        log_format main '$remote_addr "$request" # не комментарий; {';
        location ~ \\.(png|jpg)$ { expires 30d; }   # хвост
        location ~ "^/[a-z]{2,3}$" { root /srv/${host}/x; }
        content_by_lua_block { if x then ngx.say("}{") end }
        return 200 "";
        """
        tree = checkup.parse_nginx(text)
        self.assertEqual([d.name for d in tree], ["log_format", "location", "location", "content_by_lua_block", "return"])
        self.assertEqual(tree[0].args, ("main", '$remote_addr "$request" # не комментарий; {'))
        self.assertEqual(tree[1].args, ("~", "\\.(png|jpg)$"))
        self.assertEqual((tree[2].args[1], tree[2].block[0].args), ("^/[a-z]{2,3}$", ("/srv/${host}/x",)))
        self.assertEqual(tree[4].args, ("200", ""))

    def test_broken_text_does_not_hang(self):
        started = time.monotonic()
        for text in "}}}} a", "a { b { c", "\\", '"' + "\\" * 50000, "a " * 100000, "{" * 100000, "'" * 9999:
            checkup.parse_nginx(text)
        self.assertLess(time.monotonic() - started, 5)

    def test_include(self):
        texts = {"/etc/nginx/nginx.conf": "http { include conf.d/*.conf; include /home/*/web/nginx.conf; include missing/*.conf; include nothing.conf; }",
                 "/etc/nginx/conf.d/a.conf": "server { server_name a.ru; include snippets/tls.conf; }", "/etc/nginx/conf.d/.hidden.conf": "server { server_name hidden.ru; }",
                 "/etc/nginx/conf.d/b.conf.off": "server { server_name off.ru; }", "/etc/nginx/snippets/tls.conf": "listen 443 ssl; include conf.d/a.conf;",
                 "/home/me/web/nginx.conf": "server { server_name me.ru; }"}
        config = checkup.nginx_config(DataServer(texts=texts))
        sites = checkup.nginx_sites(config.tree)
        self.assertEqual([s.names for s in sites], [("a.ru",), ("me.ru",)])
        self.assertTrue(sites[0].listens[0].tls)
        self.assertEqual(config.missed, [])
        texts["/etc/nginx/conf.d/c.conf"] = Skip("no_root", "/etc/nginx/conf.d/c.conf")
        self.assertEqual([m.reason for m in checkup.nginx_config(DataServer(texts=texts)).missed], ["no_root"])

    def test_include_from_a_dead_disk(self):
        texts = {"/etc/nginx/nginx.conf": "http { include /nfs/*.conf; include /nfs/x.conf; }", "/nfs/x.conf": "server { }",
                 "/proc/self/mountinfo": "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:50 / /nfs rw - nfs4 nas:/ rw\n"}
        config = checkup.nginx_config(DataServer(texts=texts))
        self.assertEqual((checkup.nginx_sites(config.tree), [m.reason for m in config.missed]), ([], ["error"]))

    def test_listen(self):
        for args, port, tls, public in [
            ("80", "80", False, True), ("443 ssl http2", "443", True, True), ("[::]:443 ssl", "443", True, True), ("127.0.0.1:8080", "8080", False, False),
            ("unix:/run/x.sock", "80", False, False), ("[::1]:80", "80", False, False), ("203.0.113.5", "80", False, True), ("*:8443 quic", "8443", True, True),
            ("100.101.102.103:80", "80", False, False), ("10.0.0.5:443 ssl", "443", True, False), ("[fd7a::1]:80", "80", False, False), ("vps.ru:80", "80", False, True),
        ]:
            with self.subTest(args=args):
                self.assertEqual(checkup.parse_listen(args.split(), False), (port, tls, public))

    def test_location(self):
        """Порядок — как в документации nginx."""
        block = checkup.parse_nginx("""
            location = / { set $a A; } location / { set $a B; } location /documents/ { set $a C; location ~ \\.txt$ { set $a N; } }
            location ^~ /images/ { set $a D; } location ~* \\.(gif|jpg)$ { set $a E; } location ~\\.php$ { set $a F; }""")
        for uri, expected in [("/", "A"), ("/index.html", "B"), ("/documents/a.html", "C"), ("/images/1.gif", "D"), ("/documents/1.JPG", "E"),
                              ("/documents/a.txt", "N"), ("/x.php", "F"), ("/x.PHP", "B")]:
            with self.subTest(uri=uri):
                self.assertEqual(checkup.find_location(block, uri)[0][-1][0].args[1], expected)


def certificate(start, end, issuer="R12", subject="shop.example.com", full=False):
    """Кусок настоящего сертификата, который нужен разбору: издатель, сроки и владелец."""
    def name(text):
        return bytes([0x30, len(text)]) + text.encode()

    def moment(seconds):
        text = time.strftime("%Y%m%d%H%M%SZ" if full else "%y%m%d%H%M%SZ", time.gmtime(seconds)).encode()
        return bytes([0x18 if full else 0x17, len(text)]) + text
    dates = moment(start) + moment(end)
    der = b"\x30\x82\x01\x00\x02\x01\x05" + name(issuer) + bytes([0x30, len(dates)]) + dates + name(subject) + b"\x30\x59" + b"\7" * 89
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % base64.encodebytes(der).decode()


REAL = """-----BEGIN CERTIFICATE-----
MIIBaTCCARCgAwIBAgIUHEfKrvEG2g+061RpEnhDoNOAdvgwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQc2hvcC5leGFtcGxlLmNvbTAeFw0yNjEyMjIxODM0NThaFw0y
NzAzMjIxODM0NThaMBsxGTAXBgNVBAMMEHNob3AuZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAT3rm56iY5qv8ggjQZdkVfYPfBo2ywSDoB1DDtL
OaGEYYcfq9UXd/W/E/SBz6207tYOnE20V7cyOgjPMCKQXpHmozIwMDAdBgNVHQ4E
FgQU2a6gCqyN8LmX9Jm+i+uDFRBskeIwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO
PQQDAgNHADBEAiBq+hXnt2AkgIj4ysTl0xCANMPTYDXGSYKPAeqoIGsimAIgdYpd
xPvNI5sk0VW0ptMmF5Ja2bfbpML2UUptUKFSmCQ=
-----END CERTIFICATE-----
"""


class CertificateTest(unittest.TestCase):
    def test_real_one(self):
        found = checkup.parse_certificate(REAL)
        self.assertEqual((found.start, found.end), (1797964498, 1805740498))
        self.assertTrue(found.self_signed)

    def test_dates(self):
        for full in False, True:
            found = checkup.parse_certificate(certificate(1700000000, 1707776000, full=full))
            self.assertEqual(found, (1700000000, 1707776000, False))
        self.assertTrue(checkup.parse_certificate(certificate(1, 2, "me", "me", full=True)).self_signed)

    def test_not_a_certificate(self):
        for text in "", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----":
            self.assertIsNone(checkup.parse_certificate(text))

    def test_share_of_life(self):
        """Срок, сколько осталось дней и уровень."""
        for life, left, level in [
            (90, 30, ""), (90, 23, ""), (90, 22, "high"), (90, 10, "high"), (90, 9, "crit"), (45, 15, ""), (45, 11, "high"), (45, 7, "crit"), (45, 8, "high"),
            (6, 3, ""), (6, 1.4, "high"), (6, 0.5, "crit"), (365, 91, ""), (365, 30, ""), (365, 20, "high"), (365, 8, "crit"), (3650, 900, ""), (90, -1, "crit"),
        ]:
            with self.subTest(life=life, left=left):
                self.assertEqual(checkup.certificate_level(checkup.Certificate(NOW + (left - life) * DAY, NOW + left * DAY, False), NOW), level)


class SitesTest(FindingsTest):
    TLS = "server { listen 443 ssl; server_name shop.ru; ssl_certificate /etc/letsencrypt/live/shop.ru/fullchain.pem; }\n"
    TIMER = "Wed 2026-12-23 00:00:00 UTC 3h left - - certbot.timer certbot.service\n"

    def sites(self, servers, left=60, life=90, timers=TIMER, programs=None, **texts):
        files = {"/etc/letsencrypt/live/shop.ru/fullchain.pem": certificate(NOW + (left - life) * DAY, NOW + left * DAY), "/etc/passwd": ""}
        files.update({k: v for k, v in texts.items()})
        return self.look("sites", DataServer({"systemctl": timers, **(programs or {})}, {**conf(servers), **files}))

    def test_healthy(self):
        redirect = "server { listen 80; server_name shop.ru www.shop.ru; return 301 https://$host$request_uri; }\n"
        certbot = "server { listen 80; server_name shop.ru; if ($host = shop.ru) { return 301 https://$host$request_uri; } return 404; }\n"
        inside = "server { listen 80; server_name shop.ru; location /.well-known/ { root /srv; } location / { return 301 https://$host$request_uri; } }"
        for plain in redirect, certbot, inside:
            self.assertEqual(self.sites(plain + self.TLS), {})
        self.assertEqual(self.last["skipped"], [])

    def test_no_https(self):
        plain = "server { listen 80; server_name blog.ru www.blog.ru; root /srv/blog; }"
        self.assertEqual(self.sites(plain), {"web.no_https": ("high", ["blog.ru", "www.blog.ru"])})
        self.assertEqual(self.sites(plain + self.TLS), {"web.no_https": ("high", ["blog.ru", "www.blog.ru"])}, "HTTPS у соседа не в счёт")

    def test_no_https_where_it_is_not_needed(self):
        for server in ("server { listen 80 default_server; server_name _; root /var/www/html; }", "server { listen 127.0.0.1:80; server_name blog.ru; }",
                       "server { listen 80; server_name 203.0.113.5 localhost nas.local app.internal ~^x\\.ru$; }", "server { listen 80; server_name blog.ru; return 444; }",
                       "server { listen 8080; server_name blog.ru; }", "server { listen 80; server_name old.ru; return 301 https://shop.ru; }"):
            with self.subTest(server=server):
                self.assertEqual(self.sites(server), {})

    def test_wildcard(self):
        wild = self.TLS.replace("server_name shop.ru", "server_name *.shop.ru")
        self.assertEqual(self.sites("server { listen 80; server_name a.shop.ru; }" + wild), {"web.no_redirect": ("low", ["a.shop.ru"])})

    def test_https_may_be_elsewhere(self):
        plain = "server { listen 80; server_name blog.ru; %s }"
        tcp = "  sl  local_address rem_address   st\n   0: 00000000:01BB 00000000:0000 0A 0\n"
        self.assertEqual(self.sites(plain % "", **{"/proc/net/tcp6": tcp}), {"web.https_elsewhere": ("?", ["blog.ru"])})
        self.assertEqual(self.sites(plain % "", **{"/proc/net/tcp": tcp.replace("0A", "01")}), {"web.no_https": ("high", ["blog.ru"])})
        self.assertEqual(self.sites(plain % "real_ip_header CF-Connecting-IP;"), {"web.https_elsewhere": ("?", ["blog.ru"])})

    def test_other_program_on_the_site_port(self):
        """Не разобрали, что на 80-м порту, — не говорим, что HTTPS проверили."""
        for program in "node", "python3":
            row = 'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("%s",pid=70,fd=7))\n' % program
            self.assertEqual(self.sites(self.TLS, programs={"ss": row}), {})
            self.assertIn(program, self.last["skipped"][0]["detail"])
        self.sites(self.TLS, programs={"ss": row.replace("python3", "nginx")})
        self.assertEqual(self.last["skipped"], [])

    def test_expiry(self):
        for left, found in [(-3, "cert.expired"), (3, "cert.expiring"), (15, "cert.soon")]:
            with self.subTest(left=left):
                self.assertEqual(self.sites(self.TLS, left), {found: ("high" if left > 9 else "crit", ["/etc/letsencrypt/live/shop.ru/fullchain.pem"])})
        self.assertEqual(self.last["findings"][0]["evidence"][0]["owner"], "shop.ru")

    def test_one_certificate_is_one_finding(self):
        self.assertEqual(len(self.sites(self.TLS + self.TLS.replace("server_name shop.ru", "server_name www.shop.ru"), 3)["cert.expiring"][1]), 1)

    def test_self_signed(self):
        own = {"/etc/ssl/own.pem": certificate(NOW - DAY, NOW + 3650 * DAY, "me", "me")}
        server = "server { listen 443 ssl; server_name %s; ssl_certificate /etc/ssl/own.pem; }"
        self.assertEqual(self.sites(server % "shop.ru", **own), {"cert.self_signed": ("high", ["/etc/ssl/own.pem"])})
        self.assertEqual(self.sites(server % "_", **own), {}, "заглушка для чужих доменов")

    def test_renewal(self):
        self.assertEqual(self.sites(self.TLS, timers=""), {"cert.no_renewal": ("high", ["shop.ru"])})
        packaged = {"/etc/cron.d/certbot": "0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew\n"}
        self.assertIn("cert.no_renewal", self.sites(self.TLS, timers="", **packaged), "при systemd это задание ничего не делает")
        self.assertEqual(self.sites(self.TLS, timers=None, **packaged), {}, "а без systemd работает")
        self.assertEqual(self.sites(self.TLS, timers="", **{"/etc/crontab": "0 3 * * * root certbot renew\n"}), {})
        self.assertIn("cert.no_renewal", self.sites(self.TLS, timers="", **{"/etc/crontab": "# certbot renew\n"}))
        self.assertEqual(self.sites(self.TLS, timers=Skip("timeout", "systemctl")), {}, "не увидели — не утверждаем")
        manual = {"/etc/letsencrypt/renewal/shop.ru.conf": "[renewalparams]\nauthenticator = manual\n"}
        self.assertEqual(self.sites(self.TLS, **manual), {"cert.no_renewal": ("high", ["shop.ru"])})

    def test_visitors_may_not_see_this_certificate(self):
        for server in (self.TLS.replace("443", "8443"), self.TLS + "server { listen 81; real_ip_header CF-Connecting-IP; }"):
            self.assertEqual(self.sites(server, -3)["cert.expired"][0], "high")
        self.assertEqual(self.sites(self.TLS.replace("443", "10.0.0.5:443"), -3), {})
        old = {"/etc/letsencrypt/live/shop.ru/fullchain.pem": certificate(NOW - 400 * DAY, NOW - 35 * DAY, "me", "me")}
        self.assertEqual(self.sites(self.TLS, **old)["cert.self_signed"][0], "high")

    def test_broken_certificate_does_not_hide_the_others(self):
        broken = certificate(NOW, NOW + DAY)
        body = base64.b64decode("".join(broken.splitlines()[1:-1])).replace(time.strftime("%y%m%d", time.gmtime(NOW)).encode(), b"269999")
        text = "-----BEGIN CERTIFICATE-----\n%s-----END CERTIFICATE-----\n" % base64.encodebytes(body).decode()
        found = self.sites(self.TLS + "server { listen 443 ssl; server_name a.ru; ssl_certificate /etc/a.pem; }", -3, **{"/etc/a.pem": text})
        self.assertIn("cert.expired", found)
        self.assertEqual(self.reasons(self.last), {"sites": "error"})

    def test_someone_pretends_to_be_nginx(self):
        fake = {**processes((90, ["nginx: master process nginx -c /home/u/x.conf"], "")), "/proc/90/status": "Uid:\t1000\t1000\t1000\t1000\n",
                "/home/u/x.conf": "http { server { listen 80; server_name bank.ru; } }"}
        self.assertEqual(self.look("sites", DataServer(texts=fake)), {})

    def test_includes_that_multiply(self):
        texts = {"/etc/nginx/nginx.conf": "http { include x/*; }", **{"/etc/nginx/x/%d" % n: "include x/*;" for n in range(40)}}
        started = time.monotonic()
        with self.assertRaises(Skip):
            checkup.nginx_config(DataServer(texts=texts))
        self.assertLess(time.monotonic() - started, 5)

    def test_what_we_do_not_understand_is_said(self):
        self.sites("server { listen 443 ssl; server_name shop.ru; ssl_certificate /certs/$ssl_server_name.pem; }")
        self.assertEqual(self.reasons(self.last), {"sites": "error"})
        self.look("sites", DataServer(texts=processes((60, ["/usr/bin/caddy", "run"], ""))))
        self.assertIn("caddy", self.last["skipped"][0]["detail"])

    def test_no_sites_at_all(self):
        """Настройки остались, а nginx не запущен: посетители их не видят."""
        stopped = {k: v for k, v in conf("server { listen 80; server_name blog.ru; }").items() if not k.startswith("/proc/")}
        self.assertEqual(self.look("sites", DataServer(texts={**stopped, **processes()})), {})
        self.assertEqual(self.last["skipped"], [])
        self.look("sites", DataServer(texts={}, root=False))
        self.assertIn(self.reasons(self.last)["sites"], ("no_root", "absent"))


class WebFilesTest(FindingsTest):
    SECRET = "APP=1\nDB_PASSWORD=hunter2\n"

    def web(self, server, *disk, **texts):
        """Пути из disk — обычные файлы, .git — папка."""
        files = [f if not isinstance(f, str) else file(f, 0o755, stat.S_IFDIR) if f.endswith(".git") else file(f) for f in disk]
        known = {f.path: self.SECRET for f in files if f.path.rsplit("/", 1)[1].startswith(".env")}
        found = self.look("web_files", DataServer(texts={**conf(server), **known, **texts.pop("texts", {})}, disk=files, **texts))
        self.assertNotIn("hunter2", json.dumps(self.last))
        return found

    def assertOpen(self, server, path="/srv/shop/.env"):
        self.assertEqual(self.web(server, path), {"web.secrets_public": ("crit", [path])}, server)

    def assertClosed(self, server, path="/srv/shop/.env"):
        self.assertEqual(self.web(server, path), {}, server)

    def test_open(self):
        for body in ("root /srv/shop;", "root /srv/shop/; location / { try_files $uri $uri/ /index.html; }", "location / { root /srv/shop; }",
                     "location /files/ { alias /srv/shop/; }", "location /files { alias /srv/shop; }", "location /shop { root /srv; }",
                     "root /srv/shop; location / { try_files $uri @app; } location @app { proxy_pass http://127.0.0.1:3000; }",
                     "root /srv/shop; location ~ \\.php$ { fastcgi_pass x; }", "root /srv/shop; if ($host = a.ru) { return 301 https://b.ru; }", "root /srv/shop; allow all; deny all;",
                     "root /srv/shop; if ($request_method !~ ^(GET|HEAD|POST)$) { return 444; }"):
            self.assertOpen("server { %s }" % body)
        self.assertOpen("root /srv/shop; server { listen 80; }")

    def test_closed(self):
        for body in ("root /srv/shop/public;", "root /srv/shop; location ~ /\\. { deny all; }", "root /srv/shop; location ~ /\\.(?!well-known).* { deny all; }",
                     "root /srv/shop; location / { proxy_pass http://127.0.0.1:3000; }", "root /srv/shop; location ~ /\\.env { return 404; }",
                     "root /srv/shop; return 301 https://$host$request_uri;", "root /srv/shop; auth_basic Закрыто;", "root /srv/shop; allow 203.0.113.5; deny all;",
                     "root /srv/shop; location / { try_files /index.html =404; }", "root /srv/shop; location / { root /srv/other; }",
                     "listen 127.0.0.1:80; root /srv/shop;", "root /srv/shop; rewrite ^ https://b.ru$request_uri permanent;", "root /srv/shop2;",
                     "root /srv/shop; if ($remote_addr != 203.0.113.5) { return 403; }"):
            self.assertClosed("server { %s }" % body)

    def test_deny_in_another_server(self):
        """Запрет действует только в своём блоке."""
        self.assertOpen("server { server_name a.ru; root /srv/shop; location ~ /\\. { deny all; } } server { server_name b.ru; root /srv/shop; }")

    def test_unsure(self):
        for body in ("root /srv/shop; rewrite ^/(.*)$ /index.php?q=$1;", "root /srv/shop; if ($request_uri ~ env) { return 403; }", "root /srv/shop; satisfy any; allow all; auth_basic x;", "root /srv/shop; location ~ (?<!a+)x { }"):
            with self.subTest(body=body):
                self.assertEqual(self.web("server { %s }" % body, "/srv/shop/.env"), {"web.private_files": ("high", ["/srv/shop/.env"])})

    def test_nginx_cannot_read_it(self):
        def rights(*args, **options):
            return self.web("server { root /srv/shop; }", file("/srv/shop/.env", *args, **options))
        self.assertEqual(rights(0o600), {})
        self.assertEqual(rights(0o644, reachable=False)["web.private_files"][0], "high", "nginx могли пустить в папку через группу")
        self.assertEqual(rights(0o600, uid=33)["web.secrets_public"][0], "crit")
        self.assertEqual(rights(0o640)["web.private_files"][0], "high")
        self.assertEqual(rights(0o644, stat.S_IFLNK), {})
        self.assertEqual(rights(0o644, size=0), {})

    def test_env_without_secrets(self):
        self.assertEqual(self.web("server { root /srv/shop; }", "/srv/shop/.env", texts={"/srv/shop/.env": "PORT=3000\nVITE_API_KEY=x\nDB_PASSWORD=\n"}),
                         {"web.private_files": ("high", ["/srv/shop/.env"])})

    def test_what_is_a_secret(self):
        for line in ("SESSION_DRIVER=file", "SESSION_LIFETIME=120", "REDIS_PASSWORD=null", "TOKEN_TTL=3600", "GIT_COMMIT=" + "0123456789abcdef" * 2 + "01234567",
                     "DB_PASSWORD=${X}", "# DB_PASSWORD=hunter2", "API_KEY=your_key", "NEXT_PUBLIC_API_KEY=abc", "AUTH_URL=https://a.ru"):
            self.assertFalse(checkup.has_secret(line), line)
        for line in ("DB_PASSWORD=hunter2", "export BOT_TOKEN='hunter2'", "DATABASE_URL=postgres://u:hunter2@db/shop", "APP_KEY=base64:hunter2=", "AI=" + ANTHROPIC,
                     "REDIS_URL=redis://:hunter2@cache:6379"):
            self.assertTrue(checkup.has_secret(line), line)

    def test_port_that_may_be_closed(self):
        self.assertEqual(self.web("server { listen 8080; root /srv/shop; }", "/srv/shop/.env"), {"web.private_files": ("high", ["/srv/shop/.env"])})
        self.assertClosed("server { listen 100.101.102.103:80; root /srv/shop; }")

    def test_files_of_a_cms(self):
        for path in ("administrator/components/com_admin/sql/updates/mysql/3.0.0.sql", "bitrix/modules/main/install/mysql/install.sql", "wp-content/plugins/backup/schema.sql",
                     "wp-content/uploads/Thumbs.db", "assets/js/app.db.js", "js/dexie.db.min.js", "css/post.archive.css"):
            self.assertClosed("server { root /srv/shop; }", "/srv/shop/" + path)

    def test_git(self):
        git, server = "/srv/shop/.git", "server { root /srv/shop; }"
        self.assertEqual(self.web(server, git, texts={git + "/config": "url = git@github.com:me/shop.git\n"}), {"web.git_public": ("high", [git])})
        with_token = {git + "/config": "url = https://me:hunter2@github.com/me/shop.git\n"}
        self.assertEqual(self.web(server, git, texts=with_token), {"web.secrets_public": ("crit", [git])})
        self.assertEqual(self.web("server { root /srv/shop; location ~ /\\.git { deny all; } }", git), {})

    def test_dump(self):
        self.assertEqual(self.web("server { root /srv/shop; }", "/srv/shop/dump.sql"), {"web.private_files": ("high", ["/srv/shop/dump.sql"])})

    def test_folder_behind_a_link(self):
        found = self.web("server { root /srv/current/; }", "/srv/releases/7/.env", links={"/srv/current": "/srv/releases/7"})
        self.assertEqual(found, {"web.secrets_public": ("crit", ["/srv/releases/7/.env"])})
        self.assertEqual(self.web("server { root /srv/gone; root /srv/shop; }", "/srv/shop/x", links={"/srv/gone": Skip("absent")}), {})
        self.assertEqual(self.reasons(self.last), {}, "пропавшая папка — не повод бросать проверку")

    def test_each_place_is_its_own_finding(self):
        self.web("server { root /srv; }", "/srv/a/.env", "/srv/b/.env")
        self.assertEqual(len(self.last["findings"]), 2)


class KeysTest(FindingsTest):
    def test_files(self):
        private, public = "-----BEGIN " + "PRIVATE KEY-----\nhunter2", "-----BEGIN CERTIFICATE-----\nx"
        texts = {"/srv/tls/shop.key": private, "/srv/tls/shop.pem": public, "/home/me/.ssh/id_rsa": private, "/srv/a/tests/x.key": private, "/home/me/.pgpass": "x",
                 "/usr/local/go/src/crypto/tls/testdata/example-key.pem": private, "/home/me/sdk/go1.27/src/crypto/x509/platform_root_key.pem": private}
        disk = [file(path) for path in texts]
        self.assertEqual(self.look("key_files", DataServer(texts=texts, disk=disk)),
                         {"files.key_readable": ("high", ["/srv/tls/shop.key", "/home/me/.ssh/id_rsa", "/home/me/.pgpass"])})
        self.assertNotIn("hunter2", json.dumps(self.last))
        for closed in ({"mode": 0o600}, {"reachable": False}):
            self.assertEqual(self.look("key_files", DataServer(texts=texts, disk=[file(path, **closed) for path in texts])), {})

    def test_unread_files_are_counted(self):
        for name, path in [("key_files", "/srv/%d/x.key"), ("public_env", "/srv/%d/.env"), ("browser_keys", "/srv/%d/.next/static/x.js")]:
            closed = {path % n: Skip("no_root", path % n) for n in range(3)}
            self.assertEqual(self.look(name, DataServer(texts=closed, disk=[file(p) for p in closed], root=False)), {})
            self.assertEqual([(s["reason"], s["detail"]) for s in self.last["skipped"]], [("no_root", "файлов не прочитали: 3")])

    def test_what_belongs_in_a_browser(self):
        firebase = 'apiKey:"AIza' + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q" + '"'
        for text in (firebase, 'pk_live_' + "aB3dE5fGh7" * 3, jwt("anon"), 'placeholder:"sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxx"', "sk_live_" + "X" * 24,
                     '"-----BEGIN PRIVATE KEY-----"+e', "sk-ant-api03-your-key-here-aB3dE5fGh7aB3d", "0" + "123456789:AA" + "aB3dE5fGh7" * 3 + "abc", "sk-" + "a-" * 30):
            with self.subTest(text=text[:20]):
                self.assertEqual(checkup.browser_keys(text), [])

    def test_what_does_not(self):
        for owner, text in [("Anthropic", ANTHROPIC), ("Stripe", STRIPE), ("Supabase", jwt("service_role")), ("Telegram", "7123456789:AA" + "aB3dE5fGh7" * 3 + "xyz"),
                            ("OpenAI", "sk-" + "proj-" + "aB3dE5fGh7" * 4), ("закрытый ключ", "-----BEGIN " + "PRIVATE KEY-----\\n" + "aB3dE5fGh7" * 7)]:
            with self.subTest(owner=owner):
                self.assertEqual(checkup.browser_keys('x="%s";' % text), [owner])

    def built(self, *paths, servers="server { }", text='k="%s"' % ANTHROPIC, more=None, **options):
        found = self.look("browser_keys", DataServer(texts={**conf(servers), **dict.fromkeys(paths, text), **(more or {})}, disk=[file(p) for p in paths], **options))
        self.assertNotIn(ANTHROPIC[:20], json.dumps(self.last))
        return found

    def test_served(self):
        script = "/srv/shop/dist/assets/index.js"
        self.assertEqual(self.built(script, servers="server { root /srv/shop/dist; }"), {"web.key_in_code": ("crit", [script])})
        chunk = "/srv/shop/.next/static/chunks/1.js"
        node = processes((70, ["next-server (v15.1.0)"], ""))
        self.assertEqual(self.built(chunk, more=node, links={"/proc/70/cwd": "/srv/shop"}), {"web.key_in_code": ("crit", [chunk])})

    def test_served_from_any_folder(self):
        for path in "/home/u/web/shop.ru/public_html/assets/index.js", "/srv/shop/assets/index.js", "/srv/shop/static/js/main.js":
            self.assertEqual(self.built(path, servers="server { root /; }"), {"web.key_in_code": ("crit", [path])})
            self.assertEqual(self.built(path), {}, "никто не отдаёт")

    def test_ready_made_code_does_not_use_up_the_limit(self):
        for path in "/var/www/a/wp-includes/js/x.js", "/var/www/a/wp-content/plugins/x/a.js", "/var/www/a/bitrix/js/x.js":
            self.assertFalse(checkup.is_browser_file(path, path.rsplit("/", 1)[1], False))

    def test_built_but_maybe_not_served(self):
        chunk = "/srv/shop/.next/static/chunks/1.js"
        self.assertEqual(self.built(chunk), {"web.key_in_build": ("high", [chunk])})
        page, script = "/srv/shop/dist/index.html", "/srv/shop/dist/assets/a.js"
        self.assertEqual(self.built(page, script), {"web.key_in_build": ("high", [page, script])})

    def test_backend_build_is_not_a_leak(self):
        self.assertEqual(self.built("/srv/api/dist/main.js", "/srv/api/dist/config/keys.js"), {})
        self.assertEqual(self.built("/srv/api/dist/index.js", more={"/srv/api/dist/public/index.html": "<html>"}), {})
        both = self.built("/srv/api/dist/index.js", "/srv/api/dist/public/index.html")
        self.assertEqual(both, {"web.key_in_build": ("high", ["/srv/api/dist/public/index.html"])})
        self.assertEqual(self.built("/srv/shop/.next/server/app/page.js"), {})

    def test_public_variables(self):
        text = "NEXT_PUBLIC_FIREBASE_API_KEY=AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q\nNEXT_PUBLIC_SUPABASE_ANON_KEY=" + jwt("anon") + "\nANTHROPIC_API_KEY=" + ANTHROPIC + "\n"
        path = "/srv/shop/.env"
        self.assertEqual(self.look("public_env", DataServer(texts={path: text}, disk=[file(path)])), {})
        text += "# VITE_OLD=" + ANTHROPIC + "\nVITE_AI='" + ANTHROPIC + "'\n"
        self.assertEqual(self.look("public_env", DataServer(texts={path: text}, disk=[file(path)])), {"files.env_public_key": ("high", [path])})
        self.assertEqual(self.last["findings"][0]["evidence"][0]["detail"], "переменные: VITE_AI")


class HostileTest(unittest.TestCase):
    def test_text_that_slows_down_a_careless_search(self):
        """Файлы и расписание пишет и обычный пользователь: одним файлом он не должен лишить отчёт целой проверки."""
        # Не по часам: на загруженной машине они идут и без нас.
        started = time.process_time()
        for search, piece in [
            (checkup.browser_keys, "eyJaaaaaaaaaaa"), (checkup.browser_keys, "-----BEGIN A "), (checkup.has_secret, "\n"), (checkup.has_secret, "   "),
            (checkup.has_secret, "A=b:c@\n"), (checkup.COPY_TOOLS["sqlite"].search, "sqlite3 "), (checkup.FAR_COPY.search, "rsync a "),
            (checkup.COMMENT.findall, " #"), (checkup.REPO_PASSWORD.search, "https://a:"), (checkup.parse_certificate, "-----BEGIN CERTIFICATE-----A"),
        ]:
            search(piece * (500000 // len(piece)))
        self.assertLess(time.process_time() - started, 20)


class DevModeTest(FindingsTest):
    def test_commands(self):
        for command, tool in [
            ("node /srv/shop/node_modules/.bin/next dev -p 3000", "next dev"), ("node /srv/a/node_modules/next/dist/bin/next dev", "next dev"),
            ("node /srv/a/node_modules/.bin/vite --host", "vite"), ("node node_modules/vite/bin/vite.js", "vite"), ("node --inspect ./node_modules/.bin/nuxt dev", "nuxt dev"),
            ("python3 manage.py runserver 0.0.0.0:8000", "manage.py runserver"), ("/srv/a/venv/bin/python3 /srv/a/venv/bin/uvicorn app:app --reload", "uvicorn --reload"),
            ("python3 -m flask --app shop run", "flask run"), ("next dev", "next dev"), ("node -r dotenv/config /srv/a/node_modules/.bin/next dev", "next dev"), ("node /srv/a/node_modules/.bin/react-scripts start", "react-scripts start"),
            ("node /srv/a/node_modules/.bin/next start", ""), ("next-server (v15.1.0)", ""), ("node /srv/a/node_modules/.bin/vite build", ""),
            ("node /srv/a/node_modules/.bin/vite preview --port 80", ""), ("grep next dev", ""), ("python3 /srv/a/venv/bin/uvicorn app:app", ""),
            ("node server.js next dev", ""), ("vim /srv/vite", ""), ("node", ""), ("npm run dev", ""), ("python3 -m gunicorn shop.wsgi", ""), ("node /srv/dev/index.js", ""),
        ]:
            with self.subTest(command=command):
                self.assertEqual(checkup.dev_mode(tuple(command.split(" "))), tool)

    def test_found(self):
        args = ["node", "/srv/shop/node_modules/.bin/next", "dev", "--token", "hunter2"]
        texts = processes((70, args, ""), (71, args, ""), (72, args, SHOP))
        self.assertEqual(self.look("dev_mode", DataServer({"docker": docker(shop=SHOP)}, texts, links={"/proc/70/cwd": "/srv/shop", "/proc/71/cwd": "/srv/shop"})),
                         {"app.dev_mode": ("high", ["next dev", "next dev"])})
        self.assertEqual({e["owner"] for e in self.last["findings"][0]["evidence"]}, {"/srv/shop", "docker:shop"})
        self.assertNotIn("hunter2", json.dumps(self.last))

    def test_nothing(self):
        self.assertEqual(self.look("dev_mode", DataServer(texts=processes((70, ["node", "server.js"], "")))), {})
        self.look("dev_mode", DataServer(texts={"/proc/70/cmdline": "x"}, root=False))
        self.assertEqual(self.reasons(self.last), {"dev_mode": "no_root"}, "чужие процессы бывают скрыты")


class DockerTest(unittest.TestCase):
    def test_containers(self):
        self.assertEqual([c["Id"] for c in checkup.docker_containers(DataServer({"docker": docker(shop=SHOP)}))], [SHOP])
        self.assertEqual(checkup.docker_containers(DataServer({"docker": ""})), [])
        with self.assertRaises(Skip):
            checkup.docker_containers(DataServer({"docker ps -aq --no-trunc": SHOP, "docker": "не JSON"}))
        with self.assertRaises(Skip):
            checkup.docker_containers(DataServer())


@unittest.skipUnless(LINUX, "осмотр работает только на Linux")
class RealPathTest(TempTest):
    def test_links(self):
        self.make("a/file")
        for link, target in [("rel", "a"), ("abs", self.path("a")), ("up", "../" + os.path.basename(self.top) + "/rel"), ("loop", "loop")]:
            os.symlink(target, self.path(link))
        server = checkup.Server()
        for name in "rel", "abs", "up", "a/../rel":
            self.assertEqual(server.real(self.path(name, "file")), self.path("a/file"))
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.top)
        self.assertEqual(server.real("/proc/self/cwd/rel"), self.path("a"))
        for bad, reason in [("loop", "error"), ("missing", "absent")]:
            with self.assertRaises(Skip) as why:
                server.real(self.path(bad))
            self.assertEqual(why.exception.reason, reason)

    def test_dead_disk_is_not_touched(self):
        self.make("nas/file")
        os.symlink(self.path("nas"), self.path("link"))
        server = checkup.Server()
        server.known["mounts"] = [checkup.Mount("/", "ext4", "8:1"), checkup.Mount(self.path("nas"), "nfs4", "0:50")], None
        with self.assertRaises(Skip) as why:
            server.real(self.path("link/file"))
        self.assertIn("сетевой", why.exception.detail)

    def test_space(self):
        space = checkup.Server().usage("/")
        self.assertGreater(space.used + space.free, 0)

    def test_part_of_a_file(self):
        self.make("big", text="0123456789")
        server = checkup.Server()
        self.assertEqual(server.read(self.path("big"), 4, part=True), "0123")
        with self.assertRaises(Skip):
            server.read(self.path("big"), 4)


if __name__ == "__main__":
    unittest.main()
