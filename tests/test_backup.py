"""Копии данных приложения и восстановление из них: python3 -m unittest tests.test_backup

Настоящие app-backup.sh, app-data.sh, lib.sh и appdata.py работают в своём каталоге вместо /srv, /run и /var/lib, а docker,
curl и df — поддельные: «база» здесь — одна строка в файле.
"""
import concurrent.futures
import fcntl
import gzip
import io
import json
import os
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

RECIPES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes")
sys.path.insert(0, RECIPES)

import appdata  # noqa: E402

DUMP_END = "--\n-- PostgreSQL database dump complete\n--\n"

STUBS = {
    # Состояние контейнера — в $FAKE/app, база — в $FAKE/db, законченные транзакции — в $FAKE/committed.
    "docker": r"""
echo "$*" >>"$FAKE/calls"
state() { cat "$FAKE/app"; }
case "$*" in
*"config --services"*) printf 'app\ndb\n' ;;
"ps -q -a"*) echo c0ffee ;;
*"exec -T db pg_dump"*) [ -e "$FAKE/dump-fails" ] && { echo "нет связи с базой" >&2; exit 1; }
	printf -- '-- VALUE %s\n%s' "$(cat "$FAKE/db")" "$DUMP_END" ;;
*pg_database_size*) [ -e "$FAKE/db-down" ] && exit 1; echo 1000 ;;
*txid_status*) [ -e "$FAKE/db-down" ] && exit 1
	grep -qx 77 "$FAKE/committed" 2>/dev/null && echo committed || echo aborted ;;
*"exec -T db psql"*)
	value= commit=
	while IFS= read -r line; do
		case $line in
		*txid_current*) echo " airlok-xid 77" ;;
		"-- VALUE "*) value=${line#-- VALUE } ;;
		COMMIT*) commit=1 ;;
		BROKEN*) echo "ОШИБКА: синтаксис" >&2; exit 3 ;;
		FULL*) echo "ERROR:  could not extend file: No space left on device" >&2; exit 3 ;;
		esac
	done
	[ -n "$commit" ] && { echo "$value" >"$FAKE/db"; echo 77 >"$FAKE/committed"; } ;;
*" stop app"*) if [ -e "$FAKE/cut" ]; then rm "$FAKE/cut"; echo 3 >"$FAKE/dying"; kill -TERM "$(cut -d" " -f6 "/proc/$$/stat")"; else echo stopped >"$FAKE/app"; fi ;;
*"up -d --wait db"*) [ ! -e "$FAKE/db-down" ] ;;
*"up -d"*) left=$(cat "$FAKE/busy" 2>/dev/null || echo 0); [ "$left" -gt 0 ] && { echo $((left - 1)) >"$FAKE/busy"; exit 1; }
	echo running >"$FAKE/app" ;;
"ps -q"*) [ "$(state)" = running ] && echo c0ffee
	[ ! -e "$FAKE/task" ] || echo cafe ;;
"stop cafe") rm "$FAKE/task" ;;
"pause "*) echo paused >"$FAKE/app" ;;
"unpause "*) [ "$(state)" = paused ] && echo running >"$FAKE/app" ;;
"ps -a "*) [ ! -e "$FAKE/dying" ] || printf 'c0ffee\tshop_app\t%s\n' "${FAKE%/fake}/srv/shop" ;;
*StopTimeout*) echo 1 ;;
"inspect -f {{.Id}}"*) left=$(cat "$FAKE/dying"); [ "$left" = 1 ] && echo stopped >"$FAKE/app"; [ "$left" -gt 0 ] && echo $((left - 1)) >"$FAKE/dying"
	[ "$(state)" = running ] && echo "c0ffee true" || echo "c0ffee false" ;;
"inspect "*) [ "$(state)" = paused ] && echo true || echo false ;;
"volume inspect"*) exit 1 ;;
esac
""",
    "curl": r"""
url=$(sed -n 's/^url = "\(.*\)"$/\1/p'); file=$STORE/${url##*/}; max=; out=; put=
while [ $# -gt 0 ]; do
	case $1 in -T) put=$2; shift ;; -o) out=$2; shift ;; --max-filesize) max=$2; shift ;; esac
	shift
done
[ -n "$put" ] && { [ -e "$FAKE/no-put-${url##*/}" ] && exit 22; exec cp "$put" "$file"; }
[ -e "$file" ] || exit 22
[ "$(stat -c %s "$file")" -le "$max" ] || exit 63
exec cp "$file" "$out"
""",
    "df": 'printf "Avail\\n%s\\n" "$(cat "$FAKE/free")"',
    "date": r"""
[ "$1" = +%Y%m%d-%H%M%S ] || exec /bin/date "$@"
n=$(($(cat "$FAKE/clock") + 1)); echo "$n" >"$FAKE/clock"; printf '20270101-%06d\n' "$n"
""",
    "id": '[ "$1 $2" = "-u app-shop" ] && set -- -u\nexec /usr/bin/id "$@"',
    "mountpoint": "exit 1",
    "systemctl": "exit 0",
}

# Обрыв на команде № KILL_AT самого рецепта после строки, где встретилось ARM_ON: погибает вся группа процессов.
HOOK = r"""
unset BASH_ENV; __n=0; __arm=0
__hook() {
	[[ $BASHPID == $$ ]] || return 0
	[[ $1 == *"$ARM_ON"* ]] && __arm=1
	((__arm)) || return 0
	((++__n == KILL_AT)) && kill -"$KILL_SIG" -- -$$
	return 0
}
set -T; trap '__hook "$BASH_COMMAND"' DEBUG
"""


def archive(*entries, tail=b""):
    """tar.gz из записей (имя, тип, содержимое или ссылка)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, value in entries:
            member = tarfile.TarInfo(name)
            member.type, member.mode = kind, 0o755 if kind == tarfile.DIRTYPE else 0o640
            if kind == tarfile.REGTYPE:
                member.size = len(value)
                tar.addfile(member, io.BytesIO(value))
            else:
                member.linkname = value
                tar.addfile(member)
    return gzip.compress(raw.getvalue() + tail)


def sparse(chunks, size):
    """tar с файлом, карта дыр которого составлена вручную (GNU sparse 1.0)."""
    sparse_map = "".join(f"{n}\n" for n in (len(chunks), *(n for chunk in chunks for n in chunk))).encode()
    body = sparse_map.ljust(512, b"\0") + bytes(sum(max(n, 0) for _, n in chunks))
    member = tarfile.TarInfo("GNUSparseFile.0/hole")
    member.size = len(body)
    member.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": "./hole", "GNU.sparse.realsize": str(size)}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        tar.addfile(member, io.BytesIO(body))
    return raw.getvalue()


def dump(value, end=DUMP_END):
    return gzip.compress(f"-- VALUE {value}\n{end}".encode())


def by_part(lines):
    parts = [json.loads(line) for line in lines]
    found = {p["part"]: (p["status"], p["reason"]) for p in parts}
    assert len(found) == len(parts), f"часть названа дважды: {parts}"
    assert all((p["bytes"] > 0) == (p["status"] == "done") for p in parts), parts
    return found


class Server:
    """Каталог, в котором рецепты видят сервер с одним приложением shop."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.recipes, self.fake, self.store = (os.path.join(self.root, d) for d in ("recipes", "fake", "store"))
        self.app = os.path.join(self.root, "srv/shop")
        self.data = os.path.join(self.app, "shared/data")
        self.backups = os.path.join(self.app, "shared/backups")
        self.lock = os.path.join(self.root, "run/airlok-deploy-shop.lock")
        self.unfinished = os.path.join(self.root, "lib/unfinished")
        for d in (self.recipes, self.fake, self.store, self.data, self.backups, *(os.path.join(self.root, d) for d in ("run", "lib", "sbin", "units", "bin"))):
            os.makedirs(d)
        for name in ("lib.sh", "parts.sh", "volumes.sh", "app-backup.sh", "app-data.sh", "app-remove.sh", "github-deploy.sh", "appdata.py"):
            with open(os.path.join(RECIPES, name), encoding="utf-8") as f:
                src = f.read()
            for path, ours in (("/etc/systemd/system", "units"), ("/usr/local/sbin", "sbin"), ("/var/lib/airlok", "lib"), ("/srv/apps", "srv"), ("/run/", "run/")):
                src = src.replace(path, os.path.join(self.root, ours))
            self.write(os.path.join(self.recipes, name), src.replace("\tneed_root\n", ""), 0o755)
        for name, body in STUBS.items():
            self.write(os.path.join(self.root, "bin", name), "#!/bin/bash\n" + body, 0o755)
        self.write(os.path.join(self.root, "hook.sh"), HOOK)
        self.write(os.path.join(self.app, "compose.yml"), "services:\n  app:\n    volumes: [/shared/data:/data]\n  db:\n")
        for name, value in (("app", "running"), ("db", "прежняя"), ("free", 10 << 30), ("clock", 0)):
            self.write(os.path.join(self.fake, name), f"{value}\n")
        self.write(os.path.join(self.data, "file.txt"), "прежний")
        self.env = {**os.environ, "PATH": os.path.join(self.root, "bin") + ":" + os.environ["PATH"], "FAKE": self.fake, "STORE": self.store, "DUMP_END": DUMP_END}
        self.links = {"AIRLOK_DB_URL": "https://s3.test/db.sql.gz", "AIRLOK_DATA_URL": "https://s3.test/data.tar.gz"}

    def write(self, path, text, mode=0o644):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, mode)

    def read(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()

    def run(self, script, *args, **env):
        return subprocess.run([os.path.join(self.recipes, script), *args], env={**self.env, **self.links, **env},
                              capture_output=True, text=True, timeout=60, start_new_session=True)

    def shell(self, code):
        return subprocess.run(["bash", "-c", f'source "{self.recipes}/lib.sh"; NAME=shop APP_DIR={self.app}; {code}'], env=self.env, capture_output=True, text=True, timeout=60)

    def parts(self, *args, **env):
        """Копия в хранилище: ответ рецепта и состав, который он записал для агента."""
        path = os.path.join(self.root, "parts")
        if os.path.exists(path):
            os.unlink(path)
        out = self.run("app-data.sh", "backup", "shop", *args, AIRLOK_PARTS_FILE=path, **env)
        return out, by_part(self.read(path).splitlines())

    def report(self):
        """Итог последней копии на сервере, который заберёт отметка: вид и состав."""
        head, *lines = self.read(os.path.join(self.root, "run/airlok-copies/shop")).splitlines()
        return head.split()[0], by_part(lines)

    def put(self, db=None, data=None):
        for name, value in (("db.sql.gz", db), ("data.tar.gz", data)):
            if value is not None:
                with open(os.path.join(self.store, name), "wb") as f:
                    f.write(value)

    def files(self, *sub):
        d = os.path.join(self.backups, *sub)
        return sorted(n for n in os.listdir(d) if os.path.isfile(os.path.join(d, n)) or os.path.islink(os.path.join(d, n)))

    @property
    def state(self):
        """(контейнер, база, папка) и всё лишнее, что осталось после работы."""
        left = os.listdir(self.unfinished) if os.path.isdir(self.unfinished) else []
        left += [p for p in (os.path.join(self.app, "shared/.restore"), os.path.join(self.root, "lib/move/shop")) if os.path.exists(p)]
        return (self.read(os.path.join(self.fake, "app")), self.read(os.path.join(self.fake, "db")), self.read(os.path.join(self.data, "file.txt"))), left


WAS = ("running", "прежняя", "прежний")
NEW = ("running", "новая", "новый")
GOOD = archive((".", tarfile.DIRTYPE, ""), ("./file.txt", tarfile.REGTYPE, "новый".encode()), ("./dir", tarfile.DIRTYPE, ""),
               ("./dir/link", tarfile.SYMTYPE, "../file.txt"))


@unittest.skipUnless(sys.platform == "linux", "нужны bash 4+, flock, GNU tar и renameat2, как на сервере")
class ServerCase(unittest.TestCase):
    def setUp(self):
        self.server = Server()
        self.addCleanup(self.server.tmp.cleanup)

    def ok(self, out):
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return out

    def failed(self, out, text):
        self.assertNotEqual(out.returncode, 0, out.stdout)
        self.assertIn(text, out.stdout + out.stderr)


class BackupTest(ServerCase):
    def test_deploys_do_not_push_out_nightly(self):
        s = self.server
        for _ in range(8):
            self.ok(s.run("app-backup.sh", "shop", "--nightly"))
        nightly = s.files()
        self.assertEqual(len(nightly), 14, "по 7 дампов и архивов")
        for _ in range(10):
            self.ok(s.run("app-backup.sh", "shop", "--before-deploy"))
        for _ in range(8):
            self.ok(s.run("app-backup.sh", "shop"))
        self.assertEqual([n for n in s.files() if "manual" not in n], nightly)
        self.assertEqual(len([n for n in s.files() if n.endswith("-manual.sql.gz")]), 7)
        self.assertEqual(len(s.files("before-deploy")), 6, "по 3 дампа и архива")
        for name in s.files():
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(s.backups, name)).st_mode), 0o600, "в копии данные посетителей")

    def test_old_copies_stay_and_count_once(self):
        s = self.server
        old = [f"20261201-0000{n:02}.{ext}" for n in range(7) for ext in ("data.tar.gz", "sql.gz")]
        for name in old:
            s.write(os.path.join(s.backups, name), "прежняя версия")
        self.ok(s.run("app-backup.sh", "shop", "--before-deploy"))
        self.assertEqual(s.files(), sorted(old))
        self.ok(s.run("app-backup.sh", "shop", "--nightly"))
        self.assertEqual([n for n in s.files() if n in old], sorted(old)[2:], "ушла только самая старая")

    def test_rotation_leaves_foreign_files(self):
        s = self.server
        foreign = ["20200101-000000-до-переезда.sql.gz", "20200101-000000.sql.gz.bak", "a.sql.gz", "x20200101-000000.sql.gz"]
        for name in foreign:
            s.write(os.path.join(s.backups, name), "")
        os.symlink("a.sql.gz", os.path.join(s.backups, "20200101-000001.sql.gz"))
        for _ in range(9):
            self.ok(s.run("app-backup.sh", "shop", "--nightly"))
        self.assertTrue({*foreign, "20200101-000001.sql.gz"} <= set(s.files()))

    def test_failed_copy_deletes_nothing(self):
        s = self.server
        for _ in range(7):
            self.ok(s.run("app-backup.sh", "shop", "--nightly"))
        before = s.files()
        s.write(os.path.join(s.fake, "dump-fails"), "")
        self.failed(s.run("app-backup.sh", "shop", "--nightly"), "копия не снялась (база)")
        os.unlink(os.path.join(s.fake, "dump-fails"))
        s.write(os.path.join(s.fake, "free"), "100")
        self.failed(s.run("app-backup.sh", "shop", "--nightly"), "не хватает места на диске для копии (база): свободно 1 МБ")
        self.assertEqual(s.files(), before)

    def test_tight_disk_keeps_working(self):
        """Диск, на котором помещались 7 копий и ещё одна: после отдельных мест публикации и ночные копии не должны встать."""
        s = self.server
        os.unlink(os.path.join(s.data, "file.txt"))
        with open(os.path.join(s.data, "random"), "wb") as f:
            f.write(os.urandom(10 << 20))
        size = 10 << 20
        for n in range(7):
            with open(os.path.join(s.backups, f"20261201-00000{n}.data.tar.gz"), "wb") as f:
                f.truncate(size)
        disk = 8 * size + (20 << 20)
        s.write(os.path.join(s.root, "bin/df"), f"""#!/bin/bash
used=$(cat "{s.backups}"/*.data.tar.gz "{s.backups}"/before-deploy/*.data.tar.gz 2>/dev/null | wc -c); printf 'Avail\\n%s\\n' $(({disk} - used))
""", 0o755)
        for kind in ("--before-deploy", "--before-deploy", "--nightly", "--before-deploy", "--nightly"):
            self.ok(s.run("app-backup.sh", "shop", kind))
            data = [n for n in s.files() if n.endswith(".data.tar.gz")]
            self.assertEqual((len(data), len([n for n in s.files("before-deploy") if n.endswith(".data.tar.gz")])), (6, 1))
        self.assertEqual(data[0], "20261201-000003.data.tar.gz", "уходят самые старые, по одной на новую ночную")

    def test_little_room_does_not_stop_small_copy(self):
        self.server.write(os.path.join(self.server.fake, "free"), str(1 << 20))
        self.ok(self.server.run("app-backup.sh", "shop", "--before-deploy"))

    def test_clock_going_back_keeps_new_copy(self):
        s = self.server
        for n in range(7):
            s.write(os.path.join(s.backups, f"20990101-00000{n}.sql.gz"), "")
        self.ok(s.run("app-backup.sh", "shop", "--nightly"))
        self.assertIn("20270101-000001.sql.gz", s.files())
        self.assertNotIn("20990101-000000.sql.gz", s.files())

    def test_full_disk_stops_archive_and_unpauses(self):
        s = self.server
        with open(os.path.join(s.data, "random"), "wb") as f:
            f.write(os.urandom(3 << 20))
        s.write(os.path.join(s.fake, "free"), str(2 << 20))
        self.failed(s.run("app-backup.sh", "shop", "--before-deploy"), "не хватает места")
        self.assertEqual(s.files("before-deploy"), [n for n in s.files("before-deploy") if n.endswith(".sql.gz")], "недописанный архив убран")
        self.assertEqual(s.state, (WAS, []))

    def test_sparse_file(self):
        s = self.server
        with open(os.path.join(s.data, "hole"), "wb") as f:
            f.truncate(200 << 30)
            f.seek(5 << 20)
            f.write(b"middle")
        self.ok(s.run("app-backup.sh", "shop"))
        self.assertLess(os.path.getsize(os.path.join(s.backups, s.files()[0])), 1 << 20)
        self.ok(s.run("app-data.sh", "backup", "shop"))
        os.unlink(os.path.join(s.data, "hole"))
        self.ok(s.run("app-data.sh", "restore", "shop"))
        st = os.stat(os.path.join(s.data, "hole"))
        self.assertEqual(st.st_size, 200 << 30)
        self.assertLess(st.st_blocks * 512, 1 << 20)
        with open(os.path.join(s.data, "hole"), "rb") as f:
            f.seek(5 << 20)
            self.assertEqual(f.read(6), b"middle")

    def test_keeps_what_the_app_was_waiting_for(self):
        """Прежняя версия ещё не поднялась, и служба пробует её запустить: копия и восстановление не должны это отменить."""
        s = self.server
        os.makedirs(s.unfinished, exist_ok=True)
        journal = os.path.join(s.unfinished, "shop")
        for was in ("phase=start\nprev=", f"phase=publish\nprev={s.app}/releases/old", "phase=publish\nprev=\ncontainer=c0ffee"):
            for work in ('pause_app; [[ $(unfinished phase) == paused ]]; pause_app; unpause_app',
                         'unfinished_save phase=unpacking "$(unfinished_then)"; unfinished_resume'):
                with self.subTest(was=was, work=work):
                    s.write(journal, was + "\n")
                    self.ok(s.shell("set -e; " + work))
                    self.assertEqual(s.read(journal), was)
        # Записать, что делать дальше, не вышло — служба попробует ещё раз через минуту.
        for phase in ("paused\ncontainers=", "unpacking"):
            s.write(journal, f"phase={phase}\nnext=start\n")
            os.makedirs(os.path.join(s.unfinished, ".shop.tmp"))
            self.failed(s.run("app-data.sh", "recover", "shop"), "")
            self.assertIn("next=start", s.read(journal))
            os.rmdir(os.path.join(s.unfinished, ".shop.tmp"))
        os.unlink(journal)
        self.ok(s.shell("set -e; pause_app; unpause_app"))
        self.assertEqual(s.state[1], [])
        s.write(journal, "phase=start\n")
        s.write(os.path.join(s.fake, "app"), "stopped")
        s.run("app-data.sh", "restore", "shop", AIRLOK_DATA_URL="", AIRLOK_DB_URL="https://s3.test/net-takogo")
        self.assertEqual(s.state, (WAS, []), "данные не скачались, а запуск довели до конца")

    def test_nested_recipe_leaves_the_journal_to_its_caller(self):
        s = self.server
        self.ok(s.shell('exec 8>>"$(app_lock_file shop)"; flock 8; unfinished_save phase=start; app_lock shop copy 1; [[ $(unfinished phase) == start ]]'))

    def test_stops_anywhere_unpauses(self):
        for sig in (signal.SIGKILL, signal.SIGTERM):
            for at in range(1, 45, 4):
                with self.subTest(sig=sig, at=at):
                    self.server.run("app-backup.sh", "shop", "--nightly", BASH_ENV=os.path.join(self.server.root, "hook.sh"),
                                    ARM_ON="pause_app", KILL_AT=str(at), KILL_SIG=str(int(sig)))
                    self.ok(self.server.run("app-data.sh", "recover", "shop"))
                    self.assertEqual(self.server.state, (WAS, []))

    def test_install_replaces_old_script(self):
        s = self.server
        command = os.path.join(s.root, "sbin/airlok-backup")
        s.write(command, "#!/bin/sh\n# прежний скрипт\n", 0o755)
        for _ in range(2):
            self.ok(s.run("app-backup.sh", "--install"))
            self.assertEqual(os.path.realpath(command), os.path.realpath(os.path.join(s.recipes, "app-backup.sh")))
        self.assertIn(f"{command} %i --nightly", s.read(os.path.join(s.root, "units/airlok-backup@.service")))
        out = subprocess.run([command, "shop"], env=s.env, capture_output=True, text=True, timeout=60)
        self.ok(out)
        self.assertEqual(len(s.files()), 2)


class PartsTest(ServerCase):
    """Состав копии: что в неё попало, чего нет и почему."""
    DONE, ABSENT = ("done", ""), ("absent", "")
    TOO_BIG = ("too_big", "больше 2 ГБ в сжатом виде")

    def compose(self, *volumes, db=True):
        self.server.write(os.path.join(self.server.app, "compose.yml"),
                          f"services:\n  app:\n    volumes: [{', '.join(volumes)}]\n" + ("  db:\n" if db else ""))

    def big_folder(self):
        # Архив больше предела, не занимая места: сам предел в рецепте уменьшен.
        path = os.path.join(self.server.recipes, "app-data.sh")
        source, count = re.subn(r"(?m)^DATA_BACKUP_MAX_BYTES=.*$", "DATA_BACKUP_MAX_BYTES=1000000", self.server.read(path))
        self.assertEqual(count, 1)
        self.server.write(path, source + "\n", 0o755)
        with open(os.path.join(self.server.data, "random"), "wb") as f:
            f.write(os.urandom(3 << 20))

    def test_full_copy(self):
        out, parts = self.server.parts()
        self.ok(out)
        self.assertEqual(parts, {"uploads": self.ABSENT, "db": self.DONE, "data": self.DONE})
        self.ok(self.server.run("app-backup.sh", "shop", "--nightly"))
        self.assertEqual(self.server.report(), ("nightly", parts))

    def test_uploads_are_not_called_absent(self):
        self.compose("/srv/apps/shop/shared/uploads:/data/uploads")
        out, parts = self.server.parts()
        self.ok(out)
        self.assertEqual(parts, {"db": self.DONE, "data": self.ABSENT}, "загрузки есть, а в копии их нет: молчим, но «нет» не говорим")

    def test_nothing_to_copy_is_not_an_error(self):
        self.compose(db=False)
        nothing = {"uploads": self.ABSENT, "db": self.ABSENT, "data": self.ABSENT}
        out, parts = self.server.parts()
        self.ok(out)
        self.assertEqual(parts, nothing)
        self.ok(self.server.run("app-backup.sh", "shop"))
        self.assertEqual(self.server.report(), ("manual", nothing))

    def test_folder_only(self):
        self.compose("/shared/data:/data", db=False)
        out, parts = self.server.parts()
        self.ok(out)
        self.assertEqual((parts["db"], parts["data"]), (self.ABSENT, self.DONE))

    def test_big_folder_does_not_spoil_base(self):
        self.big_folder()
        out, parts = self.server.parts()
        self.ok(out)
        self.assertEqual((parts["db"], parts["data"]), (self.DONE, self.TOO_BIG))
        self.assertEqual(os.listdir(self.server.store), ["db.sql.gz"])
        self.ok(self.server.run("app-backup.sh", "shop"))
        self.assertEqual(self.server.report()[1]["data"], self.DONE, "на самом сервере предела нет")
        self.compose("/shared/data:/data", db=False)
        out, parts = self.server.parts()
        self.failed(out, "постоянная папка больше 2 ГБ")
        self.assertEqual((parts["db"], parts["data"]), (self.ABSENT, self.TOO_BIG))

    def test_no_space(self):
        s = self.server
        with open(os.path.join(s.data, "random"), "wb") as f:
            f.write(os.urandom(3 << 20))
        s.write(os.path.join(s.fake, "free"), str(2 << 20))
        lost = ("no_space", "на сервере не хватило места: свободно 2 МБ")
        out, parts = s.parts()
        self.failed(out, "не хватает места на диске")
        self.assertEqual((parts["db"], parts["data"]), (self.DONE, lost))
        self.assertEqual(os.listdir(s.store), ["db.sql.gz"], "база уже в хранилище")
        self.failed(s.run("app-backup.sh", "shop", "--before-deploy"), "не хватает места на диске для копии (папка /data)")
        self.assertEqual(s.report(), ("before-deploy", {"uploads": self.ABSENT, "db": self.DONE, "data": lost}))
        self.assertEqual(s.state, (WAS, []))

    def test_base_failed(self):
        s = self.server
        s.write(os.path.join(s.fake, "dump-fails"), "")
        skipped = ("failed", "не снимали: база не скопировалась")
        out, parts = s.parts()
        self.failed(out, "db.sql.gz не собрался")
        self.assertEqual((parts["db"], parts["data"]), (("failed", "база не отдала данные"), skipped))
        self.failed(s.run("app-backup.sh", "shop", "--nightly"), "копия не снялась (база)")
        self.assertEqual(s.report()[1]["data"], skipped)
        self.assertEqual(s.files(), [])

    def test_storage_refused(self):
        self.server.write(os.path.join(self.server.fake, "no-put-data.tar.gz"), "")
        out, parts = self.server.parts()
        self.failed(out, "не удалось выгрузить data.tar.gz")
        self.assertEqual((parts["db"], parts["data"]), (self.DONE, ("failed", "не удалось передать в хранилище Airlok")))

    def test_cut_in_the_middle(self):
        hook = {"BASH_ENV": os.path.join(self.server.root, "hook.sh"), "ARM_ON": "pause_app", "KILL_AT": "6", "KILL_SIG": str(int(signal.SIGTERM))}
        self.failed(self.server.run("app-backup.sh", "shop", "--nightly", **hook), "")
        kind, parts = self.server.report()
        self.assertEqual((kind, parts["db"], parts["data"]), ("nightly", self.DONE, ("failed", "копия оборвалась")))
        out, parts = self.server.parts(**hook)
        self.assertEqual((parts["db"], parts["data"]), (self.DONE, ("failed", "копия оборвалась")))
        self.assertEqual(os.listdir(os.path.join(self.server.root, "run/airlok-copies")), ["shop"], "черновик состава убран")

    def test_cut_between_parts(self):
        """Обрыв, когда база готова, а до папки не дошли: копия без папки не должна сойти за полную."""
        cut = ("failed", "копия оборвалась")
        hook = {"BASH_ENV": os.path.join(self.server.root, "hook.sh"), "KILL_AT": "1", "KILL_SIG": str(int(signal.SIGTERM))}
        self.failed(self.server.run("app-backup.sh", "shop", "--nightly", ARM_ON="rotate", **hook), "")
        self.assertEqual(self.server.report(), ("nightly", {"uploads": self.ABSENT, "db": self.DONE, "data": cut}))
        out, parts = self.server.parts(ARM_ON="Копия постоянной папки", **hook)
        self.failed(out, "")
        self.assertEqual(parts, {"uploads": self.ABSENT, "db": self.DONE, "data": cut})
        out, parts = self.server.parts(ARM_ON="Копия базы", **hook)
        self.failed(out, "")
        self.assertEqual(parts, {"uploads": self.ABSENT, "db": cut, "data": cut})

    def test_report_does_not_stop_copy(self):
        self.server.write(os.path.join(self.server.root, "run/airlok-copies"), "")
        self.ok(self.server.run("app-backup.sh", "shop", "--nightly"))
        self.assertEqual(len(self.server.files()), 2)


class LockTest(ServerCase):
    def hold(self, who):
        """Замок приложения занят: кем — в файле рядом, как его пишет app_lock."""
        lock = open(self.server.lock, "a")
        fcntl.flock(lock, fcntl.LOCK_EX)
        self.server.write(self.server.lock.replace(".lock", ".owner"), who)
        self.addCleanup(lock.close)
        return lock

    def test_copy_inside_deploy_does_not_wait(self):
        started = time.monotonic()
        out = self.ok(self.server.shell(f'app_lock shop deploy 3 && "{self.server.recipes}/app-backup.sh" shop --before-deploy && app_busy shop && echo держим'))
        self.assertIn("держим", out.stdout, "вложенная копия не отпустила замок публикации")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(self.server.read(self.server.lock.replace(".lock", ".owner")), "deploy")

    def test_night_copy_waits_for_deploy(self):
        lock = self.hold("deploy")
        with concurrent.futures.ThreadPoolExecutor() as pool:
            copy = pool.submit(self.server.run, "app-backup.sh", "shop", "--nightly")
            time.sleep(1.5)
            self.assertFalse(copy.done())
            self.assertEqual(self.server.files(), [])
            lock.close()
            self.ok(copy.result())
        self.assertEqual(len(self.server.files()), 2)

    def test_missed_night_copy_is_reported(self):
        self.hold("deploy")
        path = os.path.join(self.server.recipes, "app-backup.sh")
        source, count = re.subn(r"(?m)^(\t--nightly\) .*wait=)\d+", r"\g<1>1", self.server.read(path))
        self.assertEqual(count, 1, "время ожидания ночной копии")
        self.server.write(path, source + "\n", 0o755)
        self.failed(self.server.run("app-backup.sh", "shop", "--nightly"), "копия не снята: у shop идёт публикация")
        kind, parts = self.server.report()
        self.assertEqual((kind, parts["db"], parts["data"]), ("nightly", *[("failed", "у shop идёт публикация")] * 2))

    def test_deploy_waits_only_for_copy(self):
        self.hold("deploy")
        out = self.server.shell('app_lock shop deploy 1 30 || die "$(app_lock_reason shop): позже"')
        self.failed(out, "у shop идёт публикация: позже")
        lock = self.hold_again("copy")
        with concurrent.futures.ThreadPoolExecutor() as pool:
            deploy = pool.submit(self.server.shell, "app_lock shop deploy 1 30 && echo взяли")
            time.sleep(4)
            self.assertFalse(deploy.done())
            lock.close()
            self.assertIn("взяли", self.ok(deploy.result()).stdout)

    def hold_again(self, who):
        self.doCleanups()
        self.server = Server()
        self.addCleanup(self.server.tmp.cleanup)
        return self.hold(who)

    def test_cron_task_start(self):
        """Задача берёт замок общим: другие задачи и проверка сайтов идут, а копия ждёт, пока появится контейнер."""
        s = self.server
        code = (f"import sys, time; sys.path.insert(0, {RECIPES!r}); import cron, os; o = os.open; "
                f"os.open = lambda p, *a: o(p.replace('/run/', {os.path.join(s.root, 'run/')!r}), *a); "
                "lock = cron.wait_deploy('shop', 1); print(bool(lock), flush=True); sys.stdin.read()")
        tasks = [subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(2)]
        self.assertEqual([t.stdout.readline() for t in tasks], ["True\n"] * 2)
        self.assertEqual(stat.S_IMODE(os.stat(s.lock).st_mode), 0o600)
        self.ok(s.shell("! app_busy shop"))
        with concurrent.futures.ThreadPoolExecutor() as pool:
            deploy = pool.submit(s.shell, "app_lock shop deploy 1 30")
            time.sleep(4)
            self.assertFalse(deploy.done())
            for t in tasks:
                t.communicate("")
            self.assertIn("ждём: у shop запускается задача по расписанию", self.ok(deploy.result()).stdout)

    def test_queue_lock_of_old_server_becomes_private(self):
        s = self.server
        lock = os.path.join(s.root, "run/airlok-deploy-queue.lock")
        s.write(lock, "")
        s.write(os.path.join(s.root, "sbin/airlok-deploy-queue"), "прежний", 0o755)
        self.ok(s.run("github-deploy.sh", "queue-script"))
        self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)
        os.unlink(lock)
        self.ok(subprocess.run([os.path.join(s.root, "sbin/airlok-deploy-queue")], capture_output=True, text=True, timeout=20))
        self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600, "после перезагрузки файл создаёт уже сам скрипт")

    def test_removed_lock_file_is_not_a_lock(self):
        lock = self.hold("remove")
        with concurrent.futures.ThreadPoolExecutor() as pool:
            waiting = pool.submit(self.server.shell, 'app_lock shop deploy 20 && [[ /proc/self/fd/8 -ef $(app_lock_file shop) ]] && echo тот')
            time.sleep(0.7)
            os.unlink(self.server.lock)
            lock.close()
            self.assertIn("тот", self.ok(waiting.result()).stdout)

    def test_lock_is_private(self):
        self.server.write(self.server.lock, "", 0o644)
        self.ok(self.server.shell("app_lock shop deploy 1; nginx_lock"))
        for path in (self.server.lock, os.path.join(self.server.root, "run/airlok-nginx.lock")):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, "flock хватает и чтения")


class StartTest(ServerCase):
    def test_after_a_failed_move(self):
        """Порт ещё занят. Итог один на обе попытки: дашборд по нему решает, просить ли человека запустить приложение самому."""
        s = self.server
        for busy, code, left in ((1, 0, []), (2, 1, ["shop"])):
            with self.subTest(busy=busy):
                s.write(os.path.join(s.fake, "app"), "stopped")
                s.write(os.path.join(s.fake, "busy"), str(busy))
                out = s.run("app-data.sh", "resume", "shop")
                self.assertEqual((out.returncode, s.state[1]), (code, left), out.stdout + out.stderr)
                self.assertEqual(out.stdout.endswith("Готово: приложение снова запущено\n"), code == 0, out.stdout)
        self.ok(s.run("app-data.sh", "recover", "shop"))
        self.assertEqual(s.state, (WAS, []))

    def test_stopped_in_the_middle_of_the_stop(self):
        """Рецепт получил сигнал, пока Docker останавливал приложение: тот доведёт остановку до конца, и запускать надо после неё."""
        s = self.server
        s.write(os.path.join(s.fake, "cut"), "")
        self.assertEqual(s.run("app-data.sh", "export", "shop").returncode, 143)
        self.assertEqual((s.state, s.read(os.path.join(s.fake, "dying"))), ((WAS, []), "0"))


class MoveTest(ServerCase):
    """Выгрузка при переезде: что не поместится, известно до остановки приложения."""

    def setUp(self):
        super().setUp()
        path = os.path.join(self.server.recipes, "volumes.sh")
        source, count = re.subn(r"(?m)^SEND_MAX=.*$", "SEND_MAX=1000000", self.server.read(path))
        self.assertEqual(count, 1)
        self.server.write(path, source + "\n", 0o755)

    def fill(self, data):
        with open(os.path.join(self.server.data, "big"), "wb") as f:
            f.write(data)

    def refused(self, reason):
        s = self.server
        out = s.run("app-data.sh", "export", "shop")
        self.failed(out, reason)
        self.assertIn("Приложение не остановлено", out.stdout + out.stderr)
        self.assertNotIn(" stop app", s.read(os.path.join(s.fake, "calls")))
        self.assertEqual((s.state, os.listdir(s.store)), ((WAS, []), []))

    def test_too_big(self):
        self.fill(os.urandom(3 << 20))
        self.refused("не переедет постоянная папка: в сжатом виде больше 5 ГБ")

    def test_no_room(self):
        self.fill(os.urandom(3 << 20))
        self.server.write(os.path.join(self.server.fake, "free"), str(1 << 20))
        self.refused("не хватает места на диске, чтобы выгрузить данные (постоянная папка): свободно 1 МБ")

    def test_base_does_not_answer(self):
        self.server.write(os.path.join(self.server.fake, "db-down"), "")
        self.refused("база не ответила")

    def test_big_but_compressible(self):
        self.fill(b"a" * (3 << 20))
        out = self.ok(self.server.run("app-data.sh", "export", "shop"))
        self.assertIn("проверяем, поместится ли в сжатом виде: постоянная папка", out.stdout)
        self.assertEqual(sorted(os.listdir(self.server.store)), ["data.tar.gz", "db.sql.gz"])

    def test_mark_lives_until_the_app_is_back(self):
        s, mark = self.server, os.path.join(self.server.app, "shared/moved-out")
        self.ok(s.run("app-data.sh", "export", "shop"))
        self.assertTrue(os.path.exists(mark), "по ней задачи не запускаются и после перезагрузки сервера")
        self.assertEqual(s.read(os.path.join(s.fake, "app")), "stopped")
        self.ok(s.run("app-data.sh", "resume", "shop"))
        self.assertFalse(os.path.exists(mark))
        s.write(os.path.join(s.fake, "no-put-data.tar.gz"), "")
        self.failed(s.run("app-data.sh", "export", "shop"), "не удалось выгрузить data.tar.gz")
        self.assertEqual((s.state, os.path.exists(mark)), ((WAS, []), False), "выгрузка не вышла — приложение снова здесь")


class RestoreTest(ServerCase):
    def restore(self, **env):
        return self.server.run("app-data.sh", "restore", "shop", **env)

    def untouched(self):
        self.assertEqual(self.server.state, (WAS, []))
        self.assertNotIn(" stop app", self.server.read(os.path.join(self.server.fake, "calls")) if os.path.exists(os.path.join(self.server.fake, "calls")) else "",
                         "негодная копия выясняется до остановки приложения")

    def test_replaces_everything(self):
        s = self.server
        group = max(os.getgroups() or [os.getgid()])
        os.chown(s.data, -1, group)
        os.chmod(s.data, 0o2770)
        s.write(os.path.join(s.data, "лишний"), "")
        s.put(dump("новая"), GOOD)
        out = self.ok(self.restore())
        self.assertIn("Готово: данные восстановлены из копии, приложение запущено", out.stdout)
        self.assertEqual(s.state, (NEW, []))
        self.assertEqual(sorted(os.listdir(s.data)), ["dir", "file.txt"])
        for path, mode in ((s.data, 0o2770), (os.path.join(s.data, "dir"), 0o2755), (os.path.join(s.data, "file.txt"), 0o640)):
            st = os.stat(path)
            self.assertEqual((stat.S_IMODE(st.st_mode), st.st_gid), (mode, group), path)
        self.assertEqual(s.read(os.path.join(s.data, "dir/link")), "новый")

    def test_bad_archive_changes_nothing(self):
        file = ("./file.txt", tarfile.REGTYPE, "новый".encode())
        raw = gzip.decompress(archive(file, ("./big", tarfile.REGTYPE, os.urandom(200_000))))
        broken = bytearray(raw)
        broken[1024 + 512 - 512:1024 + 512] = os.urandom(512)
        for name, data in {
            "обрезан gzip": GOOD[:-20], "обрезан tar на файле": gzip.compress(raw[:50_000]), "обрезан tar между файлами": gzip.compress(raw[:1024]),
            "мусор вместо заголовка": gzip.compress(bytes(broken)), "не tar": gzip.compress(b"<html>" * 500), "не gzip": b"<html>404", "пустой файл": b"",
            "выход наверх": archive(file, ("../evil", tarfile.REGTYPE, b"x")), "выход в середине": archive(("./dir/../../evil", tarfile.REGTYPE, b"x")),
            "от корня": archive(("/tmp/airlok-evil", tarfile.REGTYPE, b"x")),
            "через ссылку": archive(("./out", tarfile.SYMTYPE, "dir"), ("./out/evil", tarfile.REGTYPE, b"x")),
            "жёсткая ссылка наружу": archive(("./passwd", tarfile.LNKTYPE, "/etc/passwd")), "жёсткая ссылка вверх": archive(("./passwd", tarfile.LNKTYPE, "../../db.env")),
            "карта дыр с минусом": gzip.compress(sparse([(0, 1 << 20), (1 << 20, -(1 << 20))], 1 << 20)), "карта дыр по кругу": gzip.compress(sparse([(0, 4096), (0, 4096)], 8192)),
            "устройство": archive(("./disk", tarfile.BLKTYPE, "")), "очередь": archive(("./pipe", tarfile.FIFOTYPE, "")),
        }.items():
            with self.subTest(name):
                self.server.put(dump("новая"), data)
                self.failed(self.restore(), "данные остались прежними")
                self.untouched()
                self.assertFalse(os.path.exists("/tmp/airlok-evil"))
                self.assertFalse([n for _, _, names in os.walk(self.server.root) for n in names if n == "evil"])

    def test_outside_links_are_skipped(self):
        self.server.put(dump("новая"), archive(("./file.txt", tarfile.REGTYPE, "новый".encode()), ("./etc", tarfile.SYMTYPE, "/etc"),
                                               ("./up", tarfile.SYMTYPE, "../../db.env"), ("./deep", tarfile.SYMTYPE, "a/../../../x"),
                                               ("./back", tarfile.SYMTYPE, "/data/../etc"), ("./own", tarfile.SYMTYPE, "/data/file.txt")))
        out = self.ok(self.restore())
        self.assertIn("ссылки за пределы папки не восстановлены: etc, up, deep, back", out.stdout)
        self.assertEqual(sorted(os.listdir(self.server.data)), ["file.txt", "own"], "/data — это сама папка, какой её видит приложение")

    def test_bad_dump_changes_nothing(self):
        for name, db in {"обрезан gzip": dump("новая")[:-10], "без конца": dump("новая", end=""), "пустой": b"", "не gzip": b"404"}.items():
            with self.subTest(name):
                self.server.put(db, GOOD)
                self.failed(self.restore(), "данные остались прежними")
                self.untouched()

    def test_dump_that_does_not_load(self):
        self.server.put(dump("новая\nBROKEN"), GOOD)
        self.failed(self.restore(), "дамп базы не загрузился, данные остались прежними")
        self.assertEqual(self.server.state, (WAS, []))

    def test_no_room(self):
        s = self.server
        s.put(dump("новая"), archive(("./file.txt", tarfile.REGTYPE, "новый".encode()), ("./zeros", tarfile.REGTYPE, bytes(8 << 20))))
        for free, text in ((100, "не хватает места на диске, чтобы скачать копию: свободно 1 МБ"), (4 << 20, "не хватает места: на распаковку есть 2 МБ")):
            with self.subTest(text):
                s.write(os.path.join(s.fake, "free"), str(free))
                self.failed(self.restore(), text)
                self.untouched()

    def test_no_room_for_database(self):
        self.server.put(dump("новая\nFULL"), GOOD)
        self.failed(self.restore(), "Ошибка: на диске не хватило места, чтобы загрузить базу, данные остались прежними")
        self.assertEqual(self.server.state, (WAS, []))

    def test_running_task_is_stopped(self):
        s = self.server
        s.put(dump("новая"), GOOD)
        s.write(os.path.join(s.fake, "task"), "")
        self.ok(self.restore())
        self.assertFalse(os.path.exists(os.path.join(s.fake, "task")), "контейнер задачи писал бы в папку, которой больше нет")
        self.assertEqual(s.state, (NEW, []))

    def test_publication_cut_in_the_middle(self):
        """Убитая публикация: сайт возвращается на версию, на которую указывает current."""
        s = self.server
        for name in ("old", "new"):
            os.makedirs(os.path.join(s.app, "releases", name))
        compose, prev, current = (os.path.join(s.app, name) for name in ("compose.yml", "shared/compose.prev.yml", "current"))
        os.makedirs(s.unfinished, exist_ok=True)

        def cut(release, was):
            s.write(compose, "services:\n  app:\n    image: new\n")
            s.write(prev, "services:\n  app:\n    image: old\n")
            s.write(os.path.join(s.app, "shared/static.prev.conf"), "old")
            s.write(os.path.join(s.app, "shared/static.conf"), "new")
            s.write(os.path.join(s.fake, "app"), "stopped")
            if os.path.lexists(current):
                os.unlink(current)
            if release:
                os.symlink(os.path.join(s.app, "releases", release), current)
            s.write(os.path.join(s.unfinished, "shop"), f"phase=publish\nprev={os.path.join(s.app, 'releases', was) if was else ''}\n")
            out = self.ok(s.run("app-data.sh", "recover", "shop"))
            self.assertEqual(s.state[1], [], out.stdout)
            return re.search(r"image: (\w+)", s.read(compose))[1], s.read(os.path.join(s.app, "shared/static.conf")), s.state[0][0]

        self.assertEqual(cut("old", "old"), ("old", "old", "running"))
        self.assertEqual(cut("new", "old"), ("new", "new", "running"), "новая версия успела заработать")
        self.assertEqual(cut("", ""), ("new", "new", "stopped"), "первая публикация: возвращаться не к чему")
        cut("old", "old")
        os.unlink(prev)
        s.write(os.path.join(s.unfinished, "shop"), f"phase=publish\nprev={os.path.join(s.app, 'releases/old')}\n")
        self.failed(s.run("app-data.sh", "recover", "shop"), "не вернулось в работу")
        self.assertIn("взяли", self.ok(s.shell("app_lock shop deploy 1 && echo взяли")).stdout, "новая публикация это и исправит")
        self.failed(s.shell("app_lock shop data 1"), "не удалось закончить прерванную работу")

    def test_garbage_left_by_kill(self):
        s = self.server
        s.put(dump("новая"), GOOD)
        self.restore(BASH_ENV=os.path.join(s.root, "hook.sh"), ARM_ON="архив целый", KILL_AT="1", KILL_SIG="9")
        self.assertTrue(s.state[1], "обрыв во время распаковки оставил файлы")
        self.ok(s.run("app-data.sh", "recover", "shop"))
        self.untouched()

    def test_unknown_outcome_waits_for_database(self):
        s = self.server
        s.put(dump("новая"), GOOD)
        s.write(os.path.join(s.fake, "db-down"), "")
        self.restore(BASH_ENV=os.path.join(s.root, "hook.sh"), ARM_ON="база заменена", KILL_AT="1", KILL_SIG="9")
        self.failed(s.run("app-data.sh", "recover", "shop"), "база shop не отвечает")
        self.failed(s.shell("app_lock shop deploy 1"), "не удалось закончить прерванную работу с данными shop")
        self.failed(s.run("app-remove.sh", "shop"), "Ошибка: восстановление данных shop оборвалось, и закончить его пока не выходит")
        compose = os.path.join(s.app, "compose.yml")
        os.rename(compose, compose + ".bak")
        self.failed(s.run("app-data.sh", "recover", "shop"), "база shop не отвечает")
        os.rename(compose + ".bak", compose)
        os.unlink(os.path.join(s.fake, "db-down"))
        self.ok(s.shell("app_lock shop deploy 1"))
        self.assertEqual(s.state, (NEW, []))

    def test_stopped_anywhere(self):
        """Обрыв на любой команде замены: после recover данные либо целиком прежние, либо целиком новые, а приложение работает."""
        def attempt(sig, at):
            server = Server()
            with server.tmp:
                server.put(dump("новая"), GOOD)
                out = server.run("app-data.sh", "restore", "shop", BASH_ENV=os.path.join(server.root, "hook.sh"), ARM_ON="Замена данных", KILL_AT=str(at), KILL_SIG=str(int(sig)))
                again = server.run("app-data.sh", "recover", "shop")
                return sig, at, out.returncode, again, server.state

        outcomes = set()
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            for sig, at, rc, again, (state, left) in pool.map(lambda a: attempt(*a), [(sig, at) for sig in (signal.SIGKILL, signal.SIGTERM) for at in range(1, 125)]):
                with self.subTest(sig=sig, at=at):
                    self.ok(again)
                    self.assertIn(state, (WAS, NEW))
                    self.assertEqual(left, [])
                    if rc == 0:
                        self.assertEqual(state, NEW)
                    outcomes.add(state)
        self.assertEqual(outcomes, {WAS, NEW})


@unittest.skipUnless(sys.platform == "linux", "нужны GNU realpath и rm, как на сервере")
class RemovePathTest(ServerCase):
    def test_only_inside_app(self):
        s = self.server
        os.makedirs(os.path.join(s.root, "srv/other"))
        os.symlink(os.path.join(s.root, "srv/other"), os.path.join(s.app, "ссылка"))
        s.write(os.path.join(s.root, "srv/other/keep"), "")
        for path in ("$APPS_ROOT", "$APPS_ROOT/", "$APPS_ROOT/other", "$APP_DIR/..", "$APP_DIR/../other", "$APP_DIR/ссылка/keep", "$APP_DIR/", "/etc/hostname", "$APP_DIR/shared/."):
            with self.subTest(path):
                self.failed(s.shell(f'app_rm "{path}"'), "удаление вне папки приложения shop")
        for name in ("", "..", "shop/../other", "Shop"):
            self.failed(s.shell(f'NAME="{name}"; app_rm "$APPS_ROOT/other"'), "некорректное имя приложения")
        self.assertTrue(os.path.exists(os.path.join(s.root, "srv/other/keep")))
        self.ok(s.shell('app_rm "$APP_DIR/ссылка"; app_rm "$APP_DIR/shared/data"; app_rm "$APP_DIR/нет"; app_rm "$APP_DIR"'))
        self.assertEqual(os.listdir(os.path.join(s.root, "srv")), ["other"])
        self.assertTrue(os.path.exists(os.path.join(s.root, "srv/other/keep")))


class LinkTest(unittest.TestCase):
    def test_safe_link(self):
        for name, target, safe in (("a", "b", True), ("d/a", "../b", True), ("d/e/a", "../../b", True), ("a", "../b", False), ("d/a", "../../b", False),
                                   ("a", "/etc", False), ("a", "", False), ("d/a", "x/../../b", False), ("a", "./b", True), ("a", "/data/b", True),
                                   ("a", "/data/b/../../etc", False), ("a", "/database", False)):
            self.assertEqual(appdata.safe_link(name, target, "/data/"), safe, (name, target))


if __name__ == "__main__":
    unittest.main()
