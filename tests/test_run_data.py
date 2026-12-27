"""app-deploy.sh: файлы приложения при включении, смене и выключении постоянной папки. Терять их нельзя ни при каком обрыве."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest

RECIPES = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "recipes"))
with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
    DEPLOY = f.read()

# Том — папка в $STAND/volumes, образ — папка в $STAND/image: из неё volume_from заполняет временный том.
DOCKER = r'''#!/bin/bash
echo "$*" >>"$STAND/calls"
case "$1 $2" in
"ps -q") [[ ! -e $STAND/down ]] || exit 1
	case $* in
	*oneoff=True*) [[ ! -e $STAND/job ]] || echo beef ;;
	"ps -q -a "*) [[ ! -s $STAND/mounts || -e $STAND/replaced ]] || echo c0ffee; [[ ! -e $STAND/new ]] || echo new ;;
	*) [[ ! -e $STAND/new ]] || cat "$STAND/new" ;;
	esac ;;
"inspect -f") case $3 in "{{if not .State.Error"*) [[ -s $STAND/refused ]] || echo c0ffee ;; *State.Error*) [[ ! -e $STAND/replaced ]] && cat "$STAND/refused" ;; *Id*) echo "new $STAND/app/shared/data " ;; *Mounts*) cat "$STAND/mounts" ;; *) echo sha256:old ;; esac ;;
"image inspect") case $4 in *Volumes*) cat "$STAND/declared" ;; *Env*) cat "$STAND/image.env" ;; *) cat "$STAND/workdir" 2>/dev/null || echo /app ;; esac ;;
"volume create") mkdir -p "$STAND/volumes/${!#}" ;;
"volume rm") rm -rf "$STAND/volumes/$3" ;;
"volume ls") [[ ! -e $STAND/silent ]] && ls "$STAND/volumes" ;;
"volume inspect") [[ -d $STAND/volumes/${!#} ]] || exit 1; case $4 in *Driver*) cat "$STAND/driver" 2>/dev/null || echo local ;; *) echo "$STAND/volumes/${!#}" ;; esac ;;
"stop "*) [[ ! -s $STAND/onstop ]] || echo первое >"$STAND/$(cat "$STAND/onstop")"
	[[ ! -e $STAND/stuck ]] && ls -A "$STAND/app/shared/data" >"$STAND/when_stopped" ;;
"start "*) [[ ! -e $STAND/broken ]] || { echo "port is already allocated" >"$STAND/refused"; exit 1; } ;;
"rm -f") rm -f "$STAND/new" ;;
*) exit 2 ;;
esac
'''
STUBS = r'''
set -uo pipefail
volume_from() { cp -a "$STAND/image$2/." "$STAND/volumes/$1/" 2>/dev/null || true; }
disk_room() { echo "${ROOM:-1000000000}"; }
stage() { :; }
ok() { echo "ok: $*"; }
note() { echo "note: $*"; }
die() { echo "die: $*"; exit 1; }
compose() { echo "compose $*" >>"$STAND/calls"; [[ ! -e $STAND/broken ]]; }
of_current() { return 1; }
stop_cron() { echo "cron $1" >>"$STAND/calls"; }
sync() { :; }
C_RED="" C_0="" APP_DIR=$STAND/app RECIPES_DIR=$1 SWAPPED=0 APP_NAME=shop UNFINISHED_DIR=$STAND/unfinished APP_UID=$(id -u) APP_GID=$(id -g) RUN_IMAGE=airlok-shop:new RELEASE=$STAND/release
UPLOADS_ENABLED=${UPLOADS_ENABLED:-0} FILE_PORT=0 FILE_DATA=0 FILE_SERVICE="" APP_KIND=worker
'''


with open(os.path.join(RECIPES, "lib.sh"), encoding="utf-8") as f:
    LIB = f.read()
for part in ("volumes.sh", "parts.sh"):
    with open(os.path.join(RECIPES, part), encoding="utf-8") as f:
        LIB += f.read()


def func(name, source=DEPLOY):
    return re.search(rf"^{name}\(\) (?:\{{ [^\n]* \}}\n|\{{\n.*?\n\}}\n)", source, re.M | re.S).group(0)


FUNCS = "".join(map(func, ("run_report", "run_known", "run_told", "code_covered", "app_container", "has_files", "filled", "image_files", "untouched", "data_plan", "data_source", "data_keep", "data_mark", "data_switch", "data_settled", "data_known", "data_used", "has_volumes", "last_undone", "save_compose",
                           "over_data", "put_back", "app_env", "write_compose", "folder_forgotten", "copy_before", "release_command")))
FUNCS += "".join(func(name, LIB) for name in ("write_if_changed", "volume_path", "replace_file", "conf_value", "unfinished", "unfinished_save", "publish_stopped",
                                              "publish_back", "settings_back", "publish_begin", "app_ids", "start_again", "start_stopped", "first_back", "folder_stale", "data_home", "volume_gone", "data_orphan", "data_undo", "data_unused", "data_drop"))


@unittest.skipUnless(shutil.which("mktemp") and subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4)) && du -sB1 . && find . -maxdepth 0 -print -quit"], capture_output=True).returncode == 0,
                     "нужны bash 4 и утилиты GNU")
class RunDataTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stand = os.path.realpath(tmp.name)
        self.data = os.path.join(self.stand, "app/shared/data")
        for name in ("app/shared/data", "volumes", "image", "release", "bin"):
            os.makedirs(os.path.join(self.stand, name))
        self.write("bin/docker", DOCKER)
        os.chmod(os.path.join(self.stand, "bin/docker"), 0o755)
        self.write("mounts", "")
        self.write("refused", "")
        self.write("image.env", "PATH=/bin\n")
        self.write("app/shared/app.env.new", "PORT=8080\nDATA_DIR=/app/data\n")
        self.write("declared", '{"/app/data":{}}')
        self.write("app/shared/compose.prev.yml", "name: shop\nservices:\n  app:\n    image: airlok-shop:old\n    mem_limit: 512m\n")

    def write(self, name, text):
        path = os.path.join(self.stand, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def read(self, name):
        with open(os.path.join(self.stand, name), encoding="utf-8") as f:
            return f.read()

    def volume(self, name, path="/app/data", **files):
        """Приложение работает и пишет по этому пути в свой том."""
        os.makedirs(os.path.join(self.stand, "volumes", name), exist_ok=True)
        for file, text in files.items():
            self.write(f"volumes/{name}/{file}", text)
        self.write("mounts", json.dumps([{"Type": "volume", "Name": name, "Source": f"/v/{name}", "Destination": path}], separators=(",", ":")))

    def folder(self, path="/app/data", **files):
        """Приложение работает и пишет в постоянную папку."""
        for file, text in files.items():
            self.write(f"app/shared/data/{file}", text)
        self.write("mounts", json.dumps([{"Type": "bind", "Source": self.data, "Destination": path}], separators=(",", ":")))

    def works(self):
        os.symlink("/srv/old", os.path.join(self.stand, "app/current"))

    def undone(self):
        """Что отложено после неудачных публикаций: файлы каждой попытки, по порядку."""
        return [{name: self.read(f"app/shared/data.undone/{at}/{name}") for name in os.listdir(f"{self.data}.undone/{at}")} for at in sorted(os.listdir(self.data + ".undone"))]

    def files(self):
        return {name: self.read(f"app/shared/data/{name}") for name in os.listdir(self.data)}

    def calls(self, word):
        return [line for line in self.read("calls").splitlines() if line.startswith(word)]

    def publish(self, paths="/app/data", settings=None, script="data_plan; data_keep; data_switch $STAND/log", stack="docker", **env):
        settings = json.dumps({"data": paths.split()[-1]} if settings is None and paths else settings or {})
        self.write("calls", "")
        out = subprocess.run(["bash", "-c", f"{STUBS}{FUNCS}\nDATA_PATHS=$2 RUN_SETTINGS=$3 APP_STACK=$4 DATA_ENABLED=${{2:+1}}; ((DATA_ENABLED)) || DATA_ENABLED=0; {script}", "bash", RECIPES, paths, settings, stack],
                             env={**os.environ, "STAND": self.stand, "PATH": f"{self.stand}/bin:{os.environ['PATH']}", **env}, capture_output=True, text=True)
        self.assertEqual(out.stderr, "")
        return out

    def test_volume_moves_into_the_folder(self):
        self.volume("v1", db="клиенты")
        self.works()
        out = self.publish()
        self.assertEqual(out.returncode, 0, out.stdout)
        self.assertEqual(self.files(), {"db": "клиенты"})
        self.assertEqual(self.read("when_stopped"), "", "копируем только после остановки: файл базы на ходу бывает битым")
        self.assertEqual(self.read("app/shared/data.from"), "v1 /app/data\n", "пока новая версия не заработала, главный — том")
        self.assertIn("name: v1", self.read("app/shared/compose.prev.yml"), "прежняя версия после возврата должна найти свой том")
        self.assertEqual(self.read("app/shared/app.volumes"), "v1\n")
        self.assertEqual(self.read("volumes/v1/db"), "клиенты")

    def test_dashboard_knows_when_the_files_moved(self):
        """Копии до переноса — с пустой папкой: выдать их за сохранённые данные нельзя. Перенос — не то же, что смена пути: там файлы прежние."""
        script = """data_plan; data_keep; data_switch $STAND/log >/dev/null
FILE_PORT="" FILE_DATA="" FILE_SERVICE="" UPLOADS_ENABLED=0 APP_KIND=worker RUN_VOLUMES=null; told=$(run_report); echo "$told" | tee "$APP_DIR/shared/run.json" """
        self.volume("v1", db="клиенты")
        self.works()
        moved = json.loads(self.publish(script=script).stdout)["since"]
        self.assertRegex(moved, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.write("app/shared/run.json", json.dumps({"build": "docker", "data": "/app/data", "since": "2026-12-27T08:00:00Z"}))
        self.folder(db="клиенты")
        for paths in ("/app/data", "/config", "", "/app/data"):
            self.assertEqual(json.loads(self.publish(paths, script=script).stdout.splitlines()[-1])["since"], "2026-12-27T08:00:00Z", paths)

    def test_next_try_starts_from_the_volume(self):
        self.volume("v1", db="клиенты и новые")
        self.works()
        self.write("app/shared/data/db", "испорчено сломанной версией")
        self.write("app/shared/data/junk", "x")
        self.write("app/shared/data.from", "v1 /app/data\n")
        self.write("app/shared/released", "abc")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.files(), {"db": "клиенты и новые"})
        self.assertFalse(os.path.exists(os.path.join(self.stand, "app/shared/released")), "миграции прошли на прежней копии, новой они нужны снова")

    def test_app_in_the_folder_is_never_overwritten(self):
        """Публикацию оборвали, когда возвращаться было не к чему: приложение осталось в папке, а отметка о переносе — на диске."""
        self.volume("v1", db="старое")
        self.folder(db="новое")
        for mark in ("v1 /app/data\n", "- -\n"):
            self.write("app/shared/data.from", mark)
            for path in ("/app/data", "/config"):
                self.assertEqual(self.publish(path).returncode, 0)
                self.assertEqual(self.files(), {"db": "новое"})
                self.assertEqual(self.calls("stop"), [])
        self.write("app/shared/data.from", "v1 /app/data\n")
        self.write("app/compose.yml", f"    volumes:\n      - {self.data}:/app/data\n")
        self.write("mounts", "")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.files(), {"db": "новое"}, "контейнер убрали руками — место файлов видно по compose.yml")

    def test_spare_copy_is_not_taken_for_data(self):
        """Включить папку не вышло, прежняя версия вернулась к тому, и человек передумал: выключил или выбрал другой путь."""
        for path in ("", "/data2"):
            self.volume("v1", db="клиенты")
            self.write("app/shared/data/db", "запасная копия")
            self.write("app/shared/data.from", "v1 /app/data\n")
            self.assertEqual(self.publish(path).returncode, 0)
            self.assertEqual(self.files(), {}, path)
            self.assertEqual(self.read("volumes/v1/db"), "клиенты")

    def test_failed_publication_leaves_nothing_in_the_folder(self):
        """Копию убираем сразу, пока ясно, что она наша: файлы, которые человек положит потом сам, трогать нельзя."""
        self.volume("v1", db="клиенты")
        self.write("app/compose.yml", "      - v1:/app/data\n")
        self.assertEqual(self.publish(script="data_plan; data_keep; data_switch $STAND/log; data_undo").returncode, 0)
        self.assertEqual((self.files(), os.path.exists(os.path.join(self.stand, "app/shared/data.from"))), ({}, False))
        self.assertFalse(os.path.exists(self.data + ".undone"), "нетронутая копия — только занятое место")
        self.write("app/shared/data/db", "база, которую положил человек")
        out = self.publish(script="data_undo; data_plan")
        self.assertIn("лежат другие", out.stdout)
        self.assertEqual(self.files(), {"db": "база, которую положил человек"})

    def test_undo_was_interrupted(self):
        """Убили, когда половину уже переложили: вторая половина ложится туда же, а не на её место."""
        self.volume("v1")
        self.write("app/shared/data/two", "2")
        self.write("app/shared/data.undone/new/one", "1")
        self.write("app/shared/data.from", "v1 /app/data\n")
        self.publish(script="data_undo")
        self.assertEqual((self.undone(), self.files()), ([{"one": "1", "two": "2"}], {}))

    def test_what_visitors_wrote_is_kept(self):
        """Новая версия проработала пару минут, и проверка не прошла. То, что в неё записали, откладываем, и вторая неудача этого не стирает."""
        self.volume("v1", db="клиенты")
        self.write("app/compose.yml", "      - v1:/app/data\n")
        move = "data_plan; data_keep; data_switch $STAND/log; data_used; "
        wrote = 'command sleep 0.05; echo заказ >"$APP_DIR/shared/data/order"; '
        self.write("new", "new\n")
        out = self.publish(script=move + wrote + "data_undo")
        self.assertIn("отложено в", out.stdout)
        self.assertIn("stop new", self.calls("stop"), "новая версия писала бы в папку и дальше")
        self.assertEqual((self.files(), self.undone()), ({}, [{"db": "клиенты", "order": "заказ\n"}]))
        self.assertFalse(os.path.exists(self.data + ".used"))
        self.publish(script=move + "data_undo")
        self.assertEqual(len(self.undone()), 1, "во второй раз никто ничего не записал")
        self.publish(script="date() { echo 2999-01-01; }; " + move + wrote + "data_undo")
        self.assertEqual([sorted(files) for files in self.undone()], [["db", "order"]] * 2)
        self.assertEqual(self.read("volumes/v1/db"), "клиенты")

    def test_copy_that_failed_frees_the_disk(self):
        self.volume("v1", db="клиенты")
        broken = 'cp() { [[ $2 == -- ]] || { command cp "$@"; return; }; echo кусок >"$APP_DIR/shared/data/db"; return 1; }; '
        out = self.publish(script=broken + 'data_plan; data_keep; (data_switch $STAND/log); [[ -e $APP_DIR/shared/data/db ]] && echo кусок; data_unused')
        self.assertIn("не скопировались", out.stdout)
        self.assertIn("кусок", out.stdout)
        self.assertEqual((self.files(), os.path.exists(self.data + ".from"), os.path.exists(self.data + ".undone")), ({}, False, False))

    def test_undo_from_the_exit_trap(self):
        """put_back зовут из ловушки EXIT, а в ней return без числа отдаёт код упавшей команды."""
        for used in (False, True):
            with self.subTest(used=used):
                self.volume("v1")
                self.write("app/shared/data/db", "копия")
                self.write("app/shared/data.from", "v1 /app/data\n")
                self.write("app/compose.yml", "services:\n")
                if used:
                    self.write("app/shared/data.used", "")
                out = self.publish(script="set -e; trap data_undo EXIT; exit 1")
                self.assertNotIn("не удалось", out.stdout)
                self.assertEqual((self.files(), os.path.exists(self.data + ".from")), ({}, False))

    def test_old_version_has_the_folder_elsewhere(self):
        """В airlok.yml — /data, а файлы приложение пишет в свой том /app/data. Возвращается оно к тому, и копии в папке быть не должно."""
        self.volume("v1")
        self.write("app/shared/data/db", "копия")
        self.write("app/shared/data.from", "v1 /app/data\n")
        self.write("app/compose.yml", f"      - {self.data}:/data\n")
        self.publish(script="data_undo")
        self.assertEqual((self.files(), os.path.exists(self.data + ".from")), ({}, False))

    def test_settings_of_the_old_version_are_not_overwritten(self):
        """Ту же версию публиковали с новыми настройками и оборвали, а вернуть прежние пока не вышло: отложенные нужнее тех, что в compose.yml."""
        script = "previous_static() { return 1; }; has_parts() { return 1; }; last_undone $STAND/log; save_compose"
        journal = "phase=publish\nprev=/srv/old\ncontainer=c0ffee\n"
        for works in (False, True):
            with self.subTest(works=works):
                self.write("app/compose.yml", "новое")
                self.write("app/shared/compose.prev.yml", "прежнее")
                self.write("unfinished/shop", journal)
                if works:
                    self.works()
                self.write("mounts", "[]")
                self.publish(script=script)
                self.assertEqual([self.read(f"app/{name}") for name in ("compose.yml", "shared/compose.prev.yml")], ["прежнее"] * 2)
                self.assertEqual([call for word in ("start", "compose") for call in self.calls(word)], [], "сейчас начнётся новая публикация, запускать прежнее незачем")
        self.publish(script='recover_later() { :; }; publish_begin ""; publish_stopped beef')
        self.assertEqual(self.read("unfinished/shop"), "phase=publish\nprev=\ncontainer=c0ffee\n", "вернуть надо его")
        for text in (journal.replace("/srv/old", "/srv/older"), ""):
            self.write("app/compose.yml", "новое")
            self.write("app/shared/compose.prev.yml", "прежнее")
            self.write("unfinished/shop", text)
            self.publish(script=script)
            self.assertEqual(self.read("app/shared/compose.prev.yml"), "новое", "оборвали, когда новая версия уже заработала")

    def test_two_failures_on_a_full_disk(self):
        """Настройки прежней версии вернуть не вышло, и остался контейнер неудачной, на постоянной папке. Главный всё равно том."""
        named = "services:\n  app:\n    volumes:\n      - kept-1:/app/data\n    mem_limit: 512m\nvolumes:\n  kept-1:\n    external: true\n    name: v1\n"
        self.write("app/shared/compose.prev.yml", named)
        self.write("app/compose.yml", f"services:\n  app:\n    volumes:\n      - {self.data}:/app/data\n    mem_limit: 512m\n")
        self.write("unfinished/shop", "phase=publish\nprev=/srv/old\n")
        self.write("app/shared/data.from", "v1 /app/data\n")
        self.write("app/shared/data.used", "")
        self.folder(db="от неудачной версии")
        self.write("volumes/v1/db", "клиенты")
        self.works()
        script = "has_parts() { return 1; }; previous_static() { return 1; }; last_undone $STAND/log; data_plan; save_compose; data_keep; data_switch $STAND/log"
        out = self.publish(script="replace_file() { return 1; }; " + script)
        self.assertEqual((out.returncode, self.calls("stop")), (1, []))
        self.assertIn("есть ли место на диске", out.stdout)
        self.assertEqual(self.read("app/shared/data.from"), "v1 /app/data\n")
        out = self.publish(script=script)
        self.assertEqual((out.returncode, self.files()), (0, {"db": "клиенты"}), out.stdout)
        self.assertEqual((self.read("app/shared/compose.prev.yml"), self.read("app/shared/data.from")), (named, "v1 /app/data\n"))

    def test_command_was_killed(self):
        """Остановка службы бьёт и по коротким командам. Не посмотрели — не значит, что файлов нет."""
        self.volume("v1", db="клиенты")
        out = self.publish(script="find() { return 143; }; data_plan")
        self.assertEqual(out.returncode, 1)
        self.assertIn("не удалось посмотреть, что лежит в", out.stdout)
        self.works()
        self.write("app/compose.yml", "новое")
        self.write("unfinished/shop", "phase=publish\nprev=/srv/old\n")
        out = self.publish(script="has_parts() { return 1; }; sed() { return 143; }; publish_back $STAND/log || echo не вернули")
        self.assertIn("не вернули", out.stdout, "новую версию за рабочую не принимаем")

    def test_silent_docker_does_not_mean_a_lost_volume(self):
        self.write("volumes/v1/db", "клиенты")
        self.write("app/shared/app.mounts", json.dumps([{"Type": "volume", "Name": "v1", "Destination": "/app/data"}]))
        self.write("silent", "")
        out = self.publish(script="data_plan")
        self.assertEqual(out.returncode, 1)
        self.assertIn("Docker не ответил, цел ли том v1", out.stdout)

    def test_undo_that_failed_does_not_break_the_return(self):
        self.volume("v1")
        self.write("app/shared/data.used", "")
        time.sleep(0.05)
        self.write("app/shared/data/db", "1")
        self.write("app/shared/data.from", "v1 /app/data\n")
        out = self.publish(script="set -e; mkdir() { return 1; }; data_undo; echo дальше")
        self.assertIn("дальше", out.stdout)
        self.assertEqual(self.read("app/shared/data.from"), "v1 /app/data\n", "следующая публикация попробует снова")

    def test_undo_does_not_touch_a_folder_in_use(self):
        self.folder(db="клиенты")
        self.write("app/compose.yml", f"      - {self.data}:/app/data\n")
        self.write("app/shared/data.from", "- -\n")
        self.publish(script="data_undo")
        self.assertEqual((self.files(), os.path.exists(os.path.join(self.stand, "app/shared/data.from"))), ({"db": "клиенты"}, False))

    def test_two_sets_of_files(self):
        self.volume("v1", db="одно")
        self.write("app/shared/data/db", "другое")
        out = self.publish()
        self.assertEqual(out.returncode, 1)
        self.assertIn(f"Файлы папки: {self.data}, файлы приложения: {self.stand}/volumes/v1. Остановите приложение, чтобы оно не писало дальше: sudo docker stop c0ffee.", out.stdout)
        self.assertEqual((self.files(), self.read("volumes/v1/db"), self.calls("stop")), ({"db": "другое"}, "одно", []))

    def test_untouched_volume_is_not_a_second_set(self):
        """Папку выключали и включают снова: в томе только то, что положил туда сам образ."""
        self.write("image/app/data/config.ini", "initial")
        self.volume("v1", **{"config.ini": "initial"})
        self.write("app/shared/data/db", "клиенты")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual((self.files(), self.calls("stop")), ({"db": "клиенты"}, []), "переносить нечего, и останавливать приложение раньше времени незачем")

    def test_empty_volume_stays_the_main_one(self):
        self.volume("v1")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.read("app/shared/data.from"), "v1 /app/data\n", "прежняя версия после возврата запишет в том, и это не должно стать спором двух папок")
        self.assertEqual(self.files(), {})

    def test_first_files_appear_while_the_app_is_stopping(self):
        """Включали папку — том был пуст, и первый файл приложение записало уже при остановке."""
        self.write("onstop", "volumes/v1/db")
        self.volume("v1")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual((self.files(), self.read("app/shared/data.from")), ({"db": "первое\n"}, "v1 /app/data\n"))
        self.write("image/app/data/config.ini", "initial")
        self.volume("v2")
        self.write("onstop", "volumes/v2/db")
        shutil.rmtree(self.data)
        os.makedirs(self.data)
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.files(), {"db": "первое\n"}, "у приложения уже есть свои файлы, и начальные им не нужны")

    def test_first_files_appear_in_the_folder_while_moving_others(self):
        """/data из airlok.yml уже работает и пуста, а в настройках выбрали папку, где у приложения том."""
        self.write("onstop", "app/shared/data/last")
        self.volume("v1", db="клиенты")
        mounts = json.loads(self.read("mounts")) + [{"Type": "bind", "Source": self.data, "Destination": "/data"}]
        self.write("mounts", json.dumps(mounts, separators=(",", ":")))
        out = self.publish("/data /app/data")
        self.assertEqual((out.returncode, self.files()), (1, {"last": "первое\n"}))
        self.assertIn("лежат другие", out.stdout)

    def test_first_files_appear_in_the_folder(self):
        """Папка работает, но пуста, а новый образ кладёт по её пути свои файлы."""
        self.write("onstop", "app/shared/data/config.ini")
        self.write("image/app/data/config.ini", "initial")
        self.write("app/compose.yml", f"      - {self.data}:/app/data\n")
        self.folder()
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual((self.files(), os.path.exists(self.data + ".from")), ({"config.ini": "первое\n"}, False))

    def test_the_only_copy_is_not_a_spare_one(self):
        """Папку после неудачи не освободили, а потом том, откуда переносили, удалили руками."""
        self.write("app/compose.yml", "      - v1:/app/data\n")
        for used in (True, False):
            for script in ("data_unused; data_undo", "data_plan; data_keep; data_switch $STAND/log"):
                with self.subTest(script, used=used):
                    self.write("app/shared/data/db", "клиенты")
                    self.write("app/shared/data.from", "v1 /app/data\n")
                    if used:
                        self.write("app/shared/data.used", "")
                    self.assertEqual(self.publish(script=script).returncode, 0)
                    self.assertEqual((self.files(), os.path.exists(self.data + ".from")), ({"db": "клиенты"}, False))
        self.write("app/shared/data.from", "v1 /app/data\n")
        self.write("silent", "")
        self.publish(script="data_unused; data_undo")
        out = self.publish()
        self.assertIn("Docker не ответил, цел ли том", out.stdout)
        self.assertEqual((self.files(), self.read("app/shared/data.from")), ({"db": "клиенты"}, "v1 /app/data\n"))

    BACK = '\nhas_parts() { return 1; }; publish_undone() { echo журнал закрыт; }; previous_static() { return 1; }; recover_later() { :; }; '
    PUBLISH = ('data_plan; save_compose; data_keep; publish_begin "" "$(app_ids --filter x)"; data_switch $STAND/log; '
               'echo "      - $APP_DIR/shared/data:/app/data" >"$APP_DIR/compose.yml"; '
               '[[ ! -e $APP_DIR/shared/static.conf ]] || echo новое >"$APP_DIR/shared/static.conf"; data_used; put_back $STAND/log 2>&1')

    def test_nothing_to_return_to(self):
        """Приложение убирали, оставив данные, и публикация упала до запуска: следующая должна узнать, что файлы — в томе."""
        self.write("volumes/v1/db", "клиенты")
        self.write("app/shared/app.mounts", json.dumps([{"Type": "volume", "Name": "v1", "Destination": "/app/data"}]))
        self.assertIn("журнал закрыт", self.publish(script=self.BACK + self.PUBLISH).stdout)
        self.assertEqual((self.files(), os.path.exists(os.path.join(self.stand, "app/compose.yml"))), ({}, False), "compose.prev.yml — от давно убранной версии")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.files(), {"db": "клиенты"})

    def test_nothing_to_return_to_but_settings(self):
        """Контейнер убрали руками ещё до первой удачной публикации."""
        self.write("volumes/v1/db", "клиенты")
        text = "services:\n  app:\n    volumes:\n      - kept-1:/app/data\n    mem_limit: 512m\nvolumes:\n  kept-1:\n    external: true\n    name: v1\n"
        self.write("app/compose.yml", text)
        self.publish(script=self.BACK + self.PUBLISH)
        self.assertEqual((self.files(), self.read("app/compose.yml")), ({}, text))

    def test_first_publication_keeps_its_settings(self):
        """По ним видно, какой сборкой приложение публиковали, а терять ещё нечего."""
        self.publish(script=self.BACK + self.PUBLISH)
        self.assertIn("/shared/data:/app/data", self.read("app/compose.yml"))

    def test_app_we_did_not_stop(self):
        """Ни одна версия не признана рабочей, приложение работает, а новая упала до запуска: настройки — снова его."""
        self.volume("v1")
        self.write("app/compose.yml", "services:\n  app:\n    image: old\n    mem_limit: 512m\n")
        self.write("new", "c0ffee\n")
        self.write("app/shared/static.conf", "прежнее")
        out = self.publish("", script=self.BACK + self.PUBLISH)
        self.assertEqual(self.read("app/shared/static.conf"), "прежнее")
        self.assertIn("журнал закрыт", out.stdout)
        self.assertIn("image: old", self.read("app/compose.yml"))
        self.assertEqual((self.calls("start"), self.calls("stop")), (["start c0ffee"], []))

    def test_settings_that_were_not_written(self):
        self.volume("v1")
        out = self.publish("", script="install() { return 1; }; data_plan; data_keep; " + self.WRITE)
        self.assertEqual(out.returncode, 1)
        self.assertIn("настройки запуска не записались", out.stdout)
        out = self.publish("", script="data_plan; data_keep; " + self.WRITE * 2)
        self.assertEqual(out.returncode, 0, "во второй раз файл уже такой")

    def test_old_settings_that_cannot_be_read(self):
        self.volume("v1", db="клиенты")
        self.write("app/shared/compose.prev.yml", "services: {}\n")
        out = self.publish()
        self.assertEqual((out.returncode, self.calls("stop")), (1, []))
        self.assertIn("compose.yml меняли вручную", out.stdout)
        self.assertIn("новую версию не запускаем", out.stdout)

    def test_empty_volume_does_not_endanger_the_folder(self):
        self.volume("v1")
        self.write("app/shared/data/db", "клиенты")
        self.assertEqual(self.publish().returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.stand, "app/shared/data.from")))
        self.assertEqual(self.files(), {"db": "клиенты"})

    def test_switched_off_folder_leaves_the_container(self):
        self.folder(db="клиенты")
        self.assertEqual(self.publish("", script="data_plan; data_keep; echo ${DATA_GONE[@]}").stdout.strip(), "",
                         "папку убрали ещё при прежнем агенте, и приложение до сих пор ею пользуется: отнимать нельзя")
        compose = f"    volumes:\n      - {self.data}:/app/data\n"
        self.write("app/compose.yml", compose)
        self.assertIn("shop_data-", self.publish("", script="data_plan; echo ${DATA_GONE[@]}").stdout, "публикация с папкой не удалась, но приложение осталось работать на ней")
        os.remove(os.path.join(self.stand, "app/compose.yml"))
        self.write("app/shared/run.json", '{"build":"docker","data":"/app/data","settings":{},"file":{"data":true}}')
        self.assertEqual(self.publish("", script="data_plan; data_keep; echo ${DATA_GONE[@]}").returncode, 0)
        name = self.read("app/shared/app.volumes").strip()
        self.assertRegex(name, r"^shop_data-\d+$")
        self.assertEqual(self.calls("volume create"), [f"volume create --label com.docker.compose.project=shop {name}"])
        self.assertEqual(self.files(), {"db": "клиенты"})

    def test_initial_files(self):
        self.write("image/app/data/config.ini", "initial")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.files(), {"config.ini": "initial"})
        self.assertFalse(os.path.exists(os.path.join(self.stand, "app/shared/data.from")))
        self.write("app/shared/data/config.ini", "своё")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.files(), {"config.ini": "своё"}, "начальные файлы — только в пустую папку")

    def test_leftovers_of_a_failed_version(self):
        """Своих файлов у приложения не было: то, что оставила неудачная версия, при повторе не считается данными."""
        self.write("image/app/data/config.ini", "initial")
        self.write("mounts", "[]")
        self.write("app/compose.yml", "services:\n")
        self.assertEqual(self.publish(script='data_plan; data_keep; data_switch $STAND/log; touch "$APP_DIR/shared/data/junk"; data_undo').returncode, 0)
        self.assertEqual(self.files(), {})

    def test_folder_that_would_cover_files(self):
        self.volume("v1", "/data")
        os.makedirs(os.path.join(self.stand, "volumes/v1/db"))
        self.write("declared", '{"/data":{}}')
        self.assertEqual(self.publish("/data/db").returncode, 0, "внутри пусто, закрывать нечего")
        self.write("volumes/v1/db/app.sqlite", "клиенты")
        out = self.publish("/data/db")
        self.assertEqual((out.returncode, self.calls("stop")), (1, []))
        self.assertIn("уже лежат внутри /data", out.stdout)
        self.assertIn("Выберите /data целиком", out.stdout)
        self.folder("/data", **{"db/app.sqlite": "клиенты"})
        self.assertIn("Выберите /data целиком", self.publish("/data /data/db").stdout, "папка /data из airlok.yml")
        self.volume("v2", "/srv", **{"files/a": "клиенты"})
        self.write("declared", '{"/srv":{}}')
        out = self.publish("/srv/files").stdout
        self.assertIn("Саму /srv постоянной сделать нельзя", out)
        self.assertNotIn("Выберите", out)

    def test_folder_of_the_server_is_not_covered(self):
        """Папку сервера подключили к приложению руками: переносить её файлы никто не просил."""
        mine = [{"Type": "bind", "Source": "/srv/my clients", "Destination": "/app/data"}]
        self.write("mounts", json.dumps(mine, separators=(",", ":")))
        out = self.publish()
        self.assertEqual((out.returncode, self.calls("stop")), (1, []))
        self.assertIn("к /app/data приложения сейчас подключена папка сервера /srv/my clients", out.stdout)
        self.assertIn("sudo docker rm -f c0ffee", out.stdout)
        self.assertEqual(self.publish("").stdout, "", "объявленный в образе путь Compose новой версии отдаст сам")
        self.write("declared", "null")
        out = self.publish("")
        self.assertEqual(out.returncode, 0)
        self.assertIn("к /app/data приложения руками подключена папка сервера /srv/my clients", out.stdout)
        ours = [{"Type": "bind", "Source": f"{self.stand}/app/{name}", "Destination": path} for name, path in (("releases/r1", "/app"), ("shared/static.conf", "/etc/nginx/a.conf"))]
        self.write("mounts", json.dumps(ours, separators=(",", ":")))
        self.assertEqual(self.publish("").stdout, "")

    def test_new_place_of_the_folder(self):
        """Постоянную папку переставили: на прежнем месте приложение начнёт с пустого, и узнать об этом надо из публикации."""
        self.write("declared", '{"/app/data":{},"/config":{}}')
        self.folder(db="клиенты")
        out = self.publish("/config")
        self.assertEqual((out.returncode, self.files()), (0, {"db": "клиенты"}))
        self.assertIn("постоянная папка была подключена как /app/data, а теперь — как /config", out.stdout)
        self.assertNotIn("была подключена", self.publish("/data /app/data").stdout)
        self.write("volumes/v2/settings", "порт")
        mounts = json.loads(self.read("mounts")) + [{"Type": "volume", "Name": "v2", "Source": "/v/v2", "Destination": "/config"}]
        self.write("mounts", json.dumps(mounts, separators=(",", ":")))
        out = self.publish("/config")
        self.assertEqual((out.returncode, self.calls("stop"), self.files()), (1, [], {"db": "клиенты"}))
        self.assertIn("верните в настройках запуска /app/data", out.stdout)
        self.assertNotIn("другое очистите", out.stdout, "в папке — живые данные приложения")

    def test_uploads_do_not_cover_files(self):
        """Загрузки подключаются поверх /data/uploads, а приложение могло складывать туда файлы и раньше."""
        uploads = os.path.join(self.stand, "app/shared/uploads")
        os.makedirs(uploads)
        self.write("declared", "null")
        self.folder("/data", **{"uploads/photo.jpg": "фото"})
        on = {"UPLOADS_ENABLED": "1"}
        out = self.publish("/data", {}, **on)
        self.assertEqual((out.returncode, self.calls("stop")), (1, []))
        self.assertIn(f"sudo cp -r {self.data}/uploads/. {uploads}/ && sudo chown -R --reference={uploads} {uploads}", out.stdout)
        self.assertEqual(self.publish("/data", {}).returncode, 0, "загрузок не просили")
        self.write("app/shared/uploads/photo.jpg", "фото")
        self.assertEqual(self.publish("/data", {}, **on).returncode, 0, "человек их уже скопировал")
        shutil.rmtree(uploads)
        self.write("declared", '{"/data/uploads":{}}')
        self.volume("v1", "/data/uploads", **{"photo.jpg": "фото"})
        self.assertIn(f"sudo cp -r {self.stand}/volumes/v1/", self.publish("", {}, **on).stdout, "у образа там свой том")
        self.write("image/data/uploads/photo.jpg", "фото")
        out = self.publish("", {}, 'data_plan; echo "gone=${DATA_GONE[*]}"', **on)
        self.assertEqual((out.returncode, out.stdout), (0, "gone=\n"), "в томе только файлы образа, и место займут загрузки")
        self.volume("v2", "/data", **{"uploads/photo.jpg": "фото"})
        self.write("declared", '{"/data":{}}')
        self.assertIn(f"sudo cp -r {self.stand}/volumes/v2/uploads/.", self.publish("", {}, **on).stdout)

    def test_volume_from_another_disk(self):
        """Том с device Docker отключает вместе с контейнером: после остановки папка выглядела бы пустой."""
        self.volume("v1", db="клиенты")
        self.write("driver", "local device o type")
        out = self.publish()
        self.assertEqual((out.returncode, self.calls("stop")), (1, []))
        self.assertIn("том Docker v1 с другого диска или по сети", out.stdout)
        self.assertEqual(self.publish("").returncode, 0, "без постоянной папки том остаётся на месте")

    def test_volume_over_the_code(self):
        """VOLUME на папку с кодом: том с первым кодом достаётся и новым версиям."""
        self.write("declared", '{"/app":{},"/app/data":{}}')
        self.write("image/app/main.py", "print()")
        known = 'run_known; echo "$RUN_REPORT"'
        out = self.publish("", script=known).stdout
        self.assertIn("VOLUME /app в Dockerfile закрывает код приложения", out)
        self.assertEqual(json.loads(out.splitlines()[-1])["volumes"], ["/app/data"])
        self.write("declared", '{"/srv/code":{}}')
        self.write("workdir", "/srv/code/web\n")
        self.write("image/srv/code/web/main.py", "print()")
        out = self.publish("", script=known).stdout
        self.assertIn("VOLUME /srv/code в Dockerfile", out)
        self.assertNotIn("volumes", json.loads(out.splitlines()[-1]), "сделать её постоянной дашборд не предложит")
        self.assertIn("в папке /srv/code лежит код приложения", self.publish("/srv/code").stdout)
        os.remove(os.path.join(self.stand, "image/srv/code/web/main.py"))
        out = self.publish("", script=known).stdout
        self.assertNotIn("закрывает код", out, "WordPress кладёт код в том при первом запуске")
        self.assertEqual(json.loads(out.splitlines()[-1])["volumes"], ["/srv/code"])

    def test_loose_volume_next_to_the_folder(self):
        self.write("declared", '{"/app/data":{},"/config":{}}')
        self.assertIn("Постоянная папка у приложения одна, сейчас это /app/data", self.publish(script="run_known").stdout)
        out = self.publish("", script="run_known").stdout
        self.assertIn("Сделайте папку постоянной", out)
        self.assertNotIn("одна", out)

    def test_stuck_volume(self):
        """Том в /srv постоянной папкой не сделать: в логе публикации сказано, что делать, а том, который закрывает код, данными не назван."""
        known = 'run_known; echo "$RUN_REPORT"'
        self.write("declared", '{"/srv":{}}')
        out = self.publish("", script=known).stdout
        self.assertIn("данные из /srv в копии не попадают, и постоянной папкой это место не сделать", out)
        self.assertEqual(json.loads(out.splitlines()[-1])["stuck"], ["/srv"])

        self.write("declared", '{"/srv/code":{}}')
        self.write("workdir", "/srv/code/web\n")
        self.write("image/srv/code/web/main.py", "print()")
        out = self.publish("", script=known).stdout
        self.assertNotIn("постоянной папкой это место не сделать", out)
        self.assertNotIn("stuck", json.loads(out.splitlines()[-1]))

        self.write("app/compose.yml", "services:\n  app:\n    mem_limit: 512m\n")
        told = 'run_known >/dev/null; run_told 1; cat "$AIRLOK_RUN_FILE"'
        story = json.loads(self.publish("", script=told, AIRLOK_RUN_FILE=os.path.join(self.stand, "told")).stdout.splitlines()[-1])
        self.assertEqual((story.get("stuck"), story.get("volumes")), (None, None), "и после неудачной публикации")

    def test_told_before_the_first_success(self):
        """Удачной публикации ещё не было, а контейнер работает: после неудачи дашборду рассказывают о том, который остался."""
        self.write("declared", '{"/app/data":{}}')
        told = 'run_known; [[ -z ${NEW:-} ]] || { COMPOSE_NEW=1; echo "$NEW" >"$APP_DIR/compose.yml"; }; run_told 1; cat "$AIRLOK_RUN_FILE"'
        run = {"AIRLOK_RUN_FILE": os.path.join(self.stand, "told")}

        def story(**env):
            return json.loads(self.publish(script=told, **run, **env).stdout.splitlines()[-1])

        self.assertEqual(story()["data"], "/app/data", "контейнера ещё нет: рассказываем о неудачной")
        old = "services:\n  app:\n    mem_limit: 512m\n"
        self.write("app/compose.yml", old)
        self.assertEqual((story().get("data"), story()["volumes"]), (None, ["/app/data"]), "до смены версии не дошло")
        self.write("app/shared/compose.prev.yml", old)
        self.assertEqual(story(NEW=old.strip()).get("data"), None, "прежнюю вернули")
        self.assertEqual(story(NEW="services: {}")["data"], "/app/data", "остался контейнер новой")

    def test_container_is_gone(self):
        """Контейнер убрали руками или вместе с приложением: где данные, помнят compose.yml и app.mounts."""
        self.write("volumes/shop_data-1/db", "клиенты")
        self.write("app/shared/app.volumes", "shop_data-1\n")
        gone = 'data_plan; echo "gone=${DATA_GONE[*]}"'
        text = "services:\n  app:\n    volumes:\n      - shop_data-1:/app/data\n    mem_limit: 512m\nvolumes:\n  shop_data-1:\n    external: true\n    name: shop_data-1\n"
        mounts = json.dumps([{"Type": "volume", "Name": "shop_data-1", "Source": "/v", "Destination": "/app/data"}], separators=(",", ":"))
        for name, content in (("app/compose.yml", text), ("app/shared/app.mounts", mounts)):
            with self.subTest(name):
                self.write(name, content)
                self.assertIn("gone=shop_data-1 /app/data", self.publish("", script=gone).stdout)
                self.assertEqual(self.publish().returncode, 0)
                self.assertEqual(self.files(), {"db": "клиенты"})
                os.remove(os.path.join(self.stand, name))
                os.remove(self.data + ".from")
                shutil.rmtree(self.data)
                os.makedirs(self.data)
        self.write("app/shared/app.mounts", mounts)
        shutil.rmtree(os.path.join(self.stand, "volumes/shop_data-1"))
        out = self.publish("", script=gone)
        self.assertIn("тома Docker shop_data-1, где приложение хранило данные, на сервере больше нет", out.stdout)

    def test_volumes_are_remembered(self):
        """Имя безымянного тома знает только контейнер: уберут его руками — спросить будет не у кого."""
        self.volume("v1", db="клиенты")
        self.publish("", script=self.WRITE)
        self.assertEqual(self.publish("", script="data_known").returncode, 0)
        self.write("mounts", "")
        self.works()
        out = self.publish("", script='data_plan; echo "gone=${DATA_GONE[*]}"; has_volumes && echo есть')
        self.assertIn("gone=v1 /app/data", out.stdout)
        self.assertIn("есть", out.stdout)
        self.assertNotIn("контейнера приложения на сервере нет", out.stdout)
        self.folder(db="клиенты")
        self.publish(script="data_known")
        self.assertEqual(json.loads(self.read("app/shared/app.mounts")), [], "на место тома подключили папку")
        self.assertEqual(self.read("app/shared/app.volumes"), "v1\n", "удаление с данными уберёт и его")

    WRITE = 'WRITABLE_DIRS="" RUN_CMD="" APP_KIND=worker UPLOADS_ENABLED=0 DB_ENABLED=0 MEMORY_MB=512 DATA_GONE=(${DATA_GONE[@]+"${DATA_GONE[@]}"}); write_compose; '

    def mounted(self, name="app/compose.yml"):
        """Тома, которые назвал compose.yml: без контейнера Docker Compose других не подключит."""
        text = self.read(name)
        names = dict(re.findall(r"^  ([\w.-]+):\n    external: true\n    name: ([\w.-]+)$", text, re.M))
        return {path: names[key] for key, path in re.findall(r"^      - ([\w.-]+):(/[^:\n]+)$", text, re.M)}

    def test_volumes_are_named_in_compose(self):
        """После docker compose down перезапуск и служба возврата читают только compose.yml: без имени тома приложение начало бы с пустого."""
        self.publish("", script=self.WRITE)
        self.assertEqual(self.mounted(), {}, "первая публикация: имя тома ещё неизвестно")
        self.volume("v1", db="клиенты")
        self.assertEqual(self.publish("", script="data_known").stdout, "")
        self.assertEqual(self.mounted(), {"/app/data": "v1"})

    def test_volume_declared_with_a_slash(self):
        """VOLUME /app/data/: Compose ищет том по пути с чертой, у контейнера записан путь без неё, и новому достался бы пустой."""
        self.volume("v1", db="клиенты")
        self.write("declared", '{"/app/data/":{}}')
        self.works()
        self.assertEqual(self.publish("", script="data_plan; data_keep; " + self.WRITE).returncode, 0)
        self.assertEqual(self.mounted(), {"/app/data": "v1"})
        self.assertEqual(self.mounted("app/shared/compose.prev.yml"), {"/app/data": "v1"}, "прежней версии после возврата — тоже")

    def test_other_volume_took_the_place(self):
        self.write("app/shared/app.mounts", json.dumps([{"Type": "volume", "Name": "v1", "Destination": "/app/data"}]))
        self.write("volumes/v1/db", "клиенты")
        self.volume("v2")
        self.publish("", script=self.WRITE)
        out = self.publish("", script="data_known")
        self.assertIn("раньше /app/data приложения лежала в томе Docker v1", out.stdout)
        self.assertEqual(self.read("app/shared/app.volumes"), "v1\n")

    def test_container_of_the_undone_version(self):
        """Прежнюю версию не удалось создать, и остался контейнер новой: он подключён к папке, которую возврат уже освободил."""
        self.folder()
        self.write("volumes/v1/db", "клиенты")
        self.write("app/compose.yml", "services:\n  app:\n    volumes:\n      - kept-1:/app/data\n    mem_limit: 512m\nvolumes:\n  kept-1:\n    external: true\n    name: v1\n")
        self.works()
        out = self.publish()
        self.assertEqual((out.returncode, self.files()), (0, {"db": "клиенты"}), out.stdout)
        self.assertEqual(self.calls("stop"), ["stop c0ffee"], "этот контейнер мог ещё писать")

    def test_container_of_the_undone_version_with_two_paths(self):
        """Папка подключена и как /data из airlok.yml, поэтому compose.yml прежней версии её тоже называет, а файлы прежней — в томе."""
        self.folder("/data /app/data")
        self.write("mounts", json.dumps([{"Type": "bind", "Source": self.data, "Destination": path} for path in ("/data", "/app/data")], separators=(",", ":")))
        self.write("volumes/v1/db", "клиенты")
        self.write("app/compose.yml", f"services:\n  app:\n    volumes:\n      - {self.data}:/data\n      - kept-1:/app/data\n    mem_limit: 512m\nvolumes:\n  kept-1:\n    external: true\n    name: v1\n")
        self.works()
        out = self.publish("/data /app/data")
        self.assertEqual((out.returncode, self.files()), (0, {"db": "клиенты"}), out.stdout)

    def test_folder_left_by_the_old_agent(self):
        """Папку убрали из airlok.yml ещё при прежнем агенте, и по пути из VOLUME Compose отдавал её каждому новому контейнеру: это не отменённая версия."""
        self.write("declared", '{"/data":{},"/config":{}}')
        self.write("volumes/v2/settings", "порт")
        self.write("app/shared/data/db", "клиенты")
        mounts = [{"Type": "bind", "Source": self.data, "Destination": "/data"}, {"Type": "volume", "Name": "v2", "Source": "/v", "Destination": "/config"}]
        self.write("mounts", json.dumps(mounts, separators=(",", ":")))
        self.write("app/compose.yml", "services:\n  app:\n    mem_limit: 512m\n")
        self.works()
        out = self.publish("", {})
        self.assertEqual(out.returncode, 0)
        self.assertNotIn("контейнера приложения на сервере нет", out.stdout)
        out = self.publish("/config")
        self.assertEqual((out.returncode, self.files()), (1, {"db": "клиенты"}))
        self.assertIn("верните в настройках запуска /data", out.stdout, "в томе свои файлы, и молча терять их нельзя")

    def test_removed_and_created_again(self):
        """В дашборде приложение новое, и папку задать забыли, а на сервере его данные."""
        ask = "folder_forgotten; echo дальше"
        self.write("app/shared/data/db", "клиенты")
        self.write("runset/settings", "")
        get = 'python3() { if [[ $2 == get ]]; then echo \'{"data":"/app/data","port":3001}\'; else command python3 "$@"; fi; }; '
        out = self.publish("", script=get + ask)
        self.assertEqual(out.returncode, 1)
        self.assertIn("Раньше они были подключены как /app/data", out.stdout)
        self.assertIn(f"{self.data}", out.stdout)
        self.assertIn("дальше", self.publish("", script=get.replace('"data":"/app/data",', "") + ask).stdout, "папки не было и раньше")
        out = self.publish("/data", {}, get + ask)
        self.assertIn("Раньше они были подключены как /app/data, а сейчас постоянная папка — /data", out.stdout)
        self.assertIn("дальше", self.publish("/data /app/data", script=get + ask).stdout)
        self.works()
        self.assertIn("дальше", self.publish("", script=get + ask).stdout, "работающему приложению папку выключают нарочно")

    def test_nothing_to_copy(self):
        for said, want in (("", "note: копии данных перед публикацией нет"), ("дамп готов", "ok: копия данных перед публикацией")):
            self.write("bin/app-backup.sh", f"#!/bin/bash\nprintf '%s' '{said}'\n")
            os.chmod(os.path.join(self.stand, "bin/app-backup.sh"), 0o755)
            self.assertIn(want, self.publish("", script="RECIPES_DIR=$STAND/bin; copy_before").stdout)

    def test_new_version_without_the_volume(self):
        """Из Dockerfile убрали VOLUME: Compose том не перенесёт, и прежняя версия после возврата осталась бы без него."""
        self.volume("v1", db="клиенты")
        for stack, declared in (("docker", "null"), ("static", '{"/app/data":{}}')):
            with self.subTest(stack):
                self.write("app/shared/compose.prev.yml", "name: shop\nservices:\n  app:\n    image: airlok-shop:old\n    mem_limit: 512m\n")
                self.write("declared", declared)
                out = self.publish("", script="data_plan; data_keep", stack=stack)
                self.assertEqual(out.returncode, 0, out.stdout)
                self.assertIn("том Docker — v1", out.stdout)
                self.assertIn("name: v1", self.read("app/shared/compose.prev.yml"))
        self.write("declared", "null")
        self.write("app/shared/compose.prev.yml", "services: {}\n")
        out = self.publish("", script="data_plan; data_keep")
        self.assertEqual(out.returncode, 0, "compose.yml правили руками — это не повод не публиковать")
        self.assertIn("том v1 придётся подключить руками", out.stdout)
        self.write("image/app/data/db", "клиенты")
        self.assertNotIn("том Docker — v1", self.publish("", script="data_plan").stdout, "в томе только файлы образа")

    def test_scheduled_jobs_do_not_write_during_the_copy(self):
        self.volume("v1", db="клиенты")
        self.write("job", "")
        self.assertEqual(self.publish().returncode, 0)
        calls = [line for line in self.read("calls").splitlines() if line.startswith(("cron", "stop"))]
        self.assertEqual(calls, ["cron shop", "stop beef", "stop c0ffee"])

    def test_image_knows_its_own_subfolder(self):
        self.write("image.env", "PATH=/bin\nDATA_DIR=/app/data/db\n")
        self.publish()
        self.assertEqual(self.read("app/shared/app.env.new"), "PORT=8080\n")

    def test_image_keeps_data_in_its_other_volume(self):
        self.write("declared", '{"/data":{},"/config":{}}')
        for named, left in (("/data", "PORT=8080\n"), ("/config", "PORT=8080\nDATA_DIR=/config\n"), ("/srv/none", "PORT=8080\nDATA_DIR=/config\n")):
            with self.subTest(named):
                self.write("image.env", f"DATA_DIR={named}\n")
                self.write("app/shared/app.env.new", "PORT=8080\nDATA_DIR=/config\n")
                self.publish("/config")
                self.assertEqual(self.read("app/shared/app.env.new"), left)

    def test_code_is_refused(self):
        self.write("declared", "null")
        self.write("image/app/lib/main.py", "print()")
        out = self.publish("/app/lib")
        self.assertEqual(out.returncode, 1)
        self.assertIn("в папке /app/lib лежит код приложения (main.py)", out.stdout)
        self.folder("/app/data", db="клиенты")
        self.assertIn("лежит код приложения (main.py)", self.publish("/app/lib").stdout, "и когда в папке уже есть файлы")
        self.assertEqual(self.files(), {"db": "клиенты"})

    def test_failed_copy(self):
        self.volume("v1", db="клиенты")
        out = self.publish(ROOM="1")
        self.assertIn("не хватает места на диске", out.stdout)
        self.assertEqual(self.calls("stop"), [], "места нет — приложение не трогаем")
        self.write("app/shared/data.undone/2026-12-26_04-00-00/db", "прошлая неудачная публикация")
        self.assertIn("data.undone", self.publish(ROOM="1").stdout, "место занимает и она")

    def test_app_we_stopped_is_started_again(self):
        """Ни одна версия ещё не заработала, поэтому возвращать нечего, но приложение остановили мы."""
        self.volume("v1", db="клиенты")
        self.write("app/shared/app.prev.env", "PORT=8080\n")
        back = 'has_parts() { return 1; }; publish_undone() { echo журнал закрыт; }; publish_retry() { echo ещё раз; }; put_back $STAND/log 2>&1; echo "${DIE_MSG:-}"'
        moved = 'data_plan; data_keep; data_switch $STAND/log; echo новое >"$APP_DIR/compose.yml"; echo PORT=1 >"$APP_DIR/shared/app.env"; '
        out = self.publish(script=moved + back)
        self.assertEqual(self.calls("start"), ["start c0ffee"])
        self.assertIn("журнал закрыт", out.stdout)
        self.assertEqual((self.read("app/compose.yml"), self.read("app/shared/app.env")), (self.read("app/shared/compose.prev.yml"), "PORT=8080\n"))
        self.assertEqual(self.files(), {}, "приложение снова пишет в том")
        self.write("broken", "")
        out = self.publish(script=moved + back)
        self.assertIn("сервер будет пробовать запустить его раз в минуту", out.stdout)
        self.assertNotIn("журнал закрыт", out.stdout)
        self.assertNotIn("ещё раз", out.stdout, "другой шаг в журнале поднял бы новую версию на недоделанной папке")
        self.assertIn("container=c0ffee", self.read("unfinished/shop"))
        self.assertEqual(self.read("volumes/v1/db"), "клиенты")
        os.remove(os.path.join(self.stand, "broken"))
        out = self.publish(script=moved + back)
        self.assertEqual((self.calls("start"), self.calls("rm"), self.calls("compose")), ([], [], ["compose up -d --force-recreate --no-deps app"]),
                         "со второй попытки Docker запустил бы его без сети, а с удалённым пропали бы безымянные тома")
        self.assertIn("журнал закрыт", out.stdout)
        self.write("refused", "")
        out = self.publish(script=moved + 'touch "$STAND/down"; ' + back)
        self.assertEqual(self.calls("start"), [], "Docker молчит — это не «контейнера нет»")
        self.assertNotIn("журнал закрыт", out.stdout)
        os.remove(os.path.join(self.stand, "down"))
        # Docker Compose уже удалил прежний контейнер.
        moved += 'data_used; touch "$STAND/replaced"; echo "      - $APP_DIR/shared/data:/app/data" >"$APP_DIR/compose.yml"; '
        self.publish(script=moved + 'echo new >"$STAND/new"; ' + back)
        self.assertEqual((self.calls("start"), self.files()), ([], {"db": "клиенты"}), "новый контейнер работает, и главная — папка")
        shutil.rmtree(self.data)
        os.makedirs(self.data)
        for name in ("replaced", "new"):
            os.remove(os.path.join(self.stand, name))
        out = self.publish(script=moved + back)
        self.assertEqual(self.calls("compose"), ["compose up -d --force-recreate --no-deps app"], "новый не запустился — поднимаем с прежними настройками")
        self.assertIn("name: v1", self.read("app/compose.yml"))
        self.assertIn("журнал закрыт", out.stdout)
        out = self.publish(script=moved + ': >"$STAND/new"; ' + back)
        self.assertEqual((self.calls("rm"), self.calls("compose")), ([], ["compose up -d --force-recreate --no-deps app"]), "остановленный новый держит безымянные тома прежнего")
        self.assertIn("журнал закрыт", out.stdout)

    def test_silent_docker(self):
        self.volume("v1", db="клиенты")
        self.write("down", "")
        out = self.publish()
        self.assertEqual(out.returncode, 1)
        self.assertIn("Docker не ответил", out.stdout)
        self.assertEqual(self.files(), {})

    def test_stuck_app(self):
        self.volume("v1", db="клиенты")
        self.write("stuck", "")
        self.assertIn("приложение не остановилось", self.publish().stdout)
        self.assertEqual(self.files(), {})

    def test_variables_change_with_the_version(self):
        """Порт и постоянную папку человек меняет. Прежняя версия с чужими не заработала бы, поэтому до смены версии app.env прежний."""
        self.write("app/shared/app.env", "PORT=8080\n")
        script = 'CONTAINER_PORT=3001 DB_ENABLED=0 UPLOADS_ENABLED=0 DOCKER_DEFAULTS=""; app_env'
        self.assertEqual(self.publish("/data /app/store", script=script).returncode, 0)
        self.assertEqual(self.read("app/shared/app.env"), "PORT=8080\n")
        self.assertRegex(self.read("app/shared/app.env.new"), r"(?m)^PORT=3001$[^$]*^DATA_DIR=/app/store$")
        self.write("app/shared/app.prev.env", "PORT=8080\n")
        self.write("app/shared/app.env", "PORT=3001\n")
        self.works()
        self.write("unfinished/shop", "phase=publish\nprev=/srv/old\n")
        self.publish(script="has_parts() { return 1; }; publish_back $STAND/log")
        self.assertEqual(self.read("app/shared/app.env"), "PORT=8080\n")

    def test_temporary_folders_do_not_cover_the_data(self):
        script = 'for dir in /app/data /app/data/tmp /app/database /app; do over_data $dir && echo $dir; done; true'
        self.assertEqual(self.publish(script=script).stdout.split(), ["/app/data", "/app/data/tmp"])
        script = 'DATA_GONE=("v1 /var/log" "v2 /var/cache/shop"); for dir in /var/log /var/log/nginx /var/cache /var/cache/shop; do over_data $dir && echo $dir; done; true'
        self.assertEqual(self.publish("", script=script).stdout.split(), ["/var/log", "/var/cache/shop"], "внутри тома временная папка нужна: сам том программе закрыт")
        self.assertEqual(self.publish("", script="over_data /var/log || echo нужна").stdout, "нужна\n")


if __name__ == "__main__":
    unittest.main()
