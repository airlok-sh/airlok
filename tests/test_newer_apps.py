"""Сервер вернули с более новой версии агента: её приложения здешние рецепты не ломают и говорят о них правду.

python3 -m unittest discover tests
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

RECIPES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes")
ANONYMOUS = "f" * 64
DOCKER = r'''#!/bin/bash
echo "docker $*" >>"$CALLS"
case "$1 $2" in
"volume inspect")
	line=$(grep -E "^${!#} " "$VOLUMES") || exit 1
	[[ $3 != -f ]] || echo "${line#* }" ;;
"volume rm") [[ $3 != "${HELD:-}" ]] && sed -i "/^$3 /d" "$VOLUMES" ;;
"image inspect") [[ -n ${IMAGE_VOLUMES:-} ]] && echo "$IMAGE_VOLUMES" ;;
"ps -a") [[ -z ${FOREIGN:-} ]] || printf 'dead\tshop-db\t/home/u/shop\n' ;;
compose*) [[ $* != *" ps -aq app" ]] || echo "${APP_ID-c0ffee}" ;;
esac
'''
OLD_COMPOSE = """services:
  app:
    image: airlok-shop:abc
    env_file:
      - path: shared/app.env
      - path: shared/user.env
        required: false
    volumes:
      - ROOT/srv/apps/shop/shared/data:/data
      - ROOT/srv/apps/shop/shared/uploads:/data/uploads
    ports: ["127.0.0.1:3100:3000"]
  db:
    image: postgres:16-alpine
    volumes: ["pgdata:/var/lib/postgresql/data"]
volumes:
  pgdata:
"""
OLD_ENV = """NODE_ENV=production
NEXT_TELEMETRY_DISABLED=1
HOME=/tmp
PORT=8080
HOST=0.0.0.0
HOSTNAME=0.0.0.0
DATABASE_URL=postgres://app:0a1b@db:5432/app
UPLOAD_DIR=/data/uploads
UPLOAD_MAX_BYTES=1048576
DATA_DIR=/data
"""


def server_shell():
    """bash 4+ и GNU rm, как на сервере: рецепты на них и рассчитаны."""
    return subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4)) && rm --one-file-system -f /nonexistent"], capture_output=True).returncode == 0


@unittest.skipUnless(server_shell() and shutil.which("flock"), "нужны bash 4+, GNU coreutils и flock, как на сервере")
class NewerCase(unittest.TestCase):
    """Настоящие рецепты в копии сервера: все их пути ведут во временную папку."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.recipes = self.path("recipes")
        shutil.copytree(RECIPES, self.recipes)
        for name in os.listdir(self.recipes):
            if name.endswith(".sh"):
                text = re.sub(r"(?<![\w.])/(srv/apps|run/|var/lib/airlok|var/log/|etc/|usr/local/sbin/airlok-backup)", self.root + r"/\1", self.read("recipes", name))
                self.write(text, "recipes", name)
        self.write(self.read("recipes", "lib.sh") + "\nneed_root() { :; }\n", "recipes", "lib.sh")
        self.app = self.path("srv", "apps", "shop")
        for folder in ("bin", "run", "src", "etc/nginx/sites-enabled", "etc/systemd/system", "var/lib/airlok/health", "srv/apps/shop/shared/data"):
            os.makedirs(self.path(folder), exist_ok=True)
        self.write("FROM scratch\nEXPOSE 3000\n", "src", "Dockerfile")
        self.write("", "volumes")
        self.write("", "calls")
        self.fake("docker", DOCKER)
        for name in ("systemctl", "nginx", "userdel"):
            self.fake(name, "#!/bin/sh\nexit 0\n")
        self.fake("id", "#!/bin/sh\nexit 1\n")
        self.fake("systemd-escape", "#!/bin/sh\necho none.mount\n")
        self.fake("findmnt", "#!/bin/sh\nexit 1\n")

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def read(self, *parts):
        with open(self.path(*parts), encoding="utf-8") as f:
            return f.read()

    def write(self, text, *parts):
        path = self.path(*parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def fake(self, name, text):
        self.write(text, "bin", name)
        os.chmod(self.path("bin", name), 0o755)

    def shared(self, name, text):
        self.write(text if isinstance(text, str) else json.dumps(text), "srv/apps/shop/shared", name)

    def released(self, compose=OLD_COMPOSE):
        self.write(compose.replace("ROOT", self.root), "srv/apps/shop/compose.yml")
        os.makedirs(self.path("srv/apps/shop/releases/abc"), exist_ok=True)
        os.symlink("releases/abc", self.path("srv/apps/shop/current"))

    def parts(self, *volumes):
        """Приложение, запущенное из compose.yml целиком."""
        self.released(json.dumps({"services": {"web": {"image": "caddy:2"}, "db": {"image": "postgres:16"}}}, indent=2))
        self.shared("parts.json", {"services": {}, "volumes": list(volumes)})

    def run_recipe(self, name, *args, **env):
        return subprocess.run(["bash", self.path("recipes", name), *args], capture_output=True, text=True, env=self.env(**env))

    def env(self, **env):
        return {**os.environ, "PATH": self.path("bin") + os.pathsep + os.environ["PATH"], "CALLS": self.path("calls"), "VOLUMES": self.path("volumes"), **env}

    def called(self):
        return self.read("calls").splitlines()

    def snapshot(self):
        return {os.path.join(folder, n): os.readlink(p) if os.path.islink(p := os.path.join(folder, n)) else open(p, "rb").read()
                for folder, dirs, names in os.walk(self.path("srv")) for n in (*names, *(d for d in dirs if os.path.islink(os.path.join(folder, d))))}


class ComposeAppTest(NewerCase):
    def test_nothing_is_changed(self):
        self.parts("pgdata")
        before = self.snapshot()
        panel = self.path("panel.env")
        self.write("TOKEN=new\n", "panel.env")
        for name, *args in (("app-deploy.sh", self.path("src")), ("app-restart.sh", "shop"),
                            *(("app-data.sh", op, "shop") for op in ("export", "import", "resume", "backup", "restore"))):
            with self.subTest(name, args=args):
                out = self.run_recipe(name, *args, AIRLOK_APP_NAME="shop", AIRLOK_PANEL_ENV=panel)
                self.assertEqual(out.returncode, 1)
                self.assertIn("shop запущено из compose.yml целиком", out.stderr)
                self.assertIn(f"{self.app}/compose.yml restart СЛУЖБА", out.stderr)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.called(), [])

    def test_removed_app_is_not_published_without_its_data(self):
        self.shared("parts.json", {"services": {}, "volumes": ["pgdata"]})
        out = self.run_recipe("app-deploy.sh", self.path("src"), AIRLOK_APP_NAME="shop")
        self.assertEqual(out.returncode, 1)
        self.assertIn("данные приложения shop остались в томах Docker", out.stderr)
        self.assertNotIn("restart", out.stderr)

    def test_nightly_copy_says_there_is_none(self):
        self.parts("pgdata")
        self.write("dump", "srv/apps/shop/shared/data/file")
        out = self.backup()
        self.assertEqual(out.returncode, 1)
        self.assertIn("копии shop нет", out.stderr)
        self.assertFalse(os.path.exists(self.path("srv/apps/shop/shared/backups")))

    def backup(self):
        script = f'source "{self.recipes}/lib.sh"; BACKUP_COMMAND={self.root}/backup; backup_command'
        subprocess.run(["bash", "-c", script], check=True, env=self.env())
        return subprocess.run([self.path("backup"), "shop"], capture_output=True, text=True, env=self.env())

    def test_folder_outside_data_is_copied(self):
        self.released(OLD_COMPOSE.replace("shared/data:/data", "shared/data:/app/data").replace("  db:\n", "  other:\n"))
        self.write("строка", "srv/apps/shop/shared/data/base.sqlite")
        os.makedirs(self.path("srv/apps/shop/shared/backups"))
        out = self.backup()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual([n.split(".", 1)[1] for n in os.listdir(self.path("srv/apps/shop/shared/backups"))], ["data.tar.gz"])
        funcs = re.search(r"^has_data\(\) .*$", self.read("recipes", "app-data.sh"), re.M).group(0)
        self.assertEqual(subprocess.run(["bash", "-c", f"{funcs}\nAPP_DIR={self.app}; has_data"]).returncode, 0, "переезд тоже берёт эту папку")

    def check_site(self, code):
        """Две проверки подряд: о сбое сообщает вторая."""
        text = self.read("recipes", "healthcheck.sh")
        funcs = "\n".join(re.search(r"^%s\(\) \{\n.*?\n\}\n" % name, text, re.M | re.S).group(0) for name in ("diagnose", "worker_code", "check_app"))
        script = (f'source "{self.recipes}/lib.sh"; {funcs}set +e; STATE_DIR={self.root}/var/lib/airlok/health FAILS_BEFORE_ALERT=2; '
                  f'curl() {{ echo {code}; }}; notify() {{ echo "notify $*"; }}; report_health() {{ echo "report $*"; }}; check_app shop; check_app shop')
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=self.env(APP_ID=""))
        self.assertEqual(out.stderr, "")
        return out.stdout

    def test_app_without_site_raises_no_alarm(self):
        self.parts()
        self.assertEqual(self.check_site("000"), "")
        self.assertEqual(self.called(), [])

    def test_broken_site_is_reported_without_guesses(self):
        self.parts()
        self.write("server {\n    server_name shop.example.ru;\n}\n", "etc/nginx/sites-enabled/airlok-shop.conf")
        self.assertIn("report shop shop.example.ru up 200", self.check_site("200"))
        out = self.check_site("502")
        self.assertIn("не работает", out)
        self.assertIn(f"{self.app}/compose.yml ps -a", out)
        self.assertNotIn("контейнер приложения", out)


class RemoveTest(NewerCase):
    def setUp(self):
        super().setUp()
        self.write("", "recipes", "cron.py")

    def volumes(self, **labels):
        self.write("".join(f"{name} {label}\n" for name, label in labels.items()), "volumes")

    def left(self):
        return [line.split()[0] for line in self.read("volumes").splitlines()]

    def test_services_go_and_volumes_are_named(self):
        self.parts("pgdata", "media")
        self.volumes(shop_pgdata="shop", shop_media="shop", other="other")
        self.write("phase=start\n", "var/lib/airlok/unfinished/shop")
        out = self.run_recipe("app-remove.sh", "shop")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue([c for c in self.called() if c.startswith("docker compose") and c.endswith(" down")])
        self.assertIn("копии данных перед удалением нет", out.stdout)
        self.assertIn("shop_media", out.stdout.splitlines()[-1])
        self.assertIn("shop_pgdata", out.stdout.splitlines()[-1])
        self.assertEqual(self.left(), ["shop_pgdata", "shop_media", "other"])
        self.assertFalse(os.path.exists(self.path("var/lib/airlok/unfinished/shop")))

    def test_with_data_removes_every_volume(self):
        self.parts("pgdata", "media")
        self.shared("volumes.new", "shop_cache\n")
        self.volumes(shop_pgdata="shop", shop_media="shop", shop_cache="shop", shop_own="shop")
        out = self.run_recipe("app-remove.sh", "shop", "--with-data")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.left(), ["shop_own"], "том, который завёл сам человек под тем же именем проекта, остаётся")
        self.assertFalse(os.path.exists(self.app))

    def test_volumes_of_plain_app(self):
        self.released(OLD_COMPOSE + "  kept-1:\n    external: true\n    name: %s\n  kept-2:\n    external: true\n    name: site\n" % ANONYMOUS)
        self.shared("app.mounts", [{"Type": "volume", "Name": "shop_old", "Destination": "/old"}])
        self.shared("app.volumes", "busy\n")
        self.volumes(**{ANONYMOUS: "", "site": "", "shop_old": "shop", "busy": "shop"})
        out = self.run_recipe("app-remove.sh", "shop", "--with-data", HELD="busy")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.left(), ["site", "busy"])
        self.assertIn("том Docker site был подключён к приложению, но завёл его не Airlok", out.stdout)
        self.assertIn("sudo docker volume rm busy", out.stdout)

    def test_foreign_project_keeps_its_volumes(self):
        self.parts("pgdata")
        self.volumes(shop_pgdata="shop")
        out = self.run_recipe("app-remove.sh", "shop", "--with-data", FOREIGN="1")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.left(), ["shop_pgdata"])
        self.assertIn("данные в Docker (shop_pgdata) оставлены", out.stdout)

    def test_half_replaced_data_is_not_left_behind(self):
        self.parts("pgdata")
        self.write("kind=volumes\nphase=replacing\n", "var/lib/airlok/unfinished/shop")
        before = self.snapshot()
        out = self.run_recipe("app-remove.sh", "shop")
        self.assertEqual(out.returncode, 1)
        self.assertIn("прервалось посреди замены", out.stderr)
        self.assertEqual((self.snapshot(), self.called()), (before, []))
        self.assertEqual(self.run_recipe("app-remove.sh", "shop", "--with-data").returncode, 0)


class LaunchTest(NewerCase):
    """Настройки запуска и тома, которых прежняя публикация не знает: отказ до сборки и до app.env."""

    def setUp(self):
        super().setUp()
        text = self.read("recipes", "app-deploy.sh")
        self.assertEqual(text.count("\tensure_launch_known\n"), 1)
        self.write(text.replace("\tensure_launch_known\n", "\tensure_launch_known\n\techo дальше\n\texit 0\n"), "recipes", "app-deploy.sh")
        self.shared("app.env", OLD_ENV)

    def publish(self, **env):
        before = self.snapshot()
        out = self.run_recipe("app-deploy.sh", self.path("src"), AIRLOK_APP_NAME="shop", **env)
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn("Traceback", out.stderr)
        if out.returncode == 0:
            self.assertEqual(out.stdout, "дальше\n")
            return ""
        self.assertIn("приложение shop настраивали на более новой версии агента", out.stderr)
        return out.stderr

    def test_own_apps_are_published(self):
        self.assertEqual(self.publish(), "", "первая публикация")
        self.released()
        self.assertEqual(self.publish(), "")

    def test_settings(self):
        self.released()
        plain = "version: 1\napp:\n  name: shop\n"
        folder = plain + "capabilities:\n  data:\n    enabled: true\n"
        for settings, manifest, lost in (
                ({}, plain, ""),
                ({"data": "/app/data"}, "", "постоянная папка /app/data"),
                ({"data": "/data"}, "", "постоянная папка /data"),
                ({"data": "/data"}, folder, ""),
                ({"port": 9000}, "", "порт 9000"),
                ({"port": 3000}, plain + "run:\n  port: 3000\n", "")):
            with self.subTest(settings, manifest=manifest):
                self.shared("settings.json", settings)
                self.write(manifest or plain, "src", "airlok.yml")
                said = self.publish()
                self.assertEqual(lost in said if lost else said, bool(lost) or "")
                self.assertEqual("Перезапустить его можно и сейчас" in said, bool(lost))

    def test_broken_settings_are_not_ignored(self):
        self.released()
        self.shared("settings.json", "{")
        out = self.run_recipe("app-deploy.sh", self.path("src"), AIRLOK_APP_NAME="shop")
        self.assertEqual(out.returncode, 1)
        self.assertIn("настройки запуска не прочитать", out.stderr)

    def test_folder_of_running_version(self):
        self.released(OLD_COMPOSE.replace("shared/data:/data\n", "shared/data:/data\n      - ROOT/srv/apps/shop/shared/data:/app/store\n"))
        self.assertIn("постоянная папка /app/store", self.publish())

    def test_volumes(self):
        mount = "    volumes:\n      - kept-1:/store\n"
        compose = OLD_COMPOSE.replace("    volumes:\n", mount, 1) + "  kept-1:\n    external: true\n    name: %s\n" % ANONYMOUS
        self.released(compose)
        self.assertEqual(self.publish(IMAGE_VOLUMES='{"/store":{}}'), "", "такой том новый контейнер получит от прежнего")
        for env in ({"IMAGE_VOLUMES": "null"}, {}, {"IMAGE_VOLUMES": '{"/store":{}}', "APP_ID": ""}):
            with self.subTest(env):
                self.assertIn("том Docker с файлами из /store", self.publish(**env))

    def test_volumes_of_removed_app(self):
        self.shared("app.mounts", [])
        self.assertEqual(self.publish(), "")
        self.shared("app.mounts", [{"Type": "volume", "Name": ANONYMOUS, "Destination": "/store"}])
        said = self.publish()
        self.assertIn("том Docker с файлами из /store", said)
        self.assertNotIn("Перезапустить", said)

    def test_database_names_from_project(self):
        self.released()
        for env in (OLD_ENV + "POSTGRES_HOST=db\n", OLD_ENV.replace("@db:", "@postgres:"), OLD_ENV.replace("postgres://", "postgresql+asyncpg://")):
            self.shared("app.env", env)
            self.assertIn("адрес базы под именами из compose.yml", self.publish())
        self.shared("app.env", OLD_ENV)
        self.write(self.read("srv/apps/shop/compose.yml").replace("volumes: [", 'networks: {default: {aliases: ["postgres"]}}\n    volumes: ['), "srv/apps/shop/compose.yml")
        self.assertIn("адрес базы под именами из compose.yml", self.publish())


if __name__ == "__main__":
    unittest.main()
