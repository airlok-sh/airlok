"""Разбор чужого compose.yml: что запускаем, где сайт и данные, и отказ за всё, что выводит программу за пределы её контейнера."""
import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest

import yaml

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
sys.path.insert(0, RECIPES)

import composefile  # noqa: E402

WEB = "FROM node:22\nCOPY . .\nCMD node server.js\n"
APP = {"name": "shop", "release": "/srv/shop/release", "build": "r1.5", "uid": 990, "gid": 990, "port": 3100, "site_port": 8080, "memory_mb": 512,
       "slice": "airlokapps-shop.slice", "writable": {}}


class Project(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.join(tmp.name, "project")
        os.mkdir(self.root)

    def write(self, name, text=""):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def plan(self, document, values=None, site="", **options):
        self.write("compose.yml", document if isinstance(document, str) else json.dumps(document))
        return composefile.read(self.root, values, site, **options)

    def service(self, fields, values=None, **top):
        """Служба app из готового образа с этими полями."""
        return self.plan({"services": {"app": {"image": "nginx", **fields}}, **top}, values)["services"]["app"]

    def reasons(self, document, values=None):
        with self.assertRaises(composefile.ComposeError) as e:
            self.plan(document, values)
        return e.exception.reasons

    def refused(self, fields, phrase, **top):
        reasons = self.reasons({"services": {"app": {"image": "nginx", **fields}}, **top})
        self.assertIn(phrase, "\n".join(reasons))

    def render(self, plan, **app):
        images = {name: f"airlok-shop-{name}:1" if s["build"] else s["image"] for name, s in plan["services"].items()}
        files = {f"{kind}/{name}": f"/srv/shop/files/{kind}/{name}" for kind in ("secrets", "configs") for name in plan[kind]}
        text = composefile.render(plan, {**APP, "release": self.root, "images": images, "files": files, **app})
        # Docker читает наш файл как YAML, а не как JSON: оба должны увидеть одно и то же.
        self.assertEqual(yaml.safe_load(text), json.loads(text))
        return json.loads(text)


class Dangerous(Project):
    """Каждое поле, через которое контейнер получает сервер или соседей."""

    FIELDS = [
        ({"privileged": True}, "полный доступ к серверу"),
        ({"privileged": "yes"}, "полный доступ к серверу"),
        ({"privileged": "${NO:-true}"}, "полный доступ к серверу"),
        ({"devices": ["/dev/sda:/dev/sda"]}, "устройствам сервера (devices)"),
        ({"device_cgroup_rules": ["b 8:* rwm"]}, "устройствам сервера (device_cgroup_rules)"),
        ({"gpus": "all"}, "видеокарте сервера (gpus)"),
        ({"deploy": {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}}}, "видеокарте сервера (deploy.resources)"),
        ({"volumes_from": ["container:other"]}, "папки другого контейнера"),
        ({"cgroup_parent": "/system.slice"}, "cgroup_parent"),
        ({"use_api_socket": True}, "управление Docker сервера"),
        ({"provider": {"type": "sh"}}, "запуск программы на самом сервере"),
        ({"credential_spec": {"file": "x.json"}}, "учётные данные сервера"),
        ({"runtime": "runc-host"}, "другую среду запуска"),
        ({"network_mode": "host"}, "network_mode: host"),
        ({"network_mode": "container:other"}, "network_mode: container:other"),
        ({"network_mode": "service:app"}, "network_mode: service:app"),
        ({"pid": "host"}, "pid: host"),
        ({"pid": "container:other"}, "pid: container:other"),
        ({"ipc": "host"}, "ipc: host"),
        ({"uts": "host"}, "uts: host"),
        ({"cgroup": "host"}, "cgroup: host"),
        ({"userns_mode": "host"}, "userns_mode: host"),
        ({"cap_add": ["SYS_ADMIN"]}, "особые права на сервере (SYS_ADMIN)"),
        ({"cap_add": ["cap_net_admin"]}, "особые права на сервере (NET_ADMIN)"),
        ({"cap_add": ["ALL"]}, "особые права на сервере (ALL)"),
        ({"security_opt": ["seccomp:unconfined"]}, "seccomp:unconfined"),
        ({"security_opt": ["apparmor=unconfined"]}, "apparmor=unconfined"),
        ({"security_opt": ["no-new-privileges:false"]}, "no-new-privileges:false"),
        ({"security_opt": ["systempaths=unconfined"]}, "systempaths=unconfined"),
        ({"extends": {"file": "../other/compose.yml", "service": "app"}}, "extends"),
        ({"volumes": ["/var/run/docker.sock:/var/run/docker.sock:ro"]}, "доступ к Docker сервера"),
        ({"volumes": [{"type": "bind", "source": "/run/containerd/containerd.sock", "target": "/x"}]}, "доступ к Docker сервера"),
        ({"volumes": ["${SOCK:-/var/run/docker.sock}:/s"]}, "доступ к Docker сервера"),
        ({"volumes": ["/:/host"]}, "папку сервера /"),
        ({"volumes": ["/etc:/host:ro"]}, "папку сервера /etc"),
        ({"volumes": ["/mnt/../etc:/host"]}, "папку сервера /mnt/../etc"),
        ({"volumes": ["//mnt/data:/host"]}, "папку сервера //mnt/data"),
        ({"volumes": ["./../../etc:/host"]}, "папку вне проекта"),
        ({"volumes": ["..:/host"]}, "папку вне проекта"),
        ({"volumes": ["${NO:-/etc}:/host"]}, "папку сервера /etc"),
        ({"volumes": [{"type": "bind", "source": "/etc", "target": "/host"}]}, "папку сервера /etc"),
        ({"volumes": [{"type": "npipe", "source": "x", "target": "/x"}]}, "вида «npipe»"),
        ({"volumes": [{"type": "image", "source": "airlok-other:1", "target": "/x"}]}, "вида «image»"),
        ({"volumes": [{"type": "tmpfs", "target": "/x:exec,size=9g"}]}, "без двоеточий"),
        ({"volumes": ["data:relative"]}, "полный путь внутри контейнера"),
        ({"volumes": ["other_app_pgdata:/data"]}, "не описан в разделе volumes"),
        ({"tmpfs": ["relative"]}, "полный путь внутри контейнера"),
        ({"env_file": "/etc/airlok/agent.env"}, "вне проекта"),
        ({"env_file": [{"path": "../secret.env"}]}, "вне проекта"),
        ({"image": "airlok-neighbour:12"}, "недопустим"),
        ({"image": "docker.io/library/airlok-neighbour:12"}, "недопустим"),
        ({"image": "index.docker.io/library/airlok-neighbour"}, "недопустим"),
        ({"image": "3f"}, "недопустим"),
        ({"image": "localhost:5000/owner/private:latest"}, "в реестре этого сервера"),
        ({"image": "127.0.0.1:5000/x"}, "в реестре этого сервера"),
        ({"image": "registry:5000/x"}, "в реестре этого сервера"),
        ({"image": "192.168.1.5:5000/x"}, "в реестре этого сервера"),
        ({"image": "hub.internal/x"}, "в реестре этого сервера"),
        ({"image": "sha256:3fa9"}, "недопустим"),
        ({"image": "--privileged"}, "недопустим"),
        ({"image": "nginx\n"}, "недопустим"),
        ({"user": "0 --privileged"}, "пользователь"),
        ({"volumes": [{"type": "volume", "source": "data", "target": "/x", "volume": {"subpath": "one"}}]}, "subpath"),
        ({"volumes": ["./a\x85b:/x"]}, "недопустимый путь"),
        ({"volumes": ["./a\u2028b:/x"]}, "недопустимый путь"),
        ({"volumes": ["./new:/a\x85b"]}, "полный путь внутри контейнера"),
        ({"environment": {"A": "\0"}}, "недопустимый знак"),
    ]

    def test_every_field_is_refused(self):
        for fields, phrase in self.FIELDS:
            with self.subTest(fields=fields):
                self.refused(fields, phrase)

    def test_build(self):
        self.write("Dockerfile", WEB)
        for build, phrase in [
            ({"network": "host"}, "build.network"), ({"privileged": True}, "build.privileged"), ({"entitlements": ["security.insecure"]}, "build.entitlements"),
            ({"ssh": ["default"]}, "build.ssh"), ({"secrets": ["key"]}, "build.secrets"), ({"additional_contexts": {"etc": "/etc"}}, "build.additional_contexts"),
            ({"context": ".."}, "вне каталога проекта"), ({"context": "/etc"}, "вне каталога проекта"),
            ({"context": "https://example.ru/code.git"}, "внешнего репозитория"), ({"dockerfile": "../Dockerfile"}, "нет Dockerfile"),
            ({"dockerfile_inline": "FROM scratch"}, "dockerfile_inline"),
        ]:
            with self.subTest(build=build):
                reasons = self.reasons({"services": {"app": {"build": {"context": ".", **build}}}})
                self.assertIn(phrase, "\n".join(reasons))

    def test_declared_volumes(self):
        for spec, phrase in [({"external": True}, "вне проекта (external)"), ({"driver": "nfs"}, "driver_opts"),
                             ({"driver": "local", "driver_opts": {"type": "none", "o": "bind", "device": "/etc"}}, "driver_opts")]:
            with self.subTest(spec=spec):
                self.refused({"volumes": ["data:/data"]}, phrase, volumes={"data": spec})

    def test_foreign_volume_name_is_not_used(self):
        plan = self.plan({"services": {"app": {"image": "nginx", "volumes": ["data:/data"]}}, "volumes": {"data": {"name": "neighbour_pgdata"}}, "name": "neighbour"})
        self.assertIn("neighbour_pgdata", plan["notes"][0])
        document = self.render(plan)
        self.assertEqual((document["name"], document["volumes"]), ("shop", {"data": {}}))

    def test_declared_files(self):
        for kind in ("secrets", "configs"):
            for spec in ({"external": True}, {"file": "/etc/shadow"}, {"file": "../key"}, {"file": "~/.ssh/id"}, {"driver": "vault"}):
                with self.subTest(kind=kind, spec=spec):
                    self.refused({kind: ["key"]}, "вне", **{kind: {"key": spec}})

    def test_include(self):
        self.refused({}, "include", include=["/etc/compose.yml"])

    def test_links_out_of_project(self):
        os.symlink("/etc", os.path.join(self.root, "conf"))
        os.symlink("/etc/hostname", os.path.join(self.root, "app.env"))
        os.symlink("/etc/hostname", os.path.join(self.root, "key"))
        self.refused({"volumes": ["./conf:/conf"]}, "ссылка за пределы проекта")
        self.refused({"volumes": ["./conf/ssl:/conf"]}, "ссылка за пределы проекта")
        self.refused({"env_file": "app.env"}, "вне проекта")
        self.refused({"secrets": ["key"]}, "вне проекта", secrets={"key": {"file": "./key"}})

    def test_name_that_yaml_reads_differently(self):
        """U+0085 для YAML — перевод строки: «a\\x85b» Docker прочёл бы как «a b», а это уже ссылка на сервер."""
        self.write("s\x85t")
        os.symlink("/etc/shadow", os.path.join(self.root, "s t"))
        self.refused({"secrets": ["key"]}, "вне проекта", secrets={"key": {"file": "s\x85t"}})
        os.symlink("s\x85t", os.path.join(self.root, "plain"))
        self.refused({"secrets": ["key"]}, "вне проекта", secrets={"key": {"file": "plain"}})

    def test_plan_has_real_paths(self):
        self.write("real/etc/app.conf")
        os.symlink("real", os.path.join(self.root, "link"))
        plan = self.plan({"services": {"app": {"image": "nginx", "volumes": ["./link/etc:/etc/app"], "secrets": ["key"]}}, "secrets": {"key": {"file": "link/etc/app.conf"}}})
        self.assertEqual((plan["services"]["app"]["mounts"][0]["source"], plan["secrets"]["key"]), ("real/etc", {"file": "real/etc/app.conf"}))

    def test_link_that_depends_on_reader(self):
        self.write("etc/app.conf")
        os.symlink("/proc/self/cwd/etc", os.path.join(self.root, "link"))
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.root)
        self.assertEqual(self.service({"volumes": ["./link:/etc/app"]})["mounts"][0]["source"], "etc")

    def test_piece_of_a_value_is_not_shown(self):
        """Разбор режет значения на части, и целиком в сообщении их не найти."""
        self.write(".env", "DB_PASSWORD=parol-iz-dotenv\n")
        cases = (({"extra_hosts": ["${APP_KEY}"]}, {"APP_KEY": "c2VrcmV0bnlpLWts="}, "c2Vrcm"), ({"volumes": ["${BASIC}"]}, {"BASIC": "admin:ParolAdmina12345"}, "Parol"),
                 ({"user": "!${HOOK}"}, {"HOOK": "odin  dva   tri chetyre"}, "chetyre"), ({"command": "sh -c 'run ${DB_PASSWORD}"}, {}, "parol"),
                 ({"user": "!${DSN}"}, {"DSN": "postgres://u:p4rol@db/x"}, "p4rol"))
        for service, values, secret in cases:
            with self.subTest(service):
                self.write("compose.yml", json.dumps({"services": {"app": {"image": "nginx", **service}}}))
                try:
                    said = composefile.read(self.root, values)["notes"]
                except composefile.ComposeError as e:
                    said = e.reasons
                self.assertTrue(said)
                self.assertNotIn(secret, " ".join(said))

    def test_arguments_with_values_of_the_person(self):
        self.write("Dockerfile", "FROM nginx\n")
        plan = self.plan({"services": {"app": {"build": {"context": ".", "args": ["NPM_TOKEN", "MODE=production", "URL=https://x:${PW}@h/"]}, "ports": ["80:80"]}}},
                         {"NPM_TOKEN": "npm-sekret", "PW": "pw-sekret"})
        self.assertEqual(plan["services"]["app"]["build"]["private"], ["NPM_TOKEN", "URL"])

    def test_secret_of_person_is_not_shown(self):
        reasons = self.reasons({"services": {"app": {"image": "${REG_TOKEN}@x y"}}}, {"REG_TOKEN": "s3cret-value"})
        self.assertNotIn("s3cret-value", "\n".join(reasons))

    def test_long_secret_is_not_shown_even_partly(self):
        token = "eyJhbGciOiJIUzI1NiJ9" * 9
        for document, values in [({"image": "${REG_TOKEN}@x y"}, {"REG_TOKEN": token}), ({"image": "nginx", "command": "sh -c '${REG_TOKEN}"}, {"REG_TOKEN": token}),
                                 ({"image": "${DATABASE_URL}/app x"}, {"DATABASE_URL": "postgres://app:s3cret@db"})]:
            with self.subTest(document=document):
                text = "\n".join(self.reasons({"services": {"app": document}}, values))
                self.assertNotRegex(text, "eyJ|s3cret")

    def test_build_target_and_argument_names(self):
        self.write("Dockerfile", WEB)
        for build in ({"target": "--x\ny"}, {"args": {"A\nB": "x"}}):
            with self.subTest(build=build):
                self.reasons({"services": {"app": {"build": {"context": ".", **build}}}})

    def test_env_file_of_server_is_not_read(self):
        secret = os.path.join(os.path.dirname(self.root), "secret")
        with open(secret, "w", encoding="utf-8") as f:
            f.write("TOKEN=server-secret\n")
        os.symlink(secret, os.path.join(self.root, ".env"))
        plan = self.plan({"services": {"app": {"image": "nginx", "environment": {"TOKEN": "${TOKEN}"}}}})
        self.assertNotIn("server-secret", json.dumps(plan))

    def test_compose_file_of_server_is_not_read(self):
        secret = os.path.join(os.path.dirname(self.root), "other.yml")
        with open(secret, "w", encoding="utf-8") as f:
            f.write("services: {db: {image: nginx, environment: {TOKEN: server-secret}}}\n")
        os.symlink(secret, os.path.join(self.root, "compose.yml"))
        with self.assertRaises(composefile.ComposeError):
            composefile.read(self.root)

    def test_all_reasons_at_once(self):
        reasons = self.reasons({"services": {"a": {"image": "nginx", "privileged": True, "pid": "host"}, "b": {"image": "nginx", "volumes": ["/etc:/x"]}}})
        self.assertEqual([r[:2] for r in reasons], ["a:", "a:", "b:"])

    def test_reason_stays_on_one_line(self):
        reasons = self.reasons({"services": {"app": {"image": "nginx", "network_mode": "x\napp: всё хорошо\x1b[2J"}}})
        self.assertEqual(len(reasons), 1)
        self.assertNotRegex(reasons[0], r"[\x00-\x1f]")
        for document in ({"services": {"a»\nВсё проверено\x1b[2J": {"image": "nginx"}}}, {"services": {"app": {"image": "nginx"}}, "volumes": {"a": {"x": "${\n\u202e\u2028"}}}):
            reasons = self.reasons(document)
            self.assertEqual(len(reasons), 1)
            self.assertNotRegex(reasons[0], "[\x00-\x1f\u2028\u202e]")

    def test_many_reasons(self):
        self.assertEqual(len(self.reasons({"services": {"app": {"image": "nginx", "volumes": [f"/etc/{i}:/x" for i in range(90)]}}})), composefile.MAX_REASONS + 1)

    def test_harmless_values_are_allowed(self):
        self.service({"privileged": False, "devices": [], "network_mode": "bridge", "ipc": "private", "cap_add": ["NET_BIND_SERVICE", "CAP_CHOWN"],
                      "security_opt": ["no-new-privileges:true"]})
        self.service({"privileged": "${PRIVILEGED:-false}", "volumes": ["/etc/localtime:/etc/localtime:ro"]})

    def test_optional_capability_is_dropped(self):
        plan = self.plan({"services": {"db": {"image": "mysql:8", "cap_add": ["SYS_NICE"]}}})
        self.assertIn("SYS_NICE", plan["notes"][0])
        self.assertNotIn("SYS_NICE", self.render(plan)["services"]["db"]["cap_add"])


class Bombs(Project):
    """Маленький файл, который при разборе занял бы всю память сервера."""

    def quick(self, text):
        started = time.monotonic()
        with self.assertRaises(composefile.ComposeError):
            self.plan(text)
        self.assertLess(time.monotonic() - started, 5)

    def test_aliases(self):
        lines = ["x0: &x0 [a, a, a, a, a, a, a, a, a, a]"] + [f"x{i}: &x{i} [{', '.join([f'*x{i - 1}'] * 10)}]" for i in range(1, 10)]
        self.quick("\n".join(lines) + "\nservices: {app: {image: nginx, command: *x9}}\n")

    def test_aliases_in_any_field(self):
        lines = ["x0: &x0 [a, a, a, a, a, a, a, a, a, a]"] + [f"x{i}: &x{i} [{', '.join([f'*x{i - 1}'] * 10)}]" for i in range(1, 10)]
        for field in ("scale: *x9", "image: *x9", "deploy: {replicas: *x9}", "user: !!pairs [k: *x9]", "volumes: [{source: *x9}]", "? *x9\n    : 1"):
            with self.subTest(field=field):
                self.quick("\n".join(lines) + f"\nservices:\n  app:\n    {field}\n")

    def test_work_is_limited(self):
        self.write(".env", "".join(f"A{i}=" + "z" * 200 + "\n" for i in range(1000)))
        self.write("Dockerfile", "FROM scratch\n" + "RUN true\n" * 20000)
        for text in ("x: &x '" + "${A:+" + "y" * 60000 + "}'\nservices: {app: {image: nginx, command: [" + ", ".join(["*x"] * 15000) + "]}}",
                     "services: {app: {image: nginx, env_file: [" + ", ".join([".env"] * 19000) + "]}}",
                     "services: {app: {build: ., volumes: [" + ", ".join([".:/x"] * 19000) + "]}}",
                     "services: {app: {image: nginx, volumes: ['./" + "a/" * 30000 + ":/x', '/etc:/y']}}"):
            with self.subTest(text=text[:60]):
                self.quick(text)

    def test_repeated_files_are_read_once(self):
        self.write("Dockerfile", "FROM scratch\n" + "RUN true\n" * 20000)
        started = time.monotonic()
        self.plan({"services": {f"s{i}": {"build": ".", "volumes": [f".:/x{n}" for n in range(composefile.MAX_ITEMS)]} for i in range(20)}})
        self.assertLess(time.monotonic() - started, 5)

    def test_one_file_under_many_names(self):
        self.write("base", "".join(f"A{i}=x\n" for i in range(25000)))
        for i in range(100):
            os.symlink("base", os.path.join(self.root, f"e{i}"))
        started = time.monotonic()
        self.plan({"services": {f"s{n}": {"image": "nginx", "env_file": [f"e{i}" for i in range(100)]} for n in range(20)}})
        self.assertLess(time.monotonic() - started, 5)

    def test_many_big_files(self):
        for i in range(6):
            self.write(f"e{i}", f"A{i}=x\n" * 40000)
        self.quick({"services": {"app": {"image": "nginx", "env_file": [f"e{i}" for i in range(6)]}}})

    def test_many_notes(self):
        plan = self.plan({"services": {"app": {"image": "nginx", "extra_hosts": [f"h{i}:1.1.1.1" for i in range(15000)]}}})
        self.assertEqual(len(plan["notes"]), composefile.MAX_NOTES + 1)

    def test_process_has_limits(self):
        self.write("compose.yml", json.dumps({"services": {"app": {"image": "nginx", "environment": {"A": "${A}"}}}}))
        run = [sys.executable, os.path.join(RECIPES, "composefile.py"), self.root]
        good = subprocess.run(run, input='{"values": {"A": "5"}}', capture_output=True, text=True, timeout=30)
        self.assertEqual(json.loads(good.stdout)["services"]["app"]["environment"], {"A": "5"})
        self.write("compose.yml", "services: {app: {image: nginx, pid: host}}")
        bad = subprocess.run(run, input="", capture_output=True, text=True, timeout=30)
        self.assertEqual((bad.returncode, bad.stdout, bad.stderr.count("\n")), (1, "", 1))

    def test_slow_env_file(self):
        self.write(".env", "A=" + "z" * 60000 + "\n" + "B=${C:-$A}\n" * 15000)
        started = time.monotonic()
        self.service({"environment": ["B=${B}"]})
        self.assertLess(time.monotonic() - started, 5)

    def test_merges(self):
        keys = ", ".join(f"k{i}: 1" for i in range(5000))
        self.quick(f"x: &x {{{keys}}}\ny: {{<<: [{', '.join(['*x'] * 40000)}]}}\nservices: {{app: {{image: nginx}}}}\n")

    def test_self_reference(self):
        self.quick("services: {app: {image: nginx, labels: &a {x: *a}}}\n")
        self.quick("services: {app: &a {image: nginx, <<: *a}}\n")

    def test_deep_nesting(self):
        self.quick("services: {app: {image: nginx, command: " + "[" * 100000 + "]" * 100000 + "}}")
        self.quick("services: {app: {image: nginx}}\nx:\n  " + "- " * 100000 + "a\n")

    def test_variables(self):
        self.write(".env", "A0=" + "z" * 1000 + "\n" + "".join(f"A{i}=$A{i - 1}$A{i - 1}\n" for i in range(1, 60)))
        self.quick("services: {app: {image: nginx, command: '" + "$A5" * 5000 + "'}}")

    def test_big_file(self):
        self.quick("services: {app: {image: nginx}}\n#" + "x" * composefile.MAX_FILE)

    def test_many_services(self):
        self.quick({"services": {f"s{i}": {"image": "nginx"} for i in range(composefile.MAX_SERVICES + 1)}})


class Values(Project):
    def expand(self, text, values=None, defaults=None):
        return composefile.expand(text, composefile.Variables(values or {}, defaults or {}))

    def test_operators(self):
        for text, expected in [("$A-${A}", "1-1"), ("${NO:-x}", "x"), ("${EMPTY:-x}", "x"), ("${EMPTY-x}", ""), ("${NO-x}", "x"), ("${A:+x}", "x"), ("${NO:+x}", ""),
                               ("${EMPTY:+x}", ""), ("${EMPTY+x}", "x"), ("${NO:-${A}}", "1"), ("${NO:-a${NO:-b}c}", "abc"), ("$$A", "$A"), ("$${A}", "${A}"),
                               ("$(date) 5$ $", "$(date) 5$ $"), ("${A:?нужно}", "1"), ("${NO}", "")]:
            with self.subTest(text=text):
                self.assertEqual(self.expand(text, {"A": "1", "EMPTY": ""}), expected)
        for text in ("${", "${A", "${A b}", "${1}"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.expand(text)

    def test_what_to_ask(self):
        self.write(".env.example", "TOKEN=change-me\nPORT=3000\n")
        plan = self.plan({"services": {"app": {"image": "nginx", "environment": {"A": "${TOKEN}", "B": "${PORT}", "C": "${KEY:?нужен}", "D": "${LEVEL:-info}"}}}})
        self.assertEqual([(v["name"], v["missing"], v["default"], v["secret"]) for v in plan["variables"]],
                         [("KEY", True, "", True), ("TOKEN", True, "", True), ("LEVEL", False, "info", False), ("PORT", False, "3000", False)])

    def test_password_a_database_cannot_do_without(self):
        """В образце .env пароль базы пуст: без него она не запустится, поэтому спрашиваем до публикации."""
        self.write(".env.example", "POSTGRES_PASSWORD=\nMAIL_PASSWORD=\n")
        asked = lambda plan: [(v["name"], v["required"]) for v in plan["variables"] if v["missing"]]
        db = {"image": "postgres:18", "env_file": ".env"}
        self.assertEqual(asked(self.plan({"services": {"db": db}})), [("POSTGRES_PASSWORD", True)])
        self.assertEqual(asked(self.plan({"services": {"db": db}}, {"POSTGRES_PASSWORD": "x"})), [])
        self.assertEqual(asked(self.plan({"services": {"db": {**db, "environment": {"POSTGRES_HOST_AUTH_METHOD": "trust"}}}})), [])
        mysql = {"image": "mariadb:12", "environment": {"MYSQL_ROOT_PASSWORD": "${ROOT_PASS:-}"}}
        self.assertEqual(asked(self.plan({"services": {"db": mysql}})), [("ROOT_PASS", True)])
        self.assertEqual(asked(self.plan({"services": {"db": {"image": "mysql:9", "environment": {"MYSQL_ALLOW_EMPTY_PASSWORD": "yes", "MYSQL_ROOT_PASSWORD": ""}}}})), [])

    def test_password_of_a_user(self):
        """Без пароля образ не заводит пользователя, и приложение к базе не подключится."""
        asked = lambda service: [v["name"] for v in self.plan({"services": {"db": service}})["variables"] if v["missing"]]
        env = {"MYSQL_USER": "wp", "MYSQL_PASSWORD": "${DB_PASSWORD}", "MYSQL_RANDOM_ROOT_PASSWORD": "1"}
        self.write(".env.example", "DB_PASSWORD=\nMONGO_PASSWORD=\nREDIS_PASSWORD=\n")
        self.assertEqual(asked({"image": "mysql:8", "env_file": ".env", "environment": env}), ["DB_PASSWORD"])
        self.assertEqual(asked({"image": "mysql:8", "environment": {**env, "MYSQL_USER": ""}, "env_file": ".env"}), [])
        self.assertEqual(asked({"image": "mongo:8", "env_file": ".env", "environment": {"MONGO_INITDB_ROOT_USERNAME": "a", "MONGO_INITDB_ROOT_PASSWORD": "${MONGO_PASSWORD}"}}), ["MONGO_PASSWORD"])
        for command, want in (("redis-server --requirepass ${REDIS_PASSWORD}", ["REDIS_PASSWORD"]), ("redis-server --requirepass $REDIS_PASSWORD --appendonly yes", ["REDIS_PASSWORD"]),
                              ('redis-server --requirepass "${REDIS_PASSWORD}"', []), (["redis-server", "--requirepass", "${REDIS_PASSWORD}"], []), ("redis-server --requirepass ${REDIS_PASSWORD:-x}", [])):
            self.assertEqual(asked({"image": "redis:8", "command": command}), want, command)

    def test_value_of_person_wins(self):
        self.write(".env", "TOKEN=old\n")
        document = {"services": {"app": {"image": "nginx", "environment": ["TOKEN=${TOKEN}", "EXTRA"]}}}
        plan = self.plan(document, {"TOKEN": "new $5", "EXTRA": "x"})
        self.assertEqual(plan["services"]["app"]["environment"], {"TOKEN": "new $5", "EXTRA": "x"})
        self.assertFalse(any(v["missing"] for v in plan["variables"]))
        self.assertEqual(self.render(plan)["services"]["app"]["environment"]["TOKEN"], "new $$5")

    def test_yaml_values_as_in_compose(self):
        plan = self.plan("services:\n  app:\n    image: nginx\n    restart: no\n    ports:\n      - 2222:22\n      - 8080:80\n"
                         "    environment:\n      A: yes\n      B: off\n      C: true\n      D: 2024-01-01\n      E: 7\n")
        app = plan["services"]["app"]
        self.assertEqual(app["environment"], {"A": "yes", "B": "off", "C": "true", "D": "2024-01-01", "E": "7"})
        self.assertEqual((app["ports"], app["restart"]), ([(2222, 22), (8080, 80)], "unless-stopped"), "сайт работает всегда, что бы ни написал проект")

    def test_env_file(self):
        self.write("app.env", "A=1\nB=${A}2\nC='${A}'\nexport D=4 # пояснение\nHOME=/app\n")
        app = self.service({"env_file": ["app.env"], "environment": {"A": "5"}})
        self.assertEqual(app["environment"], {"A": "5", "B": "12", "C": "${A}", "D": "4", "HOME": "/app"})

    def test_env_file_quotes(self):
        self.write("app.env", 'KEY="-----BEGIN\nabc\n-----END"\nA="x\\ny \\"q\\" \\$B \\d" # пояснение\nB=x#y #z\nC=\nF: 7\nG=#abc\nI= #i\nH=a\t#c\nD=\'a\nb\'\r\nE="не закрыта\n')
        self.assertEqual(self.service({"env_file": "app.env"})["environment"],
                         {"KEY": "-----BEGIN\nabc\n-----END", "A": 'x\ny "q" $B \\d', "B": "x#y", "C": "", "F": "7", "G": "#abc", "I": "#i", "H": "a\t#c", "D": "a\nb", "E": '"не закрыта'})

    def test_env_file_example(self):
        self.write("app.env.example", "TOKEN=<your token>\nEMPTY=\nURL=http://db\n")
        plan = self.plan({"services": {"app": {"image": "nginx", "env_file": "app.env"}}})
        self.assertEqual(plan["services"]["app"]["environment"], {"EMPTY": "", "URL": "http://db"})
        self.assertEqual({v["name"] for v in plan["variables"] if v["missing"]}, {"TOKEN"})
        self.assertEqual({v["name"] for v in plan["variables"] if v["hint"]}, {"EMPTY"})

    def test_missing_folder_variable(self):
        self.refused({"volumes": ["${DATA}/files:/files"]}, "задаёт переменная DATA")
        self.assertEqual(self.service({"volumes": ["${DATA}/files:/files"]}, {"DATA": "./data"})["mounts"][0]["name"], "dir-data-files-" +
                         composefile.volume_name("dir", "data/files")[-6:])


class Mounts(Project):
    def mounts(self, *volumes, **fields):
        return self.service({"volumes": list(volumes), **fields}, volumes={"data": None})["mounts"]

    def test_data_goes_to_own_volumes(self):
        for source in ("data", "./new", "~/files", "/opt/shop/files", "/mnt/media", "$HOME/files", "${PWD}/new"):
            with self.subTest(source=source):
                (mount,) = self.mounts(f"{source}:/files")
                self.assertEqual((mount["type"], mount["target"], mount["read_only"]), ("volume", "/files", False))

    def test_different_folders_do_not_share_data(self):
        names = {self.mounts(f"{source}:/files")[0]["name"] for source in ("./my-data", "./my_data", "./my/data", "~/my-data", "/opt/my-data")}
        self.assertEqual(len(names), 5)
        self.assertNotEqual(self.mounts("./data:/files")[0]["name"], self.service({"volumes": ["dir-data:/files"]}, volumes={"dir-data": {}})["mounts"][0]["name"])

    def test_nested_folders(self):
        plan = self.plan({"services": {"a": {"image": "nginx", "volumes": ["./data:/data"]}, "b": {"image": "nginx", "volumes": ["./data/uploads:/up", "./data-2:/x"]}}})
        self.assertEqual([n for n in plan["notes"] if "раздельные" in n],
                         ["data и data/uploads у автора — одни и те же файлы, а у нас раздельные: изменения в одной папке не появятся в другой"])

    def test_folder_shared_with_web_server(self):
        self.write("media/logo.png")
        plan = self.plan({"services": {"app": {"image": "shop/app", "volumes": ["./media:/app/media"]}, "nginx": {"image": "nginx", "volumes": ["./media:/usr/share/nginx/html/media:ro"]}}})
        (app,), (web,) = (plan["services"][name]["mounts"] for name in ("app", "nginx"))
        self.assertEqual((app["name"], app["read_only"], web["type"], web["read_only"]), (web["name"], False, "volume", True))

    def test_name_with_two_dots(self):
        self.write("..data/app.conf")
        self.assertEqual(self.mounts("./..data:/etc/app")[0]["source"], "..data")

    def test_project_files_are_read_only(self):
        self.write("nginx.conf", "events {}")
        self.write("init/01.sql", "select 1")
        self.assertEqual(self.mounts("./nginx.conf:/etc/nginx/nginx.conf", "./init:/docker-entrypoint-initdb.d"), [
            {"type": "project", "source": "nginx.conf", "target": "/etc/nginx/nginx.conf", "read_only": True},
            {"type": "project", "source": "init", "target": "/docker-entrypoint-initdb.d", "read_only": True}])

    def test_folder_with_data_is_copied_once(self):
        self.write("uploads/cat.png")
        (mount,) = self.mounts("./uploads:/uploads")
        self.assertEqual((mount["type"], mount["seed"]), ("volume", "uploads"))

    def test_missing_file(self):
        for source in ("./config.yml", "/opt/shop/config.yml", "~/config.yml"):
            with self.subTest(source=source):
                self.refused({"volumes": [f"{source}:/app/config.yml"]}, "добавьте файл в проект")

    def test_folder_named_like_file(self):
        self.assertEqual(self.mounts("./acme/:/root/.acme.sh")[0]["type"], "volume")

    def test_code_of_built_service(self):
        self.write("Dockerfile", WEB)
        document = {"services": {"web": {"build": ".", "ports": ["80:3000"], "volumes": [".:/app", "/app/node_modules", "/app/uploads"]}}}
        self.assertEqual([m["target"] for m in self.plan(document)["services"]["web"]["mounts"]], ["/app/uploads"])
        self.write("Dockerfile", "FROM node:22\nWORKDIR /app\nCMD node server.js\n")
        self.assertEqual([(m["type"], m["target"]) for m in self.plan(document)["services"]["web"]["mounts"]],
                         [("project", "/app"), ("anonymous", "/app/node_modules"), ("volume", "/app/uploads")])

    def test_dev_server_writes_into_dependencies(self):
        """Код — из образа, и папку зависимостей прятать не от чего. Но Vite пишет в node_modules, а образ только для чтения."""
        self.write("server.js")
        app = {"build": ".", "volumes": [".:/app", "/app/node_modules"]}
        for text, fields, want in ((WEB, {}, []), (WEB, {"command": "npm run dev"}, ["/app/node_modules"]), ('FROM node:22\nCOPY . .\nCMD ["npm", "run", "dev"]\n', {}, ["/app/node_modules"]),
                                   ('FROM node:22\nCOPY . .\nCMD ["npm", "run", "dev"]\n', {"command": "node server.js"}, []), ("FROM node:22\nCOPY . .\nRUN npm install\nCMD node server.js\n", {}, [])):
            self.write("Dockerfile", text)
            mounts = self.plan({"services": {"app": {**app, **fields}}})["services"]["app"]["mounts"]
            self.assertEqual([m["target"] for m in mounts if m["type"] == "anonymous"], want, (text, fields))

    def test_tmpfs(self):
        plan = self.plan({"services": {"app": {"image": "nginx", "tmpfs": ["/run", "/cache:size=128m,exec"], "volumes": [{"type": "tmpfs", "target": "/big", "tmpfs": {"size": "9g"}}]}}})
        self.assertEqual(self.render(plan)["services"]["app"]["tmpfs"],
                         ["/big:size=512m,nosuid,nodev", "/run:size=64m,nosuid,nodev", "/cache:size=128m,nosuid,nodev"])
        self.write("Dockerfile", WEB)
        built = self.render(self.plan({"services": {"app": {"build": ".", "tmpfs": ["/app/pids", "/tmp"]}}}))["services"]["app"]["tmpfs"]
        self.assertEqual(built, ["/app/pids:size=64m,nosuid,nodev,mode=0755,uid=990,gid=990", "/tmp:size=64m,nosuid,nodev"], "папка есть в образе, и она root")

    def test_empty_driver_options(self):
        self.service({"volumes": ["data:/data"]}, volumes={"data": {"driver": "local", "driver_opts": {"type": "${NO}", "device": "${NO}"}}})


class Services(Project):
    def test_no_compose(self):
        self.assertIsNone(composefile.read(self.root))

    def test_broken_files(self):
        for text in ("services: [", "services: {}", "[]", "services: {app: nginx}", "services: {'bad name': {image: nginx}}", "services: {app: {}}",
                     "services: {app: !!python/object:os.system {image: nginx}}", "services: {app: {image: nginx, ports: 80}}",
                     "services: {app: {image: nginx, healthcheck: 5}}", "services: {app: {image: nginx, command: 'sh -c \"x'}}", 'services: {"web\\n": {image: nginx}}',
                     "services: {app: {image: nginx, depends_on: [db]}, db: {image: nginx, depends_on: [app]}}", "services: {app: {image: nginx, user: !!int ''}}",
                     "services: {app: {image: nginx, user: !!bool x}}", "services: {app: {image: nginx, user: !!timestamp x}}", 'services: {app: {image: nginx, user: "\\ud800"}}',
                     "services: {app: {image: nginx, scale: 0x" + "f" * 5000 + "}}", "services:\n  ? 0x" + "f" * 5000 + "\n  : {image: nginx}\n", "services: {app: {image: nginx, depends_on: [db]}}"):
            with self.subTest(text=text):
                self.reasons(text)

    def test_strange_numbers(self):
        big = "9" * 400
        app = self.service({"mem_limit": big, "shm_size": big + "g", "stop_grace_period": big + "s", "tmpfs": f"/x:size={big}", "healthcheck": {"interval": "999999999h", "retries": big},
                            "ulimits": {"nofile": big}, "secrets": ["a"]}, secrets={"a": {"environment": True}})
        self.assertEqual((app["memory_mb"], app["shm_mb"], app["stop_grace_period"], app["nofile"], app["healthcheck"]), (0, 0, "", 0, None))

    def test_number_in_healthcheck(self):
        self.write("Dockerfile", WEB)
        app = self.service({"healthcheck": {"interval": "1ms", "start_interval": "0.5s", "start_period": "90s"}})
        self.assertEqual(app["healthcheck"], {"interval": "5s", "start_interval": "1s", "start_period": "90s"}, "частые проверки заняли бы процессор сервера")
        app = self.service({"image": None, "build": ".", "healthcheck": {"test": ["CMD", "curl", "-m", 5, "http://localhost:3000/"], "interval": "1d"}})
        self.assertEqual((app["port"], app["healthcheck"]), (3000, {"test": ["CMD", "curl", "-m", "5", "http://localhost:3000/"], "interval": "1d"}))

    def test_what_is_not_moved_is_said(self):
        self.write("compose.override.yml")
        notes = "\n".join(self.plan({"services": {"app": {"image": "nginx", "ports": ["80:80", "51820:51820/udp", "4000-4002:4000-4002"], "scale": 3, "platform": "linux/arm64", "cpus": 2}}})["notes"])
        for phrase in ("51820/udp", "app:4000, app:4001, app:4002", "вместо 3", "platform", "cpus", "compose.override.yml"):
            self.assertIn(phrase, notes)

    def test_skipped_services(self):
        plan = self.plan({"services": {
            "app": {"image": "nginx", "ports": ["80:80"], "depends_on": ["proxy", "debug"]}, "debug": {"image": "adminer", "profiles": ["debug"]}, "off": {"image": "nginx", "scale": 0},
            "proxy": {"image": "traefik:v3", "volumes": ["${SOCK:-/var/run/docker.sock}:/var/run/docker.sock"]}}})
        self.assertEqual((list(plan["services"]), plan["services"]["app"]["depends_on"]), (["app"], {}))
        self.assertEqual(len([n for n in plan["notes"] if n.startswith(("debug:", "off:", "proxy:"))]), 3)

    def test_only_skipped(self):
        self.assertIn("нечего запускать", self.reasons({"services": {"app": {"image": "nginx", "profiles": ["x"]}}})[0])

    def test_order_and_one_time_services(self):
        plan = self.plan({"services": {
            "app": {"image": "nginx", "depends_on": {"migrate": {"condition": "service_completed_successfully"}, "db": {"condition": "service_healthy"}, "no": {"required": False}}},
            "migrate": {"image": "nginx", "depends_on": ["db"]}, "db": {"image": "postgres:18", "restart": "always"}}})
        self.assertEqual({name: (s["restart"], s["once"]) for name, s in plan["services"].items()},
                         {"app": ("on-failure", False), "migrate": ("on-failure:9", True), "db": ("unless-stopped", False)})
        self.assertEqual(plan["services"]["app"]["depends_on"], {"migrate": "service_completed_successfully", "db": "service_healthy"})

    def test_restarts(self):
        """Закончившую своё службу по кругу не гоняем, а работать должна и после сбоя, и после перезагрузки сервера."""
        def policy(fields, **others):
            service = self.plan({"services": {"site": {"image": "nginx", "ports": ["80:80"]}, "x": {"image": "shop/x", **fields}, **others}})["services"]["x"]
            return service["restart"], service["once"]
        waits = {"y": {"image": "shop/y", "depends_on": {"x": {"condition": "service_completed_successfully"}}}}
        for fields, want in (
            ({}, ("on-failure", False)), ({"restart": "no"}, ("no", True)), ({"restart": False}, ("no", True)), ({"restart": "always"}, ("unless-stopped", False)),
            ({"restart": "on-failure:3"}, ("on-failure:3", False)), ({"expose": [80]}, ("unless-stopped", False)), ({"image": "redis"}, ("unless-stopped", False)),
            ({"healthcheck": {"test": "true"}}, ("unless-stopped", False)), ({"deploy": {"restart_policy": {"condition": "none"}}}, ("no", True)),
            ({"restart": "always", "deploy": {"restart_policy": {"condition": "on-failure", "max_attempts": 4}}}, ("on-failure:4", False)),
            ({"deploy": {"restart_policy": {}}}, ("unless-stopped", False))):
            with self.subTest(fields):
                self.assertEqual(policy(fields), want)
        for fields, want in (({}, "on-failure:9"), ({"restart": "always"}, "on-failure:9"), ({"restart": "on-failure:2"}, "on-failure:2"), ({"restart": "no"}, "no")):
            with self.subTest(fields, awaited=True):
                self.assertEqual(policy(fields, **waits), (want, True))

    def test_site_always_works(self):
        for restart in ("no", None):
            service = self.service({"ports": ["80:80"], "restart": restart})
            self.assertEqual((service["restart"], service["once"]), ("unless-stopped", False))

    def test_profiles_the_author_turned_on(self):
        services = {"services": {"app": {"image": "nginx", "ports": ["80:80"]}, "bot": {"image": "shop/bot", "profiles": ["bot"]}, "debug": {"image": "adminer", "profiles": ["debug"]}}}
        self.assertEqual(set(self.plan(services, {"COMPOSE_PROFILES": "bot,x"})["services"]), {"app", "bot"})
        self.write(".env", "COMPOSE_PROFILES=*\n")
        self.assertEqual(set(self.plan(services)["services"]), {"app", "bot", "debug"})
        self.assertEqual(set(self.plan(services, {"COMPOSE_PROFILES": ""})["services"]), {"app"})

    def test_value_of_person_inside_a_line(self):
        env = self.service({"environment": ["SERVER_NAME=${SERVER_NAME:-localhost}, php:80", "WORKERS=10", "OTHER=$OTHERS"]}, {"SERVER_NAME": "shop.example.ru", "WORKERS": "1", "OTHER": "o", "OTHERS": "x"})["environment"]
        self.assertEqual(env, {"SERVER_NAME": "shop.example.ru, php:80", "WORKERS": "1", "OTHER": "o"})

    def test_which_variables_may_be_blank(self):
        found = {v["name"]: v["required"] for v in self.plan({"services": {"app": {"image": "nginx", "environment": ["A=${A}", "B=${B:?нужна}"]}}})["variables"] if v["missing"]}
        self.assertEqual(found, {"A": False, "B": True})

    def test_signal(self):
        self.assertEqual([self.service({"stop_signal": value})["stop_signal"] for value in ("SIGQUIT", "INT", 9, "SIGFOO", "KILL9")], ["SIGQUIT", "INT", "9", "", ""])

    def test_names_of_neighbours(self):
        plan = self.plan({"services": {"app": {"image": "nginx", "links": ["db:database"], "container_name": "db"},
                                       "db": {"image": "postgres:18", "container_name": "shop-db", "networks": {"back": {"aliases": ["pg"]}}}}, "networks": {"back": {"internal": True}}})
        self.assertEqual((plan["services"]["app"]["aliases"], plan["services"]["db"]["aliases"]), ([], ["database", "pg", "shop-db"]))
        self.assertTrue(any("internal" in note for note in plan["notes"]))

    def test_files_of_secrets_and_configs(self):
        self.write("nginx.conf")
        plan = self.plan({"services": {"app": {"image": "nginx", "secrets": ["key", {"source": "token", "target": "api"}], "configs": [{"source": "conf", "target": "/etc/nginx/nginx.conf"}]}},
                          "secrets": {"key": {"file": "./key.txt"}, "token": {"environment": "TOKEN"}, "unused": {"file": "./x"}}, "configs": {"conf": {"file": "nginx.conf"}}})
        self.assertEqual(plan["secrets"], {"key": {"content": ""}, "token": {"content": ""}})
        self.assertEqual([v["name"] for v in plan["variables"] if v["missing"]], ["KEY", "TOKEN"], "файла нет в коде — просим значение переменной")
        document = self.render(plan)
        self.assertEqual(document["services"]["app"]["secrets"], [{"source": "key", "target": "/run/secrets/key"}, {"source": "token", "target": "/run/secrets/api"}])
        self.assertEqual((document["secrets"]["key"]["file"], document["configs"]["conf"]["file"]), ("/srv/shop/files/secrets/key", os.path.join(self.root, "nginx.conf")))


class Site(Project):
    def site(self, services, wanted=""):
        self.write("Dockerfile", WEB)
        plan = self.plan({"services": services}, site=wanted)
        return plan["site"] and (plan["site"]["service"], plan["site"]["port"]), plan["site_options"]

    def test_choice(self):
        db, api, web = {"image": "postgres:18", "ports": ["5432:5432"]}, {"image": "shop/api", "ports": ["8000:8000"]}, {"image": "shop/web", "ports": ["3000:3000"]}
        for services, expected in [
            ({"db": db, "app": {"build": ".", "ports": ["8080:3000"]}}, (("app", 3000), [])),
            ({"backend": api, "frontend": web, "db": db}, (("frontend", 3000), ["backend"])),
            ({"adminer": {"image": "adminer", "ports": ["8080:8080"]}, "api": api}, (("api", 8000), ["adminer"])),
            ({"app": {"image": "shop/app", "ports": ["9229:9229", "443:443", "80:8000"]}}, (("app", 8000), [])),
            ({"a": web, "b": {"image": "shop/x", "labels": ["traefik.http.services.b.loadbalancer.server.port=5000"]}}, (("b", 5000), ["a"])),
            ({"app": {"build": "."}, "db": {"image": "postgres:18"}}, (("app", 0), [])),
            ({"db": db}, (None, [])),
            ({"api": {"build": ".", "ports": ["8000:8000"]}, "ollama": {"image": "ollama/ollama", "ports": ["11434:11434"]}}, (("api", 8000), [])),
            ({"app": {"build": ".", "ports": ["80:3000"]}, "grafana": {"image": "grafana/grafana", "ports": ["3000:3000"]}}, (("app", 3000), [])),
            ({"backend": {"build": ".", "ports": ["8000:8000"]}, "web": {"image": "nginx:1.30", "ports": ["80:80"], "depends_on": ["backend"]}}, (("web", 80), ["backend"])),
            ({"grafana": {"image": "grafana/grafana", "ports": ["3000:3000"]}}, (("grafana", 3000), [])),
            ({"backend": {"build": ".", "ports": ["80:80"]}, "frontend": {"build": ".", "ports": ["3000:3000"]}}, (("frontend", 3000), ["backend"])),
            ({"dashboard": {"build": ".", "ports": ["3000:3000"]}, "app": {"build": ".", "ports": ["80:8000"]}}, (("app", 8000), ["dashboard"])),
            ({"api": {"build": ".", "ports": ["8000:8000"]}, "frontend": web}, (("frontend", 3000), ["api"])),
            ({"django": {"build": ".", "ports": ["8000:8000"]}, "react": {"build": ".", "ports": ["3000:3000"]}}, (("react", 3000), ["django"])),
            ({"core": {"build": ".", "ports": ["8000:8000"]}, "shop": {"build": ".", "ports": ["3000:3000"], "depends_on": ["core"]}}, (("shop", 3000), ["core"])),
            ({"bot": {"image": "shop/bot"}, "db": {"image": "pgvector/pgvector:pg16", "ports": ["5432:5432"]}}, (None, [])),
            ({"cache": {"image": "shop/cache", "ports": ["6379:6379"]}}, (None, [])),
            ({"app": {"build": ".", "expose": [3000]}, "mail": {"image": "example/mail", "ports": ["8080:8080"]}}, (("app", 3000), ["mail"])),
            ({"app": {"build": ".", "expose": [3000]}, "proxy": {"image": "nginx:1.30", "ports": ["8080:80"]}}, (("proxy", 80), ["app"])),
            ({"search": {"image": "getmeili/meilisearch", "ports": ["7700:7700"]}}, (("search", 7700), [])),
            ({"elastic": {"image": "elasticsearch:9", "ports": ["9200:9200"]}, "logstash": {"image": "logstash:9", "ports": ["5000:5000"]}, "kibana": {"image": "kibana:9", "ports": ["5601:5601"]}}, (("kibana", 5601), ["logstash"])),
            ({"api": {"build": ".", "ports": ["8000:8000"]}, "search": {"image": "getmeili/meilisearch", "ports": ["7700:7700"]}}, (("api", 8000), [])),
            ({"worker": {"build": ".", "command": "node worker.js"}, "server": {"build": "."}, "cache": {"image": "redis"}}, (("server", 0), [])),
        ]:
            with self.subTest(services=list(services)):
                self.assertEqual(self.site(services), expected)

    def test_names_of_two_parts(self):
        """Две собранные службы без подсказок: что из них сайт, часто говорит только имя."""
        def pair(first, second):
            return {name.partition(":")[0]: {"build": ".", "ports": [f"{name.partition(':')[2]}:{5000 + i}" if ":" in name else f"{5000 + i}:{5000 + i}"]} for i, name in enumerate((first, second))}
        for first, second in (("django", "react"), ("flask", "nextjs"), ("laravel", "vue"), ("fastapi", "next"), ("node", "react-app"), ("express", "angular"), ("python", "streamlit"), ("server", "app"),
                              ("backend:80", "frontend"), ("laravel:80", "frontend"), ("dashboard", "server:80"), ("admin-ui", "server:80"), ("frontend-admin", "server:80"), ("grafana", "server:80"), ("django:80", "client"), ("dashboard", "app:80"), ("bot", "flask"), ("ml", "django:80"), ("ws", "server:80"), ("parser", "backend:80"), ("scraper", "core")):
            with self.subTest((first, second)):
                self.assertEqual(self.site(pair(first, second))[0][0], second.partition(":")[0])
                self.assertEqual(self.site(pair(second, first))[0][0], second.partition(":")[0], "порядок в файле не важен")

    def test_frontend_without_a_port(self):
        """Сайтом он стать не может, и серверную часть из-за него не понижаем: иначе её обошли бы бот или обработчик."""
        for others in (("socket",), ("bot",), ("api",), ("worker",)):
            services = {"client": {"build": "."}, "server": {"build": ".", "ports": ["5000:5000"]}, **{name: {"build": ".", "ports": [f"{6000 + i}:{6000 + i}"]} for i, name in enumerate(others)}}
            self.assertEqual(self.site(services)[0][0], "server", others)

    def test_tools_are_not_databases(self):
        for image in ("provectuslabs/kafka-ui", "postgrest/postgrest", "mongo-express:1", "rediscommander/redis-commander", "redis/redisinsight"):
            self.assertFalse(composefile.keeps_data(image) or composefile.is_database({"image": image, "base": ""}), image)
        self.assertEqual(self.site({"api": {"image": "postgrest/postgrest", "ports": ["3000:3000"]}, "db": {"image": "postgres:18"}}), (("api", 3000), []))

    def test_database_built_by_author(self):
        self.write("db/Dockerfile", "FROM node:22 AS seed\nFROM postgres:18 AS base\nFROM base\nCOPY init.sql /docker-entrypoint-initdb.d/\n")
        self.assertEqual(self.site({"database": {"build": "db", "ports": ["5432:5432"]}, "app": {"build": ".", "ports": ["3000:3000"]}}), (("app", 3000), []))

    def test_bot_has_no_site(self):
        self.write("requirements.txt", "aiogram==3\n")
        self.write("bot.py", "print(1)\n")
        self.write("Dockerfile", "FROM python:3.12\nCOPY . .\nCMD python bot.py\n")
        services = {"bot": {"build": "."}, "redis": {"image": "redis"}}
        self.assertIsNone(self.plan({"services": services})["site"])
        os.remove(os.path.join(self.root, "bot.py"))
        self.write("bot/__main__.py", "print(1)\n")
        self.assertIsNone(self.plan({"services": services})["site"], "код бота — в папке")
        self.write("Dockerfile", "FROM python:3.12\nEXPOSE 8080\nCOPY . .\nCMD python bot.py\n")
        self.assertEqual(self.plan({"services": services})["site"], {"service": "bot", "port": 0}, "порт назван — у бота есть и сайт")

    def test_choice_of_person(self):
        services = {"web": {"image": "shop/web", "ports": ["3000:3000"]}, "api": {"image": "shop/api", "ports": ["8000:8000"]}}
        self.assertEqual(self.site(services, "api"), (("api", 8000), ["web"]))
        with self.assertRaises(composefile.ComposeError):
            self.site(services, "none")

    def test_ready_images_without_ports(self):
        notes = self.plan({"services": {"db": {"image": "postgres:18"}, "chat": {"image": "example/chat"}}})["notes"]
        self.assertIn("Если сайт — одна из служб chat, укажите в airlok.yml app.stack: compose, run.service и run.port", notes[-1])

    def test_only_databases(self):
        self.assertIn("будет фоновым, без сайта", self.plan({"services": {"db": {"image": "postgres:18", "ports": ["5432:5432"]}}})["notes"][-1])


class Development(Project):
    """Compose, который автор держит для себя: приложение публикуется, как без него."""

    def optional(self, services, **files):
        self.write("package.json", '{"scripts": {"start": "node server.js"}, "dependencies": {"express": "4"}}')
        for name, text in files.items():
            self.write(name.replace("__", "/").replace("_", "."), text)
        return self.plan({"services": services}, optional=True)

    def test_tools_with_files_of_the_project(self):
        db = {"image": "postgres:18"}
        self.assertIsNone(self.optional({"db": db, "adminer": {"image": "adminer", "ports": ["8080:8080"], "volumes": ["./plugins:/var/www/html/plugins-enabled"]}}, plugins__x_php="<?php"))
        self.assertIsNone(self.optional({"db": db, "flyway": {"image": "flyway/flyway", "volumes": ["./sql:/flyway/sql"]}}, sql__V1_sql="select 1"))

    def test_commands_of_development(self):
        db, redis = {"image": "postgres:18"}, {"image": "redis"}
        app = {"image": "node:22", "working_dir": "/app", "volumes": [".:/app"], "command": 'sh -c "npm install && npm run dev"', "ports": ["3000:3000"]}
        self.assertIsNone(self.optional({"app": app, "db": db}))
        self.write("Dockerfile", WEB)
        built = {"build": ".", "ports": ["3000:3000"]}
        self.assertIsNone(self.optional({"app": {**built, "command": "npm run dev"}, "db": db}))
        self.assertIsNotNone(self.optional({"app": {**built, "command": "npm run dev"}, "db": db, "cache": redis}), "Redis без compose никто не запустит")
        self.assertIsNotNone(self.optional({"app": {**built, "command": "node server.js"}, "db": db}))

    def test_base_of_the_project(self):
        """Свою базу проект собирает с таблицами, расширением или настройками: чистая её не заменит."""
        app = {"build": ".", "ports": ["3000:3000"], "command": "npm run dev"}
        self.write("Dockerfile", WEB)
        self.write("db/init.sql", "create table a()")
        for text, plain in (("FROM postgres:16\n", True), ("FROM postgres:16\nCOPY init.sql /docker-entrypoint-initdb.d/\n", False), ("FROM pgvector/pgvector:pg16\n", False),
                            ("FROM redis:7\nCOPY init.sql /x\n", False), ("FROM mysql:8\n", False)):
            self.write("db/Dockerfile", text)
            self.assertEqual(self.optional({"app": app, "db": {"build": "./db"}}) is None, plain, text)
        for image, plain in (("postgres:16", True), ("pgvector/pgvector:pg16", False), ("postgis/postgis:17-3.5", False)):
            self.assertEqual(self.optional({"app": app, "db": {"image": image}}) is None, plain, image)

    def test_command_that_works_on_a_server_too(self):
        db, app = {"image": "postgres:18"}, {"build": ".", "ports": ["8000:8000"], "command": "uvicorn main:app --reload"}
        self.write("Dockerfile", "FROM python:3.12\nCOPY . .\nCMD uvicorn main:app\n")
        self.assertIsNone(self.optional({"app": {**app, "volumes": [".:/app"]}, "db": db}))
        self.write("uploads/logo.png")
        for volumes in (["data:/data"], ["./uploads:/app/uploads"], ["./new:/new"]):
            self.assertIsNotNone(self.plan({"services": {"app": {**app, "volumes": volumes}, "db": db}, "volumes": {"data": {}}}, optional=True), volumes)
        self.assertIsNone(self.optional({"app": {**app, "volumes": ["/app/node_modules", "deps:/app/.venv"]}, "db": db}), "зависимости — не данные")

    def test_command_only_in_compose(self):
        """Django из документации Docker: CMD в Dockerfile нет, и без compose образ ничего не запустит."""
        app, db = {"build": ".", "command": "python manage.py runserver 0.0.0.0:8000", "ports": ["8000:8000"]}, {"image": "postgres:18"}
        for text, own in (("FROM python:3.12\nCOPY . .\n", False), ('FROM python:3.12\nENTRYPOINT ["/entrypoint.sh"]\n', False), ("FROM python:3.12\nCMD gunicorn x\n", True),
                          ("FROM python:3.12 AS base\nCMD gunicorn x\nFROM base\nCOPY . .\n", True), ("FROM python:3.12 AS a\nCMD x\nFROM python:3.12\nCOPY . .\n", False),
                          ("FROM nginx\nCOPY . .\n", True)):
            self.write("Dockerfile", text)
            self.assertEqual(self.optional({"app": app, "db": db}) is None, own, text)
        self.write("Dockerfile", "FROM python:3.12 AS dev\nCOPY . .\nFROM python:3.12\nCMD gunicorn x\n")
        self.assertIsNotNone(self.optional({"app": {**app, "build": {"context": ".", "target": "dev"}}, "db": db}))

    def test_image_of_the_project(self):
        """Программа для своего сервера: в compose её готовый образ и тома, а рядом исходники."""
        services = {"kuma": {"image": "louislam/uptime-kuma:2", "ports": ["3001:3001"], "volumes": ["data:/app/data"]}}
        lost = []
        self.write("package.json", '{"name": "monitor", "scripts": {"start": "node server.js"}}')
        document = {"services": services, "volumes": {"data": {}}}
        self.assertIsNone(self.plan(document, optional=True, lost=lost))
        self.assertIn("Без него не будет служб kuma и папок и томов с данными data", lost[0])
        self.assertIsNotNone(self.plan(document, optional=True, project="uptime-kuma"))
        self.write("package.json", '{"name": "uptime-kuma"}')
        self.assertIsNotNone(self.plan(document, optional=True))
        self.write("package.json", '{"name": "app", "scripts": {"start": "node server.js"}}')
        self.assertIsNone(self.plan({"services": {"x": {"image": "example/appliance"}}}, optional=True), "короткое имя — только целиком")

    def test_folders_that_are_not_code(self):
        """Готовый продукт со своей темой: package.json в ней — не приложение."""
        services = {"keycloak": {"image": "quay.io/keycloak/keycloak", "ports": ["8080:8080"], "volumes": ["./look:/opt/keycloak/themes/my"]}, "db": {"image": "postgres:18"}}
        self.write("look/package.json", "{}")
        self.write("docs/site/index.html", "x")
        self.assertIsNotNone(self.plan({"services": services}, optional=True))
        self.write("web/package.json", "{}")
        self.assertIsNone(self.plan({"services": services}, optional=True))

    def test_code_in_folders(self):
        """Backend и frontend в папках, а compose — для базы: опубликовать одну базу с её панелью было бы обманом."""
        db, admin = {"image": "postgres:18"}, {"image": "dpage/pgadmin4", "ports": ["5050:80"]}
        for name in ("backend/requirements.txt", "frontend/package.json"):
            self.write(name, "{}")
        self.assertIsNone(self.plan({"services": {"db": db, "pgadmin": admin}}, optional=True))
        self.write("db/Dockerfile", "FROM postgres:18\nCOPY init.sql /docker-entrypoint-initdb.d/\n")
        self.assertIsNone(self.plan({"services": {"db": {"build": "db"}, "pgadmin": admin}}, optional=True), "база со своими таблицами — тоже не приложение")
        self.assertIsNotNone(self.plan({"services": {"db": db, "blog": {"image": "wordpress", "ports": ["80:80"]}}}, optional=True), "WordPress и папка с темой")

    def test_code_deeper_in_folders(self):
        db = {"services": {"db": {"image": "postgres:18"}}}
        self.write("node_modules/x/package.json", "{}")
        self.write("a/b/c/d/package.json", "{}")
        self.assertIsNotNone(self.plan(db, optional=True))
        self.write("apps/web/package.json", "{}")
        self.assertIsNone(self.plan(db, optional=True))

    def test_language_without_dockerfile(self):
        """Ruby и .NET по файлам не запустить: остаётся compose, если в нём есть само приложение."""
        self.write("Gemfile", "")
        app = {"image": "ruby:3.4", "command": "bundle exec puma", "ports": ["3000:3000"]}
        self.assertIsNotNone(self.plan({"services": {"app": app, "db": {"image": "postgres:18"}}}, optional=True))
        self.assertIsNone(self.plan({"services": {"db": {"image": "postgres:18"}}}, optional=True))

    def test_own_image_and_own_code(self):
        self.write("Dockerfile", WEB)
        notes = "\n".join(self.plan({"services": {"shop": {"image": "example/shop:2", "ports": ["80:80"]}}}, project="shop")["notes"])
        self.assertIn("shop: запускаем готовый образ example/shop:2, а код из репозитория не собираем", notes)
        self.assertNotIn("код из репозитория не собираем", "\n".join(self.plan({"services": {"x": {"image": "nginx"}}}, project="shop")["notes"]))

    def test_dependencies_in_the_folder_of_the_project(self):
        self.write("package.json", "{}")
        self.write("server.js", "")
        app = {"image": "node:22", "volumes": [".:/app"], "working_dir": "/app"}
        for command, bad in ((["sh", "-c", "npm install && npm start"], True), ("yarn && yarn start", True), ("npm install -g serve", False), ("npm install serve -g && serve", False), ("node server.js", False),
                             ("cd /srv && npm install x", False), ("cd /app/web && npm install", True), ("cd web && npm ci", True)):
            document = {"services": {"app": {**app, "command": command}, "mongo": {"image": "mongo:8"}}}
            if bad:
                self.assertIn("ставит зависимости в папку проекта", "\n".join(self.reasons(document)), command)
            else:
                self.assertTrue(self.plan(document), command)


class Folders(Project):
    def test_data_do_not_turn_into_code(self):
        self.write("data/a.json", "{}")
        self.write("data/setup.py", "")
        fields = {"services": {"app": {"image": "nginx", "volumes": ["./data:/data"]}}}
        self.assertEqual(self.plan(fields)["services"]["app"]["mounts"][0]["type"], "project")
        mount = self.plan(fields, kept=["dir-data"])["services"]["app"]["mounts"][0]
        self.assertEqual((mount["type"], mount["name"]), ("volume", "dir-data"), "в томе уже лежат данные приложения")

    def test_site_nobody_built(self):
        web = {"image": "nginx", "volumes": ["./dist:/usr/share/nginx/html:ro"]}
        self.assertIn("папка сайта dist в проекте пустая", "\n".join(self.reasons({"services": {"web": web}})))
        builder = {"image": "node:22", "command": "npm run build", "volumes": ["./dist:/app/dist"]}
        self.assertTrue(self.plan({"services": {"web": web, "builder": builder}}), "папку заполняет соседняя служба")
        notes = self.plan({"services": {"web": {"image": "nginx", "volumes": ["./models:/models:ro"]}}})["notes"]
        self.assertIn("папка models в проекте пустая", "\n".join(notes))


SERVICE_KEYS = {"container_name", "image", "restart", "security_opt", "cap_drop", "cap_add", "pids_limit", "mem_limit", "user", "read_only", "command", "entrypoint", "healthcheck", "working_dir",
                "hostname", "stop_signal", "stop_grace_period", "init", "tty", "stdin_open", "environment", "depends_on", "volumes", "tmpfs", "secrets", "configs", "shm_size",
                "ulimits", "network_mode", "networks", "ports", "cgroup_parent"}


class Rendered(Project):
    """Наш compose.yml: что бы ни было в чужом файле, контейнер остаётся в своих границах."""

    def assert_safe(self, document, plan):
        self.assertLessEqual(set(document), {"name", "services", "volumes", "secrets", "configs"})
        self.assertEqual(document["name"], "shop")
        self.assertTrue(all(spec == {} for spec in document.get("volumes", {}).values()))
        root = os.path.realpath(self.root) + os.sep
        for kind in ("secrets", "configs"):
            for spec in document.get(kind, {}).values():
                self.assertEqual(set(spec), {"file"})
                self.assertTrue(spec["file"].startswith("/srv/shop/files/") or os.path.realpath(spec["file"]).startswith(root))
        for name, service in document["services"].items():
            self.assertLessEqual(set(service), SERVICE_KEYS)
            self.assertEqual(service["container_name"], f"shop_{name}")
            self.assertEqual((service["cap_drop"], service["security_opt"]), (["ALL"], ["no-new-privileges:true"]))
            self.assertLessEqual(set(service.get("cap_add", [])), set(composefile.IMAGE_CAPS))
            if plan["services"][name]["build"]:
                self.assertEqual((service["user"], service["read_only"], service["image"]), ("990:990", True, f"airlok-shop-{name}:1"))
                self.assertNotIn("cap_add", service)
            else:
                self.assertNotRegex(service["image"], r"airlok-|^[0-9a-f]+$")
            self.assertIn(service.get("network_mode", "none"), ("none",))
            self.assertLessEqual(set(service.get("networks", {})), {"default"})
            self.assertTrue(all(port.startswith("127.0.0.1:3100:") for port in service.get("ports", [])))
            for item in service.get("tmpfs", []):
                self.assertRegex(item, r"^/[^:,]*:size=\d+m,nosuid,nodev(,mode=0755,uid=990,gid=990)?$")
            for mount in service.get("volumes", []):
                self.assertNotRegex(mount["target"], r"[:,]")
                if mount["type"] == "bind":
                    self.assertTrue((os.path.realpath(mount["source"]) + os.sep).startswith(root))
                    self.assertTrue(mount["read_only"])
                else:
                    self.assertEqual(mount["type"], "volume")
                    self.assertIn(mount.get("source", ""), {"", *document.get("volumes", {})})

    def test_built_and_ready_services(self):
        self.write("Dockerfile", WEB)
        plan = self.plan({"services": {"web": {"build": ".", "image": "airlok-neighbour:1", "user": "root", "ports": ["80:3000"], "networks": ["x"], "container_name": "neighbour"},
                                       "db": {"image": "postgres:18", "user": "999", "mem_limit": "256m", "ports": ["5432:5432"], "volumes": ["data:/var/lib/postgresql"]}},
                          "volumes": {"data": {}}, "networks": {"x": {"external": True, "name": "neighbour_default"}}})
        document = self.render(plan)
        self.assert_safe(document, plan)
        web, db = document["services"]["web"], document["services"]["db"]
        self.assertEqual((web["environment"], web["ports"], web["mem_limit"]), ({"HOME": "/tmp", "PORT": "8080"}, ["127.0.0.1:3100:8080"], "512m"))
        self.assertEqual((db["user"], db["mem_limit"], db["cap_add"]), ("999", "256m", composefile.IMAGE_CAPS))
        self.assertNotIn("ports", db)

    def test_name_of_the_container_inside(self):
        """RabbitMQ держит очереди в папке со своим именем: у нового контейнера оно обязано быть прежним."""
        services = self.render(self.plan({"services": {"mq": {"image": "rabbitmq"}, "own": {"image": "rabbitmq", "hostname": "rabbit1"}}}))["services"]
        self.assertEqual({name: s["hostname"] for name, s in services.items()}, {"mq": "mq", "own": "rabbit1"})

    def test_memory_has_a_ceiling(self):
        plan = self.plan({"services": {"a": {"image": "nginx", "mem_limit": "999999g"}, "b": {"image": "nginx", "mem_limit": "1m"}, "c": {"image": "nginx"}}})
        self.assertEqual([s["mem_limit"] for s in self.render(plan)["services"].values()], ["512m", "32m", "512m"])

    def test_strange_letters_reach_docker_unchanged(self):
        value = "a\x85b\u2028c\ufeffd\x7fe 😀 é"
        plan = self.plan('services: {app: {image: nginx, environment: {A: "a\\x85b\\u2028c\\ufeffd\\x7fe 😀 é"}}}')
        self.assertEqual(self.render(plan)["services"]["app"]["environment"]["A"], value)

    def test_dollars_are_literal(self):
        self.write("app.env", "PASSWORD='a$HOME'\n")
        plan = self.plan({"services": {"app": {"image": "nginx", "env_file": "app.env", "command": "sh -c 'echo $$HOME'", "healthcheck": {"test": "test $$X"}}}})
        app = self.render(plan)["services"]["app"]
        self.assertEqual((app["environment"], app["command"], app["healthcheck"]["test"]), ({"PASSWORD": "a$$HOME"}, "sh -c 'echo $$HOME'", ["CMD-SHELL", "test $$X"]))

    def test_random_files_stay_safe(self):
        """Случайные подмены в рабочем файле: либо отказ с причиной, либо безопасный compose.yml — и никогда не сбой."""
        self.write("Dockerfile", WEB)
        self.write("conf/app.conf")
        os.symlink("/etc", os.path.join(self.root, "link"))
        base = {
            "services": {
                "web": {"build": {"context": ".", "args": {"A": "1"}}, "ports": ["80:3000"], "volumes": [".:/app", "./conf:/etc/app"], "depends_on": {"db": {"condition": "service_healthy"}},
                        "environment": ["A=1"], "secrets": ["key"], "healthcheck": {"test": ["CMD", "true"], "retries": 3}, "deploy": {"resources": {"limits": {"memory": "1g"}}}},
                "db": {"image": "postgres:18", "volumes": ["data:/data", {"type": "bind", "source": "./new", "target": "/new"}], "environment": {"P": "${P:-x}"}, "tmpfs": "/run",
                       "ulimits": {"nofile": {"soft": 1, "hard": 2}}, "labels": {"a": "b"}, "networks": {"default": {"aliases": ["x"]}}, "configs": [{"source": "c", "target": "/c"}]}},
            "volumes": {"data": {}}, "secrets": {"key": {"file": "./key"}}, "configs": {"c": {"content": "x"}}, "networks": {"default": {}}}
        nasty = [None, True, False, 0, -1, 80, 1.5, "", "host", "/", "/etc", "..", "../..", "./link", "./link/ssl", "/etc:/x", "./link:/x", "/var/run/docker.sock:/s", "x:/y:z:ro", ":", "::", "a:b",
                 "airlok-x:1", "0:0", "$", "${", "${X:-/etc}", "${X:?}", "\n", "\0", "a\x85b", "./a\x85b:/x", "9" * 400, "x" * 300, [], {}, [None], [[]], [{}], {"a": None}, {"file": "/etc/passwd"}, {"external": True},
                 {"driver_opts": {"device": "/etc"}}, {"type": "bind", "source": "/etc", "target": "/x"}, {"source": "./link", "target": "/x", "type": "bind"}]
        fields = sorted(composefile.HANDLED | composefile.IGNORED | set(composefile.FORBIDDEN) | set(composefile.NAMESPACES))
        rnd, safe = random.Random(20261225), 0

        def places(node):
            for key in list(node) if isinstance(node, dict) else range(len(node)):
                yield node, key
                if isinstance(node[key], (dict, list)):
                    yield from places(node[key])

        for _ in range(1500):
            document = copy.deepcopy(base)
            for _ in range(rnd.randint(1, 3)):
                if rnd.random() < 0.4:
                    services = [s for s in (document["services"].values() if isinstance(document.get("services"), dict) else []) if isinstance(s, dict)]
                    if services:
                        rnd.choice(services)[rnd.choice(fields)] = copy.deepcopy(rnd.choice(nasty))
                else:
                    node, key = rnd.choice(list(places(document)))
                    node[key] = copy.deepcopy(rnd.choice(nasty))
            try:
                plan = self.plan(yaml.safe_dump(document))
            except composefile.ComposeError as e:
                self.assertTrue(all(e.reasons), document)
                continue
            self.assert_safe(self.render(plan), plan)
            safe += 1
        self.assertGreater(safe, 100)


if __name__ == "__main__":
    unittest.main()
