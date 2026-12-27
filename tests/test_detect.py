"""Определение стека и манифест без airlok.yml: python3 -m unittest discover tests

Случаи те же, что у сборщика хостинга Airlok: проект должен публиковаться одинаково.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "recipes"))

from detect import (BERRY_VERSIONS, BUN_SETUP, COREPACK_ENV, DEFAULT_GO, DEFAULT_NODE, DEFAULT_PYTHON, LATEST_BERRY_LOCK,  # noqa: E402
                    NODE_VERSIONS, NPM_INSTALL, DetectError, Package, berry_install, bun_setup, detect, drop_outside_links,
                    fits_node, imported_modules, PY_COMPILE, reusable_install, runtime_warnings, shell_exec, static_output)
from dockerfile import DockerfileError, guess_port, with_node_options  # noqa: E402
from manifest import ManifestError, parse, parse_env_example  # noqa: E402


def project(files, links=None):
    root = tempfile.mkdtemp()
    for name, text in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    for name, target in (links or {}).items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(target, path)
    return root


class DetectTest(unittest.TestCase):
    def check(self, files, **want):
        plan = detect(project(files))
        for key, value in want.items():
            self.assertEqual(plan[key], value, key)

    def test_stacks(self):
        self.check({"index.html": "<h1>hi</h1>"}, stack="static", framework="HTML", build="")
        self.check({"package.json": '{"scripts":{"start":"vite","build":"vite build"},"devDependencies":{"vite":"^6"}}',
                    ".nvmrc": "v20.11.0\n"},
                   stack="static", framework="Vite", node="20", install=NPM_INSTALL, build="npm run build", output="dist")
        self.check({"package.json": '{"dependencies":{"next":"15"},"engines":{"node":">=24"}}'},
                   stack="nextjs", node="24", build="npm run build")
        self.check({"package.json": '{"scripts":{"start":"node server.js"},"dependencies":{"express":"5"}}'},
                   stack="node", framework="Express", node=DEFAULT_NODE, start="node server.js", kind="web")
        self.check({"package.json": '{"scripts":{"build":"nest build","start":"nest start","start:prod":"node dist/main"},'
                                    '"dependencies":{"@nestjs/core":"11"}}'},
                   framework="NestJS", build="npm run build", start="node dist/main")
        self.check({"package.json": '{"main":"bot.js","dependencies":{"telegraf":"4"}}', "bot.js": ""},
                   stack="node", kind="worker", start="node bot.js")

    def test_python(self):
        self.check({"requirements.txt": "fastapi==0.115\nuvicorn[standard]\n", ".python-version": "3.11.9\n",
                    "app/main.py": "from fastapi import FastAPI\n\napi: FastAPI = FastAPI(title='x')\n"},
                   stack="python", framework="FastAPI", python="3.11",
                   start="uvicorn app.main:api --host 0.0.0.0 --port 8080 --proxy-headers --forwarded-allow-ips '*'")
        plan = detect(project({"requirements.txt": "Flask>=3\n", "app.py": "import flask\napp = flask.Flask(__name__)\n"}))
        self.assertEqual(plan["start"], "gunicorn app:app --bind 0.0.0.0:8080 --workers 2 --access-logfile -")
        self.assertIn("pip install --disable-pip-version-check gunicorn", plan["install"],
                      "сервер приложений ставится, если проект его не указал")
        self.assertNotIn("--no-cache-dir", plan["install"], "пакеты берутся из кэша сборки приложения")
        self.check({"pyproject.toml": '[project]\ndependencies = ["Django>=5", "gunicorn"]\n', "manage.py": "",
                    "mysite/wsgi.py": "application = None\n", "runtime.txt": "python-3.13.1"},
                   framework="Django", python="3.13",
                   start="gunicorn mysite.wsgi:application --bind 0.0.0.0:8080 --workers 2 --access-logfile -")
        self.check({"requirements.txt": "aiogram==3\n", "bot.py": ""},
                   kind="worker", framework="бот (aiogram)", start="python bot.py", python=DEFAULT_PYTHON)

    def test_go(self):
        build = "mkdir -p .airlok && go build -trimpath -ldflags='-s -w' -o .airlok/app "
        # Как PonchesDev/favicon-uploader: программа в cmd/, рядом Dockerfile и тесты.
        self.check({"go.mod": "module favicon-uploader\n\ngo 1.27.0\n\nrequire (\n\tgo.uber.org/zap v1.28.0\n)\n", "go.sum": "",
                    "Dockerfile": "FROM golang:1.27-alpine\n", "cmd/uploader/main.go": "package main\n",
                    "internal/config/config.go": "package config\n", "internal/config/config_test.go": "package config\n"},
                   stack="go", framework="Go", kind="web", go="1.27", install="go mod download",
                   build=build + "./cmd/uploader", start="/app/.airlok/app")
        self.check({"go.mod": "module shop\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.10.0\n", "main.go": "package main\n",
                    "package.json": '{"devDependencies":{"vite":"6"}}'},
                   stack="go", framework="Gin", go=DEFAULT_GO, install="", build=build + ".")
        self.check({"go.mod": "module bot\n\ngo 1.26\n\nrequire gopkg.in/telebot.v4 v4.0.0\n", "go.sum": "", "vendor/modules.txt": "",
                    "bot.go": "package main\n"},
                   kind="worker", framework="бот (gopkg.in/telebot)", go=DEFAULT_GO, install="")
        self.check({"go.mod": "module bot\n\ngo 1.27\n\nrequire (\n\tgithub.com/go-telegram-bot-api/telegram-bot-api/v5 v5.5.1\n"
                              "\tgithub.com/labstack/echo/v4 v4.12.0\n)\n", "main.go": "package main\n"},
                   kind="web", framework="Echo")
        plan = detect(project({"go.mod": "module x\n\ngo 1.27\n"}), build_command="go build -o bin/srv ./srv",
                      run_command="./bin/srv", go="1.25")
        self.assertEqual((plan["build"], plan["start"], plan["go"]), ("go build -o bin/srv ./srv", "./bin/srv", "1.25"))

    def test_go_errors(self):
        for files, want in (({"go.mod": "module x\n\ngo 1.30\n", "main.go": "package main\n"}, "требует Go 1.30"),
                            ({"go.mod": "module x\n", "x.go": "package x\n", "x_test.go": "package main\n"}, "package main"),
                            ({"go.mod": "module x\n", "cmd/api/main.go": "package main\n", "cmd/worker/main.go": "package main\n"},
                             "./cmd/api, ./cmd/worker")):
            with self.assertRaisesRegex(DetectError, want.replace(".", "\\.")):
                detect(project(files))
        with self.assertRaisesRegex(DetectError, "run.command"):
            detect(project({"go.mod": "module x\n"}), build_command="go build ./...")
        with self.assertRaisesRegex(DetectError, "runtime.go"):
            detect(project({"go.mod": "module x\n", "main.go": "package main\n"}), go="1.20")
        with self.assertRaisesRegex(DetectError, "go.mod"):
            detect(project({"main.go": "package main\n"}), stack="go")

    def test_js_frameworks(self):
        vite = '"devDependencies":{"vite":"7"'
        self.check({"package.json": '{"scripts":{"build":"vite build"},' + vite + ',"@sveltejs/kit":"2","@sveltejs/adapter-node":"5"}}'},
                   stack="node", framework="SvelteKit", start="PROTOCOL_HEADER=x-forwarded-proto node build", bun=False)
        self.check({"package.json": '{"scripts":{"build":"vite build"},' + vite + ',"@sveltejs/kit":"2","@sveltejs/adapter-static":"3"}}'},
                   stack="static", framework="SvelteKit", output="build")
        self.check({"package.json": '{"scripts":{"build":"nuxt build"},"dependencies":{"nuxt":"4"}}'},
                   stack="node", framework="Nuxt", start="node .output/server/index.mjs")
        self.check({"package.json": '{"scripts":{"build":"nuxt generate"},"dependencies":{"nuxt":"4"}}'},
                   stack="static", framework="Nuxt", output=".output/public")
        self.check({"package.json": '{"scripts":{"build":"vite build","start":"node .output/server/index.mjs"},'
                                    '"dependencies":{"@tanstack/react-start":"1"}}'},
                   stack="node", framework="TanStack Start", start="node .output/server/index.mjs")
        self.check({"package.json": '{"scripts":{"build":"vite build"},"dependencies":{"@tanstack/react-start":"1","nitro":"3"}}'},
                   stack="node", framework="TanStack Start", start="node .output/server/index.mjs")
        self.check({"package.json": '{"scripts":{"build":"react-router build"},"devDependencies":{"@react-router/dev":"7"}}',
                    "react-router.config.ts": "export default { ssr: false }\n"},
                   stack="static", framework="React Router", output="build/client")
        self.check({"package.json": '{"scripts":{"build":"astro build","start":"astro dev"},"dependencies":{"astro":"5","@astrojs/node":"9"}}'},
                   stack="node", framework="Astro", start="node ./dist/server/entry.mjs")
        self.check({"package.json": '{"scripts":{"build":"astro build"},"dependencies":{"astro":"5"}}'},
                   stack="static", framework="Astro", output="dist")

    def test_js_framework_problems(self):
        for pkg, want in (('{"scripts":{"build":"vite build"},"devDependencies":{"@sveltejs/kit":"2","@sveltejs/adapter-auto":"6"}}', "adapter-node"),
                          ('{"scripts":{"build":"vite build"},"dependencies":{"@tanstack/react-start":"1"}}', "nitro"),
                          ('{"scripts":{"build":"react-router build"},"devDependencies":{"@react-router/dev":"7"}}', "@react-router/serve"),
                          ('{"scripts":{"build":"astro build"},"dependencies":{"astro":"5","@astrojs/vercel":"8"}}', "@astrojs/node")):
            root = project({"package.json": pkg})
            with self.assertRaisesRegex(DetectError, want):
                detect(root)
            self.assertEqual(detect(root, run_command="node server.js")["start"], "node server.js")

    def test_bun(self):
        frozen = BUN_SETUP + " && bun install --frozen-lockfile"
        self.check({"bun.lock": "{}", "package.json": '{"scripts":{"build":"vite build"},"devDependencies":{"vite":"7"}}'},
                   stack="static", bun=True, install=frozen)
        self.check({"bun.lockb": "x", "package-lock.json": "{}", "package.json": '{"scripts":{"build":"vite build"},"devDependencies":{"vite":"7"}}'},
                   bun=False, install=NPM_INSTALL)
        self.check({"bun.lock": "{}", "src/app.ts": "", "package.json": '{"module":"src/app.ts","dependencies":{"hono":"4"}}'},
                   stack="node", start="bun run src/app.ts", install=frozen)
        self.check({"bun.lock": "{}", "index.ts": "", "package.json": "{}"}, stack="node", start="bun run index.ts")
        self.check({"src/index.ts": "", "package.json": '{"dependencies":{"elysia":"1"}}'},
                   framework="Elysia", start="bun run src/index.ts", install=BUN_SETUP + " && bun install")
        self.check({"package.json": '{"scripts":{"start":"bun run server.ts"}}'}, bun=True, start="bun run server.ts")
        self.check({"package.json": '{"scripts":{"start":"node bun/server.js"}}'}, bun=False)

    def test_package_manager_spec(self):
        for spec, want in (("yarn@4.5.0", ("yarn", "4.5.0")), ("yarn@4.5.0+sha512.837566d2abc0", ("yarn", "4.5.0")),
                           ("pnpm@10.18.3", ("pnpm", "10.18.3")), ("pnpm@11.0.0-rc.1", ("pnpm", "11.0.0-rc.1")),
                           ("bun@1.2.0", ("bun", "1.2.0")), ("npm@10.9.2", ("npm", "10.9.2"))):
            name, version, warning = Package({"packageManager": spec}).manager()
            self.assertEqual((name, version), want, spec)
            self.assertEqual(warning, "", spec)
        for spec in ("yarn@4; rm -rf /", "yarn@latest", "pnpm@^10", "yarn@4", "yarn@4.5.0 && id", "deno@2.0.0", "yarn@4.5.0\n",
                     "yarn@4.5.0+sha512.$(id)", "yarn@https://example.com/yarn.js", "yarn@４.5.0", {"name": "yarn"}, 4):
            name, version, warning = Package({"packageManager": spec}).manager()
            self.assertEqual(name + version, "", spec)
            self.assertIn("packageManager в package.json не разобрать", warning)
        self.assertEqual(Package({}).manager(), ("", "", ""))

    def test_package_managers(self):
        berry = '# This file is generated by running "yarn install" inside your project.\n\n__metadata:\n  version: 8\n  cacheKey: 10c0\n'
        classic = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n"

        def express(extra=""):
            return '{"scripts":{"start":"node server.js","build":"tsc"},"dependencies":{"express":"5"}' + extra + "}"

        plan = detect(project({"package.json": express(',"packageManager":"yarn@4.5.0"'), "yarn.lock": berry}))
        self.assertEqual(plan["install"], berry_install(""))
        self.assertIn("corepack enable --install-directory /app/.airlok/corepack/bin yarn", plan["install"])
        self.assertIn("yarn install --immutable", plan["install"])
        self.assertNotIn("corepack install -g", plan["install"])
        self.assertTrue(plan["corepack"])
        self.assertEqual(plan["manager"], "yarn")
        self.assertEqual(runtime_warnings(plan), [])
        self.assertTrue(plan["install"].startswith(COREPACK_ENV + " && "), "сборка идёт в том же запуске, что установка")

        self.check({"package.json": express(), "yarn.lock": berry, ".yarnrc.yml": "nodeLinker: node-modules\n"},
                   install=berry_install("4.13.0"), corepack=True)
        plan = detect(project({"package.json": express(), "yarn.lock": berry.replace("version: 8", "version: 42")}))
        self.assertEqual(plan["install"], berry_install(BERRY_VERSIONS[LATEST_BERRY_LOCK]))
        self.assertEqual(len(runtime_warnings(plan)), 1)

        self.check({"package.json": express(), "yarn.lock": classic}, install=NPM_INSTALL, manager="yarn", corepack=False)
        self.assertIn("npx --yes yarn@1.22.22 install --frozen-lockfile", NPM_INSTALL)
        self.check({"package.json": express(',"packageManager":"yarn@1.22.19"'), "yarn.lock": classic},
                   install="npx --yes yarn@1.22.19 install --frozen-lockfile")

        self.check({"package.json": express(), "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}, install=NPM_INSTALL, manager="pnpm")
        store = '--store-dir "${AIRLOK_CACHE:-/tmp}/pnpm-store" --package-import-method copy'
        self.assertIn("npx --yes pnpm@9.15.9 install --frozen-lockfile " + store, NPM_INSTALL, "хранилище pnpm — в кэше сборки")
        self.check({"package.json": express(',"packageManager":"pnpm@10.18.3+sha512.abc0"'), "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"},
                   install="npx --yes pnpm@10.18.3 install --frozen-lockfile " + store)
        self.check({"package.json": express(',"packageManager":"pnpm@10.18.3"'), "package-lock.json": "{}"}, install=NPM_INSTALL, manager="")

        plan = detect(project({"package.json": express(',"packageManager":"pnpm@10; id"'), "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}))
        self.assertEqual(plan["install"], NPM_INSTALL)
        self.assertEqual(len(runtime_warnings(plan)), 1)
        self.assertIn("менеджер пакетов выбран по lock-файлу", runtime_warnings(plan)[0])

        self.check({"package.json": '{"packageManager":"bun@1.2.0","scripts":{"start":"bun run server.ts"}}', "bun.lock": "{}"},
                   install=bun_setup("1.2.0") + " && bun install --frozen-lockfile")
        self.assertIn("bun@1.4.4", BUN_SETUP)

    def test_errors(self):
        for files in ({"README.md": "# hi"}, {"requirements.txt": "requests\n", "main.py": ""},
                      {"package.json": '{"dependencies":{"lodash":"4"}}'}):
            with self.assertRaises(DetectError, msg=files):
                detect(project(files))
        with self.assertRaises(DetectError):
            detect(project({"index.html": ""}), kind="worker")
        with self.assertRaises(DetectError):
            detect(project({"package.json": "{}"}), stack="node", node="18")

    def test_python_without_requirements(self):
        # Бот из одного main.py, рядом — чужие исходники, которые бот не импортирует.
        plan = detect(project({
            "main.py": "import asyncio, os\nimport sqlite3\nfrom aiogram import Bot, Dispatcher, F\n"
                       "from aiogram.filters import Command\nfrom handlers.start import router\nfrom . import x\n",
            "handlers/__init__.py": "",
            "handlers/start.py": "from dotenv import load_dotenv\nfrom handlers import common\n",
            "handlers/common.py": "import PIL.Image as Image\nimport telegram\n",
            "telegram-bot-api/td/gen.py": "import some_vendored_thing\n",
        }))
        self.assertEqual((plan["stack"], plan["kind"], plan["framework"], plan["start"]),
                         ("python", "worker", "бот (aiogram)", "python main.py"))
        self.assertIn("pip install --disable-pip-version-check 'aiogram' 'pillow' 'python-dotenv' 'python-telegram-bot'",
                      plan["install"])

        plan = detect(project({"app.py": "from flask import Flask\napp = Flask(__name__)\n"}))
        self.assertEqual(plan["framework"], "Flask")
        self.assertIn("'flask'", plan["install"])
        self.assertIn("pip install --disable-pip-version-check gunicorn", plan["install"], "сервер приложений ставим сами")

        with self.assertRaisesRegex(DetectError, "mysterylib.*requirements.txt"):
            detect(project({"bot.py": "import aiogram\nimport mysterylib\n"}))
        self.assertEqual(detect(project({"index.html": "", "server.py": "import http.server\n"}))["stack"], "static",
                         "index.html важнее случайного скрипта")

    def test_imported_modules(self):
        src = ("import os, sys as system\nimport xml.etree.ElementTree as ET\nfrom a.b import c\n  import lazy  # comment\n"
               "from . import rel\nfrom .x import y\n# import commented\nimport (bad)\n")
        self.assertEqual(imported_modules(src), ["os", "sys", "xml", "a", "lazy", "bad"])

    def test_go_directive_is_minimum(self):
        for directive, want in {"1.21": DEFAULT_GO, "1.25": DEFAULT_GO, "1.26.3": DEFAULT_GO, "1.27.2": "1.27"}.items():
            files = {"go.mod": f"module x\n\ngo {directive}\n", "main.go": "package main\n"}
            self.assertEqual(detect(project(files))["go"], want, directive)
        with self.assertRaisesRegex(DetectError, "требует Go 1\\.28"):
            detect(project({"go.mod": "module x\n\ngo 1.28\n", "main.go": "package main\n"}))

    def test_unknown_project_says_why(self):
        for name, want in (("pom.xml", "только по Dockerfile"), ("compose.yml", "только готовые образы.*app\\.stack: compose"), ("README.md", "не удалось понять")):
            with self.assertRaisesRegex(DetectError, want):
                detect(project({name: "services: {db: {image: mysql}}\n"}))
        with self.assertRaisesRegex(DetectError, "на PHP .* только по Dockerfile"):
            detect(project({"artisan": "", "composer.json": "{}", "package.json": '{"scripts": {"build": "vite build"}, "devDependencies": {"vite": "7"}}'}))

    def test_fits_node(self):
        cases = {
            "": ["20", "22", "24", "26"], "20": ["20"], "v20.11.0": ["20"], "20.x": ["20"], "=20": ["20"], "^20": ["20"],
            "~22.1": ["22"], ">=20": ["20", "22", "24", "26"], ">= 22": ["22", "24", "26"], ">=20.19": ["20", "22", "24", "26"],
            ">20": ["22", "24", "26"], ">20.1": ["20", "22", "24", "26"], "^20.19.0 || >=22.12.0": ["20", "22", "24", "26"],
            "^20 || ^24": ["20", "24"], ">=20 <23": ["20", "22"], "<21": ["20"], "<22.0.0": ["20"], "<22.5": ["20", "22"],
            "<=22": ["20", "22"], "18 - 22": ["20", "22"], "*": ["20", "22", "24", "26"], "x": ["20", "22", "24", "26"],
            "lts/*": ["20", "22", "24", "26"], "lts/jod": ["22"], "LTS/Iron": ["20"], "node": ["20", "22", "24", "26"], "18": [],
            ">=26": ["26"], ">=28": [], "lts/lithium": ["26"], "^18.0.0 || ^19.0.0": [], "какая-то ерунда": ["20", "22", "24", "26"],
            ">=20.0.0-rc.1 || 22.x-beta": ["20", "22", "24", "26"],
        }
        for spec, want in cases.items():
            self.assertEqual([v for v in NODE_VERSIONS if fits_node(v, spec)], want, spec)

    def test_node_version(self):
        def package(engines=""):
            return json.dumps({"scripts": {"start": "node server.js"}, **({"engines": {"node": engines}} if engines else {})})
        for files, want in (
            ({"package.json": package(">=20")}, DEFAULT_NODE),
            ({"package.json": package("^20.19.0 || >=22.12.0")}, DEFAULT_NODE),
            ({"package.json": package("^20 || ^24")}, "24"),
            ({"package.json": package(">= 24")}, "24"),
            ({"package.json": package(">= 26.2.0")}, "26"),
            ({"package.json": package("<=20")}, "20"),
            ({"package.json": package("20.x")}, "20"),
            ({".nvmrc": "# версия для nvm\nv24.1.0\n", "package.json": package(">=20")}, "24"),
            ({".nvmrc": "lts/iron\n", "package.json": package()}, "20"),
            ({".nvmrc": "18\n", "package.json": package("^24")}, "24"),
            ({"package.json": package("^18")}, DEFAULT_NODE),
            ({".nvmrc": "lts/*\n", "package.json": package(">=24")}, "24"),
            ({".nvmrc": "node\n", "package.json": package("20.x")}, "20"),
            ({".nvmrc": "lts/hydrogen\n", "package.json": package("^24")}, "24"),
            ({".nvmrc": "lts/*\n", "package.json": package()}, DEFAULT_NODE),
            ({".nvmrc": ">=20\n", "package.json": package("^20")}, "20"),
            ({"package.json": package(24)}, "24"),
            ({"package.json": '{"scripts":{"start":"node server.js"},"engines":["node >=20"]}'}, DEFAULT_NODE),
        ):
            self.assertEqual(detect(project(files))["node"], want, files)

    def test_runtime_warnings(self):
        self.assertEqual(runtime_warnings({"stack": "node", "node": DEFAULT_NODE, "python": "", "go": ""}), [])
        self.assertEqual(runtime_warnings({"stack": "static", "node": "20", "python": "", "go": "", "install": "", "build": ""}), [],
                         "статике без сборки Node не нужен")
        w = runtime_warnings(detect(project({"package.json": '{"scripts":{"start":"node server.js"},"engines":{"node":"20.x"}}'})))
        self.assertEqual(len(w), 1)
        self.assertIn("Node.js 20 больше не получает исправлений безопасности (поддержка закончилась 30.04.2026)", w[0])
        self.assertEqual(len(runtime_warnings(detect(project({"go.mod": "module x\n", "main.go": "package main\n"}), go="1.25"))), 1)
        self.assertEqual(len(runtime_warnings(detect(project({"requirements.txt": "flask\n", "app.py": "app = Flask(__name__)\n"}),
                                                     python="3.10"))), 1)

    def test_python_version_from_requires_python(self):
        for spec, want in {">=3.14": "3.14", ">=3.10,<4.0": DEFAULT_PYTHON, "~=3.13": "3.13", "==3.11.*": "3.11",
                           "<4.0,>=3.14": "3.14", ">=3.8": DEFAULT_PYTHON}.items():
            files = {"pyproject.toml": f'[project]\nrequires-python = "{spec}"\ndependencies = ["fastapi"]\n', "main.py": "app = FastAPI()\n"}
            self.assertEqual(detect(project(files))["python"], want, spec)
        with self.assertRaises(DetectError):
            detect(project({"pyproject.toml": '[project]\nrequires-python = ">=3.15"\n', "main.py": ""}))

    def test_static_output(self):
        root = project({"dist/index.html": "", "public/favicon.ico": ""})
        self.assertEqual(static_output(root, "", True), "dist")
        self.assertEqual(static_output(project({"index.html": ""}), "", False), ".")
        with self.assertRaises(DetectError):
            static_output(root, "build", True)


class DockerfileTest(unittest.TestCase):
    GO = {"go.mod": "module x\n", "main.go": "package main\n"}

    def setUp(self):
        # Приложение, которое уже работает по Dockerfile: новые из compose запускаются целиком (test_parts.py).
        os.environ["AIRLOK_BUILT_AS"] = "docker"
        self.addCleanup(os.environ.pop, "AIRLOK_BUILT_AS", None)

    def test_dockerfile_wins_over_files(self):
        values = parse(None, project({**self.GO, "Dockerfile": "FROM scratch\n"}))
        self.assertEqual((values["APP_STACK"], values["APP_KIND"], values["DOCKER_FILE"], values["DOCKER_CONTEXT"]),
                         ("docker", "web", "Dockerfile", ""))

    def test_explicit_stack_cancels_dockerfile(self):
        values = parse({"version": 1, "app": {"stack": "go"}}, project({**self.GO, "Dockerfile": "FROM scratch\n"}))
        self.assertEqual(values["APP_STACK"], "go")

    def test_running_app_keeps_its_build(self):
        os.environ["AIRLOK_BUILT_AS"] = "files"
        root = project({**self.GO, "Dockerfile": "FROM scratch\n"})
        self.assertEqual(parse(None, root)["APP_STACK"], "go", "Dockerfile мог лежать в проекте давно и не быть рабочим")
        values = parse({"version": 1, "build": {"dockerfile": "Dockerfile"}}, root)
        self.assertEqual(values["APP_STACK"], "docker", "явная просьба важнее")
        self.assertEqual(parse({"version": 1, "app": {"stack": "docker"}}, root)["APP_STACK"], "docker")

    def test_stack_docker_needs_dockerfile(self):
        with self.assertRaisesRegex(ManifestError, "нет Dockerfile"):
            parse({"version": 1, "app": {"stack": "docker"}}, project(self.GO))
        with self.assertRaisesRegex(ManifestError, "нет файла docker/x"):
            parse({"version": 1, "build": {"dockerfile": "docker/x"}}, project(self.GO))
        with self.assertRaisesRegex(ManifestError, "путь внутри проекта"):
            parse({"version": 1, "build": {"dockerfile": "../x"}}, project({**self.GO, "Dockerfile": "FROM scratch\n"}))

    def test_compose_service(self):
        compose = """
services:
  bot:
    build:
      context: ./srv
      dockerfile: docker/App
      target: prod
      args: {FLAVOR: full, FROM_ENV: "${FROM_ENV}"}
    ports: ["127.0.0.1:9000:3000"]
    environment:
      DATABASE_URL: postgres://x
      REQUIRED_KEY: ${REQUIRED_KEY:?нужен ключ}
      LOG_LEVEL: info
      WITH_DEFAULT: ${WITH_DEFAULT:-yes}
      OTHER: ${SOMETHING}
  db: {image: "postgres:16"}
  cache: {image: "redis:7"}
"""
        values = parse(None, project({"compose.yml": compose, "srv/docker/App": "FROM scratch\n", "srv/x": "1"}))
        self.assertEqual((values["DOCKER_CONTEXT"], values["DOCKER_FILE"], values["DOCKER_TARGET"], values["DOCKER_PORT"]),
                         ("srv", "srv/docker/App", "prod", 3000))
        self.assertEqual(values["DB_ENABLED"], 1, "Postgres из compose.yml — это база приложения")
        self.assertEqual(values["DOCKER_ARGS"], "FLAVOR=full", "значение из окружения в манифесте неизвестно")
        self.assertEqual(values["DOCKER_DEFAULTS"], "LOG_LEVEL=info\nWITH_DEFAULT=yes")
        self.assertIn("REQUIRED_KEY", values["ENV_NAMES"].split())
        self.assertNotIn("DATABASE_URL", values["ENV_NAMES"].split())
        self.assertIn("cache", values["DOCKER_WARNINGS"])

    def test_compose_names_its_own_database(self):
        compose = """
services:
  postgres:
    image: postgres:17-alpine
    container_name: shop-postgres
    environment:
      POSTGRES_USER: ${PG_USER:-postgres}
      POSTGRES_PASSWORD: ${PG_SECRET:-postgres}
      POSTGRES_DB: shop
  mysql: {image: "mysql:8"}
  app:
    build: .
    env_file: .env
    environment:
      SHOP_POSTGRES_HOST: postgres
      SHOP_POSTGRES_PORT: 5433
      SHOP_POSTGRES_USER: ${PG_USER:-postgres}
      SHOP_POSTGRES_PASSWORD: ${SHOP_POSTGRES_PASSWORD:?нужен пароль}
      SHOP_POSTGRES_DATABASE: shop
      SHOP_POSTGRES_SSL_MODE: disable
      SECRET_COPY: ${PG_SECRET:-postgres}
      ADMIN_USER: postgres
      ASYNC_URL: postgresql+asyncpg://${PG_USER}:${PG_SECRET}@shop-postgres:5432/shop?ssl=disable
      SPRING_DATASOURCE_URL: jdbc:postgresql://postgres:5432/shop
      OUTSIDE_URL: postgres://u:p@db.example.ru:5432/x
      MYSQL_HOST: mysql
      MYSQL_PASSWORD: root
"""
        example = "DATABASE_URL=postgresql+psycopg://postgres:postgres@postgres/shop  # local\nLOG_LEVEL=info\n"
        values = parse(None, project({"compose.yml": compose, "Dockerfile": "FROM scratch\n", ".env.example": example}))
        self.assertEqual(values["DOCKER_DB_NAMES"], "postgres shop-postgres")
        self.assertEqual(values["DOCKER_DB_ENV"].splitlines(), [
            "ASYNC_URL=postgresql+asyncpg://app:{password}@shop-postgres:5432/app?ssl=disable",
            "DATABASE_URL=postgresql+psycopg://app:{password}@postgres:5432/app",
            "SECRET_COPY={password}",
            "SHOP_POSTGRES_DATABASE=app",
            "SHOP_POSTGRES_PASSWORD={password}",
            "SHOP_POSTGRES_PORT=5432",
            "SHOP_POSTGRES_USER=app",
            "SPRING_DATASOURCE_URL=jdbc:postgresql://postgres:5432/app",
        ])
        self.assertNotIn("SHOP_POSTGRES_PASSWORD", values["ENV_NAMES"].split(), "пароль своей базы рецепт знает сам")

    def test_compose_with_ready_image_of_the_project(self):
        app = "image: example.ru/shop:latest, environment: {DATABASE_URL: 'postgres://u:p@db:5432/shop', APP_SECRET: '${APP_SECRET:?нужен}'}"
        base = "  db: {image: 'postgres:16'}\n  mail: {image: mailhog/mailhog, ports: ['8025:8025']}\n"
        files = {"compose.yml": f"services:\n{base}  worker: {{{app}}}\n  web: {{{app}, ports: ['80:3000']}}\n", "Dockerfile": "FROM scratch\n"}
        values = parse(None, project(files))
        self.assertEqual((values["APP_STACK"], values["DOCKER_PORT"], values["DB_ENABLED"]), ("docker", 3000, 1))
        self.assertEqual(values["DOCKER_DB_ENV"], "DATABASE_URL=postgres://app:{password}@db:5432/app")
        self.assertIn("APP_SECRET", values["ENV_NAMES"].split())
        for change in ({"compose.yml": f"services:\n{base}"}, {"compose.yml": f"services:\n{base}  a: {{{app}}}\n  b: {{{app.replace('shop:', 'admin:')}}}\n"}):
            values = parse(None, project({**files, **change}))
            self.assertEqual((values["DOCKER_PORT"], values["DB_ENABLED"]), (0, 0), "чей это сервис, не понять: только Dockerfile")

    def test_compose_with_two_builds(self):
        compose = "services:\n  a: {build: ./a}\n  b: {build: ./b}\n"
        with self.assertRaisesRegex(ManifestError, "несколько собираемых сервисов"):
            parse(None, project({"compose.yml": compose, "a/Dockerfile": "FROM scratch\n", "b/Dockerfile": "FROM scratch\n"}))
        same = "services:\n  migrate: {build: .}\n  web: {build: ., ports: ['8000:8000']}\n"
        values = parse(None, project({"compose.yml": same, "Dockerfile": "FROM scratch\n"}))
        self.assertEqual(values["DOCKER_PORT"], 8000, "одна сборка у двух сервисов: берём сервис с портом")

    def test_base_built_by_the_project(self):
        """Свою базу за приложение не принимаем, а чего в чистой базе не будет, говорим."""
        app = {"package.json": '{"scripts": {"start": "node server.js"}, "dependencies": {"express": "4"}}', "server.js": ""}
        for image in ("mysql:8", "redis:7", "pgvector/pgvector:pg16"):
            self.assertEqual(parse(None, project({**app, "compose.yml": "services:\n  db: {build: ./db}\n", "db/Dockerfile": f"FROM {image}\n"}))["APP_STACK"], "node", image)
        compose = "services:\n  web: {build: .}\n  db: {build: ./db}\n"
        for text, said in (("FROM postgres:16\nCOPY init.sql /docker-entrypoint-initdb.d/\n", "вместо сервиса db из compose.yml будет чистая база Airlok, без таблиц"), ("FROM redis:7\n", "сервис db (redis:7) из compose.yml Airlok не запускает"),
                           ("FROM pgvector/pgvector:pg16\n", "сервис db (pgvector/pgvector:pg16) из compose.yml Airlok не запускает"), ("FROM postgres:16\n", "")):
            values = parse({"version": 1, "app": {"stack": "docker"}}, project({"compose.yml": compose, "Dockerfile": "FROM scratch\n", "db/Dockerfile": text}))
            self.assertIn(said, values["DOCKER_WARNINGS"])
            self.assertEqual("Airlok" in values["DOCKER_WARNINGS"], bool(said), text)
            self.assertEqual(values["DB_ENABLED"], int("postgres:" in text), text)

    def test_services_that_are_not_bases(self):
        docker = {"version": 1, "app": {"stack": "docker"}}
        compose = "services:\n  app: {build: .}\n  db: {image: 'postgres:16'}\n  backup: {build: ./backup}\n"
        for text, command in (("FROM postgres:16\nCOPY b.sh /\nCMD [\"/b.sh\"]\n", ""), ("FROM postgres:16\nCOPY b.sh /\n", ", command: /b.sh")):
            files = {"compose.yml": compose.replace("./backup}", "./backup" + command + "}"), "Dockerfile": "FROM scratch\n", "backup/Dockerfile": text}
            self.assertNotIn("backup", parse(docker, project(files))["DOCKER_WARNINGS"], "служба копий — не база")
        own = "services:\n  donats: {build: ., image: 'donats:latest'}\n  redis: {image: 'redis:7'}\n"
        warning = parse(docker, project({"compose.yml": own, "Dockerfile": "FROM scratch\n"}))["DOCKER_WARNINGS"]
        self.assertTrue("сервис redis" in warning and "donats" not in warning, warning)

    def test_tables_the_project_adds(self):
        compose = "services:\n  web: {build: .}\n  db: {image: 'postgres:16', volumes: ['./init.sql:/docker-entrypoint-initdb.d/init.sql:ro']}\n"
        values = parse({"version": 1, "app": {"stack": "docker"}}, project({"compose.yml": compose, "Dockerfile": "FROM scratch\n", "init.sql": ""}))
        self.assertEqual(values["DB_ENABLED"], 1)
        self.assertIn("вместо сервиса db из compose.yml будет чистая база Airlok", values["DOCKER_WARNINGS"])

    def test_compose_outside_project(self):
        for build in ("../x", "/etc", "https://github.com/a/b.git"):
            with self.assertRaises(ManifestError, msg=build):
                parse(None, project({"compose.yml": f"services:\n  a: {{build: '{build}'}}\n", "Dockerfile": "FROM scratch\n"}))

    def test_links_outside_project(self):
        outside = project({"secret": "x", "Dockerfile": "FROM scratch\n"})
        compose = "services:\n  a: {build: {context: ctx, dockerfile: ../Dockerfile}}\n"
        for target in (outside, "../..", "sub/../.."):
            with self.assertRaisesRegex(ManifestError, "ссылка за пределы проекта", msg=target):
                parse(None, project({"compose.yml": compose, "Dockerfile": "FROM scratch\n", "sub/x": "1"}, {"ctx": target}))
        with self.assertRaisesRegex(ManifestError, "ссылка за пределы проекта"):
            parse(None, project({"compose.yml": "services:\n  a: {build: ./srv}\n", "srv/x": "1"},
                                {"srv/Dockerfile": os.path.join(outside, "Dockerfile")}))
        with self.assertRaisesRegex(ManifestError, "ссылка за пределы проекта"):
            parse({"version": 1, "build": {"dockerfile": "docker/App"}}, project(self.GO, {"docker/App": os.path.join(outside, "Dockerfile")}))

    def test_links_inside_project(self):
        compose = "services:\n  a: {build: {context: ctx}}\n"
        values = parse(None, project({"compose.yml": compose, "sub/Dockerfile": "FROM scratch\n"}, {"ctx": "sub"}))
        self.assertEqual((values["DOCKER_CONTEXT"], values["DOCKER_FILE"]), ("ctx", "ctx/Dockerfile"))
        values = parse({"version": 1, "build": {"dockerfile": "Dockerfile"}}, project({"docker/App": "FROM scratch\n"}, {"Dockerfile": "docker/App"}))
        self.assertEqual(values["DOCKER_FILE"], "Dockerfile")

    def test_broken_compose_is_skipped(self):
        values = parse(None, project({"compose.yml": "services: [\n", **self.GO}))
        self.assertEqual(values["APP_STACK"], "go")

    def test_run_port(self):
        values = parse({"version": 1, "run": {"port": 5000}}, project({"Dockerfile": "FROM scratch\n"}))
        self.assertEqual(values["DOCKER_PORT"], 5000)

    def test_guess_port(self):
        cases = [({"ExposedPorts": {"3000/tcp": {}}}, 3000), ({"ExposedPorts": {"53/udp": {}}}, 8080),
                 ({"Cmd": ["uvicorn", "app:app"]}, 8000), ({"Cmd": ["uvicorn", "app:app", "--port", "9000"]}, 9000),
                 ({"Entrypoint": ["gunicorn", "--bind", "0.0.0.0:7000"]}, 7000), ({}, 8080),
                 ({"ExposedPorts": {"80/tcp": {}, "443/tcp": {}}}, 80)]
        for config, want in cases:
            self.assertEqual(guess_port(config), want, config)


class ReusableInstallTest(unittest.TestCase):
    """Когда node_modules и .venv прошлой сборки годятся следующей: установку задают только файлы
    зависимостей с закреплёнными версиями (и схема Prisma — её отпечаток идёт в ключ)."""

    def node(self, pkg, extra=None, lock="package-lock.json"):
        files = {"package.json": json.dumps(pkg), **(extra or {})}
        if lock:
            files[lock] = "{}"
        return reusable_install(project(files), "node")

    def test_node(self):
        plain = {"scripts": {"build": "vite build", "start": "node server.js", "prestart": "x"},
                 "dependencies": {"express": "^5", "lodash": "npm:lodash@4"}, "devDependencies": {"vite": "7"},
                 "overrides": {"foo": {"bar": "1.0.0"}}}
        self.assertEqual(self.node(plain), "")
        for stack in ("nextjs", "static"):
            self.assertEqual(reusable_install(project({"package.json": json.dumps(plain), "yarn.lock": ""}), stack), "", stack)
        for script in ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "dependencies"):
            self.assertIsNone(self.node({**plain, "scripts": {script: "x"}}), script)
        self.assertIsNone(self.node({**plain, "workspaces": ["packages/*"]}))
        self.assertIsNone(self.node({**plain, "workspaces": {"packages": []}}))
        self.assertIsNone(self.node(plain, {"pnpm-workspace.yaml": "packages: []\n"}))
        for spec in ("file:../lib", "link:./x", "portal:./x", "workspace:*", "patch:left-pad@1#./patches/x.patch"):
            self.assertIsNone(self.node({"dependencies": {"x": spec}}), spec)
            self.assertIsNone(self.node({"devDependencies": {"x": spec}}), spec)
            self.assertIsNone(self.node({"optionalDependencies": {"x": spec}}), spec)
            self.assertIsNone(self.node({"overrides": {"y": {"x": spec}}}), spec)
            self.assertIsNone(self.node({"resolutions": {"x": spec}}), spec)
            self.assertIsNone(self.node({"pnpm": {"overrides": {"x": spec}}}), spec)
        self.assertIsNone(self.node({"pnpm": {"patchedDependencies": {"x@1": "patches/x.patch"}}}))
        self.assertIsNone(self.node({"patchedDependencies": {"x@1": "patches/x.patch"}}), "так правки задаёт Bun")
        self.assertIsNone(self.node({"dependencies": {"x": 1}}), "чего не понять — того не повторяем")
        self.assertIsNone(self.node({"scripts": "x"}))
        self.assertIsNone(reusable_install(project({"package.json": "{", "package-lock.json": "{}"}), "node"))
        self.assertIsNone(reusable_install(project({"package.json": "[]", "package-lock.json": "{}"}), "node"))
        self.assertIsNone(reusable_install(project({"index.html": ""}), "static"))

    def test_node_needs_lock(self):
        for lock in ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"):
            self.assertEqual(self.node({}, lock=lock), "", lock)
        self.assertIsNone(self.node({"dependencies": {"x": "^1"}}, lock=None), "без lock-файла каждая установка берёт свежие версии")
        root = project({"package.json": "{}", "real.json": "{}"}, {"package-lock.json": "real.json"})
        self.assertIsNone(reusable_install(root, "node"), "lock-файл-ссылка не в счёт")
        os.makedirs(os.path.join(root, "yarn.lock"))
        self.assertIsNone(reusable_install(root, "node"), "и каталог тоже")

    def test_prisma(self):
        def key(files, pkg=None, links=None):
            pkg = pkg or {"dependencies": {"@prisma/client": "6"}}
            return reusable_install(project({"package.json": json.dumps(pkg), "package-lock.json": "{}", **files}, links), "node")

        base = key({"prisma/schema.prisma": "model A {}", "prisma/migrations/1/migration.sql": "x"})
        self.assertTrue(base, "схема Prisma — в ключе снимка")
        self.assertEqual(base, key({"prisma/schema.prisma": "model A {}", "prisma/migrations/1/migration.sql": "x", "src/a.ts": "1"}))
        self.assertNotEqual(base, key({"prisma/schema.prisma": "model B {}", "prisma/migrations/1/migration.sql": "x"}))
        self.assertNotEqual(base, key({"prisma/schema.prisma": "model A {}", "prisma/migrations/1/migration.sql": "y"}),
                            "каталог prisma/ — целиком")
        self.assertNotEqual(base, key({"prisma/schema.prisma": "model A {}", "prisma/migrations/1/migration.sql": "x",
                                       "prisma.config.ts": "export default {}"}))
        self.assertNotEqual(key({"schema.prisma": "a"}, {"devDependencies": {"prisma": "6"}}),
                            key({"schema.prisma": "b"}, {"devDependencies": {"prisma": "6"}}))
        self.assertEqual(key({"schema.prisma": "a"}, {"dependencies": {"x": "1"}}), "", "без Prisma схема не читается")
        custom = {"dependencies": {"@prisma/client": "6"}, "prisma": {"schema": "db/schema.prisma"}}
        self.assertNotEqual(key({"db/schema.prisma": "a"}, custom), key({"db/schema.prisma": "b"}, custom), "путь из package.json")
        custom_dir = {"dependencies": {"@prisma/client": "6"}, "prisma": {"schema": "./db/"}}
        self.assertNotEqual(key({"db/a.prisma": "a"}, custom_dir), key({"db/a.prisma": "b"}, custom_dir))
        for schema in ("../schema.prisma", "/etc/schema.prisma", "db/../../x", 5, ""):
            self.assertIsNone(key({}, {"dependencies": {"@prisma/client": "6"}, "prisma": {"schema": schema}}), schema)
        outside = project({"schema.prisma": "secret"})
        self.assertIsNone(key({}, links={"prisma": outside}), "по ссылкам наружу не ходим")
        self.assertIsNone(key({}, links={"schema.prisma": os.path.join(outside, "schema.prisma")}))
        linked = key({"prisma/schema.prisma": "a"}, links={"prisma/up": outside})
        self.assertEqual(linked, key({"prisma/schema.prisma": "a"}), "ссылка внутри каталога пропускается")
        many = {f"prisma/m/{i}.sql": "" for i in range(1001)}
        self.assertIsNone(key(many), "больше 1000 файлов — снимок не используется")

    def python(self, requirements, extra=None):
        return reusable_install(project({"requirements.txt": requirements, **(extra or {})}), "python")

    def test_python(self):
        self.assertEqual(self.python("# web\nflask==3.1.1 ; python_version >= '3.10'  # нужен\nFlask-Login[extra,x] == 0.6.3\n"
                                     "requests[socks]===2.32.4 \\\n    --hash=sha256:abc --hash sha256:def\n\n"
                                     "-i https://pypi.example.com/simple\n--index-url https://x/simple\n"
                                     "--extra-index-url https://y/simple\n--trusted-host y\n--prefer-binary\n--only-binary :all:\n"
                                     "--no-binary lxml\n--pre\r\n", {"pyproject.toml": "[tool.ruff]\n"}), "")
        for line in ("flask", "flask>=3", "flask~=3.1", "flask==3.*", "flask==3.1,<4", "flask!=3", "flask==3.1 extra",
                     "-r base.txt", "--requirement base.txt", "-c constraints.txt", "-e .", "-e git+https://x/y.git#egg=y",
                     "--find-links ./wheels", "-f ./wheels", "./libs/pkg", "/opt/pkg.whl", "pkg @ file:///opt/pkg.whl",
                     "git+https://github.com/x/y@main", "pkg @ https://example.com/pkg.tar.gz", "../shared", "--hash-bogus"):
            self.assertIsNone(self.python("flask==3.1.1\n" + line + "\n"), line)
        self.assertIsNone(reusable_install(project({"pyproject.toml": "[project]\nname='x'\n"}), "python"),
                          "pip install . ставит сам проект")
        self.assertIsNone(reusable_install(project({"app.py": "import flask\n"}), "python"), "пакеты из импортов — без версий")
        self.assertIsNone(reusable_install(project({"r.txt": "flask==3.1.1\n"}, {"requirements.txt": "r.txt"}), "python"))

    def test_other_stacks(self):
        self.assertIsNone(reusable_install(project({"go.mod": "module x\n", "go.sum": ""}), "go"))
        self.assertIsNone(reusable_install(project({"Dockerfile": "FROM x\n", "package.json": "{}", "package-lock.json": "{}"}), "docker"))

    def test_command(self):
        script = os.path.join(os.path.dirname(__file__), "..", "recipes", "detect.py")
        ok = subprocess.run([sys.executable, script, "reusable-install", project({"requirements.txt": "flask==3.1.1\n"}), "python"],
                            capture_output=True, text=True)
        self.assertEqual((ok.returncode, ok.stdout), (0, "\n"))
        no = subprocess.run([sys.executable, script, "reusable-install", project({"requirements.txt": "-e .\n"}), "python"])
        self.assertEqual(no.returncode, 1)
        pkg = '{"dependencies":{"prisma":"6"}}'
        prisma = subprocess.run([sys.executable, script, "reusable-install", project({"package.json": pkg, "yarn.lock": "",
                                 "schema.prisma": "x"}), "node"], capture_output=True, text=True)
        self.assertEqual(prisma.returncode, 0)
        self.assertRegex(prisma.stdout, r"^[0-9a-f]{64}\n$")

    def test_build_prefix(self):
        berry = "__metadata:\n  version: 8\n"
        express = '{"scripts":{"start":"node server.js","build":"tsc"},"dependencies":{"express":"5"}}'
        self.assertEqual(parse(None, project({"package.json": express, "yarn.lock": berry}))["BUILD_PREFIX"], COREPACK_ENV,
                         "отдельный запуск сборки видит Yarn, который поставила установка")
        bun = parse(None, project({"package.json": express, "bun.lock": "{}"}))["BUILD_PREFIX"]
        self.assertEqual(bun, "export PATH=/app/.airlok/bun/node_modules/.bin:$PATH")
        self.assertTrue(BUN_SETUP.endswith(bun), "то же, что оставляет установка Bun")
        self.assertEqual(parse(None, project({"package.json": express, "package-lock.json": "{}"}))["BUILD_PREFIX"], "")
        self.assertEqual(parse(None, project({"go.mod": "module x\n", "main.go": "package main\n"}))["BUILD_PREFIX"], "")

    def test_build_compile(self):
        flask = {"requirements.txt": "flask==3.1.1\n", "app.py": "import flask\napp = flask.Flask(__name__)\n"}
        values = parse(None, project(flask))
        self.assertEqual(values["BUILD_COMPILE"], PY_COMPILE, "после снимка байткод кода проекта собирается отдельно")
        self.assertTrue(values["BUILD_INSTALL"].endswith(" && " + PY_COMPILE))
        self.assertEqual(parse(None, project({"package.json": '{"scripts":{"start":"node a.js"}}'}))["BUILD_COMPILE"], "")


class DropLinksTest(unittest.TestCase):
    def test_drops_links_outside(self):
        outside = project({"secret": "x"})
        root = project({"sub/file": "1", "file": "2"}, {
            "etc": outside, "up": "../..", "sub/up": "../../x", "abs": "/", "chain": "etc/secret",
            "inside": "sub/file", "sub/back": "../file", "dir": "sub", "dangling": "sub/missing",
        })
        root_abs = os.path.join(root, "self")
        os.symlink(os.path.join(root, "file"), root_abs)
        self.assertEqual(drop_outside_links(root), ["abs", "chain", "etc", "self", "sub/up", "up"])
        for kept in ("inside", "sub/back", "dir", "dangling"):
            self.assertTrue(os.path.islink(os.path.join(root, kept)), kept)
        self.assertEqual(sorted(os.listdir(root)), ["dangling", "dir", "file", "inside", "sub"])

    def test_command_lists_dropped(self):
        script = os.path.join(os.path.dirname(__file__), "..", "recipes", "detect.py")
        root = project({"a": "1"})
        out = subprocess.run([sys.executable, script, "drop-links", root], capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout, "", "без ссылок наружу — ни строчки")
        for i in range(25):
            os.symlink("/", os.path.join(root, f"l{i:02d}"))
        out = subprocess.run([sys.executable, script, "drop-links", root], capture_output=True, text=True, check=True)
        self.assertTrue(out.stdout.startswith("l00, l01, "), out.stdout)
        self.assertTrue(out.stdout.endswith("l19 и ещё 5\n"), out.stdout)
        self.assertEqual(os.listdir(root), ["a"])


class ManifestTest(unittest.TestCase):
    def test_data_folder(self):
        values = parse({"version": 1, "capabilities": {"data": {"enabled": True}}}, project({"go.mod": "module x\n", "main.go": "package main\n"}))
        self.assertEqual(values["DATA_ENABLED"], 1)
        self.assertEqual(parse(None, project({"go.mod": "module x\n", "main.go": "package main\n"}))["DATA_ENABLED"], 0)
        with self.assertRaisesRegex(ManifestError, "у статического сайта"):
            parse({"version": 1, "capabilities": {"data": {"enabled": True}}}, project({"index.html": "<html>"}))

    def with_settings(self, settings, data, files):
        with mock.patch.dict(os.environ, {"AIRLOK_RUN_SETTINGS": json.dumps(settings)}):
            return parse(data, project(files))

    def test_run_settings_win(self):
        docker = {"Dockerfile": "FROM node:22\nEXPOSE 3000\n"}
        file = {"version": 1, "run": {"port": 8000}, "capabilities": {"data": {"enabled": True}}}
        values = self.with_settings({}, file, docker)
        self.assertEqual([values[k] for k in ("DOCKER_PORT", "DATA_PATHS", "FILE_PORT", "FILE_DATA", "OWN_PORT")], [8000, "/data", 8000, 1, 0])
        values = self.with_settings({"port": 3001, "data": "/app/data"}, file, docker)
        self.assertEqual([values[k] for k in ("DOCKER_PORT", "DATA_PATHS", "FILE_PORT", "FILE_DATA", "OWN_PORT")], [3001, "/data /app/data", 8000, 1, 3001])
        values = self.with_settings({"data": "/app/data"}, None, docker)
        self.assertEqual((values["DATA_ENABLED"], values["DATA_PATHS"], values["FILE_DATA"]), (1, "/app/data", 0))
        values = self.with_settings({"data": "/data"}, file, docker)
        self.assertEqual(values["DATA_PATHS"], "/data")

    def test_run_settings_are_checked_again(self):
        for bad in ({"data": "/etc"}, {"port": 70000}, {"memory": 1}, [1]):
            with self.assertRaises(ManifestError, msg=str(bad)):
                self.with_settings(bad, None, {"go.mod": "module x\n", "main.go": "package main\n"})

    def test_run_settings_do_not_fit(self):
        site = {"index.html": "<html>"}
        values = self.with_settings({"data": "/app/data"}, None, site)
        self.assertEqual((values["APP_STACK"], values["DATA_ENABLED"], values["DATA_PATHS"]), ("static", 0, ""))
        self.assertIn("постоянная папка из настроек запуска не нужна: это сайт из готовых файлов", values["RUNTIME_WARNINGS"])
        with self.assertRaisesRegex(ManifestError, "у статического сайта"):
            self.with_settings({"data": "/app/data"}, {"version": 1, "capabilities": {"data": {"enabled": True}}}, site)
        uploads = {"version": 1, "capabilities": {"uploads": {"enabled": True, "allowed": ["png"]}}}
        with self.assertRaisesRegex(ManifestError, "уже лежат загрузки"):
            self.with_settings({"data": "/data/uploads"}, uploads, {"go.mod": "module x\n", "main.go": "package main\n"})

    def test_without_manifest(self):
        values = parse(None, project({"requirements.txt": "flask\n", "app.py": "app = Flask(__name__)\n"}))
        self.assertEqual(values["APP_STACK"], "python")
        self.assertEqual(values["APP_NAME"], "", "имя даст дашборд или папка проекта")
        self.assertEqual(values["APP_DOMAIN"], "", "адрес выдаст рецепт")
        self.assertEqual((values["DB_ENABLED"], values["UPLOADS_ENABLED"]), (0, 0))
        values = parse({"version": 1, "runtime": {"go": "1.26"}}, project({"go.mod": "module x\n", "main.go": "package main\n"}))
        self.assertEqual((values["APP_STACK"], values["GO_VERSION"]), ("go", "1.26"))
        self.assertEqual(values["RUNTIME_WARNINGS"], "")
        values = parse({"version": 1, "runtime": {"go": "1.25"}}, project({"go.mod": "module x\n", "main.go": "package main\n"}))
        self.assertIn("Go 1.25 больше не получает исправлений безопасности", values["RUNTIME_WARNINGS"])

    def test_manifest_overrides_detection(self):
        values = parse({"version": 1, "app": {"name": "shop", "stack": "node", "domain": "Shop.Example.ru"},
                        "run": {"command": "node dist/server.js"}, "runtime": {"node": "20"}},
                       project({"package.json": "{}"}))
        self.assertEqual((values["APP_DOMAIN"], values["RUN_CMD"], values["NODE_VERSION"]),
                         ("shop.example.ru", "exec node dist/server.js", "20"))
        # Такой домен разошёлся бы с записанным в nginx, и занятый показался бы свободным.
        with self.assertRaises(ManifestError):
            parse({"version": 1, "app": {"domain": "shop.example.ru\n"}}, project({"package.json": "{}"}))

    def test_env_from_example(self):
        # Как .env.example у PonchesDev/favicon-uploader; правила те же, что у сборщика хостинга.
        example = ("LISTEN_ADDR=:8080\nPORT=8080\n\nS3_BUCKET=\nS3_ACCESS_KEY=\nS3_SECRET_KEY=your-secret-key\n\n"
                   "# По умолчанию https://storage.yandexcloud.net/<S3_BUCKET>.\nPUBLIC_BASE_URL=\n# CACHE_CONTROL=\n"
                   "export MAX_FILE_SIZE_MB=\"10\" # мегабайты\n\n# Токен, минимум 16 символов\nUPLOAD_TOKEN=\n")
        files = {"go.mod": "module x\n", "main.go": "package main\n", ".env.example": example}
        values = parse(None, project(files))
        self.assertEqual((values["ENV_NAMES"], values["ENV_HINTS"]), ("", "S3_BUCKET S3_ACCESS_KEY S3_SECRET_KEY UPLOAD_TOKEN"),
                         "пустое значение и заглушка — подсказка, а не блокировка; «по умолчанию», значение и комментарий — не нужны")
        values = parse({"version": 1, "env": {"UPLOAD_TOKEN": {"required": False}, "ADMIN_ID": "Telegram id администратора"}},
                       project(files))
        self.assertEqual((values["ENV_NAMES"], values["ENV_HINTS"]), ("ADMIN_ID", "S3_BUCKET S3_ACCESS_KEY S3_SECRET_KEY"),
                         "airlok.yml важнее .env.example")

    def test_env_example_placeholders(self):
        got = parse_env_example("BOT_TOKEN=PASTE_TELEGRAM_BOT_TOKEN_HERE\nPANEL_URL=https://YOUR_PANEL_HOST\n"
                                "PANEL_TOKEN=replace_with_panel_api_token\nTIMEZONE=Europe/Moscow\nCISPAY_API_BASE=https://api.cispay.app\n")
        self.assertEqual([v["name"] for v in got if v["required"]], ["BOT_TOKEN", "PANEL_URL", "PANEL_TOKEN"])
        values = parse(None, project({"bot.py": "import aiogram\n", ".env.example": "BOT_TOKEN=PASTE_TELEGRAM_BOT_TOKEN_HERE\n"}))
        self.assertEqual((values["ENV_NAMES"], values["ENV_HINTS"]), ("", "BOT_TOKEN"), ".env.example выкатку не останавливает")

    def test_env_spec(self):
        root = project({"go.mod": "module x\n", "main.go": "package main\n"})
        values = parse({"version": 1, "env": {"S3_BUCKET": "Бакет", "SECRET": {"secret": True},
                                              "LIMIT": {"default": "10"}, "REGION": {"default": "ru", "required": True}}}, root)
        self.assertEqual(values["ENV_NAMES"], "S3_BUCKET SECRET REGION", "без default — обязательная")
        self.assertEqual(parse({"version": 1, "env": ["A", "B"]}, root)["ENV_NAMES"], "A B", "список — все обязательные")
        values = parse({"version": 1, "capabilities": {"database": {"enabled": True}}},
                       project({"go.mod": "module x\n", "main.go": "package main\n", ".env.example": "DATABASE_URL=\nDEBUG=\n"}))
        self.assertEqual(values["ENV_HINTS"], "DEBUG", "DATABASE_URL задаёт рецепт, когда заводит базу сам")
        values = parse({"version": 1, "env": {"SENTRY_AUTH_TOKEN": {"secret": True, "build": True},
                                              "NEXT_PUBLIC_DEBUG": {"default": "0", "build": False}, "API_URL": "Адрес API"}}, root)
        self.assertEqual((values["ENV_BUILD"], values["ENV_NO_BUILD"]), ("SENTRY_AUTH_TOKEN", "NEXT_PUBLIC_DEBUG"),
                         "без build решает имя: это делает сборка по файлам переменных")
        for env in ({"A": {"unknown": 1}}, {"A": {"required": "yes"}}, {"A": {"build": "yes"}}, 5, ["lower"], {"PORT": "порт"}):
            with self.assertRaises(ManifestError, msg=env):
                parse({"version": 1, "env": env}, root)

    def test_health(self):
        root = project({"index.html": ""})
        self.assertEqual(parse({"version": 1}, root)["HEALTH_PATH"], "", "без run.health проверяется главная")
        self.assertEqual(parse({"version": 1, "run": {"health": "/api/health?full=1"}}, root)["HEALTH_PATH"], "/api/health?full=1")

    def test_release_and_cron(self):
        root = project({"requirements.txt": "fastapi\n", "main.py": "app = FastAPI()\n"})
        values = parse({"version": 1}, root)
        self.assertEqual((values["RELEASE_CMD"], values["CRON_JOBS"]), ("", "[]"))
        values = parse({"version": 1, "run": {"release": " alembic upgrade head "},
                        "capabilities": {"cron": [{"name": "дайджест", "schedule": "0 9 * * 1-5", "command": "python digest.py"}]}},
                       root)
        self.assertEqual(values["RELEASE_CMD"], "alembic upgrade head")
        self.assertEqual(json.loads(values["CRON_JOBS"]),
                         [{"name": "дайджест", "schedule": "0 9 * * 1-5", "command": "python digest.py", "timeout_min": 10}])
        with self.assertRaisesRegex(ManifestError, "дайджест"):
            parse({"version": 1, "capabilities": {"cron": [{"name": "дайджест", "schedule": "0 9", "command": "x"}]}}, root)
        static = project({"index.html": ""})
        for data in ({"version": 1, "run": {"release": "npm run migrate"}},
                     {"version": 1, "capabilities": {"cron": [{"schedule": "@daily", "command": "node a.js"}]}}):
            with self.assertRaisesRegex(ManifestError, "статического сайта", msg=data):
                parse(data, static)
        self.assertEqual(parse({"version": 1, "capabilities": {"cron": []}}, static)["CRON_JOBS"], "[]")

    def test_rejects(self):
        root = project({"index.html": ""})
        for data in ({"version": 2},
                     {"version": 1, "app": {"stack": "php"}},
                     {"version": 1, "run": {"command": "node a.js\nrm -rf /"}},
                     {"version": 1, "build": {"output": "../etc"}},
                     {"version": 1, "run": {"health": "healthz"}},
                     {"version": 1, "run": {"health": "//evil.example/x"}},
                     {"version": 1, "run": {"health": "/a b"}},
                     {"version": 1, "capabilities": {"database": {"enabled": True}}}):
            with self.assertRaises(ManifestError, msg=data):
                parse(data, root)


class ShellExecTest(unittest.TestCase):
    def test_simple_commands(self):
        for command, want in {
            "node server.js": "exec node server.js",
            "/app/server": "exec /app/server",
            "./bin/run --x=1": "exec ./bin/run --x=1",
            "npm start": "exec npm start",
            "  node server.js": "  exec node server.js",
            "PROTOCOL_HEADER=x-forwarded-proto node build": "PROTOCOL_HEADER=x-forwarded-proto exec node build",
            """A=1 B="x y" C='p;q' node build""": """A=1 B="x y" C='p;q' exec node build""",
            "FOO=$BAR node build": "FOO=$BAR exec node build",
            "uvicorn main:app --forwarded-allow-ips '*'": "exec uvicorn main:app --forwarded-allow-ips '*'",
            "streamlit run app.py --server.port ${PORT:-1}": "exec streamlit run app.py --server.port ${PORT:-1}",
            'node -e "a(); b && c | d"': 'exec node -e "a(); b && c | d"',
            "node x\\;y": "exec node x\\;y",
            "node server.js 2>&1": "exec node server.js 2>&1",
            "node server.js > /tmp/log": "exec node server.js > /tmp/log",
        }.items():
            self.assertEqual(shell_exec(command), want, command)

    def test_left_as_is(self):
        for command in (
            "", "   ", "FOO=1", "FOO=1 BAR=2 ",
            "exec node server.js", "FOO=1 exec node server.js",
            "a && b", "a || b", "a; b", "a | b", "a &", "(a)", "{ a; }", "a\nb",
            "mkdir -p x && exec frankenphp php-server",
            "node $(cat file)", "node `cat file`", 'node "$(cat file)"', "FOO=$(cat f) node x",
            'node "unclosed', "node 'unclosed", "$BIN --flag", '"my app" --flag',
            "2>&1 node x", "> log node x", "a &> log",
            "cd sub", ". ./env", "export A=1", "ulimit -n 100", "time node x", "if", "! a", "[[ a ]]",
        ):
            self.assertIsNone(shell_exec(command), command)

    def test_start_script(self):
        pkg = lambda scripts: '{"scripts":{%s}}' % scripts  # noqa: E731
        for files, want in (
            ({"package.json": pkg('"start":"node server.js"')}, "node server.js"),
            ({"package.json": pkg('"start":"NODE_OPTIONS=--max-old-space-size=256 node server.js"')},
             "NODE_OPTIONS=--max-old-space-size=256 node server.js"),
            ({"package.json": pkg('"start":"prisma migrate deploy && node server.js"')}, "npm start"),
            ({"package.json": pkg('"prestart":"node gen.js","start":"node server.js"')}, "npm start"),
            ({"package.json": pkg('"poststart":"node gen.js","start":"node server.js"')}, "npm start"),
            ({"package.json": pkg('"start":"node server.js --v=$npm_package_version"')}, "npm start"),
            ({"package.json": pkg('"start":"node server.js"'), "server.js": "console.log(process.env.npm_package_version)\n"}, "npm start"),
            ({"package.json": pkg('"start":"node server.js"'), "node_modules/x/i.js": "process.env.npm_package_version\n"}, "node server.js"),
        ):
            self.assertEqual(detect(project(files))["start"], want, files)


class NodeOptionsTest(unittest.TestCase):
    """Копия Dockerfile, в которой шаги RUN видят NODE_OPTIONS."""

    def test_only_node_stages(self):
        self.assertEqual(with_node_options("FROM node:22 AS web\nRUN npm run build\nFROM golang:1.26\nRUN go build\nFROM scratch\n", "--x=1"),
                         "FROM node:22 AS web\nARG NODE_OPTIONS=--x=1\nRUN npm run build\nFROM golang:1.26\nRUN go build\nFROM scratch\n")

    def test_continuations_and_comments(self):
        text = "ARG V=22\n# FROM x\nfrom \\\n  node:$V\n\nRUN set -e; \\\n  # FROM y\n  yarn build\n"
        self.assertEqual(with_node_options(text, "--x=1"), text.replace("node:$V\n", "node:$V\nARG NODE_OPTIONS=--x=1\n"))

    def test_heredoc_is_not_dockerfile(self):
        text = "FROM node:22\nRUN <<EOF cat >a.py\nfrom os import path\nEOF\nRUN npm run build\n"
        self.assertEqual(with_node_options(text, "--x=1").count("ARG NODE_OPTIONS=--x=1"), 1)

    def test_own_script_gets_it_everywhere(self):
        self.assertEqual(with_node_options("FROM a\nRUN ./build.sh\nFROM b", "--x=1"), "FROM a\nARG NODE_OPTIONS=--x=1\nRUN ./build.sh\nFROM b\nARG NODE_OPTIONS=--x=1\n")

    def test_does_not_stay_in_image(self):
        build, final = "FROM node:22 AS build\nRUN npm run build\n", "FROM node:22\nARG NODE_OPTIONS\nENV NODE_OPTIONS=$NODE_OPTIONS\nRUN npm ci\n"
        self.assertEqual(with_node_options(build + final, "--x=1"), build.replace("build\n", "build\nARG NODE_OPTIONS=--x=1\n", 1) + final)
        self.assertEqual(with_node_options(final, "--x=1"), final)

    def test_other_escape(self):
        with self.assertRaises(DockerfileError):
            with_node_options("# escape=`\nFROM node\n", "--x=1")


if __name__ == "__main__":
    unittest.main()
