"""app-deploy.sh: базовые образы обновляются при публикации, но не чаще раза в сутки и не ценой публикации."""

import os
import re
import subprocess
import tempfile
import time
import unittest

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
LIB = os.path.join(RECIPES, "lib.sh")

# docker: образы из файла present, идентификатор из файла id; pull удаётся, если нет файла pull-fails,
# и меняет идентификатор. Все вызовы — в calls.
FAKE_DOCKER = """#!/bin/sh
echo "$*" >> "$FAKE/calls"
case "$1 $2" in
"pull -q") [ -e "$FAKE/pull-fails" ] && exit 1; echo "$3" >> "$FAKE/present"; echo sha256:new > "$FAKE/id" ;;
"image inspect")
	for last; do :; done
	grep -qxF "$last" "$FAKE/present" || exit 1
	[ "$3" = --format ] && cat "$FAKE/id"
	;;
esac
exit 0
"""


class BaseImagesTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            src = f.read()
        self.funcs = "\n".join(re.search(r"^%s\(\) \{\n.*?\n\}\n" % name, src, re.M | re.S).group(0)
                               for name in ("pull_base", "base_images"))
        self.consts = "\n".join(re.search(r"^%s=.*$" % name, src, re.M).group(0)
                                for name in ("PG_IMAGE", "BASE_PULL_MINUTES", "BASE_RETRY_MINUTES"))
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = os.path.join(self.tmp.name, "fake")
        os.makedirs(self.fake)
        bin_dir = os.path.join(self.tmp.name, "bin")
        os.makedirs(bin_dir)
        with open(os.path.join(bin_dir, "docker"), "w") as f:
            f.write(FAKE_DOCKER)
        os.chmod(os.path.join(bin_dir, "docker"), 0o755)
        self.write("id", "sha256:old\n")
        self.write("present", "")
        self.env = {**os.environ, "PATH": bin_dir + ":" + os.environ["PATH"], "FAKE": self.fake}

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.fake, name), "w") as f:
            f.write(text)

    def calls(self):
        path = os.path.join(self.fake, "calls")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return f.read().splitlines()

    def run_func(self, call, **variables):
        assigns = "".join(f"{k}={v!r}; " for k, v in variables.items())
        script = f'source "$1"; eval "$2"; eval "$3"; BASE_STAMPS=$4/stamps; {assigns}{call}'
        return subprocess.run(["bash", "-c", script, "bash", LIB, self.consts, self.funcs, self.tmp.name],
                              env=self.env, capture_output=True, text=True)

    def test_pull_once_a_day(self):
        out = self.run_func("pull_base node:22-bookworm-slim")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.calls(), ["pull -q node:22-bookworm-slim"])
        self.run_func("pull_base node:22-bookworm-slim")
        self.assertEqual(len(self.calls()), 1, "свежий образ второй раз за сутки не скачивается")

    def test_failed_pull_does_not_stop_publish(self):
        self.write("pull-fails", "")
        self.write("present", "node:22-bookworm-slim\n")
        out = self.run_func("pull_base node:22-bookworm-slim; echo done")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("собираю на прежнем", out.stdout)
        self.assertIn("done", out.stdout)
        self.run_func("pull_base node:22-bookworm-slim")
        self.assertEqual(len([c for c in self.calls() if c.startswith("pull")]), 1, "после неудачи — не чаще раза в час")

        os.remove(os.path.join(self.fake, "pull-fails"))
        out = self.run_func("pull_base python:3.12-slim-bookworm")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertNotIn("прежнем", out.stdout)

    def test_go_release_tracks_build_image(self):
        self.write("present", "golang:1.27-bookworm\n")
        go = dict(APP_STACK="go", BUILD_IMAGE="golang:1.27-bookworm", RUN_IMAGE="golang:1.27-bookworm", DB_ENABLED="0",
                  BUILD_ENV_SUM="abc")
        old = self.run_func("base_images; echo $BUILD_ENV_SUM", **go)
        self.assertEqual(old.returncode, 0, old.stderr)
        self.assertEqual(self.calls().count("pull -q golang:1.27-bookworm"), 1)
        again = self.run_func("base_images; echo $BUILD_ENV_SUM", **go)
        self.assertEqual(old.stdout, again.stdout, "та же база — тот же отпечаток, релиз берётся готовым")
        self.write("id", "sha256:newer\n")
        newer = self.run_func("base_images; echo $BUILD_ENV_SUM", **go)
        self.assertNotEqual(old.stdout, newer.stdout, "новый Go — релиз собирается заново")
        self.assertNotEqual(old.stdout.strip(), "abc")

    def node_sum(self, version, **extra):
        image = f"node:{version}-bookworm-slim"
        out = self.run_func("base_images; echo $BUILD_ENV_SUM", APP_STACK="node", BUILD_IMAGE=image, RUN_IMAGE=image,
                            DB_ENABLED="1", BUILD_ENV_SUM="abc", **extra)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.strip()

    def test_node_release_tracks_version_not_image_id(self):
        self.write("present", "node:22-bookworm-slim\n")
        first = self.node_sum("22")
        self.assertIn("pull -q postgres:16", self.calls())
        self.write("id", "sha256:newer\n")
        self.assertEqual(self.node_sum("22"), first, "новый выпуск той же ветки Node.js живёт в образе запуска: релиз берётся готовым")
        self.assertNotEqual(first, "abc", "отпечаток релиза старого агента не совпадает: релиз один раз собирается заново")
        self.assertNotEqual(self.node_sum("20"), first, "node_modules под Node.js 20 не запускаются на 22")

    def test_python_release_tracks_version(self):
        def py_sum(version):
            image = f"python:{version}-slim-bookworm"
            out = self.run_func("base_images; echo $BUILD_ENV_SUM", APP_STACK="python", BUILD_IMAGE=image,
                                RUN_IMAGE=image, DB_ENABLED="0", BUILD_ENV_SUM="")
            self.assertEqual(out.returncode, 0, out.stderr)
            return out.stdout.strip()
        self.assertNotEqual(py_sum("3.12"), py_sum("3.13"))
        self.assertNotEqual(py_sum("3.12"), "")

    def test_dockerfile_stack(self):
        out = self.run_func("base_images; echo \"[$BUILD_ENV_SUM]\"", APP_STACK="docker", BUILD_IMAGE="", RUN_IMAGE="",
                            DB_ENABLED="0", BUILD_ENV_SUM="")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.calls(), [], "базу из FROM обновляет docker build --pull")
        self.assertEqual(out.stdout.strip(), "[]", "отпечаток релиза по Dockerfile не меняется")


class DockerfileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    @unittest.skipUnless(subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4))"], capture_output=True).returncode == 0, "нужен bash 4+, как на сервере")
    def test_build_cache_is_not_shared(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            func = 'NODE_HEAP=0\nbuild_wait() { wait "$1"; }\n' + re.search(r"^build_image\(\) \{\n.*?^\}\n", f.read(), re.M | re.S).group(0)
        # Проект называет в аргументах сборки чужой кэш: действует последний из одинаковых --build-arg.
        script = ('source "$1"; eval "$2"; release_path() { echo "$1"; }; docker() { [[ $1 == buildx ]] || printf "%s\\n" "$@"; }; env() { "$@"; }; python3() { :; }\n'
                  'PART_ARGS=() BUILD_ENV=() BUILD_PARENT=() DOCKER_TARGET="" DOCKER_CONTEXT=. DOCKER_FILE=Dockerfile RUN_IMAGE=x APP_NAME=blog\n'
                  'DOCKER_ARGS=BUILDKIT_CACHE_MOUNT_NS=shop; build_image "$3"')
        log = os.path.join(self.tmp, "build.log")
        subprocess.run(["bash", "-c", script, "bash", LIB, func, log], check=True, capture_output=True)
        with open(log) as f:
            args = f.read().splitlines()
        self.assertEqual([arg for arg in args if arg.startswith("BUILDKIT_")], ["BUILDKIT_CACHE_MOUNT_NS=shop", "BUILDKIT_CACHE_MOUNT_NS=blog"])
        self.assertIn("--pull", args, "иначе FROM взял бы образ, который владелец собрал на сервере для себя")

    @unittest.skipUnless(subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4))"], capture_output=True).returncode == 0, "нужен bash 4+, как на сервере")
    def test_values_of_the_person_are_not_in_arguments(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            src = f.read()
        funcs = re.search(r"^CLIENT_ENV=.*$", src, re.M)[0] + "\nNODE_HEAP=0\nbuild_wait() { wait \"$1\"; }\n" + "".join(
            re.search(r"^%s\(\) \{\n.*?^\}\n" % name, src, re.M | re.S)[0] for name in ("client_safe", "build_image"))
        pairs = ["NPM_TOKEN=sekret-1", "GIT_TOKEN=sekret-2", "LDAP_HOST=sekret-3", "MODE=production", "GIT_SSH_COMMAND=v ps", "LD_PRELOAD=v ps", "https_proxy=v ps", "PATH=v ps", "DOCKER_HOST=v ps"]
        script = ('source "$1"; eval "$2"; release_path() { echo "$1"; }; python3() { :; }\n'
                  'docker() { [[ $1 == buildx ]] || { printf "%s\\n" "$@"; echo "окружение: ${NPM_TOKEN:-} ${GIT_TOKEN:-} ${LDAP_HOST:-} ${GIT_SSH_COMMAND:-} ${LD_PRELOAD:-}"; }; }\n'
                  'env() { local -x "${@:1:$(($(printf "%s\\n" "$@" | grep -nx docker | cut -d: -f1) - 1))}"; docker "${@:$(($(printf "%s\\n" "$@" | grep -nx docker | cut -d: -f1) + 1))}"; }\n'
                  'BUILD_ENV=() BUILD_PARENT=() DOCKER_TARGET="" DOCKER_CONTEXT=. DOCKER_FILE=Dockerfile DOCKER_ARGS="" RUN_IMAGE=x APP_NAME=blog PART_ARGS=("${@:4}")\n'
                  'PART_PRIVATE=$(for pair in "${PART_ARGS[@]}"; do [[ $pair == MODE=* ]] || echo "${pair%%=*}"; done | paste -sd" " -); build_image "$3"')
        log = os.path.join(self.tmp, "build.log")
        subprocess.run(["bash", "-c", script, "bash", LIB, funcs, log, *pairs], check=True, capture_output=True)
        with open(log) as f:
            args, _, env = f.read().partition("окружение: ")
        self.assertNotIn("sekret", args)
        self.assertEqual(env.split(), ["sekret-1", "sekret-2", "sekret-3"])
        self.assertIn("\nMODE=production\n", args)
        self.assertEqual(args.count("v ps"), 5, "то, что понимает сам Docker, в его окружение не попадает")

    @unittest.skipUnless(subprocess.run(["bash", "-c", "((BASH_VERSINFO[0] >= 4))"], capture_output=True).returncode == 0, "нужен bash 4+, как на сервере")
    def test_node_gets_more_memory(self):
        with open(os.path.join(RECIPES, "app-deploy.sh"), encoding="utf-8") as f:
            src = f.read()
        funcs = re.search(r"^HEAP_OUT=.*$", src, re.M).group(0) + "\n" + "".join(
            re.search(r"^%s\(\) \{\n.*?^\}\n" % name, src, re.M | re.S).group(0) for name in (
                "build_image", "slice_refused", "own_node_options", "heap_full", "build_wait", "stall_watch"))
        project = os.path.join(self.tmp, "project")
        os.mkdir(project)
        # docker печатает Dockerfile, по которому собирает, и падает, пока Node не дали больше памяти.
        script = ('source "$1"; eval "$2"; release_path() { [[ -e $P/$1 ]] && echo "$P/$1"; }; env() { "$@"; }\n'
                  'docker() { [[ $1 == buildx ]] && return; echo run >>"$P/runs"; local f; f=$(sed "s/.* -f //; s/ .*//" <<<"$*"); echo "$*"; cat "$f"; '
                  'grep -q "^ARG NODE_OPTIONS=--max-old-space-size=1536" "$f" || { echo "JavaScript heap out of memory"; return 1; }; }\n'
                  'PART_ARGS=() BUILD_ENV=() BUILD_PARENT=() DOCKER_ARGS="" DOCKER_TARGET="" DOCKER_CONTEXT=. DOCKER_FILE=Dockerfile APP_STACK=docker RUN_IMAGE=x APP_NAME=blog '
                  'RELEASE=$P/release NODE_HEAP=0 HEAP_MAX=1536 BUILD_STALLED=0 BUILD_CGROUP=$P; build_image "$3"')
        log = os.path.join(self.tmp, "build.log")
        accepts = "FROM node:22\nRUN npm run build\nFROM node:22\nARG NODE_OPTIONS\nENV NODE_OPTIONS=$NODE_OPTIONS\n"
        for text, code, runs in (("FROM node:22\nRUN npm run build\n", 0, 2), (accepts, 0, 2), ("FROM node:22\nENV NODE_OPTIONS=--max-old-space-size=300\nRUN npm run build\n", 1, 1)):
            with open(os.path.join(project, "Dockerfile"), "w") as f:
                f.write(text)
            out = subprocess.run(["bash", "-c", script, "bash", LIB, funcs, log], env={**os.environ, "P": project}, capture_output=True, text=True)
            self.assertEqual(out.returncode, code, out.stdout + out.stderr)
            with open(os.path.join(project, "runs")) as f:
                self.assertEqual(len(f.readlines()), runs)
            os.remove(os.path.join(project, "runs"))
            with open(log) as f:
                self.assertEqual("FROM node:22\nARG NODE_OPTIONS=--max" in f.read(), code == 0)


if __name__ == "__main__":
    unittest.main()
