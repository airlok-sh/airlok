"""Отчёт об ИИ-агенте на сервере: python3 -m unittest discover tests"""
import base64
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RECIPES = os.path.join(os.path.dirname(__file__), "..", "recipes")
sys.path.insert(0, RECIPES)

import aiagent  # noqa: E402


class RemoteStateTest(unittest.TestCase):
    def test_running(self):
        self.assertEqual(aiagent.remote_state("active", "Remote Control connected · 0 sessions"), "running")

    def test_waits_for_answer_on_first_run(self):
        self.assertEqual(aiagent.remote_state("active", "...\nEnable Remote Control? (y/n) "), "answer")
        self.assertEqual(aiagent.remote_state("active", "❯ 1. Yes, I trust this folder\n  2. No, exit"), "answer")

    def test_restarting_and_stopped(self):
        self.assertEqual(aiagent.remote_state("activating", ""), "restarting")
        for state in ("inactive", "failed", ""):
            self.assertEqual(aiagent.remote_state(state, ""), "stopped", state)


class LoginTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(aiagent.parse_login('{"loggedIn": true, "authMethod": "claude.ai"}'), "yes")
        self.assertEqual(aiagent.parse_login('{"loggedIn": false, "authMethod": "none"}'), "no")

    def test_unclear_answer_is_unknown(self):
        for out in ("", "Not logged in", '{"loggedIn": "yes"}', "[]", None):
            self.assertEqual(aiagent.parse_login(out), "unknown", out)


class ReportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.conf = os.path.join(tmp.name, "ai.env")
        self.cache = os.path.join(tmp.name, "cache.json")
        self.calls = []
        patches = [
            mock.patch.object(aiagent, "home_dir", return_value=tmp.name),
            mock.patch.object(aiagent, "service_active", return_value="active"),
            mock.patch.object(aiagent, "screen_text", return_value="Remote Control connected"),
            mock.patch.object(aiagent, "tool_version", side_effect=self.version),
            mock.patch.object(aiagent, "login_state", side_effect=self.login),
            mock.patch.object(aiagent, "claude_latest", side_effect=self.latest),
            mock.patch.object(aiagent, "projects", return_value=[{"name": "shop"}]),
            mock.patch.object(aiagent, "rules_sha", return_value=None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def version(self, home, name):
        self.calls.append(name)
        return {"claude": "2.1.296", "codex": "0.60.1"}.get(name)

    def login(self, home):
        self.calls.append("login")
        return "yes"

    latest_version = None

    def latest(self):
        self.calls.append("latest")
        return self.latest_version

    def write_conf(self, text):
        with open(self.conf, "w", encoding="utf-8") as f:
            f.write(text)

    def test_no_agent_no_report(self):
        self.assertEqual(aiagent.report(self.conf, self.cache), {})

    def test_report(self):
        self.write_conf("# ИИ-агент\nAI_TOOLS=claude,gemini\nAI_SUDO=0\nAI_BYPASS=1\n")
        r = aiagent.report(self.conf, self.cache, now=1000)
        self.assertEqual(r, {"tools": {"claude": "2.1.296", "gemini": None}, "sudo": False, "bypass": True, "mode": "bypassPermissions",
                             "projects": [{"name": "shop"}], "mcp": [], "sessions": [], "automations": [], "login": "yes", "remote": "running"})
        json.dumps(r)

    def test_latest_claude_for_the_update_button(self):
        self.write_conf("AI_TOOLS=claude,codex\n")
        self.latest_version = "2.1.340"
        self.assertEqual(aiagent.report(self.conf, self.cache, now=1000)["latest"], {"claude": "2.1.340"})

    def test_without_claude_no_login_and_remote(self):
        self.write_conf("AI_TOOLS=codex\nAI_SUDO=1\n")
        r = aiagent.report(self.conf, self.cache, now=1000)
        self.assertEqual(r, {"tools": {"codex": "0.60.1"}, "sudo": True, "bypass": False, "mode": "default", "projects": [{"name": "shop"}], "mcp": [], "sessions": [], "automations": []})
        self.assertNotIn("login", self.calls)

    def test_slow_checks_are_cached(self):
        self.write_conf("AI_TOOLS=claude\n")
        aiagent.report(self.conf, self.cache, now=1000)
        aiagent.report(self.conf, self.cache, now=1000 + aiagent.CACHE_TTL - 1)
        self.assertEqual(self.calls, ["claude", "login", "latest"], "версии и вход — раз в несколько минут, а не каждую минуту")
        aiagent.report(self.conf, self.cache, now=1000 + aiagent.CACHE_TTL)
        self.assertEqual(self.calls.count("login"), 2)

    def test_new_project_is_seen_without_waiting_for_cache(self):
        self.write_conf("AI_TOOLS=claude\n")
        home = aiagent.home_dir()
        with mock.patch.object(aiagent, "projects", side_effect=lambda h: self.calls.append("projects") or []):
            aiagent.report(self.conf, self.cache, now=1000)
            aiagent.report(self.conf, self.cache, now=1060)
            self.assertEqual(self.calls.count("projects"), 1, "состав не менялся — проекты из кэша")
            os.makedirs(os.path.join(home, "projects", "blog", ".git"))
            aiagent.report(self.conf, self.cache, now=1120)
            self.assertEqual(self.calls.count("projects"), 2, "новый проект — сразу, а не через CACHE_TTL")
            os.makedirs(os.path.join(home, "projects", "market", "Projects", "api", ".git"))
            aiagent.report(self.conf, self.cache, now=1180)
            self.assertEqual(self.calls.count("projects"), 3, "новый репозиторий внутри проекта — тоже")
        self.assertEqual(self.calls.count("login"), 1, "вход и версии при этом ждут своего срока")

    def test_cache_is_shorter_while_remote_control_is_down(self):
        self.write_conf("AI_TOOLS=claude\n")
        with mock.patch.object(aiagent, "service_active", return_value="inactive"):
            aiagent.report(self.conf, self.cache, now=1000)
            aiagent.report(self.conf, self.cache, now=1000 + aiagent.CACHE_TTL_PROBLEM)
        self.assertEqual(self.calls.count("login"), 2, "человек как раз входит или вход истёк")

    def test_new_tool_skips_cache(self):
        self.write_conf("AI_TOOLS=claude\n")
        aiagent.report(self.conf, self.cache, now=1000)
        self.write_conf("AI_TOOLS=claude,codex\n")
        r = aiagent.report(self.conf, self.cache, now=1001)
        self.assertEqual(r["tools"], {"claude": "2.1.296", "codex": "0.60.1"})

    def test_status_words(self):
        self.write_conf("AI_TOOLS=claude,codex\n")
        lines = aiagent.status_lines(aiagent.report(self.conf, None, now=1000))
        self.assertIn("Remote Control: работает: подключайтесь из приложения Claude или с claude.ai/code", lines)
        self.assertFalse(os.path.exists(self.cache))
        self.assertEqual(aiagent.status_lines({}), ["ИИ-агент не настроен: sudo /opt/airlok/recipes/ai-agent.sh setup"])



class PrepareTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name

    def read(self, *path):
        with open(os.path.join(self.home, *path), encoding="utf-8") as f:
            return json.load(f)

    def test_answers_are_written_and_the_rest_is_kept(self):
        with open(os.path.join(self.home, ".claude.json"), "w", encoding="utf-8") as f:
            json.dump({"oauthAccount": {"emailAddress": "x"}, "projects": {"/srv/app": {"allowedTools": ["Bash"]}}}, f)
        aiagent.prepare(self.home, "default")
        conf = self.read(".claude.json")
        self.assertEqual(conf["oauthAccount"], {"emailAddress": "x"})
        self.assertEqual(conf["projects"]["/srv/app"], {"allowedTools": ["Bash"]})
        self.assertTrue(conf["projects"][os.path.join(self.home, "projects")]["hasTrustDialogAccepted"])
        self.assertTrue(conf["remoteDialogSeen"])
        self.assertFalse(os.path.exists(os.path.join(self.home, ".claude", "settings.json")), "без подтверждений — только по выбору человека")
        self.assertEqual(os.stat(os.path.join(self.home, ".claude.json")).st_mode & 0o777, 0o600)

    def test_bypass_consent(self):
        os.makedirs(os.path.join(self.home, ".claude"))
        with open(os.path.join(self.home, ".claude", "settings.json"), "w", encoding="utf-8") as f:
            json.dump({"model": "opus"}, f)
        aiagent.prepare(self.home, "bypassPermissions")
        self.assertEqual(self.read(".claude", "settings.json"), {"model": "opus", "skipDangerousModePermissionPrompt": True})
        aiagent.prepare(self.home, "auto")
        self.assertTrue(self.read(".claude", "settings.json")["skipAutoPermissionPrompt"], "согласие на режим «Авто» — тоже заранее")


# Экран claude auth login 2.1.334 в tmux: снят на Ubuntu 24.04.
LOGIN_SCREEN = """Opening browser to sign in…
If the browser didn't open, visit:
https://claude.ai/oauth/authorize?z-zhqULZbxR-_frzbCKqfhSljqG15re4cbjf1W166uUZA
Paste code here if prompted >"""
REFUSED_SCREEN = LOGIN_SCREEN + """ abcdef123#notastate
Signing in…
Couldn't log in: That code wasn't accepted. It may be incomplete, expired, already used, or from an earlier sign-in attempt. Sign in again to get a new code."""


class LoginScreenTest(unittest.TestCase):
    def test_url(self):
        self.assertEqual(aiagent.login_url(LOGIN_SCREEN), "https://claude.ai/oauth/authorize?z-zhqULZbxR-_frzbCKqfhSljqG15re4cbjf1W166uUZA")
        self.assertEqual(aiagent.login_url("visit: https://evil.example/claude.ai/oauth"), "", "ссылка только на сайты Anthropic")
        self.assertEqual(aiagent.login_url(""), "")

    def test_refusal_in_words(self):
        self.assertIn("Код не подошёл", aiagent.refusal(REFUSED_SCREEN))
        self.assertIn("Claude не принял код: Account on hold", aiagent.refusal("Couldn't log in: Account on hold"))
        self.assertIn("Получите новую ссылку", aiagent.refusal(""))


class LoginFlowTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        claude = os.path.join(self.home, ".local", "bin", "claude")
        with open(claude, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n")
        os.chmod(claude, 0o755)
        self.conf = {"AI_TOOLS": "claude", "AI_BYPASS": "1"}
        self.tmux_calls, self.screens, self.stdin = [], [], []
        self.systemctl = []
        patches = [
            mock.patch.object(aiagent, "home_dir", return_value=self.home),
            mock.patch.object(aiagent, "tmux", side_effect=self.tmux),
            mock.patch.object(aiagent, "pane", side_effect=self.pane),
            mock.patch.object(aiagent, "run", return_value=(0, "")),
            mock.patch.object(aiagent, "answer_questions"),
            mock.patch.object(aiagent, "CACHE", os.path.join(self.home, "cache.json")),
            mock.patch.object(aiagent.subprocess, "run", side_effect=lambda cmd, **kw: self.systemctl.append(cmd[1:])),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tmux(self, home, *args, stdin=None, timeout=10):
        self.tmux_calls.append(args[0])
        if stdin is not None:
            self.stdin.append(stdin)
        return True

    def pane(self, home, session):
        return self.screens.pop(0) if len(self.screens) > 1 else (self.screens[0] if self.screens else None)

    def test_start_returns_the_link(self):
        self.screens = [("", False), (LOGIN_SCREEN, False)]
        out = aiagent.login_start(self.conf, step=0)
        self.assertEqual(out, {"status": "success", "url": aiagent.login_url(LOGIN_SCREEN)})
        self.assertEqual(self.tmux_calls[:2], ["kill-session", "new-session"], "прошлый вход закрывается")
        prep = aiagent.run.call_args_list[0][0][0]
        self.assertEqual(prep[-3:], ["prepare", "--mode", "bypassPermissions"], "ответы на вопросы — до входа, от пользователя ai")

    def test_start_reports_why_it_closed(self):
        self.screens = [("Error: something broke", True)]
        out = aiagent.login_start(self.conf, step=0)
        self.assertEqual(out["status"], "failed")
        self.assertIn("something broke", out["message"])

    def test_start_without_claude(self):
        out = aiagent.login_start({"AI_TOOLS": "codex"}, step=0)
        self.assertEqual(out["status"], "failed")
        self.assertEqual(self.tmux_calls, [])

    def test_code_goes_through_stdin_and_starts_remote_control(self):
        self.screens = [(LOGIN_SCREEN, False), ("Login successful", True)]
        with mock.patch.object(aiagent, "login_state", return_value="yes"):
            out = aiagent.login_code(self.conf, "  AbC-123_x.y~z#St4te-9\n", step=0)
        self.assertEqual(out["status"], "success")
        self.assertEqual(self.stdin, ["AbC-123_x.y~z#St4te-9"], "код — через буфер tmux, не аргументом")
        self.assertIn(["restart", aiagent.UNIT], self.systemctl)
        aiagent.answer_questions.assert_called_once()

    def test_refused_code(self):
        self.screens = [(LOGIN_SCREEN, False), (REFUSED_SCREEN, True)]
        with mock.patch.object(aiagent, "login_state", return_value="no"):
            out = aiagent.login_code(self.conf, "abcdef123#notastate", step=0)
        self.assertEqual(out["status"], "failed")
        self.assertIn("Код не подошёл", out["message"])
        self.assertEqual(self.systemctl, [])

    def test_bad_code_and_closed_login(self):
        for code in ("abc", "abcdefgh; reboot", ""):
            self.assertEqual(aiagent.login_code(self.conf, code, step=0)["status"], "failed", code)
        self.assertEqual(self.tmux_calls, [], "такой код Claude не получает")
        self.screens = []
        out = aiagent.login_code(self.conf, "abcdef123#state", step=0)
        self.assertIn("получите новую ссылку", out["message"])


class InstallClaudeIPv4Test(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.binary = b"#!/bin/sh\necho claude\n"
        self.urls = []

    def fetch(self, checksum=None):
        import hashlib
        manifest = {"platforms": {aiagent.claude_platform(os.uname().machine, False): {"checksum": checksum or hashlib.sha256(self.binary).hexdigest()}}}

        def fetch(url, out=None, timeout=900):
            self.urls.append(url)
            if url.endswith("/latest"):
                return b"2.1.334\n"
            if url.endswith("/manifest.json"):
                return json.dumps(manifest).encode()
            with open(out, "wb") as f:
                f.write(self.binary)
            return b""
        return fetch

    def test_same_layout_as_claude_install(self):
        if os.uname().machine not in aiagent.ARCHES:
            self.skipTest("архитектура без сборки Claude")
        self.assertEqual(aiagent.install_claude_ipv4(self.home, fetch=self.fetch()), "2.1.334")
        link = os.path.join(self.home, ".local", "bin", "claude")
        self.assertEqual(os.readlink(link), os.path.join(self.home, ".local", "share", "claude", "versions", "2.1.334"))
        self.assertTrue(os.access(link, os.X_OK))
        with open(os.path.join(self.home, ".claude.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"installMethod": "native", "autoUpdates": False})
        self.assertTrue(all(u.startswith("https://downloads.claude.ai/claude-code-releases/") for u in self.urls))

    def test_checksum_mismatch_installs_nothing(self):
        if os.uname().machine not in aiagent.ARCHES:
            self.skipTest("архитектура без сборки Claude")
        with self.assertRaisesRegex(RuntimeError, "контрольная сумма"):
            aiagent.install_claude_ipv4(self.home, fetch=self.fetch(checksum="0" * 64))
        versions = os.path.join(self.home, ".local", "share", "claude", "versions")
        self.assertEqual(os.listdir(versions), [], "недокачанное и чужое не остаётся")
        self.assertFalse(os.path.lexists(os.path.join(self.home, ".local", "bin", "claude")))

    def test_update_replaces_the_build_and_cleans_old_ones(self):
        if os.uname().machine not in aiagent.ARCHES:
            self.skipTest("архитектура без сборки Claude")
        versions = os.path.join(self.home, ".local", "share", "claude", "versions")
        os.makedirs(versions)
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        old = os.path.join(versions, "2.1.300")
        with open(old, "wb") as f:
            f.write(b"old")
        os.symlink(old, os.path.join(self.home, ".local", "bin", "claude"))
        self.assertEqual(aiagent.update_claude_ipv4(self.home, fetch=self.fetch()), ("2.1.300", "2.1.334"))
        self.assertEqual(aiagent.installed_claude(self.home), "2.1.334")
        self.assertEqual(os.listdir(versions), ["2.1.334"], "прежняя сборка убрана: каждая — около 200 МБ")

    def test_update_when_already_latest(self):
        versions = os.path.join(self.home, ".local", "share", "claude", "versions")
        os.makedirs(versions)
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        os.symlink(os.path.join(versions, "2.1.334"), os.path.join(self.home, ".local", "bin", "claude"))
        self.assertEqual(aiagent.update_claude_ipv4(self.home, fetch=self.fetch()), ("2.1.334", "2.1.334"))
        self.assertEqual(self.urls, ["https://downloads.claude.ai/claude-code-releases/latest"], "сборку заново не качаем")

    def test_platform(self):
        self.assertEqual(aiagent.claude_platform("x86_64", False), "linux-x64")
        self.assertEqual(aiagent.claude_platform("aarch64", True), "linux-arm64-musl")
        with self.assertRaises(RuntimeError):
            aiagent.claude_platform("riscv64", False)


class RulesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.path = os.path.join(self.home, ".claude", "CLAUDE.md")

    def read(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read()

    def test_block_goes_on_top_and_the_rest_is_kept(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("# Мои заметки\n\nЗапомни: я пишу на Go.\n")
        aiagent.write_rules(self.home, "Проекты — папки в ~/projects.\r\n")
        text = self.read()
        self.assertTrue(text.startswith(aiagent.RULES_START + "\nПроекты — папки в ~/projects.\n" + aiagent.RULES_END))
        self.assertIn("Запомни: я пишу на Go.", text)
        self.assertEqual(aiagent.rules_sha(self.home), hashlib.sha256("Проекты — папки в ~/projects.".encode()).hexdigest())

    def test_replacing_and_removing_keeps_notes(self):
        aiagent.write_rules(self.home, "старое")
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("\nClaude записал сюда сам.\n")
        aiagent.write_rules(self.home, "новое")
        text = self.read()
        self.assertNotIn("старое", text)
        self.assertEqual(text.count(aiagent.RULES_END), 1)
        self.assertIn("Claude записал сюда сам.", text)
        aiagent.write_rules(self.home, "")
        self.assertEqual(self.read(), "Claude записал сюда сам.\n")
        self.assertIsNone(aiagent.rules_sha(self.home))


class ProjectsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.root = os.path.join(self.home, "projects")
        os.makedirs(self.root)
        p = mock.patch.object(aiagent, "run", side_effect=self.run_local)
        p.start()
        self.addCleanup(p.stop)

    def run_local(self, args, home, timeout=30):
        p = subprocess.run(args, capture_output=True, text=True, check=False)
        return p.returncode, p.stdout

    def git(self, path, *args):
        subprocess.run(["git", "-C", path, "-c", "user.name=t", "-c", "user.email=t@t", *args], capture_output=True, check=True)

    def test_list(self):
        if not shutil.which("git"):
            self.skipTest("нужен git")
        aiagent.create_project(self.home, "shop")
        self.git(os.path.join(self.root, "shop"), "add", "-A")
        self.git(os.path.join(self.root, "shop"), "commit", "-qm", "старт")
        self.git(os.path.join(self.root, "shop"), "remote", "add", "origin", "https://user:secret@github.com/acme/shop.git")
        os.makedirs(os.path.join(self.root, "notes"))
        os.makedirs(os.path.join(self.root, ".hidden"))
        got = aiagent.projects(self.home)
        self.assertEqual([p["name"] for p in got], ["notes", "shop"])
        shop = got[1]
        self.assertEqual(shop["branch"], "main")
        self.assertEqual(shop["remote"], "https://github.com/acme/shop.git", "логин и пароль из адреса в дашборд не уходят")
        self.assertFalse(shop["dirty"])
        self.assertIn("committed_at", shop)
        self.assertEqual(got[0], {"name": "notes"})

    def test_create_checks_name_and_existing(self):
        for bad in ("../x", "-x", "", "a b"):
            with self.assertRaises(RuntimeError):
                aiagent.create_project(self.home, bad)
        if not shutil.which("git"):
            self.skipTest("нужен git")
        aiagent.create_project(self.home, "site")
        self.assertTrue(os.path.exists(os.path.join(self.root, "site", "CLAUDE.md")))
        with self.assertRaisesRegex(RuntimeError, "уже есть"):
            aiagent.create_project(self.home, "site")

    def test_clone_token_goes_through_env(self):
        calls = []

        def fake(args, env=None, **kw):
            calls.append((args, env))
            os.makedirs(args[-1])
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(aiagent.subprocess, "run", side_effect=fake):
            aiagent.create_project(self.home, "app", "acme/app", "ghs_secret123")
        args, env = calls[0]
        self.assertEqual(args[:3], ["git", "clone", "--quiet"])
        self.assertEqual(args[3], "https://github.com/acme/app.git")
        self.assertFalse([a for a in args if "ghs_secret" in a], "токена нет в аргументах")
        self.assertIn(base64.b64encode(b"x-access-token:ghs_secret123").decode(), env["GIT_CONFIG_VALUE_0"])
        with self.assertRaises(RuntimeError):
            aiagent.create_project(self.home, "x", "not a repo")

    def test_project_of_several_repos(self):
        if not shutil.which("git"):
            self.skipTest("нужен git")
        aiagent.create_project(self.home, "api", into="shop")
        shop = os.path.join(self.root, "shop")
        with open(os.path.join(shop, "CLAUDE.md"), encoding="utf-8") as f:
            self.assertIn("нескольких репозиториев", f.read(), "у нового проекта — CLAUDE.md о том, как репозитории связаны")
        aiagent.create_project(self.home, "web", into="shop")
        os.makedirs(os.path.join(shop, "docs"))
        got = aiagent.projects(self.home)
        self.assertEqual([p["name"] for p in got], ["shop"])
        self.assertNotIn("branch", got[0], "сам проект — не git")
        self.assertEqual([r["name"] for r in got[0]["repos"]], ["api", "web"], "папка без git — не репозиторий")
        self.assertEqual(got[0]["repos"][0]["branch"], "main")
        with self.assertRaisesRegex(RuntimeError, "уже есть"):
            aiagent.create_project(self.home, "api", into="shop")

    def test_repos_in_group_folders(self):
        root = os.path.join(self.root, "ponches")
        for rel in ("ponches-dashboard", "Projects/API-Microservices/admin-panel", "Projects/API-Microservices/go-api-queue-service",
                    "Neyropoisk/neyropoisk-search", "Projects/go-main-api", "Projects/go-main-api/inner", "a/b/c/d/e/f/too-deep", "x/y/z/w/v/six",
                    "web/node_modules/pkg", "Projects/Новая папка/repo"):
            os.makedirs(os.path.join(root, rel, ".git"))
        self.assertEqual(aiagent.inner_repos(root), [
            "Neyropoisk/neyropoisk-search", "Projects/API-Microservices/admin-panel", "Projects/API-Microservices/go-api-queue-service",
            "Projects/go-main-api", "ponches-dashboard", "x/y/z/w/v/six"],
            "в репозиторий не заходим, глубже шести уровней и в node_modules не ищем, имена — как у папок проектов")
        aiagent.create_project(self.home, "solo")
        with self.assertRaisesRegex(RuntimeError, "сам — git-репозиторий"):
            aiagent.create_project(self.home, "api", into="solo")
        with self.assertRaises(RuntimeError):
            aiagent.create_project(self.home, "api", into="../etc")

    def test_failed_clone_into_new_project_leaves_nothing(self):
        def fake(args, env=None, **kw):
            return subprocess.CompletedProcess(args, 128, "", "fatal: repository not found")
        with mock.patch.object(aiagent.subprocess, "run", side_effect=fake):
            with self.assertRaisesRegex(RuntimeError, "нет доступа к репозиторию acme/api"):
                aiagent.create_project(self.home, "api", "acme/api", "", into="shop")
        self.assertFalse(os.path.exists(os.path.join(self.root, "shop")), "пустой проект без репозитория не остаётся")

    def test_clone_error_in_words(self):
        no_user = "Cloning into 'app'...\nfatal: could not read Username for 'https://github.com': terminal prompts disabled\n"
        msg = aiagent.clone_error("org/app", False, no_user, 128)
        self.assertIn("нет доступа к репозиторию org/app", msg)
        self.assertIn("Настройках → GitHub", msg)
        self.assertNotIn("fatal", msg)
        self.assertIn("токен Airlok его не открывает",
                      aiagent.clone_error("org/app", True, "remote: Repository not found.\nfatal: repository 'x' not found", 128))
        self.assertEqual(aiagent.clone_error("org/app", False, "fatal: unable to access: Could not resolve host: github.com", 128),
                         "нет связи с GitHub, попробуйте ещё раз")
        self.assertEqual(aiagent.clone_error("org/app", False, "fatal: something odd\n", 128), "git не склонировал репозиторий: fatal: something odd")
        self.assertEqual(aiagent.clone_error("org/app", False, "", 9), "git не склонировал репозиторий: код 9")

    def test_cli_into(self):
        with mock.patch.object(aiagent, "create_project") as create, mock.patch.object(sys, "stdin", io.StringIO("")), \
                mock.patch.object(sys, "stdout", io.StringIO()), mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(aiagent.main(["aiagent.py", "create-project", "api", "acme/api", "--into", "shop"]), 0)
            create.assert_called_once_with(os.path.expanduser("~"), "api", "acme/api", "", "shop")
            self.assertEqual(aiagent.main(["aiagent.py", "create-project", "api", "--into"]), 2)


class MCPTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.root = os.path.join(self.home, "projects")
        os.makedirs(os.path.join(self.root, "shop", ".git"))
        os.makedirs(os.path.join(self.root, "market", "api", ".git"))

    def write(self, path, data):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)

    def test_target_hides_secrets(self):
        self.assertEqual(aiagent.mcp_target({"url": "https://user:pw@mcp.example.com:8443/v1/mcp?key=s3cret"}), "https://mcp.example.com:8443/v1/mcp")
        self.assertEqual(aiagent.mcp_target({"command": "/usr/bin/npx", "args": ["-y", "@modelcontextprotocol/server-github"]}),
                         "npx @modelcontextprotocol/server-github")
        self.assertEqual(aiagent.mcp_target({"command": "uvx", "args": ["mcp-server-fetch"]}), "uvx mcp-server-fetch")
        for secret in ("postgres://u:p@db/x", "ghp_AbCdEf123", "sk-ant-api03-xyz", "--token=abc"):
            self.assertEqual(aiagent.mcp_target({"command": "node", "args": [secret]}), "node", secret)

    def test_lists_all_scopes(self):
        shop = os.path.join(self.root, "shop")
        self.write(os.path.join(self.home, ".claude.json"), {
            "mcpServers": {"airlok": {"type": "http", "url": "https://app.airlok.ru/mcp", "headers": {"Authorization": "Bearer airlok_pat_x"}}},
            "projects": {shop: {"mcpServers": {"pg": {"command": "npx", "args": ["@modelcontextprotocol/server-postgres", "postgres://u:p@h/db"], "env": {"PW": "x"}}}},
                         "/etc": {"mcpServers": {"x": {"command": "x"}}}},
        })
        self.write(os.path.join(shop, ".mcp.json"), {"mcpServers": {"sentry": {"type": "sse", "url": "https://mcp.sentry.dev/sse"}}})
        self.write(os.path.join(self.root, "market", "api", ".mcp.json"), {"mcpServers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}}})
        got = aiagent.mcp_servers(self.home)
        self.assertEqual(got, [
            {"name": "airlok", "scope": "user", "type": "http", "target": "https://app.airlok.ru/mcp"},
            {"name": "pg", "scope": "local", "type": "stdio", "target": "npx @modelcontextprotocol/server-postgres", "project": "~/projects/shop"},
            {"name": "fetch", "scope": "project", "type": "stdio", "target": "uvx mcp-server-fetch", "project": "~/projects/market/api"},
            {"name": "sentry", "scope": "project", "type": "sse", "target": "https://mcp.sentry.dev/sse", "project": "~/projects/shop"},
        ], "папки вне домашней не показываем")
        self.assertNotIn("airlok_pat_x", json.dumps(got))
        self.assertNotIn("postgres://", json.dumps(got))

    def test_apply_adds_and_removes(self):
        shop = os.path.join(self.root, "shop")
        conf = os.path.join(self.home, ".claude.json")
        self.write(conf, {"numStartups": 3, "projects": {shop: {"hasTrustDialogAccepted": True, "mcpServers": {"pg": {"command": "npx"}}}}})
        aiagent.mcp_apply(self.home, {"add": {"name": "airlok", "url": "https://app.airlok.ru/mcp", "token": "airlok_pat_x"}})
        with open(conf, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["mcpServers"]["airlok"], {"type": "http", "url": "https://app.airlok.ru/mcp", "headers": {"Authorization": "Bearer airlok_pat_x"}})
        self.assertEqual(data["numStartups"], 3, "остальные настройки Claude на месте")
        self.assertEqual(os.stat(conf).st_mode & 0o777, 0o600)
        aiagent.mcp_apply(self.home, {"remove": {"name": "pg", "scope": "local", "project": "~/projects/shop"}})
        aiagent.mcp_apply(self.home, {"remove": {"name": "airlok", "scope": "user"}})
        with open(conf, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["mcpServers"], {})
        self.assertEqual(data["projects"][shop], {"hasTrustDialogAccepted": True, "mcpServers": {}})
        self.assertIn("уже нет", aiagent.mcp_apply(self.home, {"remove": {"name": "pg", "scope": "user"}}))
        with self.assertRaisesRegex(RuntimeError, ".mcp.json"):
            aiagent.mcp_apply(self.home, {"remove": {"name": "sentry", "scope": "project"}})
        with self.assertRaises(RuntimeError):
            aiagent.mcp_apply(self.home, {"add": {"name": "x", "url": "http://plain", "token": "t"}})


    def cli(self):
        path = os.path.join(self.home, ".config", "airlok", "config.json")
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            return json.load(f), os.stat(path).st_mode & 0o777

    def test_airlok_key_is_also_cli_login(self):
        add = lambda token: aiagent.mcp_apply(self.home, {"add": {"name": "airlok", "url": "https://app.airlok.ru/mcp", "token": token}})
        self.assertIn("CLI Airlok вошёл", add("airlok_pat_1"))
        self.assertEqual(self.cli(), ({"url": "https://app.airlok.ru", "token": "airlok_pat_1"}, 0o600), "файл — как у npx @airlok/cli login")
        add("airlok_pat_2")
        self.assertEqual(self.cli()[0]["token"], "airlok_pat_2", "новый ключ MCP заменяет прежний и в CLI")
        aiagent.mcp_apply(self.home, {"remove": {"name": "airlok", "scope": "user"}})
        self.assertIsNone(self.cli(), "убрали MCP Airlok — уходит и вход CLI с тем же ключом")

    def test_own_cli_login_is_kept(self):
        own = {"url": "https://app.airlok.ru", "token": "airlok_cli_own", "login": "dmitry"}
        os.makedirs(os.path.join(self.home, ".config", "airlok"))
        self.write(os.path.join(self.home, ".config", "airlok", "config.json"), own)
        self.assertNotIn("CLI", aiagent.mcp_apply(self.home, {"add": {"name": "airlok", "url": "https://app.airlok.ru/mcp", "token": "airlok_pat_1"}}))
        aiagent.mcp_apply(self.home, {"remove": {"name": "airlok", "scope": "user"}})
        self.assertEqual(self.cli()[0], own, "свой вход человека не трогаем ни при подключении, ни при отключении")

    def test_sync_for_servers_connected_before(self):
        self.write(os.path.join(self.home, ".claude.json"), {"mcpServers": {"airlok": {"type": "http", "url": "https://app.airlok.ru/mcp", "headers": {"Authorization": "Bearer airlok_pat_x"}}}})
        aiagent.sync_cli_login(self.home)
        self.assertEqual(self.cli()[0], {"url": "https://app.airlok.ru", "token": "airlok_pat_x"})
        os.remove(os.path.join(self.home, ".config", "airlok", "config.json"))
        self.write(os.path.join(self.home, ".claude.json"), {"mcpServers": {"pg": {"command": "npx"}}})
        aiagent.sync_cli_login(self.home)
        self.assertIsNone(self.cli(), "без MCP Airlok входа нет")


class AnswerQuestionsTest(unittest.TestCase):
    def test_answers_remote_control_questions_only(self):
        screens = ["Take this session with you\nEnable Remote Control? (y/n) ", "Trust ~/projects? [y/N] ", "Remote Control connected"]
        sent = []
        with mock.patch.object(aiagent, "screen_text", side_effect=lambda home: screens.pop(0) if len(screens) > 1 else screens[0]), \
                mock.patch.object(aiagent, "service_active", return_value="active"), \
                mock.patch.object(aiagent, "tmux", side_effect=lambda home, *a, **kw: sent.append(a)):
            aiagent.answer_questions("/home/ai", wait=5, step=0)
        self.assertEqual(sent, [("send-keys", "-t", "remote", "y", "Enter")] * 2)



def recipe_functions(*names):
    """Определения функций из ai-agent.sh: сам рецепт при запуске сразу берётся за дело."""
    with open(os.path.join(RECIPES, "ai-agent.sh"), encoding="utf-8") as f:
        text = f.read()
    out = []
    for name in names:
        one_line = re.search(rf"^{name}\(\) {{.*}}$", text, re.M)
        out.append(one_line.group(0) if one_line else re.search(rf"^{name}\(\) {{\n.*?^}}$", text, re.M | re.S).group(0))
    return "\n".join(out)


class ClaudeInstallTest(unittest.TestCase):
    def bash(self, script):
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True)

    def test_cpu_without_sse42(self):
        with tempfile.NamedTemporaryFile("w", suffix=".cpuinfo") as cpu:
            cpu.write("model name\t: QEMU Virtual CPU version 2.5+\nflags\t\t: fpu de pse tsc msr pae mce cx8 apic sep mtrr pge cmov sse sse2 syscall nx lm\n")
            cpu.flush()
            check = recipe_functions("claude_cpu_ok") + f'\nclaude_cpu_ok "$1" {cpu.name} && echo ok || echo no'
            self.assertEqual(self.bash(check.replace('"$1"', "x86_64")).stdout.strip(), "no")
            self.assertEqual(self.bash(check.replace('"$1"', "aarch64")).stdout.strip(), "ok", "на ARM проверять нечего")
            cpu.write("flags\t\t: fpu sse sse2 ssse3 sse4_1 sse4_2 avx\n")
            cpu.flush()
            self.assertEqual(self.bash(check.replace('"$1"', "x86_64")).stdout.strip(), "ok")

    def run_install(self, *codes):
        with tempfile.TemporaryDirectory() as tmp:
            calls = os.path.join(tmp, "calls")
            script = "\n".join([
                f"CALLS={calls}; RCS=({' '.join(map(str, codes))}); CLAUDE_INSTALL=install; AI_LOG=/var/log/airlok-ai.log",
                'logged() { echo "$1" >>"$CALLS"; for a in "$@"; do [[ $a == CURL_HOME=* ]] && cat "${a#CURL_HOME=}/.curlrc" >>"$CALLS"; done; '
                'local rc=${RCS[0]}; RCS=("${RCS[@]:1}"); return "$rc"; }',
                'die() { echo "DIE $*"; exit 1; }',
                recipe_functions("install_claude"),
                "install_claude; echo done",
            ])
            out = self.bash(script).stdout
            with open(calls, encoding="utf-8") as f:
                return out, f.read().splitlines()

    def test_installs_at_once(self):
        out, calls = self.run_install(0)
        self.assertEqual(calls, ["Claude Code"])
        self.assertIn("done", out)

    def test_retries_over_ipv4(self):
        out, calls = self.run_install(1, 0)
        self.assertEqual(calls, ["Claude Code", "Claude Code по IPv4"], "запасной путь — своя установка по IPv4")
        self.assertIn("done", out)

    def test_both_attempts_fail(self):
        out, calls = self.run_install(1, 1)
        self.assertIn("DIE Claude Code не установился", out)

    def test_tool_lists(self):
        script = recipe_functions("merge_tools", "drop_tools") + (
            '\necho "$(merge_tools codex claude)|$(drop_tools claude,codex,gemini codex)|$(drop_tools codex codex)|'
            '$(drop_tools "$(merge_tools codex gemini)" gemini)"')
        self.assertEqual(self.bash(script).stdout.strip(), "claude,codex|claude,gemini||codex")

    def test_reason_in_words(self):
        cases = {
            "curl: (22) The requested URL returned error: 403": "сервер загрузок ответил 403 — он не отдаёт Claude Code этому серверу",
            "npm error code ETIMEDOUT": "нет связи с сервером загрузок, попробуйте ещё раз",
            "npm error nospc ENOSPC: no space left on device": "на диске сервера кончилось место",
            "Claude Code needs roughly 512MB of free memory to install.": "серверу не хватило памяти",
            "": "причина — в выводе установки",
            "something new": "something new",
        }
        for line, want in cases.items():
            script = recipe_functions("why_failed") + f'\nLAST_ERROR={shlex.quote(line)}; why_failed "Claude Code"'
            self.assertEqual(self.bash(script).stdout.strip(), want, line)
        # Причина в середине вывода: последней строкой Claude советует --force.
        output = "Failed to fetch version from https://downloads.claude.ai/claude-code-releases/latest: Request failed with status code 403\nTry running with --force to override checks"
        script = recipe_functions("why_failed") + f'\nLAST_OUTPUT={shlex.quote(output)}; LAST_ERROR="Try running with --force to override checks"; why_failed "Claude Code"'
        self.assertEqual(self.bash(script).stdout.strip(), "сервер загрузок ответил 403 — он не отдаёт Claude Code этому серверу")

    def test_last_error_skips_npm_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "ai.log")
            script = "\n".join([
                f"AI_LOG={log}; : >$AI_LOG",
                recipe_functions("logged"),
                r"fail() { printf 'npm error code ETIMEDOUT\nnpm error\nnpm error A complete log of this run can be found in: /x\n'; return 1; }",
                'logged "Codex" fail 2>/dev/null; echo "$LAST_ERROR"',
            ])
            self.assertEqual(self.bash(script).stdout.strip(), "npm error code ETIMEDOUT")

    def test_remove_signs_out_before_deleting(self):
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".local", "bin"))
            for tool in ("claude", "codex"):
                path = os.path.join(home, ".local", "bin", tool)
                with open(path, "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\n")
                os.chmod(path, 0o755)
            calls = os.path.join(home, "calls")
            # Рецепт глушит вывод этих команд: заглушки пишут в файл.
            script = "\n".join([
                f"HOME_DIR={home}; CALLS={calls}; AI_USER=$(id -un); AI_UNIT=airlok-ai-remote; AI_SOCKET=airlok-ai",
                'ai_home() { echo "$HOME_DIR"; }',
                'has_tool() { [[ ,$1, == *,"$2",* ]]; }',
                'as_ai() { echo "as_ai $*" >>"$CALLS"; }',
                'systemctl() { echo "systemctl $*" >>"$CALLS"; }',
                'rm() { echo "rm $*" >>"$CALLS"; }',
                'logged() { shift; "$@"; }',
                'ok() { :; }',
                'die() { echo "DIE $*" >>"$CALLS"; exit 1; }',
                recipe_functions("remove_tools"),
                "remove_tools claude,codex",
            ])
            self.bash(script)
            with open(calls, encoding="utf-8") as f:
                lines = f.read().splitlines()
        rm_claude = f"as_ai rm -rf {home}/.local/share/claude {home}/.local/bin/claude {home}/.claude/.credentials.json"
        self.assertLess(lines.index("systemctl disable --now airlok-ai-remote.service"), lines.index("as_ai claude auth logout"))
        self.assertLess(lines.index("as_ai claude auth logout"), lines.index(rm_claude), "сначала выход из аккаунта, потом удаление")
        self.assertIn("as_ai codex logout", lines)
        self.assertIn("as_ai npm uninstall -g --no-fund --no-audit @openai/codex", lines)
        self.assertFalse([line for line in lines if "gemini" in line], "чего не просили, не трогаем")

    def test_page_instead_of_installer_is_not_retried(self):
        out, calls = self.run_install(3)
        self.assertEqual(calls, ["Claude Code"])
        self.assertIn("серверам из России", out)


if __name__ == "__main__":
    unittest.main()
