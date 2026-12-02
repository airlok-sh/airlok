"""Отчёт об ИИ-агенте на сервере: python3 -m unittest discover tests"""
import json
import os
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

    def write_conf(self, text):
        with open(self.conf, "w", encoding="utf-8") as f:
            f.write(text)

    def test_no_agent_no_report(self):
        self.assertEqual(aiagent.report(self.conf, self.cache), {})

    def test_report(self):
        self.write_conf("# ИИ-агент\nAI_TOOLS=claude,gemini\nAI_SUDO=0\nAI_BYPASS=1\n")
        r = aiagent.report(self.conf, self.cache, now=1000)
        self.assertEqual(r, {"tools": {"claude": "2.1.296", "gemini": None}, "sudo": False, "bypass": True,
                             "login": "yes", "remote": "running"})
        json.dumps(r)

    def test_without_claude_no_login_and_remote(self):
        self.write_conf("AI_TOOLS=codex\nAI_SUDO=1\n")
        r = aiagent.report(self.conf, self.cache, now=1000)
        self.assertEqual(r, {"tools": {"codex": "0.60.1"}, "sudo": True, "bypass": False})
        self.assertNotIn("login", self.calls)

    def test_slow_checks_are_cached(self):
        self.write_conf("AI_TOOLS=claude\n")
        aiagent.report(self.conf, self.cache, now=1000)
        aiagent.report(self.conf, self.cache, now=1000 + aiagent.CACHE_TTL - 1)
        self.assertEqual(self.calls, ["claude", "login"], "версии и вход — раз в несколько минут, а не каждую минуту")
        aiagent.report(self.conf, self.cache, now=1000 + aiagent.CACHE_TTL)
        self.assertEqual(self.calls.count("login"), 2)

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
        aiagent.prepare(self.home, bypass=False)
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
        aiagent.prepare(self.home, bypass=True)
        self.assertEqual(self.read(".claude", "settings.json"), {"model": "opus", "skipDangerousModePermissionPrompt": True})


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
        self.assertEqual(prep[-2:], ["prepare", "--bypass"], "ответы на вопросы — до входа, от пользователя ai")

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


class AnswerQuestionsTest(unittest.TestCase):
    def test_answers_remote_control_questions_only(self):
        screens = ["Take this session with you\nEnable Remote Control? (y/n) ", "Trust ~/projects? [y/N] ", "Remote Control connected"]
        sent = []
        with mock.patch.object(aiagent, "screen_text", side_effect=lambda home: screens.pop(0) if len(screens) > 1 else screens[0]), \
                mock.patch.object(aiagent, "service_active", return_value="active"), \
                mock.patch.object(aiagent, "tmux", side_effect=lambda home, *a, **kw: sent.append(a)):
            aiagent.answer_questions("/home/ai", wait=5, step=0)
        self.assertEqual(sent, [("send-keys", "-t", "remote", "y", "Enter")] * 2)


if __name__ == "__main__":
    unittest.main()
