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


if __name__ == "__main__":
    unittest.main()
