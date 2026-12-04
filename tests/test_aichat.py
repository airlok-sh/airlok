import base64
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes"))
import aichat  # noqa: E402

CHAT = "5f0c2a1e-8d3b-4c7a-9e21-0b6d4f3a2c19"
CWD = "/home/ai/projects/shop"


def entry(kind, content, **extra):
    return {"type": kind, "uuid": "u1", "timestamp": "2026-12-03T10:00:00Z", "message": {"role": kind, "content": content, **extra.pop("message", {})}, **extra}


class ItemsTest(unittest.TestCase):
    def test_user_and_assistant(self):
        self.assertEqual(aichat.items_of(entry("user", "Почини оплату")),
                         [{"k": "user", "key": "u1:0", "text": "Почини оплату", "at": "2026-12-03T10:00:00Z"}])
        got = aichat.items_of(entry("assistant", [
            {"type": "thinking", "thinking": "..."},
            {"type": "text", "text": "Смотрю обработчик."},
            {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": CWD + "/src/pay.ts"}},
        ], message={"model": "claude-opus-5-5"}), CWD)
        self.assertEqual([i["k"] for i in got], ["text", "tool"], "размышления не показываем")
        self.assertEqual(got[0]["model"], "claude-opus-5-5")
        self.assertEqual(got[1]["detail"], "src/pay.ts", "путь — от папки проекта")
        self.assertEqual(got[1]["tool_id"], "t1")

    def test_tool_result(self):
        got = aichat.items_of(entry("user", [{"type": "tool_result", "tool_use_id": "t1", "is_error": True,
                                              "content": [{"type": "text", "text": "\x1b[31mFAIL\x1b[0m " + "x" * 5000}]}]))
        self.assertEqual(got[0]["k"], "result")
        self.assertTrue(got[0]["error"])
        self.assertTrue(got[0]["text"].startswith("FAIL"), "цвета терминала убраны")
        self.assertLessEqual(len(got[0]["text"]), aichat.MAX_RESULT)

    def test_commands_and_service_lines(self):
        model = "<command-name>/model</command-name>\n<command-message>model</command-message>\n<command-args>claude-sonnet-5-5</command-args>"
        self.assertEqual(aichat.items_of(entry("user", model))[0], {"k": "model", "key": "u1:0", "text": "claude-sonnet-5-5", "at": "2026-12-03T10:00:00Z"})
        out = aichat.items_of(entry("user", "<local-command-stdout>Set model to \x1b[1mSonnet 5.5\x1b[22m</local-command-stdout>"))
        self.assertEqual(out[0]["k"], "note")
        self.assertEqual(out[0]["text"], "Set model to Sonnet 5.5")
        self.assertEqual(aichat.items_of(entry("user", "[Request interrupted by user]"))[0]["text"], "Остановлено")
        self.assertEqual(aichat.items_of(entry("user", "<local-command-caveat>Caveat: …</local-command-caveat>")), [])
        self.assertEqual(aichat.items_of(entry("user", "скрытое", isMeta=True)), [])
        self.assertEqual(aichat.items_of(entry("assistant", [{"type": "text", "text": "помощник"}], isSidechain=True)), [])
        self.assertEqual(aichat.items_of({"type": "summary"}), [])

    def test_task_notification(self):
        done = ("<task-notification>\n<task-id>bji3w9cus</task-id>\n<output-file>/tmp/x.output</output-file>\n<status>completed</status>\n"
                "<summary>Background command \"Watch cloak-1 deploy\" completed (exit code 0)</summary>\n</task-notification>")
        self.assertEqual(aichat.items_of(entry("user", done))[0],
                         {"k": "note", "key": "u1:0", "text": "Фоновая задача «Watch cloak-1 deploy» завершилась", "at": "2026-12-03T10:00:00Z"})
        failed = "<task-notification><status>failed</status><summary>Something broke</summary></task-notification>"
        self.assertEqual(aichat.items_of(entry("user", failed))[0]["text"], "Фоновая задача завершилась с ошибкой: Something broke")
        self.assertEqual(aichat.items_of(entry("user", "смотри <task-notification>"))[0]["k"], "user")

    def test_tool_detail(self):
        self.assertEqual(aichat.tool_detail("Bash", {"command": "npm test", "description": "Run tests"}, CWD), "npm test")
        self.assertEqual(aichat.tool_detail("TodoWrite", {"todos": [{}, {}]}, CWD), "2 пунктов")
        self.assertEqual(aichat.tool_detail("Task", {"prompt": "найди\n  всё"}, CWD), "найди всё")
        self.assertEqual(aichat.tool_detail("X", None, CWD), "")


class TranscriptTest(unittest.TestCase):
    def test_reads_as_it_grows(self):
        with tempfile.TemporaryDirectory() as home:
            log = aichat.Transcript(home, CHAT, CWD)
            self.assertEqual(log.read(), [], "журнала нет, пока не было сообщений")
            folder = os.path.join(home, ".claude", "projects", "-home-ai-projects-shop")
            os.makedirs(folder)
            path = os.path.join(folder, CHAT + ".jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write(json.dumps(entry("user", "раз")) + "\n" + json.dumps(entry("user", "два"))[:20])
            self.assertEqual([i["text"] for i in log.read()], ["раз"], "недописанная строка ждёт конца")
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry("user", "два"))[20:] + "\nне json\n")
            self.assertEqual([i["text"] for i in log.read()], ["два"])
            self.assertEqual(aichat.transcript_path(home, CHAT), path)


class ScreenTest(unittest.TestCase):
    ASK = """
╭──────────────────────────────────────────────╮
│ Edit file                                     │
│ src/app.ts                                    │
│                                               │
│ Do you want to make this edit to app.ts?      │
│ ❯ 1. Yes                                      │
│   2. Yes, allow all edits during this session │
│   3. No, and tell Claude what to do (esc)     │
╰──────────────────────────────────────────────╯
"""

    def test_question(self):
        got = aichat.screen_state(self.ASK)
        self.assertEqual(got["state"], "ask")
        self.assertEqual([o["key"] for o in got["ask"]["options"]], ["1", "2", "3"])
        self.assertEqual(got["ask"]["options"][1]["label"], "Yes, allow all edits during this session")
        self.assertIn("Do you want to make this edit to app.ts?", got["ask"]["text"])
        self.assertIn("src/app.ts", got["ask"]["text"])

    CHOICE = """ ☐ Любимый цвет
Какой твой любимый цвет?
  1. Красный
     Красный цвет
❯ 2. Синий
     Синий цвет
  3. Type something.
────────────────────────────────────────
  4. Chat about this
Enter to select · ↑/↓ to navigate · Esc to cancel
"""

    def test_choice_question(self):
        got = aichat.screen_state(self.CHOICE)["ask"]
        self.assertEqual(got["at"], 1)
        self.assertEqual(got["options"], [
            {"key": "1", "label": "Красный", "hint": "Красный цвет"},
            {"key": "2", "label": "Синий", "hint": "Синий цвет"},
            {"key": "3", "label": "Type something.", "kind": "text"},
            {"key": "4", "label": "Chat about this", "kind": "chat"},
        ])
        typed = aichat.screen_state(self.CHOICE.replace("  3. Type something.", "  3. 444"))["ask"]["options"][2]
        self.assertEqual(typed["kind"], "text", "с набранным текстом поле узнаётся по месту перед «Chat about this»")

    def test_press_enter_screen(self):
        got = aichat.screen_state("Security notes:\n\n1. Claude can make mistakes.\n2. Due to prompt injection risks\n\nPress Enter to continue\n")
        self.assertEqual(got["state"], "ask", "экран первого запуска — вопрос с кнопкой, а не поле ввода")
        self.assertEqual(got["ask"]["options"], [{"key": "enter", "label": "Продолжить"}])
        self.assertIn("Security notes:", got["ask"]["text"])

    def test_busy_and_idle(self):
        self.assertEqual(aichat.screen_state("⏺ Читаю файлы\n✻ Thinking… (3s · esc to interrupt)\n> "),
                         {"state": "busy", "live": {"text": "Читаю файлы", "status": "3s · esc to interrupt"}})
        self.assertEqual(aichat.screen_state("Готово:\n1. Поправил\n2. Проверил\n> "), {"state": "idle"},
                         "нумерованный список в ответе — не вопрос: у него нет стрелки")
        self.assertEqual(aichat.screen_state(""), {"state": "idle"})

    def test_live_answer_before_it_reaches_the_log(self):
        screen = "\n".join([
            "● Сделал лендинг.", "", "✻ Sautéed for 37s · done 5:51 PM", "",
            "❯ в airlok можешь развернуть", "",
            "● Bash(npx @airlok/cli check --json)", "  ⎿  ok", "     ещё строка вывода", "",
            "● Read 3 files (ctrl+o to expand)", "",
            "● Проверка прошла. Теперь опубликую:", "  - папку test;", "  - и пришлю ссылку.", "",
            "· Beboppin'… (2s · ↓ 233 tokens · thinking)", "  ⎿  Tip: Choose Duplicate", "",
            "─" * 50, "❯ ", "─" * 50, "  ⏵⏵ auto mode on (shift+tab to cycle) · esc to interrupt",
        ])
        self.assertEqual(aichat.screen_state(screen), {"state": "busy", "live": {
            "text": "Проверка прошла. Теперь опубликую:\n- папку test;\n- и пришлю ссылку.", "status": "2s · ↓ 233 tokens · thinking"}},
            "только фраза после последнего запроса, без шагов, их вывода и подсказок; поле ввода внизу не в счёт")
        only_tool = "\n".join(["❯ привет", "● Bash(ls)", "· Thinking… (5s · ↑ 10 tokens)", "─" * 9, "❯ ", "─" * 9, " esc to interrupt"])
        self.assertEqual(aichat.screen_state(only_tool), {"state": "busy", "live": {"status": "5s · ↑ 10 tokens"}})

    def test_session_name(self):
        self.assertEqual(aichat.session_name(CHAT), "chat-5f0c2a1e")
        self.assertRegex(aichat.session_name(CHAT), r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class OnboardingTest(unittest.TestCase):
    def test_marks_onboarding_once_and_keeps_other_keys(self):
        with tempfile.TemporaryDirectory() as home:
            path = os.path.join(home, ".claude.json")
            aichat.aiagent.skip_onboarding(home)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"hasCompletedOnboarding": True, "fullscreenUpsellSeenCount": 3})
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"oauthAccount": {"x": 1}, "projects": {}, "fullscreenUpsellSeenCount": 1}, f)
            aichat.aiagent.skip_onboarding(home)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"oauthAccount": {"x": 1}, "projects": {}, "fullscreenUpsellSeenCount": 3, "hasCompletedOnboarding": True})
            mtime = os.stat(path).st_mtime_ns
            aichat.aiagent.skip_onboarding(home)
            self.assertEqual(os.stat(path).st_mtime_ns, mtime, "отметки уже стоят — файл, который пишет и Claude, не трогаем")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"hasCompletedOnboarding": True, "fullscreenUpsellSeenCount": 7}, f)
            mtime = os.stat(path).st_mtime_ns
            aichat.aiagent.skip_onboarding(home)
            self.assertEqual(os.stat(path).st_mtime_ns, mtime, "счётчик больше нужного — не уменьшаем")

    def test_trusts_chat_folder_once(self):
        with tempfile.TemporaryDirectory() as home:
            path = os.path.join(home, ".claude.json")
            folder = os.path.realpath(os.path.join(home, "projects", "test"))
            os.makedirs(folder)
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"hasCompletedOnboarding": True, "fullscreenUpsellSeenCount": 3, "projects": {folder: {"allowedTools": ["Bash(ls)"]}}}, f)
            aichat.aiagent.skip_onboarding(home, folder)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["projects"], {folder: {"allowedTools": ["Bash(ls)"], "hasTrustDialogAccepted": True}},
                                 "в новой папке Claude не спросит «доверяете ли вы этой папке» и не задержит сообщение")
            mtime = os.stat(path).st_mtime_ns
            aichat.aiagent.skip_onboarding(home, folder)
            self.assertEqual(os.stat(path).st_mtime_ns, mtime, "доверие уже отмечено — файл не трогаем")

    def test_unreadable_file_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as home:
            path = os.path.join(home, ".claude.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{не json")
            aichat.aiagent.skip_onboarding(home)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "{не json")


class GuardTest(unittest.TestCase):
    def test_no_paste_into_question(self):
        sent = []
        with mock.patch.object(aichat, "alive", return_value=True), \
                mock.patch.object(aichat, "screen", return_value=ScreenTest.ASK), mock.patch.object(aichat, "option", return_value=""), \
                mock.patch.object(aichat, "tmux_out", side_effect=lambda *a, **k: sent.append(a) or ""):
            with self.assertRaises(RuntimeError):
                aichat.send("/home/ai", CHAT, "shop", "claude-opus-5-5", "default", "привет")
            self.assertEqual(sent, [], "на вопросе Claude Enter выбрал бы «Да» за человека")
            aichat.press(CHAT, "2")
            self.assertEqual([a[3:] for a in sent], [("Down",), ("Enter",)], "пункт — стрелками от курсора и Enter")

    def test_pick_and_own_answer(self):
        sent = []
        with mock.patch.object(aichat, "alive", return_value=True), \
                mock.patch.object(aichat, "screen", return_value=ScreenTest.CHOICE.replace("  3. Type something.", "  3. 444").replace("  1. Красный", "❯ 1. Красный")
                                  .replace("❯ 2.", "  2.")), \
                mock.patch.object(aichat, "tmux_out", side_effect=lambda *a, **k: sent.append(a[3:]) or ""):
            aichat.press(CHAT, "4")
            self.assertEqual(sent, [("Down", "Down", "Down"), ("Enter",)], "«Chat about this» — стрелками: цифру съело бы поле")
            sent.clear()
            aichat.press(CHAT, "3")
            self.assertEqual(sent, [], "свой ответ без текста не отправляем")
            aichat.press(CHAT, "3", "  Зелёный\n цвет ")
            self.assertEqual(sent, [("Down", "Down"), ("C-u",), ("-l", "Зелёный цвет"), ("Enter",)], "старый текст стирается")
            sent.clear()
            aichat.press(CHAT, "9")
            self.assertEqual(sent, [], "пункта нет — ничего не жмём")

    def test_digit_without_question_is_dropped(self):
        sent = []
        with mock.patch.object(aichat, "alive", return_value=True), \
                mock.patch.object(aichat, "screen", return_value="> "), \
                mock.patch.object(aichat, "tmux_out", side_effect=lambda *a, **k: sent.append(a) or ""):
            aichat.press(CHAT, "1")
            self.assertEqual(sent, [])
            aichat.press(CHAT, "esc")
            self.assertEqual(sent[-1][-1], "Escape")


class PasteTest(unittest.TestCase):
    def run_send(self, screens):
        sent, shots = [], iter(screens)
        with mock.patch.object(aichat, "alive", return_value=True), \
                mock.patch.object(aichat, "screen", side_effect=lambda name: next(shots)), \
                mock.patch.object(aichat, "current_model", return_value="claude-opus-5-5"), \
                mock.patch.object(aichat, "PASTE_WAIT", 0), mock.patch.object(aichat.time, "sleep"), mock.patch.object(aichat, "option", return_value=""), \
                mock.patch.object(aichat, "tmux_out", side_effect=lambda *a, **k: sent.append(a) or ""):
            aichat.send("/home/ai", CHAT, "shop", "claude-opus-5-5", "default", "привет\nвторая строка")
        return sent

    def test_enter_after_text_appears(self):
        sent = self.run_send(["> ", "> ", "> привет"])
        self.assertEqual([a[0] for a in sent], ["load-buffer", "paste-buffer", "send-keys"])
        self.assertEqual(sent[-1][-1], "Enter")

    def test_lost_paste_is_retried(self):
        sent = self.run_send(["> ", "> ", "> ", "> ", "> привет"])
        self.assertEqual([a[0] for a in sent], ["load-buffer", "paste-buffer", "load-buffer", "paste-buffer", "send-keys"])

    def test_no_enter_into_empty_input(self):
        with self.assertRaises(RuntimeError):
            self.run_send(["> "] * 10)


class ChatModeTest(unittest.TestCase):
    def run_send(self, mode, running, state="> ", server_mode="auto"):
        calls, alive = [], [True]
        def tmux(*a, **k):
            calls.append(a)
            if a[0] == "kill-session":
                alive[0] = False
            return ""
        with mock.patch.object(aichat, "alive", side_effect=lambda name: alive[0]), \
                mock.patch.object(aichat, "screen", return_value=state), \
                mock.patch.object(aichat, "current_model", return_value="claude-opus-5-5"), \
                mock.patch.object(aichat, "option", side_effect=lambda name, key: running if key == "@airlok_mode" else ""), \
                mock.patch.object(aichat, "start", side_effect=lambda *a, **k: calls.append(("start", a[4])) or alive.__setitem__(0, True)), \
                mock.patch.object(aichat, "settle"), mock.patch.object(aichat, "paste"), mock.patch.object(aichat.time, "sleep"), \
                mock.patch.object(aichat, "tmux_out", side_effect=tmux):
            aichat.send("/home/ai", CHAT, "shop", "claude-opus-5-5", mode, "привет", None, None, server_mode)
        return [c[0] for c in calls if c[0] in ("kill-session", "start")], [c for c in calls if c[0] == "start"]

    def test_changed_mode_restarts_claude_with_resume(self):
        kinds, starts = self.run_send("plan", "auto")
        self.assertEqual(kinds, ["kill-session", "start"])
        self.assertEqual(starts, [("start", "plan")])

    def test_same_mode_keeps_claude(self):
        self.assertEqual(self.run_send("plan", "plan")[0], [])
        self.assertEqual(self.run_send("auto", "", server_mode="auto")[0], [], "запущен до того, как агент стал помнить режим, — в режиме сервера")

    def test_busy_claude_is_not_restarted(self):
        with self.assertRaises(RuntimeError):
            self.run_send("plan", "auto", state="⏺ Пишу файл\n✻ Thinking… (3s · esc to interrupt)\n> ")


class EffortTest(unittest.TestCase):
    def run_send(self, effort, current, ultracode=None, ultracode_now="off"):
        sent = []
        with mock.patch.object(aichat, "alive", return_value=True), \
                mock.patch.object(aichat, "screen", return_value="> "), \
                mock.patch.object(aichat, "current_model", return_value="claude-opus-5-5"), \
                mock.patch.object(aichat, "option", side_effect=lambda name, key: {"@airlok_ultracode": ultracode_now, "@airlok_mode": "default"}.get(key, current)), \
                mock.patch.object(aichat, "settle"), mock.patch.object(aichat, "paste"), mock.patch.object(aichat.time, "sleep"), \
                mock.patch.object(aichat, "tmux_out", side_effect=lambda *a, **k: sent.append(a) or ""):
            aichat.send("/home/ai", CHAT, "shop", "claude-opus-5-5", "default", "привет", effort, ultracode)
        return [a[-1] for a in sent if a[0] in ("send-keys", "set-option")]

    def test_auto_in_a_new_chat_resets_saved_effort(self):
        self.assertEqual(self.run_send("", aichat.SAVED_EFFORT), ["/effort auto", "Enter", "", "Enter"],
                         "Claude без --effort берёт прежний выбор из настроек, а «Авто» — это рекомендованное")

    def test_ultracode(self):
        self.assertEqual(self.run_send(None, "", True), ["/effort ultracode on", "Enter", "on", "Enter"])
        self.assertEqual(self.run_send(None, "", False, "on"), ["/effort ultracode off", "Enter", "off", "Enter"])
        self.assertEqual(self.run_send(None, "", False), ["Enter"], "уже выключен — не трогаем")

    def test_changed_effort_goes_before_message(self):
        self.assertEqual(self.run_send("high", ""), ["/effort high", "Enter", "high", "Enter"])

    def test_back_to_default(self):
        self.assertEqual(self.run_send("", "max"), ["/effort auto", "Enter", "", "Enter"])

    def test_same_or_missing_effort_is_not_retyped(self):
        self.assertEqual(self.run_send("high", "high"), ["Enter"])
        self.assertEqual(self.run_send(None, "high"), ["Enter"], "старый дашборд усилия не шлёт — не трогаем")

    def test_start_flag(self):
        started = []
        with mock.patch.object(aichat, "transcript_path", return_value=None), mock.patch.object(aichat.os, "access", return_value=True), \
                mock.patch.object(aichat.aiagent, "skip_onboarding"), mock.patch.object(aichat.aiagent, "sessions", return_value=[]), \
                mock.patch.object(aichat.aiterm, "project_dir", return_value="/home/ai/projects/shop"), mock.patch.object(aichat, "wait_ready"), \
                mock.patch.object(aichat.os, "makedirs"), \
                mock.patch.object(aichat, "tmux_out", side_effect=lambda *a, **k: started.append(a) or ""):
            aichat.start("/home/ai", CHAT, "shop", "claude-opus-5-5", "default", "xhigh")
            aichat.start("/home/ai", CHAT, "shop", "claude-opus-5-5", "default", "high; reboot")
        cmds = [a[-1] for a in started if a[0] == "new-session"]
        self.assertIn("--effort xhigh --settings ", cmds[0])
        self.assertNotIn("--effort", cmds[1])

    def test_effort_line_in_transcript(self):
        cmd = "<command-name>/effort</command-name>\n<command-message>effort</command-message>\n<command-args>high</command-args>"
        self.assertEqual(aichat.items_of(entry("user", cmd))[0]["k"], "effort")



class UploadsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        os.makedirs(os.path.join(self.home, "projects", "shop"))
        self.up = aichat.Uploads(self.home, CHAT, "shop")

    def send(self, uid, data, name="скрин 1.png", size=None, step=4):
        out = None
        for i in range(0, max(len(data), 1), step):
            piece = data[i:i + step]
            out = self.up.chunk({"t": "upload", "id": uid, "seq": i // step, "name": name, "size": len(data) if size is None else size,
                                 "data": base64.b64encode(piece).decode(), "last": i + step >= len(data)})
        return out

    def test_file_is_assembled_and_ignored_by_git(self):
        got = self.send("a1", b"\x89PNG...data")
        folder = os.path.join(self.home, "projects", "shop", ".airlok-uploads")
        self.assertEqual(got, {"t": "uploaded", "id": "a1", "path": os.path.join(folder, CHAT, "скрин 1.png"), "name": "скрин 1.png"})
        with open(got["path"], "rb") as f:
            self.assertEqual(f.read(), b"\x89PNG...data")
        with open(os.path.join(folder, ".gitignore"), encoding="utf-8") as f:
            self.assertIn("*", f.read().split())
        self.assertEqual(self.send("a2", b"x")["name"], "скрин 1-2.png", "одинаковое имя не затирает прежний файл")
        self.assertEqual([n for n in os.listdir(os.path.join(folder, CHAT)) if n.startswith(".part-")], [], "временных кусков не осталось")

    def test_names_and_limits(self):
        self.assertEqual(aichat.safe_name("../../etc/passwd"), "passwd")
        self.assertEqual(aichat.safe_name("C:\\Users\\a;b.txt"), "a_b.txt", "«;» разделяет пути в сообщении")
        self.assertEqual(aichat.safe_name(".."), "file")
        with self.assertRaisesRegex(RuntimeError, "больше"):
            self.send("big", b"x", size=aichat.MAX_UPLOAD + 1)
        with self.assertRaisesRegex(RuntimeError, "больше, чем заявлено"):
            self.send("liar", b"0123456789", size=3)
        with self.assertRaisesRegex(RuntimeError, "не по порядку"):
            self.up.chunk({"t": "upload", "id": "x", "seq": 3, "data": ""})
        with mock.patch.object(aichat, "MAX_CHAT_UPLOADS", 10):
            self.send("ok", b"12345678")
            with self.assertRaisesRegex(RuntimeError, "вложениях этого чата"):
                self.send("over", b"12345")

    def test_only_this_chats_files_go_into_message(self):
        path = self.send("a1", b"data")["path"]
        self.assertEqual(self.up.attached([path]), [os.path.realpath(path)])
        outside = os.path.join(self.home, "secret.txt")
        open(outside, "w").close()
        for bad in ([outside], [path + "x"], "path", [path] * 11):
            with self.assertRaises(RuntimeError, msg=bad):
                self.up.attached(bad)
        self.assertEqual(aichat.with_attachments("глянь", [path]), f"глянь\n\n[Вложения: {path} — открой их инструментом Read]")
        self.assertEqual(aichat.with_attachments("глянь", []), "глянь")

    def test_fetch_sends_file_in_pieces(self):
        sent = []
        ws = mock.Mock(send=lambda data: sent.append(json.loads(data)))
        shots = os.path.join(self.home, "shots")
        os.makedirs(shots)
        data = os.urandom(aichat.FETCH_CHUNK + 10)
        with open(os.path.join(shots, "скрин.png"), "wb") as f:
            f.write(data)
        cwd = os.path.join(self.home, "projects", "shop")
        aichat.fetch(ws, cwd, {"id": "f1", "path": os.path.join(shots, "скрин.png")})
        self.assertEqual([(m["seq"], m["last"]) for m in sent], [(0, False), (1, True)])
        self.assertEqual(b"".join(base64.b64decode(m["data"]) for m in sent), data)
        self.assertEqual((sent[0]["name"], sent[0]["mime"], sent[0]["size"]), ("скрин.png", "image/png", len(data)))
        sent.clear()
        open(os.path.join(cwd, "report.md"), "w").close()
        aichat.fetch(ws, cwd, {"id": "f2", "path": "report.md"})
        self.assertEqual((sent[0]["name"], sent[0]["last"], sent[0]["data"]), ("report.md", True, ""), "путь от папки чата, пустой файл — одним куском")
        for bad in ({"id": "f3", "path": "/nope.png"}, {"id": "../x", "path": "a"}, {"id": "f4", "path": ""}, {"id": "f5", "path": shots}):
            with self.assertRaises(RuntimeError, msg=bad):
                aichat.fetch(ws, cwd, bad)
        with mock.patch.object(aichat, "MAX_FETCH", 10), self.assertRaisesRegex(RuntimeError, "больше"):
            aichat.fetch(ws, cwd, {"id": "f6", "path": os.path.join(shots, "скрин.png")})

    def test_delete_removes_attachments(self):
        os.makedirs(os.path.join(self.home, "projects", "market", "Projects", "api"))
        deep = aichat.Uploads(self.home, CHAT, "market/Projects/api")
        deep.chunk({"t": "upload", "id": "d", "seq": 0, "name": "a.txt", "size": 1, "data": base64.b64encode(b"x").decode(), "last": True})
        self.send("a1", b"data")
        with mock.patch.object(aichat, "become_ai"), mock.patch.object(aichat, "alive", return_value=False):
            aichat.delete(self.home, CHAT)
        for project in ("shop", "market/Projects/api"):
            self.assertFalse(os.path.exists(os.path.join(self.home, "projects", project, ".airlok-uploads", CHAT)), project)


RULE_LINE = "\x1b[38;5;244m" + "─" * 60 + "\x1b[39m"


def input_screen(line):
    return "\n".join(["● Готово.", "", "✻ Churned for 1m 44s", "", RULE_LINE, line, RULE_LINE, "  ⏵⏵ auto mode on (shift+tab to cycle)"])


class SuggestionTest(unittest.TestCase):
    def test_pale_text_with_cursor_is_suggestion(self):
        line = "❯\xa0\x1b[7mд\x1b[27m\x1b[2mа, найди где слоты не закрывают процессы\x1b[22m"
        self.assertEqual(aichat.suggestion(input_screen(line)), "да, найди где слоты не закрывают процессы")

    def test_typed_text_is_not_suggestion(self):
        self.assertEqual(aichat.suggestion(input_screen("❯ почини оплату\x1b[7m \x1b[27m")), "")
        self.assertEqual(aichat.suggestion(input_screen("❯ \x1b[2mпочи\x1b[22mни")), "", "часть набрана — не подсказка")

    def test_color_arguments_are_not_attributes(self):
        self.assertEqual(aichat.suggestion(input_screen("❯ \x1b[38;5;2mпривет\x1b[39m")), "", "2 здесь — номер цвета, а не бледность")
        self.assertEqual(aichat.suggestion(input_screen("❯ \x1b[38;2;2;7;7mпривет\x1b[0m")), "")

    def test_empty_input_and_example(self):
        self.assertEqual(aichat.suggestion(input_screen("❯\xa0")), "")
        self.assertEqual(aichat.suggestion(input_screen('❯\xa0\x1b[2mTry "create a util logging.py that..."\x1b[22m')), "")
        self.assertEqual(aichat.suggestion("● Готово."), "")

    def test_idle_state_carries_suggestion(self):
        plain = input_screen("❯ ").replace("\x1b[38;5;244m", "").replace("\x1b[39m", "")
        colored = input_screen("❯ \x1b[2mвыкати\x1b[0m")
        with mock.patch.object(aichat, "alive", return_value=True), mock.patch.object(aichat, "screen", return_value=plain), \
                mock.patch.object(aichat, "current_model", return_value="claude-opus-5-5"), \
                mock.patch.object(aichat, "tmux_out", return_value=colored):
            self.assertEqual(aichat.state_of(CHAT), {"state": "idle", "suggest": "выкати", "model": "claude-opus-5-5"})


STATUS = {
    "context_window": {"total_input_tokens": 68000, "context_window_size": 200000, "used_percentage": 34.04},
    "rate_limits": {"five_hour": {"used_percentage": 12.3, "resets_at": 1764870000},
                    "seven_day": {"used_percentage": 41, "resets_at": 1765300000}, "spend_limit": {"used_percentage": 1}},
}


class UsageTest(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.home))
        os.makedirs(os.path.join(self.home, aichat.STATUS_DIR))

    def status_line(self, chat, data):
        """Как Claude: команда строки состояния из --settings получает JSON на вход."""
        cmd = json.loads(aichat.status_settings(self.home, chat))["statusLine"]["command"]
        __import__("subprocess").run(["sh", "-c", cmd], input=json.dumps(data), text=True, check=True)

    def test_context_and_limits(self):
        self.status_line(CHAT, STATUS)
        usage = aichat.Usage(self.home, CHAT)
        self.assertEqual(usage.read(), {"t": "usage", "context": {"used": 34.0, "size": 200000, "tokens": 68000},
                                        "limits": {"five_hour": {"used": 12.3, "resets_at": 1764870000},
                                                   "seven_day": {"used": 41.0, "resets_at": 1765300000}}})
        self.assertIsNone(usage.read(), "ничего не поменялось — кадр не повторяем")

    def test_new_chat_shows_known_limits(self):
        self.status_line(CHAT, STATUS)
        aichat.Usage(self.home, CHAT).read()
        other = "0a1b2c3d-0000-4000-8000-000000000000"
        self.status_line(other, {"context_window": {"context_window_size": 1000000, "used_percentage": None}})
        self.assertEqual(aichat.Usage(self.home, other).read()["limits"]["five_hour"]["used"], 12.3)
        self.assertNotIn("context", aichat.Usage(self.home, other).read(), "до первого ответа контекст неизвестен")

    def test_api_key_and_no_file(self):
        self.assertIsNone(aichat.Usage(self.home, CHAT).read())
        self.status_line(CHAT, {"context_window": {"context_window_size": 200000, "used_percentage": 5}})
        self.assertEqual(aichat.Usage(self.home, CHAT).read(), {"t": "usage", "context": {"used": 5.0, "size": 200000}})

    def test_delete_removes_status(self):
        self.status_line(CHAT, STATUS)
        with mock.patch.object(aichat, "become_ai"), mock.patch.object(aichat, "alive", return_value=False):
            aichat.delete(self.home, CHAT)
        self.assertFalse(os.path.exists(aichat.status_path(self.home, CHAT)))


if __name__ == "__main__":
    unittest.main()
