import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recipes"))
import aifiles  # noqa: E402


def put(path, text="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class FilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.root = os.path.join(self.home, "projects", "market")
        os.makedirs(os.path.join(self.root, "api", ".git"))
        os.makedirs(os.path.join(self.root, "web", ".git"))
        os.makedirs(os.path.join(self.root, "notes"))
        self.where = aifiles.places(self.root, "market")

    def tearDown(self):
        self.tmp.cleanup()

    def mem(self, place_path):
        return aifiles.memory_dir(self.home, place_path)

    def test_places_are_project_and_its_repos(self):
        self.assertEqual(sorted(self.where), ["", "api", "web"])

    def test_repo_in_group_folder(self):
        os.makedirs(os.path.join(self.root, "Projects", "API", "admin", ".git"))
        where = aifiles.places(self.root, "market")
        self.assertIn("Projects/API/admin", where)
        self.assertEqual(aifiles.resolve(self.home, where, "Projects/API/admin/CLAUDE.md"), os.path.join(self.root, "Projects", "API", "admin", "CLAUDE.md"))
        self.assertEqual(aifiles.split_id("Projects/API/admin/:memory/MEMORY.md", where), ("Projects/API/admin", ":memory/MEMORY.md"))
        with self.assertRaises(RuntimeError):
            aifiles.resolve(self.home, where, "Projects/API/CLAUDE.md")

    def test_listing_shows_only_claude_files(self):
        put(os.path.join(self.root, "CLAUDE.md"), "общие")
        put(os.path.join(self.root, "README.md"))
        put(os.path.join(self.root, ".claude", "rules", "go", "style.md"))
        put(os.path.join(self.root, ".claude", "commands", "deploy.md"))
        put(os.path.join(self.root, ".claude", "skills", "release", "SKILL.md"))
        put(os.path.join(self.root, ".claude", "skills", "release", "notes.md"))
        put(os.path.join(self.root, ".claude", "settings.json"), "{}")
        put(os.path.join(self.root, ".env"))
        put(os.path.join(self.root, "api", "CLAUDE.local.md"))
        put(os.path.join(self.mem(self.root), "MEMORY.md"))
        put(os.path.join(self.mem(os.path.join(self.root, "api")), "user_role.md"))
        ids = sorted(f["id"] for f in aifiles.listing(self.home, self.where))
        self.assertEqual(ids, [".claude/commands/deploy.md", ".claude/rules/go/style.md", ".claude/settings.json", ".claude/skills/release/SKILL.md",
                               ":memory/MEMORY.md", "CLAUDE.md", "api/:memory/user_role.md", "api/CLAUDE.local.md"])

    def test_memory_folder_is_named_like_claude_does(self):
        self.assertEqual(aifiles.sanitize("/home/ai/projects/my.app"), "-home-ai-projects-my-app")
        self.assertTrue(self.mem(self.root).endswith(os.path.join(".claude", "projects", aifiles.sanitize(os.path.realpath(self.root)), "memory")))

    def test_only_allowed_paths_resolve(self):
        for bad in ("README.md", ".env", "../CLAUDE.md", "api/../../x/CLAUDE.md", ".claude/settings.yaml", ":memory/../../.credentials.json",
                    ".claude/rules/a/b/c/d.md", "notes/CLAUDE.md", ".claude/skills/x/run.sh", "", None, ".claude/commands/.hidden.md"):
            with self.assertRaises(RuntimeError, msg=bad):
                aifiles.resolve(self.home, self.where, bad)
        self.assertEqual(aifiles.resolve(self.home, self.where, "api/CLAUDE.md"), os.path.join(self.root, "api", "CLAUDE.md"))

    def test_links_are_refused(self):
        outside = os.path.join(self.home, "secret.md")
        put(outside, "секрет")
        os.makedirs(os.path.join(self.root, ".claude"))
        os.symlink(outside, os.path.join(self.root, "CLAUDE.md"))
        os.symlink(self.home, os.path.join(self.root, ".claude", "rules"))
        for file_id in ("CLAUDE.md", ".claude/rules/secret.md"):
            with self.assertRaises(RuntimeError):
                aifiles.resolve(self.home, self.where, file_id)
        self.assertEqual(aifiles.listing(self.home, self.where), [])

    def test_write_checks_what_was_read(self):
        path = aifiles.resolve(self.home, self.where, ".claude/rules/style.md")
        sha = aifiles.write(path, "первая", "")
        with self.assertRaises(aifiles.Changed):
            aifiles.write(path, "затёрла бы", "")
        sha = aifiles.write(path, "вторая", sha)
        self.assertEqual(aifiles.read(path), ("вторая", sha))
        put(path, "переписал Claude")
        with self.assertRaises(aifiles.Changed):
            aifiles.write(path, "моя правка", sha)
        with self.assertRaises(aifiles.Changed):
            aifiles.delete(path, sha)
        aifiles.delete(path, aifiles.read(path)[1])
        self.assertEqual(aifiles.read(path), (None, ""))

    def test_settings_must_be_json_object(self):
        path = aifiles.resolve(self.home, self.where, ".claude/settings.json")
        for bad in ("{", "[]", "1"):
            with self.assertRaises(RuntimeError):
                aifiles.write(path, bad, "")
        aifiles.write(path, '{"permissions": {"allow": ["Bash(npm test)"]}}', "")

    def test_memory_note_creates_its_folder_and_skill_folder_goes_with_skill(self):
        path = aifiles.resolve(self.home, self.where, "web/:memory/MEMORY.md")
        aifiles.write(path, "- заметка", "")
        self.assertTrue(os.path.isfile(os.path.join(self.mem(os.path.join(self.root, "web")), "MEMORY.md")))
        skill = aifiles.resolve(self.home, self.where, ".claude/skills/release/SKILL.md")
        sha = aifiles.write(skill, "---\nname: release\n---", "")
        aifiles.delete(skill, sha)
        self.assertFalse(os.path.exists(os.path.dirname(skill)))

    def test_search_memory_first(self):
        put(os.path.join(self.root, "CLAUDE.md"), "# market\nОплата — через Т-Банк\n")
        put(os.path.join(self.mem(self.root), "project_payments.md"), "---\nname: payments\n---\nОПЛАТА через Т-Банк, вебхук /api/v1/pay\n")
        put(os.path.join(self.mem(os.path.join(self.root, "api")), "MEMORY.md"), "- [Тесты](t.md) — только с Docker\n")
        put(os.path.join(self.root, "README.md"), "оплата тут не ищется")
        hits = aifiles.search(self.home, self.where, "  оплата  ")
        self.assertEqual([(h["id"], h["line"]) for h in hits], [(":memory/project_payments.md", 4), ("CLAUDE.md", 2)],
                         "без учёта регистра, память — первой, файлы вне перечня не ищем")
        self.assertEqual(hits[0]["text"], "ОПЛАТА через Т-Банк, вебхук /api/v1/pay")
        self.assertEqual(aifiles.search(self.home, self.where, "docker")[0]["id"], "api/:memory/MEMORY.md")
        self.assertEqual(aifiles.search(self.home, self.where, "о"), [], "одна буква — не поиск")

    def test_big_and_binary_files(self):
        path = os.path.join(self.root, "CLAUDE.md")
        with open(path, "wb") as f:
            f.write(b"\xff\xfe")
        with self.assertRaises(RuntimeError):
            aifiles.read(path)
        with self.assertRaises(RuntimeError):
            aifiles.write(path, "x" * (aifiles.MAX_FILE + 1), aifiles.current_sha(path))


if __name__ == "__main__":
    unittest.main()
