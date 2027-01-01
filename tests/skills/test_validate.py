"""Regression checks for local links in project skills."""
import tempfile
import unittest
from pathlib import Path

from validate import check_links


class SkillLinks(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.skill = root / "SKILL.md"
        self.skill.write_text("## Local steps\n", encoding="utf-8")
        (root / "Guide.md").write_text(
            "# Check `config.json`!\n## Verify ##\n## Verify\n"
            "\n```powershell\n# Example comment\n```\n"
            "\n~~~\n# Another comment\n~~~\n", encoding="utf-8")

    def test_local_headings_and_duplicate_suffixes(self):
        check_links(self.skill, "[Guide](Guide.md#check-configjson) [Second](Guide.md#verify-1) "
                    "[Local](#local-steps) [Web](https://example.org/#absent)")

    def test_missing_heading_or_file_fails(self):
        for link in ("Guide.md#missing", "Guide.md#verify-2", "#absent", "absent.md", "absent.md#verify"):
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, link):
                check_links(self.skill, f"[See here]({link})")

    def test_code_samples_do_not_create_links_or_headings(self):
        check_links(self.skill, "```md\n[example](absent.md)\n```")
        for fragment in ("example-comment", "another-comment"):
            with self.subTest(fragment=fragment), self.assertRaisesRegex(ValueError, fragment):
                check_links(self.skill, f"[Example](Guide.md#{fragment})")
