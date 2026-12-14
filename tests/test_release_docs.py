"""Checks for versioned release instructions and distribution metadata."""
import hashlib
from pathlib import Path
import re
import shutil
import tempfile
import unittest

from tools.build_release import build
from tools.release_docs import MAINTENANCE, QUICK_STARTS, check_core_metadata, check_release_docs
import tomllib


SOURCE = Path(__file__).resolve().parents[1]


class ReleaseDocumentation(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "source"
        files = [*QUICK_STARTS, *MAINTENANCE, "docs/RELEASE-NOTES.md", "docs/INSTALL.md",
                 "pyproject.toml", "bridge/mac_local/__init__.py"]
        for name in files:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SOURCE / name, target)
        self.project = tomllib.loads((self.root / "pyproject.toml").read_text())["project"]
        self.version = self.project["version"]
        self.old = "0.0.7"
        self.assertNotEqual(self.version, self.old)
        self.readme = (self.root / "README.md").read_bytes()
        self.readme_digest = hashlib.sha256(self.readme).hexdigest()

    def check(self):
        return check_release_docs(self.root, self.version)

    def test_current_docs_and_historical_examples(self):
        self.assertEqual(self.check(), self.project)
        example = ("\n## Historical example\n\n**Version:** " + self.old + "\n\n"
                   "Engineering candidate " + self.old + " used ai_engineering_os-" +
                   self.old + "-py3-none-any.whl.\n")
        for path in [*QUICK_STARTS, *MAINTENANCE, "docs/RELEASE-NOTES.md"]:
            with (self.root / path).open("a", encoding="utf-8") as handle:
                handle.write(example)
        self.assertEqual(self.check(), self.project)

    def test_three_maintenance_status_banners_and_build_entry(self):
        for path, banner in zip(MAINTENANCE, ["Version {} is an engineering candidate.",
                                              "Current release {} supports rollback.",
                                              "Engineering candidate {}: local planning."]):
            file = self.root / path
            original = file.read_bytes()
            with self.subTest(path=path):
                file.write_bytes(("> " + banner.format(self.old) + "\n\n").encode() + original)
                output = self.root.parent / "new-build"
                with self.assertRaisesRegex(ValueError, re.escape(path)):
                    build(self.root, output)
                self.assertFalse(output.exists())
            file.write_bytes(original)

    def test_status_must_be_present_nonempty_and_identifiable(self):
        for name in MAINTENANCE:
            file = self.root / name
            original = file.read_text()
            banner, body = original.split("\n\n", 1)
            self.assertTrue(banner.startswith("> "))
            for replacement in ["", ">\n\n", "Ordinary body text.\n\n",
                                "> Engineering candidate\n> " + self.old + "\n\n"]:
                with self.subTest(name=name, replacement=replacement):
                    file.write_text(replacement + body)
                    with self.assertRaisesRegex(ValueError, re.escape(name)):
                        self.check()
            file.write_text("# Maintenance\n\n" + banner + "\n\n" + body)
            self.assertEqual(self.check(), self.project)
            file.write_text(original)

    def test_quick_start_filenames_declarations_and_command_parity(self):
        for name, (_, label) in QUICK_STARTS.items():
            f = self.root / name
            original = f.read_text()
            changes = [(f"ai_engineering_os-{self.version}{suffix}", f"ai_engineering_os-{self.old}{suffix}")
                       for suffix in (".tar.gz", "-py3-none-any.whl")]
            changes.append(("ai-engineering-os-mock doctor", "ai-engineering-os-mock readback"))
            if label:
                changes.append((f"{label} {self.version}", f"{label} {self.old}"))
            for before, after in changes:
                with self.subTest(document=name, item=before):
                    self.assertIn(before, original)
                    f.write_text(original.replace(before, after))
                    with self.assertRaises(ValueError):
                        self.check()
                f.write_text(original)

    def test_current_installation_and_release_notes(self):
        for name, before, after in [
            ("docs/INSTALL.md", f"ai_engineering_os-{self.version}.tar.gz", "absent-filename"),
            ("docs/RELEASE-NOTES.md", f"# {self.version} ", f"# {self.old} "),
        ]:
            f = self.root / name
            original = f.read_text()
            self.assertIn(before, original)
            with self.subTest(document=name):
                f.write_text(original.replace(before, after, 1))
                with self.assertRaises(ValueError):
                    self.check()
            f.write_text(original)

    def test_metadata_must_match_name_version_python_and_exact_readme_bytes(self):
        path = self.root / "METADATA"
        headers = (f"Metadata-Version: 2.4\nName: {self.project['name']}\nVersion: {self.version}\n"
                   f"Requires-Python: {self.project['requires-python']}\nDescription-Content-Type: text/markdown")
        def validate(header, text):
            path.write_bytes(header.encode() + b"\n\n" + text)
            check_core_metadata(path, self.project, self.readme_digest)
        validate(headers, self.readme)
        missing = headers.replace(f"\nVersion: {self.version}", "")
        wrong = headers.replace(f"Version: {self.version}", f"Version: {self.old}")
        for header, body in [(wrong, self.readme), (missing, self.readme),
                             (headers.replace(self.project["name"], "other-project"), self.readme),
                             (headers.replace(self.project["requires-python"], ">=3.9"), self.readme),
                             (headers.replace("text/markdown", "text/plain"), self.readme),
                             (headers + f"\nVersion: {self.version}", self.readme),
                             (headers, self.readme[:-1])]:
            with self.subTest(header=header, bytes_read=len(body)):
                with self.assertRaises(ValueError):
                    validate(header, body)


if __name__ == "__main__":
    unittest.main()
