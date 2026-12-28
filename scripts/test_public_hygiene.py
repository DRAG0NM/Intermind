"""Stdlib-only unit tests for scripts/check_public_hygiene.py."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import check_public_hygiene  # noqa: E402


def _seed_clean_repo(root: pathlib.Path) -> None:
    for rel in check_public_hygiene.REQUIRED_PUBLIC_FILES:
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"placeholder content for {rel}\n", encoding="utf-8")


class CheckPublicHygieneTests(unittest.TestCase):
    def test_clean_synthetic_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_clean_repo(root)
            (root / "src").mkdir()
            (root / "src" / "main.py").write_text(
                "EXAMPLE_PATH = '/Users/<username>/project'\n"
                "AWS_EXAMPLE = 'AKIA" + "IOSFODNN7EXAMPLE'\n",
                encoding="utf-8",
            )
            scanned, violations = check_public_hygiene.scan_repo(root)
            self.assertEqual(violations, [])
            self.assertGreaterEqual(scanned, len(check_public_hygiene.REQUIRED_PUBLIC_FILES) + 1)

    def test_missing_required_root_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_clean_repo(root)
            (root / "SECURITY.md").unlink()
            _, violations = check_public_hygiene.scan_repo(root)
            self.assertTrue(
                any("MISSING_REQUIRED_FILE: SECURITY.md" in v for v in violations),
                f"Expected missing SECURITY.md violation, got {violations}",
            )

    def test_empty_required_root_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_clean_repo(root)
            (root / "CONTRIBUTING.md").write_text("   \n\t\n", encoding="utf-8")
            _, violations = check_public_hygiene.scan_repo(root)
            self.assertTrue(
                any("EMPTY_REQUIRED_FILE: CONTRIBUTING.md" in v for v in violations),
                f"Expected empty CONTRIBUTING.md violation, got {violations}",
            )

    def test_leaked_local_paths_rejected(self) -> None:
        cases = [
            "path = r'" + "C:" + r"\Users\alice\secret.txt'\n",
            "path = '" + "C:" + "/Users/alice/secret.txt'\n",
            "path = r'" + "D:" + r"\Stranger" + "_things\\Intermind\\notes.md'\n",
            "path = '" + "D:" + "/Stranger" + "_things/Intermind/notes.md'\n",
            "path = '" + "/Users/alice/dev/repo'\n",
        ]
        for idx, snippet in enumerate(cases):
            with self.subTest(case=idx):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    _seed_clean_repo(root)
                    (root / "config.py").write_text(snippet, encoding="utf-8")
                    _, violations = check_public_hygiene.scan_repo(root)
                    self.assertTrue(
                        any(v.startswith("LOCAL_PATH[") for v in violations),
                        f"Expected LOCAL_PATH violation for {snippet!r}, got {violations}",
                    )

    def test_unexempted_private_key_rejected(self) -> None:
        pem = "-" * 5 + "BEGIN " + "RSA PRIVATE KEY" + "-" * 5 + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_clean_repo(root)
            (root / "app.py").write_text(pem, encoding="utf-8")
            _, violations = check_public_hygiene.scan_repo(root)
            self.assertTrue(
                any(v.startswith("PRIVATE_KEY: app.py:1") for v in violations),
                f"Expected PRIVATE_KEY violation, got {violations}",
            )

    def test_private_key_in_test_fixture_allowed(self) -> None:
        pem = "-" * 5 + "BEGIN " + "OPENSSH PRIVATE KEY" + "-" * 5 + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_clean_repo(root)
            fixture = root / "tests" / "test_redaction.py"
            fixture.parent.mkdir(parents=True)
            fixture.write_text(pem, encoding="utf-8")
            _, violations = check_public_hygiene.scan_repo(root)
            self.assertEqual(violations, [])

    def test_unexempted_live_token_prefix_rejected(self) -> None:
        fake_ghp = "ghp" + "_" + ("a1B2c3D4e5" * 4)
        fake_sk = "sk-" + ("z9Y8x7W6v5" * 4)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_clean_repo(root)
            (root / "client.py").write_text(
                f"GH_TOKEN = '{fake_ghp}'\nLLM_KEY = '{fake_sk}'\n",
                encoding="utf-8",
            )
            _, violations = check_public_hygiene.scan_repo(root)
            self.assertTrue(any("SECRET_TOKEN[github_pat_classic]" in v for v in violations))
            self.assertTrue(any("SECRET_TOKEN[openai_key]" in v for v in violations))

    def test_excluded_directories_and_self_exempt_files_skipped(self) -> None:
        pem = "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5 + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_clean_repo(root)
            (root / "node_modules" / "pkg").mkdir(parents=True)
            (root / "node_modules" / "pkg" / "index.js").write_text(pem, encoding="utf-8")
            (root / "scripts").mkdir(parents=True)
            (root / "scripts" / "check_public_hygiene.py").write_text(pem, encoding="utf-8")
            _, violations = check_public_hygiene.scan_repo(root)
            self.assertEqual(violations, [])

    def test_current_repository_passes_public_hygiene(self) -> None:
        scanned, violations = check_public_hygiene.scan_repo(_REPO_ROOT)
        self.assertGreater(scanned, 0)
        self.assertEqual(violations, [], f"Repository hygiene violations: {violations}")


if __name__ == "__main__":
    unittest.main()
