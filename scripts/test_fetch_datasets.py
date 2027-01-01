"""Stdlib-only unit tests for scripts/fetch_datasets.py."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import fetch_datasets  # noqa: E402


def _write_manifest(base_dir: Path, datasets: list[dict]) -> Path:
    manifest_path = base_dir / "MANIFEST.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "manifest_version": "1.28.0",
                "datasets": datasets,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return manifest_path


class FetchDatasetsTests(unittest.TestCase):
    def test_verify_passes_on_current_repo(self) -> None:
        count, errors = fetch_datasets.verify_datasets()
        self.assertEqual(errors, [])
        self.assertEqual(count, 16)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = fetch_datasets.main(["--verify"])
        self.assertEqual(rc, 0)
        self.assertIn("OK: verified 16/16", stdout.getvalue())

    def test_verify_rejects_falsy_non_list_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "sample.log").write_bytes(b"ok")
            entry = {"path": "sample.log", "bytes": 2, "sha256": hashlib.sha256(b"ok").hexdigest()}
            valid = {"id": "valid", "files": [entry]}
            for files in (None, False, 0, "", {}):
                with self.subTest(files=files):
                    manifest = _write_manifest(base, [valid, {"id": "broken", "files": files}])
                    count, errors = fetch_datasets.verify_datasets(manifest, base)
                    self.assertEqual(count, 1)
                    self.assertEqual(errors, ["broken: 'files' must be a list"])

            manifest = _write_manifest(
                base, [valid, {"id": "external"}, {"id": "empty", "files": []}]
            )
            self.assertEqual(fetch_datasets.verify_datasets(manifest, base), (1, []))

    def test_verify_fails_on_tampered_file(self) -> None:
        payload = b"original log line\n"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "loghub" / "sample.log"
            target.parent.mkdir(parents=True)
            target.write_bytes(b"tampered log line\n")
            manifest = _write_manifest(
                base,
                [
                    {
                        "id": "loghub-2k",
                        "files": [
                            {
                                "path": "loghub/sample.log",
                                "bytes": len(payload),
                                "sha256": digest,
                                "source_url": "https://raw.githubusercontent.com/logpai/loghub/master/sample.log",
                            }
                        ],
                    }
                ],
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = fetch_datasets.main(
                    ["--verify", "--manifest", str(manifest), "--base-dir", str(base)]
                )
            self.assertEqual(rc, 1)
            self.assertIn("sha256 mismatch", stderr.getvalue())

    def test_verify_fails_on_missing_file(self) -> None:
        payload = b"missing\n"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = _write_manifest(
                base,
                [
                    {
                        "id": "loghub-2k",
                        "files": [
                            {
                                "path": "loghub/absent.log",
                                "bytes": len(payload),
                                "sha256": digest,
                                "source_url": "https://raw.githubusercontent.com/logpai/loghub/master/absent.log",
                            }
                        ],
                    }
                ],
            )
            count, errors = fetch_datasets.verify_datasets(manifest, base)
            self.assertEqual(count, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("missing file", errors[0])

    def test_verify_fails_on_size_mismatch_and_bad_sha_format(self) -> None:
        payload = b"abc"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "loghub" / "short.log"
            target.parent.mkdir(parents=True)
            target.write_bytes(payload)
            manifest = _write_manifest(
                base,
                [
                    {
                        "id": "loghub-2k",
                        "files": [
                            {
                                "path": "loghub/short.log",
                                "bytes": 99,
                                "sha256": hashlib.sha256(payload).hexdigest(),
                            },
                            {
                                "path": "loghub/badhash.log",
                                "bytes": 3,
                                "sha256": "NOT-A-VALID-SHA256",
                            },
                        ],
                    }
                ],
            )
            count, errors = fetch_datasets.verify_datasets(manifest, base)
            self.assertEqual(count, 0)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("size mismatch" in e for e in errors))
            self.assertTrue(any("invalid sha256" in e for e in errors))

    def test_rejects_path_traversal_in_manifest_entries(self) -> None:
        traversal_paths = [
            "../outside.log",
            "loghub/../../escape.log",
            "/etc/passwd",
            "C:/Windows/win.ini",
            "loghub\\..\\escape.log",
            "./loghub/dot.log",
            "",
            "loghub/null\x00.log",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for bad_path in traversal_paths:
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(fetch_datasets.DatasetError):
                        fetch_datasets.resolve_safe_dataset_path(base, bad_path)

            manifest = _write_manifest(
                base,
                [
                    {
                        "id": "loghub-2k",
                        "files": [
                            {
                                "path": "../outside.log",
                                "bytes": 3,
                                "sha256": hashlib.sha256(b"abc").hexdigest(),
                            }
                        ],
                    }
                ],
            )
            count, errors = fetch_datasets.verify_datasets(manifest, base)
            self.assertEqual(count, 0)
            self.assertEqual(len(errors), 1)
            self.assertIn("traversal", errors[0].lower())

    def test_rejects_non_https_and_untrusted_fetch_urls(self) -> None:
        bad_urls = [
            "http://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log",
            "https://evil.example/logpai/loghub/master/Apache/Apache_2k.log",
            "https://raw.githubusercontent.com/other/repo/master/file.log",
            "https://raw.githubusercontent.com/logpai/loghub/../other/file.log",
            "https://raw.githubusercontent.com/logpai/loghub/%2e%2e/other/file.log",
            "https://user:pass@raw.githubusercontent.com/logpai/loghub/master/file.log",
            "https://raw.githubusercontent.com:8443/logpai/loghub/master/file.log",
            "https://raw.githubusercontent.com/logpai/loghub/master/file.log?token=abc",
            "file:///etc/passwd",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(fetch_datasets.DatasetError):
                    fetch_datasets.validate_fetch_url(url)

        good_url = "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log"
        self.assertEqual(fetch_datasets.validate_fetch_url(good_url), good_url)

        handler = fetch_datasets._AllowlistedRedirectHandler(fetch_datasets.ALLOWED_FETCH_PREFIXES)
        req = urllib.request.Request(good_url)
        with self.assertRaises(fetch_datasets.DatasetError):
            handler.redirect_request(
                req,
                None,
                302,
                "Found",
                {},
                "https://evil.example/redirected.log",
            )

    def test_fetch_verifies_digest_before_atomic_replace(self) -> None:
        good_bytes = b"valid log content\n"
        good_sha = hashlib.sha256(good_bytes).hexdigest()
        source_url = "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "loghub" / "Linux_2k.log"
            target.parent.mkdir(parents=True)
            target.write_bytes(b"existing-content")
            manifest = _write_manifest(
                base,
                [
                    {
                        "id": "loghub-2k",
                        "files": [
                            {
                                "path": "loghub/Linux_2k.log",
                                "bytes": len(good_bytes),
                                "sha256": good_sha,
                                "source_url": source_url,
                            }
                        ],
                    }
                ],
            )

            # Corrupt download must fail and preserve existing target file intact
            with self.assertRaises(fetch_datasets.DatasetError):
                fetch_datasets.fetch_dataset(
                    "loghub",
                    manifest_path=manifest,
                    base_dir=base,
                    downloader=lambda _: b"corrupted content!",
                )
            self.assertEqual(target.read_bytes(), b"existing-content")

            # Valid download atomically replaces target file
            fetched = fetch_datasets.fetch_dataset(
                "loghub",
                manifest_path=manifest,
                base_dir=base,
                downloader=lambda _: good_bytes,
            )
            self.assertEqual(fetched, ["loghub/Linux_2k.log"])
            self.assertEqual(target.read_bytes(), good_bytes)

            # Unsupported dataset target fails cleanly
            with self.assertRaises(fetch_datasets.DatasetError):
                fetch_datasets.fetch_dataset("unknown-ds", manifest_path=manifest, base_dir=base)

    def test_list_displays_all_registered_datasets(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = fetch_datasets.main(["--list"])
        self.assertEqual(rc, 0)
        output = stdout.getvalue()
        for expected in (
            "loghub-2k",
            "https://github.com/logpai/loghub",
            "Academic/Research",
            "vendored",
            "rcaeval",
            "https://github.com/phamquiluan/RCAEval",
            "openrca",
            "https://github.com/microsoft/OpenRCA",
            "aiopslab",
            "https://github.com/microsoft/AIOpsLab",
            "itbench",
            "https://github.com/ibm-research/ITBench",
            "Apache-2.0",
            "MIT",
        ):
            self.assertIn(expected, output)


if __name__ == "__main__":
    unittest.main()
