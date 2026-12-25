"""Stdlib-only unit tests for scripts/generate_sbom.py."""

from __future__ import annotations

import base64
import re
import sys
import tempfile
import unittest
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import generate_sbom  # noqa: E402

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class GenerateSbomTests(unittest.TestCase):
    def test_resolve_intermind_version(self) -> None:
        self.assertEqual(generate_sbom.resolve_intermind_version(_REPO_ROOT), "1.24.0")

    def test_parse_go_sum_hashes_skips_gomod_and_decodes_h1_sha256(self) -> None:
        raw_digest = bytes(range(32))
        b64_digest = base64.b64encode(raw_digest).decode("ascii")
        sample = "\n".join(
            [
                f"example.com/mod v1.2.3 h1:{b64_digest}",
                f"example.com/mod v1.2.3/go.mod h1:{b64_digest}",
                "example.com/bad v0.1.0 h1:not-valid-base64!!!",
                "example.com/short v0.1.0 h1:" + base64.b64encode(b"abc").decode("ascii"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            go_sum = Path(tmp) / "go.sum"
            go_sum.write_text(sample, encoding="utf-8")
            parsed = generate_sbom._parse_go_sum_hashes(go_sum)

        self.assertEqual(
            parsed,
            {
                ("example.com/mod", "v1.2.3"): {
                    "alg": "SHA-256",
                    "content": raw_digest.hex(),
                }
            },
        )

    def test_build_sbom_deterministic_version_hashes_and_licenses(self) -> None:
        first = generate_sbom.build_sbom(_REPO_ROOT)
        second = generate_sbom.build_sbom(_REPO_ROOT)

        rendered_first = generate_sbom.render_sbom_json(first)
        rendered_second = generate_sbom.render_sbom_json(second)
        self.assertEqual(rendered_first, rendered_second)

        self.assertEqual(first["metadata"]["component"]["version"], "1.24.0")
        self.assertEqual(first["metadata"]["tools"]["components"][0]["version"], "1.24.0")

        components = first["components"]
        go_with_sha256 = [
            c
            for c in components
            if any(
                p["name"] == "intermind:ecosystem" and p["value"] == "go"
                for p in c.get("properties", [])
            )
            and any(
                h.get("alg") == "SHA-256" and _HEX64_RE.fullmatch(h.get("content", ""))
                for h in c.get("hashes", [])
            )
        ]
        self.assertGreaterEqual(
            len(go_with_sha256),
            40,
            f"Expected >= 40 Go components with SHA-256 hashes, got {len(go_with_sha256)}",
        )

        licensed = []
        for comp in components:
            entries = comp.get("licenses") or []
            for entry in entries:
                lic = entry.get("license")
                expr = entry.get("expression")
                has_valid_id = isinstance(lic, dict) and isinstance(lic.get("id"), str) and bool(lic["id"].strip())
                has_valid_expr = isinstance(expr, str) and bool(expr.strip())
                if has_valid_id or has_valid_expr:
                    licensed.append(comp)
                    break
        self.assertGreaterEqual(
            len(licensed),
            150,
            f"Expected >= 150 components with SPDX licenses, got {len(licensed)}",
        )


if __name__ == "__main__":
    unittest.main()
