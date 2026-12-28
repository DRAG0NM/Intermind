"""Stdlib-only unit tests for scripts/check_dockerfiles.py."""

from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import check_dockerfiles  # noqa: E402

VALID_DOCKERFILE = """\
FROM golang:1.24-bookworm AS builder
WORKDIR /src
RUN go build -o /out/app ./cmd/server

FROM debian:bookworm-slim AS runtime
COPY --from=builder /out/app /usr/local/bin/app
COPY --chown=intermind:intermind LICENSE THIRD-PARTY-NOTICES.md docs/compliance/sbom.cdx.json /licenses/
USER intermind
ENTRYPOINT ["/usr/local/bin/app"]
"""


class CheckDockerfilesTests(unittest.TestCase):
    def test_current_repo_dockerfiles_pass(self) -> None:
        targets = [
            check_dockerfiles.DEFAULT_COMPOSE_DIR / name
            for name in check_dockerfiles.EXPECTED_DOCKERFILES
        ]
        passed, errors = check_dockerfiles.check_dockerfiles(targets)
        self.assertEqual(errors, [])
        self.assertEqual(passed, 4)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = check_dockerfiles.main([])
        self.assertEqual(rc, 0)
        self.assertIn("OK: 4/4 Dockerfiles passed", stdout.getvalue())

    def test_rejects_latest_and_untagged_from_images(self) -> None:
        latest_df = VALID_DOCKERFILE.replace("debian:bookworm-slim", "debian:latest")
        errs = check_dockerfiles.check_dockerfile_text(latest_df, "Dockerfile.latest")
        self.assertTrue(any(":latest" in e for e in errs), f"Expected :latest error, got {errs}")

        untagged_df = VALID_DOCKERFILE.replace("golang:1.24-bookworm", "golang")
        errs = check_dockerfiles.check_dockerfile_text(untagged_df, "Dockerfile.untagged")
        self.assertTrue(
            any("explicit pinned tag or digest" in e for e in errs),
            f"Expected untagged FROM error, got {errs}",
        )

    def test_accepts_digest_pinned_and_stage_alias_from(self) -> None:
        digest = "a" * 64
        df = f"""\
FROM debian@sha256:{digest} AS base
RUN echo ok

FROM base AS runtime
COPY LICENSE THIRD-PARTY-NOTICES.md docs/compliance/sbom.cdx.json /licenses/
USER 10001:10001
"""
        errs = check_dockerfiles.check_dockerfile_text(df, "Dockerfile.digest")
        self.assertEqual(errs, [])

    def test_rejects_user_root_and_uid_zero(self) -> None:
        for bad_user in ("root", "ROOT", "0", "0:0"):
            with self.subTest(bad_user=bad_user):
                df = VALID_DOCKERFILE.replace("USER intermind", f"USER {bad_user}")
                errs = check_dockerfiles.check_dockerfile_text(df, "Dockerfile.root")
                self.assertTrue(
                    any("privileged user" in e for e in errs),
                    f"Expected root rejection for {bad_user}, got {errs}",
                )

    def test_rejects_missing_user_instruction(self) -> None:
        df = VALID_DOCKERFILE.replace("USER intermind\n", "")
        errs = check_dockerfiles.check_dockerfile_text(df, "Dockerfile.nouser")
        self.assertTrue(
            any("missing non-root USER" in e for e in errs),
            f"Expected missing USER error, got {errs}",
        )

    def test_rejects_missing_licenses_bundle(self) -> None:
        no_copy_df = VALID_DOCKERFILE.replace(
            "COPY --chown=intermind:intermind LICENSE THIRD-PARTY-NOTICES.md docs/compliance/sbom.cdx.json /licenses/\n",
            "",
        )
        errs = check_dockerfiles.check_dockerfile_text(no_copy_df, "Dockerfile.nolic")
        self.assertTrue(
            any("/licenses/" in e and "LICENSE" in e and "sbom.cdx.json" in e for e in errs),
            f"Expected missing /licenses/ error, got {errs}",
        )

        partial_df = VALID_DOCKERFILE.replace("docs/compliance/sbom.cdx.json ", "")
        errs = check_dockerfiles.check_dockerfile_text(partial_df, "Dockerfile.partial")
        self.assertTrue(
            any("docs/compliance/sbom.cdx.json" in e for e in errs),
            f"Expected missing sbom.cdx.json error, got {errs}",
        )

    def test_rejects_curl_pipe_sh_and_remote_exec_in_run(self) -> None:
        bad_runs = [
            "RUN curl -fsSL https://example.com/install.sh | sh",
            "RUN curl -s https://example.com/setup.sh | bash -s",
            "RUN wget -qO- https://example.com/run.sh | /bin/sh",
            "RUN bash <(curl -fsSL https://example.com/install.sh)",
            'RUN eval "$(curl -fsSL https://example.com/env.sh)"',
        ]
        for bad_run in bad_runs:
            with self.subTest(bad_run=bad_run):
                df = VALID_DOCKERFILE.replace(
                    "RUN go build -o /out/app ./cmd/server",
                    bad_run,
                )
                errs = check_dockerfiles.check_dockerfile_text(df, "Dockerfile.pipe")
                self.assertTrue(
                    any("unverified remote script execution" in e for e in errs),
                    f"Expected remote pipe error for {bad_run!r}, got {errs}",
                )

    def test_cli_exits_nonzero_on_violation(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "Dockerfile.bad"
            bad.write_text(VALID_DOCKERFILE.replace("debian:bookworm-slim", "debian:latest"), encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = check_dockerfiles.main([str(bad)])
            self.assertEqual(rc, 1)
            self.assertIn("FAILED:", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
