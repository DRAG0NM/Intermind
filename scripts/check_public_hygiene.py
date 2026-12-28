#!/usr/bin/env python3
"""Stdlib-only public-release leak and repository hygiene gate for Intermind.

Checks:
1. Required public-release root files exist and are non-empty.
2. Zero leaked personal local machine paths across tracked text files.
3. Zero unexempted live private keys or high-risk API token prefixes.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys
from typing import Iterable

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

REQUIRED_PUBLIC_FILES: tuple[str, ...] = (
    "LICENSE",
    "README.md",
    "README.zh-CN.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "THIRD-PARTY-NOTICES.md",
    "docs/compliance/sbom.cdx.json",
)

SELF_EXEMPT_FILES: frozenset[str] = frozenset(
    {
        "scripts/check_public_hygiene.py",
        "scripts/test_public_hygiene.py",
    }
)

EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "target",
        ".venv",
        "dist",
        "__pycache__",
        ".pytest_cache",
    }
)

BINARY_SUFFIXES: frozenset[str] = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".wasm", ".bin", ".exe", ".dll", ".so", ".dylib",
        ".pdf", ".zip", ".gz", ".bz2", ".xz", ".tar", ".7z",
        ".sqlite", ".db", ".parquet",
    }
)

# Construct personal-path patterns dynamically so this gate script avoids literal matches.
_WIN_USERS_BS = "C:" + r"\\Users\\"
_WIN_USERS_FS = "C:" + "/Users/"
_WORK_DRIVE_BS = "D:" + r"\\Stranger" + "_things"
_WORK_DRIVE_FS = "D:" + "/Stranger" + "_things"
_MAC_USERS_FS = "/" + "Users" + "/"

LOCAL_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_users_path", re.compile(_WIN_USERS_BS + r"(?!<|\.\.)[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("windows_users_posix_path", re.compile(_WIN_USERS_FS + r"(?!<|\.\.)[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("local_workspace_path_bs", re.compile(_WORK_DRIVE_BS, re.IGNORECASE)),
    ("local_workspace_path_fs", re.compile(_WORK_DRIVE_FS, re.IGNORECASE)),
    ("macos_users_path", re.compile(_MAC_USERS_FS + r"(?!<|\.\.)[A-Za-z0-9._-]+/")),
)

# Construct secret header/token patterns dynamically.
_PEM_HEADER = "-" * 5 + "BEGIN "
_PEM_KEY_RE = re.compile(
    _PEM_HEADER + r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY" + "-" * 5
)

HIGH_RISK_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat_classic", re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{30,}\b")),
    ("github_pat_fine", re.compile(r"\b" + "github_pat" + r"_[A-Za-z0-9_]{30,}\b")),
    ("anthropic_key", re.compile(r"\b" + "sk-ant" + r"-[A-Za-z0-9_-]{32,}\b")),
    ("openai_key", re.compile(r"\b" + "sk-" + r"(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("aws_access_key", re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\b" + "xox" + r"[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("google_api_key", re.compile(r"\b" + "AIza" + r"[0-9A-Za-z_-]{35}\b")),
)

# Well-known documentation-only synthetic examples explicitly permitted.
ALLOWED_EXAMPLE_TOKENS: frozenset[str] = frozenset(
    {
        "AKIA" + "IOSFODNN7EXAMPLE",
    }
)


def _is_test_or_fixture_path(rel_posix: str) -> bool:
    parts = rel_posix.lower().split("/")
    filename = parts[-1]
    if any(seg in ("tests", "test", "fixtures", "evals", "__tests__") for seg in parts[:-1]):
        return True
    if filename.startswith("test_") or filename.endswith(
        ("_test.go", "_test.py", "_test.rs", ".test.ts", ".test.tsx", ".spec.ts", ".spec.tsx")
    ):
        return True
    return False


def _is_doc_or_eval_example_path(rel_posix: str) -> bool:
    if _is_test_or_fixture_path(rel_posix):
        return True
    lower = rel_posix.lower()
    if lower.startswith(("docs/", "deploy/benchmarks/")):
        return True
    if lower.endswith(".md"):
        return True
    return False


def _walk_repo_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        files.append(path)
    files.sort()
    return files


def list_repo_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Enumerate tracked/untracked non-ignored files via git, falling back to directory walk."""
    git_dir = root / ".git"
    if git_dir.exists():
        try:
            result = subprocess.run(
                ["git", "ls-files", "-co", "--exclude-standard", "-z"],
                cwd=root,
                check=True,
                capture_output=True,
            )
            paths: list[pathlib.Path] = []
            for raw in result.stdout.split(b"\0"):
                if not raw:
                    continue
                rel = raw.decode("utf-8", errors="surrogateescape")
                candidate = root / rel
                rel_parts = pathlib.PurePosixPath(rel).parts
                if any(part in EXCLUDED_DIRS for part in rel_parts):
                    continue
                if candidate.is_file():
                    paths.append(candidate)
            return paths
        except (OSError, subprocess.CalledProcessError):
            pass
    return _walk_repo_files(root)


def check_required_files(root: pathlib.Path) -> list[str]:
    violations: list[str] = []
    for rel in REQUIRED_PUBLIC_FILES:
        target = root / rel
        if not target.is_file():
            violations.append(f"MISSING_REQUIRED_FILE: {rel}")
            continue
        try:
            raw = target.read_bytes()
        except OSError as exc:
            violations.append(f"UNREADABLE_REQUIRED_FILE: {rel} ({exc})")
            continue
        if not raw.strip():
            violations.append(f"EMPTY_REQUIRED_FILE: {rel}")
    return violations


# Source files containing inline #[cfg(test)] synthetic redaction fixtures.
INLINE_REDACTION_TEST_FILES: frozenset[str] = frozenset(
    {
        "crates/intermind-guard/src/redact.rs",
    }
)

# SHA-256-verified upstream public datasets containing historical third-party
# runtime paths inside raw log entries (not maintainer local paths).
VENDORED_WINDOWS_USERS_EXEMPT_FILES: frozenset[str] = frozenset(
    {
        "deploy/benchmarks/datasets/loghub/Hadoop_2k.log",
    }
)


def _scan_text_lines(rel: str, text: str) -> Iterable[str]:
    is_test_fixture = _is_test_or_fixture_path(rel)
    is_doc_example = _is_doc_or_eval_example_path(rel)
    is_inline_redact_file = rel in INLINE_REDACTION_TEST_FILES
    in_rust_cfg_test = False

    for lineno, line in enumerate(text.splitlines(), start=1):
        if is_inline_redact_file and line.strip() == "#[cfg(test)]":
            in_rust_cfg_test = True

        for label, pattern in LOCAL_PATH_PATTERNS:
            if label == "windows_users_path" and rel in VENDORED_WINDOWS_USERS_EXEMPT_FILES:
                continue
            if pattern.search(line):
                yield f"LOCAL_PATH[{label}]: {rel}:{lineno}: {line.strip()[:140]}"

        skip_secrets = is_test_fixture or (is_inline_redact_file and in_rust_cfg_test)
        skip_tokens = is_doc_example or (is_inline_redact_file and in_rust_cfg_test)

        if not skip_secrets and _PEM_KEY_RE.search(line):
            yield f"PRIVATE_KEY: {rel}:{lineno}: private key header detected"

        if not skip_tokens:
            for label, pattern in HIGH_RISK_TOKEN_PATTERNS:
                for match in pattern.finditer(line):
                    token = match.group(0)
                    if token in ALLOWED_EXAMPLE_TOKENS:
                        continue
                    redacted = token[:8] + "..."
                    yield f"SECRET_TOKEN[{label}]: {rel}:{lineno}: potential token ({redacted})"


def scan_repo(root: pathlib.Path = REPO_ROOT) -> tuple[int, list[str]]:
    """Run all public-release hygiene checks against root and return (scanned_files, violations)."""
    violations: list[str] = []
    violations.extend(check_required_files(root))

    scanned = 0
    for path in list_repo_files(root):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in SELF_EXEMPT_FILES:
            continue
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue

        try:
            raw = path.read_bytes()
        except OSError as exc:
            violations.append(f"UNREADABLE: {rel} ({exc})")
            continue

        if b"\x00" in raw[:4096]:
            continue

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            # Skip non-UTF-8 files (e.g., vendor logs with legacy encodings) cleanly.
            continue

        scanned += 1
        violations.extend(_scan_text_lines(rel, text))

    return scanned, violations


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Enforce public-release leak & hygiene checks across the Intermind repository."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=REPO_ROOT,
        help="Repository root directory to scan (default: Intermind repository root).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    scanned, violations = scan_repo(args.root.resolve())
    if violations:
        print("PUBLIC HYGIENE GATE FAILED — violation(s) found:")
        for item in violations:
            print(f"  - {item}")
        return 1
    print(
        f"OK: Public hygiene gate passed ({scanned} text files scanned, "
        f"{len(REQUIRED_PUBLIC_FILES)}/{len(REQUIRED_PUBLIC_FILES)} required files present, 0 violations)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
