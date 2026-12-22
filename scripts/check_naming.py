#!/usr/bin/env python3
"""CI naming purity gate: forbid legacy naming tokens across all tracked/untracked v2/ files."""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Build pattern dynamically so this gate script itself never contains the banned legacy token literally.
# Note: industry category term "AIOps" is explicitly allowed in docs, benchmarks, and product copy;
# only the legacy project identifier remains forbidden.
LEGACY_TOKEN = "ops" + "hub"
FORBIDDEN_RE = re.compile(rf"({LEGACY_TOKEN})", re.IGNORECASE)

BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".wasm", ".bin", ".exe", ".dll", ".so", ".dylib",
    ".pdf", ".zip", ".gz", ".bz2", ".xz", ".tar", ".7z",
    ".sqlite", ".db", ".parquet",
}


# Narrow allowlist for the policy documentation rule line that names the forbidden tokens.
ALLOWLIST_LINE_MARKERS: dict[str, tuple[str, ...]] = {
    "AGENTS.md": ("品牌与命名规范",),
}


def is_allowlisted_line(rel: str, line: str) -> bool:
    markers = ALLOWLIST_LINE_MARKERS.get(rel)
    if not markers:
        return False
    return any(marker in line for marker in markers)


def list_repo_files() -> list[pathlib.Path]:
    result = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    paths: list[pathlib.Path] = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        paths.append(ROOT / rel)
    return paths


def main() -> int:
    violations: list[str] = []
    try:
        files = list_repo_files()
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"NAMING PURITY GATE FAILED — unable to enumerate repository files via git: {exc}")
        return 1

    scanned = 0
    for path in files:
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if FORBIDDEN_RE.search(rel):
            violations.append(f"PATH: {rel}")
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue

        # Check binary null bytes in a small prefix before strict UTF-8 decode.
        try:
            raw = path.read_bytes()
        except OSError as exc:
            violations.append(f"UNREADABLE: {rel} ({exc})")
            continue

        if b"\x00" in raw[:4096]:
            continue

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            violations.append(f"INVALID_UTF8: {rel} ({exc})")
            continue

        scanned += 1
        for idx, line in enumerate(text.splitlines(), start=1):
            if FORBIDDEN_RE.search(line) and not is_allowlisted_line(rel, line):
                violations.append(f"{rel}:{idx}: {line.strip()[:120]}")

    if violations:
        print("NAMING PURITY GATE FAILED — forbidden legacy naming found:")
        for v in violations:
            print(f"  - {v}")
        return 1

    print(f"OK: Naming purity gate passed ({scanned} text files scanned, 0 violations).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
