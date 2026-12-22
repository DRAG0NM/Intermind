#!/usr/bin/env python3
"""CI naming purity gate: forbid legacy `aiops` / `opshub` naming in v2/ development artifacts."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCAN_DIRS = ("contracts", "crates", "services", "apps", "deploy")
ROOT_FILES = ("README.md", "README.zh-CN.md", "justfile", "Cargo.toml", "LICENSE")
SKIP_DIR_NAMES = {".git", "node_modules", "target", ".venv", "dist", "__pycache__", ".pytest_cache"}
FORBIDDEN_RE = re.compile(r"(aiops|opshub)", re.IGNORECASE)
ALLOWED_SUFFIXES = {
    ".rs", ".go", ".py", ".ts", ".tsx", ".js", ".cjs", ".mjs", ".css", ".html",
    ".json", ".yaml", ".yml", ".toml", ".proto", ".sql", ".sh", ".md", ".ini",
}


def main() -> int:
    violations: list[str] = []
    for rel_dir in SCAN_DIRS:
        base = ROOT / rel_dir
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if any(part in SKIP_DIR_NAMES for part in path.parts):
                continue
            rel = path.relative_to(ROOT).as_posix()
            if FORBIDDEN_RE.search(rel):
                violations.append(f"PATH: {rel}")
            if path.is_file() and (path.suffix.lower() in ALLOWED_SUFFIXES or path.name in {"Dockerfile", "justfile"}):
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for idx, line in enumerate(text.splitlines(), start=1):
                    if FORBIDDEN_RE.search(line):
                        violations.append(f"{rel}:{idx}: {line.strip()[:120]}")

    for name in ROOT_FILES:
        path = ROOT / name
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, line in enumerate(text.splitlines(), start=1):
                if FORBIDDEN_RE.search(line):
                    violations.append(f"{name}:{idx}: {line.strip()[:120]}")

    if violations:
        print("NAMING PURITY GATE FAILED — forbidden legacy naming (`aiops`/`opshub`) found:")
        for v in violations:
            print(f"  - {v}")
        return 1

    print("OK: Naming purity gate passed (0 `aiops`/`opshub` occurrences in v2/).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
