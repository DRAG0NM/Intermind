#!/usr/bin/env python3
"""Stdlib-only security and license-bundling CI gate for Intermind production Dockerfiles.

Enforces across all 4 production Dockerfiles in deploy/compose/:
1. Every FROM image uses an explicit pinned tag or digest (rejects :latest and bare
   untagged external images; allows scratch and previously defined stage aliases).
2. Final runtime stage runs as a non-root USER (not root or UID 0).
3. Final runtime stage bundles /licenses/ containing LICENSE, THIRD-PARTY-NOTICES.md,
   and docs/compliance/sbom.cdx.json.
4. No `curl | sh` or other unverified remote pipe execution in RUN layers.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPOSE_DIR = REPO_ROOT / "deploy" / "compose"

EXPECTED_DOCKERFILES: tuple[str, ...] = (
    "Dockerfile.control-plane",
    "Dockerfile.guard",
    "Dockerfile.harness",
    "Dockerfile.web",
)

REQUIRED_LICENSE_FILES: tuple[str, ...] = (
    "LICENSE",
    "THIRD-PARTY-NOTICES.md",
    "docs/compliance/sbom.cdx.json",
)

_DIGEST_RE = re.compile(r"@sha(?:256|512):[0-9a-fA-F]{64,128}$")

# Matches unverified remote fetch piped directly into a shell or script interpreter.
_REMOTE_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^;&\n]*?(?<!\|)\|(?!\|)\s*(?:(?:sudo|env)\s+)?(?:/[a-zA-Z0-9._/-]*/)?(?:sh|bash|dash|ash|zsh|ksh|fish|python3?|perl|ruby|node)\b",
    re.IGNORECASE,
)

# Matches shell process substitution such as `bash <(curl ...)` or `sh <(wget ...)`.
_REMOTE_PROCSUB_RE = re.compile(
    r"\b(?:sh|bash|dash|ash|zsh|ksh)\b[^;\n]*<\(\s*(?:curl|wget)\b",
    re.IGNORECASE,
)

# Matches `eval "$(curl ...)"` / `eval "$(wget ...)"`.
_REMOTE_EVAL_RE = re.compile(
    r"\beval\b[^;\n]*(?:\$\(|`)\s*(?:curl|wget)\b",
    re.IGNORECASE,
)

_INSTRUCTION_RE = re.compile(r"^([A-Za-z]+)\s+(.*)$")


@dataclass
class Instruction:
    keyword: str
    args: str
    line_no: int


@dataclass
class Stage:
    index: int
    image: str
    alias: str | None
    line_no: int
    instructions: list[Instruction] = field(default_factory=list)


def parse_instructions(text: str) -> list[Instruction]:
    """Parse Dockerfile text into logical instructions, joining backslash continuations."""
    raw_lines = text.splitlines()
    instructions: list[Instruction] = []

    buf: list[str] = []
    start_line = 0

    for idx, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        else:
            if stripped.startswith("#"):
                continue

        if stripped.endswith("\\"):
            buf.append(stripped[:-1].rstrip())
            continue

        buf.append(stripped)
        logical = " ".join(part for part in buf if part).strip()
        buf = []
        if not logical:
            continue
        match = _INSTRUCTION_RE.match(logical)
        if match:
            instructions.append(
                Instruction(
                    keyword=match.group(1).upper(),
                    args=match.group(2).strip(),
                    line_no=start_line,
                )
            )

    if buf:
        logical = " ".join(part for part in buf if part).strip()
        match = _INSTRUCTION_RE.match(logical)
        if match:
            instructions.append(
                Instruction(
                    keyword=match.group(1).upper(),
                    args=match.group(2).strip(),
                    line_no=start_line,
                )
            )

    return instructions


def _parse_from(args: str) -> tuple[str, str | None]:
    tokens = args.split()
    pos = 0
    while pos < len(tokens) and tokens[pos].startswith("--"):
        pos += 1
    if pos >= len(tokens):
        return "", None
    image = tokens[pos]
    alias: str | None = None
    if pos + 2 < len(tokens) and tokens[pos + 1].upper() == "AS":
        alias = tokens[pos + 2].lower()
    return image, alias


def _check_from_pinning(
    image: str,
    known_aliases: set[str],
    line_no: int,
) -> list[str]:
    if not image:
        return [f"line {line_no}: empty FROM image reference"]

    lower = image.lower()
    if lower == "scratch" or lower in known_aliases:
        return []

    if _DIGEST_RE.search(image):
        return []

    # Reject digest syntax with invalid digest format.
    if "@" in image:
        return [f"line {line_no}: FROM image '{image}' has an invalid or unpinned digest"]

    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return [
            f"line {line_no}: FROM image '{image}' must specify an explicit pinned tag or digest"
        ]

    tag = last_segment.rsplit(":", 1)[1].strip()
    if not tag:
        return [
            f"line {line_no}: FROM image '{image}' has an empty tag; pin an explicit tag or digest"
        ]
    if tag.lower() == "latest":
        return [
            f"line {line_no}: FROM image '{image}' uses forbidden ':latest' tag; pin an explicit version tag or digest"
        ]
    return []


def _parse_copy_sources_and_dest(args: str) -> tuple[list[str], str] | None:
    stripped = args.strip()
    # Skip leading COPY flags such as --from=..., --chown=..., --chmod=..., --link.
    while stripped.startswith("--"):
        parts = stripped.split(None, 1)
        if len(parts) < 2:
            return None
        stripped = parts[1].strip()

    if not stripped:
        return None

    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        if not isinstance(items, list) or len(items) < 2:
            return None
        if not all(isinstance(x, str) for x in items):
            return None
        return items[:-1], items[-1]

    try:
        tokens = shlex.split(stripped)
    except ValueError:
        tokens = stripped.split()
    if len(tokens) < 2:
        return None
    return tokens[:-1], tokens[-1]


def _normalize_src(src: str) -> str:
    return src.strip().removeprefix("./").replace("\\", "/")


def _normalize_dest(dest: str) -> str:
    return dest.strip().replace("\\", "/")


def _check_license_bundling(final_stage: Stage) -> list[str]:
    found: set[str] = set()

    for inst in final_stage.instructions:
        if inst.keyword != "COPY":
            continue
        parsed = _parse_copy_sources_and_dest(inst.args)
        if parsed is None:
            continue
        sources, raw_dest = parsed
        dest = _normalize_dest(raw_dest)
        dest_is_licenses_dir = dest in ("/licenses", "/licenses/")

        for raw_src in sources:
            src = _normalize_src(raw_src)
            for req in REQUIRED_LICENSE_FILES:
                req_name = Path(req).name
                if src == req and (dest_is_licenses_dir or dest == f"/licenses/{req_name}"):
                    found.add(req)

    missing = [req for req in REQUIRED_LICENSE_FILES if req not in found]
    if missing:
        return [
            f"final stage (line {final_stage.line_no}): missing required file(s) copied into /licenses/: {', '.join(missing)}"
        ]
    return []


def _check_non_root_user(final_stage: Stage) -> list[str]:
    user_instructions = [inst for inst in final_stage.instructions if inst.keyword == "USER"]
    if not user_instructions:
        return [f"final stage (line {final_stage.line_no}): missing non-root USER instruction"]

    last_user = user_instructions[-1]
    raw_user = last_user.args.strip().split(":", 1)[0].strip()
    if not raw_user:
        return [f"line {last_user.line_no}: empty USER instruction in final stage"]
    if raw_user.lower() in ("root", "0"):
        return [
            f"line {last_user.line_no}: final runtime stage runs as forbidden privileged user '{raw_user}'"
        ]
    return []


def _check_run_safety(instructions: list[Instruction]) -> list[str]:
    violations: list[str] = []
    for inst in instructions:
        if inst.keyword != "RUN":
            continue
        if (
            _REMOTE_PIPE_RE.search(inst.args)
            or _REMOTE_PROCSUB_RE.search(inst.args)
            or _REMOTE_EVAL_RE.search(inst.args)
        ):
            violations.append(
                f"line {inst.line_no}: unverified remote script execution in RUN layer"
            )
    return violations


def check_dockerfile_text(content: str, label: str = "<dockerfile>") -> list[str]:
    """Validate Dockerfile text against all security and license-bundling policies."""
    instructions = parse_instructions(content)
    if not instructions:
        return [f"{label}: empty Dockerfile (no instructions found)"]

    stages: list[Stage] = []
    known_aliases: set[str] = set()
    violations: list[str] = []

    for inst in instructions:
        if inst.keyword == "FROM":
            image, alias = _parse_from(inst.args)
            for err in _check_from_pinning(image, known_aliases, inst.line_no):
                violations.append(f"{label}: {err}")
            stage = Stage(index=len(stages), image=image, alias=alias, line_no=inst.line_no)
            stages.append(stage)
            if alias:
                known_aliases.add(alias)
        elif stages:
            stages[-1].instructions.append(inst)

    if not stages:
        return [f"{label}: no FROM instruction found"]

    for err in _check_run_safety(instructions):
        violations.append(f"{label}: {err}")

    final_stage = stages[-1]
    for err in _check_non_root_user(final_stage):
        violations.append(f"{label}: {err}")

    for err in _check_license_bundling(final_stage):
        violations.append(f"{label}: {err}")

    return violations


def check_dockerfile(path: Path) -> list[str]:
    if not path.exists():
        return [f"{path.name}: file not found at {path}"]
    if not path.is_file():
        return [f"{path.name}: not a regular file at {path}"]
    text = path.read_text(encoding="utf-8")
    return check_dockerfile_text(text, label=path.name)


def check_dockerfiles(paths: list[Path]) -> tuple[int, list[str]]:
    errors: list[str] = []
    passed = 0
    for path in paths:
        file_errors = check_dockerfile(path)
        if file_errors:
            errors.extend(file_errors)
        else:
            passed += 1
    return passed, errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate production Dockerfiles for image pinning, non-root USER, /licenses/ bundling, and safe RUN layers."
    )
    parser.add_argument(
        "--compose-dir",
        type=Path,
        default=DEFAULT_COMPOSE_DIR,
        help="Directory containing the production Dockerfiles (default: deploy/compose).",
    )
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        help="Optional explicit Dockerfile paths to validate (overrides --compose-dir default set).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.files:
        targets = args.files
    else:
        targets = [args.compose_dir / name for name in EXPECTED_DOCKERFILES]

    if not targets:
        print("ERROR: no Dockerfiles specified to check", file=sys.stderr)
        return 1

    passed, errors = check_dockerfiles(targets)
    total = len(targets)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"FAILED: Dockerfile policy check failed ({passed}/{total} passed, {len(errors)} violation(s))",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: {passed}/{total} Dockerfiles passed (pinned FROM, non-root USER, /licenses/ bundle, no remote pipe RUN)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
