#!/usr/bin/env python3
"""Fail-closed secret validator for Intermind `--profile full` deployments (H3-03).

Validates all 15 required `INTERMIND_*` secret keys from an env file or the
current process environment, rejecting missing keys, short values (< 32 chars),
low-entropy values (< 8 distinct characters), placeholder/dev-default
substrings, embedded whitespace/control characters, and secret reuse across roles.

Usage:
    python3 scripts/validate_env.py deploy/compose/.env
    python3 scripts/validate_env.py --env-file deploy/compose/.env
    python3 scripts/validate_env.py --from-env
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Mapping

REQUIRED_SECRET_KEYS: tuple[str, ...] = (
    "INTERMIND_DB_PASSWORD",
    "INTERMIND_CP_DB_PASSWORD",
    "INTERMIND_CP_MIGRATOR_DB_PASSWORD",
    "INTERMIND_HARNESS_DB_PASSWORD",
    "INTERMIND_SLEEP_DB_PASSWORD",
    "INTERMIND_PGBOUNCER_DB_PASSWORD",
    "INTERMIND_NATS_TOKEN",
    "INTERMIND_AUTH_SECRET",
    "INTERMIND_EVENT_SIGNING_SECRET",
    "INTERMIND_GUARD_API_TOKEN",
    "INTERMIND_GUARD_HMAC_KEY",
    "INTERMIND_COMPLIANCE_HMAC_KEY",
    "INTERMIND_CONSOLE_CHAIN_KEY",
    "INTERMIND_APPROVAL_HMAC_SECRET",
    "INTERMIND_HARNESS_CARD_HMAC_SECRET",
)

MIN_SECRET_LENGTH = 32
MIN_DISTINCT_CHARS = 8
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
# Keys that `guard-server` hex-decodes when given an even-length hexadecimal string.
HEX_DECODED_KEYS: frozenset[str] = frozenset({"INTERMIND_GUARD_HMAC_KEY"})

FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "replace_with",
    "changeme",
    "example",
    "dev_only",
    "default_",
    "placeholder",
    "your_secret",
)


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a dotenv file into a key-value dict without executing shell code."""
    values: dict[str, str] = {}
    text = path.read_text(encoding="utf-8")
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            raise ValueError(f"{path}:{line_no}: expected KEY=VALUE syntax")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def validate_secrets(env_map: Mapping[str, str]) -> list[str]:
    """Return a list of validation errors (never echoing raw secret values)."""
    errors: list[str] = []
    seen_secrets: dict[str, str] = {}
    for key in REQUIRED_SECRET_KEYS:
        raw_val = env_map.get(key)
        if raw_val is None or not raw_val.strip():
            errors.append(f"{key}: missing or empty")
            continue

        val = raw_val.strip()
        key_issues: list[str] = []
        if len(val) < MIN_SECRET_LENGTH:
            key_issues.append(
                f"length {len(val)} < minimum {MIN_SECRET_LENGTH} characters"
            )
        if key in HEX_DECODED_KEYS and len(val) % 2 == 0 and _HEX_RE.fullmatch(val):
            decoded_len = len(bytes.fromhex(val))
            if decoded_len < MIN_SECRET_LENGTH:
                key_issues.append(
                    f"hex-decoded length {decoded_len} bytes < minimum {MIN_SECRET_LENGTH} bytes "
                    f"(use >= {MIN_SECRET_LENGTH * 2} hex chars or a non-hex secret)"
                )
        distinct_count = len(set(val))
        if distinct_count < MIN_DISTINCT_CHARS:
            key_issues.append(
                f"low entropy ({distinct_count} distinct chars < minimum {MIN_DISTINCT_CHARS})"
            )
        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
            key_issues.append("contains forbidden whitespace or control characters")
        lowered = val.lower()
        matched_forbidden = [s for s in FORBIDDEN_SUBSTRINGS if s in lowered]
        if matched_forbidden:
            key_issues.append(
                f"contains forbidden placeholder substring(s): {', '.join(matched_forbidden)}"
            )
        prev_key = seen_secrets.get(val)
        if prev_key is not None:
            key_issues.append(
                f"reuses secret value from {prev_key} "
                f"(all {len(REQUIRED_SECRET_KEYS)} secrets must be distinct)"
            )
        else:
            seen_secrets[val] = key
        if key_issues:
            errors.append(f"{key}: {'; '.join(key_issues)}")
    return errors


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate all 15 required Intermind --profile full secrets "
            "(fail-closed length, entropy, and placeholder checks)."
        )
    )
    parser.add_argument(
        "positional_env_file",
        nargs="?",
        help="Optional path to a .env file (shorthand for --env-file).",
    )
    parser.add_argument(
        "--env-file",
        dest="env_file",
        help="Path to a .env file to validate.",
    )
    parser.add_argument(
        "--from-env",
        action="store_true",
        help="Validate secrets from the current process environment.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.env_file and args.positional_env_file:
        parser.error("specify either a positional env file or --env-file, not both")

    env_file_arg = args.env_file or args.positional_env_file
    if args.from_env and env_file_arg:
        parser.error("specify either --from-env or an env file, not both")
    if not args.from_env and not env_file_arg:
        parser.error("must specify --from-env or --env-file <path> (or positional <path>)")

    if args.from_env:
        source_label = "process environment"
        env_map: Mapping[str, str] = os.environ
    else:
        env_path = Path(env_file_arg)
        if not env_path.is_file():
            print(f"ERROR: env file not found: {env_path}", file=sys.stderr)
            return 1
        source_label = str(env_path)
        try:
            env_map = parse_env_file(env_path)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            print(f"ERROR: failed to parse env file {env_path}: {exc}", file=sys.stderr)
            return 1

    errors = validate_secrets(env_map)
    if errors:
        print(
            f"FAIL: {len(errors)}/{len(REQUIRED_SECRET_KEYS)} required Intermind secrets "
            f"failed validation ({source_label}):",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: all {len(REQUIRED_SECRET_KEYS)} required Intermind secrets passed "
        f"validation ({source_label})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
