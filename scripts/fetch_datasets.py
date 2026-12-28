#!/usr/bin/env python3
"""Stdlib-only verifier and allowlisted fetcher for Intermind benchmark datasets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASE_DIR = REPO_ROOT / "deploy" / "benchmarks" / "datasets"
DEFAULT_MANIFEST_PATH = DEFAULT_BASE_DIR / "MANIFEST.json"

ALLOWED_FETCH_HOST = "raw.githubusercontent.com"
ALLOWED_FETCH_PREFIXES: tuple[str, ...] = (
    "https://raw.githubusercontent.com/logpai/loghub/",
)
FETCH_ALIASES: dict[str, str] = {
    "loghub": "loghub-2k",
    "loghub-2k": "loghub-2k",
}
MAX_FETCH_BYTES = 50 * 1024 * 1024  # 50 MiB safety bound per file
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_PREFIX_RE = re.compile(r"^[a-zA-Z]:")
_HASH_CHUNK_BYTES = 64 * 1024


class DatasetError(ValueError):
    """Raised on manifest validation, path traversal, URL allowlist, or digest errors."""


def load_manifest(manifest_path: Path = DEFAULT_MANIFEST_PATH) -> dict[str, Any]:
    raw = manifest_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise DatasetError(f"Manifest root must be a JSON object: {manifest_path}")
    datasets = data.get("datasets")
    if not isinstance(datasets, list):
        raise DatasetError("Manifest 'datasets' field must be a list")
    return data


def resolve_safe_dataset_path(base_dir: Path, rel_path: str) -> Path:
    """Resolve a manifest-relative path strictly inside base_dir, rejecting traversal."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise DatasetError(f"Invalid empty dataset path: {rel_path!r}")
    if "\x00" in rel_path:
        raise DatasetError(f"Null byte rejected in dataset path: {rel_path!r}")
    if "\\" in rel_path:
        raise DatasetError(f"Backslash rejected in dataset path: {rel_path!r}")
    if rel_path.startswith("/") or _DRIVE_PREFIX_RE.match(rel_path):
        raise DatasetError(f"Absolute dataset path rejected: {rel_path!r}")

    pure = PurePosixPath(rel_path)
    if pure.is_absolute():
        raise DatasetError(f"Absolute dataset path rejected: {rel_path!r}")
    raw_parts = rel_path.split("/")
    if not raw_parts or any(part in ("", ".", "..") for part in raw_parts):
        raise DatasetError(f"Path traversal rejected in dataset path: {rel_path!r}")

    base_resolved = base_dir.resolve()
    candidate = (base_resolved / Path(*raw_parts)).resolve()
    if candidate == base_resolved or not candidate.is_relative_to(base_resolved):
        raise DatasetError(f"Dataset path escapes {base_resolved}: {rel_path!r}")
    return candidate


def validate_fetch_url(
    url: str,
    allowed_prefixes: tuple[str, ...] = ALLOWED_FETCH_PREFIXES,
) -> str:
    """Validate that a fetch URL is HTTPS, host-pinned, traversal-free, and allowlisted."""
    if not isinstance(url, str) or not url:
        raise DatasetError(f"Invalid fetch URL: {url!r}")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in url):
        raise DatasetError(f"Control character or whitespace in fetch URL: {url!r}")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise DatasetError(f"Non-HTTPS fetch URL rejected: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise DatasetError(f"Embedded credentials rejected in fetch URL: {url!r}")
    if parsed.hostname != ALLOWED_FETCH_HOST or parsed.port not in (None, 443):
        raise DatasetError(f"Untrusted host in fetch URL: {url!r}")
    if parsed.query or parsed.fragment:
        raise DatasetError(f"Query/fragment rejected in fetch URL: {url!r}")

    decoded_path = urllib.parse.unquote(parsed.path)
    if "\\" in decoded_path or "\x00" in decoded_path:
        raise DatasetError(f"Invalid character in fetch URL path: {url!r}")
    if any(seg == ".." for seg in decoded_path.split("/")):
        raise DatasetError(f"Path traversal rejected in fetch URL: {url!r}")

    if not any(url.startswith(prefix) for prefix in allowed_prefixes):
        raise DatasetError(f"Fetch URL outside allowlisted prefixes: {url!r}")
    return url


def _validate_file_entry(entry: Any) -> tuple[str, str, int]:
    if not isinstance(entry, dict):
        raise DatasetError(f"File entry must be an object: {entry!r}")
    rel_path = entry.get("path")
    sha256 = entry.get("sha256")
    size_bytes = entry.get("bytes")
    if not isinstance(rel_path, str):
        raise DatasetError(f"File entry missing string 'path': {entry!r}")
    if not isinstance(sha256, str) or not _SHA256_HEX_RE.fullmatch(sha256):
        raise DatasetError(f"File entry {rel_path!r} has invalid sha256: {sha256!r}")
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
        raise DatasetError(f"File entry {rel_path!r} has invalid byte size: {size_bytes!r}")
    return rel_path, sha256, size_bytes


def sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def verify_datasets(
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    base_dir: Path = DEFAULT_BASE_DIR,
) -> tuple[int, list[str]]:
    """Verify every vendored file exists and matches exact SHA-256 and byte size."""
    manifest = load_manifest(manifest_path)
    errors: list[str] = []
    verified_count = 0

    for dataset in manifest["datasets"]:
        if not isinstance(dataset, dict):
            errors.append(f"Invalid dataset entry: {dataset!r}")
            continue
        ds_id = str(dataset.get("id", "<unknown>"))
        files = dataset.get("files") or []
        if not isinstance(files, list):
            errors.append(f"{ds_id}: 'files' must be a list")
            continue
        for entry in files:
            try:
                rel_path, expected_sha, expected_bytes = _validate_file_entry(entry)
                target = resolve_safe_dataset_path(base_dir, rel_path)
            except DatasetError as exc:
                errors.append(f"{ds_id}: {exc}")
                continue

            if not target.exists():
                errors.append(f"{ds_id}: missing file {rel_path}")
                continue
            if not target.is_file():
                errors.append(f"{ds_id}: not a regular file {rel_path}")
                continue

            actual_sha, actual_bytes = sha256_file(target)
            if actual_bytes != expected_bytes:
                errors.append(
                    f"{ds_id}: size mismatch for {rel_path} "
                    f"(expected {expected_bytes} bytes, got {actual_bytes})"
                )
                continue
            if actual_sha != expected_sha:
                errors.append(
                    f"{ds_id}: sha256 mismatch for {rel_path} "
                    f"(expected {expected_sha}, got {actual_sha})"
                )
                continue
            verified_count += 1

    if verified_count == 0 and not errors:
        errors.append("Manifest contains zero vendored files to verify")
    return verified_count, errors


def list_datasets(manifest_path: Path = DEFAULT_MANIFEST_PATH) -> str:
    manifest = load_manifest(manifest_path)
    lines = [
        f"{'ID':<12} {'STATUS':<26} {'LICENSE':<18} {'FILES':>5}  UPSTREAM",
        "-" * 96,
    ]
    for dataset in manifest["datasets"]:
        ds_id = str(dataset.get("id", ""))
        status = str(dataset.get("status", ""))
        lic = str(dataset.get("license", ""))
        files_count = len(dataset.get("files") or [])
        upstream = str(dataset.get("upstream_url", ""))
        lines.append(f"{ds_id:<12} {status:<26} {lic:<18} {files_count:>5}  {upstream}")
    return "\n".join(lines)


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_prefixes: tuple[str, ...]) -> None:
        super().__init__()
        self._allowed_prefixes = allowed_prefixes

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_fetch_url(resolved, self._allowed_prefixes)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def download_allowlisted_bytes(
    url: str,
    allowed_prefixes: tuple[str, ...] = ALLOWED_FETCH_PREFIXES,
    timeout: int = 30,
) -> bytes:
    validated = validate_fetch_url(url, allowed_prefixes)
    opener = urllib.request.build_opener(_AllowlistedRedirectHandler(allowed_prefixes))
    req = urllib.request.Request(
        validated,
        headers={"User-Agent": "Intermind-Dataset-Fetcher/1.28.0"},
        method="GET",
    )
    with opener.open(req, timeout=timeout) as resp:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FETCH_BYTES:
                raise DatasetError(
                    f"Download exceeded {MAX_FETCH_BYTES} byte limit for {validated}"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def _atomic_write_bytes(target: Path, content: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def fetch_dataset(
    dataset_name: str,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    base_dir: Path = DEFAULT_BASE_DIR,
    downloader: Callable[[str], bytes] | None = None,
) -> list[str]:
    """Re-download a vendored dataset from allowlisted HTTPS URLs with digest verification."""
    canonical_id = FETCH_ALIASES.get(dataset_name.strip().lower())
    if canonical_id is None:
        supported = ", ".join(sorted(FETCH_ALIASES))
        raise DatasetError(f"Unsupported fetch target {dataset_name!r} (supported: {supported})")

    manifest = load_manifest(manifest_path)
    dataset = next(
        (d for d in manifest["datasets"] if isinstance(d, dict) and d.get("id") == canonical_id),
        None,
    )
    if dataset is None:
        raise DatasetError(f"Dataset {canonical_id!r} not found in manifest")

    files = dataset.get("files") or []
    if not isinstance(files, list) or not files:
        raise DatasetError(f"Dataset {canonical_id!r} has no vendored files to fetch")

    fetch_fn = downloader or (lambda u: download_allowlisted_bytes(u, ALLOWED_FETCH_PREFIXES))
    fetched: list[str] = []
    for entry in files:
        rel_path, expected_sha, expected_bytes = _validate_file_entry(entry)
        source_url = entry.get("source_url")
        validate_fetch_url(source_url, ALLOWED_FETCH_PREFIXES)
        target = resolve_safe_dataset_path(base_dir, rel_path)

        content = fetch_fn(source_url)
        actual_bytes = len(content)
        actual_sha = hashlib.sha256(content).hexdigest()
        if actual_bytes != expected_bytes:
            raise DatasetError(
                f"Downloaded size mismatch for {rel_path}: "
                f"expected {expected_bytes} bytes, got {actual_bytes}"
            )
        if actual_sha != expected_sha:
            raise DatasetError(
                f"Downloaded sha256 mismatch for {rel_path}: "
                f"expected {expected_sha}, got {actual_sha}"
            )
        _atomic_write_bytes(target, content)
        fetched.append(rel_path)

    return fetched


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify, list, or re-fetch Intermind open-source benchmark datasets."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--verify",
        action="store_true",
        help="Verify every vendored file matches exact SHA-256 and byte size in MANIFEST.json.",
    )
    mode.add_argument(
        "--list",
        action="store_true",
        help="List all registered vendored and external datasets.",
    )
    mode.add_argument(
        "--fetch",
        metavar="DATASET",
        help="Re-download vendored dataset files from allowlisted HTTPS URLs (supported: loghub).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Path to MANIFEST.json (default: deploy/benchmarks/datasets/MANIFEST.json).",
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=DEFAULT_BASE_DIR,
        help="Base directory for vendored dataset files.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.list:
            print(list_datasets(args.manifest))
            return 0

        if args.verify:
            count, errors = verify_datasets(args.manifest, args.base_dir)
            if errors:
                for err in errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                print(
                    f"FAILED: dataset verification failed ({len(errors)} error(s), {count} verified)",
                    file=sys.stderr,
                )
                return 1
            print(f"OK: verified {count}/{count} vendored dataset files against {args.manifest}")
            return 0

        if args.fetch:
            fetched = fetch_dataset(args.fetch, args.manifest, args.base_dir)
            for rel_path in fetched:
                print(f"FETCHED+VERIFIED: {rel_path}")
            print(f"OK: fetched and atomically verified {len(fetched)} file(s)")
            return 0
    except (DatasetError, OSError, json.JSONDecodeError, urllib.error.URLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
