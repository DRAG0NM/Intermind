#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 JSON SBOM generator across all 4 Intermind stacks.

Parses lockfiles using Python stdlib only:
  1. Rust workspace:   Cargo.lock
  2. Go control-plane: services/control-plane/go.mod
  3. Python harness:   services/harness/uv.lock
  4. Web console:      apps/web/pnpm-lock.yaml

Generates a byte-for-byte deterministic CycloneDX 1.5 JSON SBOM at
`docs/compliance/sbom.cdx.json`. Pass `--check` in CI to verify zero drift.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import tomllib
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

DEFAULT_OUTPUT_REL = Path("docs/compliance/sbom.cdx.json")

_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def resolve_intermind_version(repo_root: Path) -> str:
    """Read and validate the current Intermind SemVer release version from apps/web/package.json."""
    pkg_path = repo_root / "apps/web/package.json"
    data = json.loads(pkg_path.read_text(encoding="utf-8"))
    version = data.get("version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError(f"Missing or empty 'version' in {pkg_path}")
    version = version.strip()
    if not _SEMVER_RE.fullmatch(version):
        raise ValueError(f"Invalid SemVer version {version!r} in {pkg_path}")
    return version

# Known upstream SPDX licenses mirrored from THIRD-PARTY-NOTICES.md.
# Compound expressions use CycloneDX `expression`; single IDs use `license.id`.
KNOWN_LICENSES: dict[tuple[str, str], str] = {
    # Rust workspace (Cargo.lock)
    ("rust", "biscuit-auth"): "Apache-2.0",
    ("rust", "brush-parser"): "MIT",
    ("rust", "ed25519-dalek"): "BSD-3-Clause",
    ("rust", "hmac"): "MIT OR Apache-2.0",
    ("rust", "prost"): "Apache-2.0",
    ("rust", "pyo3"): "MIT OR Apache-2.0",
    ("rust", "quinn"): "MIT OR Apache-2.0",
    ("rust", "regex"): "MIT OR Apache-2.0",
    ("rust", "ring"): "ISC",
    ("rust", "rustls"): "Apache-2.0 OR ISC OR MIT",
    ("rust", "serde"): "MIT OR Apache-2.0",
    ("rust", "serde_json"): "MIT OR Apache-2.0",
    ("rust", "sha2"): "MIT OR Apache-2.0",
    ("rust", "sqlparser"): "Apache-2.0",
    ("rust", "time"): "MIT OR Apache-2.0",
    ("rust", "tokio"): "MIT",
    ("rust", "tokio-rustls"): "Apache-2.0 OR ISC OR MIT",
    ("rust", "tonic"): "MIT",
    ("rust", "wasmi"): "MIT OR Apache-2.0",
    ("rust", "wat"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "yamux"): "MIT",
    ("rust", "zstd"): "MIT",
    # Go control-plane (go.mod)
    ("go", "github.com/bytedance/sonic"): "Apache-2.0",
    ("go", "github.com/gin-gonic/gin"): "MIT",
    ("go", "github.com/hashicorp/yamux"): "MPL-2.0",
    ("go", "github.com/jackc/pgx/v5"): "MIT",
    ("go", "github.com/nats-io/nats.go"): "Apache-2.0",
    ("go", "github.com/quic-go/quic-go"): "MIT",
    ("go", "gorm.io/gorm"): "MIT",
    # Python harness (uv.lock)
    ("python", "ag-ui-protocol"): "MIT",
    ("python", "alembic"): "MIT",
    ("python", "fastapi"): "MIT",
    ("python", "httpx"): "BSD-3-Clause",
    ("python", "nats-py"): "Apache-2.0",
    ("python", "opentelemetry-api"): "Apache-2.0",
    ("python", "opentelemetry-sdk"): "Apache-2.0",
    ("python", "pgvector"): "MIT",
    ("python", "psycopg"): "LGPL-3.0-only",
    ("python", "psycopg-binary"): "LGPL-3.0-only",
    ("python", "psycopg-pool"): "LGPL-3.0-only",
    ("python", "pydantic"): "MIT",
    ("python", "pydantic-monty"): "MIT",
    ("python", "sqlalchemy"): "MIT",
    ("python", "uvicorn"): "BSD-3-Clause",
    # Web console (pnpm-lock.yaml)
    ("web", "@ag-ui/core"): "MIT",
    ("web", "@tanstack/react-table"): "MIT",
    ("web", "@tanstack/react-virtual"): "MIT",
    ("web", "@xyflow/react"): "MIT",
    ("web", "i18next"): "MIT",
    ("web", "lucide-react"): "ISC",
    ("web", "react"): "MIT",
    ("web", "react-dom"): "MIT",
    ("web", "react-i18next"): "MIT",
    ("web", "tailwindcss"): "MIT",
    ("web", "vite"): "MIT",
    ("web", "vitest"): "MIT",
}


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _parse_sri_hash(integrity: str) -> dict[str, str] | None:
    """Convert an SRI hash (e.g. `sha512-<base64>`) into CycloneDX `{alg, content}` hex."""
    text = integrity.strip()
    if "-" not in text:
        return None
    alg_raw, b64_val = text.split("-", 1)
    alg_map = {
        "sha256": "SHA-256",
        "sha384": "SHA-384",
        "sha512": "SHA-512",
        "sha1": "SHA-1",
    }
    alg = alg_map.get(alg_raw.lower())
    if not alg:
        return None
    try:
        digest = base64.b64decode(b64_val, validate=True).hex()
    except ValueError:
        return None
    return {"alg": alg, "content": digest}


def _parse_prefixed_hex_hash(raw: str) -> dict[str, str] | None:
    """Convert `sha256:<hex>` into CycloneDX `{alg, content}`."""
    text = raw.strip()
    if ":" not in text:
        return None
    alg_raw, hex_val = text.split(":", 1)
    alg_map = {
        "sha256": "SHA-256",
        "sha384": "SHA-384",
        "sha512": "SHA-512",
    }
    alg = alg_map.get(alg_raw.lower())
    if not alg or not re.fullmatch(r"[0-9a-fA-F]+", hex_val):
        return None
    return {"alg": alg, "content": hex_val.lower()}


def _make_component(
    *,
    ecosystem: str,
    lockfile: str,
    name: str,
    version: str,
    purl: str,
    group: str | None = None,
    hashes: list[dict[str, str]] | None = None,
    extra_properties: list[dict[str, str]] | None = None,
    license_lookup_name: str | None = None,
) -> dict[str, Any]:
    comp: dict[str, Any] = {
        "type": "library",
        "bom-ref": purl,
    }
    if group:
        comp["group"] = group
    comp["name"] = name
    comp["version"] = version
    comp["purl"] = purl

    spdx = KNOWN_LICENSES.get((ecosystem, license_lookup_name or name))
    if spdx:
        if " OR " in spdx or " AND " in spdx or " WITH " in spdx:
            comp["licenses"] = [{"expression": spdx}]
        else:
            comp["licenses"] = [{"license": {"id": spdx}}]

    if hashes:
        comp["hashes"] = hashes

    props: list[dict[str, str]] = [
        {"name": "intermind:ecosystem", "value": ecosystem},
        {"name": "intermind:lockfile", "value": lockfile},
    ]
    if extra_properties:
        props.extend(extra_properties)
    comp["properties"] = props
    return comp


def parse_cargo_lock(root: Path) -> list[dict[str, Any]]:
    """Parse external Rust crates from Cargo.lock."""
    rel = "Cargo.lock"
    data = tomllib.loads((root / rel).read_text(encoding="utf-8"))
    components: list[dict[str, Any]] = []
    for pkg in data.get("package", []):
        # Exclude first-party workspace members (which have no `source` field).
        if not pkg.get("source"):
            continue
        name = str(pkg["name"])
        version = str(pkg["version"])
        purl = f"pkg:cargo/{urllib.parse.quote(name, safe='-_.')}@{urllib.parse.quote(version, safe='-_.+')}"
        hashes: list[dict[str, str]] = []
        checksum = pkg.get("checksum")
        if isinstance(checksum, str) and re.fullmatch(r"[0-9a-fA-F]{64}", checksum.strip()):
            hashes.append({"alg": "SHA-256", "content": checksum.strip().lower()})
        components.append(
            _make_component(
                ecosystem="rust",
                lockfile=rel,
                name=name,
                version=version,
                purl=purl,
                hashes=hashes or None,
            )
        )
    return components


def _parse_go_sum_hashes(go_sum_path: Path) -> dict[tuple[str, str], dict[str, str]]:
    """Parse `<module> <version> h1:<base64>` SHA-256 digests from a Go `go.sum` file."""
    hashes: dict[tuple[str, str], dict[str, str]] = {}
    if not go_sum_path.is_file():
        return hashes
    for raw_line in go_sum_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        mod_path, version, digest_raw = parts[0], parts[1], parts[2]
        if version.endswith("/go.mod") or not digest_raw.startswith("h1:"):
            continue
        b64_val = digest_raw[3:]
        try:
            raw_bytes = base64.b64decode(b64_val, validate=True)
        except ValueError:
            continue
        if len(raw_bytes) != 32:
            continue
        hashes[(mod_path, version)] = {
            "alg": "SHA-256",
            "content": raw_bytes.hex(),
        }
    return hashes


def parse_go_mod(root: Path) -> list[dict[str, Any]]:
    """Parse Go modules from services/control-plane/go.mod and attach go.sum SHA-256 hashes."""
    rel = "services/control-plane/go.mod"
    go_sum_hashes = _parse_go_sum_hashes(root / "services/control-plane/go.sum")
    lines = (root / rel).read_text(encoding="utf-8").splitlines()
    components: list[dict[str, Any]] = []
    in_require_block = False

    req_re = re.compile(r"^([^\s]+)\s+([^\s]+)(?:\s+//\s*(.*))?$")

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line == "require (":
            in_require_block = True
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            entry = line
        elif line.startswith("require "):
            entry = line[len("require ") :].strip()
        else:
            continue

        match = req_re.match(entry)
        if not match:
            continue
        mod_path, version, comment = match.group(1), match.group(2), match.group(3) or ""
        scope = "indirect" if "indirect" in comment else "direct"
        if "/" in mod_path:
            namespace, mod_name = mod_path.rsplit("/", 1)
            encoded_ns = "/".join(urllib.parse.quote(seg, safe="-_.") for seg in namespace.split("/"))
            encoded_name = urllib.parse.quote(mod_name, safe="-_.")
            purl = f"pkg:golang/{encoded_ns}/{encoded_name}@{urllib.parse.quote(version, safe='-_.+')}"
        else:
            namespace = None
            mod_name = mod_path
            purl = f"pkg:golang/{urllib.parse.quote(mod_path, safe='-_.')}@{urllib.parse.quote(version, safe='-_.+')}"

        go_hash = go_sum_hashes.get((mod_path, version))
        components.append(
            _make_component(
                ecosystem="go",
                lockfile=rel,
                group=namespace,
                name=mod_name,
                version=version,
                purl=purl,
                hashes=[go_hash] if go_hash else None,
                extra_properties=[{"name": "intermind:scope", "value": scope}],
                license_lookup_name=mod_path,
            )
        )
    return components


def parse_uv_lock(root: Path) -> list[dict[str, Any]]:
    """Parse external Python packages from services/harness/uv.lock."""
    rel = "services/harness/uv.lock"
    data = tomllib.loads((root / rel).read_text(encoding="utf-8"))
    components: list[dict[str, Any]] = []
    for pkg in data.get("package", []):
        source = pkg.get("source")
        # Exclude first-party editable/virtual workspace package.
        if isinstance(source, dict) and ("editable" in source or "virtual" in source):
            continue
        name = str(pkg["name"])
        version = str(pkg["version"])
        purl_name = urllib.parse.quote(name.lower(), safe="-_.")
        purl = f"pkg:pypi/{purl_name}@{urllib.parse.quote(version, safe='-_.+')}"
        hashes: list[dict[str, str]] = []
        sdist = pkg.get("sdist")
        if isinstance(sdist, dict) and isinstance(sdist.get("hash"), str):
            parsed = _parse_prefixed_hex_hash(sdist["hash"])
            if parsed:
                hashes.append(parsed)
        components.append(
            _make_component(
                ecosystem="python",
                lockfile=rel,
                name=name,
                version=version,
                purl=purl,
                hashes=hashes or None,
                license_lookup_name=name.lower(),
            )
        )
    return components


def parse_pnpm_lock(root: Path) -> list[dict[str, Any]]:
    """Parse npm packages from apps/web/pnpm-lock.yaml (`packages:` section, lockfileVersion 9)."""
    rel = "apps/web/pnpm-lock.yaml"
    lines = (root / rel).read_text(encoding="utf-8").splitlines()
    components: list[dict[str, Any]] = []

    in_packages = False
    current_key: str | None = None
    current_integrity: str | None = None

    pkg_header_re = re.compile(r"^  ([^ ].*):$")
    integrity_re = re.compile(r"integrity:\s*([^\s},'\"]+)")

    def flush_current() -> None:
        if current_key is None:
            return
        # Strip optional peer-dependency suffix like `@1.0.0(react@19.3.1)`.
        clean_key = current_key.split("(", 1)[0]
        at_idx = clean_key.rfind("@")
        if at_idx <= 0:
            return
        full_name = clean_key[:at_idx]
        version = clean_key[at_idx + 1 :]
        if not full_name or not version:
            return

        if full_name.startswith("@") and "/" in full_name:
            scope, pkg_name = full_name.split("/", 1)
            purl = (
                f"pkg:npm/{urllib.parse.quote(scope, safe='-_.')}/"
                f"{urllib.parse.quote(pkg_name, safe='-_.')}@"
                f"{urllib.parse.quote(version, safe='-_.+')}"
            )
        else:
            scope = None
            pkg_name = full_name
            purl = (
                f"pkg:npm/{urllib.parse.quote(pkg_name, safe='-_.')}@"
                f"{urllib.parse.quote(version, safe='-_.+')}"
            )

        hashes: list[dict[str, str]] = []
        if current_integrity:
            parsed = _parse_sri_hash(current_integrity)
            if parsed:
                hashes.append(parsed)

        components.append(
            _make_component(
                ecosystem="web",
                lockfile=rel,
                group=scope,
                name=pkg_name,
                version=version,
                purl=purl,
                hashes=hashes or None,
                license_lookup_name=full_name,
            )
        )

    for line in lines:
        if line == "packages:":
            in_packages = True
            continue
        if not in_packages:
            continue
        if line and not line.startswith(" "):
            break
        header_match = pkg_header_re.match(line)
        if header_match:
            flush_current()
            current_key = header_match.group(1).strip("'\"")
            current_integrity = None
            continue
        if current_key is not None and "integrity:" in line:
            int_match = integrity_re.search(line)
            if int_match:
                current_integrity = int_match.group(1)

    flush_current()
    return components


def build_sbom(root: Path) -> dict[str, Any]:
    """Assemble the complete deterministic CycloneDX 1.5 SBOM dict."""
    intermind_version = resolve_intermind_version(root)
    cargo_components = parse_cargo_lock(root)
    go_components = parse_go_mod(root)
    python_components = parse_uv_lock(root)
    web_components = parse_pnpm_lock(root)

    # Deduplicate by bom-ref (purl) and sort deterministically.
    by_ref: dict[str, dict[str, Any]] = {}
    for comp in (
        *cargo_components,
        *go_components,
        *python_components,
        *web_components,
    ):
        ref = comp["bom-ref"]
        if ref not in by_ref:
            by_ref[ref] = comp

    sorted_components = [by_ref[k] for k in sorted(by_ref)]

    # Deterministic serialNumber derived from canonical sorted component list + version.
    fingerprint_payload = json.dumps(
        {"version": intermind_version, "components": sorted_components},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(fingerprint_payload.encode("utf-8")).hexdigest()
    serial_uuid = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"https://github.com/DRAG0NM/Intermind/sbom/{intermind_version}/{digest}",
    )

    counts = {
        "rust": sum(
            1
            for c in sorted_components
            if any(p["name"] == "intermind:ecosystem" and p["value"] == "rust" for p in c["properties"])
        ),
        "go": sum(
            1
            for c in sorted_components
            if any(p["name"] == "intermind:ecosystem" and p["value"] == "go" for p in c["properties"])
        ),
        "python": sum(
            1
            for c in sorted_components
            if any(p["name"] == "intermind:ecosystem" and p["value"] == "python" for p in c["properties"])
        ),
        "web": sum(
            1
            for c in sorted_components
            if any(p["name"] == "intermind:ecosystem" and p["value"] == "web" for p in c["properties"])
        ),
    }

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "intermind-sbom-generator",
                        "version": intermind_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/intermind@{intermind_version}",
                "name": "intermind",
                "version": intermind_version,
                "description": (
                    "Intermind multi-language SRE control plane, AI harness, "
                    "Rust guard/agent, and Web console"
                ),
                "licenses": [
                    {
                        "license": {
                            "id": "PolyForm-Noncommercial-1.0.0",
                        }
                    }
                ],
                "properties": [
                    {"name": "intermind:stack:rust", "value": str(counts["rust"])},
                    {"name": "intermind:stack:go", "value": str(counts["go"])},
                    {"name": "intermind:stack:python", "value": str(counts["python"])},
                    {"name": "intermind:stack:web", "value": str(counts["web"])},
                    {"name": "intermind:total_components", "value": str(len(sorted_components))},
                ],
            },
        },
        "components": sorted_components,
    }


def render_sbom_json(sbom: dict[str, Any]) -> str:
    return json.dumps(sbom, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify Intermind's deterministic CycloneDX 1.5 JSON SBOM."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that the on-disk SBOM matches the current lockfiles (exits 1 on drift).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Output SBOM file path (default: {DEFAULT_OUTPUT_REL.as_posix()}).",
    )
    args = parser.parse_args(argv)

    root = _repo_root()
    output_path = args.output if args.output is not None else (root / DEFAULT_OUTPUT_REL)

    sbom = build_sbom(root)
    rendered = render_sbom_json(sbom)
    total = len(sbom["components"])
    props = {p["name"]: p["value"] for p in sbom["metadata"]["component"]["properties"]}

    if args.check:
        if not output_path.is_file():
            print(
                f"FAIL: SBOM file missing at {output_path}. "
                "Run `python3 scripts/generate_sbom.py` to generate it.",
                file=sys.stderr,
            )
            return 1
        existing = output_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        if existing != rendered:
            print(
                f"FAIL: SBOM drift detected in {output_path}. "
                "Run `python3 scripts/generate_sbom.py` to regenerate.",
                file=sys.stderr,
            )
            return 1
        print(
            f"OK: CycloneDX 1.5 SBOM is up to date ({total} components: "
            f"rust={props['intermind:stack:rust']}, go={props['intermind:stack:go']}, "
            f"python={props['intermind:stack:python']}, web={props['intermind:stack:web']})."
        )
        return 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)

    print(
        f"Wrote CycloneDX 1.5 SBOM to {output_path} ({total} components: "
        f"rust={props['intermind:stack:rust']}, go={props['intermind:stack:go']}, "
        f"python={props['intermind:stack:python']}, web={props['intermind:stack:web']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
