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

# Known upstream SPDX licenses mirrored from THIRD-PARTY-NOTICES.md and
# verified lockfile / `cargo metadata --all-features` package metadata.
# Version-keyed overrides are checked before package-name entries so dual-license
# major versions (e.g. lru-cache 5.x ISC vs 11.x BlueOak-1.0.0) resolve accurately.
KNOWN_VERSION_LICENSES: dict[tuple[str, str, str], str] = {
    ("web", "lru-cache", "11.6.4"): "BlueOak-1.0.0",
    ("web", "lru-cache", "5.1.1"): "ISC",
}

# Compound expressions use CycloneDX `expression`; single IDs use `license.id`.
KNOWN_LICENSES: dict[tuple[str, str], str] = {
    # Rust workspace (Cargo.lock — verified via `cargo metadata --all-features --locked`)
    ("rust", "ahash"): "MIT OR Apache-2.0",
    ("rust", "aho-corasick"): "Unlicense OR MIT",
    ("rust", "allocator-api2"): "MIT OR Apache-2.0",
    ("rust", "android_system_properties"): "MIT OR Apache-2.0",
    ("rust", "anyhow"): "MIT OR Apache-2.0",
    ("rust", "arrayvec"): "MIT OR Apache-2.0",
    ("rust", "async-stream"): "MIT",
    ("rust", "async-stream-impl"): "MIT",
    ("rust", "async-trait"): "MIT OR Apache-2.0",
    ("rust", "atomic-waker"): "Apache-2.0 OR MIT",
    ("rust", "autocfg"): "Apache-2.0 OR MIT",
    ("rust", "axum"): "MIT",
    ("rust", "axum-core"): "MIT",
    ("rust", "base64"): "MIT OR Apache-2.0",
    ("rust", "base64ct"): "Apache-2.0 OR MIT",
    ("rust", "biscuit-auth"): "Apache-2.0",
    ("rust", "biscuit-parser"): "Apache-2.0",
    ("rust", "biscuit-quote"): "Apache-2.0",
    ("rust", "bitflags"): "MIT OR Apache-2.0",
    ("rust", "block-buffer"): "MIT OR Apache-2.0",
    ("rust", "brush-parser"): "MIT",
    ("rust", "bumpalo"): "MIT OR Apache-2.0",
    ("rust", "bytes"): "MIT",
    ("rust", "cached"): "MIT",
    ("rust", "cached_proc_macro"): "MIT",
    ("rust", "cached_proc_macro_types"): "MIT",
    ("rust", "cc"): "MIT OR Apache-2.0",
    ("rust", "cfg-if"): "MIT OR Apache-2.0",
    ("rust", "cfg_aliases"): "MIT",
    ("rust", "chacha20"): "MIT OR Apache-2.0",
    ("rust", "chrono"): "MIT OR Apache-2.0",
    ("rust", "const-oid"): "Apache-2.0 OR MIT",
    ("rust", "core-foundation-sys"): "MIT OR Apache-2.0",
    ("rust", "cpufeatures"): "MIT OR Apache-2.0",
    ("rust", "crc32fast"): "MIT OR Apache-2.0",
    ("rust", "crypto-common"): "MIT OR Apache-2.0",
    ("rust", "curve25519-dalek"): "BSD-3-Clause",
    ("rust", "curve25519-dalek-derive"): "MIT OR Apache-2.0",
    ("rust", "darling"): "MIT",
    ("rust", "darling_core"): "MIT",
    ("rust", "darling_macro"): "MIT",
    ("rust", "der"): "Apache-2.0 OR MIT",
    ("rust", "deranged"): "MIT OR Apache-2.0",
    ("rust", "digest"): "MIT OR Apache-2.0",
    ("rust", "downcast-rs"): "MIT OR Apache-2.0",
    ("rust", "ed25519"): "Apache-2.0 OR MIT",
    ("rust", "ed25519-dalek"): "BSD-3-Clause",
    ("rust", "either"): "MIT OR Apache-2.0",
    ("rust", "equivalent"): "Apache-2.0 OR MIT",
    ("rust", "errno"): "MIT OR Apache-2.0",
    ("rust", "fastrand"): "Apache-2.0 OR MIT",
    ("rust", "fiat-crypto"): "MIT OR Apache-2.0 OR BSD-1-Clause",
    ("rust", "find-msvc-tools"): "MIT OR Apache-2.0",
    ("rust", "fixedbitset"): "MIT OR Apache-2.0",
    ("rust", "fnv"): "Apache-2.0 OR MIT",
    ("rust", "foldhash"): "Zlib",
    ("rust", "futures"): "MIT OR Apache-2.0",
    ("rust", "futures-channel"): "MIT OR Apache-2.0",
    ("rust", "futures-core"): "MIT OR Apache-2.0",
    ("rust", "futures-executor"): "MIT OR Apache-2.0",
    ("rust", "futures-io"): "MIT OR Apache-2.0",
    ("rust", "futures-macro"): "MIT OR Apache-2.0",
    ("rust", "futures-sink"): "MIT OR Apache-2.0",
    ("rust", "futures-task"): "MIT OR Apache-2.0",
    ("rust", "futures-util"): "MIT OR Apache-2.0",
    ("rust", "generic-array"): "MIT",
    ("rust", "getrandom"): "MIT OR Apache-2.0",
    ("rust", "h2"): "MIT",
    ("rust", "hashbrown"): "MIT OR Apache-2.0",
    ("rust", "heck"): "MIT OR Apache-2.0",
    ("rust", "hex"): "MIT OR Apache-2.0",
    ("rust", "hmac"): "MIT OR Apache-2.0",
    ("rust", "http"): "MIT OR Apache-2.0",
    ("rust", "http-body"): "MIT",
    ("rust", "http-body-util"): "MIT",
    ("rust", "httparse"): "MIT OR Apache-2.0",
    ("rust", "httpdate"): "MIT OR Apache-2.0",
    ("rust", "hyper"): "MIT",
    ("rust", "hyper-timeout"): "MIT OR Apache-2.0",
    ("rust", "hyper-util"): "MIT",
    ("rust", "iana-time-zone"): "MIT OR Apache-2.0",
    ("rust", "iana-time-zone-haiku"): "MIT OR Apache-2.0",
    ("rust", "ident_case"): "MIT OR Apache-2.0",
    ("rust", "indenter"): "MIT OR Apache-2.0",
    ("rust", "indexmap"): "Apache-2.0 OR MIT",
    ("rust", "indoc"): "MIT OR Apache-2.0",
    ("rust", "itertools"): "MIT OR Apache-2.0",
    ("rust", "itoa"): "MIT OR Apache-2.0",
    ("rust", "jobserver"): "MIT OR Apache-2.0",
    ("rust", "js-sys"): "MIT OR Apache-2.0",
    ("rust", "lazy_static"): "MIT OR Apache-2.0",
    ("rust", "leb128fmt"): "MIT OR Apache-2.0",
    ("rust", "libc"): "MIT OR Apache-2.0",
    ("rust", "libm"): "MIT",
    ("rust", "linux-raw-sys"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "lock_api"): "MIT OR Apache-2.0",
    ("rust", "log"): "MIT OR Apache-2.0",
    ("rust", "lru-slab"): "MIT OR Apache-2.0 OR Zlib",
    ("rust", "matchers"): "MIT",
    ("rust", "matchit"): "MIT AND BSD-3-Clause",
    ("rust", "memchr"): "Unlicense OR MIT",
    ("rust", "memoffset"): "MIT",
    ("rust", "mime"): "MIT OR Apache-2.0",
    ("rust", "minimal-lexical"): "MIT OR Apache-2.0",
    ("rust", "mio"): "MIT",
    ("rust", "multi-stash"): "MIT OR Apache-2.0",
    ("rust", "multimap"): "MIT OR Apache-2.0",
    ("rust", "nohash-hasher"): "Apache-2.0 OR MIT",
    ("rust", "nom"): "MIT",
    ("rust", "nu-ansi-term"): "MIT",
    ("rust", "num-conv"): "MIT OR Apache-2.0",
    ("rust", "num-traits"): "MIT OR Apache-2.0",
    ("rust", "once_cell"): "MIT OR Apache-2.0",
    ("rust", "opaque-debug"): "MIT OR Apache-2.0",
    ("rust", "parking_lot"): "MIT OR Apache-2.0",
    ("rust", "parking_lot_core"): "MIT OR Apache-2.0",
    ("rust", "peg"): "MIT",
    ("rust", "peg-macros"): "MIT",
    ("rust", "peg-runtime"): "MIT",
    ("rust", "pem"): "MIT",
    ("rust", "percent-encoding"): "MIT OR Apache-2.0",
    ("rust", "petgraph"): "MIT OR Apache-2.0",
    ("rust", "pin-project"): "Apache-2.0 OR MIT",
    ("rust", "pin-project-internal"): "Apache-2.0 OR MIT",
    ("rust", "pin-project-lite"): "Apache-2.0 OR MIT",
    ("rust", "pkcs8"): "Apache-2.0 OR MIT",
    ("rust", "pkg-config"): "MIT OR Apache-2.0",
    ("rust", "portable-atomic"): "Apache-2.0 OR MIT",
    ("rust", "powerfmt"): "MIT OR Apache-2.0",
    ("rust", "ppv-lite86"): "MIT OR Apache-2.0",
    ("rust", "prettyplease"): "MIT OR Apache-2.0",
    ("rust", "proc-macro-error"): "MIT OR Apache-2.0",
    ("rust", "proc-macro-error-attr"): "MIT OR Apache-2.0",
    ("rust", "proc-macro2"): "MIT OR Apache-2.0",
    ("rust", "prost"): "Apache-2.0",
    ("rust", "prost-build"): "Apache-2.0",
    ("rust", "prost-derive"): "Apache-2.0",
    ("rust", "prost-types"): "Apache-2.0",
    ("rust", "protoc-bin-vendored"): "MIT",
    ("rust", "protoc-bin-vendored-linux-aarch_64"): "MIT",
    ("rust", "protoc-bin-vendored-linux-ppcle_64"): "MIT",
    ("rust", "protoc-bin-vendored-linux-s390_64"): "MIT",
    ("rust", "protoc-bin-vendored-linux-x86_32"): "MIT",
    ("rust", "protoc-bin-vendored-linux-x86_64"): "MIT",
    ("rust", "protoc-bin-vendored-macos-aarch_64"): "MIT",
    ("rust", "protoc-bin-vendored-macos-x86_64"): "MIT",
    ("rust", "protoc-bin-vendored-win32"): "MIT",
    ("rust", "pyo3"): "MIT OR Apache-2.0",
    ("rust", "pyo3-build-config"): "MIT OR Apache-2.0",
    ("rust", "pyo3-ffi"): "MIT OR Apache-2.0",
    ("rust", "pyo3-macros"): "MIT OR Apache-2.0",
    ("rust", "pyo3-macros-backend"): "MIT OR Apache-2.0",
    ("rust", "quinn"): "MIT OR Apache-2.0",
    ("rust", "quinn-proto"): "MIT OR Apache-2.0",
    ("rust", "quinn-udp"): "MIT OR Apache-2.0",
    ("rust", "quote"): "MIT OR Apache-2.0",
    ("rust", "r-efi"): "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
    ("rust", "rand"): "MIT OR Apache-2.0",
    ("rust", "rand_chacha"): "MIT OR Apache-2.0",
    ("rust", "rand_core"): "MIT OR Apache-2.0",
    ("rust", "rand_pcg"): "MIT OR Apache-2.0",
    ("rust", "rcgen"): "MIT OR Apache-2.0",
    ("rust", "redox_syscall"): "MIT",
    ("rust", "regex"): "MIT OR Apache-2.0",
    ("rust", "regex-automata"): "MIT OR Apache-2.0",
    ("rust", "regex-syntax"): "MIT OR Apache-2.0",
    ("rust", "ring"): "Apache-2.0 AND ISC",
    ("rust", "rustc-hash"): "Apache-2.0 OR MIT",
    ("rust", "rustc_version"): "MIT OR Apache-2.0",
    ("rust", "rustix"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "rustls"): "Apache-2.0 OR ISC OR MIT",
    ("rust", "rustls-pemfile"): "Apache-2.0 OR ISC OR MIT",
    ("rust", "rustls-pki-types"): "MIT OR Apache-2.0",
    ("rust", "rustls-webpki"): "ISC",
    ("rust", "rustversion"): "MIT OR Apache-2.0",
    ("rust", "ryu"): "Apache-2.0 OR BSL-1.0",
    ("rust", "scopeguard"): "MIT OR Apache-2.0",
    ("rust", "semver"): "MIT OR Apache-2.0",
    ("rust", "serde"): "MIT OR Apache-2.0",
    ("rust", "serde_core"): "MIT OR Apache-2.0",
    ("rust", "serde_derive"): "MIT OR Apache-2.0",
    ("rust", "serde_json"): "MIT OR Apache-2.0",
    ("rust", "serde_yaml"): "MIT OR Apache-2.0",
    ("rust", "sha2"): "MIT OR Apache-2.0",
    ("rust", "sharded-slab"): "MIT",
    ("rust", "shlex"): "MIT OR Apache-2.0",
    ("rust", "signal-hook-registry"): "MIT OR Apache-2.0",
    ("rust", "signature"): "Apache-2.0 OR MIT",
    ("rust", "slab"): "MIT",
    ("rust", "smallvec"): "MIT OR Apache-2.0",
    ("rust", "socket2"): "MIT OR Apache-2.0",
    ("rust", "spin"): "MIT",
    ("rust", "spki"): "Apache-2.0 OR MIT",
    ("rust", "sqlparser"): "Apache-2.0",
    ("rust", "static_assertions"): "MIT OR Apache-2.0",
    ("rust", "string-interner"): "MIT OR Apache-2.0",
    ("rust", "strsim"): "MIT",
    ("rust", "subtle"): "BSD-3-Clause",
    ("rust", "syn"): "MIT OR Apache-2.0",
    ("rust", "sync_wrapper"): "Apache-2.0",
    ("rust", "target-lexicon"): "Apache-2.0 WITH LLVM-exception",
    ("rust", "tempfile"): "MIT OR Apache-2.0",
    ("rust", "thiserror"): "MIT OR Apache-2.0",
    ("rust", "thiserror-impl"): "MIT OR Apache-2.0",
    ("rust", "thread_local"): "MIT OR Apache-2.0",
    ("rust", "time"): "MIT OR Apache-2.0",
    ("rust", "time-core"): "MIT OR Apache-2.0",
    ("rust", "time-macros"): "MIT OR Apache-2.0",
    ("rust", "tinyvec"): "Zlib OR Apache-2.0 OR MIT",
    ("rust", "tokio"): "MIT",
    ("rust", "tokio-macros"): "MIT",
    ("rust", "tokio-rustls"): "MIT OR Apache-2.0",
    ("rust", "tokio-stream"): "MIT",
    ("rust", "tokio-util"): "MIT",
    ("rust", "tonic"): "MIT",
    ("rust", "tonic-build"): "MIT",
    ("rust", "tower"): "MIT",
    ("rust", "tower-layer"): "MIT",
    ("rust", "tower-service"): "MIT",
    ("rust", "tracing"): "MIT",
    ("rust", "tracing-attributes"): "MIT",
    ("rust", "tracing-core"): "MIT",
    ("rust", "tracing-log"): "MIT",
    ("rust", "tracing-subscriber"): "MIT",
    ("rust", "try-lock"): "MIT",
    ("rust", "typenum"): "MIT OR Apache-2.0",
    ("rust", "unicode-ident"): "(MIT OR Apache-2.0) AND Unicode-3.0",
    ("rust", "unicode-width"): "MIT OR Apache-2.0",
    ("rust", "unindent"): "MIT OR Apache-2.0",
    ("rust", "unsafe-libyaml"): "MIT",
    ("rust", "untrusted"): "ISC",
    ("rust", "utf8-chars"): "MIT OR Apache-2.0",
    ("rust", "valuable"): "MIT",
    ("rust", "version_check"): "MIT OR Apache-2.0",
    ("rust", "want"): "MIT",
    ("rust", "wasi"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "wasip2"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "wasm-bindgen"): "MIT OR Apache-2.0",
    ("rust", "wasm-bindgen-macro"): "MIT OR Apache-2.0",
    ("rust", "wasm-bindgen-macro-support"): "MIT OR Apache-2.0",
    ("rust", "wasm-bindgen-shared"): "MIT OR Apache-2.0",
    ("rust", "wasm-encoder"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "wasmi"): "MIT OR Apache-2.0",
    ("rust", "wasmi_collections"): "MIT OR Apache-2.0",
    ("rust", "wasmi_core"): "MIT OR Apache-2.0",
    ("rust", "wasmi_ir"): "MIT OR Apache-2.0",
    ("rust", "wasmparser"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "wast"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "wat"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "web-time"): "MIT OR Apache-2.0",
    ("rust", "windows-core"): "MIT OR Apache-2.0",
    ("rust", "windows-implement"): "MIT OR Apache-2.0",
    ("rust", "windows-interface"): "MIT OR Apache-2.0",
    ("rust", "windows-link"): "MIT OR Apache-2.0",
    ("rust", "windows-result"): "MIT OR Apache-2.0",
    ("rust", "windows-strings"): "MIT OR Apache-2.0",
    ("rust", "windows-sys"): "MIT OR Apache-2.0",
    ("rust", "windows-targets"): "MIT OR Apache-2.0",
    ("rust", "windows_aarch64_gnullvm"): "MIT OR Apache-2.0",
    ("rust", "windows_aarch64_msvc"): "MIT OR Apache-2.0",
    ("rust", "windows_i686_gnu"): "MIT OR Apache-2.0",
    ("rust", "windows_i686_gnullvm"): "MIT OR Apache-2.0",
    ("rust", "windows_i686_msvc"): "MIT OR Apache-2.0",
    ("rust", "windows_x86_64_gnu"): "MIT OR Apache-2.0",
    ("rust", "windows_x86_64_gnullvm"): "MIT OR Apache-2.0",
    ("rust", "windows_x86_64_msvc"): "MIT OR Apache-2.0",
    ("rust", "wit-bindgen"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("rust", "yamux"): "Apache-2.0 OR MIT",
    ("rust", "yasna"): "MIT OR Apache-2.0",
    ("rust", "zerocopy"): "BSD-2-Clause OR Apache-2.0 OR MIT",
    ("rust", "zerocopy-derive"): "BSD-2-Clause OR Apache-2.0 OR MIT",
    ("rust", "zeroize"): "Apache-2.0 OR MIT",
    ("rust", "zmij"): "MIT",
    ("rust", "zstd"): "BSD-3-Clause",
    ("rust", "zstd-safe"): "BSD-3-Clause",
    ("rust", "zstd-sys"): "BSD-3-Clause AND BSD-2-Clause",
    # Go control-plane (go.mod)
    ("go", "github.com/bytedance/sonic"): "Apache-2.0",
    ("go", "github.com/bytedance/sonic/loader"): "Apache-2.0",
    ("go", "github.com/cloudwego/base64x"): "Apache-2.0",
    ("go", "github.com/gabriel-vasile/mimetype"): "MIT",
    ("go", "github.com/gin-contrib/sse"): "MIT",
    ("go", "github.com/gin-gonic/gin"): "MIT",
    ("go", "github.com/go-playground/locales"): "MIT",
    ("go", "github.com/go-playground/universal-translator"): "MIT",
    ("go", "github.com/go-playground/validator/v10"): "MIT",
    ("go", "github.com/go-task/slim-sprig"): "MIT",
    ("go", "github.com/goccy/go-json"): "MIT",
    ("go", "github.com/google/pprof"): "Apache-2.0",
    ("go", "github.com/hashicorp/yamux"): "MPL-2.0",
    ("go", "github.com/jackc/pgpassfile"): "MIT",
    ("go", "github.com/jackc/pgservicefile"): "MIT",
    ("go", "github.com/jackc/pgx/v5"): "MIT",
    ("go", "github.com/jackc/puddle/v2"): "MIT",
    ("go", "github.com/jinzhu/inflection"): "MIT",
    ("go", "github.com/jinzhu/now"): "MIT",
    ("go", "github.com/json-iterator/go"): "MIT",
    ("go", "github.com/klauspost/compress"): "BSD-3-Clause",
    ("go", "github.com/klauspost/cpuid/v2"): "MIT",
    ("go", "github.com/kr/text"): "MIT",
    ("go", "github.com/leodido/go-urn"): "MIT",
    ("go", "github.com/mattn/go-isatty"): "MIT",
    ("go", "github.com/modern-go/concurrent"): "Apache-2.0",
    ("go", "github.com/modern-go/reflect2"): "Apache-2.0",
    ("go", "github.com/nats-io/nats.go"): "Apache-2.0",
    ("go", "github.com/nats-io/nkeys"): "Apache-2.0",
    ("go", "github.com/nats-io/nuid"): "Apache-2.0",
    ("go", "github.com/onsi/ginkgo/v2"): "MIT",
    ("go", "github.com/pelletier/go-toml/v2"): "MIT",
    ("go", "github.com/quic-go/quic-go"): "MIT",
    ("go", "github.com/rogpeppe/go-internal"): "BSD-3-Clause",
    ("go", "github.com/twitchyliquid64/golang-asm"): "Apache-2.0",
    ("go", "github.com/ugorji/go/codec"): "MIT",
    ("go", "go.uber.org/mock"): "Apache-2.0",
    ("go", "golang.org/x/arch"): "BSD-3-Clause",
    ("go", "golang.org/x/crypto"): "BSD-3-Clause",
    ("go", "golang.org/x/mod"): "BSD-3-Clause",
    ("go", "golang.org/x/net"): "BSD-3-Clause",
    ("go", "golang.org/x/sync"): "BSD-3-Clause",
    ("go", "golang.org/x/sys"): "BSD-3-Clause",
    ("go", "golang.org/x/text"): "BSD-3-Clause",
    ("go", "golang.org/x/tools"): "BSD-3-Clause",
    ("go", "google.golang.org/protobuf"): "BSD-3-Clause",
    ("go", "gopkg.in/yaml.v3"): "MIT AND Apache-2.0",
    ("go", "gorm.io/gorm"): "MIT",
    # Python harness (uv.lock — verified against dist-info metadata and upstream PyPI)
    ("python", "ag-ui-protocol"): "MIT",
    ("python", "alembic"): "MIT",
    ("python", "annotated-doc"): "MIT",
    ("python", "annotated-types"): "MIT",
    ("python", "anyio"): "MIT",
    ("python", "certifi"): "MPL-2.0",
    ("python", "click"): "BSD-3-Clause",
    ("python", "colorama"): "BSD-3-Clause",
    ("python", "fastapi"): "MIT",
    ("python", "gitdb"): "BSD-3-Clause",
    ("python", "gitpython"): "BSD-3-Clause",
    ("python", "h11"): "MIT",
    ("python", "httpcore"): "BSD-3-Clause",
    ("python", "httptools"): "MIT",
    ("python", "httpx"): "BSD-3-Clause",
    ("python", "idna"): "BSD-3-Clause",
    ("python", "iniconfig"): "MIT",
    ("python", "mako"): "MIT",
    ("python", "markdown-it-py"): "MIT",
    ("python", "markupsafe"): "BSD-3-Clause",
    ("python", "mdurl"): "MIT",
    ("python", "nats-py"): "Apache-2.0",
    ("python", "networkx"): "BSD-3-Clause",
    ("python", "opentelemetry-api"): "Apache-2.0",
    ("python", "opentelemetry-sdk"): "Apache-2.0",
    ("python", "opentelemetry-semantic-conventions"): "Apache-2.0",
    ("python", "packaging"): "Apache-2.0 OR BSD-2-Clause",
    ("python", "pgvector"): "MIT",
    ("python", "pluggy"): "MIT",
    ("python", "prompt-toolkit"): "BSD-3-Clause",
    ("python", "psycopg"): "LGPL-3.0-only",
    ("python", "psycopg-binary"): "LGPL-3.0-only",
    ("python", "psycopg-pool"): "LGPL-3.0-only",
    ("python", "pydantic"): "MIT",
    ("python", "pydantic-core"): "MIT",
    ("python", "pydantic-monty"): "MIT",
    ("python", "pydantic-monty-client"): "MIT",
    ("python", "pydantic-monty-runtime"): "MIT AND Python-2.0.1 AND Apache-2.0",
    ("python", "pydot"): "MIT",
    ("python", "pygments"): "BSD-2-Clause",
    ("python", "pyparsing"): "MIT",
    ("python", "pytest"): "MIT",
    ("python", "pytest-asyncio"): "Apache-2.0",
    ("python", "python-dotenv"): "BSD-3-Clause",
    ("python", "pyyaml"): "MIT",
    ("python", "rich"): "MIT",
    ("python", "smmap"): "BSD-3-Clause",
    ("python", "sqlalchemy"): "MIT",
    ("python", "starlette"): "BSD-3-Clause",
    ("python", "tach"): "MIT",
    ("python", "tomli-w"): "MIT",
    ("python", "typing-extensions"): "PSF-2.0",
    ("python", "typing-inspection"): "MIT",
    ("python", "tzdata"): "Apache-2.0",
    ("python", "uvicorn"): "BSD-3-Clause",
    ("python", "uvloop"): "Apache-2.0 OR MIT",
    ("python", "watchfiles"): "MIT",
    ("python", "wcwidth"): "MIT",
    ("python", "websockets"): "BSD-3-Clause",
    # Web console (pnpm-lock.yaml — verified against package.json metadata and upstream repos)
    ("web", "@acemir/cssom"): "MIT",
    ("web", "@adobe/css-tools"): "MIT",
    ("web", "@ag-ui/core"): "MIT",
    ("web", "@asamuzakjp/css-color"): "MIT",
    ("web", "@asamuzakjp/dom-selector"): "MIT",
    ("web", "@asamuzakjp/nwsapi"): "MIT",
    ("web", "@babel/code-frame"): "MIT",
    ("web", "@babel/compat-data"): "MIT",
    ("web", "@babel/core"): "MIT",
    ("web", "@babel/generator"): "MIT",
    ("web", "@babel/helper-compilation-targets"): "MIT",
    ("web", "@babel/helper-globals"): "MIT",
    ("web", "@babel/helper-module-imports"): "MIT",
    ("web", "@babel/helper-module-transforms"): "MIT",
    ("web", "@babel/helper-plugin-utils"): "MIT",
    ("web", "@babel/helper-string-parser"): "MIT",
    ("web", "@babel/helper-validator-identifier"): "MIT",
    ("web", "@babel/helper-validator-option"): "MIT",
    ("web", "@babel/helpers"): "MIT",
    ("web", "@babel/parser"): "MIT",
    ("web", "@babel/plugin-transform-react-jsx-self"): "MIT",
    ("web", "@babel/plugin-transform-react-jsx-source"): "MIT",
    ("web", "@babel/runtime"): "MIT",
    ("web", "@babel/template"): "MIT",
    ("web", "@babel/traverse"): "MIT",
    ("web", "@babel/types"): "MIT",
    ("web", "@csstools/color-helpers"): "MIT-0",
    ("web", "@csstools/css-calc"): "MIT",
    ("web", "@csstools/css-color-parser"): "MIT",
    ("web", "@csstools/css-parser-algorithms"): "MIT",
    ("web", "@csstools/css-syntax-patches-for-csstree"): "MIT-0",
    ("web", "@csstools/css-tokenizer"): "MIT",
    ("web", "@esbuild/aix-ppc64"): "MIT",
    ("web", "@esbuild/android-arm"): "MIT",
    ("web", "@esbuild/android-arm64"): "MIT",
    ("web", "@esbuild/android-x64"): "MIT",
    ("web", "@esbuild/darwin-arm64"): "MIT",
    ("web", "@esbuild/darwin-x64"): "MIT",
    ("web", "@esbuild/freebsd-arm64"): "MIT",
    ("web", "@esbuild/freebsd-x64"): "MIT",
    ("web", "@esbuild/linux-arm"): "MIT",
    ("web", "@esbuild/linux-arm64"): "MIT",
    ("web", "@esbuild/linux-ia32"): "MIT",
    ("web", "@esbuild/linux-loong64"): "MIT",
    ("web", "@esbuild/linux-mips64el"): "MIT",
    ("web", "@esbuild/linux-ppc64"): "MIT",
    ("web", "@esbuild/linux-riscv64"): "MIT",
    ("web", "@esbuild/linux-s390x"): "MIT",
    ("web", "@esbuild/linux-x64"): "MIT",
    ("web", "@esbuild/netbsd-arm64"): "MIT",
    ("web", "@esbuild/netbsd-x64"): "MIT",
    ("web", "@esbuild/openbsd-arm64"): "MIT",
    ("web", "@esbuild/openbsd-x64"): "MIT",
    ("web", "@esbuild/openharmony-arm64"): "MIT",
    ("web", "@esbuild/sunos-x64"): "MIT",
    ("web", "@esbuild/win32-arm64"): "MIT",
    ("web", "@esbuild/win32-ia32"): "MIT",
    ("web", "@esbuild/win32-x64"): "MIT",
    ("web", "@exodus/bytes"): "MIT",
    ("web", "@inquirer/ansi"): "MIT",
    ("web", "@inquirer/confirm"): "MIT",
    ("web", "@inquirer/core"): "MIT",
    ("web", "@inquirer/figures"): "MIT",
    ("web", "@inquirer/type"): "MIT",
    ("web", "@jridgewell/gen-mapping"): "MIT",
    ("web", "@jridgewell/remapping"): "MIT",
    ("web", "@jridgewell/resolve-uri"): "MIT",
    ("web", "@jridgewell/sourcemap-codec"): "MIT",
    ("web", "@jridgewell/trace-mapping"): "MIT",
    ("web", "@mswjs/interceptors"): "MIT",
    ("web", "@open-draft/deferred-promise"): "MIT",
    ("web", "@open-draft/logger"): "MIT",
    ("web", "@open-draft/until"): "MIT",
    ("web", "@rolldown/pluginutils"): "MIT",
    ("web", "@rollup/rollup-android-arm-eabi"): "MIT",
    ("web", "@rollup/rollup-android-arm64"): "MIT",
    ("web", "@rollup/rollup-android-x64"): "MIT",
    ("web", "@rollup/rollup-darwin-arm64"): "MIT",
    ("web", "@rollup/rollup-darwin-x64"): "MIT",
    ("web", "@rollup/rollup-freebsd-arm64"): "MIT",
    ("web", "@rollup/rollup-freebsd-x64"): "MIT",
    ("web", "@rollup/rollup-linux-arm-gnueabihf"): "MIT",
    ("web", "@rollup/rollup-linux-arm-musleabihf"): "MIT",
    ("web", "@rollup/rollup-linux-arm64-gnu"): "MIT",
    ("web", "@rollup/rollup-linux-arm64-musl"): "MIT",
    ("web", "@rollup/rollup-linux-loong64-gnu"): "MIT",
    ("web", "@rollup/rollup-linux-loong64-musl"): "MIT",
    ("web", "@rollup/rollup-linux-ppc64-gnu"): "MIT",
    ("web", "@rollup/rollup-linux-ppc64-musl"): "MIT",
    ("web", "@rollup/rollup-linux-riscv64-gnu"): "MIT",
    ("web", "@rollup/rollup-linux-riscv64-musl"): "MIT",
    ("web", "@rollup/rollup-linux-s390x-gnu"): "MIT",
    ("web", "@rollup/rollup-linux-x64-gnu"): "MIT",
    ("web", "@rollup/rollup-linux-x64-musl"): "MIT",
    ("web", "@rollup/rollup-openbsd-x64"): "MIT",
    ("web", "@rollup/rollup-openharmony-arm64"): "MIT",
    ("web", "@rollup/rollup-win32-arm64-msvc"): "MIT",
    ("web", "@rollup/rollup-win32-ia32-msvc"): "MIT",
    ("web", "@rollup/rollup-win32-x64-gnu"): "MIT",
    ("web", "@rollup/rollup-win32-x64-msvc"): "MIT",
    ("web", "@standard-schema/spec"): "MIT",
    ("web", "@tailwindcss/node"): "MIT",
    ("web", "@tailwindcss/oxide"): "MIT",
    ("web", "@tailwindcss/oxide-android-arm64"): "MIT",
    ("web", "@tailwindcss/oxide-darwin-arm64"): "MIT",
    ("web", "@tailwindcss/oxide-darwin-x64"): "MIT",
    ("web", "@tailwindcss/oxide-freebsd-x64"): "MIT",
    ("web", "@tailwindcss/oxide-linux-arm-gnueabihf"): "MIT",
    ("web", "@tailwindcss/oxide-linux-arm64-gnu"): "MIT",
    ("web", "@tailwindcss/oxide-linux-arm64-musl"): "MIT",
    ("web", "@tailwindcss/oxide-linux-x64-gnu"): "MIT",
    ("web", "@tailwindcss/oxide-linux-x64-musl"): "MIT",
    ("web", "@tailwindcss/oxide-wasm32-wasi"): "MIT",
    ("web", "@tailwindcss/oxide-win32-arm64-msvc"): "MIT",
    ("web", "@tailwindcss/oxide-win32-x64-msvc"): "MIT",
    ("web", "@tailwindcss/vite"): "MIT",
    ("web", "@tanstack/react-table"): "MIT",
    ("web", "@tanstack/react-virtual"): "MIT",
    ("web", "@tanstack/table-core"): "MIT",
    ("web", "@tanstack/virtual-core"): "MIT",
    ("web", "@testing-library/dom"): "MIT",
    ("web", "@testing-library/jest-dom"): "MIT",
    ("web", "@testing-library/react"): "MIT",
    ("web", "@testing-library/user-event"): "MIT",
    ("web", "@types/aria-query"): "MIT",
    ("web", "@types/babel__core"): "MIT",
    ("web", "@types/babel__generator"): "MIT",
    ("web", "@types/babel__template"): "MIT",
    ("web", "@types/babel__traverse"): "MIT",
    ("web", "@types/chai"): "MIT",
    ("web", "@types/d3-color"): "MIT",
    ("web", "@types/d3-drag"): "MIT",
    ("web", "@types/d3-interpolate"): "MIT",
    ("web", "@types/d3-selection"): "MIT",
    ("web", "@types/d3-transition"): "MIT",
    ("web", "@types/d3-zoom"): "MIT",
    ("web", "@types/deep-eql"): "MIT",
    ("web", "@types/estree"): "MIT",
    ("web", "@types/node"): "MIT",
    ("web", "@types/react"): "MIT",
    ("web", "@types/react-dom"): "MIT",
    ("web", "@types/set-cookie-parser"): "MIT",
    ("web", "@types/statuses"): "MIT",
    ("web", "@vitejs/plugin-react"): "MIT",
    ("web", "@vitest/expect"): "MIT",
    ("web", "@vitest/mocker"): "MIT",
    ("web", "@vitest/pretty-format"): "MIT",
    ("web", "@vitest/runner"): "MIT",
    ("web", "@vitest/snapshot"): "MIT",
    ("web", "@vitest/spy"): "MIT",
    ("web", "@vitest/utils"): "MIT",
    ("web", "@xyflow/react"): "MIT",
    ("web", "@xyflow/system"): "MIT",
    ("web", "acorn"): "MIT",
    ("web", "acorn-jsx"): "MIT",
    ("web", "acorn-jsx-walk"): "MIT",
    ("web", "acorn-loose"): "MIT",
    ("web", "acorn-walk"): "MIT",
    ("web", "agent-base"): "MIT",
    ("web", "ansi-regex"): "MIT",
    ("web", "ansi-styles"): "MIT",
    ("web", "aria-query"): "Apache-2.0",
    ("web", "assertion-error"): "MIT",
    ("web", "baseline-browser-mapping"): "Apache-2.0",
    ("web", "bidi-js"): "MIT",
    ("web", "browserslist"): "MIT",
    ("web", "caniuse-lite"): "CC-BY-4.0",
    ("web", "chai"): "MIT",
    ("web", "chalk"): "MIT",
    ("web", "classcat"): "MIT",
    ("web", "cli-width"): "ISC",
    ("web", "cliui"): "ISC",
    ("web", "color-convert"): "MIT",
    ("web", "color-name"): "MIT",
    ("web", "commander"): "MIT",
    ("web", "convert-source-map"): "MIT",
    ("web", "cookie"): "MIT",
    ("web", "css-tree"): "MIT",
    ("web", "css.escape"): "MIT",
    ("web", "cssstyle"): "MIT",
    ("web", "csstype"): "MIT",
    ("web", "d3-color"): "ISC",
    ("web", "d3-dispatch"): "ISC",
    ("web", "d3-drag"): "ISC",
    ("web", "d3-ease"): "BSD-3-Clause",
    ("web", "d3-interpolate"): "ISC",
    ("web", "d3-selection"): "ISC",
    ("web", "d3-timer"): "ISC",
    ("web", "d3-transition"): "ISC",
    ("web", "d3-zoom"): "ISC",
    ("web", "data-urls"): "MIT",
    ("web", "debug"): "MIT",
    ("web", "decimal.js"): "MIT",
    ("web", "dependency-cruiser"): "MIT",
    ("web", "dequal"): "MIT",
    ("web", "detect-libc"): "Apache-2.0",
    ("web", "dom-accessibility-api"): "MIT",
    ("web", "electron-to-chromium"): "ISC",
    ("web", "emoji-regex"): "MIT",
    ("web", "enhanced-resolve"): "MIT",
    ("web", "entities"): "BSD-2-Clause",
    ("web", "es-errors"): "MIT",
    ("web", "es-module-lexer"): "MIT",
    ("web", "esbuild"): "MIT",
    ("web", "escalade"): "MIT",
    ("web", "estree-walker"): "MIT",
    ("web", "expect-type"): "Apache-2.0",
    ("web", "fast-string-truncated-width"): "MIT",
    ("web", "fast-string-width"): "MIT",
    ("web", "fast-wrap-ansi"): "MIT",
    ("web", "fdir"): "MIT",
    ("web", "fsevents"): "MIT",
    ("web", "function-bind"): "MIT",
    ("web", "gensync"): "MIT",
    ("web", "get-caller-file"): "ISC",
    ("web", "global-directory"): "MIT",
    ("web", "graceful-fs"): "BlueOak-1.0.0",
    ("web", "graphql"): "MIT",
    ("web", "has-flag"): "MIT",
    ("web", "hasown"): "MIT",
    ("web", "headers-polyfill"): "MIT",
    ("web", "html-encoding-sniffer"): "MIT",
    ("web", "html-parse-stringify"): "MIT",
    ("web", "http-proxy-agent"): "MIT",
    ("web", "https-proxy-agent"): "MIT",
    ("web", "i18next"): "MIT",
    ("web", "ignore"): "MIT",
    ("web", "indent-string"): "MIT",
    ("web", "ini"): "ISC",
    ("web", "interpret"): "MIT",
    ("web", "is-core-module"): "MIT",
    ("web", "is-fullwidth-code-point"): "MIT",
    ("web", "is-installed-globally"): "MIT",
    ("web", "is-node-process"): "MIT",
    ("web", "is-path-inside"): "MIT",
    ("web", "is-potential-custom-element-name"): "MIT",
    ("web", "jiti"): "MIT",
    ("web", "js-tokens"): "MIT",
    ("web", "jsdom"): "MIT",
    ("web", "jsesc"): "MIT",
    ("web", "json5"): "MIT",
    ("web", "kleur"): "MIT",
    ("web", "lightningcss"): "MPL-2.0",
    ("web", "lightningcss-android-arm64"): "MPL-2.0",
    ("web", "lightningcss-darwin-arm64"): "MPL-2.0",
    ("web", "lightningcss-darwin-x64"): "MPL-2.0",
    ("web", "lightningcss-freebsd-x64"): "MPL-2.0",
    ("web", "lightningcss-linux-arm-gnueabihf"): "MPL-2.0",
    ("web", "lightningcss-linux-arm64-gnu"): "MPL-2.0",
    ("web", "lightningcss-linux-arm64-musl"): "MPL-2.0",
    ("web", "lightningcss-linux-x64-gnu"): "MPL-2.0",
    ("web", "lightningcss-linux-x64-musl"): "MPL-2.0",
    ("web", "lightningcss-win32-arm64-msvc"): "MPL-2.0",
    ("web", "lightningcss-win32-x64-msvc"): "MPL-2.0",
    ("web", "lucide-react"): "ISC",
    ("web", "lz-string"): "MIT",
    ("web", "magic-string"): "MIT",
    ("web", "mdn-data"): "CC0-1.0",
    ("web", "min-indent"): "MIT",
    ("web", "minimist"): "MIT",
    ("web", "ms"): "MIT",
    ("web", "msw"): "MIT",
    ("web", "mute-stream"): "ISC",
    ("web", "nanoid"): "MIT",
    ("web", "node-releases"): "MIT",
    ("web", "obug"): "MIT",
    ("web", "outvariant"): "MIT",
    ("web", "parse5"): "MIT",
    ("web", "path-parse"): "MIT",
    ("web", "path-to-regexp"): "MIT",
    ("web", "pathe"): "MIT",
    ("web", "picocolors"): "ISC",
    ("web", "picomatch"): "MIT",
    ("web", "postcss"): "MIT",
    ("web", "pretty-format"): "MIT",
    ("web", "prompts"): "MIT",
    ("web", "punycode"): "MIT",
    ("web", "react"): "MIT",
    ("web", "react-dom"): "MIT",
    ("web", "react-i18next"): "MIT",
    ("web", "react-is"): "MIT",
    ("web", "react-refresh"): "MIT",
    ("web", "rechoir"): "MIT",
    ("web", "redent"): "MIT",
    ("web", "regexp-tree"): "MIT",
    ("web", "require-directory"): "MIT",
    ("web", "require-from-string"): "MIT",
    ("web", "resolve"): "MIT",
    ("web", "rettime"): "MIT",
    ("web", "rollup"): "MIT",
    ("web", "safe-regex"): "MIT",
    ("web", "saxes"): "ISC",
    ("web", "scheduler"): "MIT",
    ("web", "semver"): "ISC",
    ("web", "set-cookie-parser"): "MIT",
    ("web", "siginfo"): "ISC",
    ("web", "signal-exit"): "ISC",
    ("web", "sisteransi"): "MIT",
    ("web", "source-map-js"): "BSD-3-Clause",
    ("web", "stackback"): "MIT",
    ("web", "statuses"): "MIT",
    ("web", "std-env"): "MIT",
    ("web", "strict-event-emitter"): "MIT",
    ("web", "string-width"): "MIT",
    ("web", "strip-ansi"): "MIT",
    ("web", "strip-bom"): "MIT",
    ("web", "strip-indent"): "MIT",
    ("web", "supports-color"): "MIT",
    ("web", "supports-preserve-symlinks-flag"): "MIT",
    ("web", "symbol-tree"): "MIT",
    ("web", "tagged-tag"): "MIT",
    ("web", "tailwindcss"): "MIT",
    ("web", "tapable"): "MIT",
    ("web", "tinybench"): "MIT",
    ("web", "tinyexec"): "MIT",
    ("web", "tinyglobby"): "MIT",
    ("web", "tinyrainbow"): "MIT",
    ("web", "tldts"): "MIT",
    ("web", "tldts-core"): "MIT",
    ("web", "tough-cookie"): "BSD-3-Clause",
    ("web", "tr46"): "MIT",
    ("web", "tsconfig-paths"): "MIT",
    ("web", "tsconfig-paths-webpack-plugin"): "MIT",
    ("web", "type-fest"): "MIT OR CC0-1.0",
    ("web", "typescript"): "Apache-2.0",
    ("web", "undici-types"): "MIT",
    ("web", "until-async"): "MIT",
    ("web", "update-browserslist-db"): "MIT",
    ("web", "use-sync-external-store"): "MIT",
    ("web", "vite"): "MIT",
    ("web", "vitest"): "MIT",
    ("web", "void-elements"): "MIT",
    ("web", "w3c-xmlserializer"): "MIT",
    ("web", "watskeburt"): "MIT",
    ("web", "webidl-conversions"): "BSD-2-Clause",
    ("web", "whatwg-mimetype"): "MIT",
    ("web", "whatwg-url"): "MIT",
    ("web", "why-is-node-running"): "MIT",
    ("web", "wrap-ansi"): "MIT",
    ("web", "ws"): "MIT",
    ("web", "xml-name-validator"): "Apache-2.0",
    ("web", "xmlchars"): "MIT",
    ("web", "y18n"): "ISC",
    ("web", "yallist"): "ISC",
    ("web", "yargs"): "MIT",
    ("web", "yargs-parser"): "ISC",
    ("web", "zustand"): "MIT",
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

    lookup_name = license_lookup_name or name
    spdx = KNOWN_VERSION_LICENSES.get((ecosystem, lookup_name, version)) or KNOWN_LICENSES.get(
        (ecosystem, lookup_name)
    )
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
