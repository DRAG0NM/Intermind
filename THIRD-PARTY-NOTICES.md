# Third-Party Legal Notices & License Inventory

**Product**: Intermind v1.33.0  
**Document Scope**: First-party licensing statement, third-party dependency license notices, and deterministic CycloneDX 1.5 SBOM reference across the Rust workspace, Go control plane, Python AI harness, and Web console.
**Machine-Readable SBOM**: [docs/compliance/sbom.cdx.json](./docs/compliance/sbom.cdx.json) (CycloneDX 1.5 JSON, generated from `Cargo.lock`, `services/control-plane/go.mod`, `services/harness/uv.lock`, and `apps/web/pnpm-lock.yaml`).

---

## 1. First-Party License (Intermind)

Intermind first-party source code is licensed under the **PolyForm Noncommercial License 1.0.0** (`PolyForm-Noncommercial-1.0.0`), a **source-available, noncommercial-only** license.

- **License Text**: [LICENSE](./LICENSE) (<https://polyformproject.org/licenses/noncommercial/1.0.0>)
- **Required Notice**: `Copyright 2026 DRAG0NM (https://github.com/DRAG0NM/Intermind)`
- **Permitted Use**: Personal noncommercial use, academic/public research, charitable/educational/government noncommercial institutions, and fair use as defined in the PolyForm Noncommercial License 1.0.0.
- **Commercial Use**: Commercial production use, resale, or commercial SaaS hosting is **not** granted under this license and requires a separate commercial license agreement from the licensor.
- **Third-Party Separation**: All third-party libraries listed below remain licensed under their respective upstream open-source licenses. Nothing in the Intermind first-party license restricts rights granted to you by those upstream licenses.

---

## 2. License Category Summary

| Category | SPDX Identifiers | Compliance Posture |
| --- | --- | --- |
| **Permissive** | `MIT`, `Apache-2.0`, `BSD-3-Clause`, `ISC` | Retain upstream copyright notices, license text, and `NOTICE` files (where applicable under `Apache-2.0`) in source and binary distributions. |
| **Weak File-Level Copyleft** | `MPL-2.0` | Applicable to `github.com/hashicorp/yamux`. Unmodified library consumption is compatible with larger works; any modifications to MPL-covered source files must be made available under `MPL-2.0`. |
| **Weak Library Copyleft** | `LGPL-3.0-only` | Applicable to `psycopg` (Python PostgreSQL adapter). Requires dynamic linking / replaceable library packaging and LGPL-3.0-only / GPL-3.0 license notices (see Section 5.1). |
| **First-Party Source-Available** | `PolyForm-Noncommercial-1.0.0` | Noncommercial use only for Intermind first-party code. |

---

## 3. Rust Workspace (`crates/intermind-guard`, `crates/intermind-plugin-host`, `crates/intermind-agent`)

| Crate | Version Spec | License (SPDX) | Category | Role in Intermind |
| --- | --- | --- | --- | --- |
| `wasmi` | `=0.41.3` | `MIT OR Apache-2.0` | Permissive | Pure-Rust WASM interpreter for L1 plugin host isolation |
| `brush-parser` | `0.2` | `MIT` | Permissive | POSIX / Bash shell AST parser for Guard policy evaluation |
| `sqlparser` | `0.53` | `Apache-2.0` | Permissive | Multi-dialect SQL AST parser for Guard read-only enforcement |
| `biscuit-auth` | `5` | `Apache-2.0` | Permissive | Cryptographic capability token attenuation & verification |
| `quinn` | `0.11` | `MIT OR Apache-2.0` | Permissive | QUIC transport protocol for edge agent mTLS tunnels |
| `ed25519-dalek` | `2` | `BSD-3-Clause` | Permissive | Ed25519 digital signature verification & identity proofs |
| `tokio` | `1` | `MIT` | Permissive | Asynchronous runtime for Guard gRPC server and edge agent |
| `tonic` | `0.12` | `MIT` | Permissive | gRPC transport & codegen for `guard-server` |
| `prost` | `0.13` | `Apache-2.0` | Permissive | Protocol Buffers runtime serialization |
| `rustls` / `tokio-rustls` | `0.23` / `0.26` | `Apache-2.0 OR ISC OR MIT` / `MIT OR Apache-2.0` | Permissive | Pure-Rust TLS 1.2/1.3 & mTLS transport security |
| `yamux` (Rust) | `0.13` | `Apache-2.0 OR MIT` | Permissive | Stream multiplexing over TCP fallback tunnels |
| `zstd` | `0.13` | `BSD-3-Clause` | Permissive | Dictionary-backed telemetry frame compression |
| `wat` | `=1.228.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | Permissive | WebAssembly Text format parsing in plugin host |
| `serde` / `serde_json` | `1` | `MIT OR Apache-2.0` | Permissive | Structured serialization and deserialization |
| `sha2` / `hmac` | `0.10` / `0.12` | `MIT OR Apache-2.0` | Permissive | SHA-256 digests and HMAC-based redaction / integrity |

> **v1.11.0 Rust Security Upgrades**: Transitive crates upgraded to `pyo3 0.24` (`MIT OR Apache-2.0`) and patched `time` (`MIT OR Apache-2.0`) to resolve upstream security advisories.

---

## 4. Go Control Plane (`services/control-plane`)

| Module | Version | License (SPDX) | Category | Role in Intermind |
| --- | --- | --- | --- | --- |
| `github.com/gin-gonic/gin` | `v1.10.1` | `MIT` | Permissive | HTTP REST router and middleware for control-plane API |
| `github.com/jackc/pgx/v5` | `v5.7.5` | `MIT` | Permissive | Native PostgreSQL driver and connection pooling |
| `github.com/quic-go/quic-go` | `v0.52.0` | `MIT` | Permissive | QUIC server/client transport for edge tunnel termination |
| `github.com/nats-io/nats.go` | `v1.41.2` | `Apache-2.0` | Permissive | NATS JetStream client for event ingestion and dispatch |
| `github.com/hashicorp/yamux` | `v0.1.2` | `MPL-2.0` | Weak File-Level Copyleft | Stream multiplexing over TCP fallback connections |
| `gorm.io/gorm` | `v1.30.0` | `MIT` | Permissive | ORM data access layer |
| `github.com/bytedance/sonic` | `v1.13.3` | `Apache-2.0` | Permissive | High-throughput JSON serialization |
| `github.com/klauspost/compress` | `v1.18.0` | `BSD-3-Clause` / `Apache-2.0` / `MIT` | Permissive | Zstandard and compressed stream handling |

> **MPL-2.0 Notice (`github.com/hashicorp/yamux`)**: Intermind links against `github.com/hashicorp/yamux` unmodified. If you modify any `.go` files originating from `github.com/hashicorp/yamux`, you must make those modified files available under the Mozilla Public License 2.0 (<https://mozilla.org/MPL/2.0/>).

---

## 5. Python AI Harness (`services/harness`)

| Package | Version Spec | License (SPDX) | Category | Role in Intermind |
| --- | --- | --- | --- | --- |
| `fastapi` | `>=0.115.0` | `MIT` | Permissive | ASGI API framework and SSE streaming endpoints |
| `pydantic` | `>=2.7.0` | `MIT` | Permissive | Runtime schema validation and typed domain models |
| `pydantic-monty` | `>=1.7.0` | `MIT` | Permissive | Sandboxed CodeMode Python execution engine |
| `httpx` | `>=0.27.0` | `BSD-3-Clause` | Permissive | Async HTTP client for control-plane and LLM transport |
| `psycopg` (`[binary,pool]`) | `>=3.2.0` | **`LGPL-3.0-only`** | **Weak Library Copyleft** | PostgreSQL 3 driver, binary `libpq` wheels, and connection pool |
| `nats-py` | `>=2.9.0` | `Apache-2.0` | Permissive | Async NATS JetStream subscriber and publisher |
| `alembic` | `>=1.13.0` | `MIT` | Permissive | PostgreSQL schema migration runner |
| `uvicorn` | `>=0.30.0` | `BSD-3-Clause` | Permissive | ASGI server runtime |
| `pgvector` | `>=0.3.6` | `MIT` | Permissive | Vector similarity type adapters for PostgreSQL |
| `ag-ui-protocol` | `>=1.0.0` | `MIT` | Permissive | AG-UI event schema and streaming protocol types |
| `opentelemetry-api` / `opentelemetry-sdk` | `>=1.27.0` | `Apache-2.0` | Permissive | Distributed tracing and telemetry instrumentation |

### 5.1 LGPL-3.0-only Compliance Obligations (`psycopg`)

`psycopg` (including `psycopg-pool` and `psycopg-binary`) is licensed under the **GNU Lesser General Public License v3.0 only (`LGPL-3.0-only`)**. When distributing Intermind containers, Python virtual environments, or packaged artifacts that include `psycopg`, distributors **must** comply with LGPL-3.0-only Sections 4 and 5:

1. **Prominent Notice & License Copies**: Give prominent notice that `psycopg` is used and covered by `LGPL-3.0-only`, and include copies of both the **GNU General Public License v3.0** (<https://www.gnu.org/licenses/gpl-3.0.txt>) and the **GNU Lesser General Public License v3.0** (<https://www.gnu.org/licenses/lgpl-3.0.txt>).
2. **Dynamic Linking / Relinking Freedom (Section 4(d))**: Keep `psycopg` installed as a dynamically imported, replaceable Python package (e.g., standard wheels in `site-packages` inside the container image) rather than statically freezing or obfuscating it into a monolithic indivisible executable. Recipients must remain able to replace or upgrade `psycopg` (and `psycopg-binary` / `libpq`) with a modified, interface-compatible version and run Intermind against it.
3. **Corresponding Source for Modifications**: Intermind uses `psycopg` unmodified from PyPI (<https://github.com/psycopg/psycopg>). If a distributor ships a modified build of `psycopg` or bundled `libpq`, they must provide the Corresponding Source for those modifications under `LGPL-3.0-only`.
4. **No Anti-Debugging Restriction**: Distributors must not restrict reverse engineering to the extent needed for debugging modifications to the `LGPL-3.0-only` library.

---

## 6. Frontend Web Console (`apps/web`)

| Package | Version Spec | License (SPDX) | Category | Role in Intermind |
| --- | --- | --- | --- | --- |
| `react` / `react-dom` | `^19.1.1` | `MIT` | Permissive | Component UI runtime and DOM renderer |
| `vite` | `^7.1.7` | `MIT` | Permissive | Frontend build tool and development server |
| `@xyflow/react` | `^12.8.5` | `MIT` | Permissive | Interactive causal graph and blast-radius topology canvas |
| `@tanstack/react-virtual` | `^3.13.12` | `MIT` | Permissive | Virtualized high-volume log and audit stream rendering |
| `@tanstack/react-table` | `^8.21.3` | `MIT` | Permissive | Headless data grid for incidents, assets, and eval matrices |
| `i18next` / `react-i18next` | `^26.3.4` / `^15.7.3` | `MIT` | Permissive | Internationalization and lazy-loaded multi-locale framework |
| `@ag-ui/core` | `^1.0.7` | `MIT` | Permissive | AG-UI client event types and JSON Patch state stream definitions |
| `lucide-react` | `^0.544.0` | `ISC` | Permissive | UI iconography |
| `tailwindcss` | `^4.1.13` | `MIT` | Permissive | Utility-first CSS styling compiler |
| `vitest` | `^4.1.12` | `MIT` | Permissive | Frontend unit and component test runner (`devDependencies`) |

---

## 7. Container & Infrastructure Images (`deploy/compose`)

| Image | Pinned Reference | Upstream License | Category | Role in Intermind |
| --- | --- | --- | --- | --- |
| `pgvector/pgvector` | `pgvector/pgvector:pg17` | `PostgreSQL` | Permissive | PostgreSQL 17 + `pgvector` extension for Control Plane & Harness persistence |
| `edoburu/pgbouncer` | `edoburu/pgbouncer:v1.23.1-p3` | `ISC` (PgBouncer) / `MIT` (packaging) | Permissive | Transaction-mode PostgreSQL connection pooler |
| `nats` | `nats:2.10-alpine` | `Apache-2.0` | Permissive | Authenticated NATS JetStream event broker |

---

## 8. Open-Source Benchmark & Evaluation Datasets

| Dataset | Upstream Repository | License | Venue / Citation | Role in Intermind |
| --- | --- | --- | --- | --- |
| **Loghub-2k** | `logpai/loghub` (<https://github.com/logpai/loghub>) | `Academic/Research` | Zhu et al., IEEE ISSRE 2023 | Vendored 2k-line log samples and templates under `deploy/benchmarks/datasets/loghub/` (verified by `MANIFEST.json`) |
| **RCAEval** | `phamquiluan/RCAEval` (<https://github.com/phamquiluan/RCAEval>) | `MIT` | Pham et al., ACM WWW 2025 | Microservice RCA schema fixtures; full upstream corpus supported via `--rcaeval-dir` |
| **OpenRCA** | `microsoft/OpenRCA` (<https://github.com/microsoft/OpenRCA>) | `MIT` | Xu et al., ICLR 2025 | Multi-modal failure RCA schema fixtures; full upstream corpus supported via `--openrca-dir` |

> **Optional Live Kubernetes Targets**: `deploy/benchmarks/datasets/MANIFEST.json` also tracks external references for `microsoft/AIOpsLab` (`MIT`) and `ibm-research/ITBench` (`Apache-2.0`); neither repository is vendored into Intermind.

---

## 9. Regenerating the CycloneDX 1.5 SBOM & Transitive License Inventories

Intermind ships a deterministic, stdlib-only **CycloneDX 1.5 JSON SBOM** generator covering all four language stacks (`Cargo.lock`, `services/control-plane/go.mod`, `services/harness/uv.lock`, and `apps/web/pnpm-lock.yaml`):

```bash
# Regenerate docs/compliance/sbom.cdx.json
python3 scripts/generate_sbom.py

# Verify zero SBOM drift in CI
python3 scripts/generate_sbom.py --check
```

Before publishing release binaries or container images, maintainers can also regenerate per-stack transitive license reports:

```bash
# Rust workspace transitive licenses
cargo metadata --format-version 1 --locked

# Go control-plane module inventory
cd services/control-plane && go list -m all

# Python harness installed packages & licenses
cd services/harness && uv pip list --format=json

# Frontend dependency licenses
cd apps/web && pnpm licenses list
```
