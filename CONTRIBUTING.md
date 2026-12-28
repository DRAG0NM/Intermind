# Contributing to Intermind

Thank you for contributing to Intermind. This guide covers local prerequisites, verification commands, architecture boundaries, and pull request expectations.

## Prerequisites

Install the toolchains matching CI:

| Toolchain | Version | Used By |
| --- | --- | --- |
| **Rust** | `1.85` | `crates/intermind-guard`, `crates/intermind-agent`, `crates/intermind-plugin-host` |
| **Go** | `1.24` | `services/control-plane` |
| **Python** + `uv` | `3.12` | `services/harness`, verification scripts, Chaos Lab |
| **Node.js** + `pnpm` | Node `22`, `pnpm 11` | `apps/web` |
| **Docker** (with Compose) | Current | Local PostgreSQL 17, PgBouncer, NATS JetStream, and offline demo |
| **`just`** (optional) | Current | Unified task runner ([`justfile`](./justfile)) |
| **`buf`** (optional) | Current | Protobuf contract linting and codegen in `contracts/` |

## Quick Start

```bash
# Run the zero-key offline demo (no Postgres, NATS, or LLM key required)
just demo

# Start local PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream
just dev-infra

# List all available recipes
just
```

## Local Verification Commands

Run the relevant checks before opening a pull request. CI enforces all of these gates:

```bash
# Full workspace check (codegen, naming, hygiene, arch lints, all test suites)
just check

# Repository policy gates (stdlib Python, fast)
just check-naming                       # python3 scripts/check_naming.py
just check-public-hygiene               # python3 scripts/check_public_hygiene.py
just verify-datasets                    # python3 scripts/fetch_datasets.py --verify
python3 scripts/generate_sbom.py --check

# Protobuf contract lint
cd contracts && buf lint

# Architecture boundary gates
just lint-arch
# Equivalent per-stack commands:
#   cd services/control-plane && go-arch-lint check
#   cd services/harness && uv run tach check
#   cd apps/web && pnpm lint:arch       (depcruise)

# Unit and integration tests
just test-rust                          # cargo test --workspace --locked
just test-go                            # cd services/control-plane && go test -race ./...
just test-py                            # cd services/harness && uv run pytest
just test-web                           # cd apps/web && pnpm typecheck && pnpm test && pnpm build

# Offline open-source dataset benchmark (Loghub-2k + RCAEval + OpenRCA)
just eval-datasets
```

## Architecture Boundary Rules

Intermind enforces cross-language module and contract boundaries automatically:

1. **Module isolation**: Respect boundaries checked by `go-arch-lint` (`services/control-plane/.go-arch-lint.yml`), `tach` (`services/harness/tach.toml`), and `dependency-cruiser` (`apps/web/.dependency-cruiser.cjs`).
2. **Contract-first changes**: Shared cross-language types live under `contracts/`. Always update protobuf definitions there and re-run `buf lint` / `buf generate` rather than duplicating divergent wire schemas.
3. **Fail-closed security posture**: Changes to `intermind-guard`, `MemTXGate`, authentication, RLS policies, or strict Compose overlays must remain fail-closed and include negative tests proving unsafe inputs are rejected.
4. **Pure-stdlib verification tooling**: Repository maintenance and gate scripts in `scripts/` must remain Python standard-library only so they run identically in minimal CI and developer environments.
5. **Reproducible manifests**: Do not alter vendored benchmark files under `deploy/benchmarks/datasets/loghub/` directly. Update lockfiles and regenerate `docs/compliance/sbom.cdx.json` via `python3 scripts/generate_sbom.py` whenever dependencies change.

## Pull Request Hygiene

Before submitting a PR, verify:

- **Zero secrets or keys**: Never commit API keys, bearer tokens, passwords, private keys, or `.env` files with live credentials. Use clearly fake placeholders in tests and documentation.
- **Zero local machine paths**: Do not commit personal filesystem paths (for example, `C:\Users\<name>\` or `/Users/<name>/`). Run `just check-public-hygiene` to verify.
- **Clean naming**: Run `just check-naming` to ensure repository naming consistency.
- **Minimal, tested diffs**: Keep PRs focused on a single concern and include targeted tests covering happy paths and failure cases.
- **SBOM & license compliance**: New dependencies must carry SPDX-compatible permissive licenses (see [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md)). Avoid introducing strong-copyleft (`GPL`/`AGPL`) dependencies.
- **Vulnerability reporting**: Never file security bugs in public issues or PRs — see [`SECURITY.md`](./SECURITY.md).

## License Acknowledgment

Intermind first-party source code is licensed under the **PolyForm Noncommercial License 1.0.0** (`PolyForm-Noncommercial-1.0.0`; see [`LICENSE`](./LICENSE)). By submitting a pull request or patch to this repository, you confirm that you have the right to submit your contribution and agree that it may be distributed under the repository's license terms.
