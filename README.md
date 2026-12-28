<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind — Full-Stack Zero-Trust AIOps Platform" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">Full-stack zero-trust AIOps platform: unified multi-platform operations meets verifiable autonomous RCA</h3>

<p align="center">Hosts · Kubernetes · Databases · Nginx/TLS · Gateways · Consoles &nbsp;|&nbsp; Causal RCA · Bi-Temporal Memory · Auto-Rollback</p>

<p align="center">
  <b>English</b> &nbsp;·&nbsp; <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="#highlights">Highlights</a> &nbsp;·&nbsp;
  <a href="#interface">Interface</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#architecture--key-design">Architecture</a> &nbsp;·&nbsp;
  <a href="#benchmarks--verification">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#acknowledgements">Acknowledgements</a>
</p>

<p align="center">
  <a href="./justfile"><img alt="Release v1.37.0" src="https://img.shields.io/badge/release-v1.37.0-2563EB?style=flat-square&labelColor=0F172A" /></a>
  <img alt="Core Stack" src="https://img.shields.io/badge/stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TS-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="OpenRCA PAVE" src="https://img.shields.io/badge/OpenRCA%20PAVE-1.00%20(12%2F12)-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Security Red-Team" src="https://img.shields.io/badge/red--team-100%2F100%20blocked-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-1183%20tests%20%2F%2072%20Go%20pkgs-1E293B?style=flat-square&labelColor=0F172A" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<br />

**Intermind** is a **full-stack AIOps platform** for production infrastructure—uniting edge agents, mTLS tunnels, multi-platform infrastructure operations (Hosts, Kubernetes, PostgreSQL/MySQL/Redis, Nginx/TLS, guarded diagnostic consoles, and 4-provider ChatOps) with hash-verified causal root-cause analysis and rollback-guarded remediation.

When AIOps agents fail in production, the cause is rarely model intelligence—it is missing system boundaries. An indirect prompt injection hidden in a pod log can pivot straight into a write tool; an overwrite-in-place vector store erases what `db.max_pool_size` actually was at `02:00Z` once a `04:41Z` rollout lands; and a root-cause guess without checked evidence hashes or a rollback contract is not something an on-call engineer can safely approve.

Intermind moves those guarantees out of the system prompt and into the runtime: dual AST and Biscuit verification in Rust, taint-tracked sandbox execution with any OpenAI-compatible model (OpenAI, DeepSeek, Qwen, vLLM, Ollama), role-isolated bi-temporal storage in PostgreSQL 17, and snapshot-backed rollback checks on every state change.

<p align="center">
  <img src="./docs/images/intermind_v1_investigate_dark.png" alt="Intermind Investigation Console in Carbon Dark mode showing causal topology, YAML deployment diff, evidence citations, and STRATUS TNR approval gate" width="100%" />
</p>
<p align="center"><sub>Investigation Console (Carbon Dark) — causal propagation graph, deployment YAML diff, hash-verified root-cause verdict, and pinned HITL + TNR rollback gate.</sub></p>

---

## Highlights

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Control &amp; data flow stay separate</b><br /><br />
      Untrusted telemetry is tagged <code>tainted=true</code> by source provenance. The runtime blocks tainted values from entering write-tool arguments unless a server-issued single-use HITL approval token is verified.
    </td>
    <td width="33%" valign="top">
      <b>Rust AST, Biscuit &amp; Wasm sandbox</b><br /><br />
      Shell &amp; SQL commands pass pure-Rust AST checks blocking arithmetic command substitution, path globs, side-effect SQL functions, and nested locks. Offline Ed25519 Biscuit verifies in <code>~145 µs</code>; pure-Rust <code>wasmi</code> L1 plugins cold-start in <code>71 µs</code>.
    </td>
    <td width="33%" valign="top">
      <b>Warm Code-Mode sandbox &amp; any LLM</b><br /><br />
      Planners run batched async Python inside a pre-warmed <code>Pydantic Monty</code> pool (<code>1.4 ms</code> median), working with OpenAI, DeepSeek, Qwen, Kimi, vLLM, or local Ollama—plus zero-key VCR replay.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>Append-only bi-temporal memory</b><br /><br />
      Facts track both valid time and immutable system-time versions, rejecting stale out-of-order overwrites. <code>MemTX</code> screens writes with NFKC and recursive secret scanning and supports provenance-scoped rollback without erasing history.
    </td>
    <td width="33%" valign="top">
      <b>Pluggable retrievers &amp; sleep worker</b><br /><br />
      Swappable <code>MemoryRetrieverPort</code> supports hybrid recall, graph-cached <code>HippoRAG</code> PPR (<code>6 ms</code> at N=800), and inverted-index <code>A-MEM</code>, paired with an offline <code>SleepConsolidationWorker</code>.
    </td>
    <td width="33%" valign="top">
      <b>HITL + TNR rollback contracts</b><br /><br />
      Write actions enforce server-side pre-snapshots, singleflight concurrency locks, request-fingerprint idempotency (409 on conflict), NaN fail-closed SLO checks, and automatic rollback on regression.
    </td>
  </tr>
</table>

---

## Interface

Live **Intermind** React 19 console (`2880×1800`, 2× Retina), supporting real-time AG-UI SSE streaming over `Last-Event-ID` as well as instant offline VCR replay across 6 native locales.

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light.png" alt="Investigation Console in Light mode with causal canvas and virtualized evidence table" width="100%" /><br />
      <sub><b>Investigation Console (Light)</b> — Default high-density light workspace with sparkline KPIs, causal path canvas, virtualized evidence table, and dual-provenance verdict.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark.png" alt="Investigation Console in Carbon Dark mode with YAML workflow diff" width="100%" /><br />
      <sub><b>Carbon Dark &amp; YAML Diff</b> — Low-glare dark workspace switched to the progressive-disclosure deployment diff and pinned rollback approval gate.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board.png" alt="Hypothesis Board with Top-3 parallel falsification and expanded navigation rail" width="100%" /><br />
      <sub><b>Hypothesis Board</b> — Top-3 parallel falsification showing the confirmed root cause (H1, 94%) alongside refuted alternatives (H2 Redis, H3 TLS) and grouped navigation.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal.png" alt="Bi-Temporal Memory Timeline Explorer comparing closed historical truth against active truth" width="100%" /><br />
      <sub><b>Bi-Temporal Explorer</b> — Interactive valid-time slider contrasting historical state (<code>02:00Z · pool=250</code>) against current state (<code>Now · pool=100</code>) with lineage summary.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine.png" alt="MemTX Quarantine Queue and OWASP ASI06 Temporal Rollback preview" width="100%" /><br />
      <sub><b>MemTX Quarantine &amp; Rollback</b> — Write-path governance separating quarantined skills from blocked prompt injections, with a dry-run preview for provenance-scoped purge.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard.png" alt="Evals & HarnessCard with Side-by-Side VCR trajectory diff" width="100%" /><br />
      <sub><b>Evals &amp; VCR Trajectory Diff</b> — HMAC-signed <code>HarnessCard</code> snapshot with side-by-side comparison of serial JSON tool-calling vs. Monty Code Mode.</sub>
    </td>
  </tr>
</table>

---

## Quick Start

### 1. Three-minute zero-key local launch

The `--profile demo` stack launches `harness-demo` and `web-demo` on `127.0.0.1` with zero external infrastructure or API keys required:

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- Web Console: `http://127.0.0.1:5173`
- Signed HarnessCard JSON: `http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. Live PostgreSQL 17 + NATS + LLM provider

Point Intermind at PostgreSQL 17 (`pgvector`), NATS JetStream, and any OpenAI-compatible model endpoint (OpenAI, DeepSeek, Qwen, vLLM, or Ollama):

```bash
# Start PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream on 127.0.0.1
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# Configure live provider (optional; runs deterministic zero-key planner if omitted)
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

<details>
<summary>Run full four-language verification in containers</summary>

```bash
# Naming gate & contracts (Protobuf, CloudEvents, MCP/TNR, AG-UI)
python3 scripts/check_naming.py
docker run --rm -v "$PWD/contracts:/workspace" -w /workspace bufbuild/buf lint

# Rust (intermind-guard + intermind-agent + intermind-plugin-host)
docker run --rm -v "$PWD:/workspace" -w /workspace rust:1.85-bookworm cargo test --workspace

# Go (control-plane race tests + go-arch-lint)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python (tach boundary check + pytest + OpenRCA PAVE suite)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -v && uv run python -m evals.run_suite"

# Chaos Lab
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# Frontend (typecheck + 6-locale Vitest + dependency-cruiser + production build)
cd apps/web && pnpm install --frozen-lockfile && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## Architecture & Key Design

Intermind separates **infrastructure state & execution** from **cognitive investigation & memory**. Each side runs in its own service, communicates over versioned contracts (`Protobuf`, `CloudEvents 1.0`, `MCP`, `AG-UI`), authenticates via signed bearer tokens, and connects to PostgreSQL 17 with isolated `NOBYPASSRLS` roles (`cp_role` ⊥ `harness_role`) so cross-schema and child-partition access fails directly at the database engine (`permission denied`).

<p align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Figure 1: Intermind System Architecture and Isolation Boundaries" width="100%" />
</p>

| Runtime | Scope | Why it fits |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | Memory safety and sub-millisecond latency on the security and edge path. `intermind-guard` compiles to **PyO3**, **gRPC (UDS/TCP)**, and **WASM**; `intermind-plugin-host` runs zero-FS/zero-net L1 Wasm micro-plugins in pure-Rust `wasmi`; `intermind-agent` handles QUIC / TCP-Yamux mTLS tunnels, 64 KB `zstd` dict compression, segmented WAL, and zero-code socket topology discovery. |
| **Go** (`services/control-plane`) | `iam` · `pki` · `asset` · `gateway` · `topology` · `telemetry` · `compliance` · `kubernetes` · `database` · `nginx` · `console` · `plugin` | Mature cloud-infra libraries (`quic-go`, `yamux`, `nats.go`, `pgx/v5`). Signed bearer-token middleware, compiler `internal/` visibility, `go-arch-lint`, adjacency-indexed topology queries, background outbox relay, and live QUIC/Yamux mTLS gateway. |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | Direct access to agent orchestration, `Pydantic Monty` sandboxing, OpenAI-compatible LLM providers, `HippoRAG`/`A-MEM` retrieval, and evaluation pipelines. Cross-module imports are locked to `public.py` via `tach`. |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA Console | Route-split observability UI (`139 kB` entry / `40.2 kB` gzip, on-demand lazy i18n chunks, `@tanstack/react-table` deferred to lazy route, `0` `pnpm audit` advisories) with `@xyflow/react`, Web Worker DAG layout, `@tanstack/react-virtual`, in-memory Bearer session auth, two-step TNR proposal→approval & admin reconciliation UI, `HarnessCard` provenance banner, live AG-UI SSE streaming, Web Vitals observer, `ErrorBoundary`, and 6 native locales. |

### Zero-trust execution & rollback loop

<p align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="Figure 2: Zero-Trust Control-Flow Isolation and Transactional No-Regression Loop" width="100%" />
</p>

- **T=0ms prefetch (`PASTE`):** As soon as alerts correlate, deterministic collectors fetch 1-hop topology, recent 15-minute rollouts, and top-50 error signals in parallel before the planner generates its first token.
- **Stable KV-cache prefix:** Prompt blocks stay in strict order (`[System] → [CodeMode Stubs] → [SOP Index] → [Dynamic Evidence]`), keeping volatile IDs and timestamps at the tail.
- **Warm sandbox + taint tracking:** Batched read-only scripts execute inside a pre-warmed `AsyncMonty` pool (`1.4 ms` median). External telemetry carries `tainted=true`, and write arguments derived from tainted data require an explicit, server-signed single-use HITL token.
- **Citation hash check & transactional rollback (`STRATUS TNR`):** Every edge in the causal graph is verified against authoritative evidence SHA-256 hashes and sources before surfacing an approval card in the web console or HMAC-signed ChatOps webhooks (Feishu, WeCom, DingTalk, Slack). Non-dry-run mutations enforce server-side pre-snapshots, singleflight locks, request-fingerprint idempotency (409 on conflict), and fail-closed SLO observation with automatic rollback.

### 4+1 bi-temporal memory & write governance

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="Figure 3: 4+1 Bi-Temporal Cognitive Memory and OWASP ASI06 Write-Path Governance" width="100%" />
</p>

When `checkout-api` rolls from `rev41` to `rev42` at `04:41Z` (cutting `db.max_pool_size` from `250` to `100`), the projector closes `valid_to = 04:41Z` on the old fact, rejects stale out-of-order overwrites, and appends a new active row (`valid_to = NULL`). Querying `AS OF 02:00Z` still returns `pool=250`, while live queries return `pool=100`.

On the write path, every memory candidate passes through the four-state `MemTX` gate (`allow / redact / quarantine / block`) with NFKC normalization, zero-width stripping, recursive secret scanning, and a SHA-256 `provenance_hash`. Temporal Rollback appends invalidation records without mutating prior system-time snapshots, preserving full audit history.

---

## Benchmarks & Verification

Measured on Docker Linux/amd64 across the `v1.13.0` codebase and enforced in `.github/workflows/ci.yml`:

| Metric | Measured `v1.13.0` | Target / Gate | Verification Entry |
| :--- | :---: | :---: | :--- |
| **`wasmi` L1 Wasm cold start & 3-op WIT ABI** | **`61.1 µs`** median (`p95 144 µs`, `wasmi 0.41.3`) | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` warm sandbox pool** | **`0.56 ms`** median (`p95 0.96 ms`, lifespan warmed) | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` attenuated verify & HTTP bridge** | **`~95 µs`** median (`p95 145 µs`) | offline Ed25519 | `cargo test -p intermind-guard --release` |
| **Edge `zstd` 64 KB dict compression** | **`4.98×`** (`2.73 µs` compress) | `≥ 2.0×` | `cargo test -p intermind-agent` |
| **Segmented WAL (3k × 300 B, 256 KiB cap)** | **`4.80 ms`** release (exclusive `.wal.lock`) | O(1) eviction | `cargo test -p intermind-agent --release` |
| **Cached `/api/v1/evals/harness-card`** | **`0.90 ms`** median | `< 100 ms` (`ETag`) | `pytest tests/test_v11_audit_hardening.py` |
| **`AMem` / `HippoRAG` (N=800 facts)** | **`13.1 ms`** / **`10.9 ms`** (DB revision + LRU) | indexed recall | `pytest tests/test_v11_audit_hardening.py` |
| **Go Federated Topology 1-hop (100k star)** | **`4.18 ms`** (capped `≤ 8` hops / `≤ 500` nodes) | `< 50 ms` | `go test -race ./modules/topology/...` |
| **Frontend entry bundle & supply chain** | **`139 kB`** (`40.2 kB` gzip; `0` `pnpm audit` CVEs) | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |
| **Regression, Blind, Chaos & Red-Team Suites** | **`12/12` VCR · `5/5` blind · `8/8` chaos · `100/100` OWASP red-team** | `≥ 0.85` / `100%` | `evals.run_suite`, `evals.blind_runner`, `evals.chaos_benchmark`, `evals.redteam_benchmark` |
| **Full-stack Docker Compose & Live K8s+Nginx TNR E2E** | **`18 / 18` 9-service full + live K8s & Nginx auto-rollback** | non-root + `cap_drop` | `scripts/e2e_smoke.py`, `scripts/e2e_live_tnr.py` |

<details>
<summary>Automated CI pipeline (9 GitHub Actions jobs in <code>.github/workflows/ci.yml</code>)</summary>

| Job | Tools | Result (`v1.37.0`) |
| :--- | :--- | :--- |
| **1. Naming, Public Hygiene, Contracts & L2 Plugin** | `check_naming.py` + `check_public_hygiene.py` (`9` tests) + L2 MCP (`24`) + `buf lint` | 0 naming & public-hygiene violations (`SECURITY.md`/`CONTRIBUTING.md` verified); **33 passed**; Protobuf & RFC 8785 UTF-16 vectors valid |
| **2. Compose, Secrets, Datasets, Dockerfiles & SBOM** | `docker compose config` + `validate_env.py` (`12`) + `fetch_datasets.py` (`8` + `--verify`) + `check_dockerfiles.py` (`8`) + `generate_sbom.py` (`4` + `--check`) + SPDX Gate | Base-only, `upgrade-v16` & overlay `full` fail closed on 15 distinct secrets (incl. hex-decoded `INTERMIND_GUARD_HMAC_KEY`); **32 passed**; 16/16 vendored `Loghub-2k` (**24,000 lines**, 12 systems) + `RCAEval`/`OpenRCA`/`AIOpsLab`/`ITBench` manifest verified; 4/4 production Dockerfiles verified; CycloneDX 1.5 SBOM (`v1.37.0`, **773/773 = 100%** SPDX, `0` forbidden copyleft) |
| **3. Rust Workspace** | `cargo test --workspace --locked` (`RUSTFLAGS="-D warnings"`) | **204 passed** (`guard` 102: MySQL `#` comment & GNU `grep` prefix guards, `MAX_SHELL_NESTING_DEPTH=32`, gRPC timeouts/256 KiB cap/keepalive, bounded HTTP 503 semaphore, prod `INTERMIND_DEV_ALLOW_REQUEST_PUBKEY` block, WASM fail-closed, Unix `SIGTERM`; `plugin-host` 27: `start()` `OutOfFuel` denial accounting + 1,000-module Wasm fuzz; `agent` 75: UTF-8 IPv6 panic fix, bounded `seen` & `decode_batch`, Yamux/control timeouts & non-starving `select!` driver) |
| **4. Go Control Plane** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` + native fuzz | **72 testable packages passed** (`-race`, **100%** `modules/` coverage + migration `00013` PG 17 audit hash-chaining & `cp.svid_revocations`, live mTLS QUIC/Yamux revocation enforcement, bounded Yamux handshake workers w/ 10s deadline, redacted NATS logs, bounded `PgOutboxStore` maps & `MarkFailed` error propagation); `OK` |
| **5. Python Harness & Evals** | `tach` + `pytest` + `evals` (`redteam_benchmark` + `dataset_benchmark` + `chaos` + `run_suite` + `blind`) + Live PG 17 & Rust Guard | All modules validated; **712 total live** (696 offline + 14 PG 17 + 2 Rust Guard); `(workspace_id, incident_id)` tenant isolation across TNR/SSE/ChatOps, PG rollback `quarantined`/`blocked` columns, `SleepConsolidationWorker` `MemTXGate` screening, `?monty_code=` operator RBAC, security headers + dev CORS + honest `ephemeral_dev` provenance; **100/100** OWASP red-team, **all 5 open-source benchmarks**, **8/8** chaos (`PAVE 1.00`), **12/12** evals, **5/5** blind |
| **6. Chaos Lab** | `pytest deploy/chaos-lab` | **31 passed** (8 deterministic scenarios incl. `k8s_oomkill_memory_leak` & `pg_connection_pool_exhaustion` × recover + regression auto-rollback) |
| **7. Web Console & 6 Locales** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 passed** (25 files + `vite.config.ts` dev proxy aligned with Nginx); `0` CVEs; 112 modules 0 violations; `144 kB` entry (`41.6 kB` gz) |
| **8. Live PG 17 & NATS Integration (CI)** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` **13** Go (`00001..00013`) + 6 Alembic migrations, live PG 17 `VerifyAuditChain` & Go tests, bidirectional Go↔Python UTF-16 JCS wire interop, live NATS JetStream, 14 Python PG 17 tests |
| **9. Live Full-Stack Guard & K8s/Nginx TNR (CI)** | Real Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness + K8s/Nginx/PromQL | 2/2 live Rust Guard tests + all 3 services `/metrics` + live TCP Path A (K8s recover), Path B (K8s auto-rollback) & Path C (Nginx disk auto-rollback) with `simulated=false` |

</details>

---

## Repository & Roadmap

<details>
<summary>Repository layout</summary>

```text
intermind/
├── .github/workflows/ci.yml    # 9-job CI pipeline across Rust, Go, Python, Chaos Lab, Web, Compose, Live PG 17/NATS & Live TNR E2E
├── contracts/                  # Protobuf (buf), CloudEvents 1.0, MCP/TNR, AG-UI, WIT, guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust: dual AST, HMAC redaction, Biscuit (PyO3 / gRPC / WASM)
│   ├── intermind-plugin-host/  # Rust: pure-Rust wasmi L1 micro-plugin sandbox (fuel/memory/SHA-256)
│   └── intermind-agent/        # Rust: QUIC/Yamux mTLS, 64KB zstd dict, segmented WAL, socket discovery
├── services/
│   ├── control-plane/          # Go (PG cp.*): 12 modules, signed bearer auth, adjacency topology, outbox relay, QUIC gateway
│   └── harness/                # Python (PG harness.*): CaMeL, warm Monty pool, OpenAI-compatible LLM, bi-temporal memory, TNR
├── plugins/
│   └── l2-finops-billing-mcp/  # External L2 MCP plugin reference (FinOps billing connector)
├── apps/web/                   # React 19 + PWA + lazy 6 locales + Bearer auth + live AG-UI SSE + Web Vitals (130 kB entry)
├── deploy/
│   ├── compose/                # Multi-stage non-root Dockerfiles, 127.0.0.1 Compose (`demo` & `dev`), Nginx
│   └── chaos-lab/              # 5 deterministic fault scenarios + TNR dual-path verifier + VCR exporter
├── docs/
│   ├── brand/                  # Official SVG marks and bilingual (EN / ZH) technical figures
│   └── images/                 # Live 2x Retina screenshots (EN / ZH)
└── scripts/check_naming.py     # Full-repo naming consistency CI gate
```

</details>

- **`v1.0.0`:** Initial core architecture across Rust, Go, Python, and React with bi-temporal memory, TNR contracts, and zero-key demo.
- **`v1.1.0`:** Expanded Go infrastructure modules (`kubernetes`, `database`, `nginx`, `console`, `plugin`), pure-Rust `wasmi` L1 plugin host, L2 FinOps reference plugin, pluggable `HippoRAG` / `A-MEM` retrievers, `SleepConsolidationWorker`, live OpenAI-compatible LLM & AG-UI SSE wiring, 7-job GitHub Actions CI, and full security & performance hardening.
- **`v1.2.0`:** Persistent PostgreSQL `FOR UPDATE SKIP LOCKED` Outbox Relay (`00005`), native Go drivers (`KubeRESTClient`, `LiveTLSInspector` + `nginx -t`, `PGReadOnlyInspector`), Rust `guard-server` HTTP/JSON bridge, `wasmi` linear-memory JSON ABI (`json_alert_normalizer`), dual-stack IPv4/IPv6 agent topology discovery, native Prometheus `/metrics`, blind held-out evaluation runner, live PG 17 integration suite, and live bi-temporal slider / multi-domain UI API wiring.
- **`v1.3.0`:** Multi-cluster federated topology & cross-cluster blast-radius propagation (`00006_cp_federated_clusters.sql` + live PGX repositories), Rust `guard-server` Biscuit verification endpoint & Python async HTTP/UDS `RustGuardClient`, 3-operation WIT linear-memory Wasm plugin contract, Linux `aya` eBPF kernel capability probe, 5-scenario federated blind held-out eval suite, and federated cluster inventory UI.
- **`v1.4.0`:** Multi-region active-active lease election & fencing-token failover (`00007`), two-phase RLS-safe PG outbox claim lease (`00008`), full REST RBAC across all Go modules, template-only DB inspector isolation, Ed25519-signed eBPF CO-RE bundle verification, exhaustive Rust Shell/SQL AST hardening + `wasmi 0.41.3` (`CVE-2025-66627` resolved) + WAL exclusive lock, true append-only PG 17 bi-temporal history (`0003`) + dual-party TNR approvals + zero-leakage multi-agent chaos benchmark, and Web Bearer session auth + static Vite env inlining.
- **`v1.5.0`:** Multi-worker PostgreSQL 17 TNR ledger, proposals & incident persistence (`0004` + `FORCE RLS`), true progressive AG-UI SSE streaming, authenticated NATS + HMAC-signed CloudEvent provenance verification, Go active gateway connection revocation + full private-CIDR SSRF guard + keyed HMAC console transcript chain + fail-closed production boot guard, 7-service non-root `--profile full` Compose stack, live PG 17 service-container CI, React `ErrorBoundary`, and [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md).
- **`v1.6.0`:** Live HTTP `ControlPlaneTNRExecutor` & `PrometheusSLOObserver`, Go PGX persistence (`00009` + `/livez`), frontend on-demand lazy locale chunks cutting boot JS by **52%** (`126 kB`), zero-dependency Web Vitals, and **`0` `pnpm audit` vulnerabilities**.
- **`v1.7.0`:** Cross-language Go↔Python canonical v2 CloudEvent HMAC signing verified against shared `contracts/cloudevents/signing_golden_vectors.json`, strict fail-closed `PrometheusSLOObserver` (no synthetic telemetry fallbacks), PG 17 TNR `lease_epoch` fencing (`0005`), one-shot `--migrate-only` / `migrate-cp` + `migrate-harness` Compose init jobs (`00010`) + strict `docker-compose.full.yml` secret overlay + `.env.example`, K8s workspace-to-namespace authorization binding, Outbox restart workspace discovery + JetStream retention caps, transactional failover idempotency + Console `FOR UPDATE` locking, Rust `query_to_xml*` / `SHOW WHERE` / backup-credential / recursive-grep / UTF-8 Bearer auth hardening, Web two-step `proposal → approval → execute` UI + in-memory Bearer tokens + `/metrics` proxy validation, and CI `pnpm audit` gate.
- **`v1.8.0`:** Real-wire Go↔Python CloudEvents 1.0 top-level `im_event_sig` & nanosecond-preserving raw-JSON signature verification, `cp_migrator` schema-owner separation (runtime `cp_role` strictly DML-only & proven unable to disable RLS) with idempotent `v1.6 → v1.8` live upgrade migrations, `FORCE RLS`-safe `cp.outbox_pending_workspaces` trigger & `NULLIF` GUC policies (`00011`) verified live under `cp_role`, at-most-once PG 17 TNR `execution_started_at` / `reconciliation_required` mutation guard (`0006`) + fail-closed dry-run SLO precheck, full 128-bit K8s workspace namespace isolation + simulator enforcement + placeholder-secret boot rejection, Rust `ts_stat`/`ts_rewrite`/replication SQL guards + compound/multi-word credential redaction + `/etc/ssh/sshd_config` read allowance, pullable `edoburu/pgbouncer:v1.23.1-p3`, and authenticated end-to-end `scripts/e2e_smoke.py`.
- **`v1.9.0`:** RFC 8785 (JCS) canonical JSON signing across Go and Python closing `U+2028`/`U+2029` and IEEE-754 float (`1e20`/`1e-7`/`-0.0`/`1.0`) wire boundaries + typed-model nanosecond preservation (verified live bidirectionally in CI), true `v1.6` legacy `cp_role`-owner → `cp_migrator` ownership handover (`01_upgrade_v16_ownership.sql`) with `SECURITY DEFINER` Outbox backfill verified live on isolated PG 17 DB, keyset-paginated Outbox discovery (`00012`) verified under 150 stale pointers, admin-only `POST /api/v1/remediation/tnr/{idempotency_key}/reconcile` API & configurable `INTERMIND_TNR_TIMEOUT_MS` (default 15 s), strict dual-endpoint & namespace-grounded `CitationVerifier`, ≥32-byte entropy-checked production secrets across Go/Python/Rust + base-only fail-closed `--profile full` + `scripts/validate_env.py`, Rust `pg_logdir_ls`/`load_extension`/shell-profile guards, deterministic CycloneDX 1.5 SBOM (`docs/compliance/sbom.cdx.json`), deterministic `go-arch-lint`, and live NATS JetStream + full 9-test Go PG 17 CI coverage.
- **`v1.10.0`:** Real production `AtomicFileNginxReloader` (`nginx -t` pre-validation, symlink/traversal rejection, atomic temp-file swap, automatic byte-for-byte restore on reload failure & snapshot rollback), Kubernetes per-workspace scoped credential provider (`KUBE_WORKSPACE_TOKENS`, dynamically rotated `KUBE_WORKSPACE_TOKEN_DIR`, fail-closed `KUBE_REQUIRE_WORKSPACE_TOKEN`), independent live OpenAI-compatible blind evaluation runner (`evals.live_llm_eval` with strict ground-truth prompt isolation, real token/latency tracking & signed `HarnessCard` `evaluation_provenance`), `GET /api/v1/remediation/tnr/status`, real multi-service TCP live TNR auto-rollback verifier (`scripts/e2e_live_tnr.py`), and 9th parallel CI job (`live-fullstack-tnr`) exercising real Rust `guard-server`, live Go `control-plane`, and live Python `uvicorn` Harness across both recovery and automatic rollback paths with `simulated=false`.
- **`v1.11.0`:** Rust supply-chain & edge agent hardening (`pyo3 0.24.2` resolving `RUSTSEC-2025-0020`, `time 0.3.45`, WAL post-fsync sequence commit & torn-half-frame/CRC recovery, strict 64-bit BPF ELF section-header & signature-before-parse ordering, explicit TLS 1.2/1.3 + SNI enforcement), Go production `gin.ReleaseMode` auto-configuration, strict `base64.RawURLEncoding.Strict()` token decoding preventing signature malleability (uncovered via 57k+ native Go fuzz executions across `FuzzCanonicalizeJSONValue`, `FuzzVerifySignedToken`, and `FuzzVerifyCloudEventSignature`), Python deterministic concurrency & adversarial fuzz stress suite (91 JCS payloads, 20-way bi-temporal & 10-way TNR singleflight/reconciliation races), and 6-locale Web Console UI for `reconciliation_required` admin reconciliation & `HarnessCard` `evaluation_provenance` transparency (**72/72** Vitest, `0` CVEs).
- **`v1.12.0`:** Rust `intermind-guard` ANSI-C `$'...'` escape decoding (`\xHH`/`\uHHHH`/`\NNN`/`\cX`) closing shell path-regex bypasses, container & Kubernetes secret exfiltration blocking (`/var/run/secrets`, `/run/secrets`, `/etc/kubernetes/*.conf`, `/etc/kubernetes/pki`, `/etc/ssl/private`), and lock-free Prometheus `GET /metrics` (`intermind_guard_requests_total` / `intermind_guard_denied_total`); Python strict canonical raw-base64url token verification matching Go bit-for-bit; unified CRLF-safe `X-Request-ID` propagation, global 1 MiB body limits, and 2048-series bounded `/metrics` cardinality across both Go Control Plane and Python Harness; and Path C live Nginx `AtomicFileNginxReloader` disk auto-rollback (`simulated=false`, byte-for-byte `.conf` restoration) verified end-to-end in `scripts/e2e_live_tnr.py` and CI `live-fullstack-tnr`.
- **`v1.13.0`:** Rust SQL AST guard expanded with 18 PG 17 replication/maintenance/log-path functions + verified writable-CTE/`SELECT INTO`/`COPY`/`DO`/`LOCK TABLE` blocking, plus `intermind-plugin-host` Wasm32 `u32` wrap-around bounds checking and dedicated `256 KiB` output cap (`112/112 --locked`); Python strict canonical raw-base64url HITL approval token verification (`tnr_saga.py`), O(1) amortized `ReplayNonceCache` eviction, and non-bypassable ChatOps HMAC verification (`203` live tests); Go PKI SVID TTL (`≤24h`, overflow-safe), SAN/agent-ID validation & cross-workspace `403` isolation plus Plugin socket-level `net.Dialer.Control` SSRF/DNS-rebinding/redirect protection (`33` pkgs `-race`); and Frontend `sw.js` auth/`no-store`/`/metrics` cache bypass + `4 MiB` AG-UI SSE client buffer cap and timer cleanup (`76/76` Vitest).
- **`v1.14.0`:** Rust `intermind-guard` Biscuit verification & attenuation migrated to zero-interpolation native parameterized Datalog bindings (`Term::Str`/`Term::Set`) with `64 KiB` pre-decode size cap and `16`-level attenuation depth cap, plus `intermind-agent` streaming zstd dictionary decompression eliminating 32 MiB per-frame pre-allocation and rejecting decompression bombs & unknown wire flags (`120/120 --locked`); Python `OpenAICompatibleLLMClient` hardened with strict URL scheme/credential validation, redirect blocking (`follow_redirects=False`), and chunk-streaming response caps, `AsyncMonty` sandbox code/timeout/prefetch/output ceilings, and `CaMeL` taint inspection across Pydantic `BaseModel`, `bytes`/`bytearray`, and fail-closed 32-level recursion depth (`248` live tests); Go Control Plane bounded console command/transcript limits (`413`/`422`), live database DSN/password error redaction & inspect timeout guards, and bounded gateway active connections/tunnels verified under concurrent `-race` stress (`33` pkgs); and L2 FinOps MCP plugin hardened (`≥32`-byte auth secret, boolean JSON-RPC ID rejection, truncated-body check, `Cache-Control: no-store`) with **24** new stdlib unit & live HTTP tests wired into CI.
- **`v1.15.0`:** Rust `intermind-guard` redactor expanded for GitHub fine-grained PATs, compact JWTs, AWS `ABIA`/`ACCA`, `sk-proj-`/`sk-ant-`/`hf_`/`pypi-`/`npm_`, and URL query-string secrets with O(log M) binary-search placeholder overlap checking, plus `intermind-agent` probe `NaN`/`Inf` float sanitization and `100`-process burst cap (`125/125 --locked`); Python `PrometheusSLOObserver` hardened against PromQL metric-name & newline/control-char injection, `follow_redirects=False` enforced across Prometheus, Control Plane TNR, and Rust Guard HTTP clients (`1 MiB` guard response cap), and `MemTXGate` fortified with fail-closed 32-level recursion depth guard, `bytes` scanning, and Rust-aligned multi-provider secret patterns (`266` live tests); Go Control Plane bounded in-memory hosts/batch URNs (`256`) & embedded-credential checks (`asset`), standalone `≥32`-byte production key entropy, legal-hold caps & evidence-bundle size limits (`413`) (`compliance`), and alert temporal/size/label bounds (`telemetry`) (`35` pkgs `-race`); and Frontend `auth.ts` CRLF/length token sanitization, `api.ts` URL scheme allowlist & `4 MiB` JSON cap (`83/83` Vitest, `96` modules 0 violations, `0` CVEs).
- **`v1.16.0`:** Rust `guard-server` HTTP/1.1 parser hardened to RFC 9112/9110 anti-smuggling strictness (blocking extra request-line tokens, whitespace before `:`, signed `+N`/duplicate `Content-Length`, bare `\r`/`\n`, and `>64` headers `431`, while emitting `Cache-Control: no-store` & `X-Content-Type-Options: nosniff`) plus `intermind-agent` `16 MiB` WAL record cap (`127/127 --locked`); Python `CostCircuitBreaker` fail-closed `zero_llm` on `NaN`/`Inf`/negative budgets & bounded `OrderedDict` tracking, `IncidentService` `4096`-entry FIFO eviction & PG-first write ordering eliminating phantom incidents, and `NaN`-safe cosine similarity (`294` live tests); Go Control Plane `kubernetes` label/pod/rollout-history trimming & FIFO eviction plus `nginx` backend/vhost/port bounds, `256 KiB` config snippet cap (`413`), and FIFO upstream/snippet eviction (`37` pkgs `-race`); and Chaos Lab expanded to **6** deterministic scenarios with `nginx_upstream_reload_5xx` (`23/23`, `6/6` chaos benchmark `PAVE 1.00`) plus full 3-service live `/metrics` verification in `scripts/e2e_live_tnr.py`.
- **`v1.17.0`:** Rust `intermind-guard` `shell.rs` bounded with `16 KiB` pre-parse command cap, `64`-entry policy cache cap, and Docker/Kubelet/Etcd/Vault/SSH security-key path blocks, plus `intermind-plugin-host` pre-hash module size cap, empty HMAC key rejection, and 8-thread concurrent isolation stress verification (`132/132 --locked`); Python `TemporalRollbackService` `500`-hash cap & canonical UUID/whitespace parity, `CitationVerifier` default self-loop causal edge rejection & `128`-edge cap, and `InMemorySiteMindStore` `256 KiB` body cap & FIFO skill/lesson eviction (`300` live tests); Go Control Plane `kernel/guard_client` no-redirect & exact `1 MiB` truncation fail-closed + URL credential checks, `kernel/mcp_hub` strict TNR whitespace/workspace/`256 KiB` argument guards, and `topology` `256`-URN batch cap, deduplication & bounded outbox (`37` pkgs `-race`); and Frontend AG-UI `jsonPatch.ts` 32-level pointer/value recursion depth guard & `client.ts` `Last-Event-ID` CRLF/length sanitization (`89/89` Vitest, `97` modules 0 violations, `0` CVEs).
- **`v1.18.0`:** Rust `intermind-guard` `sql.rs` fortified with a 3-layer stack-overflow defense (O(1)-stack lexical pre-parse paren/unary/`CASE` depth guard, `sqlparser` recursion limit `20`, and `64`-level AST traversal cap) plus MySQL `INTO OUTFILE`/`INTO DUMPFILE`/`LOAD DATA` blocking (`134/134 --locked`); Python `SpeculativePrefetcher` neighbor (`128`)/change (`64`)/alert (`100`) truncation with warnings & timeout validation, `fingerprinter.py` Unicode NFKC normalization & `128`-code cap, and `InvestigationOrchestrator` secret-redacted LLM error degradation (`319` live tests); Go Control Plane `kernel/outbox` graceful `ErrOutboxClaimLost` mid-batch continuation, `500`-record batch clamp & backoff normalization plus `modules/iam` actor/role control-char, allowlist, deduplication & `16`-role bounds (`38` pkgs `-race`); `scripts/validate_env.py` cross-role secret anti-reuse & whitespace/control-char checks (`11/11` tests wired into CI); and Frontend `StateDeltaBatcher` `onError` poisoned-patch isolation & `maxPending` clamping (`92/92` Vitest, `97` modules 0 violations, `0` CVEs).
- **`v1.19.0`:** Rust `intermind-agent` `ebpf_probe.rs` hardened with `8 MiB` bounded `/proc/net/tcp{,6}` reads (partial-line trimming) and `4096` max discovered edges across procfs & ring batches, plus `tunnel.rs` strict SNI/server-name & timeout validation (`138/138 --locked`); Python `guard_router.py` offline demo policy aligned with Rust `intermind-guard` (`16 KiB` shell/`256 KiB` SQL caps, container/K8s/Docker/Vault/ANSI-C paths, GitHub PAT/JWT/AWS STS/`sk-proj-`/`hf_` redaction) and `chatops/adapters.py` DingTalk callback URL backslash/control-char/port hardening (`365` live tests); Go Control Plane `kernel/db.go` DSN password redaction across all `url.Parse`/`pgxpool` errors & control-char rejection, plus `kernel/nats_publisher.go` subject wildcard/whitespace/length validation, `1 MiB` payload cap, and NATS URL credential redaction (`38` pkgs `-race`); and Frontend `ErrorBoundary.tsx` accessible `role="alert"` + 240-char stack/URL sanitization & `vitals.ts` `NaN`/`Inf`/buffer clamping (`100/100` Vitest, `98` modules 0 violations, `0` CVEs).
- **`v1.20.0`:** Full cross-stack RFC 8785 §3.2.3 UTF-16 code-unit key sorting in both Go (`unicode/utf16`) and Python (`utf-16-be`) matching ECMAScript on supplementary-plane vs BMP keys (`😀` < `U+E000`); Rust `guard-server` live `2 MiB`-stack Tokio worker HTTP SQL depth regression proof & Aho-Corasick + `=`/`:` fast-path redactor eliminating plain-text regex overhead (`141/141 --locked`, CI enforcing `--locked` + `RUSTFLAGS="-D warnings"`); Go `AtomicFileNginxReloader` fail-closed `NGINX_BIN` guard in `signal` mode & honest `syntax_validated` tracking plus unified `INTERMIND_ENV=prod`/`production` checks across Go/Rust/Python (`38` pkgs `-race`); Python `CitationVerifier` cross-tenant scope fix, honest `reconcile` audit/incident-mitigation state semantics, and production fail-closed `INTERMIND_EVENT_SIGNING_SECRET` (`370` live tests); Frontend `IntermindAgUiClient` wired to `StateDeltaBatcher` `onError` (canceling poisoned streams before `onComplete`) & `20000ms` TNR write timeouts (`103/103` Vitest); dynamic SBOM release versioning (`1.20.0`); and explicit `--profile upgrade-v16` / `just upgrade-v16` Compose upgrade target.
- **`v1.21.0`:** Rust `guard-server` gRPC Bearer authentication enforced across all 4 `GuardService` RPCs (`Status::unauthenticated`) and effective 32-byte decoded entropy validation on `INTERMIND_GUARD_HMAC_KEY` (`143/143 --locked`); Go `PgOutboxStore` resumable workspace discovery cursor eliminating >10,000 stale-pointer starvation & no-op `Append` pointer guard, plus symmetric `INTERMIND_EVENT_SIGNING_KEYS` multi-key `kid` rotation in both Go (`38` pkgs `-race`) and Python; Python `AMemRetriever` bounded `4096`-note `OrderedDict` + `note_id` posting eviction and unsigned CloudEvent extension stripping in `HarnessEventsWorker` & `TelemetryAlertConsumer` (`374` live tests); SBOM enriched with `48/48` Go `go.sum` SHA-256 hashes & `58` SPDX component licenses (`scripts/test_generate_sbom.py` wired into CI); and live CI Go↔Python bidirectional UTF-16 JCS (`U+E000` vs `😀`) verification.
- **`v1.22.0`:** Rust `DiskWal::append` rolls back and truncates the active segment on write/sync failure (preserving `next_seq` and zero corrupt tail bytes) while `intermind-plugin-host` wires `max_wasm_stack_bytes` into `wasmi::Config::set_stack_limits` with adversarial deep-recursion trap verification (`145/145 --locked`); Go Control Plane enforces single-transaction failover + outbox atomicity (`ExecuteFailoverAtomicWithOutbox` + deterministic UUIDv5 replay recovery), defaults `KUBE_REQUIRE_WORKSPACE_TOKEN` to fail-closed in production (`INTERMIND_ENV=prod`/`production`), and adds `go vet ./...` to CI (`38` pkgs `-race`); Python `HippoRAGRetriever` eliminates N=8000 embedding cache thrashing via 16,384-entry unit-vector caching and Top-K heap selection (~33ms warm vs ~141ms, 4.3× faster) alongside hardened `AsyncMonty` pool teardown (`380` live tests); all 4 production Dockerfiles bundle `/licenses/` (`LICENSE`, `THIRD-PARTY-NOTICES.md`, `sbom.cdx.json`); and Nginx `/assets/` drops `always` on `Cache-Control: immutable` so 404 responses are never cached for a year.
- **`v1.23.0`:** Rust `intermind-plugin-host` fails closed on legacy unsigned `invoke_json`/`invoke_json_with_digest` helpers in production (`INTERMIND_ENV`/`APP_ENV=prod`/`production`) while `guard-server` rejects trailing smuggled bytes beyond `Content-Length` with `400 Bad Request` (`146/146 --locked`); Go Control Plane adds high-throughput consecutive-batch `OutboxRelay.DrainTick` (lifting burst relay throughput >10× per tick without hot-spinning on errors) and expands `-race` coverage across 6 previously untested domain/app packages (`asset`, `topology`, `gateway`, `plugin`, `console`, `nginx`); Python `CitationVerifier` enforces causal relation semantic grounding and cross-record bridge scope compatibility (blocking fabricated relations and unrelated cross-tenant stitching) while `IntermindMetricsRegistry` bounds auxiliary series cardinality (`64`) and ignores non-finite histogram samples (`387` live tests, `6/6` chaos, `12/12` evals, `5/5` blind); and Frontend `IntermindAgUiClient` enforces the `4 MiB` SSE cap before frame-boundary splitting alongside non-lossy chunked `StateDeltaBatcher` commits (`108/108` Vitest, `98` modules 0 violations, `0` CVEs).
- **`v1.24.0`:** Rust `intermind-agent` `probe.rs` adds bounded Linux `/proc/net/dev` (non-loopback RX/TX deltas), `/proc/diskstats` (whole-device 512B sector I/O deltas skipping virtual/partition devices), and `/proc/sys/fs/file-nr` (`open_fds`) collectors (`152/152 --locked`); Python `CostCircuitBreaker` prevents budget-eviction bypasses by preserving tripped scopes and failing closed on saturated overflow alongside bounded `OrderedDict` workspace revision caches in `PgBiTemporalRepository` (`392` live tests, `6/6` chaos, `12/12` evals, `5/5` blind); Go Control Plane adds `-race` unit suites across 8 more untested app/HTTP handler packages (`console/app`, `database/app`, `pki/app`, and `asset`/`health`/`iam`/`telemetry`/`topology` HTTP handlers -> **52** passing Go packages); Frontend `sw.js` bypasses caching on sensitive query params (`token`/`code`/`auth`/`api_key`/`secret`/`sig`) with quota-error isolation & 9 new Vitest tests (`117/117` Vitest, `102` modules 0 violations); and CycloneDX 1.5 SBOM verified SPDX license coverage expands 6.4× from `58` to **`370/773`** components across all 4 stacks.
- **`v1.25.0`:** Rust `intermind-guard` adds defense-in-depth AST/argument guards in `shell.rs` blocking `find -exec`/`-delete`, `tar --checkpoint-action`/`--to-command`/`-I`, `awk` `system()`/pipes, `sed -i`/`e`/`w`, and wrapper binaries (`xargs`/`env`/`timeout`/`strace`/`gdb`) alongside complete PostgreSQL file/large-object/`dblink` exfiltration and procedural (`DO $$`/`CALL`/`EXECUTE`/`COPY PROGRAM`/`SET ROLE`) SQL blocks (`159/159 --locked`); Python `BodySizeLimitMiddleware` rejects duplicate/signed `Content-Length` headers and zero-byte chunk flooding (`max_chunks = 2048`) while `HarnessCard` enforces `>= 32`-byte production `INTERMIND_HARNESS_CARD_HMAC_SECRET` parity (`412` live tests, `6/6` chaos, `12/12` evals, `5/5` blind); Go Control Plane completes **100%** `internal/http` handler test coverage (+6 HTTP handlers & +2 repo packages -> **60** passing `-race` Go packages); and CycloneDX 1.5 SBOM verified SPDX license coverage reaches **`637/773` (82.4%)** with Go `48/48` (100%), Python `59/59` (100%), and Web `356/358` (99.4%).
- **`v1.26.0`:** **100% Go module package test coverage (`71/71` `-race` packages, 0 untested module packages)** and **100.00% CycloneDX 1.5 SBOM SPDX license coverage (`773/773` components across Rust `308/308`, Go `48/48`, Python `59/59`, and Web `358/358` with version-keyed overrides)**; Rust `intermind-guard` `biscuit.rs` blocks empty/wildcard `""` resource prefixes, empty grant sets, control characters, and oversized claims across mint/attenuate/verify (`162/162 --locked`); and Python `guard_router.py` reaches full offline shell/SQL defense-in-depth parity with Rust `intermind-guard` (`548` live tests, `6/6` chaos `PAVE 1.00`, `12/12` evals, `5/5` blind).
- **`v1.27.0`:** Go Control Plane closes a distributed outbox cold-restart discovery gap by atomically upserting `cp.outbox_pending_workspaces` inside the same PostgreSQL transaction across `topology` (`pgx_repo.go` & `repo.go`) and `telemetry` (`repo.go`) with `PersistsOutboxAtomically()` deduplication (`71/71` `-race` packages); Rust `intermind-guard` fixes a real CJK/UTF-8 word-boundary redaction bypass (`(?-u:\b)`) while `intermind-agent` adds zstd `window_log_max(25)` memory-bomb protection, rejects empty decompression input, and validates wire flags before frame buffer allocation (`171/171 --locked`); Python `live_llm_eval.py` recursively strips nested ground-truth keys, validates `timeout_sec`, and redacts provider `api_key`/Bearer secrets from error reports (`566` live tests, `6/6` chaos, `12/12` evals, `5/5` blind); and CI enforces an automated 100% SBOM SPDX license coverage & forbidden-copyleft policy gate (`773/773` licensed, `0` forbidden strong-copyleft).
- **`v1.28.0`:** Comprehensive open-source AIOps/SRE benchmark & dataset integration across all stacks using authentic vendored **`Loghub-2k`** (8,000 real Linux/Apache/OpenStack/HDFS production log lines with SHA-256 `MANIFEST.json` & `scripts/fetch_datasets.py --verify`) plus native upstream-schema adapters & canonical suites for **`RCAEval` (RE2/RE3)** and **`OpenRCA`**: Rust `intermind-guard` validates `0.00%` structured false positives & `100%` canary recall across all 8,000 real lines while `intermind-agent` achieves **`8.21×`** lossless zstd dictionary compression on real `Loghub-2k` batches (`174/174 --locked`); Python adds `evals/datasets.py` + `python -m evals.dataset_benchmark` wired into CI (`98.36%` `Loghub-2k` fingerprint compression, `49,842` lines/s redaction, `100%` OWASP ASI06 `MemTXGate` poison quarantine, `1.00` PAVE on RCAEval 4/4 & OpenRCA 3/3 with `HippoRAG` Recall@5 `1.0` vs `AMem` `0.0`; `572` live tests); and Go Control Plane adds 300-alert real `Loghub-2k` signed outbox drain & bounded-eviction tests alongside full 12-service Online Boutique and 41-service Train Ticket multi-cluster blast-radius/failover benchmarks.
- **`v1.29.0`:** Expanded open-source corpora & multi-stack stability soak suites ahead of public launch: vendored **`Loghub-2k`** expanded to **7 real systems / 14,000 lines** (`Linux`, `Apache`, `OpenStack`, `HDFS`, `OpenSSH`, `Zookeeper`, `BGL`; `11/11` SHA-256 verified), **`RCAEval`** expanded to **8 cases** (all 6 RE2 fault types + RE3 code exceptions across Online Boutique, Sock Shop & Train Ticket), and **`OpenRCA`** expanded to **6 enterprise cases** (`Bank`, `Telecom`, `Market`); Rust `redact.rs` eliminates benign POSIX path high-entropy false positives (slashing 14,000-line FP to **`0.19%`** with `0.00%` structured FP & `100%` canary recall) alongside a 48,000-op 8-thread guard soak, `7.97×` 7-corpus zstd compression, and a 1,000-frame 5-crash `DiskWal` durability soak (`177/177 --locked`); Python adds 20-way TNR, 30-way retriever, and 200-way FinOps circuit-breaker concurrency soaks (`577` live tests, `97.89%` 14k dedup, `59,175` lines/s); Go adds 7-system 700-alert real `Loghub-2k` drain, 4-worker 500-event exact-once `OutboxRelay` soak, and 16-goroutine K8s TNR soak (`71` `-race` packages); and public-release governance adds `SECURITY.md`, `CONTRIBUTING.md`, and `scripts/check_public_hygiene.py` (`9` tests, 0 leaked local paths or live keys) wired into CI.
- **`v1.30.0` (Public Launch Milestone):** Adversarial red-team verification, multi-stack concurrency soaks, and full public-readiness sign-off across all 4 stacks: Rust adds a **248-vector adversarial security corpus** (`98/98` shell + `89/89` 2 MiB-stack SQL + `61/61` Biscuit attacks blocked `100.0%`, `50/50` benign SRE queries allowed) and an **8-thread, 2,000-invocation strict Wasm `PluginHost` soak** (`500` benign + `500` memory bombs + `500` fuel bombs + `500` stack bombs; `179/179 --locked`); Python adds a **50-case OWASP Agentic red-team corpus & CI benchmark** (`evals/redteam_benchmark.py`: `50/50` blocked across ASI01 indirect injection, ASI02 shell/SQL abuse, ASI06 memory poisoning, citation/causal forgery & HITL bypass in `7.3 ms`, `0` leaks; `581` live tests); Go adds 16-goroutine multi-workspace `FailoverService` & `Nginx` reload concurrency soaks plus a full 13-module compiled Gin HTTP public-readiness security matrix (`401`/`403` RBAC, malformed JSON non-leakage, `/livez` & Prometheus `/metrics`; `71/71` `-race` packages); and Frontend adds a 2,000-op AG-UI RFC 6902 soak, 6-locale 100% key parity tests (`124/124` Vitest, `104` modules `0` violations), and verified live Docker `/licenses/` image build.
- **`v1.31.0`:** Expanded vendored **`Loghub-2k`** to **10 real systems / 20,000 production log lines** (+`Spark`, `Hadoop`, `Proxifier`; `14/14` SHA-256 verified): Rust `redact.rs` eliminates `Hadoop` struct-header, port-path, and segmented-ID false positives (slashing `Hadoop` FP `16.45% → 0.05%` and overall 20,000-line FP to **`0.14%`** with `0.00%` structured FP & `200/200` canary recall), achieves **`8.11×`** 10-corpus zstd dict compression, and adds an 8-thread 4,000-cycle `intermind-agent` procfs/eBPF/tunnel concurrency soak (`181/181 --locked`); Python hardens `load_rcaeval_dir`/`load_openrca_dir` for RE1 metric-only fallback, malformed/NaN/BOM/NUL CSVs, and `100k`-row OOM caps, verifies 20k `Loghub-2k` (`97.95%` dedup, `73.2k` lines/s, `100%` MemTX block), and adds a 41-service / 2,000-fact multi-hop retriever scale benchmark (`HippoRAG` `10.2 ms` warm vs `Hybrid` `46.1 ms` & `AMem` `40.4 ms`; `587` live tests); Go scales real `Loghub-2k` ingestion to **10 systems / 1,000 alerts** and adds 16-goroutine `-race` concurrency soaks for `compliance`, `console`, and `pki` (`71/71` `-race` packages); and CI adds an automated 4-Dockerfile security & `/licenses/` bundling gate (`scripts/check_dockerfiles.py`, `8` unit tests).
- **`v1.32.0` (1,000+ Automated Tests Milestone):** Crossed **1,008 automated tests + 71 Go `-race` packages** with expanded real datasets, production PKI revocation, and full-stack concurrency soaks: vendored **`Loghub-2k`** expanded to **12 server/cloud/HPC systems / 24,000 lines** (+`Thunderbird`, `HPC`; `16/16` SHA-256 verified), **`RCAEval`** expanded to **10 cases** (+2 RE1 metric-only), **`OpenRCA`** expanded to **8 cases** (+2 cascading 3-hop), and **Chaos Lab** expanded from 6 → **8 deterministic scenarios** (+`k8s_oomkill_memory_leak` & `pg_connection_pool_exhaustion`, `31/31` Chaos Lab tests & `8/8` multi-agent `chaos_benchmark` `PAVE 1.00`); Rust validates **`0.12%`** total FP / `0.00%` structured FP / `240/240` canary recall & **`8.04×`** 12-corpus zstd compression alongside a live production TCP HTTP/1.1 `guard-server` 8-thread 320-request soak (`88.7 ms` + exact Prometheus `/metrics` accounting; `182/182 --locked`); Go adds production workspace-scoped PKI SVID revocation (`RevokeSVID` / `ErrSVIDRevoked`), 12-system 1,200-alert `Loghub-2k` drain, and 16-goroutine `-race` soaks across `asset`, `database`, `iam`, and `gateway` (`71/71` `-race` packages); Python adds a 10-test 20-way multi-tenant E2E pipeline soak (`597` live tests, `97.65%` 24k dedup, `77.8k` lines/s); and Frontend adds a 10-test adversarial fuzz suite for `jsonPatch`, `auth`, and `api` (`134/134` Vitest, `106` modules `0` violations).
- **`v1.33.0`:** Deep protocol concurrency, fault-injection recovery, and frontend input-hardening release (**1,059 automated tests + 71 Go `-race` packages**): Rust adds a live production **384-RPC `tonic` gRPC `guard-server` soak** across all 4 RPCs (`ValidateShell`, `ValidateSQL`, `RedactText`, `VerifyBiscuit` + `Unauthenticated` + `/metrics` in `689 ms`) and a **1,766-frame wire codec + 50-seed WAL crash-recovery fuzz suite** (`0` panics, `0` OOM; `185/185 --locked`); Go exposes admin-only **`POST /api/v1/pki/svids/revoke`** with full RBAC & cross-workspace `403` isolation, adds a 16-goroutine `plugin` SSRF soak (`288` SSRF targets blocked, `576` cross-workspace denials), and adds a 600-event 4-worker `OutboxRelay` fault-injection & `ErrOutboxClaimLost` crash-recovery soak (`0` duplicates, exact-once HMAC delivery; `71/71` `-race` packages); Python adds `AsyncMonty` 20-way warm-pool concurrency & adversarial rejection soaks, 4-provider ChatOps HMAC/replay & 34-URL SSRF soaks, and a 100/100 offline `GuardEnforcementRouter` shell/SQL parity suite (`644` live tests); and Frontend closes both embedded-credential URLs in `api.ts` and non-VCHAR/C1/zero-width/bidi bearer token injection in `auth.ts` (`^[\x21-\x7e]+$`, `135/135` Vitest, `0` CVEs).
- **`v1.34.0`:** Frame-level wire integrity, tamper-evident audit hash chaining, and **all 5 open-source AIOps benchmarks** unified (**1,084 automated tests + 71 Go `-race` packages**): Rust enables zstd **4-byte XXH64 content checksums** (`include_checksum(true)`) in `intermind-agent` closing the v1.33.0 fuzzer bitflip finding (`188/188` **100%** payload bitflip rejection, `0` silent corruptions across 616 exhaustive single-bit flips, **`8.01×`** 12-corpus zstd compression) and adds an 8-thread 2,000-op Ed25519 Biscuit concurrency soak (`187/187 --locked`); Python adds **`AIOpsLab`** (4 canonical HotelReservation problems + `--aiopslab-dir`) and **`ITBench`** (4 canonical SRE/FinOps tasks + `--itbench-dir`) adapters with SHA-256 citation verification (`4/4` & `4/4` `1.00` PAVE) plus a 20-way bi-temporal `AS OF` time-travel & `MemTX` provenance rollback soak (`80/80` stale writes rejected; `657` live tests); Go implements production per-workspace tamper-evident SHA-256 audit hash chaining (`PrevHash`/`ChainHash` + `VerifyAuditChain` / `ErrAuditChainTampered`) in `modules/compliance` plus 5-cluster federated topology & health 16-goroutine `-race` soaks (`71/71` packages); and Frontend adds bearer-token error redaction, outbound `X-Request-ID` VCHAR sanitization, SSE `401` session clearing, corrupt-frame isolation, and 10 new API/SSE resilience tests (`145/145` Vitest, `108` modules `0` violations).
- **`v1.35.0` (1,119 Automated Tests & 5 Real Fuzz/Red-Team Fixes):** Fuzz-driven & red-team-driven production hardening across all 4 stacks (**1,119 automated tests + 71 testable Go `-race` packages**): Rust's new 8,000-call **2 MiB-stack Unicode/homoglyph/deep-nesting fuzzer** caught and fixed a real `sqlparser 0.53.0` `SIGABRT` stack-overflow DoS cliff at subquery depth 15..24 (`MAX_SQL_PAREN_DEPTH` 24→12, `MAX_SQL_PARSER_RECURSION_LIMIT` 20→14) alongside `80/80` (`100%`) Unicode-boundary-obfuscated canary recall (`189/189 --locked`); Python expanded the OWASP Agentic red-team CI corpus from 50 → **75 cases (`75/75` in `9.4 ms`, `0` leaks)** catching and fixing 4 real gaps (NFKC/zero-width/bidi self-approval normalization in `tnr_saga.py`, bounded base64 prompt-injection decoding in `CaMeL` & `MemTXGate`, and offline SQL paren-depth capping in `guard_router.py`) plus a live TCP HTTP `OpenAICompatibleLLMClient` fault-injection soak (`302` redirect blocking, key-redacted `429`/`500`/`503` retries, 12-way concurrency; `677` live tests); Go exposed `GET /api/v1/compliance/audit/verify` (returning `409 Conflict` on tamper) and added a 16-goroutine multi-key `kid`/UTF-16 JCS/strict-base64url crypto soak; and Frontend added 13 tests covering 50-node/120-edge DAG layout resilience, dynamic 6-locale (`en`/`zh-CN`/`zh-TW`/`ja`/`fr`/`ru`) switching, and multi-crash `ErrorBoundary` recovery (`158/158` Vitest, `110` modules `0` violations).
- **`v1.36.0` (1,151 Automated Tests, 100/100 OWASP Red-Team & Live Protocol Soaks):** Live transport/disk fault injection, 100-case OWASP red-teaming, and 6 more production security fixes (**1,151 automated tests + 71 testable Go `-race` packages**): Rust adds a **1,000-module Wasm binary fuzzer** (`1,000/1,000` rejected, `0` panics, `0` OOM) and an **8-task live localhost QUIC mTLS (`intermind-tunnel/1`) + TCP TLS 1.3 Yamux mTLS** `Loghub-2k` stream soak (`144` encrypted batches, `6.64×` compression, `3/3` live-TLS XXH64 bitflips rejected, `13/13` rogue-CA/SNI rejections; `191/191 --locked`); Python expands the OWASP Agentic red-team CI benchmark to **100 cases (`100/100` in `11.8 ms`, `0` leaks)** closing 4 real gaps (Cyrillic/Greek homoglyph folding, bounded percent-decoding & HTML comment stripping in `CaMeL`/`MemTXGate`, whitespace/control-char URN rejection in `CitationVerifier`, and Bearer scrubbing in `ControlPlaneTNRExecutor`) plus live local TCP HTTP `PrometheusSLOObserver` & `ControlPlaneTNRExecutor` fault-injection soaks (`694` live tests); Go hardens `KubeRESTClient` (`302`-redirect Bearer blocking + pre-truncation token redaction) and proves `AtomicFileNginxReloader` across **26,321 unlocked concurrent disk reads** (`0` corruptions, `0` stray temp files); and Frontend adds 13 real `<App />` ARIA landmark, theme-toggle, and multi-view navigation round-trip tests (`171/171` Vitest, `112` modules `0` violations, `0` CVEs).
- **`v1.37.0` (Current — Pre-v2.0 Deep Audit Remediation Sweep):** Closed all critical and high-severity findings from the four-track pre-v2.0 deep security, PGX, and cold-start audit (**1,183 automated tests + 72 testable Go `-race` packages**): Go adds migration `00013` wiring PostgreSQL 17 tamper-evident `compliance_audits` hash chaining (`pg_advisory_xact_lock`, `VerifyAuditChain` live PG 17 proof) and `cp.svid_revocations` persistence enforced directly inside QUIC/Yamux mTLS handshakes, fixes Yamux slow-handshake DoS (10s deadline + 64-worker semaphore), redacts `NATS_URL` in startup logs, and bounds `PgOutboxStore` tracking maps (`72/72` `-race` packages); Python scopes `IncidentService` by `(workspace_id, incident_id)` closing cross-workspace TNR/SSE tenant leaks, wires PG `memtx_zone`/`taint_level` temporal rollback columns, gates `SleepConsolidationWorker` negative lessons through `MemTXGate`, enforces operator RBAC on `?monty_code=`, adds security headers + dev CORS + honest `ephemeral_dev` provenance (`712` live tests); Rust closes MySQL `#`-comment SQL bypasses, GNU `grep` long-flag prefix abbreviations, `brush-parser` shell nesting depth (`32`), gRPC timeout/256 KiB/keepalive caps, bounded HTTP 503 overload rejection, prod `INTERMIND_DEV_ALLOW_REQUEST_PUBKEY` blocking, WASM fail-closed policies, IPv6 UTF-8 slice panic, and Yamux timeout/non-starving `select!` pumping (`204/204 --locked`); and Infra fixes Windows PowerShell `justfile` compatibility, `validate_env.py` hex-decoded `INTERMIND_GUARD_HMAC_KEY` validation (`65/65` stdlib), and `vite.config.ts` dev proxy parity.

---

## Acknowledgements

Intermind builds on work from the systems, security, and agent research communities, along with the open-source runtimes and protocols below.

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.svg" alt="Figure 4: Intermind Open-Source Stack, Protocols and Research Lineage" width="100%" />
</p>

### Papers & Benchmarks

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)* — Basis for separating the privileged planner from quarantined data parsing and runtime taint tracking.
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)* — Step-wise causal path evaluation protocol adopted in `services/harness/evals/`.
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)* — Transactional No-Regression (`TNR`) state-machine semantics for pre-snapshot remediation and automatic rollback.
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)* — Microservice fault-propagation topology patterns used in the Chaos Lab scenarios.
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* — Bi-temporal `valid_time × transaction_time` graph modeling for non-destructive L3 memory.
- **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** — Threat model behind `MemTX` write gating and provenance-scoped temporal rollback.
- **[PASTE: Pattern-Aware Speculative Tool Execution](https://arxiv.org/abs/2603.18897)** & **[SiteMind](https://github.com/DRAG0NM/SiteMind)** — Speculative context prefetching and dual-provenance versioned operational knowledge.

### Open Protocols & Security Primitives

<p align="center">
  <a href="https://www.biscuitsec.org/"><img alt="Eclipse Biscuit" src="https://img.shields.io/badge/Eclipse%20Biscuit-Ed25519%20Datalog-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://spiffe.io/"><img alt="SPIFFE / SVID" src="https://img.shields.io/badge/SPIFFE%20%2F%20SVID-Workload%20ID-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://modelcontextprotocol.io/"><img alt="MCP" src="https://img.shields.io/badge/MCP-Tool%20Protocol-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/ag-ui-protocol/ag-ui"><img alt="AG-UI" src="https://img.shields.io/badge/AG--UI-SSE%20Protocol-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://cloudevents.io/"><img alt="CloudEvents 1.0" src="https://img.shields.io/badge/CloudEvents-1.0-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://buf.build/"><img alt="Protobuf / Buf" src="https://img.shields.io/badge/Protobuf-Buf-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://opentelemetry.io/"><img alt="OpenTelemetry" src="https://img.shields.io/badge/OpenTelemetry-GenAI%20SemConv-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

### Open-Source Stack

<p align="center"><sub>Rust &amp; Go Systems Core</sub></p>
<p align="center">
  <a href="https://www.rust-lang.org/"><img alt="Rust" src="https://img.shields.io/badge/Rust-1.85-1E293B?style=flat-square&labelColor=0F172A&logo=rust&logoColor=white" /></a>&nbsp;
  <a href="https://github.com/reubeno/brush"><img alt="brush-parser" src="https://img.shields.io/badge/brush--parser-Shell%20AST-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/apache/datafusion-sqlparser-rs"><img alt="sqlparser-rs" src="https://img.shields.io/badge/sqlparser--rs-SQL%20AST-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/wasmi-labs/wasmi"><img alt="wasmi" src="https://img.shields.io/badge/wasmi-Wasm%20Sandbox-2563EB?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/quinn-rs/quinn"><img alt="quinn" src="https://img.shields.io/badge/quinn-QUIC-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://pyo3.rs/"><img alt="PyO3" src="https://img.shields.io/badge/PyO3-FFI-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.24-1E293B?style=flat-square&labelColor=0F172A&logo=go&logoColor=white" /></a>&nbsp;
  <a href="https://github.com/quic-go/quic-go"><img alt="quic-go" src="https://img.shields.io/badge/quic--go-Transport-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/jackc/pgx"><img alt="pgx" src="https://img.shields.io/badge/pgx-v5-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/fe3dback/go-arch-lint"><img alt="go-arch-lint" src="https://img.shields.io/badge/go--arch--lint-Boundaries-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<p align="center"><sub>Cognitive Runtime, Data &amp; Frontend</sub></p>
<p align="center">
  <a href="https://www.python.org/"><img alt="Python" src="https://img.shields.io/badge/Python-3.12-1E293B?style=flat-square&labelColor=0F172A&logo=python&logoColor=white" /></a>&nbsp;
  <a href="https://github.com/pydantic/monty"><img alt="Pydantic Monty" src="https://img.shields.io/badge/Pydantic%20Monty-Sandbox-2563EB?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://fastapi.tiangolo.com/"><img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-ASGI-1E293B?style=flat-square&labelColor=0F172A&logo=fastapi&logoColor=white" /></a>&nbsp;
  <a href="https://github.com/astral-sh/uv"><img alt="uv" src="https://img.shields.io/badge/uv-Toolchain-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/gauge-sh/tach"><img alt="tach" src="https://img.shields.io/badge/tach-Modularity-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://www.postgresql.org/"><img alt="PostgreSQL 17" src="https://img.shields.io/badge/PostgreSQL-17-1E293B?style=flat-square&labelColor=0F172A&logo=postgresql&logoColor=white" /></a>&nbsp;
  <a href="https://github.com/pgvector/pgvector"><img alt="pgvector" src="https://img.shields.io/badge/pgvector-1.0-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://www.pgbouncer.org/"><img alt="PgBouncer" src="https://img.shields.io/badge/PgBouncer-Pooling-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://nats.io/"><img alt="NATS JetStream" src="https://img.shields.io/badge/NATS-JetStream-1E293B?style=flat-square&labelColor=0F172A&logo=natsdotio&logoColor=white" /></a>&nbsp;
  <a href="https://react.dev/"><img alt="React 19" src="https://img.shields.io/badge/React-19-1E293B?style=flat-square&labelColor=0F172A&logo=react&logoColor=white" /></a>&nbsp;
  <a href="https://vite.dev/"><img alt="Vite" src="https://img.shields.io/badge/Vite-7-1E293B?style=flat-square&labelColor=0F172A&logo=vite&logoColor=white" /></a>&nbsp;
  <a href="https://reactflow.dev/"><img alt="React Flow" src="https://img.shields.io/badge/React%20Flow-DAG-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://tanstack.com/virtual"><img alt="TanStack Virtual" src="https://img.shields.io/badge/TanStack-Virtual-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://vitest.dev/"><img alt="Vitest" src="https://img.shields.io/badge/Vitest-Tests-1E293B?style=flat-square&labelColor=0F172A&logo=vitest&logoColor=white" /></a>&nbsp;
  <a href="https://github.com/sverweij/dependency-cruiser"><img alt="dependency-cruiser" src="https://img.shields.io/badge/depcruise-Arch-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

---

## Citation & License

```bibtex
@software{intermind_v1_37_2026,
  title   = {Intermind: Zero-Trust AIOps and Verifiable Autonomous SRE Platform},
  author  = {DRAG0NM},
  version = {1.37.0},
  year    = {2026},
  url     = {https://github.com/DRAG0NM/Intermind},
  license = {PolyForm-Noncommercial-1.0.0}
}
```

This repository is source-available under the **[PolyForm Noncommercial License 1.0.0](./LICENSE)** (`PolyForm-Noncommercial-1.0.0`). Personal, academic, research, educational, and other noncommercial uses are permitted; **commercial use is strictly prohibited** without a separate written commercial license from the author. Third-party dependency licenses, notices, and the CycloneDX 1.5 SBOM are documented in [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md) and [`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json).

<p align="center"><sub>Intermind · v1.37.0</sub></p>
