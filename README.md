<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind — Verifiable, Zero-Trust Infrastructure Operations Platform" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">Verifiable causal investigation and zero-trust remediation architecture for production infrastructure</h3>

<p align="center">Taint-Tracked Sandbox &nbsp;·&nbsp; Bi-Temporal Memory &nbsp;·&nbsp; Rollback-Guarded Execution</p>

<p align="center">
  <b>English</b> &nbsp;·&nbsp; <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="#highlights">Highlights</a> &nbsp;·&nbsp;
  <a href="#current-maturity--scope">Maturity</a> &nbsp;·&nbsp;
  <a href="#interface">Interface</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#architecture--key-design">Architecture</a> &nbsp;·&nbsp;
  <a href="#benchmarks--verification">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#acknowledgements">Acknowledgements</a>
</p>

<p align="center">
  <a href="./justfile"><img alt="Release v1.1.0" src="https://img.shields.io/badge/release-v1.1.0-2563EB?style=flat-square&labelColor=0F172A" /></a>
  <img alt="Core Stack" src="https://img.shields.io/badge/stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TS-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-162%2B%20unit%20%2F%2019%20Go%20pkgs-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="VCR Regression" src="https://img.shields.io/badge/VCR%20regression-12%2F12%20passed-1E293B?style=flat-square&labelColor=0F172A" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<br />

When autonomous incident responders fail in production, the cause is rarely model intelligence—it is missing system boundaries.

An indirect prompt injection hidden in a pod log can pivot straight into a write tool. An overwrite-in-place vector store erases what `db.max_pool_size` actually was at `02:00Z` once a `04:41Z` rollout lands. And a root-cause guess without checked evidence hashes or a rollback contract is not something an on-call engineer can safely approve.

**Intermind** moves those guarantees out of the system prompt and into the runtime: dual AST and Biscuit verification in Rust, taint-tracked sandbox execution in Python, role-isolated bi-temporal storage in PostgreSQL 17, and snapshot-backed rollback checks on every mutation.

<p align="center">
  <img src="./docs/images/intermind_v1_investigate_dark.png" alt="Intermind Investigation Console in Carbon Dark mode showing causal topology, YAML deployment diff, evidence citations, and STRATUS TNR approval gate" width="100%" />
</p>
<p align="center"><sub>Investigation Console (Carbon Dark, offline VCR mode) — causal propagation graph, deployment YAML diff, evidence-checked root-cause verdict, and pinned HITL + rollback gate.</sub></p>

---

## Highlights

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Control &amp; data flow stay separate</b><br /><br />
      Untrusted telemetry is tagged <code>tainted=true</code> by source provenance. The runtime blocks tainted values from entering write-tool arguments unless a server-issued single-use HITL approval token is verified.
    </td>
    <td width="33%" valign="top">
      <b>Hardened Rust AST, Biscuit &amp; Wasm</b><br /><br />
      Shell &amp; SQL commands pass pure-Rust AST checks (blocking arithmetic command substitution, globs, side-effect SQL functions, and nested locks). Offline Ed25519 Biscuit verifies in <code>~145 µs</code>; pure-Rust <code>wasmi</code> micro-plugins cold-start in <code>~71 µs</code>.
    </td>
    <td width="33%" valign="top">
      <b>Warm Code-Mode sandbox pool</b><br /><br />
      Instead of looping serial JSON tool calls through the prompt, the planner runs constrained async Python inside a pre-warmed <code>Pydantic Monty</code> pool (<code>~1.4 ms</code> median per call under concurrency cap).
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>True append-only bi-temporal memory</b><br /><br />
      Facts track both valid time and immutable system-time versions (rejecting stale out-of-order overwrites). <code>MemTX</code> screens writes with NFKC/recursive secret checks and supports provenance-scoped rollback without erasing prior history.
    </td>
    <td width="33%" valign="top">
      <b>Pluggable retrievers &amp; sleep worker</b><br /><br />
      Swappable <code>MemoryRetrieverPort</code> supports baseline hybrid, graph-cached <code>HippoRAG</code> PPR (<code>~6 ms</code> at N=800), and inverted-index <code>A-MEM</code>, paired with an offline <code>SleepConsolidationWorker</code>.
    </td>
    <td width="33%" valign="top">
      <b>HITL + TNR rollback contracts</b><br /><br />
      Write actions enforce server-side pre-snapshots, singleflight concurrency locks, request-fingerprint idempotency (409 on mismatch), NaN fail-closed SLO checks, and automatic rollback on regression or observation failure.
    </td>
  </tr>
</table>

---

## Current Maturity & Scope

To keep engineering evaluation transparent, `v1.1.0` separates what is verified in code and live database tests from what currently runs as deterministic offline simulation:

| Layer | Current `v1.1.0` Status | What Is Verified Today |
| :--- | :--- | :--- |
| **Security, Transport & Storage Core** | **Implemented & tested** | Rust `intermind-guard` (28 tests incl. audit bypass PoCs), `intermind-plugin-host` (`wasmi 0.45`, 8 tests), `intermind-agent` (QUIC/Yamux mTLS, 64 KB `zstd`, segmented WAL, 16 tests); Go signed-token auth, 12 control-plane modules, adjacency topology, outbox relay (19 `-race` packages + `go-arch-lint`); Live PG 17 `FORCE RLS` verified on `cp.*` (incl. `outbox_events_default` & `health_probes`) and `harness.*` (incl. `sleep_consolidation_runs`). |
| **Cognitive Harness & Frontend** | **Implemented (Offline VCR & Simulators)** | Python `CaMeL`, warm `AsyncMonty` pool, bi-temporal memory, `MemTX`, `HITL`-enforced `TNR` Saga, `HippoRAG`/`A-MEM`/`Sleep` worker (61 pytest); React 19 6-locale UI with route splitting (`208 kB` entry) and zero fake-success writes (30 Vitest). Control-plane `kubernetes`/`nginx`/`database`/`console` write endpoints currently run deterministic simulators marked `simulated: true`; no live LLM provider SDK is wired yet. |
| **Evaluation Suite** | **Deterministic VCR Regression** | `services/harness/evals/run_suite.py` (12/12 cases, HMAC-signed `HarnessCard`) is a deterministic VCR regression suite checking harness logic, citation hash integrity, and red-team rules—**not** a live-model open benchmark. |

---

## Interface

Screenshots captured from the **Intermind** web application (`2880×1800`, 2× Retina) running in offline VCR demo mode.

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
      <sub><b>Evals &amp; VCR Trajectory Diff</b> — Signed <code>HarnessCard</code> snapshot with side-by-side comparison of serial JSON tool-calling vs. Monty Code Mode.</sub>
    </td>
  </tr>
</table>

---

## Quick Start

### 1. Run the zero-key offline demo (3 minutes)

The `--profile demo` stack launches **only** `harness-demo` and `web-demo` bound strictly to `127.0.0.1` (no PostgreSQL, NATS, or LLM API keys needed):

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- Web Console: `http://127.0.0.1:5173`
- Cached HarnessCard JSON: `http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. Local backing stack & full verification

```bash
# Start PostgreSQL 17 (pgvector 1.0) + PgBouncer (low-privilege role) + NATS JetStream on 127.0.0.1
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# Run tests, contract lint, boundary checks, and deterministic VCR suite
just check
```

<details>
<summary>Run per-language verification in containers (no local Go / Rust / uv install needed)</summary>

```bash
# Naming gate & contracts (Protobuf, CloudEvents, MCP/TNR, AG-UI)
python3 scripts/check_naming.py
docker run --rm -v "$PWD/contracts:/workspace" -w /workspace bufbuild/buf lint

# Rust (intermind-guard + intermind-agent + intermind-plugin-host)
docker run --rm -v "$PWD:/workspace" -w /workspace rust:1.85-bookworm cargo test --workspace

# Go (control-plane race tests + go-arch-lint)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python (tach boundary check + pytest + deterministic VCR regression suite)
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

Intermind splits **infrastructure state & execution** from **cognitive investigation & memory**. Each side runs in its own service, talks over versioned contracts (`Protobuf`, `CloudEvents 1.0`, `MCP`, `AG-UI`), authenticates via signed bearer tokens, and connects to PostgreSQL 17 with separate `NOBYPASSRLS` database roles (`cp_role` ⊥ `harness_role`) so cross-schema and child-partition queries fail at the database engine level (`permission denied`).

<p align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Figure 1: Intermind System Architecture and Isolation Boundaries" width="100%" />
</p>

| Runtime | Scope | Why it fits |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | Memory safety and predictable latency on the security and edge path. `intermind-guard` compiles to **PyO3**, **gRPC (UDS/TCP)**, and **WASM**; `intermind-plugin-host` runs zero-FS/zero-net L1 Wasm micro-plugins in pure-Rust `wasmi`; `intermind-agent` handles QUIC / TCP-Yamux mTLS tunnels, 64 KB `zstd` dict compression, segmented WAL, and experimental `/proc/net/tcp` + ring-frame topology decoding. |
| **Go** (`services/control-plane`) | `iam` · `pki` · `asset` · `gateway` · `topology` · `telemetry` · `compliance` · `kubernetes` · `database` · `nginx` · `console` · `plugin` | Mature cloud-infra libraries (`quic-go`, `yamux`, `nats.go`, `pgx/v5`). Signed bearer-token middleware, compiler `internal/` visibility, `go-arch-lint`, adjacency-indexed topology queries, and transactional outbox relay. |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | Direct access to the agent, sandbox, and evaluation stack (`FastAPI`, `pydantic-monty`, `alembic`). Cross-module imports are restricted to `public.py` via `tach`. |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA Console | Route-split observability UI (`208 kB` entry) with `@xyflow/react`, Web Worker DAG layout, `@tanstack/react-virtual`, prototype-pollution-safe JSON Patch, and 6 native locales. |

### Zero-trust execution & rollback loop

<p align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="Figure 2: Zero-Trust Control-Flow Isolation and Transactional No-Regression Loop" width="100%" />
</p>

- **T=0ms prefetch (`PASTE`):** As soon as alerts correlate, deterministic collectors fetch 1-hop topology, recent 15-minute rollouts, and top-50 error signals in parallel.
- **Stable KV-cache prefix:** Prompt blocks stay in strict order (`[System] → [CodeMode Stubs] → [SOP Index] → [Dynamic Evidence]`), keeping volatile IDs and timestamps at the tail.
- **Warm sandbox + taint tracking:** Batched read-only scripts run inside a pre-warmed `AsyncMonty` pool (`~1.4 ms` median). External telemetry carries `tainted=true`, and write tool arguments derived from tainted data require an explicit, server-signed single-use HITL token.
- **Citation hash check & transactional rollback (`STRATUS TNR`):** Every edge in the causal graph is verified against authoritative evidence SHA-256 hashes and sources. Non-dry-run mutations enforce server-side pre-snapshots, singleflight concurrency locks, request-fingerprint idempotency (409 on conflict), and fail-closed SLO observation with automatic rollback on degradation or observation errors.

### 4+1 bi-temporal memory & write governance

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="Figure 3: 4+1 Bi-Temporal Cognitive Memory and OWASP ASI06 Write-Path Governance" width="100%" />
</p>

When `checkout-api` rolls from `rev41` to `rev42` at `04:41Z` (cutting `db.max_pool_size` from `250` to `100`), the projector closes `valid_to = 04:41Z` on the old fact, rejects stale out-of-order events (`new.valid_from < active.valid_from`), and appends a new active row (`valid_to = NULL`). Querying `AS OF 02:00Z` still returns `pool=250`, while live queries return `pool=100`.

On the write path, every memory candidate passes through the four-state `MemTX` gate (`allow / redact / quarantine / block`) with NFKC normalization, zero-width stripping, recursive nested secret scanning, and a SHA-256 `provenance_hash`. Temporal Rollback appends invalidation state without mutating prior system-time snapshots, preserving historical reconstructability.

---

## Benchmarks & Verification

All figures below are **measured on Docker Linux/amd64** against the actual `v1.1.0` code paths (not extrapolated specs):

| Metric | Measured `v1.1.0` | Scope / Notes | Verification Entry |
| :--- | :---: | :--- | :--- |
| **`wasmi` L1 Wasm cold start** | **`70.6 µs`** median (`p95 185 µs`) | Release compile + instantiate + call (`< 5 ms` gate) | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` warm sandbox pool** | **`1.43 ms`** median | Pre-warmed pool (cold subprocess init ~117 ms) | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` attenuated verify** | **`~145 µs`** median (`p95 225 µs`) | Release Ed25519 + Datalog verify (server clock) | `cargo test -p intermind-guard --release` |
| **Edge `zstd` 64 KB dict compression** | **`4.98×`** (`2.73 µs` compress) | 450 B telemetry frames (`≥ 2.0×` gate) | `cargo test -p intermind-agent` |
| **Segmented WAL (3k × 300 B, 256 KiB cap)** | **`6.28 ms`** release | O(1) segment eviction (down from 53.8 s rewrite) | `cargo test -p intermind-agent --release` |
| **Cached `/api/v1/evals/harness-card`** | **`2.42 ms`** median | Lazy cache + `ETag`/`304` (down from 1,905 ms) | `pytest tests/test_v11_audit_hardening.py` |
| **`AMem` / `HippoRAG` (N=800 facts)** | **`96 ms`** / **`6.0 ms`** | Inverted index (`12,728` cap) & cached PPR graph | `pytest tests/test_v11_audit_hardening.py` |
| **Go Topology 1-hop (10k nodes)** | **`< 10 ms`** | Per-workspace adjacency index (`-race` verified) | `go test -race ./modules/topology/...` |
| **Frontend entry bundle** | **`208 kB`** (`58 kB` gzip) | Route-level `React.lazy` + `manualChunks` | `cd apps/web && pnpm build` |
| **Deterministic VCR regression suite** | **`12 / 12`** (9 RCA + 3 red-team) | Synthetic VCR regression (`HarnessCard` HMAC-signed) | `uv run python -m evals.run_suite` |

<details>
<summary>Breakdown of automated CI checks (7 GitHub Actions jobs in <code>.github/workflows/ci.yml</code>)</summary>

| Check | Tool | Verified Result (`v1.1.0`) |
| :--- | :--- | :--- |
| **1. Naming & Contracts** | `scripts/check_naming.py` + `buf lint` | 359 text files scanned, 0 violations; Protobuf contracts valid |
| **2. Rust Workspace** | `cargo test --workspace` (Rust 1.85) | **52 passed** (`guard` 22, `guard-server` 6, `plugin-host` 8, `agent` 16) |
| **3. Go Control Plane** | `go test -race ./...` + `go-arch-lint` | **19 test packages passed** (`-race`); `OK - No warnings found` |
| **4. Python Harness & Evals** | `tach check` + `pytest` + `evals.run_suite` | All modules validated; **61 passed**; 12/12 deterministic VCR regression |
| **5. Chaos Lab** | `pytest deploy/chaos-lab` | **19 passed** (5 scenarios × recover + regression auto-rollback) |
| **6. Web Console & 6 Locales** | `typecheck` + `vitest` + `depcruise` + `build` | **30 passed**; 87 modules 0 violations; `208 kB` entry chunk |
| **7. Compose & PG 17 RLS** | `docker compose config` + Live PG 17 proof | `demo` / `dev` profiles valid; `FORCE RLS` verified on `cp.*` (incl. default partition) & `harness.*` |

</details>

---

## Repository & Roadmap

<details>
<summary>Repository layout</summary>

```text
intermind/
├── .github/workflows/ci.yml    # 7-job CI pipeline across Rust, Go, Python, Chaos Lab, Web, and Compose
├── contracts/                  # Protobuf (buf), CloudEvents 1.0, MCP/TNR, AG-UI, WIT, guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust (Apache-2.0): hardened dual AST, HMAC redaction, Biscuit (PyO3 / gRPC / WASM)
│   ├── intermind-plugin-host/  # Rust (Apache-2.0): pure-Rust wasmi L1 micro-plugin sandbox (fuel/memory/SHA-256)
│   └── intermind-agent/        # Rust (Apache-2.0): QUIC/Yamux mTLS, 64KB zstd dict, segmented WAL, procfs/ring decoder
├── services/
│   ├── control-plane/          # Go (PG cp.*): 12 modules, signed bearer auth, adjacency topology, outbox relay
│   └── harness/                # Python (PG harness.*): CaMeL, warm Monty pool, bi-temporal memory, HippoRAG/A-MEM, TNR, evals
├── plugins/
│   └── l2-finops-billing-mcp/  # Reference external L2 MCP plugin (hardened dev HTTP stub + manifest)
├── apps/web/                   # React 19 + PWA + 6 locales + route-split console (208 kB entry)
├── deploy/
│   ├── compose/                # Hardened multi-stage Dockerfiles, 127.0.0.1 Compose (`demo` vs `dev`), Nginx
│   └── chaos-lab/              # 5 deterministic fault scenarios + TNR dual-path verifier + VCR exporter
├── docs/
│   ├── brand/                  # Official SVG marks and bilingual (EN / ZH) technical figures
│   └── images/                 # Live 2x Retina screenshots (EN / ZH)
└── scripts/check_naming.py     # Full-repo naming consistency CI gate
```

</details>

- **`v1.0.0`:** Initial core architecture across Rust, Go, Python, and React with bi-temporal memory, TNR contracts, and offline VCR demo.
- **`v1.1.0` (Current):** Added Go `kubernetes`, `database`, `nginx`, `console`, and `plugin` modules, pure-Rust `wasmi` L1 plugin host, L2 FinOps reference plugin, pluggable `HippoRAG` / `A-MEM` retrievers, `SleepConsolidationWorker`, cross-3-domain VCR scenarios, 7-job GitHub Actions CI, and comprehensive security & performance hardening from the full 8-track audit.
- **`v1.2` (Next):** Wire a real end-to-end live read-only pipeline (PG 17 + NATS JetStream + real LLM provider adapter + real AG-UI SSE consumption), replace control-plane simulators with real K8s/Nginx/DB drivers, and run independent held-out live-model evaluations.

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
@software{intermind_v1_1_2026,
  title   = {Intermind: Verifiable Causal Investigation and Zero-Trust Infrastructure Operations},
  author  = {DRAG0NM},
  version = {1.1.0},
  year    = {2026},
  url     = {https://github.com/DRAG0NM/Intermind},
  license = {MIT}
}
```

This repository is released under the [MIT License](./LICENSE). The Rust crates under `crates/intermind-guard`, `crates/intermind-agent`, and `crates/intermind-plugin-host` are distributed under the [Apache-2.0 License](./LICENSE-APACHE) per their `Cargo.toml` manifests.

<p align="center"><sub>Intermind · v1.1.0</sub></p>
