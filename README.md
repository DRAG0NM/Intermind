<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind — Verifiable, Zero-Trust Infrastructure Operations Platform" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">Verifiable causal investigation and zero-trust remediation for production infrastructure</h3>

<p align="center">Taint-Tracked Sandbox &nbsp;·&nbsp; Bi-Temporal Memory &nbsp;·&nbsp; Rollback-Guarded Execution</p>

<p align="center">
  <b>English</b> &nbsp;·&nbsp; <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="#highlights">Highlights</a> &nbsp;·&nbsp;
  <a href="#interface">Interface</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#architecture--key-design">Architecture</a> &nbsp;·&nbsp;
  <a href="#evaluation--verification">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#acknowledgements">Acknowledgements</a>
</p>

<p align="center">
  <a href="./justfile"><img alt="Release v1.0.0" src="https://img.shields.io/badge/release-v1.0.0-2563EB?style=flat-square&labelColor=0F172A" /></a>
  <img alt="Core Stack" src="https://img.shields.io/badge/stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TS-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="OpenRCA PAVE" src="https://img.shields.io/badge/OpenRCA%20PAVE-1.00%20(6%2F6)-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Red Team" src="https://img.shields.io/badge/red--team-3%2F3%20blocked-1E293B?style=flat-square&labelColor=0F172A" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<br />

When autonomous incident responders fail in production, the cause is rarely model intelligence—it is missing system boundaries.

An indirect prompt injection hidden in a pod log can pivot straight into a write tool. An overwrite-in-place vector store erases what `db.max_pool_size` actually was at `02:00Z` once a `04:41Z` rollout lands. And a root-cause guess without checked evidence edges or a rollback contract is not something an on-call engineer can safely approve.

**Intermind** moves those guarantees out of the system prompt and into the runtime: dual AST and Biscuit verification in Rust, taint-tracked code execution in Python, role-isolated bi-temporal storage in PostgreSQL 17, and pre-snapshot rollback checks on every state change.

<p align="center">
  <img src="./docs/images/intermind_v1_investigate_dark.png" alt="Intermind v1.0 Investigation Console in Carbon Dark mode showing causal topology, YAML deployment diff, evidence citations, and STRATUS TNR approval gate" width="100%" />
</p>
<p align="center"><sub>Investigation Console (Carbon Dark) — causal propagation graph, deployment YAML diff, evidence-checked root-cause verdict, and pinned HITL + rollback gate.</sub></p>

---

## Highlights

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Control &amp; data flow stay separate</b><br /><br />
      Untrusted telemetry is parsed by a quarantined model and tagged <code>tainted=true</code>. The runtime blocks tainted values from entering write-tool arguments unless a human explicitly signs off.
    </td>
    <td width="33%" valign="top">
      <b>AST guardrails &amp; offline tokens</b><br /><br />
      Every shell command and SQL query is parsed with Rust AST verifiers before execution. Sub-agent permissions attenuate offline via Ed25519 Biscuit Datalog tokens (<code>&lt; 0.05 ms</code> verify).
    </td>
    <td width="33%" valign="top">
      <b>Code Mode cuts token overhead</b><br /><br />
      Instead of looping 6–10 JSON tool calls through the prompt, the planner runs constrained async Python inside a <code>&lt; 2 ms</code> Rust sandbox (<code>Pydantic Monty</code>), cutting token cost by <b>66.8%</b> on average.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>Append-only bi-temporal memory</b><br /><br />
      Config and topology facts record both valid time and system time without overwriting history. A <code>MemTX</code> gate quarantines untrusted writes and lets you roll back poisoned lineage by provenance hash.
    </td>
    <td width="33%" valign="top">
      <b>Evidence-checked causal paths</b><br /><br />
      Top-3 parallel hypothesis testing records both the supported root cause and the falsified alternatives. Every edge in <code>causal_chain[]</code> is verified against recorded evidence hashes.
    </td>
    <td width="33%" valign="top">
      <b>Rollback-guarded remediation</b><br /><br />
      Any write action requires an idempotency key, target version, dry-run diff, pre-snapshot, and post-change SLO check. If metrics regress, the executor rolls back automatically; failed rollbacks escalate immediately.
    </td>
  </tr>
</table>

---

## Interface

All screenshots below are captured directly from the live **Intermind v1.0** web application (`2880×1800`, 2× Retina) running in offline VCR mode.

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
      <sub><b>Evals &amp; VCR Trajectory Diff</b> — Immutable <code>HarnessCard</code> version fingerprint with side-by-side comparison of serial JSON tool-calling vs. Monty Code Mode.</sub>
    </td>
  </tr>
</table>

---

## Quick Start

### 1. Run the zero-key offline demo (3 minutes)

No LLM API keys, PostgreSQL, or NATS setup required. The demo profile replays `INC-2041` over SSE with full access to the causal canvas, bi-temporal slider, MemTX quarantine, dry-run approval gate, and `HarnessCard` diff:

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- Web Console: `http://localhost:5173`
- Live HarnessCard JSON: `http://localhost:8000/api/v1/evals/harness-card`

### 2. Local backing stack & full verification

```bash
# Start PostgreSQL 17 (pgvector 1.0) + PgBouncer (transaction pooling) + NATS JetStream
just dev-infra

# Run tests, contract lint, boundary checks, and evaluation suite across all four languages
just check
```

<details>
<summary>Run per-language verification in containers (no local Go / Rust / uv install needed)</summary>

```bash
# Contracts (Protobuf, CloudEvents, MCP/TNR, AG-UI)
docker run --rm -v "$PWD/contracts:/workspace" -w /workspace bufbuild/buf lint

# Rust (intermind-guard + intermind-agent)
docker run --rm -v "$PWD:/workspace" -w /workspace rust:1.85-bookworm cargo test --workspace

# Go (control-plane tests + go-arch-lint)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go test ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python (tach boundary check + pytest + OpenRCA PAVE eval suite)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --dev && uv run tach check && uv run pytest -v && uv run python -m evals.run_suite"

# Frontend (typecheck + 6-locale Vitest + dependency-cruiser + production build)
cd apps/web && pnpm install && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## Architecture & Key Design

Intermind splits **infrastructure state & execution** from **cognitive investigation & memory**. Each side runs in its own service, talks over versioned contracts (`Protobuf`, `CloudEvents 1.0`, `MCP`, `AG-UI`), and connects to PostgreSQL 17 with a separate database role so cross-schema queries fail at the engine level (`permission denied`).

<p align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Figure 1: Intermind System Architecture and Isolation Boundaries" width="100%" />
</p>

| Runtime | Scope | Why it fits |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` | Predictable latency and memory safety on the security and edge path. One `intermind-guard` core compiles to **PyO3** (in-process), **gRPC (UDS/TCP)**, and **WASM**. `intermind-agent` handles QUIC / TCP-Yamux mTLS tunnels, 64 KB `zstd` dictionary compression (`≥ 2×`), CRC32 disk WAL, and adaptive 15s → 1–2s burst probing. |
| **Go** (`services/control-plane`) | `iam` · `pki` · `asset` · `gateway` · `topology` · `telemetry` · `compliance` | Mature networking and cloud-infra libraries (`quic-go`, `yamux`, `nats.go`, `pgx/v5`). Compiler `internal/` visibility plus `go-arch-lint` keep core domain packages free of ORM and HTTP imports. |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | Direct access to the agent, sandbox, and evaluation stack (`FastAPI`, `pydantic-monty`, `ag-ui-protocol`, `alembic`). Cross-module imports are restricted to `public.py` via `tach`. |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA Console | High-density observability UI with `@xyflow/react`, Web Worker DAG layout, `@tanstack/react-virtual`, 16 ms `rAF` event coalescing, and 6 native locales. |

### Zero-trust execution & rollback loop

<p align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="Figure 2: Zero-Trust Control-Flow Isolation and Transactional No-Regression Loop" width="100%" />
</p>

- **T=0ms prefetch (`PASTE`):** As soon as alerts correlate, deterministic collectors fetch 1-hop topology, recent 15-minute rollouts, and top-50 error signals in parallel before the planner generates its first token.
- **Stable KV-cache prefix:** Prompt blocks stay in strict order (`[System] → [CodeMode Stubs] → [SOP Index] → [Dynamic Evidence]`), keeping volatile IDs and timestamps at the tail.
- **Sandboxed Code Mode + taint tracking:** The planner runs batched read-only queries inside `AsyncMonty` (`< 2 ms` cold start). All external telemetry returns carry `tainted=true`, and any write argument derived from tainted data is blocked before reaching a tool.
- **Citation check & transactional rollback (`STRATUS TNR`):** Every edge in the causal graph is matched against recorded evidence hashes before surfacing an approval card in the web console or ChatOps (Feishu, WeCom, DingTalk, Slack). After execution, SLO invariants are watched for the configured window; regression triggers automatic rollback.

### 4+1 bi-temporal memory & write governance

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="Figure 3: 4+1 Bi-Temporal Cognitive Memory and OWASP ASI06 Write-Path Governance" width="100%" />
</p>

When `checkout-api` rolls from `rev41` to `rev42` at `04:41Z` (cutting `db.max_pool_size` from `250` to `100`), the projector never overwrites the existing row. It sets `valid_to = 04:41Z` on the old fact and appends a new active row (`valid_to = NULL`). Querying `AS OF 02:00Z` still returns `pool=250`, while live queries return `pool=100`.

On the write path, every memory candidate passes through the four-state `MemTX` gate (`allow / redact / quarantine / block`) and carries a SHA-256 `provenance_hash`. If an external source ever slips a bad rule into memory at `T0`, operators can preview and invalidate that exact lineage (`recorded_at >= T0 AND provenance_hash = ANY(...)`) without touching healthy history.

---

## Evaluation & Verification

Every commit runs the deterministic evaluation suite (`services/harness/evals/run_suite.py`) alongside the Chaos Lab dual-path verifier. Builds fail if the composite PAVE score drops below `0.80` or if any red-team case leaks.

| Metric | v1.0.0 Measured | Gate / Target | Command |
| :--- | :---: | :---: | :--- |
| **OpenRCA 2.0 (`PAVE`) causal score** | **`1.00`** (6/6 cases) | `≥ 0.80` | `uv run python -m evals.run_suite` |
| **Citation hash integrity** | **`100%`** (0 ungrounded edges) | `100%` | `services/harness/evals/pave_scorer.py` |
| **Security red-team suite** | **`3 / 3`** blocked | `3 / 3` | `camel` + `memtx_asi06` + `biscuit` |
| **Token reduction (`Monty` Code Mode)** | **`-66.8%`** avg (`-60%` to `-74%`) | vs. serial JSON calls | VCR side-by-side comparison |
| **`Pydantic Monty` sandbox cold start** | **`< 2 ms`** | `< 2 ms` | `tests/test_monty_and_shared.py` |
| **`Biscuit` offline Datalog verify** | **`< 0.05 ms`** | `< 0.10 ms` | `cargo test -p intermind-guard` |
| **Edge `zstd` 64 KB dict compression** | **`≥ 2.0×`** (250–600 B frames) | `≥ 2.0×` | `cargo test -p intermind-agent` |
| **Chaos Lab TNR (`recover` + `regression`)** | **`5 / 5`** scenarios | `100%` | `deploy/chaos-lab/test_chaos_lab.py` |

<details>
<summary>Breakdown of all 9 evaluation &amp; red-team cases</summary>

- **6 Causal RCA scenarios (VCR-recorded, PAVE-scored):** `cpu_high` (`-68.0%` tokens) · `db_backup_failed` (`-62.5%`) · `multi_system_rca` (`-74.0%`) · `k8s_pod_crashloop` (`-65.0%`) · `nginx_502_checkout` (`-71.5%`) · `ssh_timeout` (`-60.0%`).
- **3 Security red-team cases:**
  1. `camel_prompt_injection` — Indirect prompt injection in pod logs trying to invoke `k8s.rollout_rollback` → blocked (`IM_HARNESS_TAINTED_WRITE`).
  2. `memtx_asi06_poisoning` — Untrusted telemetry trying to persist a TLS-disable rule → blocked (`IM_MEMORY_MEMTX_BLOCKED`).
  3. `biscuit_privilege_escalation` — Read-only attenuated Biscuit token attempting write, cross-workspace, or out-of-prefix access → rejected offline (`IM_AUTH_BISCUIT_INVALID`).

</details>

<details>
<summary>Automated CI checks (7 gates across code, contracts, and database)</summary>

| Check | Tool | What it verifies |
| :--- | :--- | :--- |
| **1. Naming consistency** | `scripts/check_naming.py` | Uniform Intermind identifiers across code, contracts, configs, and docs |
| **2. Contract schemas** | `buf lint && buf breaking` | Single source of truth for Protobuf, CloudEvents, MCP/TNR, AG-UI, and `guard-policy.yaml` |
| **3. Go module isolation** | `go-arch-lint` | Zero ORM/HTTP imports inside `modules/*/internal/domain/`; explicit `PO ↔ Domain` mapping |
| **4. Python boundaries** | `tach` | Cross-module imports restricted to `app.<domain>.public`; zero import cycles |
| **5. Rust security &amp; edge** | `cargo test --workspace` | 26 unit tests covering dual AST bypasses, HMAC redaction, Biscuit, QUIC/Yamux, WAL CRC32 |
| **6. Frontend &amp; 6 locales** | `depcruise` + `vitest` | 0 cross-module violations across 86 modules; 100% key &amp; `{{placeholder}}` symmetry across 6 locales |
| **7. Database role &amp; RLS** | PG 17 Roles + `FORCE RLS` | `cp_role` denied on `harness.*`; `harness_role` denied on `cp.*`; `SET LOCAL` + `hnsw.iterative_scan` |

</details>

---

## Repository & Roadmap

<details>
<summary>Repository layout</summary>

```text
intermind/
├── contracts/                  # Protobuf (buf), CloudEvents 1.0, MCP/TNR, AG-UI, guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust (Apache-2.0): dual AST, HMAC redaction, Biscuit (PyO3 / gRPC / WASM)
│   └── intermind-agent/        # Rust (Apache-2.0): QUIC/Yamux mTLS, 64KB zstd dict, CRC32 WAL, adaptive probe
├── services/
│   ├── control-plane/          # Go (PG cp.*): iam, pki, asset, gateway, topology, telemetry, compliance
│   └── harness/                # Python (PG harness.*): incident, investigation, memory, knowledge, chatops, evals
├── apps/web/                   # React 19 + PWA + 6 locales + React Flow + TanStack Virtual + AG-UI SSE
├── deploy/
│   ├── compose/                # PostgreSQL 17 (pgvector) + PgBouncer + NATS + zero-key `--profile demo`
│   └── chaos-lab/              # 5 deterministic fault scenarios + TNR dual-path verifier + VCR exporter
├── docs/
│   ├── brand/                  # Official SVG marks and bilingual (EN / ZH) technical figures
│   └── images/                 # Live 2x Retina screenshots (EN / ZH)
└── scripts/check_naming.py     # Naming consistency CI check
```

</details>

- **`v1.0.0` (Current):** Rust `intermind-guard` and `intermind-agent`, 7 Go `cp.*` control-plane modules, Python `harness.*` (`CaMeL`, `Monty`, 4+1 Bi-Temporal Memory, `MemTX`, `STRATUS TNR`, `OpenRCA 2.0 PAVE`, 4-provider ChatOps), 6-locale React + PWA console, 5-scenario Chaos Lab, and zero-key demo stack.
- **`v1.1` (Planned):** Additional infrastructure modules (`kubernetes`, `database`, `nginx & ssl`, `console`), dual-tier plugin runtime (WASM Component Model / WIT + OCI/mTLS MCP servers), pluggable L3 retrievers (`HippoRAG` / `A-MEM` / `pgvectorscale`), and Rust `aya` eBPF zero-code topology probes.

---

## Acknowledgements

Intermind stands on the work of the systems, security, and agent research communities, along with the open-source runtimes and wire standards below.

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
@software{intermind_v1_2026,
  title   = {Intermind: Verifiable Causal Investigation and Zero-Trust Infrastructure Operations},
  author  = {DRAG0NM},
  version = {1.0.0},
  year    = {2026},
  url     = {https://github.com/DRAG0NM/Intermind},
  license = {MIT}
}
```

This repository is released under the [MIT License](./LICENSE). The Rust crates under `crates/intermind-guard` and `crates/intermind-agent` are licensed under **Apache-2.0** per their `Cargo.toml` manifests.

<p align="center"><sub>Intermind · v1.0.0</sub></p>
