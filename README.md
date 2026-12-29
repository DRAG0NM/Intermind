<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind v2.0 — Full-Stack Zero-Trust AIOps Platform" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">Full-stack zero-trust AIOps platform for production infrastructure</h3>

<p align="center">Hosts · Kubernetes · Databases · Nginx/TLS · mTLS Gateways · Guarded Consoles &nbsp;|&nbsp; Causal RCA · Bi-Temporal Memory · Auto-Rollback</p>

<p align="center">
  <b>English</b> &nbsp;·&nbsp;
  <a href="./README.zh-CN.md">简体中文</a> &nbsp;·&nbsp;
  <a href="./README.zh-TW.md">繁體中文</a> &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a> &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a> &nbsp;·&nbsp;
  <a href="./README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#platform-capabilities">Capabilities</a> &nbsp;·&nbsp;
  <a href="#console-walkthrough">Console</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#benchmarks--verification">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#acknowledgements">Acknowledgements</a>
</p>

<p align="center">
  <a href="./CHANGELOG.md"><img alt="Release v2.0.0" src="https://img.shields.io/badge/release-v2.0.0-2563EB?style=flat-square&labelColor=0F172A" /></a>
  <img alt="Core Stack" src="https://img.shields.io/badge/stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TS-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-1182%20tests%20%2F%2073%20Go%20pkgs-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Security Red-Team" src="https://img.shields.io/badge/red--team-100%2F100%20blocked-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="SBOM" src="https://img.shields.io/badge/SBOM-773%2F773%20SPDX-1E293B?style=flat-square&labelColor=0F172A" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<br />

<p align="center">
  <img src="./docs/images/intermind_v2_demo.gif" alt="Intermind v2.0 live console walkthrough across causal investigation, YAML diff & TNR approval gate, hypothesis board, bi-temporal timeline, MemTX quarantine, and HarnessCard VCR diff" width="100%" />
</p>
<p align="center"><sub>Intermind v2.0 live walkthrough — causal investigation, deployment YAML diff &amp; TNR rollback gate, Top-3 hypothesis falsification, bi-temporal time-travel, MemTX quarantine, and signed HarnessCard diff.</sub></p>

**Intermind** is a **full-stack AIOps platform** built to operate real production infrastructure—uniting edge agents, QUIC/Yamux mTLS tunnels, multi-platform infrastructure operations (Hosts, Kubernetes, PostgreSQL/MySQL/Redis, Nginx/TLS, guarded SSH/SQL diagnostic consoles, and 4-provider ChatOps) with hash-verified causal root-cause analysis and rollback-guarded remediation.

When AI operations agents fail in production, the root cause is rarely model quality—it is missing runtime boundaries. A prompt injection hidden inside pod logs can pivot straight into a write tool; an overwrite-in-place vector store erases what `db.max_pool_size` actually was at `02:00Z` once a `04:41Z` rollout lands; and an unverified root-cause guess without checked evidence hashes or an automatic rollback contract is not something an on-call engineer can safely approve. Intermind enforces those guarantees in code and database roles—Rust AST/Biscuit/Wasm guards, Go mTLS & RBAC control plane, PostgreSQL 17 `FORCE RLS`, and snapshot-backed transactional rollback—while working with **any OpenAI-compatible LLM** (OpenAI, DeepSeek, Qwen, Kimi, vLLM, or local Ollama) plus zero-key offline VCR replay.

---

## Quick Start

### 1. Three-minute zero-key local demo

Launch `harness-demo` and `web-demo` on `127.0.0.1` with zero external infrastructure or API keys:

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- **Web Console**: `http://127.0.0.1:5173` (6 native locales, Light & Carbon Dark themes, live AG-UI SSE + offline VCR replay)
- **Signed HarnessCard JSON**: `http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. Production data backbone & any OpenAI-compatible model

Bring up PostgreSQL 17 (`pgvector`), PgBouncer, and NATS JetStream on `127.0.0.1`, then attach any OpenAI-compatible endpoint:

```bash
# Start PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream on 127.0.0.1
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# Optional live model config (falls back to deterministic zero-key planner if omitted)
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

> For production `--profile full` deployment with fail-closed high-entropy secrets, copy [`deploy/compose/.env.example`](./deploy/compose/.env.example), validate with `python3 scripts/validate_env.py`, and launch with `-f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.full.yml --profile full up --build`.

<details>
<summary>Reproduce full four-language verification, open-source datasets &amp; 100-case red-team suite</summary>

```bash
# Governance, naming, hygiene, Dockerfiles, datasets (16/16 SHA-256) & CycloneDX SBOM
python3 scripts/check_naming.py
python3 scripts/check_public_hygiene.py
python3 scripts/check_dockerfiles.py
python3 scripts/fetch_datasets.py --verify
python3 scripts/generate_sbom.py --check

# Rust workspace (203 tests: guard + agent + plugin-host, zero warnings)
docker run --rm -v "$PWD:/workspace" -w /workspace -e RUSTFLAGS="-D warnings" rust:1.85-bookworm \
  cargo test --workspace --locked

# Go control plane (73 -race packages + go vet + go-arch-lint)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go vet ./... && go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python harness, all 5 open-source benchmarks & 100-case OWASP red-team
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -q && uv run python -m evals.dataset_benchmark && uv run python -m evals.redteam_benchmark && uv run python -m evals.chaos_benchmark"

# Chaos Lab (8 deterministic scenarios x recover + auto-rollback)
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# Frontend console (audit + typecheck + 171 Vitest + dependency-cruiser + production build)
cd apps/web && pnpm install --frozen-lockfile && pnpm audit --audit-level=high && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## Platform Capabilities

### 1. Multi-Platform Infrastructure Control Plane

<p align="center">
  <img src="./docs/brand/intermind-ops-matrix.svg" alt="Intermind v2.0 Multi-Platform Production Operations Control Plane" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>Edge Agents, mTLS Tunnels &amp; Host Fleet</b><br /><br />
      Rust edge agents stream Linux <code>/proc</code> metrics and zero-code socket topology over QUIC and TCP TLS 1.3 Yamux mTLS with 64 KB <code>zstd</code>+XXH64 dictionary compression and crash-safe segmented WAL replay. SPIFFE SVID revocations persist in PostgreSQL 17 and enforce live at mTLS handshake.
    </td>
    <td width="50%" valign="top">
      <b>Kubernetes, Databases &amp; Atomic Nginx/TLS</b><br /><br />
      Per-workspace scoped Kubernetes credentials (rotating <code>KUBE_WORKSPACE_TOKEN_DIR</code>, fail-closed in production), template-only read-only PostgreSQL/MySQL/Redis diagnostics, and <code>AtomicFileNginxReloader</code> (<code>nginx -t</code> pre-validation, atomic swap, byte-for-byte restore on reload failure).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <b>Guarded SSH/SQL Consoles &amp; Tamper-Evident Audit</b><br /><br />
      Diagnostic consoles pass pure-Rust Shell &amp; SQL AST inspection before execution, record HMAC-chained command transcripts, and append per-workspace SHA-256 hash-chained compliance audit logs verifiable live via <code>GET /api/v1/compliance/audit/verify</code>.
    </td>
    <td width="50%" valign="top">
      <b>Multi-Region Failover &amp; 4-Provider ChatOps</b><br /><br />
      Monotonic epoch-fenced active-active lease election with transactional outbox delivery, paired with HMAC-verified interactive approval cards and replay-protected callbacks across <b>Feishu, WeCom, DingTalk, and Slack</b>.
    </td>
  </tr>
</table>

### 2. Zero-Trust Execution & Transactional Auto-Rollback (`TNR`)

<p align="center">
  <img src="./docs/brand/intermind-tnr-live.svg" alt="Intermind v2.0 Transactional No-Regression (TNR) Remediation Flow" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Control &amp; Data Flow Isolation</b><br /><br />
      Untrusted telemetry is tagged <code>tainted=true</code> by provenance and executes inside a pre-warmed <code>AsyncMonty</code> sandbox pool (<code>0.56 ms</code> median). Tainted values cannot enter write arguments without a verified server-issued single-use HITL token.
    </td>
    <td width="33%" valign="top">
      <b>Rust AST, Biscuit &amp; Wasm L1 Gate</b><br /><br />
      Pure-Rust <code>brush-parser</code> &amp; <code>sqlparser</code> block shell wrappers, ANSI-C escapes, MySQL executable comments, side-effect SQL functions, and deep-nesting DoS; Ed25519 Biscuit verifies offline in <code>~95 µs</code>; signed <code>wasmi</code> L1 plugins cold-start in <code>61.1 µs</code>.
    </td>
    <td width="34%" valign="top">
      <b>Hash-Verified RCA &amp; Auto-Rollback</b><br /><br />
      Every causal edge is checked against authoritative SHA-256 evidence hashes before surfacing remediation. Live mutations enforce server pre-snapshots, singleflight locks, request-fingerprint idempotency, and fail-closed SLO checks with automatic rollback on regression or <code>NaN</code>.
    </td>
  </tr>
</table>

<details>
<summary>View detailed 5-stage zero-trust enforcement schematic</summary>
<br />
<p align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="Zero-Trust Control-Flow Isolation and Transactional No-Regression Loop" width="100%" />
</p>
</details>

### 3. 4+1 Bi-Temporal Memory & Write Governance

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="4+1 Bi-Temporal Cognitive Memory and OWASP ASI06 Write-Path Governance" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>Bi-Temporal <code>AS OF</code> Time-Travel</b><br /><br />
      When <code>checkout-api</code> rolls from <code>rev41</code> to <code>rev42</code> at <code>04:41Z</code> (cutting <code>db.max_pool_size</code> from <code>250</code> to <code>100</code>), the projector closes <code>valid_to = 04:41Z</code> on the prior fact, rejects stale out-of-order overwrites, and appends a new active row (<code>valid_to = NULL</code>). Querying <code>AS OF 02:00Z</code> still returns <code>pool=250</code>, while live queries return <code>pool=100</code>.
    </td>
    <td width="50%" valign="top">
      <b>4-State <code>MemTX</code> Gate &amp; Provenance Rollback</b><br /><br />
      Every candidate write passes through the four-state <code>MemTX</code> gate (<code>allow / redact / quarantine / block</code>) with NFKC normalization, homoglyph/percent/base64/HTML-comment inspection, recursive secret redaction, and SHA-256 <code>provenance_hash</code> binding. Provenance-scoped Temporal Rollback quarantines poisoned records without erasing historical snapshots, paired with pluggable retrievers (<code>Hybrid</code>, <code>HippoRAG</code>, <code>A-MEM</code>) and offline <code>SleepConsolidationWorker</code>.
    </td>
  </tr>
</table>

---

## Console Walkthrough

Live **Intermind v2.0** React 19 console (`2880×1800`, 2× Retina) supporting real-time AG-UI SSE streaming over `Last-Event-ID`, in-memory Bearer session auth, and instant offline VCR replay across **6 native locales** (`en`, `zh-CN`, `zh-TW`, `ja`, `fr`, `ru`).

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light.png" alt="Investigation Console in Light mode with causal canvas and virtualized evidence table" width="100%" /><br />
      <sub><b>Investigation Console (Light)</b> — High-density workspace with sparkline KPIs, causal path canvas, virtualized evidence table, and dual-provenance verdict.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark.png" alt="Investigation Console in Carbon Dark mode with YAML workflow diff" width="100%" /><br />
      <sub><b>Carbon Dark &amp; YAML Diff</b> — Low-glare dark workspace switched to deployment YAML diff and pinned two-step HITL + TNR rollback approval gate.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board.png" alt="Hypothesis Board with Top-3 parallel falsification and expanded navigation rail" width="100%" /><br />
      <sub><b>Hypothesis Board</b> — Top-3 parallel falsification contrasting confirmed root cause (H1, 94%) against refuted alternatives (H2 Redis, H3 TLS).</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal.png" alt="Bi-Temporal Memory Timeline Explorer comparing closed historical truth against active truth" width="100%" /><br />
      <sub><b>Bi-Temporal Explorer</b> — Valid-time slider comparing historical state (<code>02:00Z · pool=250</code>) against active state (<code>Now · pool=100</code>) with lineage summary.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine.png" alt="MemTX Quarantine Queue and OWASP ASI06 Temporal Rollback preview" width="100%" /><br />
      <sub><b>MemTX Quarantine &amp; Rollback</b> — Write-path governance separating quarantined skills from blocked injections with provenance-scoped purge preview.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard.png" alt="Evals & HarnessCard with Side-by-Side VCR trajectory diff" width="100%" /><br />
      <sub><b>Evals &amp; VCR Trajectory Diff</b> — HMAC-signed <code>HarnessCard</code> snapshot comparing serial tool-calling against Monty Code Mode step-by-step.</sub>
    </td>
  </tr>
</table>

---

## Architecture

Intermind separates **infrastructure state & execution (`cp.*`)** from **cognitive investigation & memory (`harness.*`)**. Services communicate strictly over versioned contracts (`Protobuf`, `CloudEvents 1.0` with RFC 8785 UTF-16 JCS HMAC signing, `MCP`, `AG-UI`), authenticate via signed bearer tokens, and connect to PostgreSQL 17 using isolated `NOBYPASSRLS` roles (`cp_role` ⊥ `harness_role`) so cross-schema or cross-tenant access fails at the database engine.

<p align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Intermind System Architecture and Isolation Boundaries" width="100%" />
</p>

| Runtime | Scope | Production Responsibility |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | Sub-millisecond security & edge path: dual Shell/SQL AST, redaction, Ed25519 Biscuit (PyO3 / gRPC / HTTP / WASM), pure-Rust `wasmi` L1 plugin sandbox, QUIC/Yamux mTLS edge agent with 64 KB `zstd`+XXH64 compression and segmented WAL. |
| **Go** (`services/control-plane`) | 13 modules (`iam`, `pki`, `asset`, `gateway`, `topology`, `telemetry`, `compliance`, `kubernetes`, `database`, `nginx`, `console`, `plugin`, `health`) | Cloud-infra control plane: signed bearer RBAC, live K8s REST & atomic Nginx reloaders, mTLS QUIC/Yamux gateway with live SVID revocation, adjacency-indexed federated topology, hash-chained compliance audits, and partitioned `FOR UPDATE SKIP LOCKED` outbox relay. |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | Cognitive investigation runtime: 3-layer fingerprinting, `PASTE` prefetch, warm `AsyncMonty` pool, taint-tracked orchestration with any OpenAI-compatible LLM, bi-temporal memory (`Hybrid`/`HippoRAG`/`A-MEM`), `MemTX`, `TNR` saga, and automated eval suites locked by `tach`. |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA Console | Route-split observability console (`144 kB` / `41.6 kB` gz entry, on-demand 6-locale chunks, `0` `pnpm audit` advisories) with React Flow DAG worker layout, TanStack Virtual evidence table, live AG-UI SSE, two-step TNR approval & admin reconciliation UI, and `ErrorBoundary`. |

<details>
<summary>Repository layout</summary>

```text
intermind/
├── .github/workflows/ci.yml       # 9-job CI pipeline (Rust, Go, Python, Chaos Lab, Web, Compose/SBOM, Live PG 17/NATS & Live TNR E2E)
├── contracts/                     # Protobuf (buf), CloudEvents 1.0 + RFC 8785 UTF-16 golden vectors, MCP/TNR, AG-UI, WIT, guard-policy.yaml
├── crates/
│   ├── intermind-guard/           # Rust: dual AST, HMAC redaction, Biscuit (PyO3 / gRPC / HTTP / WASM)
│   ├── intermind-plugin-host/     # Rust: pure-Rust wasmi L1 micro-plugin sandbox (fuel/memory/stack/HMAC)
│   └── intermind-agent/           # Rust: QUIC & TCP TLS 1.3 Yamux mTLS, 64KB zstd+XXH64 dict, segmented WAL, socket discovery
├── services/
│   ├── control-plane/             # Go (PG cp.*, 13 migrations): 13 domain modules, RBAC, outbox relay, QUIC/Yamux mTLS gateway
│   └── harness/                   # Python (PG harness.*, 6 Alembic migrations): CaMeL, Monty pool, LLM client, bi-temporal memory, TNR, evals
├── plugins/
│   └── l2-finops-billing-mcp/     # External L2 MCP reference plugin (FinOps billing connector)
├── apps/web/                      # React 19 + PWA + 6 lazy locales + Bearer auth + live AG-UI SSE (144 kB / 41.6 kB gz entry)
├── deploy/
│   ├── compose/                   # 4 hardened non-root Dockerfiles (/licenses/), 127.0.0.1 Compose (`demo`, `dev`, `full`), Nginx configs
│   ├── chaos-lab/                 # 8 deterministic fault scenarios + dual-path TNR verifier + VCR exporter
│   └── benchmarks/datasets/       # 16 SHA-256 verified vendored Loghub-2k files (24,000 lines, 12 systems) + MANIFEST.json
├── docs/
│   ├── brand/                     # Official SVG brand marks, bilingual diagrams & animated TNR pipeline
│   ├── compliance/                # Deterministic CycloneDX 1.5 SBOM (773/773 = 100% SPDX)
│   └── images/                    # Live 2x Retina screenshots & animated walkthrough GIFs (EN / ZH)
├── scripts/                       # Naming, public hygiene, Dockerfile, env, dataset SHA-256, SBOM & live TCP E2E verifiers
├── CHANGELOG.md                   # Full v1.0.0–v2.0.0 release history
├── SECURITY.md                    # Vulnerability disclosure policy & security posture
├── CONTRIBUTING.md                # Development setup, architecture boundaries & PR gates
└── THIRD-PARTY-NOTICES.md         # Third-party license notices & dataset attributions
```

</details>

---

## Benchmarks & Verification

All numbers below are measured on Docker Linux/amd64 against **`v2.0.0`** and continuously gated in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml).

<p align="center">
  <img src="./docs/brand/intermind-benchmarks-v2.svg" alt="Intermind v2.0 Verified Production Benchmarks and Adversarial Security Matrix" width="100%" />
</p>

### Runtime Performance & Reliability (`v2.0.0`)

| Metric | Measured (`v2.0.0`) | Gate / Target | Verification Command |
| :--- | :---: | :---: | :--- |
| **`wasmi` L1 Wasm cold start & 3-op WIT ABI** | **`61.1 µs`** median (`p95 144 µs`) | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` warm sandbox pool** | **`0.56 ms`** median (`p95 0.96 ms`) | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` Ed25519 attenuated verify** | **`~95 µs`** median (`2,000`-op 8-thread soak) | offline Ed25519 | `cargo test -p intermind-guard --test biscuit_concurrency_soak` |
| **Real `Loghub-2k` 24k `zstd`+XXH64 compression** | **`8.01×`** lossless (`188/188` bitflips rejected) | `≥ 3.0×` | `cargo test -p intermind-agent --test loghub_compression_corpus` |
| **Live QUIC mTLS + TLS 1.3 Yamux stream soak** | **`144/144`** encrypted batches (`6.64×`, `3/3` bitflips rejected) | `0` leaks | `cargo test -p intermind-agent --test tunnel_live_soak` |
| **`HippoRAG` multi-hop recall (41-svc / 2,000 facts)** | **`10.2 ms`** avg warm (`4.5×` faster than `Hybrid`) | `< 250 ms` | `pytest tests/test_v131_datasets_and_retriever_scale.py` |
| **Go federated topology 1-hop (100k star)** | **`4.18 ms`** (`≤ 8` hops / `≤ 500` nodes capped) | `< 50 ms` | `go test -race ./modules/topology/...` |
| **`AtomicFileNginxReloader` concurrent disk soak** | **`26,321`** unlocked reads · **`0`** corrupt · **`0`** stray tmp | byte-exact | `go test -race ./modules/nginx/...` |
| **Frontend entry bundle & supply chain** | **`144 kB`** (`41.6 kB` gz · **`0`** `pnpm audit` CVEs) | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |

### Open-Source Datasets & Adversarial Security Verification

| Benchmark / Security Suite | Scale & Coverage | Verified Result | Reproducible Command |
| :--- | :--- | :---: | :--- |
| **[Loghub-2k](https://github.com/logpai/loghub)** *(vendored, SHA-256)* | **12 real systems / 24,000 lines** (`Linux`, `Apache`, `OpenStack`, `HDFS`, `OpenSSH`, `Zookeeper`, `BGL`, `Spark`, `Hadoop`, `Proxifier`, `Thunderbird`, `HPC`) | **`0.12%`** total FP · **`0.00%`** structured FP · **`240/240`** canary recall · **`97.65%`** dedup (`77.8k` lines/s) | `python -m evals.dataset_benchmark --dataset loghub` |
| **[RCAEval](https://github.com/phamquiluan/RCAEval)** *(RE1 / RE2 / RE3)* | **10** canonical cases (Online Boutique, Sock Shop, Train Ticket + `--rcaeval-dir`) | **`10/10`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset rcaeval` |
| **[OpenRCA](https://github.com/microsoft/OpenRCA)** | **8** multi-modal enterprise cases (`Bank`, `Telecom`, `Market` + `--openrca-dir`) | **`8/8`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset openrca` |
| **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** & **[ITBench](https://github.com/ibm-research/ITBench)** | **4** HotelReservation + **4** SRE/FinOps tasks (`--aiopslab-dir` / `--itbench-dir`) | **`4/4` & `4/4`** · `1.00` PAVE · SHA-256 verified | `python -m evals.dataset_benchmark --dataset all` |
| **OWASP Agentic Red-Team Suite** | **100** cases across ASI01 injection, ASI02 shell/SQL, ASI06 memory poisoning, citation forgery & HITL bypass | **`100/100`** blocked (`11.8 ms`, `0` leaks) | `python -m evals.redteam_benchmark` |
| **Rust Adversarial & Fuzz Suites** | Shell/SQL/Biscuit corpus + 2 MiB-stack Unicode fuzz + Wasm binary fuzz + live HTTP/gRPC soaks | **`248/248`** AST/Biscuit · **`1,000/1,000`** Wasm · **`8,000`** 2 MiB-stack calls (`0` crashes) | `cargo test --workspace --locked` |
| **Chaos Lab & Multi-Agent E2E** | **8** deterministic scenarios (K8s, DB, Nginx, DNS, TLS, OOM, PgBouncer) × recover + rollback | **`31/31`** Chaos Lab · **`8/8`** chaos benchmark (`PAVE 1.00`) | `python -m evals.chaos_benchmark` |

<details>
<summary>Automated 9-job GitHub Actions CI pipeline (<code>1,182</code> tests + <code>73</code> Go <code>-race</code> packages)</summary>

| Job | Tools | Result (`v2.0.0`) |
| :--- | :--- | :--- |
| **1. Naming, Public Hygiene, Contracts & L2 Plugin** | `check_naming.py` + `check_public_hygiene.py` (`9`) + L2 MCP (`24`) + `buf lint` | 0 violations; **33 passed**; Protobuf & RFC 8785 UTF-16 vectors valid |
| **2. Compose, Secrets, Datasets, Dockerfiles & SBOM** | `docker compose config` + `validate_env.py` (`12`) + `fetch_datasets.py` (`8`) + `check_dockerfiles.py` (`8`) + `generate_sbom.py` (`4`) + SPDX Gate | **32 passed**; `16/16` vendored `Loghub-2k` SHA-256 verified; `4/4` Dockerfiles verified; CycloneDX 1.5 SBOM (**773/773 = 100% SPDX**, `0` copyleft) |
| **3. Rust Workspace** | `cargo test --workspace --locked` (`RUSTFLAGS="-D warnings"`) | **203 passed** (`guard` 101, `plugin-host` 27, `agent` 75; `ebpf-aya` 75; `--no-default-features` 78) |
| **4. Go Control Plane** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` | **73 testable packages passed** (`-race`, 100% `modules/` coverage, `OK - No warnings found`) |
| **5. Python Harness & Evals** | `tach` + `pytest` + all 5 eval/benchmark CLIs + Live PG 17 & Rust Guard | **712 total live** (696 offline + 14 PG 17 + 2 Rust Guard); `100/100` red-team; all 5 open benchmarks; `8/8` chaos; `12/12` VCR; `5/5` blind |
| **6. Chaos Lab** | `pytest deploy/chaos-lab` | **31 passed** (8 deterministic fault scenarios × recover + regression auto-rollback) |
| **7. Web Console & 6 Locales** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 passed** (25 files); `0` CVEs; `112` modules `0` violations; `144 kB` (`41.6 kB` gz) |
| **8. Live PG 17 & NATS Integration** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` **13** Go (`00001..00013`) + 6 Alembic migrations, live PG 17 `FORCE RLS` & `VerifyAuditChain`, bidirectional Go↔Python UTF-16 JCS interop, live NATS JetStream |
| **9. Live Full-Stack Guard & TNR Auto-Rollback E2E** | Real Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness | Live TCP Path A (K8s recover), Path B (K8s auto-rollback) & Path C (Nginx disk byte-for-byte auto-rollback) with `simulated=false` |

</details>

---

## Release & Roadmap

- **`v2.0.0` (Current):** Production milestone uniting full-stack version parity across Rust/Go/Python/React, live PostgreSQL 17 tamper-evident compliance audit hash-chaining (`00013`) & mTLS SVID revocation, `(workspace_id, incident_id)` tenant isolation across TNR/SSE/ChatOps, all 5 open-source AIOps benchmarks (`24,000` real `Loghub-2k` lines + `RCAEval` + `OpenRCA` + `AIOpsLab` + `ITBench`), `100/100` OWASP Agentic red-team gating, 6-language documentation, and **1,182 automated tests + 73 Go `-race` packages**.
- **Full `v1.0.0`–`v1.37.0` history:** Archived in [`CHANGELOG.md`](./CHANGELOG.md).
- **`v2.x` Roadmap:** Multi-worker PostgreSQL-backed `HITLApprovalRegistry` consumption ledger, edge-agent automatic exponential-backoff reconnect & WAL replay loop, and live Kubernetes AIOpsLab/ITBench cluster runner profile.

---

## Acknowledgements

Intermind builds on open-source runtimes, wire standards, and peer-reviewed systems & AIOps research.

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.svg" alt="Intermind Open-Source Stack, Protocols and Research Lineage" width="100%" />
</p>

### Papers & Benchmarks

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)*
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)*
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)*
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)*
- **[Loghub: A Large Collection of System Log Datasets](https://github.com/logpai/loghub)** *(Zhu et al., IEEE ISSRE 2023)*
- **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** *(Microsoft Research)* & **[ITBench](https://github.com/ibm-research/ITBench)** *(IBM Research)*
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* · **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** · **[PASTE](https://arxiv.org/abs/2603.18897)** · **[SiteMind](https://github.com/DRAG0NM/SiteMind)**

### Open Protocols & Stack

<p align="center">
  <a href="https://www.biscuitsec.org/"><img alt="Eclipse Biscuit" src="https://img.shields.io/badge/Eclipse%20Biscuit-Ed25519%20Datalog-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://spiffe.io/"><img alt="SPIFFE / SVID" src="https://img.shields.io/badge/SPIFFE%20%2F%20SVID-Workload%20ID-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://modelcontextprotocol.io/"><img alt="MCP" src="https://img.shields.io/badge/MCP-Tool%20Protocol-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/ag-ui-protocol/ag-ui"><img alt="AG-UI" src="https://img.shields.io/badge/AG--UI-SSE%20Protocol-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://cloudevents.io/"><img alt="CloudEvents 1.0" src="https://img.shields.io/badge/CloudEvents-1.0-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://www.rust-lang.org/"><img alt="Rust" src="https://img.shields.io/badge/Rust-1.85-1E293B?style=flat-square&labelColor=0F172A&logo=rust&logoColor=white" /></a>&nbsp;
  <a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.24-1E293B?style=flat-square&labelColor=0F172A&logo=go&logoColor=white" /></a>&nbsp;
  <a href="https://www.python.org/"><img alt="Python" src="https://img.shields.io/badge/Python-3.12-1E293B?style=flat-square&labelColor=0F172A&logo=python&logoColor=white" /></a>&nbsp;
  <a href="https://www.postgresql.org/"><img alt="PostgreSQL 17" src="https://img.shields.io/badge/PostgreSQL-17-1E293B?style=flat-square&labelColor=0F172A&logo=postgresql&logoColor=white" /></a>&nbsp;
  <a href="https://nats.io/"><img alt="NATS JetStream" src="https://img.shields.io/badge/NATS-JetStream-1E293B?style=flat-square&labelColor=0F172A&logo=natsdotio&logoColor=white" /></a>&nbsp;
  <a href="https://react.dev/"><img alt="React 19" src="https://img.shields.io/badge/React-19-1E293B?style=flat-square&labelColor=0F172A&logo=react&logoColor=white" /></a>&nbsp;
  <a href="https://github.com/wasmi-labs/wasmi"><img alt="wasmi" src="https://img.shields.io/badge/wasmi-Wasm-2563EB?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/pydantic/monty"><img alt="Pydantic Monty" src="https://img.shields.io/badge/Pydantic%20Monty-Sandbox-2563EB?style=flat-square&labelColor=0F172A" /></a>
</p>

---

## Citation & License

```bibtex
@software{intermind_v2_0_2026,
  title   = {Intermind: Zero-Trust AIOps and Verifiable Autonomous SRE Platform},
  author  = {DRAG0NM},
  version = {2.0.0},
  year    = {2026},
  url     = {https://github.com/DRAG0NM/Intermind},
  license = {PolyForm-Noncommercial-1.0.0}
}
```

This repository is source-available under the **[PolyForm Noncommercial License 1.0.0](./LICENSE)** (`PolyForm-Noncommercial-1.0.0`). Personal, academic, research, educational, and other noncommercial uses are permitted; **commercial use is strictly prohibited** without a separate written commercial license from the author. See [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md), [`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json), [`SECURITY.md`](./SECURITY.md), and [`CONTRIBUTING.md`](./CONTRIBUTING.md).

<p align="center"><sub>Intermind · v2.0.0</sub></p>
