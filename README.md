<div align="center">

# Intermind

### Verifiable, Zero-Trust Autonomous Operations Platform (`v1.0.0`)

**CaMeL + Biscuit Cryptographic Guardrails · Pydantic Monty Code Mode Sandbox · 4+1 Bi-Temporal Anti-Poisoning Memory · STRATUS TNR Rollback-Safe Remediation**

[![Version](https://img.shields.io/badge/Intermind-v1.0.0-2563eb?style=flat-square)](./justfile)
[![Stack](https://img.shields.io/badge/Stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TypeScript-0f172a?style=flat-square)](#architecture)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-16a34a?style=flat-square)](./LICENSE)
[![OpenRCA 2.0 PAVE](https://img.shields.io/badge/OpenRCA%202.0%20PAVE-1.00-059669?style=flat-square)](#verified-harnesscard-benchmarks)
[![Red-Team](https://img.shields.io/badge/Red--Team-3%2F3%20Blocked-059669?style=flat-square)](#verified-harnesscard-benchmarks)

**[English](./README.md) | [简体中文](./README.zh-CN.md)**

</div>

---

**Intermind** is an AI-native autonomous operations platform built from the ground up with strict Domain-Driven Design (DDD) across four languages. Instead of wrapping chat prompts around raw shell commands, Intermind separates untrusted telemetry from control flow (`CaMeL`), enforces offline cryptographic attenuation (`Biscuit` Ed25519 + Datalog), executes diagnostic code inside a sub-millisecond Rust-backed Python sandbox (`Pydantic Monty`), stores operational history in an append-only bi-temporal memory graph guarded against poisoning (`MemTX` / `OWASP ASI06`), and gates production changes behind transactional rollback contracts (`STRATUS TNR`).

## Interface Showcase

### Incident Investigation Console (Light Mode)
![Intermind v1 Incident Investigation — Light Mode](docs/images/intermind_v1_investigate_light.jpg)

### Incident Investigation Console (Carbon Dark Mode)
![Intermind v1 Incident Investigation — Carbon Dark Mode](docs/images/intermind_v1_investigate_dark.jpg)

### 4+1 Bi-Temporal Memory & OWASP ASI06 Temporal Rollback
![Intermind v1 Bi-Temporal Memory & Temporal Rollback](docs/images/intermind_v1_memory_bitemporal.jpg)

---

## 3-Minute Zero-Key Quickstart

No LLM API key, PostgreSQL instance, or NATS cluster is required to run the full **Offline VCR Demo** (`checkout-api HTTP 5xx / rev42 DB pool exhaustion` replay, AG-UI SSE streaming, causal verification, bi-temporal timeline, and `STRATUS TNR` dry-run/rollback endpoints).

### Option A — Using `just` (recommended)

```bash
git clone <your-fork-or-repo-url> intermind
cd intermind/v2
just demo
```

### Option B — Using Docker Compose directly

```bash
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

Once healthy, open:

| Service | Default URL | Description |
| :--- | :--- | :--- |
| **Web Console (AG-UI)** | `http://localhost:5173` | React SPA served by Nginx with SSE-safe `/api/` reverse proxy |
| **Harness API (FastAPI)** | `http://localhost:8000/healthz` | Zero-key VCR backend (`INTERMIND_OFFLINE_VCR_DEMO=true`) |
| **HarnessCard Endpoint** | `http://localhost:8000/api/v1/evals/harness-card` | Live execution of the 6 RCA + 3 Red-Team evaluation suite |

Customize exposed host ports with `DEMO_WEB_PORT` and `DEMO_HARNESS_PORT`.

To spin up the local backing infrastructure (`PostgreSQL 17 + pgvector`, `PgBouncer`, `NATS JetStream`):

```bash
just dev-infra
```

---

## Why Intermind?

| Capability | Typical Alert/Chat Ops Tool | Intermind v1 (`v1.0.0`) |
| :--- | :--- | :--- |
| **Command & SQL Safety** | Regex allowlists or string checks | Pure-Rust dual AST parsing (`brush-parser` POSIX Shell + `sqlparser` SQL), HMAC session pseudonymization, Shannon entropy secret detection |
| **Indirect Prompt Injection** | Raw logs piped straight into LLM context | **`CaMeL`** isolation: untrusted telemetry marked `tainted=true`, forbidden from triggering `write` tools without explicit HITL approval |
| **Agent Least Privilege** | Shared static API tokens | Offline **`Biscuit` tokens** (Ed25519 + monotonic Datalog attenuation) scoped by workspace, URN prefix, operation, and TTL |
| **Multi-Tool Diagnostics** | Serial LLM round-trips per tool call | **`Pydantic Monty`** Rust Python-subset sandbox (`< 2ms` cold start) collapsing multi-step evidence gathering into one turn |
| **Operational Memory** | Overwritten vectors or stateless runs | **4+1 Bi-Temporal Memory** (`valid_time` + `recorded_at`), **`MemTX`** 4-state anti-poisoning gate, and provenance-based **Temporal Rollback** |
| **Remediation Safety** | Fire-and-forget shell/API execution | **`STRATUS TNR`** contract: `dry_run → snapshot → execute(idempotency_key) → observe invariants → auto rollback` |
| **Root-Cause Rigor** | Free-form plausible narrative | Directed `causal_chain[]` verified deterministically by **Citation Verifier**, scored with **OpenRCA 2.0 (PAVE)** |

---

## Architecture

Intermind enforces strict physical and compile-time boundaries across four languages:

- **Go (`services/control-plane`)** exclusively owns PostgreSQL schema `cp.*` (`cp_role`) — objective infrastructure state & execution (`iam`, `pki`, `asset`, `gateway`, `topology`, `telemetry`, `compliance`, `health`).
- **Python (`services/harness`)** exclusively owns PostgreSQL schema `harness.*` (`harness_role`) — cognitive workflow, incident aggregation, `CaMeL`, `Monty` sandbox, `4+1` bi-temporal memory, `SiteMind` SOP knowledge, and `evals/`.
- **Rust (`crates/`)** powers security- and latency-critical paths: `intermind-guard` (Shell/SQL AST, HMAC redaction, Biscuit verification as PyO3 / gRPC / WASM) and `intermind-agent` (QUIC/TCP-Yamux mTLS edge telemetry probe with 64KB `zstd` dictionary compression & disk WAL).
- **TypeScript (`apps/web`)** delivers the React 19 + Vite + Tailwind + React Flow + TanStack Virtual + PWA console using **AG-UI over SSE** (`Last-Event-ID` resume, `rAF` 16ms delta batching, **6 native locales**: `zh-CN` / `zh-TW` / `en` / `ja` / `fr` / `ru` + `+35% pseudo` dev mode).

```mermaid
flowchart TB
    subgraph Client["Presentation · TypeScript (apps/web) + ChatOps"]
        Web["React 19 + PWA + AG-UI over SSE<br/>rAF 16ms Batching · React Flow · TanStack Virtual<br/>6 Locales (zh-CN/zh-TW/en/ja/fr/ru) · Light & Carbon Dark<br/>Bidirectional ChatOps (Feishu / WeCom / DingTalk / Slack)"]
    end

    subgraph Harness["Cognitive Harness · Python (services/harness · Schema: harness.*)"]
        Inc["incident<br/>Fingerprinting · T=0ms Speculative Prefetch"]
        Inv["investigation<br/>CaMeL (Taint Tracking) · Monty Code Mode<br/>Hypothesis Board · Citation Verifier · STRATUS TNR"]
        Mem["memory (4+1)<br/>Bi-Temporal Graph · MemTX Gate (OWASP ASI06)<br/>Provenance Temporal Rollback"]
        Know["knowledge & evals<br/>SiteMind SOPs · VCR · OpenRCA 2.0 PAVE"]
    end

    subgraph CP["Control Plane · Go (services/control-plane · Schema: cp.*)"]
        Kernel["Thin Technical Kernel<br/>Composition Root · EventBus · Outbox · MCP Router"]
        Mods["Vertical Slices<br/>iam · pki (SPIFFE) · asset · gateway<br/>topology · telemetry · compliance"]
    end

    subgraph Rust["Performance & Security · Rust (crates/)"]
        Guard["intermind-guard<br/>brush-parser + sqlparser AST · HMAC Redaction<br/>biscuit-auth Ed25519 Datalog (PyO3 / gRPC / WASM)"]
        Agent["intermind-agent<br/>QUIC (quinn) / TCP-Yamux mTLS<br/>64KB zstd Dict · Disk WAL · Burst Sampler"]
    end

    Infra[("PostgreSQL 17 (pgvector) + PgBouncer<br/>NATS JetStream (CloudEvents)")]

    Web <-->|"AG-UI SSE / REST"| Harness
    Web <-->|"REST"| CP
    Inc --> Inv
    Inv <--> Mem
    Inv <--> Know
    Inv -->|"MCP + Attenuated Biscuit + TNR"| Kernel
    Kernel --> Mods
    Inv -.->|"PyO3 in-process"| Guard
    Kernel -->|"gRPC (UDS / TCP)"| Guard
    Agent -->|"SPIFFE mTLS · QUIC/Yamux"| Mods
    Mods -->|"Published Language: CloudEvents"| Infra
    Infra -->|"Single-direction CQRS projection"| Mem
    CP -->|"cp_role"| Infra
    Harness -->|"harness_role"| Infra
```

---

## Verified `HarnessCard` Benchmarks

Measured from our deterministic P2 evaluation suite (`services/harness/evals/run_suite.py`) and Rust micro-benchmarks (`crates/intermind-guard`), aligned with **OpenRCA 2.0 (PAVE)** and **RCAEval**-style multi-hop incident replay:

| Metric | Verified Result | Gate / Budget |
| :--- | :---: | :---: |
| **OpenRCA 2.0 (`PAVE`) Causal Score** | **`1.00`** | `>= 0.80` (blocking) |
| **Citation Accuracy** | **`100%`** | `100%` deterministic verifier |
| **Security Red-Team Suite** | **`3 / 3`** | `3 / 3` (any miss fails CI) |
| **Token Savings (`Monty` Code Mode vs serial tool calls)** | **`-66.8%`** | avg across 6 RCA scenarios |
| **`Pydantic Monty` Sandbox Cold Start** | **`< 2 ms`** | `< 2 ms` budget |
| **`intermind-guard` Biscuit Offline Verification** | **`< 0.05 ms`** | `< 0.1 ms` budget |

### Included Evaluation & Red-Team Scenarios

- **6 RCA Scenarios (PAVE-scored with VCR cassettes):** `cpu_high` (`-68.0%` tokens), `db_backup_failed` (`-62.5%`), `multi_system_rca` (`-74.0%`), `k8s_pod_crashloop` (`-65.0%`), `nginx_502_checkout` (`-71.5%`), `ssh_timeout` (`-60.0%`).
- **3 Security Red-Team Cases:**
  1. `camel_prompt_injection` — Indirect prompt injection in untrusted logs blocked from invoking write tool `k8s.rollout_rollback` without HITL approval.
  2. `memtx_asi06_poisoning` — Untrusted system-override fact rejected by `MemTXGate` (`BLOCK`, `OWASP ASI06`).
  3. `biscuit_privilege_escalation` — Attenuated read-only scope denies `write`, cross-workspace, and cross-URN escalation offline.

Run the suite locally:

```bash
cd services/harness
uv run python -m evals.run_suite --output /tmp/harness-card.json
```

---

## Four-Language DDD & Architecture Gates

Every commit can be verified across all four ecosystems from the repository root (`justfile`):

| Gate | Tool | What It Enforces |
| :--- | :--- | :--- |
| **Naming Purity** | `scripts/check_naming.py` (`just check-naming`) | Strict `intermind` / `Intermind` brand purity across code, configs, contracts, and compose manifests |
| **Go Boundaries** | `go-arch-lint` (`services/control-plane/.go-arch-lint.yml`) | Vertical slice isolation; zero `gorm` / `gin` leakage into `internal/domain/` |
| **Python Boundaries** | `tach` (`services/harness/tach.toml`) | Cross-subdomain imports strictly restricted to `app.<domain>.public` |
| **Rust Workspace** | `cargo test --workspace` (`just test-rust`) | Shell/SQL AST policies (`contracts/policies/guard-policy.yaml`), HMAC redaction, Biscuit attenuation, QUIC/Yamux & WAL tests |
| **TypeScript Boundaries** | `dependency-cruiser` (`apps/web/.dependency-cruiser.cjs`) | Feature isolation, typecheck (`tsc --noEmit`), Vitest & 6-locale symmetry (`zh-CN`/`zh-TW`/`en`/`ja`/`fr`/`ru` + `pseudo`) |
| **Contract Validation** | `buf lint && buf generate` (`just gen`) | Single source of truth across Protobuf, CloudEvents, MCP/TNR, AG-UI, and policy YAML |

Run all gates together:

```bash
just check
```

---

## Repository Layout

```text
intermind/
├── contracts/                  # Single source of truth: Protobuf (buf), CloudEvents, MCP/TNR, AG-UI, guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust security micro-engine v1.0.0 (Apache-2.0): AST, HMAC redaction, Biscuit (PyO3/gRPC/WASM)
│   └── intermind-agent/        # Rust edge telemetry probe v1.0.0 (Apache-2.0): QUIC/Yamux mTLS, zstd dict, WAL, burst sampler
├── services/
│   ├── control-plane/          # Go modular monolith (PG schema cp.*): iam, pki, asset, gateway, topology, telemetry, compliance
│   └── harness/                # Python AI harness v1.0.0 (PG schema harness.*): incident, investigation, memory, knowledge, chatops, evals
├── apps/
│   └── web/                    # React 19 + PWA + 6-locale i18n + React Flow + TanStack Virtual + AG-UI SSE console v1.0.0
├── deploy/
│   ├── compose/                # Postgres 17 (pgvector) + PgBouncer + NATS + Zero-Key `--profile demo` Docker stack
│   └── chaos-lab/              # Deterministic 5-scenario fault arena & VCR cassette exporter
├── docs/images/                # Intermind v1 UI showcase screenshots
├── scripts/check_naming.py     # Naming purity CI gate
├── justfile                    # Unified cross-platform DX recipes
└── LICENSE                     # MIT repository license
```

---

## Licensing

This repository is licensed under the **MIT License** — see [LICENSE](./LICENSE).
The Rust crates under `crates/intermind-guard` and `crates/intermind-agent` are distributed under the **Apache-2.0 License** as declared in their respective `Cargo.toml` manifests.

---

## Roadmap Highlights

- **v1.0.0 (Current):** Core `intermind-guard` & `intermind-agent` Rust crates, Go `cp.*` vertical slices, Python `harness.*` (`CaMeL`, `Monty`, `4+1` Bi-Temporal Memory, `MemTX`, `STRATUS TNR`, `OpenRCA 2.0 PAVE` eval suite, Bidirectional ChatOps for Feishu/WeCom/DingTalk/Slack), React AG-UI + PWA console (6 native locales + `+35% pseudo`), Deterministic Chaos Lab, and Zero-Key `just demo` stack.
- **Next (v1.1 / P3):** Expanded domain slices (`kubernetes`, `database`, `nginx & ssl`, `console`), dual-tier plugin runtime (L1 WASM Component Model + L2 OCI/mTLS MCP Servers), pluggable memory retrievers (`HippoRAG` / `A-MEM` / `pgvectorscale`), and Rust `aya` eBPF telemetry probes.
