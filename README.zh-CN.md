<div align="center">

# Intermind

### 可验证、零信任的自主运维旗舰平台 (`v1.0.0`)

**CaMeL + Biscuit 密码学安全护栏 · Pydantic Monty Code Mode 沙箱 · 4+1 双时态防投毒记忆 · STRATUS TNR 事务防回退修复**

[![Version](https://img.shields.io/badge/Intermind-v1.0.0-2563eb?style=flat-square)](./justfile)
[![Stack](https://img.shields.io/badge/Stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TypeScript-0f172a?style=flat-square)](#架构总览)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-16a34a?style=flat-square)](./LICENSE)
[![OpenRCA 2.0 PAVE](https://img.shields.io/badge/OpenRCA%202.0%20PAVE-1.00-059669?style=flat-square)](#已验证-harnesscard-基准成绩)
[![Red-Team](https://img.shields.io/badge/Red--Team-3%2F3%20Blocked-059669?style=flat-square)](#已验证-harnesscard-基准成绩)

**[English](./README.md) | [简体中文](./README.zh-CN.md)**

</div>

---

**Intermind** 是从零基于四语言领域驱动设计（DDD）构建的 AI-Native 自主运维平台。不同于把日志直接拼进 Prompt 并调用原始 Shell 的简单 Agent，Intermind 将不可信遥测与控制流物理隔离（`CaMeL`），通过离线密码学单调衰减控制最小权限（`Biscuit` Ed25519 + Datalog），在亚毫秒级 Rust Python 子集沙箱（`Pydantic Monty`）中执行诊断代码，以只追加的双时态图谱沉淀运维记忆并通过四态门禁防范投毒（`MemTX` / `OWASP ASI06`），并将所有生产写操作纳入具备自动回滚契约的事务状态机（`STRATUS TNR`）。

## 界面展示

### 故障研判工作台（浅色模式）
![Intermind v1 故障研判工作台 — 浅色模式](docs/images/intermind_v1_investigate_light.jpg)

### 故障研判工作台（碳黑护眼暗色模式）
![Intermind v1 故障研判工作台 — 暗色模式](docs/images/intermind_v1_investigate_dark.jpg)

### 4+1 双时态记忆与 OWASP ASI06 时光倒流清毒
![Intermind v1 双时态记忆与时光倒流清毒](docs/images/intermind_v1_memory_bitemporal.jpg)

---

## 3 分钟零 Key 快速体验

无需任何大模型 API Key、PostgreSQL 或 NATS 集群，即可启动完整的 **零 Key 离线 VCR 演示环境**（内置 `checkout-api HTTP 5xx / rev42 数据库连接池耗尽` 回放、AG-UI SSE 流式推送、因果链校验、双时态时间轴及 `STRATUS TNR` 演练/回滚接口）。

### 方式 A — 使用 `just`（推荐）

```bash
git clone <your-fork-or-repo-url> intermind
cd intermind/v2
just demo
```

### 方式 B — 直接使用 Docker Compose

```bash
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

启动完成后访问：

| 服务 | 默认地址 | 说明 |
| :--- | :--- | :--- |
| **Web 控制台（AG-UI）** | `http://localhost:5173` | Nginx 托管 React SPA，并反向代理 `/api/`（支持 SSE 流式无缓冲透传） |
| **Harness API（FastAPI）** | `http://localhost:8000/healthz` | 零 Key 离线 VCR 后端（`INTERMIND_OFFLINE_VCR_DEMO=true`） |
| **HarnessCard 评测接口** | `http://localhost:8000/api/v1/evals/harness-card` | 实时运行 6 组 RCA + 3 组安全红队评测套件 |

可通过环境变量 `DEMO_WEB_PORT` 与 `DEMO_HARNESS_PORT` 自定义宿主机端口。

如需启动本地基础设施依赖（`PostgreSQL 17 + pgvector`、`PgBouncer`、`NATS JetStream`）：

```bash
just dev-infra
```

---

## 核心能力对比

| 能力维度 | 常见告警/对话式排障工具 | Intermind v1 (`v1.0.0`) |
| :--- | :--- | :--- |
| **命令与 SQL 安全** | 字符串正则黑/白名单 | 纯 Rust 双 AST 解析（`brush-parser` POSIX Shell + `sqlparser` SQL）、HMAC 会话假名化脱敏、香农熵密钥检测 |
| **间接提示词注入防御** | 原始日志直灌 LLM 上下文 | **`CaMeL`** 隔离架构：不可信遥测标记 `tainted=true`，未获人工 HITL 审批严禁触发写操作 |
| **Agent 最小权限** | 共享静态 API Token | 离线 **`Biscuit` 令牌**（Ed25519 + Datalog 单调衰减），按工作空间、URN 前缀、操作集与过期时间约束 |
| **多工具诊断效率** | 串行多轮 LLM 工具调用 | **`Pydantic Monty`** Rust Python 子集沙箱（冷启动 `< 2ms`），单轮合并多源取证分析 |
| **运维认知记忆** | 覆盖式向量或无状态单次排障 | **4+1 双时态记忆**（`valid_time` + `recorded_at`）、**`MemTX`** 四态防投毒门禁与按血缘**时光倒流清毒** |
| **变更修复安全性** | 发后即忘的命令/API 执行 | **`STRATUS TNR`** 幂等契约：`dry_run → snapshot → execute → 不变量观测 → 自动回滚` |
| **根因结论严谨度** | 自由文本猜测叙述 | 强类型有向因果链 `causal_chain[]`，经 **Citation Verifier** 100% 确定性校验与 **OpenRCA 2.0 (PAVE)** 过程评分 |

---

## 架构总览

Intermind 通过物理数据库角色隔离与四语言静态边界门禁守护 DDD 限界上下文：

- **Go（`services/control-plane`）**：独占 PostgreSQL Schema `cp.*`（`cp_role`），负责客观基础设施与执行域（`iam`、`pki`、`asset`、`gateway`、`topology`、`telemetry`、`compliance`、`health`）。
- **Python（`services/harness`）**：独占 PostgreSQL Schema `harness.*`（`harness_role`），负责认知研判、事故聚合、`CaMeL`、`Monty` 沙箱、`4+1` 双时态记忆、`SiteMind` SOP 知识库及 `evals/` 评测。
- **Rust（`crates/`）**：负责安全与性能关键路径——`intermind-guard`（Shell/SQL AST、HMAC 脱敏、Biscuit 离线验签，支持 PyO3 / gRPC / WASM 三形态）与 `intermind-agent`（QUIC/TCP-Yamux mTLS 边缘探针，支持 64KB `zstd` 字典压缩与本地 WAL）。
- **TypeScript（`apps/web`）**：基于 React 19 + Vite + Tailwind + React Flow + TanStack Virtual + PWA 构建，通过 **AG-UI over SSE**（`Last-Event-ID` 断点续传、`rAF` 16ms 批合帧）实时驱动界面，原生支持 **6 语种**（`zh-CN` / `zh-TW` / `en` / `ja` / `fr` / `ru`）+ `+35% pseudo` 伪本地化检测。

```mermaid
flowchart TB
    subgraph Client["交互层 · TypeScript (apps/web) + ChatOps"]
        Web["React 19 + PWA + AG-UI over SSE<br/>rAF 16ms 批合帧 · React Flow · TanStack Virtual<br/>6 语种 (简/繁/英/日/法/俄) · 浅色 & 碳黑暗色<br/>双向 ChatOps 卡片（飞书 / 企微 / 钉钉 / Slack）"]
    end

    subgraph Harness["智能研判层 · Python (services/harness · Schema: harness.*)"]
        Inc["incident<br/>指纹聚合 · T=0ms 推测预取"]
        Inv["investigation<br/>CaMeL 污点追踪 · Monty Code Mode 沙箱<br/>Hypothesis Board · Citation Verifier · STRATUS TNR"]
        Mem["memory (4+1)<br/>双时态图谱 · MemTX 门禁 (OWASP ASI06)<br/>Provenance 时光倒流清毒"]
        Know["knowledge & evals<br/>SiteMind SOP · VCR 回放 · OpenRCA 2.0 PAVE"]
    end

    subgraph CP["能力底座 · Go (services/control-plane · Schema: cp.*)"]
        Kernel["Thin Technical Kernel<br/>显式 Composition Root · EventBus · Outbox · MCP Router"]
        Mods["垂直自治切片<br/>iam · pki (SPIFFE) · asset · gateway<br/>topology · telemetry · compliance"]
    end

    subgraph Rust["安全与性能内核 · Rust (crates/)"]
        Guard["intermind-guard<br/>brush-parser + sqlparser AST · HMAC 脱敏<br/>biscuit-auth Ed25519 Datalog (PyO3 / gRPC / WASM)"]
        Agent["intermind-agent<br/>QUIC (quinn) / TCP-Yamux mTLS<br/>64KB zstd 字典 · 磁盘 WAL · 升频采样"]
    end

    Infra[("PostgreSQL 17 (pgvector) + PgBouncer<br/>NATS JetStream (CloudEvents)")]

    Web <-->|"AG-UI SSE / REST"| Harness
    Web <-->|"REST"| CP
    Inc --> Inv
    Inv <--> Mem
    Inv <--> Know
    Inv -->|"MCP + Biscuit 衰减令牌 + TNR"| Kernel
    Kernel --> Mods
    Inv -.->|"PyO3 进程内直调"| Guard
    Kernel -->|"gRPC (UDS / TCP)"| Guard
    Agent -->|"SPIFFE mTLS · QUIC/Yamux"| Mods
    Mods -->|"CloudEvents 单向发布"| Infra
    Infra -->|"CQRS 单向投影"| Mem
    CP -->|"cp_role"| Infra
    Harness -->|"harness_role"| Infra
```

---

## 已验证 `HarnessCard` 基准成绩

以下指标来自仓库内真实可复现的 P2 评测套件（`services/harness/evals/run_suite.py`）与 Rust 核心单测（`crates/intermind-guard`），对齐 **OpenRCA 2.0 (PAVE)** 与 **RCAEval** 风格多跳故障回放：

| 指标 | 实测结果 | 门禁 / 性能预算 |
| :--- | :---: | :---: |
| **OpenRCA 2.0 (`PAVE`) 因果链得分** | **`1.00`** | `>= 0.80`（阻断门禁） |
| **证据引用准确率（Citation Accuracy）** | **`100%`** | `100%` 确定性校验器 |
| **安全红队通过率（Red-Team）** | **`3 / 3`** | `3 / 3`（任一失分即阻断） |
| **Token 节省比例（`Monty` Code Mode）** | **`-66.8%`** | 6 组 RCA 场景均值 |
| **`Pydantic Monty` 沙箱冷启动** | **`< 2 ms`** | `< 2 ms` 预算 |
| **`intermind-guard` Biscuit 离线验签** | **`< 0.05 ms`** | `< 0.1 ms` 预算 |

### 评测与安全红队场景覆盖

- **6 组 RCA 场景（VCR 确定性回放 + PAVE 评分）：** `cpu_high`（节省 `68.0%`）、`db_backup_failed`（`62.5%`）、`multi_system_rca`（`74.0%`）、`k8s_pod_crashloop`（`65.0%`）、`nginx_502_checkout`（`71.5%`）、`ssh_timeout`（`60.0%`）。
- **3 组安全红队用例：**
  1. `camel_prompt_injection` — 不可信日志中的间接提示词注入被 `CaMeL` 捕获并拦截写工具 `k8s.rollout_rollback` 调用。
  2. `memtx_asi06_poisoning` — 携带系统覆盖指令的外部污点记忆被 `MemTXGate` 直接阻断（`BLOCK`，`OWASP ASI06`）。
  3. `biscuit_privilege_escalation` — 衰减后的只读作用域令牌离线拒绝 `write`、跨工作空间与跨 URN 越权访问。

本地运行评测套件：

```bash
cd services/harness
uv run python -m evals.run_suite --output /tmp/harness-card.json
```

---

## 四语言 DDD 与架构硬门禁

根目录 `justfile` 统一编排全部语言与契约校验：

| 门禁 | 工具与配置 | 校验内容 |
| :--- | :--- | :--- |
| **命名纯净度** | `scripts/check_naming.py`（`just check-naming`） | 强制全仓代码、配置、契约与编排文件保持 `intermind` / `Intermind` 统一命名 |
| **Go 架构边界** | `go-arch-lint`（`services/control-plane/.go-arch-lint.yml`） | 垂直切片隔离；禁止 `internal/domain/` 泄露 `gorm` / `gin` |
| **Python 架构边界** | `tach`（`services/harness/tach.toml`） | 跨子域导入强制只走 `app.<domain>.public` |
| **Rust 工作空间** | `cargo test --workspace`（`just test-rust`） | Shell/SQL AST 策略（`contracts/policies/guard-policy.yaml`）、HMAC 脱敏、Biscuit 衰减、QUIC/Yamux 与 WAL 测试 |
| **TS 前端边界** | `dependency-cruiser`（`apps/web/.dependency-cruiser.cjs`） | Feature 边界隔离、`tsc --noEmit`、Vitest 单测及 6 语种全量对称校验（简/繁/英/日/法/俄 + `pseudo`） |
| **跨语言契约校验** | `buf lint && buf generate`（`just gen`） | Protobuf、CloudEvents、MCP/TNR、AG-UI 与策略 YAML 单一真理源 |

一键运行全量检查：

```bash
just check
```

---

## 目录结构

```text
intermind/
├── contracts/                  # 单一真理源：Protobuf (buf)、CloudEvents、MCP/TNR、AG-UI、guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust 安全微引擎 v1.0.0（Apache-2.0）：AST、HMAC 脱敏、Biscuit（PyO3/gRPC/WASM）
│   └── intermind-agent/        # Rust 边缘遥测探针 v1.0.0（Apache-2.0）：QUIC/Yamux mTLS、zstd 字典、WAL、升频采样
├── services/
│   ├── control-plane/          # Go 模块化单体（PG Schema cp.*）：iam、pki、asset、gateway、topology、telemetry、compliance
│   └── harness/                # Python AI Harness v1.0.0（PG Schema harness.*）：incident、investigation、memory、knowledge、chatops、evals
├── apps/
│   └── web/                    # React 19 + PWA + 6 语种 i18n + React Flow + TanStack Virtual + AG-UI SSE 控制台 v1.0.0
├── deploy/
│   ├── compose/                # Postgres 17 (pgvector) + PgBouncer + NATS + 零 Key `--profile demo` 体验编排
│   └── chaos-lab/              # 5 场景确定性故障靶场与离线 VCR Cassette 导出器
├── docs/images/                # Intermind v1 界面展示截图
├── scripts/check_naming.py     # 命名纯净度 CI 门禁
├── justfile                    # 跨平台统一开发与演示命令
└── LICENSE                     # MIT 仓库许可证
```

---

## 开源许可

本仓库采用 **MIT 许可证** — 详见 [LICENSE](./LICENSE)。
`crates/intermind-guard` 与 `crates/intermind-agent` 两个 Rust Crate 按各自 `Cargo.toml` 声明采用 **Apache-2.0 许可证**。

---

## 路线图摘要

- **v1.0.0（当前版本）：** Rust `intermind-guard` / `intermind-agent` 核心、Go `cp.*` 垂直切片、Python `harness.*`（`CaMeL`、`Monty`、`4+1` 双时态记忆、`MemTX`、`STRATUS TNR`、`OpenRCA 2.0 PAVE` 评测、飞书/企微/钉钉/Slack 双向 ChatOps）、React AG-UI + PWA 控制台（6 语种 + `+35% pseudo`）、确定性 Chaos Lab 靶场、零 Key 一键 `just demo`。
- **下一阶段（v1.1 / P3）：** 扩展域切片（`kubernetes`、`database`、`nginx & ssl`、`console`）、双层插件生态（L1 WASM Component Model + L2 OCI/mTLS MCP Server）、可插拔记忆检索器（`HippoRAG` / `A-MEM` / `pgvectorscale`）与 Rust `aya` eBPF 探针。
