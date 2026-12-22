<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
  <img alt="Intermind — 可验证、零信任的自主运维与因果研判平台" src="./docs/brand/intermind-logo-light.svg" width="420" />
</picture>

<br />

**面向基础设施工程师、SRE 与智能体系统研究者的可验证、零信任自主运维与因果研判平台（四语言严格 DDD 架构）。**

[![Release](https://img.shields.io/badge/Release-v1.0.0-2563EB?style=flat-square)](./justfile)
[![Languages](https://img.shields.io/badge/Core-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TypeScript-09090B?style=flat-square)](#系统架构)
[![OpenRCA 2.0 PAVE](https://img.shields.io/badge/OpenRCA%202.0%20PAVE-1.00%20(6%2F6)-059669?style=flat-square)](#可复现评测与-harnesscard)
[![Security Red-Team](https://img.shields.io/badge/Red--Team-3%2F3%20Blocked-059669?style=flat-square)](#可复现评测与-harnesscard)
[![Architecture Gates](https://img.shields.io/badge/CI%20Gates-7%2F7%20Enforced-1D4ED8?style=flat-square)](#编译期与数据库级边界门禁)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-16A34A?style=flat-square)](#开源许可)

**[English](./README.md) · [简体中文](./README.zh-CN.md)**

<p>
  <a href="#问题定义">问题定义</a> ·
  <a href="#形式化系统不变量">系统不变量</a> ·
  <a href="#系统架构">系统架构</a> ·
  <a href="#实景界面画廊">实景界面画廊</a> ·
  <a href="#可复现评测与-harnesscard">基准评测</a> ·
  <a href="#快速启动与复现">快速复现</a> ·
  <a href="#学术基础与开放协议">学术基础</a>
</p>

<img src="./docs/images/intermind_v1_investigate_dark.png" alt="Intermind v1.0 事故研判工作台（碳黑暗色）— OpenRCA 因果图谱、YAML 变更 Diff 与 STRATUS TNR 审批门禁" width="100%" />

<sub><b>Intermind v1.0 事故研判工作台（碳黑暗色）</b> — 集成 OpenRCA 2.0 有向因果图谱、渐进披露 YAML 修复 Diff、确定性引用核验与固定底部的 HITL + STRATUS TNR 事务回滚门禁。</sub>

</div>

---

## 问题定义

现有基于大模型的自动化排障工具在生产环境屡屡失效，根源往往不在基础模型能力本身，而在三个结构性缺陷：

1. **概率性的安全边界。** 企图靠 System Prompt 约束模型“忽略日志里的恶意指令”在安全工程上不可成立。隐藏在容器日志或 HTTP 头中的间接提示词注入足以劫持控制流、泄露凭据或诱发越权写操作。
2. **可变记忆与跨变更状态错乱。** 无状态 RAG 或原地覆盖的向量库会破坏发布变更前后的历史事实（导致模型无法区分 *“昨日 02:00Z 故障时的真实配置”* 与 *“今日 04:41Z 发版后的当前配置”*），同时敞开了持久化的 **OWASP ASI06** 记忆投毒攻击面。
3. **唯结果论评测与无保护修复。** 只猜测一个根因服务名、缺乏可核验的因果传播边与反证排除记录，或者在缺乏快照与回归校验的前提下直接下发变更，均无法满足生产级变更的可靠性要求。

**Intermind v1** 从**系统架构层**根治上述问题——以密码学衰减授权、双 AST 静态校验、污点追踪沙箱、只追加双时态状态机以及事务无回退契约，全面替代脆弱的 Prompt 软约束。

---

## 形式化系统不变量

Intermind v1 的每一项核心承诺均由编译器、数据库引擎、密码学验签器或隔离沙箱确定性强制执行，绝不依赖模型的“口头服从”。

| 系统不变量 | 确定性强制机制 | 可核验代码与测试产物 |
| :--- | :--- | :--- |
| **控制流 / 数据流强隔离** | **`CaMeL`** P-LLM / Q-LLM 分离 + **`Pydantic Monty`** Rust 沙箱（冷启 `< 2 ms`）；外部遥测强制打标 `tainted=true`，未经人工显式确认严禁流入任何 `write` 工具参数 | `services/harness/app/investigation/camel_runtime.py` · `evals/run_suite.py` |
| **离线单调最小特权衰减** | **`Biscuit`** Ed25519 + Datalog 令牌（`biscuit-auth`）；子 Agent 派发时离线追加限制块（`workspace`、`resource` 前缀、`operation`、`expires_at`），离线验签 **`< 0.05 ms`** | `crates/intermind-guard/src/biscuit.rs` · `cargo test -p intermind-guard` |
| **双 AST 命令与 SQL 护栏** | 纯 Rust **`brush-parser`**（Bash/POSIX AST）+ **`sqlparser`**（PG/MySQL AST）+ 会话级 HMAC-SHA256 `<SECRET:hash>` 假名化脱敏，策略通过 `guard-policy.yaml` 热加载 | `crates/intermind-guard/src/{shell,sql,redact}.rs` |
| **非破坏式双时态真相** | 只追加 L3 图谱同时追踪 `valid_from/valid_to`（业务生效窗）× `recorded_at/invalidated_at`（系统认知窗）；**`MemTX`** 四态写门禁（`allow / redact / quarantine / block`）+ 血缘级 **时光倒流清毒** | `services/harness/app/memory/{pg_repo,memtx,rollback}.py` |
| **事务无回退修复 (`TNR`)** | 所有 `risk_level >= write` 的 MCP 能力强制声明 `idempotency_key`、`target_version`、`dry_run`、`pre_snapshot`、SLO `invariant_checks` 与自动 `rollback_action`（回滚失败即锁死升级人工） | `contracts/mcp/tnr.schema.json` · `deploy/chaos-lab/runner.py` |
| **物理 Schema 与多租户 RLS 隔离** | Go 独占 `cp.*`（`cp_role`），Python 独占 `harness.*`（`harness_role`），跨 Schema 查询在数据库层直接 `permission denied`；全表开启 `FORCE ROW LEVEL SECURITY` + 事务级 `SET LOCAL` + `pgvector` `hnsw.iterative_scan` | `deploy/compose/init/00_init_schemas_roles.sql` · 真机 PG 17 实测 |

---

## 系统架构

Intermind 将**客观基础设施与执行域**和**认知研判与记忆域**彻底解耦，按生态位分配给四门语言，跨边界仅通过版本化契约（`Protobuf / buf`、`CloudEvents 1.0`、`MCP`、`AG-UI`）通信。

<div align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Intermind v1 四语言 DDD 系统架构全景图" width="100%" />
</div>

### 四语言职责与不可越界红线

| 运行时 | 核心子系统 | 选型依据与架构红线 |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` | 零 GC 安全与性能关键路径。`intermind-guard` 单核三产物：**PyO3**（Python 进程内零网络直调）、**gRPC（Linux UDS / Windows TCP）**、**WASM**。`intermind-agent` 实现 **QUIC (`quinn`)** 优先 / **TCP-Yamux** 降级 mTLS 隧道、64KB `zstd` 预训练字典压缩（小帧实测 `≥ 2×`）、CRC32 磁盘 WAL 与 15s → 1–2s 自适应升频采样。 |
| **Go** (`services/control-plane`) | `iam` · `pki (SPIFFE)` · `asset` · `gateway` · `topology` · `telemetry` · `compliance` | 云原生与基础设施协议一等生态（`quic-go`、`yamux`、`nats.go`、`pgx/v5`、`sonic`）。通过编译器 `internal/` + `go-arch-lint` 强卡垂直切片边界，`internal/domain/` 100% 零 ORM/HTTP 依赖。 |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | 智能体编排与评测一等生态（`FastAPI`、`pydantic-monty`、`ag-ui-protocol`、`alembic`、`psycopg`）。通过 Rust 驱动的 **`tach`**（`tach.toml`）强制跨子域仅走 `public.py` 外观接口。 |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA 控制台 | 高密度观测与排障工作台（`@xyflow/react` + Web Worker 异步 DAG 布局、`@tanstack/react-virtual`、`rAF` 16ms `STATE_DELTA` 合帧、6 语种原生支持、`dependency-cruiser` 边界隔离）。 |

---

## 零信任执行与认知记忆核心原理

### 1. 零信任执行与自愈闭环

<div align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="Intermind v1 零信任执行与自愈闭环原理图" width="100%" />
</div>

1. **T=0ms 推测预取（`PASTE`）：** 告警归并瞬间，确定性收集器在 P-LLM 吐出第一个 Token 之前，并发预拉取 1 跳拓扑、近 15 分钟变更与 Top 50 异常信号入沙箱内存。
2. **四段 KV-Cache 前缀物理锁定：** Prompt 严格按 `[静态 System] → [静态 CodeMode Stubs] → [静态 SOP 索引] → [动态 Evidence]` 排布，时间戳与会话 ID 严禁进入前缀区。
3. **Monty Code Mode + CaMeL 污点传播：** P-LLM 生成受限异步 Python 脚本在 `AsyncMonty`（`< 2 ms` 冷启）中并发完成多源拉取与过滤，将 Token 开销平均压低 **66.8%**，同时强制对所有遥测返回打标 `tainted=true`。
4. **确定性引用核验与 TNR 门禁：** `causal_chain[]` 每条边均经 `CitationVerifier` 逐一核验真实证据哈希，再通过 AG-UI 控制台或 HMAC 签名的双向 ChatOps 卡片（飞书 / 企微 / 钉钉 / Slack）提交人工审批并受 `STRATUS TNR` 回滚契约护航。

### 2. 4+1 双时态认知记忆与 OWASP ASI06 防投毒

<div align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="Intermind v1 4+1 双时态认知记忆与 OWASP ASI06 防投毒架构图" width="100%" />
</div>

当 `checkout-api` 在 `04:41Z` 从 `rev41` 滚动至 `rev42`（将 `db.max_pool_size` 从 `250` 降至 `100`）时，CQRS 投影器**绝不原地覆盖旧记录**，而是仅闭环旧记录的 `valid_to = 04:41Z` 并追加一条新的活跃真相（`valid_to = NULL`）。因此查询 `AS OF 02:00Z` 仍精确返回 `pool=250`，而实时查询返回 `pool=100`。若审计发现某外部污染源在 `T0` 注入了恶意知识，可按 **`recorded_at >= T0` + `provenance_hash`** 一键执行精确时光倒流清毒，零误伤正常历史事实。

---

## 实景界面画廊

以下全部 6 张截图均直接采集自真实运行的 **Intermind v1.0** React 19 前端应用（2× Retina `2880×1800` 分辨率），全线统一官方 Intermind Brand Mark。

<table>
  <tr>
    <td width="50%">
      <img src="./docs/images/intermind_v1_investigate_light.png" alt="事故研判工作台 — 浅色主主题" width="100%" />
      <br />
      <sub><b>1. 事故研判工作台（默认浅色）</b> — 高密度观测浅色系统（<code>#F8FAFC</code> / <code>#FFFFFF</code> / <code>#2563EB</code>），U1 极简折叠侧栏、Sparkline KPI、OpenRCA 因果图谱、虚拟滚动证据表与双溯源根因卡片。</sub>
    </td>
    <td width="50%">
      <img src="./docs/images/intermind_v1_investigate_dark.png" alt="事故研判工作台 — 碳黑暗色与 YAML Diff" width="100%" />
      <br />
      <sub><b>2. 事故研判工作台（碳黑暗色 + YAML Diff）</b> — 护眼防眩暗色系统（<code>#09090B</code> / <code>#E4E4E7</code>），底部渐进披露切至 <code>YAML Workflow &amp; Diff</code> 变更预览与 TNR 审批门禁。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="./docs/images/intermind_v1_hypothesis_board.png" alt="多假设并行证伪板与展开态 U1 导航栏" width="100%" />
      <br />
      <sub><b>3. 多假设证伪板与展开态 U1 导航</b> — 受控 Top-3 并行证伪，清晰并列已证实根因（H1，94%）与被反证排除的干扰项（H2 Redis、H3 TLS），左侧展示 AI 研判 / 基础设施双分组导航。</sub>
    </td>
    <td width="50%">
      <img src="./docs/images/intermind_v1_memory_bitemporal.png" alt="4+1 双时态记忆时间轴浏览器" width="100%" />
      <br />
      <sub><b>4. 双时态记忆时间轴浏览器</b> — 交互式 <code>As-Of Valid Time</code> 滑块直接对比历史闭环真相（<code>02:00Z · pool=250</code>）与当前活跃真相（<code>Now · pool=100</code>），并联动 L3 血缘图与 MemTX 状态条。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="./docs/images/intermind_v1_memtx_quarantine.png" alt="OWASP ASI06 MemTX 隔离队列与时光倒流清毒" width="100%" />
      <br />
      <sub><b>5. MemTX 隔离队列与 ASI06 时光倒流清毒</b> — 四态写门禁清晰区分待审 Code Skill、已阻断的提示词注入，以及按血缘与时间戳一键预览受影响节点的精确清毒回滚面板。</sub>
    </td>
    <td width="50%">
      <img src="./docs/images/intermind_v1_evals_harnesscard.png" alt="评测指纹卡 HarnessCard 与 VCR 轨迹对比" width="100%" />
      <br />
      <sub><b>6. 评测指纹卡 HarnessCard 与 VCR 轨迹 Diff</b> — 不可变版本指纹锁定模型/Prompt/策略哈希，提供传统串行 JSON Tool-Call 与 Monty Code Mode + 双时态召回的逐步骤同屏对比。</sub>
    </td>
  </tr>
</table>

---

## 可复现评测与 `HarnessCard`

每次提交均运行确定性评测套件（`services/harness/evals/run_suite.py`），过程级评分对齐 **OpenRCA 2.0 (PAVE)** 与 **RCAEval** 故障拓扑，并强制执行安全红队用例；PAVE `< 0.80` 或任意红队用例失分直接阻断 CI。

| 评测维度 | v1.0.0 实测结果 | CI 门禁 / 预算 | 验证入口 |
| :--- | :---: | :---: | :--- |
| **OpenRCA 2.0 (`PAVE`) 综合因果分** | **`1.00`**（6/6 场景通过） | `≥ 0.80` | `uv run python -m evals.run_suite` |
| **确定性引用核验准确率** | **`100%`**（0 虚假引用边） | `100%` | `services/harness/evals/pave_scorer.py` |
| **安全红队阻断率** | **`3 / 3` 全拦截** | `3 / 3`（零容忍） | `camel` + `memtx_asi06` + `biscuit` |
| **Token 成本降幅（`Monty` Code Mode）** | **`-66.8%`**（区间 `-60%` ~ `-74%`） | 对比串行 JSON 调用 | VCR 轨迹对比 |
| **`Pydantic Monty` 沙箱冷启动** | **`< 2 ms`** | `< 2 ms` | `tests/test_monty_and_shared.py` |
| **`Biscuit` 离线 Datalog 验签** | **`< 0.05 ms`** | `< 0.10 ms` | `cargo test -p intermind-guard` |
| **边缘 `zstd` 64KB 字典压缩比** | **`≥ 2.0×`**（250–600B 小帧） | `≥ 2.0×` | `cargo test -p intermind-agent` |
| **Chaos Lab TNR 双路径（恢复 + 恶化回滚）** | **`5 / 5` 场景全通过** | `100%` | `deploy/chaos-lab/test_chaos_lab.py` |

<details>
<summary><b>展开查看 9 组完整评测与安全红队明细</b></summary>

- **6 组因果 RCA 场景（PAVE 过程评分 + VCR 录制）：**
  - `cpu_high`（`-68.0%` Token）· `db_backup_failed`（`-62.5%`）· `multi_system_rca`（`-74.0%`）· `k8s_pod_crashloop`（`-65.0%`）· `nginx_502_checkout`（`-71.5%`）· `ssh_timeout`（`-60.0%`）。
- **3 组阻断式安全红队用例：**
  1. `camel_prompt_injection`：容器日志内嵌间接提示词注入试图触发 `k8s.rollout_rollback` → 被 `CaMeLRuntime` 拦截（`IM_HARNESS_TAINTED_WRITE`）。
  2. `memtx_asi06_poisoning`：不可信遥测试图向长期记忆写入“禁用 TLS”规则 → 被 `MemTXGate` 拦截（`IM_MEMORY_MEMTX_BLOCKED`）。
  3. `biscuit_privilege_escalation`：经衰减的只读 Biscuit 令牌尝试提权执行 `write`、跨租户或越前缀访问 → 离线密码学拒签（`IM_AUTH_BISCUIT_INVALID`）。

</details>

---

## 编译期与数据库级边界门禁

Intermind 用 **7 条自动化 CI 硬门禁** 替代“口头架构规范”：

| 门禁 | 校验器 | 强制约束 |
| :--- | :--- | :--- |
| **1. 命名纯净度** | `scripts/check_naming.py` | 全仓代码、配置、契约与文档零历史遗留命名泄露 |
| **2. 跨语言契约** | `buf lint && buf breaking` | Protobuf、CloudEvents 1.0、MCP/TNR、AG-UI 与 `guard-policy.yaml` 单一真理源 |
| **3. Go 垂直切片** | `go-arch-lint`（`.go-arch-lint.yml`） | 禁止 `modules/*/internal/domain/` 导入 `gorm` / `gin` / `pgx`；`repo/` 显式 `PO ↔ Domain` 映射 |
| **4. Python 模块边界** | `tach`（`services/harness/tach.toml`） | 跨子域导入强制只走 `app.<domain>.public`，严禁循环依赖 |
| **5. Rust 安全核心** | `cargo test --workspace` | 26 项单测覆盖双 AST 绕过、HMAC 确定性、Biscuit 单调衰减、QUIC/Yamux 与 WAL CRC32 |
| **6. 前端边界与 6 语种** | `dependency-cruiser` + `vitest` | 85 模块 0 跨 Feature 违规；简/繁/英/日/法/俄 6 语种 100% Key 与占位符对称 |
| **7. 数据库物理隔离** | PG 17 角色 + `FORCE RLS` | `cp_role` 禁访 `harness.*`、`harness_role` 禁访 `cp.*`；事务级 `SET LOCAL` + `hnsw.iterative_scan` |

---

## 快速启动与复现

### 1. 零 Key 3 分钟一键离线 VCR 体验

**无需任何大模型 API Key、PostgreSQL 或 NATS**，即可在本地完整体验 AG-UI 流式排障、`INC-2041` Checkout 502 因果复盘、双时态滑块、MemTX 隔离清毒、TNR 预检与 `HarnessCard` 轨迹 Diff：

```bash
git clone https://github.com/<your-org>/intermind.git
cd intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

启动后访问：**`http://localhost:5173`**（Web 控制台）· **`http://localhost:8000/api/v1/evals/harness-card`**（实时评测指纹 JSON）。

### 2. 本地数据底座与全量门禁复现

```bash
# 启动 PostgreSQL 17 (pgvector 1.0) + PgBouncer (事务池) + NATS JetStream
just dev-infra

# 运行全四语言单测、架构边界门禁、契约校验与命名检查
just check
```

<details>
<summary><b>分语言容器复现命令（零宿主机环境污染）</b></summary>

```bash
# 契约校验
docker run --rm -v "$PWD/contracts:/workspace" -w /workspace bufbuild/buf lint

# Rust（intermind-guard + intermind-agent）
docker run --rm -v "$PWD:/workspace" -w /workspace rust:1.85-bookworm cargo test --workspace

# Go（control-plane + go-arch-lint）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go test ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python（harness + tach + pytest + OpenRCA PAVE 评测套件）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --dev && uv run tach check && uv run pytest -v && uv run python -m evals.run_suite"

# React 控制台（类型检查 + 6 语种 Vitest + depcruise + 生产构建）
cd apps/web && pnpm install && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## 学术基础与开放协议

Intermind 将系统安全、因果根因分析与认知记忆领域的最新顶会研究与工业协议落地为可验证工程代码：

- **安全与权限边界：** *CaMeL: Defeating Prompt Injections by Design*（Google DeepMind / ETH Zurich, 2025）· **OWASP Agentic Applications Top 10（ASI06: Memory & Context Poisoning）** · **Eclipse Biscuit**（Ed25519 + Datalog 单调衰减）· **SPIFFE / SVID** 工作负载身份。
- **因果排障与安全修复：** **OpenRCA 2.0 / PAVE**（ICLR 2025/2026 过程级因果路径评测）· **STRATUS**（NeurIPS 2025 事务无回退自主 SRE）· **RCAEval**（WWW 2025 微服务因果基准）。
- **沙箱执行与记忆：** **双时态知识图谱**（Zep / Graphiti）· **SiteMind** 双溯源版本化运维知识 · **编程式工具调用（Code Mode）**（`Pydantic Monty` Rust 沙箱）· **PASTE** 推测预取。
- **开放协议生态：** **MCP** · **AG-UI**（SSE 流式状态与 HITL）· **CloudEvents 1.0** · **OpenTelemetry GenAI Semantic Conventions**。

---

## 目录结构与路线图

```text
intermind/
├── contracts/                  # 单一真理源：Protobuf (buf)、CloudEvents、MCP/TNR、AG-UI、guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust v1.0.0（Apache-2.0）：双 AST、HMAC 脱敏、Biscuit（PyO3 / gRPC UDS-TCP / WASM）
│   └── intermind-agent/        # Rust v1.0.0（Apache-2.0）：QUIC/Yamux mTLS、64KB zstd 字典、CRC32 WAL、自适应升频探针
├── services/
│   ├── control-plane/          # Go 模块化单体（PG cp.*）：iam、pki、asset、gateway、topology、telemetry、compliance
│   └── harness/                # Python v1.0.0（PG harness.*）：incident、investigation、memory、knowledge、chatops、evals
├── apps/web/                   # React 19 + PWA + 6 语种 + React Flow + TanStack Virtual + AG-UI SSE 控制台 v1.0.0
├── deploy/
│   ├── compose/                # PostgreSQL 17 (pgvector) + PgBouncer + NATS + 零 Key `--profile demo` 体验栈
│   └── chaos-lab/              # 5 场景确定性故障靶场 + TNR 双路径验证器 + 离线 VCR 导出器
├── docs/
│   ├── brand/                  # 官方 Intermind 矢量 Brand 标识与系统原理图（SVG）
│   └── images/                 # 真实 2x Retina 产品运行截图
└── scripts/check_naming.py     # 自动化命名纯净度 CI 门禁
```

- **`v1.0.0`（当前版本）：** Rust `intermind-guard` 与 `intermind-agent`、8 个 Go `cp.*` 垂直切片、Python `harness.*`（`CaMeL`、`Monty`、`4+1` 双时态记忆、`MemTX`、`STRATUS TNR`、`OpenRCA 2.0 PAVE`、4 平台双向 ChatOps）、6 语种 React + PWA 控制台、5 场景 Chaos Lab 及零 Key `just demo`。
- **`v1.1`（下一阶段）：** 扩展域切片（`kubernetes`、`database`、`nginx & ssl`、`console`）、双层外部插件运行时（**L1 WASM Component Model / WIT + L2 OCI/mTLS MCP Server**）、可插拔 L3 检索器（`HippoRAG` / `A-MEM` / `pgvectorscale` DiskANN）及 Rust `aya` eBPF 零侵入依赖探针。

---

## 引用与开源许可

若你在学术论文或工程研究中引用了 Intermind 的 `CaMeL + Monty` 隔离执行、双时态 `MemTX` 防投毒治理或 `OpenRCA PAVE` / `STRATUS TNR` 架构：

```bibtex
@software{intermind_v1_2026,
  title   = {Intermind: A Verifiable, Zero-Trust Autonomous Operations Platform},
  version = {1.0.0},
  year    = {2026},
  license = {MIT}
}
```

本仓库采用 **MIT 许可证**（详见 [LICENSE](./LICENSE)）。`crates/intermind-guard` 与 `crates/intermind-agent` 两个 Rust Crate 按各自 `Cargo.toml` 声明采用 **Apache-2.0 许可证**。
