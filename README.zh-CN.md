<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind — 零信任全栈 AIOps 平台" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">零信任全栈 AIOps 平台：统一多平台运维底座与可验证自主排障</h3>

<p align="center">主机 · K8s · 数据库 · Nginx · 网关 · 控制台 &nbsp;|&nbsp; 因果根因定位 · 双时态记忆 · 自动回滚修复</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp; <b>简体中文</b>
</p>

<p align="center">
  <a href="#核心能力">核心能力</a> &nbsp;·&nbsp;
  <a href="#界面实景">界面实景</a> &nbsp;·&nbsp;
  <a href="#快速开始">快速开始</a> &nbsp;·&nbsp;
  <a href="#架构与关键设计">架构设计</a> &nbsp;·&nbsp;
  <a href="#实测基准与校验">实测基准</a> &nbsp;·&nbsp;
  <a href="#特别鸣谢">特别鸣谢</a>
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

**Intermind** 是一套面向生产环境的**全栈 AIOps（智能运维）平台**——从边缘探针、专网隧道、多平台基础设施纳管（主机、Kubernetes、PostgreSQL/MySQL/Redis、Nginx/TLS、Web 诊断台与 4 平台 ChatOps）到 AI 因果排障与安全自愈，在统一架构下全链路打通，并针对生产级安全、记忆漂移与变更风险做了系统层深度优化。

把大模型接进 AIOps 排障，踩坑往往不是因为模型不够聪明，而是工程边界没立住。容器日志里混进一条间接提示词注入，就可能顺着工具调用改掉线上配置；凌晨 04:41Z 发版把连接池从 250 改到 100，普通向量库原地覆盖之后，白天复盘 02:00Z 的故障已经查不到当时真实的运行状态；至于只丢出一个根因服务名、既查不到证据哈希也没有回滚预案的结论，值班工程师根本不敢点执行。

Intermind 把这些约束移出 System Prompt，直接落到代码与数据库层：Rust 做双语法树、Biscuit 离线验签与纯 Rust Wasm 沙箱，Python 编排层对接任意 OpenAI 兼容模型（OpenAI、DeepSeek、Qwen、vLLM、Ollama）并运行污点隔离代码沙箱，PostgreSQL 17 按独立角色强制行级隔离，任何状态变更都绑定前置快照、幂等指纹与指标回滚校验。

<p align="center">
  <img src="./docs/images/intermind_v1_investigate_dark_zh.png" alt="Intermind 事故研判工作台（碳黑暗色）：因果拓扑、YAML 变更 Diff、根因引用核验与 TNR 审批门禁" width="100%" />
</p>
<p align="center"><sub>事故研判工作台（碳黑暗色）——因果传播拓扑、部署 YAML 变更对比、经哈希核验的根因结论，以及底部固定的 HITL + TNR 审批回滚门禁。</sub></p>

---

## 核心能力

<table>
  <tr>
    <td width="33%" valign="top">
      <b>控制流与数据流隔离</b><br /><br />
      外部日志与遥测按来源强制打标 <code>tainted=true</code>。带污点的数据无法流入写工具参数，非只读执行必须核验服务端签发的一次性 HITL 审批令牌。
    </td>
    <td width="33%" valign="top">
      <b>Rust 双 AST、Biscuit 与 Wasm 沙箱</b><br /><br />
      Shell 与 SQL 经纯 Rust AST 校验，拦截算术命令替换、通配符路径、副作用 SQL 函数与嵌套锁。Ed25519 Biscuit 离线验签 <code>~145 µs</code>；纯 Rust <code>wasmi</code> 微插件端到端冷启动 <code>71 µs</code>。
    </td>
    <td width="33%" valign="top">
      <b>预热代码沙箱与多模型接入</b><br /><br />
      主规划模型将多源取证打包进预热的 <code>Pydantic Monty</code> 沙箱池一次执行（中位 <code>1.4 ms</code>），原生兼容 OpenAI、DeepSeek、Qwen、Kimi、vLLM 与本地 Ollama，也支持零 Key 离线回放。
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>只追加的双时态认知记忆</b><br /><br />
      同时记录业务生效窗与不可变系统时间版本，拒绝乱序旧事件覆盖新状态。<code>MemTX</code> 经 NFKC 与递归脱敏把关写入，按血缘时光清毒时完整保留历史可重建性。
    </td>
    <td width="33%" valign="top">
      <b>可插拔检索器与睡眠整合</b><br /><br />
      同一 <code>MemoryRetrieverPort</code> 端口可按需切换混合检索、缓存图 <code>HippoRAG</code> PPR（N=800 约 <code>6 ms</code>）与倒排索引 <code>A-MEM</code>，配合离线 <code>SleepConsolidationWorker</code> 沉淀长期经验。
    </td>
    <td width="33%" valign="top">
      <b>HITL + TNR 事务回滚契约</b><br /><br />
      写动作强制校验服务端前置快照、并发单飞锁、请求指纹幂等（参数错配返 409）与 NaN fail-closed SLO 指标观察，恶化或异常即自动回滚。
    </td>
  </tr>
</table>

---

## 界面实景

以下 6 张截图采自真实运行的 **Intermind** React 19 中文界面（`2880×1800`，2× Retina），支持基于 `Last-Event-ID` 的实时 AG-UI SSE 流式推送与零 Key 离线回放，原生内置 6 种语言。

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light_zh.png" alt="事故研判工作台（浅色）：KPI 趋势、因果路径画布、虚拟滚动证据表与双溯源结论" width="100%" /><br />
      <sub><b>事故研判工作台（浅色）</b> —— 默认高密度浅色主视图，同屏呈现关键指标、因果传播路径、虚拟滚动证据表与双溯源根因结论。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark_zh.png" alt="事故研判工作台（碳黑暗色）：YAML 工作流与部署变更 Diff" width="100%" /><br />
      <sub><b>碳黑暗色与 YAML Diff</b> —— 低眩光暗色视图，底部切到渐进披露的部署 Diff 对比与固定审批门禁。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board_zh.png" alt="假设看板：Top-3 并行证伪与展开态左侧双分组导航" width="100%" /><br />
      <sub><b>假设看板与分组导航</b> —— 并列展示已证实根因（H1，94%）与被反证排除的干扰假设（H2 Redis、H3 TLS），左侧展开研判 / 基础设施双分组导航。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal_zh.png" alt="双时态记忆时间轴：对比历史已闭环真相与当前生效真相" width="100%" /><br />
      <sub><b>双时态记忆浏览器</b> —— 拖动业务时间滑块直接对比历史状态（<code>02:00Z · pool=250</code>）与当前状态（<code>Now · pool=100</code>），底部联动血缘与写门禁摘要。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine_zh.png" alt="MemTX 隔离队列与 OWASP ASI06 时光倒流清毒预演" width="100%" /><br />
      <sub><b>MemTX 隔离队列与时光清毒</b> —— 区分待人工复核的代码技能与已拦下的注入载荷，支持按时间戳和血缘哈希一键预演批量作废范围。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard_zh.png" alt="评测指纹卡 HarnessCard 与 VCR 轨迹并排对比" width="100%" /><br />
      <sub><b>评测指纹卡与 VCR 轨迹 Diff</b> —— 用带 HMAC 签名的指纹锁定版本配置，同屏对照串行 JSON 调用与 Monty 代码模式的逐步差异。</sub>
    </td>
  </tr>
</table>

---

## 快速开始

### 1. 零 Key 3 分钟本地启动

`--profile demo` 在 `127.0.0.1` 启动 `harness-demo` 与 `web-demo`，无需预先准备 PostgreSQL、NATS 或任何大模型 API Key：

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- Web 控制台：`http://127.0.0.1:5173`
- 签名评测指纹 JSON：`http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. 接入 PostgreSQL 17、NATS 与真实模型

拉起完整数据底座并接入任意 OpenAI 兼容模型接口（OpenAI、DeepSeek、Qwen、vLLM 或本地 Ollama）：

```bash
# 在 127.0.0.1 启动 PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# 配置在线模型（可选；未设置 API Key 时自动使用零 Key 确定性规划器）
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

<details>
<summary>使用容器分语言复现全量校验</summary>

```bash
# 全仓命名校验与跨语言契约校验
python3 scripts/check_naming.py
docker run --rm -v "$PWD/contracts:/workspace" -w /workspace bufbuild/buf lint

# Rust（intermind-guard + intermind-agent + intermind-plugin-host）
docker run --rm -v "$PWD:/workspace" -w /workspace rust:1.85-bookworm cargo test --workspace

# Go（控制面竞态单测 + go-arch-lint）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python（tach 模块边界 + pytest + OpenRCA PAVE 评测套件）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -v && uv run python -m evals.run_suite"

# 混沌靶场
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# 前端控制台（类型检查 + 6 语种 Vitest + dependency-cruiser + 生产构建）
cd apps/web && pnpm install --frozen-lockfile && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## 架构与关键设计

Intermind 将**基础设施控制面**与**认知研判记忆面**拆分部署。两边仅通过版本化契约（`Protobuf`、`CloudEvents 1.0`、`MCP`、`AG-UI`）通信，入口统一校验签名 Bearer Token，PostgreSQL 17 按独立 `NOBYPASSRLS` 角色隔离（`cp_role` ⊥ `harness_role`），跨 Schema 或直接读取子分区在数据库引擎层即返回 `permission denied`。

<p align="center">
  <img src="./docs/brand/intermind-architecture.zh-CN.svg" alt="图 1：Intermind 系统架构与隔离边界" width="100%" />
</p>

| 运行时 | 负责模块 | 选型考量 |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | 安全与边缘关键路径要求低延迟和内存安全。`intermind-guard` 编出 **PyO3**、**gRPC（UDS/TCP）** 与 **WASM**；`intermind-plugin-host` 基于纯 Rust `wasmi` 运行零文件/零网络 L1 微插件；`intermind-agent` 负责 QUIC / TCP-Yamux 双向 mTLS、64 KB `zstd` 字典压缩、分段 WAL 与零侵入连接拓扑发现。 |
| **Go** (`services/control-plane`) | `iam` · `pki` · `asset` · `gateway` · `topology` · `telemetry` · `compliance` · `kubernetes` · `database` · `nginx` · `console` · `plugin` | 云原生网络与基础设施生态成熟（`quic-go`、`yamux`、`nats.go`、`pgx/v5`）。统一签名 Token 中间件、编译器 `internal/` + `go-arch-lint`、邻接表拓扑索引、后台 Outbox Relay 与实时 QUIC/Yamux mTLS 网关。 |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | 智能体编排、`Pydantic Monty` 沙箱、OpenAI 兼容多模型接入、`HippoRAG`/`A-MEM` 检索与评测生态完整。跨模块导入经 `tach` 约束只走 `public.py`。 |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA 控制台 | 路由级懒加载与按需语种拆包（入口 `139 kB` / gzip `40.2 kB`，`pnpm audit` 0 漏洞）、`@xyflow/react` + Web Worker 拓扑布局、`@tanstack/react-virtual` 虚拟表格、内存态 Bearer 会话鉴权、两步 TNR 提案审批与管理员对账卡片、`HarnessCard` 评测溯源横幅、实时 AG-UI SSE、Web Vitals 与 `ErrorBoundary`，原生内置 6 语种。 |

### 零信任执行与事务无回退闭环

<p align="center">
  <img src="./docs/brand/intermind-security-loop.zh-CN.svg" alt="图 2：零信任控制流隔离与事务无回退（TNR）执行闭环" width="100%" />
</p>

- **T=0ms 推测预取（`PASTE`）：** 告警归并后，确定性收集器在主模型输出第一个 Token 之前并发拉取 1 跳拓扑、近 15 分钟发布记录与 Top 50 异常信号。
- **前缀缓存锁定：** Prompt 严格按 `[系统设定] → [沙箱接口声明] → [SOP 目录] → [动态证据]` 排布，易变时间戳与会话 ID 放尾部。
- **预热沙箱 + 污点拦截：** 批量只读取证在预热的 `AsyncMonty` 池（中位 `1.4 ms`）内完成。外部遥测统一标记 `tainted=true`，带污点的值流入写工具前必须经服务端签发的一次性 HITL 审批令牌放行。
- **哈希引用核验与自动回滚（`STRATUS TNR`）：** 因果边逐一校验权威证据的 SHA-256 哈希与来源，通过后推至控制台或经 HMAC 签名的双向 ChatOps 卡片（飞书、企微、钉钉、Slack）。变更下发强制绑定前置快照、单飞锁、请求指纹幂等（冲突返 409）与 NaN fail-closed 指标观察，恶化或异常即自动回滚。

### 4+1 双时态认知记忆与防投毒治理

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.zh-CN.svg" alt="图 3：4+1 双时态认知记忆与 OWASP ASI06 写入防投毒治理" width="100%" />
</p>

当 `checkout-api` 在 `04:41Z` 从 `rev41` 滚动到 `rev42`（将 `db.max_pool_size` 从 `250` 改为 `100`）时，投影器给旧行补上 `valid_to = 04:41Z` 并拒绝乱序旧事件覆盖，随后追加新行（`valid_to = NULL`）。按 `AS OF 02:00Z` 查历史仍返回 `pool=250`，查当前返回 `pool=100`。

写路径上，所有候选记忆均经过 `MemTX` 四态门禁（`allow / redact / quarantine / block`），先做 NFKC 与零宽字符归一、递归检查嵌套字典中的凭据与注入，并绑定 SHA-256 `provenance_hash`。时光清毒通过追加失效版本完成，不原地篡改旧系统时间快照，保证审计历史完整可重建。

---

## 实测基准与校验

以下数据均在 Docker Linux/amd64 环境下实测，并由 `.github/workflows/ci.yml` 持续校验：

| 指标 | `v1.13.0` 实测 | 门禁 / 目标 | 验证入口 |
| :--- | :---: | :---: | :--- |
| **`wasmi` L1 Wasm 冷启动与 3-op WIT ABI** | **`61.1 µs`** 中位（`p95 144 µs`，`wasmi 0.41.3`） | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` 预热沙箱池** | **`0.56 ms`** 中位（`p95 0.96 ms`，启动预热） | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` 衰减令牌验签与 HTTP 桥接** | **`~95 µs`** 中位（`p95 145 µs`） | 离线 Ed25519 | `cargo test -p intermind-guard --release` |
| **边缘 `zstd` 64 KB 字典压缩** | **`4.98×`**（压缩 `2.73 µs`） | `≥ 2.0×` | `cargo test -p intermind-agent` |
| **分段 WAL（3k × 300 B / 256 KiB）** | **`4.80 ms`** Release（独占 `.wal.lock`） | O(1) 淘汰 | `cargo test -p intermind-agent --release` |
| **缓存 `/api/v1/evals/harness-card`** | **`0.90 ms`** 中位 | `< 100 ms`（`ETag`） | `pytest tests/test_v11_audit_hardening.py` |
| **`AMem` / `HippoRAG`（N=800 事实）** | **`13.1 ms`** / **`10.9 ms`**（DB revision + LRU） | 索引加速召回 | `pytest tests/test_v11_audit_hardening.py` |
| **Go 联邦拓扑 1 跳查询（100k 星形图）** | **`4.18 ms`**（上限 `≤ 8` 跳 / `≤ 500` 节点） | `< 50 ms` | `go test -race ./modules/topology/...` |
| **前端入口包体积与依赖审计** | **`139 kB`**（gzip `40.2 kB`，`pnpm audit` 0 漏洞） | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |
| **回归、盲测、混沌与红队评测套件** | **VCR `12/12` · 盲测 `5/5` · 混沌 `8/8` · OWASP 红队 `100/100`** | `≥ 0.85` / `100%` | `evals.run_suite` / `blind_runner` / `chaos_benchmark` / `redteam_benchmark` |
| **9 服务全栈生产冒烟与 K8s/Nginx 自动回滚** | **`18 / 18` 9 服务全栈 + K8s 与 Nginx 实时自动回滚** | 非 root + `cap_drop` | `scripts/e2e_smoke.py`, `scripts/e2e_live_tnr.py` |

<details>
<summary>查看 9 项自动化 CI 校验（定义于 <code>.github/workflows/ci.yml</code>）</summary>

| 校验项 | 工具 | `v1.37.0` 结果 |
| :--- | :--- | :--- |
| **1. 命名、公开合规、契约与 L2 插件** | `check_naming.py` + `check_public_hygiene.py`（`9`）+ L2 MCP（`24`）+ `buf lint` | 0 命名与公开泄露违规（`SECURITY.md`/`CONTRIBUTING.md` 齐全）；**33 通过**；Protobuf 与 RFC 8785 UTF-16 黄金向量通过 |
| **2. Compose、密钥、数据集、镜像与 SBOM** | `docker compose config` + `validate_env.py`（`12`）+ `fetch_datasets.py`（`8` + `--verify`）+ `check_dockerfiles.py`（`8`）+ `generate_sbom.py`（`4` + `--check`）+ SPDX 门禁 | Base-only、`upgrade-v16` 与 Overlay `full` 15 互异密钥 fail-closed（含 `INTERMIND_GUARD_HMAC_KEY` 十六进制解码字节校验）；**32 通过**；16/16 内置 `Loghub-2k`（**24,000 行**，12 系统）及 `RCAEval`/`OpenRCA`/`AIOpsLab`/`ITBench` 清单校验通过；4/4 生产 Dockerfile 合规；CycloneDX 1.5 SBOM（`v1.37.0`、**773/773 = 100%** SPDX、零强传染性 Copyleft） |
| **3. Rust 工作区** | `cargo test --workspace --locked`（`RUSTFLAGS="-D warnings"`） | **204 通过**（`guard` 102：MySQL `#` 注释与 GNU `grep` 前缀缩写防护、`MAX_SHELL_NESTING_DEPTH=32`、gRPC 超时/256 KiB 上限/保活、有界 HTTP 503 信号量、生产禁 `INTERMIND_DEV_ALLOW_REQUEST_PUBKEY`、WASM fail-closed、Unix `SIGTERM`；`plugin-host` 27：`start()` `OutOfFuel` 计次 + 1,000 组 Wasm 模糊测；`agent` 75：IPv6 UTF-8 切片 Panic 修复、有界 `seen`/`decode_batch`、Yamux/控制流超时与防饥饿 `select!` 泵） |
| **4. Go 控制面** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` + 原生模糊测试 | **72 个可测包通过**（`-race`，`modules/` **100%** 覆盖 + 迁移 `00013` 打通 PG 17 审计哈希链与 `cp.svid_revocations`、QUIC/Yamux mTLS 握手实时吊销校验、Yamux 10s 握手超时与 64 并发工作池、NATS 启动日志脱敏、`PgOutboxStore` 有界映射与 `MarkFailed` 错误传播）；`OK` |
| **5. Python 研判、红队、数据集与真机联动** | `tach` + `pytest` + `evals`（`redteam_benchmark` + `dataset_benchmark` + 混沌 + 评测 + 盲测）+ 真机 PG 17/Guard | 全模块通过；**712 实机全通过**（696 离线 + 14 PG 17 + 2 Rust Guard）；`(workspace_id, incident_id)` 全链路租户隔离封堵 TNR/SSE/ChatOps 跨租户读写、PG 回滚同步标记 `quarantined`/`blocked`、`SleepConsolidationWorker` 接入 `MemTXGate`、`?monty_code=` 权限收口、安全响应头 + 开发 CORS + 诚实 `ephemeral_dev` 溯源；**100/100** OWASP 红队、**五大开源基准**、**8/8** 混沌（`PAVE 1.00`）、**12/12** 评测、**5/5** 盲测 |
| **6. 混沌靶场** | `pytest deploy/chaos-lab` | **31 通过**（8 场景含 `k8s_oomkill_memory_leak` 与 `pg_connection_pool_exhaustion` 恢复 + 恶化自动回滚双路径） |
| **7. 前端与 6 语种** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 通过**（25 测试文件 + `vite.config.ts` 开发代理对齐 Nginx）；`pnpm audit` **0 漏洞**；112 模块 0 违规；入口 `144 kB`（gzip `41.6 kB`） |
| **8. 真机 PG 17 与 NATS 集成（CI）** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` **13** Go（`00001..00013`）+ 6 Alembic 迁移、真机 PG 17 `VerifyAuditChain` 与 Go 实机测试、双向 Go↔Python UTF-16 JCS Wire 验签、实时 NATS JetStream、14 项 Python PG 17 测试 |
| **9. 跨进程实时 Guard 与 K8s/Nginx TNR（CI）** | 真实 Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness + K8s/Nginx/PromQL | 2/2 实时 Rust Guard 测试 + 三服务实时 `/metrics` + 真实 TCP Path A（K8s 恢复）、Path B（K8s 自动回滚）与 Path C（Nginx 磁盘按字节自动回滚，`simulated=false`） |

</details>

---

## 仓库结构与后续计划

<details>
<summary>查看仓库目录结构</summary>

```text
intermind/
├── .github/workflows/ci.yml    # 9 任务 CI 流水线（Rust / Go / Python / Chaos Lab / Web / Compose / 真机 PG 17+NATS / 实时 TNR 自动回滚）
├── contracts/                  # Protobuf (buf)、CloudEvents 1.0、MCP/TNR、AG-UI、WIT、guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust：双 AST、HMAC 脱敏、Biscuit（PyO3 / gRPC / WASM）
│   ├── intermind-plugin-host/  # Rust：纯 Rust wasmi L1 微插件沙箱（Fuel/内存/SHA-256）
│   └── intermind-agent/        # Rust：QUIC/Yamux mTLS、64KB zstd 字典、分段 WAL、拓扑发现
├── services/
│   ├── control-plane/          # Go（PG cp.*）：12 个模块、签名认证、邻接拓扑索引、Outbox Relay、QUIC 网关
│   └── harness/                # Python（PG harness.*）：CaMeL、预热 Monty 池、OpenAI 兼容 LLM、双时态记忆、TNR
├── plugins/
│   └── l2-finops-billing-mcp/  # 外部 L2 MCP 插件参考实现（云账单连接器）
├── apps/web/                   # React 19 + PWA + 按需 6 语种 + Bearer 鉴权 + 实时 AG-UI SSE + Web Vitals（入口 130 kB）
├── deploy/
│   ├── compose/                # 多阶段非 root Dockerfiles、127.0.0.1 Compose（demo 与 dev 分离）、Nginx
│   └── chaos-lab/              # 5 场景确定性故障靶场 + TNR 双路径验证器 + 离线 VCR 导出器
├── docs/
│   ├── brand/                  # 官方矢量标识与中英双语系统原理图（SVG）
│   └── images/                 # 中英双语 2x Retina 实景运行截图
└── scripts/check_naming.py     # 全仓命名一致性 CI 校验
```

</details>

- **`v1.0.0`：** 完成 Rust、Go、Python 与 React 基础架构、双时态记忆、TNR 契约与零 Key 演示。
- **`v1.1.0`：** 扩展 Go 基础设施模块（`kubernetes`、`database`、`nginx`、`console`、`plugin`）、纯 Rust `wasmi` L1 插件宿主、L2 FinOps 参考插件、可插拔 `HippoRAG` / `A-MEM` 检索器、`SleepConsolidationWorker`、OpenAI 兼容多模型与实时 AG-UI SSE 链路、7 任务 GitHub Actions CI，以及全仓安全与性能加固。
- **`v1.2.0`：** 落地持久化 PostgreSQL `FOR UPDATE SKIP LOCKED` Outbox Relay（`00005`）、原生 Go 驱动（`KubeRESTClient`、实时 `LiveTLSInspector` + `nginx -t`、只读事务 `PGReadOnlyInspector`）、Rust `guard-server` HTTP/JSON 桥接、`wasmi` 线性内存 JSON ABI（`json_alert_normalizer`）、双栈 IPv4/IPv6 拓扑发现、Prometheus `/metrics`、盲测 Held-Out 评测、真机 PG 17 集成测试套件，以及前端实时双时态滑块与多域资产 API 联动。
- **`v1.3.0`：** 落地多集群联邦拓扑与跨集群爆炸半径扩散（`00006_cp_federated_clusters.sql` + 真机 PGX 持久化仓储）、Rust `guard-server` Biscuit 在线验签接口与 Python 异步 HTTP/UDS `RustGuardClient`、3 操作完整 WIT 线性内存 Wasm 插件契约、Linux `aya` eBPF 内核能力探针、5 场景跨集群盲测 Held-Out 评测，以及前端多集群联邦纳管视图。
- **`v1.4.0`：** 落地多地域 Active-Active 租约与单调 Epoch Fencing 故障切换（`00007`）、RLS 安全的两阶段 PG Outbox 认领租约（`00008`）、Go 全路由 RBAC 与固定模板数据库探测隔离、Ed25519 签名 eBPF CO-RE 字节码校验、Rust Shell/SQL 全 AST 加固 + `wasmi 0.41.3`（解决 `CVE-2025-66627`）+ WAL 独占锁、真机 PG 17 只追加双时态版本（`0003`）+ 双人分离 TNR 审批 + 零答案泄露混沌基准，以及前端 Bearer 会话鉴权与静态 Vite 环境变量内联。
- **`v1.5.0`：** 落地跨 Worker PostgreSQL 17 持久化 TNR 账本 / 提案 / 事故表（`0004` + `FORCE RLS`）、真渐进式 AG-UI SSE 流式推送、NATS 鉴权与 HMAC CloudEvent 验签、Go Gateway 吊销即断流 + 完整私有 CIDR SSRF 防护 + Console HMAC 会话链 + 生产 fail-closed 校验、7 服务四语言非 root `--profile full` Compose、CI 内置真机 PG 17 集成任务、React `ErrorBoundary` 与 [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md)。
- **`v1.6.0`：** 实装 HTTP 实时 `ControlPlaneTNRExecutor` 与 `PrometheusSLOObserver`、Go `compliance`/`console`/`kubernetes` 快照 PGX 持久化（`00009` + `/livez`）、前端 5 语种按需懒加载入口减重 **52%**（`126 kB`）、零依赖 Web Vitals 与 `pnpm audit` **0 漏洞清零**。
- **`v1.7.0`：** 统一 Go↔Python Canonical v2 CloudEvent HMAC 签名并通过共享 `contracts/cloudevents/signing_golden_vectors.json` 字节级互认、`PrometheusSLOObserver` 严格 fail-closed 消除伪健康常量、PG 17 TNR `lease_epoch` 围栏（`0005`）、`--migrate-only` 与 `migrate-cp`/`migrate-harness` 一次性 Compose 迁移服务（`00010`）+ `docker-compose.full.yml` 必填密钥覆盖与 `.env.example`、K8s 工作空间↔命名空间授权绑定、Outbox 重启自动发现与 JetStream 保留上限、事务内故障切换幂等与 Console `FOR UPDATE` 行锁、Rust `query_to_xml*`/`SHOW WHERE`/备份云凭据/相对 `grep -R`/UTF-8 Bearer 鉴权加固、前端两步 `proposal → approval → execute` 交互与内存态 Token + `/metrics` 代理校验，以及 CI 内置 `pnpm audit` 门禁。
- **`v1.8.0`：** 打通 Go↔Python 真实 Wire CloudEvents 1.0 顶层 `im_event_sig` 与保留纳秒原始 JSON 的验签互认、拆分 `cp_migrator` Schema 属主（运行态 `cp_role` 仅保留 DML 权限且经真机反证无法关闭 RLS）并支持 `v1.6 → v1.8` 幂等原地升级、以 `cp.outbox_pending_workspaces` 触发器 + `NULLIF` RLS 策略（`00011`）彻底解决 `cp_role` 下 Outbox 重启发现、新增 PG 17 TNR `execution_started_at` / `reconciliation_required` 至多一次外部变更围栏（`0006`）与 dry-run SLO 预检 fail-closed、升级 128-bit K8s 命名空间隔离与默认模拟器鉴权 + 占位密钥启动拦截、加固 Rust `ts_stat`/`ts_rewrite`/复制函数拦截 + 复合键/多词凭据脱敏 + 允许只读 `/etc/ssh/sshd_config`、修正 `edoburu/pgbouncer:v1.23.1-p3` 镜像标签并完善 `scripts/e2e_smoke.py` 鉴权与全栈冒烟。
- **`v1.9.0`：** 在 Go 与 Python 两侧落地 RFC 8785（JCS）规范化 JSON 签名，彻底消除 `U+2028`/`U+2029` 与浮点（`1e20`/`1e-7`/`-0.0`/`1.0`）跨语言验签边界差异并修复 typed-model 纳秒截断陷阱（CI 双向真实进程互验）；落地真实 `v1.6` 旧库 `cp_role → cp_migrator` 属主交接脚本（`01_upgrade_v16_ownership.sql`）与 `SECURITY DEFINER` Outbox 回填并在隔离 PG 17 真机验证；新增 Outbox 游标分页（`00012`）实测 150 陈旧指针零饥饿；开放仅 `admin` 可调用的 `POST /api/v1/remediation/tnr/{idempotency_key}/reconcile` 运维对账接口与可配置 `INTERMIND_TNR_TIMEOUT_MS`（默认 15s）；加固 `CitationVerifier` 跨命名空间与双端接地校验；全三语言（Go/Python/Rust）统一 ≥32 字节高熵密钥校验 + Base-only `--profile full` fail-closed + `scripts/validate_env.py`；补充 Rust `pg_logdir_ls`/`load_extension`/Shell 配置文件封禁、确定性 CycloneDX 1.5 SBOM（`docs/compliance/sbom.cdx.json`）、确定性 `go-arch-lint`，以及 CI 实时 NATS JetStream + 全 9 项 Go PG 17 真机集成校验。
- **`v1.10.0`：** 实装生产级 `AtomicFileNginxReloader`（`nginx -t` 预检、防符号链接/路径穿越、原子临时文件替换、重载失败自动按字节回滚与快照恢复）、Kubernetes 按工作空间作用域凭据提供器（`KUBE_WORKSPACE_TOKENS`、动态轮转 `KUBE_WORKSPACE_TOKEN_DIR`、fail-closed `KUBE_REQUIRE_WORKSPACE_TOKEN`）、独立真模型盲评运行器 `evals.live_llm_eval`（严格剥离 Ground Truth、记录真实 Token 与延迟，并纳入 `HarnessCard` 签名溯源 `evaluation_provenance`）、`GET /api/v1/remediation/tnr/status`、跨进程 TCP 实时 TNR 自动回滚校验脚本（`scripts/e2e_live_tnr.py`），以及第 9 项并行 CI 任务 `live-fullstack-tnr`（实机 Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness 跑通恢复与自动回滚双路径且 `simulated=false`）。
- **`v1.11.0`：** Rust 供应链与边缘探针加固（升级 `pyo3 0.24.2` 解决 `RUSTSEC-2025-0020`、升级 `time 0.3.45`、WAL 落盘后再推进序号并实测断电半帧/CRC 损坏恢复、收紧 64 位 BPF ELF 节头校验与签名先于解析顺序、显式锁定 TLS 1.2/1.3 与 SNI）、Go 生产态自动切换 `gin.ReleaseMode`、经 57,000+ 次 Go 原生模糊测试捕获并修复 `VerifySignedToken` 严格 `base64.RawURLEncoding.Strict()` 防签名可延展性、Python 确定性并发与对抗模糊压力测试（91 组 RFC 8785 语料、20 并发双时态与 10 并发 TNR 单飞/对账竞态），以及 6 语种前端实装 `reconciliation_required` 管理员人工对账卡片与 `HarnessCard` 评测溯源横幅（**72/72** Vitest，`0` CVE）。
- **`v1.12.0`：** Rust `intermind-guard` 实现完整 ANSI-C `$'...'` 转义解码（`\xHH`/`\uHHHH`/`\NNN`/`\cX`）关闭路径正则绕过、封禁容器与 K8s 凭据路径（`/var/run/secrets`、`/run/secrets`、`/etc/kubernetes/*.conf`、`/etc/kubernetes/pki`、`/etc/ssl/private`）并暴露无锁 Prometheus `GET /metrics`；Python 对齐 Go 实现严格规范 raw-base64url 验签；Go 控制面与 Python 研判层统一落地防 CRLF 注入的 `X-Request-ID` 透传、全局 1 MiB 请求体上限与 2048 序列有界 `/metrics`；新增 Path C 跨进程实时 Nginx `AtomicFileNginxReloader` 磁盘配置自动回滚（`simulated=false`，按字节恢复原 `.conf`）并接入 CI `live-fullstack-tnr`。
- **`v1.13.0`：** Rust SQL AST 扩充 18 项 PG 17 复制/维护/日志路径高危函数并全量校验可写 CTE/`SELECT INTO`/`COPY`/`DO`/`LOCK TABLE` 阻断，`intermind-plugin-host` 落地 Wasm32 `u32` 回绕边界校验与 `256 KiB` 独立输出上限（`112/112 --locked`）；Python 收紧 `tnr_saga.py` HITL 审批令牌严格规范 raw-base64url 验签、优化 `ReplayNonceCache` 为 O(1) 队头淘汰并加固 ChatOps HMAC 校验（`203` 实机测试）；Go 加固 PKI SVID TTL 上限（≤24h 防 `int64` 溢出）、SAN/`agent_id` 校验与跨工作空间 `403` 隔离，并为 Plugin 健康检查补全套接字级 `net.Dialer.Control` SSRF/DNS 重绑定/重定向防护（`33` 测试包 `-race`）；前端 `sw.js` 显式绕过 `Authorization`/`no-store`/`/metrics` 缓存并为 AG-UI SSE 客户端增加 `4 MiB` 缓冲上限与定时器清理（`76/76` Vitest）。
- **`v1.14.0`：** Rust `intermind-guard` Biscuit 签发、衰减与验签全面迁移至零字符串插值的原生参数化 Datalog 绑定（`Term::Str`/`Term::Set`），并增加 `64 KiB` 预解码体积上限与 `16` 层衰减深度限制；`intermind-agent` 切换流式 zstd 字典解压消除每帧 32 MiB 预分配并拦截解压炸弹与未知 Wire 标志位（`120/120 --locked`）；Python `OpenAICompatibleLLMClient` 补全严格 URL 协议与嵌入式凭据校验、禁用重定向防 Bearer Token 泄露及分块流式响应上限，`AsyncMonty` 沙箱增加代码/超时/预取/输出上限，`CaMeL` 污点引擎新增 Pydantic `BaseModel`、`bytes`/`bytearray` 递归穿透与 32 层 fail-closed 深度防护（`248` 实机测试）；Go 控制面落地 Console 命令长度与会话条数上限（`413`/`422`）、数据库实时探测 DSN/密码错误脱敏与超时围栏，以及 Gateway 活跃连接与内存隧道上限及并发吊销 `-race` 压测（`33` 测试包）；L2 FinOps MCP 插件完成 ≥32 字节密钥校验、布尔 JSON-RPC ID 拦截、截断包检测与 `Cache-Control: no-store` 加固，并新增 **24** 项标准库单元/HTTP 实时测试接入 CI。
- **`v1.15.0`：** Rust `intermind-guard` 脱敏引擎扩充 GitHub 细粒度 PAT、紧凑 JWT、AWS `ABIA`/`ACCA`、`sk-proj-`/`sk-ant-`/`hf_`/`pypi-`/`npm_` 与 URL 查询参数密钥检测并优化占位符重叠查找为 O(log M) 二分，`intermind-agent` 探针完成 `NaN`/`Inf` 浮点清洗与 100 进程突采上限（`125/125 --locked`）；Python `PrometheusSLOObserver` 修复 PromQL 指标名与换行/控制字符注入，在 Prometheus、Control Plane TNR 与 Rust Guard HTTP 客户端全面禁用重定向（`follow_redirects=False`）并限制 Guard 响应体 1 MiB，`MemTXGate` 增加 32 层 fail-closed 递归深度保护、`bytes` 扫描与 Rust 对齐的多类凭据规则（`266` 实机测试）；Go 控制面落地 `asset` 内存主机 FIFO 淘汰 / `256` 批量 URN 上限与嵌入式凭据拦截、`compliance` 独立 ≥32 字节生产密钥校验 / 法律保留上限与证据包体积上限（`413`），以及 `telemetry` 告警时间倒挂与标题/摘要/标签数边界（`35` 测试包 `-race`）；前端完成 `auth.ts` 控制字符/长度拦截、`api.ts` 协议白名单与 `4 MiB` JSON 上限及 `sw.js` 缓存同步（`83/83` Vitest，96 模块 0 违规，0 CVE）。
- **`v1.16.0`：** Rust `guard-server` HTTP/1.1 解析器全面按 RFC 9112/9110 防走私收紧（拦截多余请求行 Token、冒号前空格、带符号 `+N` 或重复 `Content-Length`、裸 `\r`/`\n` 注入及超 64 请求头 `431`，响应补齐 `Cache-Control: no-store` 与 `X-Content-Type-Options: nosniff`），`intermind-agent` WAL 落地 `16 MiB` 单条记录上限（`127/127 --locked`）；Python `CostCircuitBreaker` 对 `NaN`/`Inf`/负数预算严格 fail-closed 切入 `zero_llm` 并落地有界 `OrderedDict` 追踪，`IncidentService` 实现 `4096` 条 FIFO 淘汰并调整为先落盘 PG 后写内存索引消除幽灵事故，余弦相似度免疫 `NaN`/`Inf`（`294` 实机测试）；Go 控制面落地 `kubernetes` 标签/Pod/发布历史裁剪与内存 FIFO 淘汰、`nginx` 后端/VHost/端口边界、`256 KiB` 配置片段上限（`413`）及上游/片段 FIFO 淘汰（`37` 测试包 `-race`）；混沌靶场扩充至 **6** 场景新增 `nginx_upstream_reload_5xx`（`23/23`，`6/6` 混沌基准 `PAVE 1.00`）并在 `scripts/e2e_live_tnr.py` 完成三服务实时 `/metrics` 全校验。
- **`v1.17.0`：** Rust `intermind-guard` `shell.rs` 增加 `16 KiB` 预解析命令上限、`64` 条策略缓存上限及 Docker/Kubelet/Etcd/Vault/SSH 硬件密钥路径封禁，`intermind-plugin-host` 落地预哈希模块体积上限、空 HMAC 密钥拦截与 8 线程并发隔离压测（`132/132 --locked`）；Python `TemporalRollbackService` 增加 `500` 条哈希上限与规范 UUID/空白一致化，`CitationVerifier` 默认拒绝因果链自环边并设 `128` 边上限，`InMemorySiteMindStore` 落地 `256 KiB` 正文上限与 FIFO 技能/教训淘汰（`300` 实机测试）；Go 控制面 `kernel/guard_client` 禁用重定向、精确拦截超 1 MiB 截断与 URL 凭据校验，`kernel/mcp_hub` 收紧纯空白 TNR 键/工作空间/`256 KiB` 参数上限，`topology` 落地 `256` 批量 URN 上限、去重与有界 Outbox 缓存（`37` 测试包 `-race`）；前端 AG-UI `jsonPatch.ts` 增加 32 层指针与嵌套深度防护防栈溢出、`client.ts` 清洗 `Last-Event-ID` 控制字符与长度上限（`89/89` Vitest，97 模块 0 违规，0 CVE）。
- **`v1.18.0`：** Rust `intermind-guard` `sql.rs` 落地三层 SQL 防栈溢出护栏（O(1) 栈词法预检括号/一元链/`CASE` 深度、`sqlparser` 递归上限 `20` 与 64 层 AST 遍历上限）并阻断 MySQL `INTO OUTFILE`/`INTO DUMPFILE`/`LOAD DATA`（`134/134 --locked`）；Python `SpeculativePrefetcher` 补齐邻居（128）/变更（64）/告警（100）截断告警与超时校验，`fingerprinter.py` 落地 Unicode NFKC 规范化与 128 告警码上限，`InvestigationOrchestrator` 增强 LLM 异常脱敏降级（`319` 实机测试）；Go 控制面 `kernel/outbox` 修复单条 `ErrOutboxClaimLost` 中断整批派发并落地 500 批上限与退避归一化，`modules/iam` 收紧 Actor/角色控制字符、白名单、去重与 16 角色上限（`38` 测试包 `-race`）；`scripts/validate_env.py` 拦截 15 生产密钥跨角色复用与空白/控制字符（新增 `11/11` 单元测试接入 CI）；前端 `StateDeltaBatcher` 增加 `onError` 毒补丁隔离与 `maxPending` 边界收敛（`92/92` Vitest，97 模块 0 违规，0 CVE）。
- **`v1.19.0`：** Rust `intermind-agent` `ebpf_probe.rs` 落地 `/proc/net/tcp{,6}` 8 MiB 有界读取（截断残行安全裁剪）与 4096 发现边上限（覆盖 procfs 与环形批解码），`tunnel.rs` 增加严格 SNI/ServerName 与超时配置校验（`138/138 --locked`）；Python `guard_router.py` 离线演示策略全面对齐 Rust `intermind-guard`（16 KiB Shell/256 KiB SQL 上限、容器/K8s/Docker/Vault/ANSI-C 路径封禁、GitHub PAT/JWT/AWS STS/`sk-proj-`/`hf_` 脱敏），`chatops/adapters.py` 封堵 DingTalk 回调 URL 反斜杠解析器差异、控制字符与非法端口（`365` 实机测试）；Go 控制面 `kernel/db.go` 对所有 `url.Parse`/`pgxpool` 错误实施 DSN 密码脱敏并拦截控制字符，`kernel/nats_publisher.go` 阻断 Subject 通配符/空白/超长注入、强制 1 MiB 载荷上限并对 NATS URL 凭据脱敏（`38` 测试包 `-race`）；前端 `ErrorBoundary.tsx` 补齐 `role="alert"` 无障碍与 240 字符堆栈/URL 脱敏截断，`vitals.ts` 防止 `NaN`/`Inf` 污染并收敛缓存上限（`100/100` Vitest，98 模块 0 违规，0 CVE）。
- **`v1.20.0`：** Go（`unicode/utf16`）与 Python（`utf-16-be`）双端严格落地 RFC 8785 §3.2.3 UTF-16 code units 键排序，与 ECMAScript 在代理对与 BMP 键顺序上完全一致（`😀` < `U+E000`）；Rust `guard-server` 新增真实 `2 MiB` 栈 Tokio 多线程 HTTP SQL 深度不溢出回归证明，并重构 `redact.rs` 为 Aho-Corasick 预筛 + `=`/`:` 快路径消除纯文本正则性能回退（`141/141 --locked`，CI 显式启用 `--locked` 与 `RUSTFLAGS="-D warnings"`）；Go `AtomicFileNginxReloader` 在默认 `signal` 模式下无 `NGINX_BIN` 时严格 fail-closed 并如实上报 `syntax_validated`，同时全三语言统一 `INTERMIND_ENV=prod`/`production` 严格校验（`38` 测试包 `-race`）；Python 收紧 `CitationVerifier` 跨租户 URN Scope 精确校验、如实修正人工 `reconcile` 审计与事故状态联动，并在生产态强制 `INTERMIND_EVENT_SIGNING_SECRET`（`370` 实机测试）；前端 `IntermindAgUiClient` 接通 `StateDeltaBatcher` `onError`（毒补丁立即取消流且永不触发 `onComplete`）并将 TNR 写超时提升至 `20000ms`（`103/103` Vitest）；SBOM 改为动态读取发布版本号（`1.20.0`）；Compose 新增显式 `--profile upgrade-v16` 与 `just upgrade-v16` 升级入口。
- **`v1.21.0`：** Rust `guard-server` 为 gRPC `GuardService` 全部 4 个 RPC 补齐 Bearer Token 鉴权（`Status::unauthenticated`）并在生产态校验 `INTERMIND_GUARD_HMAC_KEY` 解码后 ≥32 有效字节（`143/143 --locked`）；Go `PgOutboxStore` 落地跨轮次可恢复工作空间发现游标消除 >10,000 陈旧指针饥饿并修复幂等 `Append` 造陈旧指针，同时在 Go（`38` 测试包 `-race`）与 Python 双端实装 `INTERMIND_EVENT_SIGNING_KEYS` 多密钥 `kid` 轮换验签；Python `AMemRetriever` 重构为 `4096` 笔记有界 `OrderedDict` + `note_id` 倒排索引淘汰，并在 `HarnessEventsWorker` 与 `TelemetryAlertConsumer` 剥离所有未签名 `extensions`（`374` 实机测试）；SBOM 补全 `48/48` Go `go.sum` SHA-256 哈希与 `58` 项组件 SPDX 许可证并新增 `scripts/test_generate_sbom.py` 接入 CI；CI 真机 Go↔Python 双向 Wire 互认新增 `U+E000` vs `😀` UTF-16 顺序实测。
- **`v1.22.0`：** Rust `DiskWal::append` 在写入或 `sync_data` 失败时立即截断回滚活跃段文件（保持 `next_seq` 不推进且无尾部脏字节），`intermind-plugin-host` 将 `max_wasm_stack_bytes` 真实接入 `wasmi::Config::set_stack_limits` 并通过深递归对抗陷阱验证（`145/145 --locked`）；Go 控制面落地跨区域故障切换与 Outbox 单事务原子提交（`ExecuteFailoverAtomicWithOutbox` + 确定性 UUIDv5 幂等重放恢复），在生产环境（`INTERMIND_ENV=prod`/`production`）默认强制 `KUBE_REQUIRE_WORKSPACE_TOKEN` fail-closed 禁止共享 ServiceAccount 回退，并将 `go vet ./...` 纳入 CI（`38` 测试包 `-race`）；Python `HippoRAGRetriever` 通过 16,384 条预归一化单位向量缓存与 Top-K 堆筛选消除 N=8000 缓存抖动（热查询 ~33ms，提速 4.3×），并加固 `AsyncMonty` 进程退出与生命周期关闭清理（`380` 实机测试）；全部 4 个生产 Dockerfile 打包 `/licenses/`（`LICENSE`、`THIRD-PARTY-NOTICES.md`、`sbom.cdx.json`）；Nginx `/assets/` 取消 `Cache-Control: immutable` 的 `always` 修饰，彻底杜绝 404 响应被长缓存。
- **`v1.23.0`：** Rust `intermind-plugin-host` 在生产环境（`INTERMIND_ENV`/`APP_ENV=prod`/`production`）强制拒绝旧版无签名 `invoke_json`/`invoke_json_with_digest` 调用，`guard-server` 对超出 `Content-Length` 的尾部走私字节返回 `400 Bad Request`（`146/146 --locked`）；Go 控制面落地 `OutboxRelay.DrainTick` 连续满批派发（单周期吞吐提升 >10× 且在发布失败或租约丢失时不空转），并为 `asset`、`topology`、`gateway`、`plugin`、`console`、`nginx` 6 个零测试包补齐竞态安全单元测试；Python `CitationVerifier` 增加因果关系语义接地与跨证据租户/Scope 桥接校验（阻断伪造关系与跨租户硬拼），`IntermindMetricsRegistry` 为辅助序列落地 `64` 基数上限并过滤 `NaN`/`Inf` 直方图污染（`387` 实机测试、`6/6` 混沌、`12/12` 评测、`5/5` 盲测）；前端 `IntermindAgUiClient` 将 `4 MiB` SSE 帧上限前移至解码与帧切分之前，并重构 `StateDeltaBatcher` 为无损顺序分块刷写（`108/108` Vitest，98 模块 0 违规，0 CVE）。
- **`v1.24.0`：** Rust `intermind-agent` `probe.rs` 补齐有界 Linux `/proc/net/dev`（非回环网卡 RX/TX 增量）、`/proc/diskstats`（整盘 512B 扇区 I/O 增量并过滤虚拟设备与分区）及 `/proc/sys/fs/file-nr`（`open_fds`）真实采集（`152/152 --locked`）；Python `CostCircuitBreaker` 落地防遗忘淘汰机制（优先淘汰未超支作用域，全超支饱和时自动 fail-closed 切入 `zero_llm`）并为 `PgBiTemporalRepository` 多租户修订缓存落地 `4096` 上限 `OrderedDict`（`392` 实机测试、`6/6` 混沌、`12/12` 评测、`5/5` 盲测）；Go 控制面再为 8 个零测试包补齐 `-race` 单元测试（`console/app`、`database/app`、`pki/app` 及 `asset`/`health`/`iam`/`telemetry`/`topology` HTTP 处理器，Go `-race` 测试包跃升至 **52** 个）；前端 `sw.js` 对含敏感查询参数（`token`/`code`/`auth`/`api_key`/`secret`/`sig`）的请求彻底绕过缓存并隔离存储配额异常，新增 9 项 Service Worker 单元测试（`117/117` Vitest，102 模块 0 违规）；CycloneDX 1.5 SBOM 四栈已核验上游 SPDX 许可证覆盖由 `58` 项大幅提升 6.4× 至 **`370/773`** 项。
- **`v1.25.0`：** Rust `intermind-guard` 在 `shell.rs` 补齐 `find -exec`/`-delete`、`tar --checkpoint-action`/`--to-command`/`-I`、`awk` `system()`/管道、`sed -i`/`e`/`w` 与包装器（`xargs`/`env`/`timeout`/`strace`/`gdb`）纵深防御，并在 `sql.rs` 完善 PostgreSQL 文件/大对象/`dblink` 外泄函数及 `DO $$`/`CALL`/`EXECUTE`/`COPY PROGRAM`/`SET ROLE` 过程与越权拦截（`159/159 --locked`）；Python `BodySizeLimitMiddleware` 拒绝重复/带符号 `Content-Length` 与 0 字节分块泛洪（`max_chunks = 2048`），`HarnessCard` 生产态强制 ≥32 字节 `INTERMIND_HARNESS_CARD_HMAC_SECRET` 校验（`412` 实机测试、`6/6` 混沌、`12/12` 评测、`5/5` 盲测）；Go 控制面补齐剩余全部 6 个 `internal/http` 处理器与 2 个仓储包测试，实现全部 HTTP 处理器 **100%** 竞态覆盖（Go `-race` 测试包增至 **60** 个）；CycloneDX 1.5 SBOM 已核验 SPDX 许可证覆盖再跃升至 **`637/773`（82.4%）**，其中 Go `48/48`（100%）、Python `59/59`（100%）、Web `356/358`（99.4%）。
- **`v1.26.0`：** 实现 **Go 控制面全部模块包 100% 竞态测试覆盖（`71/71` 个 `-race` 测试包，零未测模块包）** 与 **CycloneDX 1.5 SBOM 四栈 100.00% 上游核验 SPDX 许可证覆盖（`773/773`：Rust `308/308`、Go `48/48`、Python `59/59`、Web `358/358` 含版本键控 `lru-cache` 覆盖）**；Rust `intermind-guard` `biscuit.rs` 在签发/衰减/验签全链路拦截空通配前缀 `""`、空权限列表、控制字符与超长声明（`162/162 --locked`）；Python `guard_router.py` 离线策略全量对齐 Rust Shell/SQL 纵深防御（`548` 实机测试、`6/6` 混沌 `PAVE 1.00`、`12/12` 评测、`5/5` 盲测）。
- **`v1.27.0`：** Go 控制面修复分布式 Outbox 冷重启发现盲区，在 `topology`（`pgx_repo.go` 与 `repo.go`）和 `telemetry`（`repo.go`）同事务原子 upsert `cp.outbox_pending_workspaces` 并以 `PersistsOutboxAtomically()` 消除冗余外部写入（`71/71` `-race` 测试包）；Rust `intermind-guard` 修复中/日/韩文紧邻密文时的 Unicode 词边界脱敏绕过（`(?-u:\b)`），`intermind-agent` 新增 zstd `window_log_max(25)` 内存炸弹上限、拒绝空压缩输入并将线协议未知标志位校验前移至缓冲区分配之前（`171/171 --locked`）；Python `live_llm_eval.py` 实现嵌套真值字段递归剥离、`timeout_sec` 边界校验及异常信息 `api_key`/Bearer 脱敏（`566` 实机测试、`6/6` 混沌、`12/12` 评测、`5/5` 盲测）；CI 新增 100% SBOM SPDX 许可证覆盖与强传染性 Copyleft 自动门禁（`773/773` 合规，零违规）。
- **`v1.28.0`：** 全面引入三大权威开源 AIOps/SRE 数据集与评测体系，覆盖全部四语言栈——内置 **`Loghub-2k`** 8,000 行真实 Linux/Apache/OpenStack/HDFS 生产日志（配 SHA-256 `MANIFEST.json` 与 `scripts/fetch_datasets.py --verify` 校验门禁）并实装 **`RCAEval`（RE2/RE3）** 与 **`OpenRCA`** 官方 Schema 原生适配器与规范用例集：Rust `intermind-guard` 在 8,000 行真实日志上验证 `0.00%` 结构化误报与 `100%` 金丝雀召回，`intermind-agent` 实现 **`8.21×`** 真实日志 zstd 字典无损压缩（`174/174 --locked`）；Python 新增 `evals/datasets.py` 与 `python -m evals.dataset_benchmark` 并接入 CI（`Loghub-2k` 聚类去重率 `98.36%`、脱敏 `49,842` 行/秒、`MemTXGate` 投毒拦截 `100%`，`RCAEval` 4/4 与 `OpenRCA` 3/3 PAVE 均为 `1.00` 且多跳拓扑 `HippoRAG` Recall@5 达 `1.0` 对比 `AMem` `0.0`；`572` 实机测试）；Go 控制面新增 300 条真实 `Loghub-2k` 签名 Outbox 派发/有界淘汰测试以及 12 服务 Online Boutique 与 41 服务 Train Ticket 跨集群爆炸半径/故障切换基准。
- **`v1.29.0`：** 公开仓发布前夕的稳定性耐力压测与大规模开源数据集扩充——内置 **`Loghub-2k`** 扩至 **7 类真实系统 / 14,000 行**（`Linux`、`Apache`、`OpenStack`、`HDFS`、`OpenSSH`、`Zookeeper`、`BGL`；`11/11` SHA-256 一致），**`RCAEval`** 扩至 **8 例**（覆盖全部 6 类 RE2 故障 + RE3 代码级异常，涵盖 Online Boutique / Sock Shop / Train Ticket），**`OpenRCA`** 扩至 **6 例**（`Bank` / `Telecom` / `Market`）；Rust `redact.rs` 消除常规 POSIX 路径高熵误报（14,000 行总误报降至 **`0.19%`**、结构化误报 `0.00%`、金丝雀召回 `100%`），并新增 8 线程 48,000 次 Guard 并发压测、7 语料 `7.97×` Zstd 字典压缩及 1,000 帧 5 轮模拟断电截断 `DiskWal` 耐力测（`177/177 --locked`）；Python 新增 20 并发 TNR、30 并发检索器与 200 并发 FinOps 熔断器异步压测（`577` 实机测试，14k 日志去重 `97.89%`、脱敏 `59,175` 行/秒）；Go 新增 7 系统 700 条真实日志派发、4 Worker 500 事件精确一次 `OutboxRelay` 压测及 16 并发 K8s 扩缩容压测（`71` 个 `-race` 测试包）；补齐 `SECURITY.md`、`CONTRIBUTING.md` 与 `scripts/check_public_hygiene.py` 全仓防泄露门禁（`9` 项单测，0 本机路径/私钥泄露）并接入 CI。
- **`v1.30.0`（公开仓正式发布里程碑）：** 全四栈对抗红队验证、多维并发耐力压测与公开发布验收——Rust 新增 **248 向量对抗安全语料库**（`98/98` Shell + `89/89` 2 MiB 栈 SQL + `61/61` Biscuit 攻击 `100.0%` 阻断，`50/50` 正常 SRE 诊断放行）与 **8 线程 2,000 次严格 Wasm `PluginHost` 并发压测**（500 正常 + 500 内存炸弹 + 500 燃料耗尽 + 500 栈溢出陷阱；`179/179 --locked`）；Python 新增 **50 例 OWASP Agentic 红队基准套件并接入 CI**（`evals/redteam_benchmark.py`：覆盖 ASI01 间接提示注入、ASI02 Shell/SQL 滥用、ASI06 记忆投毒、因果引用伪造与 HITL 审批绕过，`50/50` 拦截、`0` 泄露、`7.3 ms`；`581` 实机测试）；Go 新增 16 并发多工作空间 `FailoverService` 与 `Nginx` 重载压测以及完整 13 模块 Gin HTTP 公开发布安全矩阵（`401`/`403` RBAC、畸形 JSON 无内部泄露、`/livez` 与 Prometheus `/metrics`；`71/71` `-race` 测试包）；前端新增 2,000 次 AG-UI RFC 6902 压测、6 语种 100% 翻译键对齐单测（`124/124` Vitest，104 模块 0 违规）及真实 Docker `/licenses/` 生产镜像构建校验。
- **`v1.31.0`：** 内置真实 **`Loghub-2k`** 扩充至 **10 类系统 / 20,000 行生产日志**（新增 `Spark`、`Hadoop`、`Proxifier`；`14/14` SHA-256 校验通过）：Rust `redact.rs` 精准消除 `Hadoop` 结构体头、端口路径与分段 ID 误报（`Hadoop` 误报由 `16.45%` 降至 **`0.05%`**，20,000 行总误报 **`0.14%`**、结构化误报 `0.00%`、`200/200` 金丝雀召回），实现 **`8.11×`** 10 语料 zstd 字典无损压缩，并新增 8 线程 4,000 轮 `intermind-agent` procfs/eBPF/tunnel 并发压测（`181/181 --locked`）；Python 加固 `load_rcaeval_dir`/`load_openrca_dir` 支持 RE1 纯指标回退、畸形/NaN/BOM/NUL CSV 容错与 `100k` 行 OOM 上限，完成 20k `Loghub-2k` 评测（`97.95%` 去重、`73.2k` 行/秒、`100%` MemTX 拦截）与 41 服务 / 2,000 事实多跳检索器规模基准（`HippoRAG` 热查 `10.2 ms` 对比 `Hybrid` `46.1 ms`、`AMem` `40.4 ms`；`587` 实机测试）；Go 扩展真实 `Loghub-2k` 告警压测至 **10 系统 / 1,000 条**并新增 `compliance`、`console`、`pki` 三大模块 16 并发 `-race` 压测（`71/71` `-race` 测试包）；CI 新增 4 生产 Dockerfile 安全与 `/licenses/` 合规门禁（`scripts/check_dockerfiles.py`，`8` 项单测）。
- **`v1.32.0`（突破 1,000+ 自动化测试里程碑）：** 全栈自动化测试跨过 **1,008 项 + 71 个 Go `-race` 测试包**，同步落地真实数据集扩充、生产级 PKI 吊销与全模块并发耐力压测——内置 **`Loghub-2k`** 扩至 **12 类服务器/云/HPC 系统 / 24,000 行**（新增 `Thunderbird`、`HPC`；`16/16` SHA-256 校验通过），**`RCAEval`** 扩至 **10 例**（+2 例 RE1 纯指标），**`OpenRCA`** 扩至 **8 例**（+2 例 3 跳级联故障），**混沌靶场**扩至 **8 场景**（+`k8s_oomkill_memory_leak` 与 `pg_connection_pool_exhaustion`，`31/31` 靶场单测且多智能体 `chaos_benchmark` **`8/8` `PAVE 1.00`**）；Rust 在 24,000 行真实日志上取得 **`0.12%`** 总误报 / `0.00%` 结构化误报 / `240/240` 金丝雀召回与 **`8.04×`** 12 语料 zstd 压缩，并新增生产态实时 TCP HTTP/1.1 `guard-server` 8 线程 320 请求压测（`88.7 ms` + 精确 Prometheus `/metrics` 核对；`182/182 --locked`）；Go 实装生产级工作空间作用域 PKI SVID 吊销（`RevokeSVID` / `ErrSVIDRevoked`）、12 系统 1,200 条真实告警派发及 `asset`/`database`/`iam`/`gateway` 16 并发 `-race` 压测（`71/71` `-race` 测试包）；Python 新增 10 项 20 并发多租户全链路管道压测（`597` 实机测试，24k 日志去重 `97.65%`、`77.8k` 行/秒）；前端新增 `jsonPatch`/`auth`/`api` 10 项对抗模糊测试（`134/134` Vitest，106 模块 0 违规）。
- **`v1.33.0`：** 深层协议并发压测、故障注入崩溃恢复与前端输入安全收口（**1,059 项自动化测试 + 71 个 Go `-race` 测试包**）——Rust 新增生产态 **384 次 `tonic` gRPC `guard-server` 并发压测**（覆盖全部 4 个 RPC + `Unauthenticated` + `/metrics`，耗时 `689 ms`）以及 **1,766 变异帧线协议与 50 种子 WAL 崩溃恢复模糊测试**（`0` Panic、`0` OOM；`185/185 --locked`）；Go 开放管理端 **`POST /api/v1/pki/svids/revoke`** 吊销接口（含完整 RBAC 与跨工作空间 `403` 隔离），补齐 16 并发 `plugin` SSRF 压测（阻断 `288` 次 SSRF 与 `576` 次跨工作空间越权）及 600 事件 4 Worker `OutboxRelay` 故障注入与 `ErrOutboxClaimLost` 崩溃恢复压测（`0` 重复投递，全量 HMAC 验签；`71/71` `-race` 测试包）；Python 新增 `AsyncMonty` 20 并发预热池耐力与对抗阻断压测、4 平台 ChatOps 并发 HMAC/重放与 34 URL SSRF 矩阵以及 `GuardEnforcementRouter` 100/100 离线 Shell/SQL 对齐 suite（`644` 实机测试）；前端收口 `api.ts` 嵌入式 URL 凭据拦截与 `auth.ts` 严格 RFC 7230 VCHAR 令牌校验（`^[\x21-\x7e]+$`，阻断 C1/零宽/Bidi/非 ASCII 注入，`135/135` Vitest，`0` CVE）。
- **`v1.34.0`：** 帧级线协议完整性、生产防篡改审计哈希链与**五大权威开源 AIOps 基准全面统一**（**1,084 项自动化测试 + 71 个 Go `-race` 测试包**）——Rust 在 `intermind-agent` 开启 zstd **4 字节 XXH64 内容校验和**（`include_checksum(true)`）彻底收口 v1.33.0 模糊测试发现的位翻转缺口（`188/188` **100%** 载荷位翻转拦截、616 穷举单比特翻转 `0` 静默损坏、12 语料 **`8.01×`** 压缩），并新增 8 线程 2,000 次 Ed25519 Biscuit 并发压测（`187/187 --locked`）；Python 新增 **`AIOpsLab`**（4 例 HotelReservation 规范问题 + `--aiopslab-dir`）与 **`ITBench`**（4 例 SRE/FinOps 规范任务 + `--itbench-dir`）离线与外部目录适配器（强制 SHA-256 引用校验，`4/4` 与 `4/4` 均达 `1.00` PAVE），并新增 20 并发双时态 `AS OF` 与 `MemTX` 血缘清毒压测（`80/80` 乱序旧写拦截；`657` 实机测试）；Go 在 `modules/compliance` 落地生产级按工作空间防篡改 SHA-256 哈希链（`PrevHash`/`ChainHash` + `VerifyAuditChain` / `ErrAuditChainTampered`）及 5 集群联邦拓扑与 `health` 16 并发 `-race` 压测（`71/71` 测试包）；前端落地错误体 Bearer 令牌脱敏、出站 `X-Request-ID` VCHAR 清洗、SSE `401` 自动清会话与坏帧隔离，并新增 10 项 API/SSE 韧性测试（`145/145` Vitest，108 模块 0 违规）。
- **`v1.35.0`（1,119 项测试与 5 项实测模糊/红队漏洞收口）：** 模糊测试与红队驱动的四栈生产级安全收口（**1,119 项自动化测试 + 71 个 Go `-race` 测试包**）——Rust 新增 8,000 次 **2 MiB 栈 Unicode/同形异义字/深嵌套模糊压测**，实测捕获并修复 `sqlparser 0.53.0` 子查询深度 15..24 `SIGABRT` 栈溢出 DoS 悬崖（`MAX_SQL_PAREN_DEPTH` 24→12、`MAX_SQL_PARSER_RECURSION_LIMIT` 20→14），并验证 80/80（`100%`）Unicode 混淆边界金丝雀召回（`189/189 --locked`）；Python 将 OWASP Agentic 红队 CI 语料扩充至 **75 例（`75/75`，`9.4 ms`，`0` 泄露）**，同步捕获并修复 4 项安全边界（`tnr_saga.py` NFKC/零宽/Bidi 自审批归一、`CaMeL` 与 `MemTXGate` 有界 Base64 注入解码、`guard_router.py` 离线 SQL 深度上限），并新增本地真实 TCP HTTP `OpenAICompatibleLLMClient` 故障注入压测（`302` 重定向零泄露、脱敏 `429`/`500`/`503` 重试与 12 并发；`677` 实机测试）；Go 开放生产级 `GET /api/v1/compliance/audit/verify`（篡改返回 `409 Conflict`）并新增 16 并发多密钥 `kid`/UTF-16 JCS/严格 Base64URL 加密压测；前端新增 13 项测试覆盖 50 节点/120 边 DAG 布局、全 6 语种（`en`/`zh-CN`/`zh-TW`/`ja`/`fr`/`ru`）动态切换与多轮 `ErrorBoundary` 恢复（`158/158` Vitest，110 模块 0 违规）。
- **`v1.36.0`（1,151 项测试、100/100 OWASP 红队与全栈实时协议/磁盘压测）：** 真实传输/磁盘故障注入、100 例 OWASP 红队与 6 项生产安全加固（**1,151 项自动化测试 + 71 个 Go `-race` 测试包**）——Rust 新增 **1,000 组畸形 Wasm 二进制模糊测试**（`1,000/1,000` 拦截、`0` Panic、`0` OOM）与 **8 并发本地实时 QUIC mTLS（`intermind-tunnel/1`）+ TCP TLS 1.3 Yamux mTLS** `Loghub-2k` 加密流压测（144 加密批次、`6.64×` 压缩、`3/3` 实时线缆 XXH64 位翻转拦截、`13/13` 恶意 CA/SNI 阻断；`191/191 --locked`）；Python 将 OWASP Agentic 红队 CI 语料扩至 **100 例（`100/100`，`11.8 ms`，`0` 泄露）**，收口 4 项真实边界（`CaMeL`/`MemTXGate` 同形字折叠、有界百分号解码与 HTML 注释剥离、`CitationVerifier` URN 空白/控制字符拦截、`ControlPlaneTNRExecutor` 错误体 Bearer 脱敏），并新增本地真实 TCP HTTP `PrometheusSLOObserver` 与 `ControlPlaneTNRExecutor` 故障注入压测（`694` 实机测试）；Go 加固 `KubeRESTClient`（`302` 重定向防 Bearer 泄露 + 512B 截断前脱敏）并在 **26,321 次并发无锁磁盘读取**下验证 `AtomicFileNginxReloader` 零损坏、零残留临时文件；前端新增 13 项真实 `<App />` ARIA 地标、主题切换与全视图往返跳转测试（`171/171` Vitest，112 模块 0 违规，0 CVE）。
- **`v1.37.0`（当前版本 — v2.0 发布前终审全量修复）：** 一次性清零四路发布前深度安全、PGX 与真机冷启动审计发现的全部关键与高危问题（**1,183 项自动化测试 + 72 个 Go `-race` 测试包**）——Go 新增迁移 `00013` 打通 PostgreSQL 17 真机 `compliance_audits` 哈希链（`pg_advisory_xact_lock` + `VerifyAuditChain` 真机校验）与 `cp.svid_revocations` 持久化并直接接入 QUIC/Yamux mTLS 握手、修复 Yamux 慢握手阻塞（10s 超时 + 64 并发池）、脱敏 NATS 启动日志并封顶 `PgOutboxStore` 映射（`72/72` `-race` 测试包）；Python 将 `IncidentService` 按 `(workspace_id, incident_id)` 隔离彻底封堵 TNR/SSE/ChatOps 跨租户读写、修复 PG 时光回滚 `quarantined`/`blocked` 列、`SleepConsolidationWorker` 接入 `MemTXGate`、收紧 `?monty_code=` 权限并补齐安全响应头/开发 CORS/诚实 `ephemeral_dev` 溯源（`712` 实机测试）；Rust 修复 MySQL `#` 注释绕过、GNU `grep` 长选项前缀缩写、`brush-parser` 嵌套深度（`32`）、gRPC 超时/256 KiB/保活限制、HTTP 503 有界信号量、生产禁 `INTERMIND_DEV_ALLOW_REQUEST_PUBKEY`、WASM fail-closed、IPv6 UTF-8 切片 Panic 与 Yamux 超时/防饥饿 `select!` 驱动（`204/204 --locked`）；基础设施修复 `justfile` Windows PowerShell 兼容、`validate_env.py` 十六进制 `INTERMIND_GUARD_HMAC_KEY` 字节校验（`65/65`）与 `vite.config.ts` 本地代理对齐。

---

## 特别鸣谢

Intermind 的设计受益于系统安全、根因分析与认知记忆领域的公开研究，也离不开以下开源项目与开放协议社区。

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.zh-CN.svg" alt="图 4：Intermind 开源技术栈、开放协议与学术研究脉络" width="100%" />
</p>

### 学术论文与公开基准

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)* — 启发了主规划模型与隔离解析模型分离及运行时污点追踪设计。
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)* — `services/harness/evals/` 过程级因果链评测指标的设计依据。
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)* — 事务无回退（`TNR`）状态机、前置快照与指标恶化自动回滚的理论来源。
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)* — Chaos Lab 微服务故障传播场景的参考基准。
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* — L3 只追加双时态知识图谱（业务生效窗 × 系统写入窗）的建模参考。
- **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** — `MemTX` 写门禁与按血缘时光清毒的威胁模型来源。
- **[PASTE: Pattern-Aware Speculative Tool Execution](https://arxiv.org/abs/2603.18897)** 与 **[SiteMind](https://github.com/DRAG0NM/SiteMind)** — 分别启发了 T=0ms 推测上下文预取与双溯源版本化运维知识库设计。

### 开放协议与安全原语

<p align="center">
  <a href="https://www.biscuitsec.org/"><img alt="Eclipse Biscuit" src="https://img.shields.io/badge/Eclipse%20Biscuit-Ed25519%20Datalog-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://spiffe.io/"><img alt="SPIFFE / SVID" src="https://img.shields.io/badge/SPIFFE%20%2F%20SVID-Workload%20ID-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://modelcontextprotocol.io/"><img alt="MCP" src="https://img.shields.io/badge/MCP-Tool%20Protocol-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://github.com/ag-ui-protocol/ag-ui"><img alt="AG-UI" src="https://img.shields.io/badge/AG--UI-SSE%20Protocol-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://cloudevents.io/"><img alt="CloudEvents 1.0" src="https://img.shields.io/badge/CloudEvents-1.0-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://buf.build/"><img alt="Protobuf / Buf" src="https://img.shields.io/badge/Protobuf-Buf-1E293B?style=flat-square&labelColor=0F172A" /></a>&nbsp;
  <a href="https://opentelemetry.io/"><img alt="OpenTelemetry" src="https://img.shields.io/badge/OpenTelemetry-GenAI%20SemConv-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

### 开源技术栈

<p align="center"><sub>Rust 与 Go 系统核心</sub></p>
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

<p align="center"><sub>认知运行时、存储与前端</sub></p>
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

## 引用与许可协议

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

本仓库全部代码采用 **[PolyForm Noncommercial License 1.0.0](./LICENSE)**（`PolyForm-Noncommercial-1.0.0`，非商业源码可用许可）：允许个人学习、学术研究、教学及非商业用途免费使用与修改，**禁止任何形式的商业用途**；如需商业授权，请联系作者另行获取书面许可。第三方依赖许可证、声明与 CycloneDX 1.5 SBOM 详见 [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md) 与 [`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json)。

<p align="center"><sub>Intermind · v1.37.0</sub></p>
