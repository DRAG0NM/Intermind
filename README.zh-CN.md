<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind — 可验证、零信任的基础设施自主运维与因果研判平台" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">把安全边界、双时态记忆和回滚契约写进运行时，而不是写在 Prompt 里</h3>

<p align="center">污点隔离沙箱 &nbsp;·&nbsp; 双时态认知记忆 &nbsp;·&nbsp; 事务无回退执行</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp; <b>简体中文</b>
</p>

<p align="center">
  <a href="#核心能力">核心能力</a> &nbsp;·&nbsp;
  <a href="#当前成熟度与边界说明">成熟度说明</a> &nbsp;·&nbsp;
  <a href="#界面实景">界面实景</a> &nbsp;·&nbsp;
  <a href="#快速开始">快速开始</a> &nbsp;·&nbsp;
  <a href="#架构与关键设计">架构设计</a> &nbsp;·&nbsp;
  <a href="#实测基准与校验">实测基准</a> &nbsp;·&nbsp;
  <a href="#特别鸣谢">特别鸣谢</a>
</p>

<p align="center">
  <a href="./justfile"><img alt="Release v1.1.0" src="https://img.shields.io/badge/release-v1.1.0-2563EB?style=flat-square&labelColor=0F172A" /></a>
  <img alt="Core Stack" src="https://img.shields.io/badge/stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TS-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-162%2B%20unit%20%2F%2019%20Go%20pkgs-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="VCR Regression" src="https://img.shields.io/badge/VCR%20regression-12%2F12%20passed-1E293B?style=flat-square&labelColor=0F172A" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<br />

把大模型直接接进生产排障，踩坑往往不是因为模型不够聪明，而是工程边界没立住。

容器日志里混进一条间接提示词注入，就可能顺着工具调用改掉线上配置；凌晨 04:41Z 发版把连接池从 250 改到 100，普通向量库原地覆盖之后，白天复盘 02:00Z 的故障已经查不到当时真实的运行状态；至于只丢出一个根因服务名、既查不到证据哈希也没有回滚预案的结论，值班工程师根本不敢点执行。

**Intermind** 把这些约束移出 System Prompt，落到代码与数据库层：Rust 做双语法树、Biscuit 离线验签和纯 Rust Wasm 沙箱，Python 沙箱做污点追踪与双时态记忆，PostgreSQL 17 按独立角色强制行级隔离，任何状态变更都绑定快照、幂等指纹与指标回滚校验。

<p align="center">
  <img src="./docs/images/intermind_v1_investigate_dark_zh.png" alt="Intermind 事故研判工作台（碳黑暗色）：因果拓扑、YAML 变更 Diff、根因引用核验与 TNR 审批门禁" width="100%" />
</p>
<p align="center"><sub>事故研判工作台（碳黑暗色，离线 VCR 模式）——因果传播拓扑、部署 YAML 变更对比、经哈希核验的根因结论，以及底部固定的审批与回滚门禁。</sub></p>

---

## 核心能力

<table>
  <tr>
    <td width="33%" valign="top">
      <b>控制流与数据流隔离</b><br /><br />
      外部日志与遥测按来源强制打标 <code>tainted=true</code>。带污点的数据无法流入写工具参数，非只读执行必须核验服务端签发的一次性 HITL 审批令牌。
    </td>
    <td width="33%" valign="top">
      <b>加固版双 AST、Biscuit 与 Wasm</b><br /><br />
      Shell 与 SQL 经纯 Rust AST 校验（覆盖算术命令替换、通配符路径、副作用 SQL 函数与嵌套锁）。Ed25519 Biscuit 离线验签 <code>~145 µs</code>；纯 Rust <code>wasmi</code> 微插件端到端冷启动 <code>~71 µs</code>。
    </td>
    <td width="33%" valign="top">
      <b>预热代码沙箱池</b><br /><br />
      不再让模型串行拼装多轮 JSON 工具调用，而是将受限异步取证脚本放进应用级预热的 <code>Pydantic Monty</code> 沙箱池中执行（实测中位延迟 <code>~1.4 ms</code>，带并发与超时上限）。
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>真只追加双时态记忆</b><br /><br />
      同时记录业务生效窗与不可变系统时间版本（拒绝乱序旧事件覆盖新状态）。<code>MemTX</code> 经 NFKC 与嵌套脱敏把关写入，按血缘时光清毒时保留历史版本可重建性。
    </td>
    <td width="33%" valign="top">
      <b>可插拔检索器与睡眠整合</b><br /><br />
      同一 <code>MemoryRetrieverPort</code> 端口可切换基线混合检索、缓存图 <code>HippoRAG</code> PPR（N=800 约 <code>6 ms</code>）与倒排索引 <code>A-MEM</code>，并配备离线 <code>SleepConsolidationWorker</code>。
    </td>
    <td width="33%" valign="top">
      <b>HITL + TNR 事务回滚契约</b><br /><br />
      写动作强制校验服务端前置快照归属、并发单飞锁、请求指纹幂等（参数错配返 409）、全操作符 NaN 拒绝，观察异常或指标恶化自动触发回滚。
    </td>
  </tr>
</table>

---

## 当前成熟度与边界说明

为了避免演示状态与生产能力混淆，下表如实说明 `v1.1.0` 各层当前的真实进度：

| 层次 | `v1.1.0` 当前状态 | 已验证内容与边界 |
| :--- | :--- | :--- |
| **安全、传输与存储核心** | **已实现并通过测试** | Rust `intermind-guard`（28 项测试，覆盖全部审计绕过 PoC）、`intermind-plugin-host`（`wasmi 0.45`，8 项测试）、`intermind-agent`（QUIC/Yamux mTLS、64 KB `zstd`、分段 WAL，16 项测试）；Go 签名 Bearer 认证、12 个控制面模块、邻接索引拓扑与 Outbox Relay（19 个 `-race` 测试包 + `go-arch-lint`）；真机 PG 17 实测通过 `cp.*`（含 `outbox_events_default` 与 `health_probes`）及 `harness.*`（含 `sleep_consolidation_runs`）`FORCE RLS`。 |
| **认知研判与前端工作台** | **已实现（离线 VCR 与模拟器）** | Python `CaMeL`、预热 `AsyncMonty` 池、双时态记忆、`MemTX`、强制 HITL 的 `TNR` Saga、`HippoRAG`/`A-MEM`/`Sleep`（61 项 pytest）；React 19 6 语种界面完成路由拆包（入口 `208 kB`）与写操作零假成功（30 项 Vitest）。Go `kubernetes`/`nginx`/`database`/`console` 写端点当前运行带 `simulated: true` 标识的确定性模拟器，尚未接入真实在线大模型 SDK。 |
| **评测套件** | **确定性 VCR 回归** | `services/harness/evals/run_suite.py`（12/12 用例，全字段 HMAC 签名 `HarnessCard`）用于确定性回归校验编排逻辑、引用哈希核验与安全规则，**不是**开放环境的真实在线模型评测榜单。 |

---

## 界面实景

以下 6 张截图采自本地运行的 **Intermind** 中文界面（`2880×1800`，2× Retina），运行在离线 VCR 演示模式。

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
      <sub><b>评测指纹卡与 VCR 轨迹 Diff</b> —— 用带签名指纹锁定策略版本，同屏对照串行 JSON 调用与 Monty 代码模式的逐步差异。</sub>
    </td>
  </tr>
</table>

---

## 快速开始

### 1. 零 Key 3 分钟本地体验

`--profile demo` **仅启动** `harness-demo` 与 `web-demo` 两个服务，端口全部只绑在 `127.0.0.1`（不拉起 PostgreSQL 或 NATS，也无需任何大模型 API Key）：

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- Web 控制台：`http://127.0.0.1:5173`
- 缓存评测指纹 JSON：`http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. 启动本地数据底座与全量校验

```bash
# 在 127.0.0.1 启动 PostgreSQL 17 (pgvector 1.0) + PgBouncer (低权限角色) + NATS JetStream
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# 运行四语言测试、契约校验、模块边界检查与 VCR 回归套件
just check
```

<details>
<summary>使用容器分语言复现校验（无需在宿主机安装 Go / Rust / uv）</summary>

```bash
# 全仓命名校验与跨语言契约校验
python3 scripts/check_naming.py
docker run --rm -v "$PWD/contracts:/workspace" -w /workspace bufbuild/buf lint

# Rust（intermind-guard + intermind-agent + intermind-plugin-host）
docker run --rm -v "$PWD:/workspace" -w /workspace rust:1.85-bookworm cargo test --workspace

# Go（控制面竞态单测 + go-arch-lint）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python（tach 模块边界 + pytest + 确定性 VCR 回归套件）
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
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | 安全与边缘关键路径要求低延迟和内存安全。`intermind-guard` 编出 **PyO3**、**gRPC（UDS/TCP）** 与 **WASM**；`intermind-plugin-host` 基于纯 Rust `wasmi` 运行零文件/零网络 L1 微插件；`intermind-agent` 负责 QUIC / TCP-Yamux 双向 mTLS、64 KB `zstd` 字典压缩、分段 WAL 与实验性 `/proc/net/tcp` + 帧解码拓扑发现。 |
| **Go** (`services/control-plane`) | `iam` · `pki` · `asset` · `gateway` · `topology` · `telemetry` · `compliance` · `kubernetes` · `database` · `nginx` · `console` · `plugin` | 云原生网络与基础设施生态成熟（`quic-go`、`yamux`、`nats.go`、`pgx/v5`）。统一签名 Token 中间件、编译器 `internal/` + `go-arch-lint`、邻接表拓扑索引与事务 Outbox Relay。 |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | 智能体编排、沙箱执行与评测工具链完整（`FastAPI`、`pydantic-monty`、`alembic`）。跨模块导入经 `tach` 约束只走 `public.py`。 |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA 控制台 | 路由级懒加载（入口 `208 kB`）、`@xyflow/react` + Web Worker 拓扑布局、`@tanstack/react-virtual` 虚拟表格、防原型污染 JSON Patch，原生内置 6 语种。 |

### 零信任执行与事务无回退闭环

<p align="center">
  <img src="./docs/brand/intermind-security-loop.zh-CN.svg" alt="图 2：零信任控制流隔离与事务无回退（TNR）执行闭环" width="100%" />
</p>

- **T=0ms 推测预取（`PASTE`）：** 告警归并后，确定性收集器立即并发拉取 1 跳拓扑、近 15 分钟发布记录与 Top 50 异常信号。
- **前缀缓存锁定：** Prompt 严格按 `[系统设定] → [沙箱接口声明] → [SOP 目录] → [动态证据]` 排布，易变时间戳与会话 ID 放尾部。
- **预热沙箱 + 污点拦截：** 批量只读查询在预热的 `AsyncMonty` 池（中位 `~1.4 ms`）内完成。外部遥测标记 `tainted=true`，带污点的值流入写工具前必须经服务端签发的一次性 HITL 审批令牌放行。
- **哈希引用核验与自动回滚（`STRATUS TNR`）：** 因果边逐一校验权威证据的 SHA-256 哈希与来源；非预演写操作强制核验服务端前置快照、并发单飞锁、请求指纹幂等（冲突返 409）与 NaN fail-closed 指标观察，恶化或观察异常即自动回滚。

### 4+1 双时态认知记忆与防投毒治理

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.zh-CN.svg" alt="图 3：4+1 双时态认知记忆与 OWASP ASI06 写入防投毒治理" width="100%" />
</p>

当 `checkout-api` 在 `04:41Z` 从 `rev41` 滚动到 `rev42`（将 `db.max_pool_size` 从 `250` 改为 `100`）时，投影器给旧行补上 `valid_to = 04:41Z` 并拒绝乱序旧事件覆盖，随后追加新行（`valid_to = NULL`）。按 `AS OF 02:00Z` 查历史仍返回 `pool=250`，查当前返回 `pool=100`。

写路径上，所有候选记忆均经过 `MemTX` 四态门禁（`allow / redact / quarantine / block`），先做 NFKC 与零宽字符归一、递归检查嵌套字典中的凭据与注入，并绑定 SHA-256 `provenance_hash`。时光清毒通过追加失效版本完成，不原地篡改旧系统时间快照，保证审计历史可重建。

---

## 实测基准与校验

下表全部数据均为 Docker Linux/amd64 环境下针对 `v1.1.0` 实际代码路径的实测值：

| 指标 | `v1.1.0` 实测 | 范围与说明 | 验证入口 |
| :--- | :---: | :--- | :--- |
| **`wasmi` L1 Wasm 冷启动** | **`70.6 µs`** 中位（`p95 185 µs`） | Release 端到端编译 + 实例化 + 调用（`< 5 ms` 门禁） | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` 预热沙箱池** | **`1.43 ms`** 中位 | 复用预热池（首次冷建池约 117 ms） | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` 衰减令牌验签** | **`~145 µs`** 中位（`p95 225 µs`） | Release Ed25519 + Datalog 验签（服务端时钟） | `cargo test -p intermind-guard --release` |
| **边缘 `zstd` 64 KB 字典压缩** | **`4.98×`**（压缩 `2.73 µs`） | 450 B 遥测帧（`≥ 2.0×` 门禁） | `cargo test -p intermind-agent` |
| **分段 WAL（3k × 300 B / 256 KiB）** | **`6.28 ms`** Release | O(1) 淘汰旧段（优化前全量重写 53.8 s） | `cargo test -p intermind-agent --release` |
| **缓存 `/api/v1/evals/harness-card`** | **`2.42 ms`** 中位 | 懒加载缓存 + `ETag`/`304`（优化前 1,905 ms） | `pytest tests/test_v11_audit_hardening.py` |
| **`AMem` / `HippoRAG`（N=800 事实）** | **`96 ms`** / **`6.0 ms`** | 倒排索引限边（`12,728`）与缓存图子图 PPR | `pytest tests/test_v11_audit_hardening.py` |
| **Go 拓扑 1 跳查询（10k 节点）** | **`< 10 ms`** | 按租户维护邻接索引（`-race` 通过） | `go test -race ./modules/topology/...` |
| **前端入口包体积** | **`208 kB`**（gzip `58 kB`） | 路由 `React.lazy` + `manualChunks` 拆包 | `cd apps/web && pnpm build` |
| **确定性 VCR 回归套件** | **`12 / 12`**（9 场景 + 3 红队） | 合成 VCR 回归（全字段 HMAC 签名 `HarnessCard`） | `uv run python -m evals.run_suite` |

<details>
<summary>查看 7 项自动化 CI 校验（定义于 <code>.github/workflows/ci.yml</code>）</summary>

| 校验项 | 工具 | `v1.1.0` 实测结果 |
| :--- | :--- | :--- |
| **1. 命名与契约** | `scripts/check_naming.py` + `buf lint` | 扫描全仓 359 个文本文件，0 违规；Protobuf 契约通过 |
| **2. Rust 工作区** | `cargo test --workspace`（Rust 1.85） | **52 通过**（`guard` 22、`guard-server` 6、`plugin-host` 8、`agent` 16） |
| **3. Go 控制面** | `go test -race ./...` + `go-arch-lint` | **19 个测试包通过**（`-race`）；`OK - No warnings found` |
| **4. Python 研判与回归** | `tach check` + `pytest` + `evals.run_suite` | 全模块边界通过；**61 通过**；12/12 VCR 回归通过 |
| **5. 混沌靶场** | `pytest deploy/chaos-lab` | **19 通过**（5 场景恢复 + 恶化自动回滚双路径） |
| **6. 前端与 6 语种** | `typecheck` + `vitest` + `depcruise` + `build` | **30 通过**；87 模块 0 违规；入口 `208 kB` |
| **7. Compose 与 PG 17 RLS** | `docker compose config` + 真机 PG 17 实测 | `demo`/`dev` 校验通过；`cp.*`（含默认分区）与 `harness.*` 实测 `FORCE RLS` |

</details>

---

## 仓库结构与后续计划

<details>
<summary>查看仓库目录结构</summary>

```text
intermind/
├── .github/workflows/ci.yml    # 7 任务 CI 流水线（Rust / Go / Python / Chaos Lab / Web / Compose）
├── contracts/                  # Protobuf (buf)、CloudEvents 1.0、MCP/TNR、AG-UI、WIT、guard-policy.yaml
├── crates/
│   ├── intermind-guard/        # Rust（Apache-2.0）：加固版双 AST、HMAC 脱敏、Biscuit（PyO3 / gRPC / WASM）
│   ├── intermind-plugin-host/  # Rust（Apache-2.0）：纯 Rust wasmi L1 微插件沙箱（Fuel/内存/SHA-256）
│   └── intermind-agent/        # Rust（Apache-2.0）：QUIC/Yamux mTLS、64KB zstd 字典、分段 WAL、拓扑帧解码
├── services/
│   ├── control-plane/          # Go（PG cp.*）：12 个模块、签名认证、邻接拓扑索引、Outbox Relay
│   └── harness/                # Python（PG harness.*）：CaMeL、预热 Monty 池、双时态记忆、HippoRAG/A-MEM、TNR
├── plugins/
│   └── l2-finops-billing-mcp/  # 外部 L2 MCP 插件参考实现（加固开发 HTTP 桩 + 清单）
├── apps/web/                   # React 19 + PWA + 6 语种 + 路由拆包控制台（入口 208 kB）
├── deploy/
│   ├── compose/                # 多阶段非 root Dockerfiles、127.0.0.1 Compose（demo 与 dev 分离）、Nginx
│   └── chaos-lab/              # 5 场景确定性故障靶场 + TNR 双路径验证器 + 离线 VCR 导出器
├── docs/
│   ├── brand/                  # 官方矢量标识与中英双语系统原理图（SVG）
│   └── images/                 # 中英双语 2x Retina 实景运行截图
└── scripts/check_naming.py     # 全仓命名一致性 CI 校验
```

</details>

- **`v1.0.0`：** 完成 Rust、Go、Python 与 React 基础架构、双时态记忆、TNR 契约与离线 VCR 演示。
- **`v1.1.0`（当前版本）：** 新增 Go `kubernetes`、`database`、`nginx`、`console`、`plugin` 模块、纯 Rust `wasmi` L1 插件宿主、L2 FinOps 参考插件、可插拔 `HippoRAG` / `A-MEM` 检索器、`SleepConsolidationWorker`、跨三域 VCR 场景、7 任务 GitHub Actions CI，并完成了全仓安全与性能审计修复。
- **`v1.2`（下一阶段）：** 打通真实只读端到端垂直链路（PG 17 + NATS JetStream + 在线 LLM 适配器 + 前端实时 SSE 消费），将控制面模拟器替换为真实 K8s / Nginx / DB 驱动，并建立独立 held-out 在线模型盲评。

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

## 引用与开源许可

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

本仓库代码采用 [MIT 许可证](./LICENSE)。`crates/intermind-guard`、`crates/intermind-agent` 与 `crates/intermind-plugin-host` 三个 Rust Crate 按各自 `Cargo.toml` 声明采用 [Apache-2.0 许可证](./LICENSE-APACHE)。

<p align="center"><sub>Intermind · v1.1.0</sub></p>
