<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind v2.0 — 面向生产环境的零信任全栈 AIOps 运维平台" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">面向生产环境的零信任全栈 AIOps 运维平台</h3>

<p align="center">主机 · Kubernetes · 数据库 · Nginx/TLS · mTLS 网关 · 受控诊断台 &nbsp;|&nbsp; 因果根因定位 · 双时态记忆 · 自动回滚修复</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp;
  <b>简体中文</b> &nbsp;·&nbsp;
  <a href="./README.zh-TW.md">繁體中文</a> &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a> &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a> &nbsp;·&nbsp;
  <a href="./README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> &nbsp;·&nbsp;
  <a href="#平台核心能力">核心能力</a> &nbsp;·&nbsp;
  <a href="#控制台界面实景">界面实景</a> &nbsp;·&nbsp;
  <a href="#系统架构">系统架构</a> &nbsp;·&nbsp;
  <a href="#实测基准与校验">实测基准</a> &nbsp;·&nbsp;
  <a href="#特别鸣谢">特别鸣谢</a>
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
  <img src="./docs/images/intermind_v2_demo_zh.gif" alt="Intermind v2.0 控制台全流程演示：事故因果研判、YAML 变更对比与 TNR 审批回滚门禁、Top-3 假设看板、双时态时间轴、MemTX 隔离清毒与评测指纹卡" width="100%" />
</p>
<p align="center"><sub>Intermind v2.0 控制台全流程实景演示 —— 因果拓扑研判、YAML 变更对比与 TNR 审批回滚门禁、Top-3 并行证伪看板、双时态时间轴回溯、MemTX 写门禁隔离与签名评测指纹卡。</sub></p>

**Intermind** 是一套面向真实生产基础设施打造的**全栈 AIOps 运维平台**——把边缘探针、QUIC/Yamux mTLS 专网隧道、多平台基础设施纳管（主机、Kubernetes、PostgreSQL/MySQL/Redis、Nginx/TLS、受控 SSH/SQL 诊断台与 4 平台 ChatOps）和经哈希核验的因果根因定位、带回滚契约的变更自愈打通在同一套零信任架构之下。

把 AI 智能体接进线上运维，真正出事往往不是模型不够聪明，而是运行边界没立住：容器日志里混进一条间接提示词注入，就能顺着工具调用改掉线上配置；凌晨 `04:41Z` 发版把连接池从 `250` 降到 `100`，原地覆盖的向量库会抹掉 `02:00Z` 故障发生时的真实快照；只给一个服务名、查不到证据哈希也没有自动回滚兜底的结论，值班工程师根本不敢点确认。Intermind 把这些硬边界从 System Prompt 移进代码和数据库引擎层——Rust 双语法树/Biscuit/Wasm 守门、Go mTLS 网关与 RBAC 控制面、PostgreSQL 17 `FORCE RLS` 与快照回滚契约——原生兼容**任意 OpenAI 兼容模型**（OpenAI、DeepSeek、Qwen、Kimi、vLLM 或本地 Ollama），也支持零 Key 离线回放。

---

## 快速开始

### 1. 零 Key 3 分钟本地体验

在 `127.0.0.1` 一键拉起 `harness-demo` 与 `web-demo`，无需预先准备 PostgreSQL、NATS 或任何大模型 API Key：

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- **Web 控制台**：`http://127.0.0.1:5173`（原生内置 6 种语言、浅色与碳黑暗色主题、实时 AG-UI SSE + 零 Key 离线回放）
- **签名评测指纹 JSON**：`http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. 接入生产数据底座与任意 OpenAI 兼容模型

拉起 PostgreSQL 17（`pgvector`）、PgBouncer 与 NATS JetStream，并接入任意 OpenAI 兼容模型接口：

```bash
# 在 127.0.0.1 启动 PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# 配置在线模型（可选；未配置时自动使用零 Key 确定性规划器）
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

> 生产全栈 `--profile full` 部署请先复制 [`deploy/compose/.env.example`](./deploy/compose/.env.example)，运行 `python3 scripts/validate_env.py` 校验 15 组独立高熵密钥，再通过 `-f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.full.yml --profile full up --build` 启动。

<details>
<summary>使用容器一键复现四语言全量校验、五大开源数据集与 100 例红队基准</summary>

```bash
# 命名纯度、公开合规、生产 Dockerfile、数据集 SHA-256（16/16）与 CycloneDX SBOM 校验
python3 scripts/check_naming.py
python3 scripts/check_public_hygiene.py
python3 scripts/check_dockerfiles.py
python3 scripts/fetch_datasets.py --verify
python3 scripts/generate_sbom.py --check

# Rust 工作区（203 项测试：guard + agent + plugin-host，零告警）
docker run --rm -v "$PWD:/workspace" -w /workspace -e RUSTFLAGS="-D warnings" rust:1.85-bookworm \
  cargo test --workspace --locked

# Go 控制面（73 个 -race 测试包 + go vet + go-arch-lint）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go vet ./... && go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python 研判层、五大开源 AIOps 基准与 100 例 OWASP 红队
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -q && uv run python -m evals.dataset_benchmark && uv run python -m evals.redteam_benchmark && uv run python -m evals.chaos_benchmark"

# 混沌靶场（8 场景 × 恢复与自动回滚双路径）
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# 前端控制台（依赖审计 + 类型检查 + 171 项 Vitest + 架构边界 + 生产构建）
cd apps/web && pnpm install --frozen-lockfile && pnpm audit --audit-level=high && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## 平台核心能力

### 1. 多平台生产基础设施控制面

<p align="center">
  <img src="./docs/brand/intermind-ops-matrix.zh-CN.svg" alt="Intermind v2.0 多平台生产运维控制面全景" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>边缘探针、mTLS 专网隧道与主机纳管</b><br /><br />
      Rust 边缘 Agent 通过 QUIC 与 TCP TLS 1.3 Yamux mTLS 实时回传 Linux <code>/proc</code> 指标与零侵入连接拓扑，采用 64 KB <code>zstd</code>+XXH64 字典压缩与断电安全分段 WAL。SPIFFE SVID 吊销记录持久化于 PostgreSQL 17 并在 mTLS 握手阶段即时拦截。
    </td>
    <td width="50%" valign="top">
      <b>Kubernetes、数据库与 Nginx 原子配置切换</b><br /><br />
      支持按工作空间动态轮转隔离的 Kubernetes 凭据（<code>KUBE_WORKSPACE_TOKEN_DIR</code>，生产态 fail-closed）、纯只读固定模板 PostgreSQL/MySQL/Redis 巡检，以及 <code>AtomicFileNginxReloader</code>（<code>nginx -t</code> 预检、原子替换、重载失败按字节无损恢复）。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <b>受控 SSH/SQL 诊断台与防篡改审计链</b><br /><br />
      诊断命令执行前强制经过纯 Rust Shell/SQL 双 AST 校验，记录 HMAC 哈希链会话转录，并在 PostgreSQL 17 按工作空间维护防篡改 SHA-256 审计哈希链，支持通过 <code>GET /api/v1/compliance/audit/verify</code> 随时验链。
    </td>
    <td width="50%" valign="top">
      <b>多地域故障切换与 4 平台 ChatOps 协同</b><br /><br />
      单调 Epoch Fencing 租约选举与事务内 Outbox 派发保证故障切换不脑裂；同步打通<b>飞书、企业微信、钉钉、Slack</b>双向 HMAC 签名审批卡片与防重放回调。
    </td>
  </tr>
</table>

### 2. 零信任执行与事务无回退（`TNR`）自动回滚闭环

<p align="center">
  <img src="./docs/brand/intermind-tnr-live.zh-CN.svg" alt="Intermind v2.0 事务无回退（TNR）变更与自动回滚流程" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>控制流与数据流隔离</b><br /><br />
      外部遥测强制标记 <code>tainted=true</code> 并在预热 <code>AsyncMonty</code> 沙箱池（中位 <code>0.56 ms</code>）执行。带污点的数据无法流入写工具参数，变更必须校验服务端签发的一次性 HITL 审批令牌。
    </td>
    <td width="33%" valign="top">
      <b>Rust 双 AST、Biscuit 与 Wasm 门禁</b><br /><br />
      纯 Rust <code>brush-parser</code> 与 <code>sqlparser</code> 拦截包装器绕过、ANSI-C 转义、MySQL 可执行注释、副作用 SQL 函数与深嵌套 DoS；Ed25519 Biscuit 离线验签 <code>~95 µs</code>；签名 <code>wasmi</code> 微插件冷启动 <code>61.1 µs</code>。
    </td>
    <td width="34%" valign="top">
      <b>哈希引用核验与自动回滚</b><br /><br />
      因果链逐条核验权威证据 SHA-256 哈希；任何非预演变更强制执行服务端前置快照、单飞锁、请求指纹幂等与 fail-closed SLO 指标观测，一旦恶化或指标异常即自动回滚。
    </td>
  </tr>
</table>

<details>
<summary>展开查看 5 阶段零信任控制流与污点隔离详细原理图</summary>
<br />
<p align="center">
  <img src="./docs/brand/intermind-security-loop.zh-CN.svg" alt="零信任控制流隔离与事务无回退（TNR）执行闭环" width="100%" />
</p>
</details>

### 3. 4+1 双时态记忆与写入防投毒治理

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.zh-CN.svg" alt="4+1 双时态认知记忆与 OWASP ASI06 写入防投毒治理" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>双时态 <code>AS OF</code> 时间回溯</b><br /><br />
      当 <code>checkout-api</code> 在 <code>04:41Z</code> 从 <code>rev41</code> 滚动到 <code>rev42</code>（将 <code>db.max_pool_size</code> 从 <code>250</code> 改为 <code>100</code>）时，投影器给旧版本补上 <code>valid_to = 04:41Z</code> 并拒绝乱序旧事件覆盖，随后追加新有效行（<code>valid_to = NULL</code>）。按 <code>AS OF 02:00Z</code> 查历史仍精确返回 <code>pool=250</code>，查当前返回 <code>pool=100</code>。
    </td>
    <td width="50%" valign="top">
      <b>四态 <code>MemTX</code> 门禁与血缘时光清毒</b><br /><br />
      所有候选记忆均经过四态 <code>MemTX</code> 门禁（<code>allow / redact / quarantine / block</code>），执行 NFKC 归一、同形字/百分号/Base64/HTML 注释多层解码检测、递归凭据脱敏与 SHA-256 <code>provenance_hash</code> 绑定。按血缘执行时光清毒时只追加隔离失效标记、绝不篡改历史快照，配合可插拔检索器（<code>Hybrid</code>、<code>HippoRAG</code>、<code>A-MEM</code>）与离线 <code>SleepConsolidationWorker</code> 沉淀经验。
    </td>
  </tr>
</table>

---

## 控制台界面实景

以下 6 张截图采自真实运行的 **Intermind v2.0** React 19 控制台（`2880×1800`，2× Retina），支持基于 `Last-Event-ID` 的实时 AG-UI SSE 流式推送、内存态 Bearer 会话鉴权与零 Key 离线回放，原生内置 **6 种语言**（`en`、`zh-CN`、`zh-TW`、`ja`、`fr`、`ru`）。

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light_zh.png" alt="事故研判工作台（浅色）：KPI 趋势、因果路径画布、虚拟滚动证据表与双溯源结论" width="100%" /><br />
      <sub><b>事故研判工作台（浅色）</b> —— 默认高密度浅色视图，同屏呈现关键指标、因果传播路径、虚拟滚动证据表与双溯源结论。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark_zh.png" alt="事故研判工作台（碳黑暗色）：YAML 工作流与部署变更 Diff" width="100%" /><br />
      <sub><b>碳黑暗色与 YAML Diff</b> —— 低眩光暗色视图，切至部署 YAML 对比与底部固定的两步 HITL + TNR 审批回滚门禁。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board_zh.png" alt="假设看板：Top-3 并行证伪与展开态左侧双分组导航" width="100%" /><br />
      <sub><b>假设看板与分组导航</b> —— 并列呈现已证实根因（H1，94%）与被反证排除的干扰假设（H2 Redis、H3 TLS）。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal_zh.png" alt="双时态记忆时间轴：对比历史已闭环真相与当前生效真相" width="100%" /><br />
      <sub><b>双时态记忆浏览器</b> —— 拖动业务时间滑块直接对比历史状态（<code>02:00Z · pool=250</code>）与当前状态（<code>Now · pool=100</code>）。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine_zh.png" alt="MemTX 隔离队列与 OWASP ASI06 时光倒流清毒预演" width="100%" /><br />
      <sub><b>MemTX 隔离队列与时光清毒</b> —— 隔离待复核技能与已拦截注入载荷，支持按血缘哈希一键预演批量作废范围。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard_zh.png" alt="评测指纹卡 HarnessCard 与 VCR 轨迹并排对比" width="100%" /><br />
      <sub><b>评测指纹卡与 VCR 轨迹 Diff</b> —— 用 HMAC 签名指纹锁定版本配置，逐步对照串行调用与 Monty 代码模式差异。</sub>
    </td>
  </tr>
</table>

---

## 系统架构

Intermind 将**基础设施控制面（`cp.*`）**与**认知研判记忆面（`harness.*`）**彻底拆分。跨服务仅通过版本化契约通信（`Protobuf`、带 RFC 8785 UTF-16 JCS HMAC 签名的 `CloudEvents 1.0`、`MCP`、`AG-UI`），入口统一校验签名 Bearer Token，PostgreSQL 17 按独立 `NOBYPASSRLS` 角色强制隔离（`cp_role` ⊥ `harness_role`），跨 Schema 或跨租户访问在数据库引擎层即被拒绝。

<p align="center">
  <img src="./docs/brand/intermind-architecture.zh-CN.svg" alt="Intermind 系统架构与隔离边界" width="100%" />
</p>

| 运行时 | 负责模块 | 生产职责 |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | 安全与边缘关键路径：Shell/SQL 双 AST、脱敏与 Ed25519 Biscuit（PyO3 / gRPC / HTTP / WASM）、纯 Rust `wasmi` L1 插件沙箱、QUIC/Yamux mTLS 边缘探针（64 KB `zstd`+XXH64 压缩与分段 WAL）。 |
| **Go** (`services/control-plane`) | 13 个模块（`iam`、`pki`、`asset`、`gateway`、`topology`、`telemetry`、`compliance`、`kubernetes`、`database`、`nginx`、`console`、`plugin`、`health`） | 云原生运维控制面：签名 Bearer RBAC、原生 K8s REST 与 Nginx 原子配置重载、实时 SVID 吊销 mTLS 网关、联邦拓扑索引、防篡改审计哈希链与 `FOR UPDATE SKIP LOCKED` 分区 Outbox 派发。 |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | 认知研判运行时：3 层指纹归并、`PASTE` 预取、预热 `AsyncMonty` 池、任意 OpenAI 兼容模型编排、双时态记忆（`Hybrid`/`HippoRAG`/`A-MEM`）、`MemTX`、`TNR` 状态机与 `tach` 模块边界门禁。 |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA 控制台 | 路由级懒加载控制台（入口 `144 kB` / gzip `41.6 kB`，6 语种按需拆包，`pnpm audit` 0 漏洞），内置 React Flow Worker 布局、TanStack Virtual 虚拟表格、实时 AG-UI SSE、两步 TNR 审批与人工对账视图及 `ErrorBoundary`。 |

<details>
<summary>查看仓库目录结构</summary>

```text
intermind/
├── .github/workflows/ci.yml       # 9 任务 CI 流水线（Rust / Go / Python / Chaos Lab / Web / Compose+SBOM / 真机 PG 17+NATS / 实时 TNR E2E）
├── contracts/                     # Protobuf (buf)、CloudEvents 1.0 + RFC 8785 UTF-16 黄金向量、MCP/TNR、AG-UI、WIT、guard-policy.yaml
├── crates/
│   ├── intermind-guard/           # Rust：双 AST、HMAC 脱敏、Biscuit（PyO3 / gRPC / HTTP / WASM）
│   ├── intermind-plugin-host/     # Rust：纯 Rust wasmi L1 微插件沙箱（Fuel/内存/栈/HMAC）
│   └── intermind-agent/           # Rust：QUIC 与 TCP TLS 1.3 Yamux mTLS、64KB zstd+XXH64 字典、分段 WAL、拓扑发现
├── services/
│   ├── control-plane/             # Go（PG cp.*，13 个迁移）：13 个业务模块、RBAC、Outbox Relay、QUIC/Yamux mTLS 网关
│   └── harness/                   # Python（PG harness.*，6 个 Alembic 迁移）：CaMeL、Monty 池、LLM 客户端、双时态记忆、TNR、评测套件
├── plugins/
│   └── l2-finops-billing-mcp/     # 外部 L2 MCP 参考插件（云账单连接器）
├── apps/web/                      # React 19 + PWA + 按需 6 语种 + Bearer 鉴权 + 实时 AG-UI SSE（入口 144 kB / gzip 41.6 kB）
├── deploy/
│   ├── compose/                   # 4 个加固非 root Dockerfile（内嵌 /licenses/）、127.0.0.1 Compose（demo/dev/full）、Nginx 配置
│   ├── chaos-lab/                 # 8 场景确定性故障靶场 + TNR 双路径验证器 + 离线 VCR 导出器
│   └── benchmarks/datasets/       # 16 个 SHA-256 核验的真实 Loghub-2k 语料（24,000 行，12 系统）+ MANIFEST.json
├── docs/
│   ├── brand/                     # 官方 SVG 标识、双语架构/原理图与动态 TNR 流程图
│   ├── compliance/                # 确定性 CycloneDX 1.5 SBOM（773/773 = 100% SPDX）
│   └── images/                    # 中英双语 2x Retina 实景截图与交互演示动图
├── scripts/                       # 命名、公开合规、Dockerfile、密钥、数据集 SHA-256、SBOM 与跨进程实时 E2E 校验脚本
├── CHANGELOG.md                   # 完整 v1.0.0–v2.0.0 演进记录
├── SECURITY.md                    # 漏洞披露策略与安全基线
├── CONTRIBUTING.md                # 本地开发指南、架构边界与 PR 门禁
└── THIRD-PARTY-NOTICES.md         # 第三方许可声明与数据集归属说明
```

</details>

---

## 实测基准与校验

以下全部数据均在 Docker Linux/amd64 环境下基于 **`v2.0.0`** 实测，并由 [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) 持续门禁校验。

<p align="center">
  <img src="./docs/brand/intermind-benchmarks-v2.zh-CN.svg" alt="Intermind v2.0 生产性能、五大公开基准与对抗红队实测全景" width="100%" />
</p>

### 运行时性能与可靠性实测（`v2.0.0`）

| 指标 | `v2.0.0` 实测 | 门禁 / 目标 | 复现命令 |
| :--- | :---: | :---: | :--- |
| **`wasmi` L1 Wasm 冷启动与 3-op WIT ABI** | **`61.1 µs`** 中位（`p95 144 µs`） | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` 预热沙箱池** | **`0.56 ms`** 中位（`p95 0.96 ms`） | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` Ed25519 衰减令牌验签** | **`~95 µs`** 中位（8 线程 2,000 次压测） | 离线 Ed25519 | `cargo test -p intermind-guard --test biscuit_concurrency_soak` |
| **真实 24k `Loghub-2k` `zstd`+XXH64 压缩** | **`8.01×`** 无损（`188/188` 位翻转阻断） | `≥ 3.0×` | `cargo test -p intermind-agent --test loghub_compression_corpus` |
| **实时 QUIC mTLS + TLS 1.3 Yamux 加密流** | **`144/144`** 批次（`6.64×`，`3/3` 线缆位翻转拦截） | `0` 泄露 | `cargo test -p intermind-agent --test tunnel_live_soak` |
| **`HippoRAG` 多跳召回（41 服务 / 2,000 事实）** | **`10.2 ms`** 热查均值（比 `Hybrid` 快 `4.5×`） | `< 250 ms` | `pytest tests/test_v131_datasets_and_retriever_scale.py` |
| **Go 联邦拓扑 1 跳查询（100k 星形图）** | **`4.18 ms`**（上限 `≤ 8` 跳 / `≤ 500` 节点） | `< 50 ms` | `go test -race ./modules/topology/...` |
| **`AtomicFileNginxReloader` 磁盘并发压测** | **`26,321`** 次无锁读取 · **`0`** 损坏 · **`0`** 残留文件 | 按字节原子恢复 | `go test -race ./modules/nginx/...` |
| **前端入口包体积与供应链审计** | **`144 kB`**（gzip `41.6 kB` · **`0`** `pnpm audit` 漏洞） | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |

### 五大开源数据集与对抗红队可复现验证

| 基准 / 安全套件 | 覆盖规模 | 实测结果 | 一键复现命令 |
| :--- | :--- | :---: | :--- |
| **[Loghub-2k](https://github.com/logpai/loghub)** *（内置，SHA-256 核验）* | **12 类真实系统 / 24,000 行**（`Linux`、`Apache`、`OpenStack`、`HDFS`、`OpenSSH`、`Zookeeper`、`BGL`、`Spark`、`Hadoop`、`Proxifier`、`Thunderbird`、`HPC`） | **`0.12%`** 总误报 · **`0.00%`** 结构化误报 · **`240/240`** 金丝雀召回 · **`97.65%`** 去重（`77.8k` 行/秒） | `python -m evals.dataset_benchmark --dataset loghub` |
| **[RCAEval](https://github.com/phamquiluan/RCAEval)** *（RE1 / RE2 / RE3）* | **10** 个规范用例（Online Boutique / Sock Shop / Train Ticket + `--rcaeval-dir`） | **`10/10`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset rcaeval` |
| **[OpenRCA](https://github.com/microsoft/OpenRCA)** | **8** 个多模态企业用例（`Bank` / `Telecom` / `Market` + `--openrca-dir`） | **`8/8`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset openrca` |
| **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** 与 **[ITBench](https://github.com/ibm-research/ITBench)** | **4** 例 HotelReservation + **4** 例 SRE/FinOps 任务（`--aiopslab-dir` / `--itbench-dir`） | **`4/4` 与 `4/4`** · `1.00` PAVE · SHA-256 核验 | `python -m evals.dataset_benchmark --dataset all` |
| **OWASP Agentic 红队套件** | **100** 例覆盖 ASI01 注入、ASI02 Shell/SQL、ASI06 记忆投毒、引用伪造与 HITL 绕过 | **`100/100`** 拦截（`11.8 ms`，`0` 泄露） | `python -m evals.redteam_benchmark` |
| **Rust 对抗语料与模糊压测** | Shell/SQL/Biscuit 语料 + 2 MiB 栈 Unicode 模糊 + Wasm 二进制模糊 + 实时 HTTP/gRPC | **`248/248`** AST/Biscuit · **`1,000/1,000`** Wasm · **`8,000`** 次 2 MiB 栈零崩溃 | `cargo test --workspace --locked` |
| **混沌靶场与多智能体 E2E** | **8** 类确定性故障（K8s/DB/Nginx/DNS/TLS/OOM/PgBouncer）× 恢复与回滚双路径 | **`31/31`** 靶场 · **`8/8`** 多智能体混沌基准（`PAVE 1.00`） | `python -m evals.chaos_benchmark` |

<details>
<summary>查看 9 项自动化 GitHub Actions CI 门禁（<code>1,182</code> 项测试 + <code>73</code> 个 Go <code>-race</code> 测试包）</summary>

| 校验项 | 工具 | `v2.0.0` 结果 |
| :--- | :--- | :--- |
| **1. 命名、公开合规、契约与 L2 插件** | `check_naming.py` + `check_public_hygiene.py`（`9`）+ L2 MCP（`24`）+ `buf lint` | 0 违规；**33 通过**；Protobuf 与 RFC 8785 UTF-16 向量通过 |
| **2. Compose、密钥、数据集、镜像与 SBOM** | `docker compose config` + `validate_env.py`（`12`）+ `fetch_datasets.py`（`8`）+ `check_dockerfiles.py`（`8`）+ `generate_sbom.py`（`4`）+ SPDX 门禁 | **32 通过**；`16/16` `Loghub-2k` SHA-256 核验通过；`4/4` 生产 Dockerfile 合规；CycloneDX 1.5 SBOM（**773/773 = 100% SPDX**，0 Copyleft） |
| **3. Rust 工作区** | `cargo test --workspace --locked`（`RUSTFLAGS="-D warnings"`） | **203 通过**（`guard` 101、`plugin-host` 27、`agent` 75；`ebpf-aya` 75；`--no-default-features` 78） |
| **4. Go 控制面** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` | **73 个可测包通过**（`-race`，`modules/` 100% 覆盖，`OK - No warnings found`） |
| **5. Python 研判与评测** | `tach` + `pytest` + 全部 5 项评测 CLI + 真机 PG 17/Guard | **712 实机全通过**（696 离线 + 14 PG 17 + 2 Rust Guard）；`100/100` 红队；五大公开基准；`8/8` 混沌；`12/12` VCR；`5/5` 盲测 |
| **6. 混沌靶场** | `pytest deploy/chaos-lab` | **31 通过**（8 场景 × 恢复与恶化自动回滚双路径） |
| **7. 前端与 6 语种** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 通过**（25 文件）；`0` 漏洞；`112` 模块 `0` 违规；入口 `144 kB`（gzip `41.6 kB`） |
| **8. 真机 PG 17 与 NATS 集成** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` **13** Go（`00001..00013`）+ 6 Alembic 迁移、真机 PG 17 `FORCE RLS` 与 `VerifyAuditChain`、双向 Go↔Python UTF-16 JCS 验签、实时 NATS JetStream |
| **9. 跨进程实时 Guard 与 TNR 自动回滚 E2E** | 真实 Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness | 真实 TCP Path A（K8s 恢复）、Path B（K8s 自动回滚）与 Path C（Nginx 磁盘按字节自动回滚，`simulated=false`） |

</details>

---

## 发布版本与路线图

- **`v2.0.0`（当前版本）：** 生产级大版本发布——全四栈（Rust / Go / Python / React）版本统一，落地 PostgreSQL 17 真机防篡改审计哈希链（`00013`）与 mTLS 握手级 SVID 吊销、全链路 `(workspace_id, incident_id)` 租户隔离、五大权威开源 AIOps 基准（24,000 行真实 `Loghub-2k` + `RCAEval` + `OpenRCA` + `AIOpsLab` + `ITBench`）、`100/100` OWASP Agentic 红队门禁、6 语种完整文档，以及 **1,182 项自动化测试 + 73 个 Go `-race` 测试包**。
- **完整 `v1.0.0`–`v1.37.0` 演进历史：** 详见 [`CHANGELOG.md`](./CHANGELOG.md)。
- **`v2.x` 路线图：** 多 Worker 共享 PostgreSQL 持久化 `HITLApprovalRegistry` 消费账本、边缘 Agent 指数退避自动重连与 WAL 断点补发循环，以及实机 Kubernetes AIOpsLab / ITBench 集群靶场适配。

---

## 特别鸣谢

Intermind 的设计与工程实践受益于以下开源运行时、开放协议以及系统安全与智能运维研究社区。

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.zh-CN.svg" alt="Intermind 开源技术栈、开放协议与学术研究脉络" width="100%" />
</p>

### 学术论文与公开基准

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)*
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)*
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)*
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)*
- **[Loghub: A Large Collection of System Log Datasets](https://github.com/logpai/loghub)** *(Zhu et al., IEEE ISSRE 2023)*
- **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** *(Microsoft Research)* 与 **[ITBench](https://github.com/ibm-research/ITBench)** *(IBM Research)*
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* · **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** · **[PASTE](https://arxiv.org/abs/2603.18897)** · **[SiteMind](https://github.com/DRAG0NM/SiteMind)**

### 开放协议与核心技术栈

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

## 引用与许可协议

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

本仓库全部代码采用 **[PolyForm Noncommercial License 1.0.0](./LICENSE)**（`PolyForm-Noncommercial-1.0.0`，非商业源码可用许可）：允许个人学习、学术研究、教学及非商业用途免费使用与修改，**禁止任何形式的商业用途**；如需商业授权，请联系作者另行获取书面许可。第三方依赖声明、SBOM、安全披露与贡献规范详见 [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md)、[`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json)、[`SECURITY.md`](./SECURITY.md) 与 [`CONTRIBUTING.md`](./CONTRIBUTING.md)。

<p align="center"><sub>Intermind · v2.0.0</sub></p>
