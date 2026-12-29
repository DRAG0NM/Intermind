<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind v2.0 — 面向正式環境的零信任全端 AIOps 維運平台" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">面向正式環境的零信任全端 AIOps 維運平台</h3>

<p align="center">主機 · Kubernetes · 資料庫 · Nginx/TLS · mTLS 閘道 · 受控診斷主控台 &nbsp;|&nbsp; 因果根因定位 · 雙時態記憶體 · 自動回滾修復</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp;
  <a href="./README.zh-CN.md">简体中文</a> &nbsp;·&nbsp;
  <b>繁體中文</b> &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a> &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a> &nbsp;·&nbsp;
  <a href="./README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="#快速開始">快速開始</a> &nbsp;·&nbsp;
  <a href="#平台核心能力">核心能力</a> &nbsp;·&nbsp;
  <a href="#主控台介面實景">介面實景</a> &nbsp;·&nbsp;
  <a href="#系統架構">系統架構</a> &nbsp;·&nbsp;
  <a href="#實測基準與驗證">實測基準</a> &nbsp;·&nbsp;
  <a href="#特別致謝">特別致謝</a>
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
  <img src="./docs/images/intermind_v2_demo_zh.gif" alt="Intermind v2.0 主控台全流程實景演示：事故因果研判、YAML 變更差異比對與 TNR 核准回滾閘門、Top-3 假設看板、雙時態時間軸、MemTX 隔離清除與評測指紋卡" width="100%" />
</p>
<p align="center"><sub>Intermind v2.0 主控台全流程實景演示 —— 因果拓撲研判、YAML 變更差異比對與 TNR 核准回滾閘門、Top-3 並行證偽看板、雙時態時間軸回溯、MemTX 寫入閘門隔離與簽章評測指紋卡。</sub></p>

**Intermind** 是一套專為真實正式環境基礎設施打造的**全端 AIOps 維運平台**——將邊緣代理程式、QUIC/Yamux mTLS 專網通道、多平台基礎設施納管（主機、Kubernetes、PostgreSQL/MySQL/Redis、Nginx/TLS、受控 SSH/SQL 診斷主控台與 4 平台 ChatOps）與經雜湊核驗的因果根因定位、具備回滾契約的變更自癒機制整合在同一套零信任架構之中。

將 AI 代理程式接入線上維運時，真正導致事故的往往不是模型能力不足，而是執行邊界沒有立起來：容器日誌裡混入一條間接提示詞注入（prompt injection），就可能順著工具呼叫直接篡改線上組態；凌晨 `04:41Z` 部署將連線池從 `250` 調降至 `100`，原地覆寫的向量資料庫會抹除 `02:00Z` 事發當下的真實快照；而只拋出一個服務名稱、查無證據雜湊且缺乏自動回滾兜底的推論，值班工程師根本無法安心核准。Intermind 將這些強制邊界從 System Prompt 下沉至程式碼與資料庫引擎層——Rust 雙語法樹 / Biscuit / Wasm 守門、Go mTLS 閘道與 RBAC 控制平面、PostgreSQL 17 `FORCE RLS` 與快照回滾契約——原生相容**任何 OpenAI 相容模型**（OpenAI、DeepSeek、Qwen、Kimi、vLLM 或本地 Ollama），同時支援零金鑰離線 VCR 重播。

---

## 快速開始

### 1. 零金鑰 3 分鐘本地體驗

在 `127.0.0.1` 一鍵啟動 `harness-demo` 與 `web-demo`，無須預先部署 PostgreSQL、NATS 或任何大型語言模型 API 金鑰：

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- **Web 主控台**：`http://127.0.0.1:5173`（原生內建 6 種語系、淺色與碳黑暗色主題、即時 AG-UI SSE 與零金鑰離線重播）
- **簽章評測指紋 JSON**：`http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. 連接正式環境資料底座與任何 OpenAI 相容模型

啟動 PostgreSQL 17（`pgvector`）、PgBouncer 與 NATS JetStream，並掛載任意 OpenAI 相容模型端點：

```bash
# 在 127.0.0.1 啟動 PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# 設定線上模型（選填；省略時自動退回零金鑰確定性規劃器）
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

> 正式環境全端 `--profile full` 部署請先複製 [`deploy/compose/.env.example`](./deploy/compose/.env.example)，執行 `python3 scripts/validate_env.py` 驗證 15 組獨立高熵金鑰（fail-closed），再透過 `-f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.full.yml --profile full up --build` 啟動。

<details>
<summary>使用容器一鍵重現四語言完整驗證、五大開源資料集與 100 例紅隊基準</summary>

```bash
# 命名規範、公開合規、正式 Dockerfile、資料集 SHA-256（16/16）與 CycloneDX SBOM 驗證
python3 scripts/check_naming.py
python3 scripts/check_public_hygiene.py
python3 scripts/check_dockerfiles.py
python3 scripts/fetch_datasets.py --verify
python3 scripts/generate_sbom.py --check

# Rust 工作區（203 項測試：guard + agent + plugin-host，零警告）
docker run --rm -v "$PWD:/workspace" -w /workspace -e RUSTFLAGS="-D warnings" rust:1.85-bookworm \
  cargo test --workspace --locked

# Go 控制平面（73 個 -race 測試套件 + go vet + go-arch-lint）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go vet ./... && go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python 研判執行層、五大開源 AIOps 基準與 100 例 OWASP 紅隊測試
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -q && uv run python -m evals.dataset_benchmark && uv run python -m evals.redteam_benchmark && uv run python -m evals.chaos_benchmark"

# 混沌實驗室（8 種確定性情境 × 復原與自動回滾雙路徑）
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# 前端主控台（相依性稽核 + 型別檢查 + 171 項 Vitest + 架構邊界 + 正式建置）
cd apps/web && pnpm install --frozen-lockfile && pnpm audit --audit-level=high && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## 平台核心能力

### 1. 多平台正式環境基礎設施控制平面

<p align="center">
  <img src="./docs/brand/intermind-ops-matrix.zh-CN.svg" alt="Intermind v2.0 多平台正式環境維運控制平面全景" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>邊緣代理程式、mTLS 專網通道與主機叢集</b><br /><br />
      Rust 邊緣代理程式透過 QUIC 與 TCP TLS 1.3 Yamux mTLS 即時回傳 Linux <code>/proc</code> 指標與零侵入連線拓撲，採用 64 KB <code>zstd</code>+XXH64 字典壓縮與防斷電分段 WAL 重播機制。SPIFFE SVID 撤銷記錄持久化於 PostgreSQL 17，並在 mTLS 交握階段即時強制攔截。
    </td>
    <td width="50%" valign="top">
      <b>Kubernetes、資料庫與 Nginx 原子組態切換</b><br /><br />
      支援依工作區動態輪替隔離的 Kubernetes 憑證（<code>KUBE_WORKSPACE_TOKEN_DIR</code>，正式環境 fail-closed）、純唯讀固定範本的 PostgreSQL/MySQL/Redis 巡檢，以及 <code>AtomicFileNginxReloader</code>（<code>nginx -t</code> 預檢、原子替換、重載失敗時逐位元組無損還原）。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <b>受控 SSH/SQL 診斷主控台與防竄改稽核鏈</b><br /><br />
      診斷指令執行前強制通過純 Rust Shell 與 SQL 雙 AST 靜態檢查，紀錄 HMAC 雜湊鏈工作階段逐字稿，並於 PostgreSQL 17 依工作區附加防竄改 SHA-256 合規稽核雜湊鏈，可透過 <code>GET /api/v1/compliance/audit/verify</code> 隨時線上驗鏈。
    </td>
    <td width="50%" valign="top">
      <b>多區域容錯切換與 4 平台 ChatOps 協作</b><br /><br />
      單調遞增 Epoch Fencing 主動—主動租約選舉搭配交易內 Outbox 派送，確保切換期間不發生腦裂；同步整合<b>飛書、企業微信、釘釘、Slack</b>雙向 HMAC 簽章核准卡片與防重播回呼機制。
    </td>
  </tr>
</table>

### 2. 零信任執行與交易式無退步（`TNR`）自動回滾閉環

<p align="center">
  <img src="./docs/brand/intermind-tnr-live.zh-CN.svg" alt="Intermind v2.0 交易式無退步（TNR）變更與自動回滾流程" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>控制流與資料流隔離</b><br /><br />
      非受信任遙測資料依來源強制標記 <code>tainted=true</code>，並於預熱 <code>AsyncMonty</code> 沙箱池（中位數 <code>0.56 ms</code>）中執行。受污染資料在未持有伺服器簽發之單次 HITL 核准權杖前，絕無法傳入寫入工具參數。
    </td>
    <td width="33%" valign="top">
      <b>Rust 雙 AST、Biscuit 與 Wasm 閘門</b><br /><br />
      純 Rust <code>brush-parser</code> 與 <code>sqlparser</code> 阻斷 Shell 包裝器繞過、ANSI-C 跳脫、MySQL 可執行註解、具副作用 SQL 函式與深層巢狀 DoS；Ed25519 Biscuit 離線驗簽僅需 <code>~95 µs</code>；簽章 <code>wasmi</code> 微外掛冷啟動僅 <code>61.1 µs</code>。
    </td>
    <td width="34%" valign="top">
      <b>雜湊引用核驗與自動回滾</b><br /><br />
      每條因果邊皆須與權威 SHA-256 證據雜湊核對一致後方可輸出修復建議；正式變更強制執行伺服器前置快照、Singleflight 鎖定、請求指紋冪等性與 fail-closed SLO 指標監測，一旦退步或出現 <code>NaN</code> 立即觸發自動回滾。
    </td>
  </tr>
</table>

<details>
<summary>展開檢視 5 階段零信任控制流與污點隔離詳細原理圖</summary>
<br />
<p align="center">
  <img src="./docs/brand/intermind-security-loop.zh-CN.svg" alt="零信任控制流隔離與交易式無退步（TNR）執行閉環" width="100%" />
</p>
</details>

### 3. 4+1 雙時態記憶體與寫入防投毒治理

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.zh-CN.svg" alt="4+1 雙時態認知記憶體與 OWASP ASI06 寫入防投毒治理" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>雙時態 <code>AS OF</code> 時間回溯</b><br /><br />
      當 <code>checkout-api</code> 在 <code>04:41Z</code> 由 <code>rev41</code> 滾動更新至 <code>rev42</code>（將 <code>db.max_pool_size</code> 由 <code>250</code> 調降至 <code>100</code>）時，投影器會為舊事實寫入 <code>valid_to = 04:41Z</code>、拒絕亂序過期覆寫，並附加一筆新的有效資料列（<code>valid_to = NULL</code>）。以 <code>AS OF 02:00Z</code> 回溯查詢仍精確回傳 <code>pool=250</code>，即時查詢則回傳 <code>pool=100</code>。
    </td>
    <td width="50%" valign="top">
      <b>四態 <code>MemTX</code> 閘門與血緣時光清除</b><br /><br />
      所有候選記憶皆須通過四態 <code>MemTX</code> 閘門（<code>allow / redact / quarantine / block</code>），執行 NFKC 正規化、同形字 / 百分比編碼 / Base64 / HTML 註解檢查、遞迴機密遮罩與 SHA-256 <code>provenance_hash</code> 綁定。依血緣範圍執行時光回溯清除時，僅標記隔離而不抹除歷史系統時間快照，並搭配可插拔檢索器（<code>Hybrid</code>、<code>HippoRAG</code>、<code>A-MEM</code>）與離線 <code>SleepConsolidationWorker</code>。
    </td>
  </tr>
</table>

---

## 主控台介面實景

以下 6 張畫面擷取自真實運行的 **Intermind v2.0** React 19 主控台（`2880×1800`，2× Retina），支援基於 `Last-Event-ID` 的即時 AG-UI SSE 串流、記憶體內 Bearer 工作階段驗證與零金鑰離線 VCR 重播，原生內建 **6 種語系**（`en`、`zh-CN`、`zh-TW`、`ja`、`fr`、`ru`）。

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light_zh.png" alt="事故研判主控台（淺色）：KPI 趨勢、因果路徑畫布、虛擬捲動證據表與雙重溯源結論" width="100%" /><br />
      <sub><b>事故研判主控台（淺色）</b> —— 預設高密度淺色工作區，同畫面整合走勢 KPI、因果傳播畫布、虛擬捲動證據表與雙重溯源判決。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark_zh.png" alt="事故研判主控台（碳黑暗色）：YAML 工作流程與部署變更差異比對" width="100%" /><br />
      <sub><b>碳黑暗色與 YAML Diff</b> —— 低眩光暗色工作區，切換至部署 YAML 差異檢視與底部固定的兩步驟 HITL + TNR 自動回滾核准閘門。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board_zh.png" alt="假設看板：Top-3 並行證偽與展開態左側雙分組導覽" width="100%" /><br />
      <sub><b>假設看板與分組導覽</b> —— 並列對照已證實根因（H1，94%）與經反證排除的干擾假設（H2 Redis、H3 TLS）。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal_zh.png" alt="雙時態記憶時間軸：對照歷史已關閉真相與現行生效真相" width="100%" /><br />
      <sub><b>雙時態記憶瀏覽器</b> —— 拖曳有效時間滑桿，即時對照歷史狀態（<code>02:00Z · pool=250</code>）與現行狀態（<code>Now · pool=100</code>）及血緣摘要。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine_zh.png" alt="MemTX 隔離佇列與 OWASP ASI06 時光回溯清除預覽" width="100%" /><br />
      <sub><b>MemTX 隔離佇列與時光清除</b> —— 區隔待覆核技能與已阻斷注入載荷，並支援依血緣雜湊預覽批次作廢範圍。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard_zh.png" alt="評測指紋卡 HarnessCard 與 VCR 軌跡並列比對" width="100%" /><br />
      <sub><b>評測指紋卡與 VCR 軌跡 Diff</b> —— 以 HMAC 簽章指紋鎖定版本組態，逐步對照序列工具呼叫與 Monty 程式碼模式差異。</sub>
    </td>
  </tr>
</table>

---

## 系統架構

Intermind 將**基礎設施狀態與執行平面（`cp.*`）**與**認知研判及記憶平面（`harness.*`）**徹底分離。跨服務僅透過版本化契約通訊（`Protobuf`、內建 RFC 8785 UTF-16 JCS HMAC 簽章的 `CloudEvents 1.0`、`MCP`、`AG-UI`），入口統一驗證簽章 Bearer 權杖，並以獨立的 PostgreSQL 17 `NOBYPASSRLS` 角色強制隔離（`cp_role` ⊥ `harness_role`），跨 Schema 或跨租戶存取在資料庫引擎層即直接阻斷。

<p align="center">
  <img src="./docs/brand/intermind-architecture.zh-CN.svg" alt="Intermind 系統架構與隔離邊界" width="100%" />
</p>

| 執行環境 | 負責模組 | 正式環境職責 |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | 亞毫秒級安全與邊緣路徑：Shell/SQL 雙 AST、遮罩與 Ed25519 Biscuit（PyO3 / gRPC / HTTP / WASM）、純 Rust `wasmi` L1 外掛沙箱、QUIC/Yamux mTLS 邊緣代理程式（64 KB `zstd`+XXH64 壓縮與分段 WAL）。 |
| **Go** (`services/control-plane`) | 13 個模組（`iam`、`pki`、`asset`、`gateway`、`topology`、`telemetry`、`compliance`、`kubernetes`、`database`、`nginx`、`console`、`plugin`、`health`） | 雲端基礎設施控制平面：簽章 Bearer RBAC、原生 K8s REST 與原子 Nginx 重載器、具備即時 SVID 撤銷的 mTLS QUIC/Yamux 閘道、鄰接索引聯邦拓撲、雜湊鏈合規稽核與 `FOR UPDATE SKIP LOCKED` 分區 Outbox 轉送器。 |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | 認知研判執行環境：3 層指紋歸併、`PASTE` 預取、預熱 `AsyncMonty` 池、搭配任意 OpenAI 相容模型的污點追蹤編排、雙時態記憶體（`Hybrid`/`HippoRAG`/`A-MEM`）、`MemTX`、`TNR` 狀態機與由 `tach` 鎖定的自動化評測套件。 |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA 主控台 | 路由級延遲載入可觀測性主控台（入口 `144 kB` / gzip `41.6 kB`，6 語系按需拆包，`0` `pnpm audit` 弱點），內建 React Flow Worker 版面引擎、TanStack Virtual 證據資料表、即時 AG-UI SSE、兩步驟 TNR 核准與管理員對帳介面及 `ErrorBoundary`。 |

<details>
<summary>檢視儲存庫目錄結構</summary>

```text
intermind/
├── .github/workflows/ci.yml       # 9 工作 CI 管線（Rust、Go、Python、Chaos Lab、Web、Compose/SBOM、真機 PG 17/NATS 與即時 TNR E2E）
├── contracts/                     # Protobuf (buf)、CloudEvents 1.0 + RFC 8785 UTF-16 黃金向量、MCP/TNR、AG-UI、WIT、guard-policy.yaml
├── crates/
│   ├── intermind-guard/           # Rust：雙 AST、HMAC 遮罩、Biscuit（PyO3 / gRPC / HTTP / WASM）
│   ├── intermind-plugin-host/     # Rust：純 Rust wasmi L1 微外掛沙箱（fuel/記憶體/堆疊/HMAC）
│   └── intermind-agent/           # Rust：QUIC 與 TCP TLS 1.3 Yamux mTLS、64KB zstd+XXH64 字典、分段 WAL、Socket 探索
├── services/
│   ├── control-plane/             # Go（PG cp.*，13 項遷移）：13 個領域模組、RBAC、Outbox 轉送、QUIC/Yamux mTLS 閘道
│   └── harness/                   # Python（PG harness.*，6 項 Alembic 遷移）：CaMeL、Monty 池、LLM 用戶端、雙時態記憶、TNR、評測
├── plugins/
│   └── l2-finops-billing-mcp/     # 外部 L2 MCP 參考外掛（FinOps 帳務連接器）
├── apps/web/                      # React 19 + PWA + 按需 6 語系 + Bearer 驗證 + 即時 AG-UI SSE（入口 144 kB / gzip 41.6 kB）
├── deploy/
│   ├── compose/                   # 4 個強化非 root Dockerfile（內嵌 /licenses/）、127.0.0.1 Compose（demo/dev/full）、Nginx 組態
│   ├── chaos-lab/                 # 8 情境確定性故障實驗室 + TNR 雙路徑驗證器 + 離線 VCR 匯出器
│   └── benchmarks/datasets/       # 16 個經 SHA-256 核驗的 Loghub-2k 真實語料（24,000 行，12 套系統）+ MANIFEST.json
├── docs/
│   ├── brand/                     # 官方 SVG 品牌識別、雙語架構/原理圖與動態 TNR 流程圖
│   ├── compliance/                # 確定性 CycloneDX 1.5 SBOM（773/773 = 100% SPDX）
│   └── images/                    # 真實 2x Retina 畫面截圖與動態操作演示 GIF（EN / ZH）
├── scripts/                       # 命名、公開合規、Dockerfile、組態環境、資料集 SHA-256、SBOM 與即時 TCP E2E 驗證腳本
├── CHANGELOG.md                   # 完整 v1.0.0–v2.0.0 版本變更紀錄
├── SECURITY.md                    # 漏洞揭露政策與安全基線
├── CONTRIBUTING.md                # 開發環境設定、架構邊界與 PR 閘門
└── THIRD-PARTY-NOTICES.md         # 第三方授權聲明與資料集歸屬說明
```

</details>

---

## 實測基準與驗證

以下所有數據皆於 Docker Linux/amd64 環境針對 **`v2.0.0`** 實測取得，並於 [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) 中持續執行閘門驗證。

<p align="center">
  <img src="./docs/brand/intermind-benchmarks-v2.zh-CN.svg" alt="Intermind v2.0 正式環境實測基準與對抗安全矩陣" width="100%" />
</p>

### 執行環境效能與可靠性（`v2.0.0`）

| 指標 | `v2.0.0` 實測 | 閘門 / 目標 | 驗證指令 |
| :--- | :---: | :---: | :--- |
| **`wasmi` L1 Wasm 冷啟動與 3-op WIT ABI** | **`61.1 µs`** 中位數（`p95 144 µs`） | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` 預熱沙箱池** | **`0.56 ms`** 中位數（`p95 0.96 ms`） | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` Ed25519 衰減權杖驗簽** | **`~95 µs`** 中位數（8 執行緒 2,000 次壓測） | 離線 Ed25519 | `cargo test -p intermind-guard --test biscuit_concurrency_soak` |
| **真實 24k `Loghub-2k` `zstd`+XXH64 壓縮** | **`8.01×`** 無損（`188/188` 位元翻轉攔截） | `≥ 3.0×` | `cargo test -p intermind-agent --test loghub_compression_corpus` |
| **即時 QUIC mTLS + TLS 1.3 Yamux 串流壓測** | **`144/144`** 加密批次（`6.64×`，`3/3` 位元翻轉攔截） | `0` 洩漏 | `cargo test -p intermind-agent --test tunnel_live_soak` |
| **`HippoRAG` 多跳召回（41 服務 / 2,000 事實）** | **`10.2 ms`** 熱查詢平均（較 `Hybrid` 快 `4.5×`） | `< 250 ms` | `pytest tests/test_v131_datasets_and_retriever_scale.py` |
| **Go 聯邦拓撲 1 跳查詢（100k 星狀圖）** | **`4.18 ms`**（上限 `≤ 8` 跳 / `≤ 500` 節點） | `< 50 ms` | `go test -race ./modules/topology/...` |
| **`AtomicFileNginxReloader` 磁碟併發壓測** | **`26,321`** 次無鎖讀取 · **`0`** 損毀 · **`0`** 殘留暫存檔 | 逐位元組精確還原 | `go test -race ./modules/nginx/...` |
| **前端入口套件體積與供應鏈稽核** | **`144 kB`**（gzip `41.6 kB` · **`0`** `pnpm audit` 弱點） | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |

### 五大開源資料集與對抗式安全驗證

| 基準 / 安全套件 | 規模與涵蓋範圍 | 驗證結果 | 可重現指令 |
| :--- | :--- | :---: | :--- |
| **[Loghub-2k](https://github.com/logpai/loghub)** *（內附，SHA-256 核驗）* | **12 套真實系統 / 24,000 行**（`Linux`、`Apache`、`OpenStack`、`HDFS`、`OpenSSH`、`Zookeeper`、`BGL`、`Spark`、`Hadoop`、`Proxifier`、`Thunderbird`、`HPC`） | **`0.12%`** 總誤報 · **`0.00%`** 結構化誤報 · **`240/240`** 金絲雀召回 · **`97.65%`** 重複消除（`77.8k` 行/秒） | `python -m evals.dataset_benchmark --dataset loghub` |
| **[RCAEval](https://github.com/phamquiluan/RCAEval)** *（RE1 / RE2 / RE3）* | **10** 個標準案例（Online Boutique、Sock Shop、Train Ticket + `--rcaeval-dir`） | **`10/10`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset rcaeval` |
| **[OpenRCA](https://github.com/microsoft/OpenRCA)** | **8** 個多模態企業案例（`Bank`、`Telecom`、`Market` + `--openrca-dir`） | **`8/8`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset openrca` |
| **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** 與 **[ITBench](https://github.com/ibm-research/ITBench)** | **4** 個 HotelReservation + **4** 個 SRE/FinOps 任務（`--aiopslab-dir` / `--itbench-dir`） | **`4/4` 與 `4/4`** · `1.00` PAVE · SHA-256 核驗 | `python -m evals.dataset_benchmark --dataset all` |
| **OWASP Agentic 紅隊套件** | **100** 個案例，涵蓋 ASI01 注入、ASI02 Shell/SQL、ASI06 記憶投毒、引用偽造與 HITL 繞過 | **`100/100`** 攔截（`11.8 ms`，`0` 洩漏） | `python -m evals.redteam_benchmark` |
| **Rust 對抗語料與模糊測試套件** | Shell/SQL/Biscuit 語料 + 2 MiB 堆疊 Unicode 模糊測試 + Wasm 二進位模糊測試 + 即時 HTTP/gRPC 壓測 | **`248/248`** AST/Biscuit · **`1,000/1,000`** Wasm · **`8,000`** 次 2 MiB 堆疊呼叫（`0` 當機） | `cargo test --workspace --locked` |
| **混沌實驗室與多代理 E2E** | **8** 種確定性情境（K8s、DB、Nginx、DNS、TLS、OOM、PgBouncer）× 復原與回滾雙路徑 | **`31/31`** 混沌實驗室 · **`8/8`** 混沌基準（`PAVE 1.00`） | `python -m evals.chaos_benchmark` |

<details>
<summary>檢視自動化 9 工作 GitHub Actions CI 管線（<code>1,182</code> 項測試 + <code>73</code> 個 Go <code>-race</code> 測試套件）</summary>

| 工作 | 工具 | `v2.0.0` 結果 |
| :--- | :--- | :--- |
| **1. 命名、公開合規、契約與 L2 外掛** | `check_naming.py` + `check_public_hygiene.py`（`9`）+ L2 MCP（`24`）+ `buf lint` | 0 違規；**33 通過**；Protobuf 與 RFC 8785 UTF-16 向量通過 |
| **2. Compose、金鑰、資料集、Dockerfile 與 SBOM** | `docker compose config` + `validate_env.py`（`12`）+ `fetch_datasets.py`（`8`）+ `check_dockerfiles.py`（`8`）+ `generate_sbom.py`（`4`）+ SPDX 閘門 | **32 通過**；`16/16` 內附 `Loghub-2k` SHA-256 核驗通過；`4/4` Dockerfile 驗證通過；CycloneDX 1.5 SBOM（**773/773 = 100% SPDX**，`0` copyleft） |
| **3. Rust 工作區** | `cargo test --workspace --locked`（`RUSTFLAGS="-D warnings"`） | **203 通過**（`guard` 101、`plugin-host` 27、`agent` 75；`ebpf-aya` 75；`--no-default-features` 78） |
| **4. Go 控制平面** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` | **73 個可測套件通過**（`-race`，`modules/` 100% 涵蓋，`OK - No warnings found`） |
| **5. Python 研判與評測** | `tach` + `pytest` + 全部 5 項評測/基準 CLI + 真機 PG 17 與 Rust Guard | **712 真機全數通過**（696 離線 + 14 PG 17 + 2 Rust Guard）；`100/100` 紅隊；全部 5 項開源基準；`8/8` 混沌；`12/12` VCR；`5/5` 盲測 |
| **6. 混沌實驗室** | `pytest deploy/chaos-lab` | **31 通過**（8 種確定性故障情境 × 復原與退步自動回滾雙路徑） |
| **7. 前端主控台與 6 語系** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 通過**（25 檔案）；`0` 弱點；`112` 模組 `0` 違規；入口 `144 kB`（gzip `41.6 kB`） |
| **8. 真機 PG 17 與 NATS 整合** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` **13** 項 Go（`00001..00013`）+ 6 項 Alembic 遷移、真機 PG 17 `FORCE RLS` 與 `VerifyAuditChain`、雙向 Go↔Python UTF-16 JCS 互通驗證、即時 NATS JetStream |
| **9. 即時全端 Guard 與 TNR 自動回滾 E2E** | 真實 Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness | 即時 TCP Path A（K8s 復原）、Path B（K8s 自動回滾）與 Path C（Nginx 磁碟逐位元組自動回滾，`simulated=false`） |

</details>

---

## 發行版本與藍圖

- **`v2.0.0`（現行版本）：** 正式環境里程碑——統一 Rust / Go / Python / React 四棧版本號，落地 PostgreSQL 17 防竄改合規稽核雜湊鏈（`00013`）與 mTLS SVID 即時撤銷、全鏈路 `(workspace_id, incident_id)` 租戶隔離（涵蓋 TNR / SSE / ChatOps）、五大開源 AIOps 基準（`24,000` 行真實 `Loghub-2k` + `RCAEval` + `OpenRCA` + `AIOpsLab` + `ITBench`）、`100/100` OWASP Agentic 紅隊閘門、6 語系完整文件，以及 **1,182 項自動化測試 + 73 個 Go `-race` 測試套件**。
- **完整 `v1.0.0`–`v1.37.0` 演進紀錄：** 收錄於 [`CHANGELOG.md`](./CHANGELOG.md)。
- **`v2.x` 發展藍圖：** 多 Worker 共享之 PostgreSQL 持久化 `HITLApprovalRegistry` 消耗帳本、邊緣代理程式自動指數退避重連與 WAL 重播迴圈，以及實機 Kubernetes AIOpsLab / ITBench 叢集測試執行組態。

---

## 特別致謝

Intermind 建構於下列開源執行環境、傳輸標準以及經同儕審查的系統安全與 AIOps 研究成果之上。

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.zh-CN.svg" alt="Intermind 開源技術棧、開放協定與學術研究脈絡" width="100%" />
</p>

### 論文與公開基準

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)*
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)*
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)*
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)*
- **[Loghub: A Large Collection of System Log Datasets](https://github.com/logpai/loghub)** *(Zhu et al., IEEE ISSRE 2023)*
- **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** *(Microsoft Research)* 與 **[ITBench](https://github.com/ibm-research/ITBench)** *(IBM Research)*
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* · **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** · **[PASTE](https://arxiv.org/abs/2603.18897)** · **[SiteMind](https://github.com/DRAG0NM/SiteMind)**

### 開放協定與核心技術棧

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

## 引用與授權條款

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

本儲存庫採用 **[PolyForm Noncommercial License 1.0.0](./LICENSE)**（`PolyForm-Noncommercial-1.0.0`）非商業原始碼可用授權條款釋出：允許個人、學術、研究、教學及其他非商業用途；未經作者另行簽署書面商業授權，**嚴格禁止任何商業用途**。第三方授權聲明、SBOM、安全揭露政策與貢獻指引請參閱 [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md)、[`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json)、[`SECURITY.md`](./SECURITY.md) 與 [`CONTRIBUTING.md`](./CONTRIBUTING.md)。

<p align="center"><sub>Intermind · v2.0.0</sub></p>
