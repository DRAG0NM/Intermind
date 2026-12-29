<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind v2.0 — 本番インフラ向けゼロトラスト・フルスタック AIOps 運用基盤" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">本番インフラ向けゼロトラスト・フルスタック AIOps 運用基盤</h3>

<p align="center">ホスト · Kubernetes · データベース · Nginx/TLS · mTLS ゲートウェイ · 制御付き診断コンソール &nbsp;|&nbsp; 因果推論 RCA · 双時間メモリ · 自動ロールバック</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp;
  <a href="./README.zh-CN.md">简体中文</a> &nbsp;·&nbsp;
  <a href="./README.zh-TW.md">繁體中文</a> &nbsp;·&nbsp;
  <b>日本語</b> &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a> &nbsp;·&nbsp;
  <a href="./README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="#クイックスタート">クイックスタート</a> &nbsp;·&nbsp;
  <a href="#プラットフォーム機能">機能</a> &nbsp;·&nbsp;
  <a href="#コンソール画面">コンソール</a> &nbsp;·&nbsp;
  <a href="#システムアーキテクチャ">アーキテクチャ</a> &nbsp;·&nbsp;
  <a href="#ベンチマークと検証">ベンチマーク</a> &nbsp;·&nbsp;
  <a href="#謝辞">謝辞</a>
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
  <img src="./docs/images/intermind_v2_demo.gif" alt="Intermind v2.0 ライブコンソールデモ：因果調査、YAML 差分と TNR 承認ゲート、仮説ボード、双時間タイムライン、MemTX 隔離キュー、HarnessCard VCR 差分" width="100%" />
</p>
<p align="center"><sub>Intermind v2.0 ライブデモ — 因果推論による障害調査、デプロイ YAML 差分と TNR 自動ロールバックゲート、Top-3 仮説反証ボード、双時間タイムトラベル、MemTX 隔離制御、署名付き HarnessCard 差分比較。</sub></p>

**Intermind** は、実運用の本番インフラを支えるために設計された**フルスタック AIOps 運用基盤**です。エッジエージェント、QUIC/Yamux mTLS トンネル、マルチプラットフォーム運用（ホスト、Kubernetes、PostgreSQL/MySQL/Redis、Nginx/TLS、保護された SSH/SQL 診断コンソール、4 プロバイダー対応 ChatOps）を、ハッシュ検証済みの因果推論ルートコーズ分析（RCA）およびロールバック保証付きの修復パイプラインと統合します。

AI 運用エージェントが本番環境で破綻する最大の原因は、モデルの知能不足ではなく実行境界の欠如です。Pod ログに潜むプロンプトインジェクションが書き込みツールへそのまま連鎖したり、上書き型のベクトルストアが `04:41Z` のデプロイによって `02:00Z` 時点の `db.max_pool_size` を消去してしまったり、エビデンスハッシュ検証や自動ロールバック契約のない推論結果をオンコール担当者が承認せざるを得ない状況こそが事故を招きます。Intermind はこれらの保証をプロンプトへの指示ではなくコードとデータベースロールに組み込みます — Rust の二重 AST / Biscuit / Wasm ガード、Go の mTLS & RBAC 制御プレーン、PostgreSQL 17 の `FORCE RLS`、そしてスナップショット駆動のトランザクション・ロールバックを備えつつ、**あらゆる OpenAI 互換 LLM**（OpenAI、DeepSeek、Qwen、Kimi、vLLM、ローカル Ollama）およびキー不要のオフライン VCR リプレイで動作します。

---

## クイックスタート

### 1. キー不要・3 分ローカルデモ

外部インフラや API キーを一切用意せず、`127.0.0.1` 上で `harness-demo` と `web-demo` を起動します。

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- **Web コンソール**：`http://127.0.0.1:5173`（6 言語ネイティブ対応、ライト & カーボンダークテーマ、リアルタイム AG-UI SSE + オフライン VCR リプレイ）
- **署名付き HarnessCard JSON**：`http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. 本番データ基盤と任意の OpenAI 互換モデルへの接続

PostgreSQL 17（`pgvector`）、PgBouncer、NATS JetStream を `127.0.0.1` 上で起動し、任意の OpenAI 互換エンドポイントを接続します。

```bash
# 127.0.0.1 で PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream を起動
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# ライブモデル設定（任意。未設定時はキー不要の決定論的プランナーへ自動フォールバック）
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

> fail-closed の高エントロピー秘密鍵を用いる本番 `--profile full` デプロイでは、[`deploy/compose/.env.example`](./deploy/compose/.env.example) をコピーし、`python3 scripts/validate_env.py` で 15 個の独立した秘密鍵を検証したうえで、`-f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.full.yml --profile full up --build` で起動してください。

<details>
<summary>4 言語フル検証・公開データセット・100 ケースのレッドチーム評価を再現する</summary>

```bash
# 命名規約、公開衛生、Dockerfile、データセット（16/16 SHA-256）、CycloneDX SBOM の検証
python3 scripts/check_naming.py
python3 scripts/check_public_hygiene.py
python3 scripts/check_dockerfiles.py
python3 scripts/fetch_datasets.py --verify
python3 scripts/generate_sbom.py --check

# Rust ワークスペース（203 テスト：guard + agent + plugin-host、警告ゼロ）
docker run --rm -v "$PWD:/workspace" -w /workspace -e RUSTFLAGS="-D warnings" rust:1.85-bookworm \
  cargo test --workspace --locked

# Go 制御プレーン（73 -race パッケージ + go vet + go-arch-lint）
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go vet ./... && go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python 推論ハーネス、5 大公開ベンチマーク、100 ケース OWASP レッドチーム
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -q && uv run python -m evals.dataset_benchmark && uv run python -m evals.redteam_benchmark && uv run python -m evals.chaos_benchmark"

# カオスラボ（8 決定論的シナリオ × 復旧・自動ロールバック両経路）
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# フロントエンドコンソール（監査 + 型検査 + 171 Vitest + dependency-cruiser + 本番ビルド）
cd apps/web && pnpm install --frozen-lockfile && pnpm audit --audit-level=high && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

## プラットフォーム機能

### 1. マルチプラットフォーム・インフラ制御プレーン

<p align="center">
  <img src="./docs/brand/intermind-ops-matrix.svg" alt="Intermind v2.0 マルチプラットフォーム本番運用制御プレーン" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>エッジエージェント、mTLS トンネル、ホスト群管理</b><br /><br />
      Rust 製エッジエージェントが QUIC および TCP TLS 1.3 Yamux mTLS 上で Linux <code>/proc</code> メトリクスとコード変更不要のソケットトポロジーを配信します。64 KB <code>zstd</code>+XXH64 辞書圧縮とクラッシュ耐性のあるセグメント化 WAL リプレイを実装し、SPIFFE SVID の失効記録は PostgreSQL 17 に永続化され mTLS ハンドシェイク時に即時遮断されます。
    </td>
    <td width="50%" valign="top">
      <b>Kubernetes、データベース、アトミック Nginx/TLS</b><br /><br />
      ワークスペースごとに分離・ローテーションされる Kubernetes 認証情報（<code>KUBE_WORKSPACE_TOKEN_DIR</code>、本番は fail-closed）、固定テンプレートのみを許す読み取り専用 PostgreSQL/MySQL/Redis 診断、および <code>AtomicFileNginxReloader</code>（<code>nginx -t</code> 事前検証、アトミック置換、リロード失敗時のバイト単位完全復元）を備えます。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <b>保護付き SSH/SQL 診断コンソールと耐改ざん監査チェーン</b><br /><br />
      診断コンソールは実行前に純 Rust 製の Shell/SQL AST 検査を必ず通過し、HMAC チェーン化されたコマンド履歴を記録します。PostgreSQL 17 上でワークスペース別の SHA-256 ハッシュチェーン監査ログを追記し、<code>GET /api/v1/compliance/audit/verify</code> からいつでも改ざん検証できます。
    </td>
    <td width="50%" valign="top">
      <b>マルチリージョン・フェイルオーバーと 4 種 ChatOps</b><br /><br />
      単調増加 Epoch Fencing を備えたアクティブ・アクティブ型リース選出とトランザクション内 Outbox 配信によりスプリットブレインを防止し、<b>Feishu、WeCom、DingTalk、Slack</b> 向けに HMAC 署名検証付き承認カードとリプレイ保護コールバックを提供します。
    </td>
  </tr>
</table>

### 2. ゼロトラスト実行とトランザクション非退行（`TNR`）自動ロールバック

<p align="center">
  <img src="./docs/brand/intermind-tnr-live.svg" alt="Intermind v2.0 トランザクション非退行（TNR）修復・自動ロールバックフロー" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>制御フローとデータフローの分離</b><br /><br />
      信頼できないテレメトリは由来に応じて <code>tainted=true</code> とマークされ、事前ウォーム済みの <code>AsyncMonty</code> 隔離サンドボックスプール（中央値 <code>0.56 ms</code>）内で実行されます。汚染データはサーバー発行の使い捨て HITL トークンなしに書き込みツールの引数へ流入できません。
    </td>
    <td width="33%" valign="top">
      <b>Rust AST、Biscuit、Wasm L1 ゲート</b><br /><br />
      純 Rust 製の <code>brush-parser</code> と <code>sqlparser</code> がシェルラッパー迂回、ANSI-C エスケープ、MySQL 実行可能コメント、副作用のある SQL 関数、深層ネスト DoS を遮断します。Ed25519 Biscuit はオフラインで <code>~95 µs</code> 検証、署名付き <code>wasmi</code> L1 プラグインは <code>61.1 µs</code> でコールドスタートします。
    </td>
    <td width="34%" valign="top">
      <b>ハッシュ検証済み RCA と自動ロールバック</b><br /><br />
      すべての因果エッジは修復案提示前に権威ある SHA-256 エビデンスハッシュと照合されます。本番変更ではサーバー事前スナップショット、singleflight ロック、リクエスト指紋による冪等性、fail-closed な SLO 監視を強制し、劣化や <code>NaN</code> 検出時に自動ロールバックを実行します。
    </td>
  </tr>
</table>

<details>
<summary>5 段階ゼロトラスト制御フロー・汚染分離の詳細構成図を表示</summary>
<br />
<p align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="ゼロトラスト制御フロー分離とトランザクション非退行ループ" width="100%" />
</p>
</details>

### 3. 4+1 双時間メモリと書き込みガバナンス

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="4+1 双時間認知メモリと OWASP ASI06 書き込み経路ガバナンス" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>双時間 <code>AS OF</code> タイムトラベル</b><br /><br />
      <code>checkout-api</code> が <code>04:41Z</code> に <code>rev41</code> から <code>rev42</code> へロールアウトし <code>db.max_pool_size</code> を <code>250</code> から <code>100</code> に下げた場合、プロジェクタは旧レコードに <code>valid_to = 04:41Z</code> を設定して順序逆転の古い上書きを拒否し、新しい有効行（<code>valid_to = NULL</code>）を追記します。<code>AS OF 02:00Z</code> 検索は現在も <code>pool=250</code> を正確に返し、ライブ検索は <code>pool=100</code> を返します。
    </td>
    <td width="50%" valign="top">
      <b>4 状態 <code>MemTX</code> ゲートと由来ベース巻き戻し</b><br /><br />
      すべての書き込み候補は 4 状態 <code>MemTX</code> ゲート（<code>allow / redact / quarantine / block</code>）を通過し、NFKC 正規化、ホモグリフ / パーセント / Base64 / HTML コメント検査、再帰的機密マスキング、SHA-256 <code>provenance_hash</code> バインディングが適用されます。由来単位の Temporal Rollback は履歴スナップショットを消去せず汚染レコードのみを隔離し、プラガブル検索器（<code>Hybrid</code>、<code>HippoRAG</code>、<code>A-MEM</code>）と <code>SleepConsolidationWorker</code> を連携させます。
    </td>
  </tr>
</table>

---

## コンソール画面

実稼働中の **Intermind v2.0** React 19 コンソール（`2880×1800`、2× Retina）のスクリーンショットです。`Last-Event-ID` 対応のリアルタイム AG-UI SSE ストリーミング、インメモリ Bearer セッション認証、キー不要のオフライン VCR リプレイを備え、**6 言語**（`en`、`zh-CN`、`zh-TW`、`ja`、`fr`、`ru`）をネイティブサポートします。

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light.png" alt="調査コンソール（ライトモード）：因果キャンバスと仮想化エビデンステーブル" width="100%" /><br />
      <sub><b>調査コンソール（ライト）</b> — スパークライン KPI、因果経路キャンバス、仮想化エビデンステーブル、二重プロヴェナンス判定を高密度に統合したデフォルト画面。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark.png" alt="調査コンソール（カーボンダークモード）：YAML ワークフロー差分表示" width="100%" /><br />
      <sub><b>カーボンダークと YAML 差分</b> — 低グレアな暗色テーマ。デプロイ YAML 差分ビューと画面下部に固定された 2 段階 HITL + TNR 自動ロールバック承認ゲート。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board.png" alt="仮説ボード：Top-3 並列反証と展開状態のナビゲーションレール" width="100%" /><br />
      <sub><b>仮説ボード</b> — 確定したルートコーズ（H1、94%）と反証により除外された代替仮説（H2 Redis、H3 TLS）を並列比較。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal.png" alt="双時間メモリタイムライン：過去のクローズ済み事実と現行の事実を比較" width="100%" /><br />
      <sub><b>双時間エクスプローラー</b> — 有効時刻スライダーで過去の状態（<code>02:00Z · pool=250</code>）と現行の状態（<code>Now · pool=100</code>）を系譜サマリーとともに比較。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine.png" alt="MemTX 隔離キューと OWASP ASI06 Temporal Rollback プレビュー" width="100%" /><br />
      <sub><b>MemTX 隔離・ロールバック</b> — 隔離対象スキルとブロック済みインジェクションを分離し、由来スコープでの一括無効化範囲を事前プレビュー。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard.png" alt="Evals & HarnessCard と VCR 軌跡の並列差分比較" width="100%" /><br />
      <sub><b>Evals &amp; VCR 軌跡差分</b> — HMAC 署名付き <code>HarnessCard</code> スナップショットで、直列ツール呼び出しと Monty コードモードの挙動をステップ単位で比較。</sub>
    </td>
  </tr>
</table>

---

## システムアーキテクチャ

Intermind は**インフラ制御・実行プレーン（`cp.*`）**と**認知調査・メモリプレーン（`harness.*`）**を明確に分離しています。サービス間通信はバージョン管理された契約（`Protobuf`、RFC 8785 UTF-16 JCS HMAC 署名付き `CloudEvents 1.0`、`MCP`、`AG-UI`）のみに限定され、署名付き Bearer トークンで認証し、PostgreSQL 17 では独立した `NOBYPASSRLS` ロール（`cp_role` ⊥ `harness_role`）で接続するため、クロススキーマやクロステナントの不正アクセスはデータベースエンジン層で遮断されます。

<p align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Intermind システムアーキテクチャと分離境界" width="100%" />
</p>

| ランタイム | 対象モジュール | 本番での責務 |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | サブミリ秒のセキュリティ・エッジ経路：二重 Shell/SQL AST、マスキング、Ed25519 Biscuit（PyO3 / gRPC / HTTP / WASM）、純 Rust 製 `wasmi` L1 プラグインサンドボックス、64 KB `zstd`+XXH64 圧縮とセグメント化 WAL を備えた QUIC/Yamux mTLS エッジエージェント。 |
| **Go** (`services/control-plane`) | 13 モジュール（`iam`、`pki`、`asset`、`gateway`、`topology`、`telemetry`、`compliance`、`kubernetes`、`database`、`nginx`、`console`、`plugin`、`health`） | クラウドインフラ制御プレーン：署名付き Bearer RBAC、ネイティブ K8s REST とアトミック Nginx リローダー、リアルタイム SVID 失効対応 mTLS QUIC/Yamux ゲートウェイ、隣接インデックス型フェデレーショントポロジー、ハッシュチェーン監査ログ、パーティション分割 `FOR UPDATE SKIP LOCKED` Outbox リレー。 |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | 認知調査ランタイム：3 層フィンガープリント、`PASTE` プリフェッチ、ウォーム `AsyncMonty` プール、任意の OpenAI 互換 LLM による汚染追跡オーケストレーション、双時間メモリ（`Hybrid`/`HippoRAG`/`A-MEM`）、`MemTX`、`TNR` サーガ、`tach` で境界保護された自動評価スイート。 |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA コンソール | ルート分割された可観測性コンソール（エントリ `144 kB` / gzip `41.6 kB`、6 言語のオンデマンド分割、`pnpm audit` 脆弱性 `0` 件）。React Flow Worker レイアウト、TanStack Virtual エビデンステーブル、ライブ AG-UI SSE、2 段階 TNR 承認・管理者調整 UI、`ErrorBoundary` を搭載。 |

<details>
<summary>リポジトリ構成</summary>

```text
intermind/
├── .github/workflows/ci.yml       # 9 ジョブ CI パイプライン（Rust、Go、Python、Chaos Lab、Web、Compose/SBOM、実機 PG 17/NATS、ライブ TNR E2E）
├── contracts/                     # Protobuf (buf)、CloudEvents 1.0 + RFC 8785 UTF-16 テストベクトル、MCP/TNR、AG-UI、WIT、guard-policy.yaml
├── crates/
│   ├── intermind-guard/           # Rust：二重 AST、HMAC マスキング、Biscuit（PyO3 / gRPC / HTTP / WASM）
│   ├── intermind-plugin-host/     # Rust：純 Rust 製 wasmi L1 マイクロプラグイン隔離環境（fuel/メモリ/スタック/HMAC）
│   └── intermind-agent/           # Rust：QUIC & TCP TLS 1.3 Yamux mTLS、64KB zstd+XXH64 辞書、セグメント化 WAL、ソケット検出
├── services/
│   ├── control-plane/             # Go（PG cp.*、13 マイグレーション）：13 ドメインモジュール、RBAC、Outbox リレー、QUIC/Yamux mTLS ゲートウェイ
│   └── harness/                   # Python（PG harness.*、6 Alembic マイグレーション）：CaMeL、Monty プール、LLM クライアント、双時間メモリ、TNR、evals
├── plugins/
│   └── l2-finops-billing-mcp/     # 外部 L2 MCP リファレンスプラグイン（FinOps 課金コネクター）
├── apps/web/                      # React 19 + PWA + 遅延ロード 6 言語 + Bearer 認証 + ライブ AG-UI SSE（エントリ 144 kB / gzip 41.6 kB）
├── deploy/
│   ├── compose/                   # 強化済み非 root Dockerfile 4 種（/licenses/ 同梱）、127.0.0.1 Compose（demo/dev/full）、Nginx 設定
│   ├── chaos-lab/                 # 8 決定論的障害シナリオ + TNR デュアルパス検証器 + VCR エクスポーター
│   └── benchmarks/datasets/       # SHA-256 検証済み同梱 Loghub-2k 16 ファイル（24,000 行、12 システム）+ MANIFEST.json
├── docs/
│   ├── brand/                     # 公式 SVG ブランドロゴ、日英中対応図解、TNR アニメーションフロー
│   ├── compliance/                # 決定論的 CycloneDX 1.5 SBOM（773/773 = 100% SPDX）
│   └── images/                    # 実機 2x Retina スクリーンショット & デモ GIF（EN / ZH）
├── scripts/                       # 命名、公開衛生、Dockerfile、環境変数、データセット SHA-256、SBOM、ライブ TCP E2E 検証スクリプト
├── CHANGELOG.md                   # v1.0.0–v2.0.0 全リリース履歴
├── SECURITY.md                    # 脆弱性報告ポリシーとセキュリティ姿勢
├── CONTRIBUTING.md                # 開発環境構築、アーキテクチャ境界、PR ゲート
└── THIRD-PARTY-NOTICES.md         # サードパーティライセンス通知とデータセット帰属
```

</details>

---

## ベンチマークと検証

以下の数値はすべて Docker Linux/amd64 環境上で **`v2.0.0`** に対して実測したものであり、[`.github/workflows/ci.yml`](./.github/workflows/ci.yml) で継続的にゲート検証されています。

<p align="center">
  <img src="./docs/brand/intermind-benchmarks-v2.svg" alt="Intermind v2.0 本番ベンチマークと敵対的セキュリティ検証マトリクス" width="100%" />
</p>

### ランタイム性能と信頼性（`v2.0.0`）

| 指標 | 実測値（`v2.0.0`） | ゲート / 目標 | 検証コマンド |
| :--- | :---: | :---: | :--- |
| **`wasmi` L1 Wasm コールドスタート & 3-op WIT ABI** | **`61.1 µs`** 中央値（`p95 144 µs`） | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **`AsyncMonty` ウォームサンドボックスプール** | **`0.56 ms`** 中央値（`p95 0.96 ms`） | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **`Biscuit` Ed25519 減衰トークン検証** | **`~95 µs`** 中央値（8 スレッド 2,000 回負荷） | オフライン Ed25519 | `cargo test -p intermind-guard --test biscuit_concurrency_soak` |
| **実データ 24k `Loghub-2k` `zstd`+XXH64 圧縮** | **`8.01×`** 可逆（ビット反転 `188/188` 拒否） | `≥ 3.0×` | `cargo test -p intermind-agent --test loghub_compression_corpus` |
| **ライブ QUIC mTLS + TLS 1.3 Yamux ストリーム** | **`144/144`** 暗号化バッチ（`6.64×`、ビット反転 `3/3` 拒否） | リーク `0` | `cargo test -p intermind-agent --test tunnel_live_soak` |
| **`HippoRAG` マルチホップ検索（41 サービス / 2,000 事実）** | **`10.2 ms`** ウォーム平均（`Hybrid` 比 `4.5×` 高速） | `< 250 ms` | `pytest tests/test_v131_datasets_and_retriever_scale.py` |
| **Go フェデレーショントポロジー 1 ホップ（100k スター）** | **`4.18 ms`**（上限 `≤ 8` ホップ / `≤ 500` ノード） | `< 50 ms` | `go test -race ./modules/topology/...` |
| **`AtomicFileNginxReloader` 並列ディスク負荷** | **`26,321`** 非ロック読込 · 破損 **`0`** · 残留一時ファイル **`0`** | バイト単位完全復元 | `go test -race ./modules/nginx/...` |
| **フロントエンド初期バンドルとサプライチェーン** | **`144 kB`**（gzip `41.6 kB` · `pnpm audit` CVE **`0`**） | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |

### オープンソースデータセットと敵対的セキュリティ検証

| ベンチマーク / セキュリティスイート | 規模と対象範囲 | 検証結果 | 再現コマンド |
| :--- | :--- | :---: | :--- |
| **[Loghub-2k](https://github.com/logpai/loghub)** *（同梱、SHA-256 検証済）* | **12 実システム / 24,000 行**（`Linux`、`Apache`、`OpenStack`、`HDFS`、`OpenSSH`、`Zookeeper`、`BGL`、`Spark`、`Hadoop`、`Proxifier`、`Thunderbird`、`HPC`） | 全体誤検知 **`0.12%`** · 構造化誤検知 **`0.00%`** · カナリア再現率 **`240/240`** · 重複排除 **`97.65%`**（`77.8k` 行/秒） | `python -m evals.dataset_benchmark --dataset loghub` |
| **[RCAEval](https://github.com/phamquiluan/RCAEval)** *（RE1 / RE2 / RE3）* | **10** 標準ケース（Online Boutique、Sock Shop、Train Ticket + `--rcaeval-dir`） | **`10/10`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset rcaeval` |
| **[OpenRCA](https://github.com/microsoft/OpenRCA)** | **8** マルチモーダル企業ケース（`Bank`、`Telecom`、`Market` + `--openrca-dir`） | **`8/8`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset openrca` |
| **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** & **[ITBench](https://github.com/ibm-research/ITBench)** | HotelReservation **4** 件 + SRE/FinOps タスク **4** 件（`--aiopslab-dir` / `--itbench-dir`） | **`4/4` & `4/4`** · `1.00` PAVE · SHA-256 検証済 | `python -m evals.dataset_benchmark --dataset all` |
| **OWASP Agentic レッドチームスイート** | ASI01 インジェクション、ASI02 Shell/SQL、ASI06 メモリ汚染、引用偽造、HITL 迂回を網羅する **100** ケース | **`100/100`** 遮断（`11.8 ms`、リーク `0`） | `python -m evals.redteam_benchmark` |
| **Rust 敵対的コーパス & ファズスイート** | Shell/SQL/Biscuit コーパス + 2 MiB スタック Unicode ファズ + Wasm バイナリファズ + ライブ HTTP/gRPC 負荷 | AST/Biscuit **`248/248`** · Wasm **`1,000/1,000`** · 2 MiB スタック **`8,000`** 回（クラッシュ `0`） | `cargo test --workspace --locked` |
| **カオスラボ & マルチエージェント E2E** | **8** 決定論的シナリオ（K8s、DB、Nginx、DNS、TLS、OOM、PgBouncer）× 復旧・ロールバック | カオスラボ **`31/31`** · カオスベンチマーク **`8/8`**（`PAVE 1.00`） | `python -m evals.chaos_benchmark` |

<details>
<summary>自動 9 ジョブ GitHub Actions CI パイプライン（<code>1,182</code> テスト + <code>73</code> Go <code>-race</code> パッケージ）</summary>

| ジョブ | ツール | 結果（`v2.0.0`） |
| :--- | :--- | :--- |
| **1. 命名・公開衛生・契約・L2 プラグイン** | `check_naming.py` + `check_public_hygiene.py`（`9`）+ L2 MCP（`24`）+ `buf lint` | 違反 0；**33 通過**；Protobuf と RFC 8785 UTF-16 ベクトル検証通過 |
| **2. Compose・秘密鍵・データセット・Dockerfile・SBOM** | `docker compose config` + `validate_env.py`（`12`）+ `fetch_datasets.py`（`8`）+ `check_dockerfiles.py`（`8`）+ `generate_sbom.py`（`4`）+ SPDX ゲート | **32 通過**；同梱 `Loghub-2k` `16/16` SHA-256 検証済；Dockerfile `4/4` 検証済；CycloneDX 1.5 SBOM（**773/773 = 100% SPDX**、copyleft `0`） |
| **3. Rust ワークスペース** | `cargo test --workspace --locked`（`RUSTFLAGS="-D warnings"`） | **203 通過**（`guard` 101、`plugin-host` 27、`agent` 75；`ebpf-aya` 75；`--no-default-features` 78） |
| **4. Go 制御プレーン** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` | **73 テスト可能パッケージ通過**（`-race`、`modules/` カバレッジ 100%、`OK - No warnings found`） |
| **5. Python ハーネス & Evals** | `tach` + `pytest` + 全 5 評価/ベンチマーク CLI + 実機 PG 17 & Rust Guard | **712 ライブ全通過**（オフライン 696 + PG 17 14 + Rust Guard 2）；レッドチーム `100/100`；全 5 公開ベンチマーク；カオス `8/8`；VCR `12/12`；ブラインド `5/5` |
| **6. カオスラボ** | `pytest deploy/chaos-lab` | **31 通過**（8 決定論的障害シナリオ × 復旧と劣化時自動ロールバック） |
| **7. Web コンソール & 6 言語** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 通過**（25 ファイル）；CVE `0`；`112` モジュール違反 `0`；エントリ `144 kB`（gzip `41.6 kB`） |
| **8. 実機 PG 17 & NATS 統合** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` Go **13**（`00001..00013`）+ Alembic 6 マイグレーション、実機 PG 17 `FORCE RLS` & `VerifyAuditChain`、Go↔Python 双方向 UTF-16 JCS 相互運用検証、実機 NATS JetStream |
| **9. ライブフルスタック Guard & TNR 自動ロールバック E2E** | 実機 Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness | ライブ TCP Path A（K8s 復旧）、Path B（K8s 自動ロールバック）、Path C（Nginx ディスク上のバイト単位自動ロールバック、`simulated=false`） |

</details>

---

## リリースとロードマップ

- **`v2.0.0`（現行）：** 本番マイルストーンとして Rust/Go/Python/React の全スタックバージョンを統一。実機 PostgreSQL 17 による耐改ざんコンプライアンス監査チェーン（`00013`）と mTLS SVID 失効、TNR/SSE/ChatOps 全域での `(workspace_id, incident_id)` テナント分離、5 大公開 AIOps ベンチマーク（`24,000` 行の実 `Loghub-2k` + `RCAEval` + `OpenRCA` + `AIOpsLab` + `ITBench`）、`100/100` OWASP Agentic レッドチームゲート、6 言語ドキュメント、および **1,182 自動テスト + 73 Go `-race` パッケージ**を達成。
- **`v1.0.0`–`v1.37.0` 全履歴：** [`CHANGELOG.md`](./CHANGELOG.md) にアーカイブされています。
- **`v2.x` ロードマップ：** マルチワーカー対応 PostgreSQL 永続化 `HITLApprovalRegistry` 消費台帳、エッジエージェントの指数バックオフ自動再接続と WAL リプレイループ、実機 Kubernetes AIOpsLab / ITBench クラスターランナープロファイルの追加。

---

## 謝辞

Intermind は以下のオープンソースランタイム、通信標準、および査読付きシステムセキュリティ・AIOps 研究の成果の上に成り立っています。

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.svg" alt="Intermind オープンソーススタック、プロトコル、研究系譜" width="100%" />
</p>

### 論文とベンチマーク

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)*
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)*
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)*
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)*
- **[Loghub: A Large Collection of System Log Datasets](https://github.com/logpai/loghub)** *(Zhu et al., IEEE ISSRE 2023)*
- **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** *(Microsoft Research)* & **[ITBench](https://github.com/ibm-research/ITBench)** *(IBM Research)*
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* · **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** · **[PASTE](https://arxiv.org/abs/2603.18897)** · **[SiteMind](https://github.com/DRAG0NM/SiteMind)**

### オープンプロトコルと技術スタック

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

## 引用とライセンス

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

本リポジトリは **[PolyForm Noncommercial License 1.0.0](./LICENSE)**（`PolyForm-Noncommercial-1.0.0`）のもとでソースアベイラブルとして提供されます。個人利用、学術・研究・教育目的、およびその他の非商用利用は許可されますが、作者との別途の書面による商用ライセンス契約なしでの**商用利用は固く禁止されます**。サードパーティのライセンス通知、SBOM、脆弱性報告方針、コントリビューションガイドは [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md)、[`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json)、[`SECURITY.md`](./SECURITY.md)、[`CONTRIBUTING.md`](./CONTRIBUTING.md) を参照してください。

<p align="center"><sub>Intermind · v2.0.0</sub></p>
