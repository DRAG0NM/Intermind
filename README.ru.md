<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind v2.0 — Полностековая AIOps-платформа нулевого доверия" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">Полностековая AIOps-платформа нулевого доверия (zero-trust) для продакшен-инфраструктуры</h3>

<p align="center">Хосты · Kubernetes · Базы данных · Nginx/TLS · mTLS-шлюзы · Защищённые консоли &nbsp;|&nbsp; Каузальный RCA · Битемпоральная память · Автооткат</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp;
  <a href="./README.zh-CN.md">简体中文</a> &nbsp;·&nbsp;
  <a href="./README.zh-TW.md">繁體中文</a> &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a> &nbsp;·&nbsp;
  <a href="./README.fr.md">Français</a> &nbsp;·&nbsp;
  <b>Русский</b>
</p>

<p align="center">
  <a href="#quick-start">Быстрый старт</a> &nbsp;·&nbsp;
  <a href="#platform-capabilities">Возможности</a> &nbsp;·&nbsp;
  <a href="#console-walkthrough">Консоль</a> &nbsp;·&nbsp;
  <a href="#architecture">Архитектура</a> &nbsp;·&nbsp;
  <a href="#benchmarks--verification">Бенчмарки</a> &nbsp;·&nbsp;
  <a href="#acknowledgements">Благодарности</a>
</p>

<p align="center">
  <a href="./CHANGELOG.md"><img alt="Релиз v2.0.0" src="https://img.shields.io/badge/release-v2.0.0-2563EB?style=flat-square&labelColor=0F172A" /></a>
  <img alt="Основной стек" src="https://img.shields.io/badge/stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TS-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Автоматизированные тесты" src="https://img.shields.io/badge/tests-1182%20tests%20%2F%2073%20Go%20pkgs-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Red-team проверка безопасности" src="https://img.shields.io/badge/red--team-100%2F100%20blocked-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="SBOM" src="https://img.shields.io/badge/SBOM-773%2F773%20SPDX-1E293B?style=flat-square&labelColor=0F172A" />
  <a href="./LICENSE"><img alt="Лицензия" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<br />

<p align="center">
  <img src="./docs/images/intermind_v2_demo.gif" alt="Живой обзор консоли Intermind v2.0: каузальное расследование, YAML-diff и шлюз подтверждения TNR, доска гипотез, битемпоральная шкала, карантин MemTX и HarnessCard VCR diff" width="100%" />
</p>
<p align="center"><sub>Обзор Intermind v2.0 в реальном времени — каузальное расследование, YAML-diff деплоя и шлюз автоотката TNR, фальсификация топ-3 гипотез, битемпоральное перемещение по времени, карантин MemTX и подписанный HarnessCard diff.</sub></p>

**Intermind** — это **полностековая AIOps-платформа**, созданная для эксплуатации реальной продакшен-инфраструктуры. Она объединяет edge-агенты, QUIC/Yamux mTLS-туннели, мультиплатформенную эксплуатацию (хосты, Kubernetes, PostgreSQL/MySQL/Redis, Nginx/TLS, защищённые диагностические консоли SSH/SQL и ChatOps для 4 провайдеров) с каузальным анализом первопричин (RCA), подтверждённым хешами доказательств, и ремедиацией с защитой через автоматический откат.

Когда ИИ-агенты эксплуатации ошибаются в продакшене, причина редко кроется в качестве модели — проблема в отсутствии границ исполнения. Промпт-инъекция, спрятанная в логах пода, способна напрямую дотянуться до инструмента записи; векторное хранилище с перезаписью на месте стирает реальное значение `db.max_pool_size` на `02:00Z`, как только в `04:41Z` выкатывается новый релиз; а неподтверждённую догадку о первопричине без проверенных хешей доказательств и контракта автоотката дежурный инженер не может безопасно утвердить. Intermind закрепляет эти гарантии в коде и ролях СУБД — через Rust AST/Biscuit/Wasm-ограничители, Go-плоскость управления с mTLS и RBAC, PostgreSQL 17 `FORCE RLS` и транзакционный откат на базе снимков состояния — при этом работая с **любой OpenAI-совместимой LLM** (OpenAI, DeepSeek, Qwen, Kimi, vLLM или локальной Ollama) и поддерживая офлайн-воспроизведение VCR без API-ключей.

---

<a id="quick-start"></a>
## Быстрый старт

### 1. Локальное демо за три минуты без API-ключей

Запустите `harness-demo` и `web-demo` на `127.0.0.1` без внешней инфраструктуры и ключей доступа:

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- **Веб-консоль**: `http://127.0.0.1:5173` (6 родных локалей, светлая и тёмная Carbon-темы, потоковый AG-UI SSE + офлайн-воспроизведение VCR)
- **Подписанный HarnessCard JSON**: `http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. Продакшен-шина данных и любая OpenAI-совместимая модель

Поднимите PostgreSQL 17 (`pgvector`), PgBouncer и NATS JetStream на `127.0.0.1`, затем подключите любой OpenAI-совместимый эндпоинт:

```bash
# Запуск PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream на 127.0.0.1
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# Необязательная конфигурация живой модели (если не задана, используется детерминированный планировщик без ключей)
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

> Для продакшен-развёртывания `--profile full` с высокоэнтропийными секретами в режиме fail-closed скопируйте [`deploy/compose/.env.example`](./deploy/compose/.env.example), проверьте файл через `python3 scripts/validate_env.py` и запустите `-f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.full.yml --profile full up --build`.

<details>
<summary>Воспроизведение полной проверки на четырёх языках, открытых датасетов и red-team набора из 100 кейсов</summary>

```bash
# Управление, именование, гигиена, Dockerfiles, датасеты (16/16 SHA-256) и CycloneDX SBOM
python3 scripts/check_naming.py
python3 scripts/check_public_hygiene.py
python3 scripts/check_dockerfiles.py
python3 scripts/fetch_datasets.py --verify
python3 scripts/generate_sbom.py --check

# Rust-воркспейс (203 теста: guard + agent + plugin-host, без предупреждений)
docker run --rm -v "$PWD:/workspace" -w /workspace -e RUSTFLAGS="-D warnings" rust:1.85-bookworm \
  cargo test --workspace --locked

# Плоскость управления Go (73 пакета с -race + go vet + go-arch-lint)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go vet ./... && go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Python harness, все 5 открытых бенчмарков и red-team набор OWASP (100 кейсов)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -q && uv run python -m evals.dataset_benchmark && uv run python -m evals.redteam_benchmark && uv run python -m evals.chaos_benchmark"

# Chaos Lab (8 детерминированных сценариев × восстановление + автооткат)
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# Фронтенд-консоль (аудит + проверка типов + 171 тест Vitest + dependency-cruiser + продакшен-сборка)
cd apps/web && pnpm install --frozen-lockfile && pnpm audit --audit-level=high && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

<a id="platform-capabilities"></a>
## Возможности платформы

### 1. Мультиплатформенная плоскость управления инфраструктурой

<p align="center">
  <img src="./docs/brand/intermind-ops-matrix.svg" alt="Мультиплатформенная плоскость управления продакшен-операциями Intermind v2.0" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>Edge-агенты, mTLS-туннели и парк хостов</b><br /><br />
      Edge-агенты на Rust передают метрики Linux <code>/proc</code> и топологию сокетов без модификации кода поверх QUIC и TCP TLS 1.3 Yamux mTLS со словарным сжатием <code>zstd</code>+XXH64 (64 KB) и отказоустойчивым воспроизведением сегментированного WAL. Отзывы SPIFFE SVID сохраняются в PostgreSQL 17 и проверяются в реальном времени при mTLS-рукопожатии.
    </td>
    <td width="50%" valign="top">
      <b>Kubernetes, базы данных и атомарный Nginx/TLS</b><br /><br />
      Изолированные по рабочим пространствам учётные данные Kubernetes (ротация через <code>KUBE_WORKSPACE_TOKEN_DIR</code>, режим fail-closed в продакшене), шаблонная диагностика PostgreSQL/MySQL/Redis строго в режиме чтения и <code>AtomicFileNginxReloader</code> (предварительная проверка <code>nginx -t</code>, атомарная подмена, побайтовое восстановление при сбое перезагрузки).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <b>Защищённые консоли SSH/SQL и аудит с защитой от подмены</b><br /><br />
      Диагностические консоли проходят проверку AST Shell и SQL на чистом Rust до выполнения команд, записывают HMAC-связанные стенограммы и ведут для каждого рабочего пространства журнал аудита соответствия с цепочкой SHA-256, проверяемый вживую через <code>GET /api/v1/compliance/audit/verify</code>.
    </td>
    <td width="50%" valign="top">
      <b>Мультирегиональный фейловер и ChatOps для 4 провайдеров</b><br /><br />
      Выборы аренды (lease election) в конфигурации active-active с монотонными эпохами и транзакционной доставкой через outbox, дополненные интерактивными карточками согласования с HMAC-подписью и защищёнными от повтора callback-вызовами в <b>Feishu, WeCom, DingTalk и Slack</b>.
    </td>
  </tr>
</table>

### 2. Исполнение с нулевым доверием и транзакционный автооткат (`TNR`)

<p align="center">
  <img src="./docs/brand/intermind-tnr-live.svg" alt="Поток транзакционной ремедиации без регрессий (TNR) в Intermind v2.0" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Изоляция потоков управления и данных</b><br /><br />
      Недоверенная телеметрия помечается тегом <code>tainted=true</code> по происхождению и обрабатывается в предварительно прогретом пуле песочниц <code>AsyncMonty</code> (медиана <code>0.56 ms</code>). Помеченные значения не могут попасть в аргументы операций записи без одноразового HITL-токена, выданного и проверенного сервером.
    </td>
    <td width="33%" valign="top">
      <b>Контур Rust AST, Biscuit и Wasm L1</b><br /><br />
      Парсеры на чистом Rust <code>brush-parser</code> и <code>sqlparser</code> блокируют shell-обёртки, ANSI-C экранирование, исполняемые комментарии MySQL, SQL-функции с побочными эффектами и DoS через глубокую вложенность; токены Ed25519 Biscuit проверяются офлайн за <code>~95 µs</code>; подписанные L1-плагины <code>wasmi</code> стартуют с нуля за <code>61.1 µs</code>.
    </td>
    <td width="34%" valign="top">
      <b>RCA с проверкой хешей и автооткат</b><br /><br />
      Каждое каузальное ребро сверяется с эталонными хешами доказательств SHA-256 до предложения ремедиации. Боевые мутации требуют серверного предварительного снимка, блокировок singleflight, идемпотентности по отпечатку запроса и fail-closed проверок SLO с автоматическим откатом при регрессии или <code>NaN</code>.
    </td>
  </tr>
</table>

<details>
<summary>Показать подробную 5-этапную схему zero-trust контроля и изоляции помеченных данных</summary>
<br />
<p align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="Изоляция потока управления zero-trust и контур транзакционной защиты без регрессий" width="100%" />
</p>
</details>

### 3. Битемпоральная память 4+1 и управление записью

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="Битемпоральная когнитивная память 4+1 и управление контуром записи OWASP ASI06" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>Битемпоральные запросы <code>AS OF</code></b><br /><br />
      Когда <code>checkout-api</code> обновляется с <code>rev41</code> до <code>rev42</code> в <code>04:41Z</code> (снижая <code>db.max_pool_size</code> с <code>250</code> до <code>100</code>), проектор закрывает <code>valid_to = 04:41Z</code> у прежнего факта, отклоняет устаревшие внеочередные перезаписи и добавляет новую активную строку (<code>valid_to = NULL</code>). Запрос <code>AS OF 02:00Z</code> по-прежнему возвращает <code>pool=250</code>, тогда как текущий запрос возвращает <code>pool=100</code>.
    </td>
    <td width="50%" valign="top">
      <b>4-позиционный шлюз <code>MemTX</code> и откат по происхождению</b><br /><br />
      Каждая кандидатная запись проходит через шлюз <code>MemTX</code> (<code>allow / redact / quarantine / block</code>) с NFKC-нормализацией, проверкой гомоглифов, percent-/base64-кодирования и HTML-комментариев, рекурсивным редактированием секретов и привязкой SHA-256 <code>provenance_hash</code>. Временной откат по происхождению изолирует скомпрометированные записи без удаления исторических снимков, в связке с <code>Hybrid</code>, <code>HippoRAG</code>, <code>A-MEM</code> и <code>SleepConsolidationWorker</code>.
    </td>
  </tr>
</table>

---

<a id="console-walkthrough"></a>
## Обзор консоли

Веб-консоль **Intermind v2.0** на React 19 (`2880×1800`, 2× Retina) поддерживает потоковый AG-UI SSE в реальном времени через `Last-Event-ID`, Bearer-аутентификацию сессии в памяти и мгновенное офлайн-воспроизведение VCR на **6 родных языках** (`en`, `zh-CN`, `zh-TW`, `ja`, `fr`, `ru`).

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light.png" alt="Консоль расследования в светлой теме с каузальным графом и виртуализированной таблицей доказательств" width="100%" /><br />
      <sub><b>Консоль расследования (Светлая)</b> — Плотная рабочая область с KPI-спарклайнами, каузальным графом, виртуализированной таблицей доказательств и вердиктом с двойным происхождением.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark.png" alt="Консоль расследования в тёмной теме Carbon с YAML-diff" width="100%" /><br />
      <sub><b>Тёмная тема Carbon и YAML-diff</b> — Тёмный интерфейс с низким уровнем бликов, переключённый на YAML-diff деплоя и закреплённый двухэтапный шлюз подтверждения HITL + автооткат TNR.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board.png" alt="Доска гипотез с параллельной фальсификацией топ-3 и развёрнутой панелью навигации" width="100%" /><br />
      <sub><b>Доска гипотез</b> — Параллельная фальсификация топ-3 вариантов, сопоставляющая подтверждённую первопричину (H1, 94%) с опровергнутыми альтернативами (H2 Redis, H3 TLS).</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal.png" alt="Битемпоральный обозреватель памяти, сравнивающий закрытую историческую истину с активной" width="100%" /><br />
      <sub><b>Битемпоральный обозреватель</b> — Ползунок времени валидности, сравнивающий историческое состояние (<code>02:00Z · pool=250</code>) с текущим (<code>Now · pool=100</code>) и сводкой происхождения.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine.png" alt="Очередь карантина MemTX и предпросмотр временного отката OWASP ASI06" width="100%" /><br />
      <sub><b>Карантин и откат MemTX</b> — Контроль контура записи, отделяющий изолированные навыки от заблокированных инъекций с предпросмотром очистки по происхождению.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard.png" alt="Оценки и HarnessCard с пошаговым сравнением траекторий VCR" width="100%" /><br />
      <sub><b>Оценки и сравнение траекторий VCR</b> — Подписанный HMAC снимок <code>HarnessCard</code>, пошагово сравнивающий последовательные вызовы инструментов и режим кода Monty.</sub>
    </td>
  </tr>
</table>

---

<a id="architecture"></a>
## Архитектура

Intermind жёстко разделяет **состояние и исполнение инфраструктуры (`cp.*`)** и **когнитивное расследование с памятью (`harness.*`)**. Сервисы обмениваются данными исключительно по версионированным контрактам (`Protobuf`, `CloudEvents 1.0` с HMAC-подписью RFC 8785 UTF-16 JCS, `MCP`, `AG-UI`), аутентифицируются подписанными Bearer-токенами и подключаются к PostgreSQL 17 через изолированные роли `NOBYPASSRLS` (`cp_role` ⊥ `harness_role`), благодаря чему любой межсхемный или межтенантный доступ пресекается самим движком СУБД.

<p align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Системная архитектура Intermind и границы изоляции" width="100%" />
</p>

| Рантайм | Область | Зона ответственности в продакшене |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | Субмиллисекундный контур безопасности и edge: двойной AST Shell/SQL, маскирование секретов, Ed25519 Biscuit (PyO3 / gRPC / HTTP / WASM), песочница L1-плагинов `wasmi` на чистом Rust, edge-агент QUIC/Yamux mTLS со сжатием `zstd`+XXH64 (64 KB) и сегментированным WAL. |
| **Go** (`services/control-plane`) | 13 модулей (`iam`, `pki`, `asset`, `gateway`, `topology`, `telemetry`, `compliance`, `kubernetes`, `database`, `nginx`, `console`, `plugin`, `health`) | Облачно-инфраструктурная плоскость управления: RBAC с подписанными Bearer-токенами, живые K8s REST-клиенты и атомарная перезагрузка Nginx, шлюз QUIC/Yamux mTLS с отзывом SVID в реальном времени, федеративная топология с индексом смежности, аудит соответствия с цепочкой хешей и партиционированный outbox-релей `FOR UPDATE SKIP LOCKED`. |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | Когнитивный рантайм расследований: трёхслойное снятие отпечатков, предвыборка `PASTE`, прогретый пул `AsyncMonty`, оркестрация с отслеживанием загрязнения данных для любой OpenAI-совместимой LLM, битемпоральная память (`Hybrid`/`HippoRAG`/`A-MEM`), `MemTX`, сага `TNR` и автотесты оценок под контролем `tach`. |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + PWA-консоль | Консоль наблюдаемости с разделением по маршрутам (точка входа `144 kB` / `41.6 kB` gz, ленивая загрузка 6 локалей, `0` уязвимостей `pnpm audit`), фоновый расчёт DAG React Flow в воркере, виртуализированная таблица доказательств TanStack Virtual, живой AG-UI SSE, двухэтапное подтверждение TNR / UI админ-сверки и `ErrorBoundary`. |

<details>
<summary>Структура репозитория</summary>

```text
intermind/
├── .github/workflows/ci.yml       # CI-пайплайн из 9 джобов (Rust, Go, Python, Chaos Lab, Web, Compose/SBOM, Live PG 17/NATS и Live TNR E2E)
├── contracts/                     # Protobuf (buf), CloudEvents 1.0 + эталонные векторы RFC 8785 UTF-16, MCP/TNR, AG-UI, WIT, guard-policy.yaml
├── crates/
│   ├── intermind-guard/           # Rust: двойной AST, HMAC-маскирование, Biscuit (PyO3 / gRPC / HTTP / WASM)
│   ├── intermind-plugin-host/     # Rust: песочница микроплагинов L1 wasmi на чистом Rust (fuel/память/стек/HMAC)
│   └── intermind-agent/           # Rust: QUIC и TCP TLS 1.3 Yamux mTLS, словарь zstd+XXH64 64KB, сегментированный WAL, обнаружение сокетов
├── services/
│   ├── control-plane/             # Go (PG cp.*, 13 миграций): 13 доменных модулей, RBAC, outbox-релей, шлюз QUIC/Yamux mTLS
│   └── harness/                   # Python (PG harness.*, 6 миграций Alembic): CaMeL, пул Monty, LLM-клиент, битемпоральная память, TNR, evals
├── plugins/
│   └── l2-finops-billing-mcp/     # Внешний эталонный L2 MCP-плагин (коннектор биллинга FinOps)
├── apps/web/                      # React 19 + PWA + 6 ленивых локалей + Bearer-аутентификация + живой AG-UI SSE (144 kB / 41.6 kB gz)
├── deploy/
│   ├── compose/                   # 4 защищённых non-root Dockerfiles (/licenses/), Compose на 127.0.0.1 (`demo`, `dev`, `full`), конфиги Nginx
│   ├── chaos-lab/                 # 8 детерминированных сценариев сбоев + двухпутевой верификатор TNR + экспортёр VCR
│   └── benchmarks/datasets/       # 16 встроенных файлов Loghub-2k с проверкой SHA-256 (24 000 строк, 12 систем) + MANIFEST.json
├── docs/
│   ├── brand/                     # Официальные SVG-логотипы, двуязычные диаграммы и анимированный конвейер TNR
│   ├── compliance/                # Детерминированный SBOM CycloneDX 1.5 (773/773 = 100% SPDX)
│   └── images/                    # Живые 2x Retina-скриншоты и анимированные GIF-демо (EN / ZH)
├── scripts/                       # Проверки именования, публичной гигиены, Dockerfile, env, SHA-256 датасетов, SBOM и живых TCP E2E
├── CHANGELOG.md                   # Полная история релизов v1.0.0–v2.0.0
├── SECURITY.md                    # Политика раскрытия уязвимостей и модель безопасности
├── CONTRIBUTING.md                # Настройка окружения разработки, архитектурные границы и требования к PR
└── THIRD-PARTY-NOTICES.md         # Уведомления о сторонних лицензиях и атрибуция датасетов
```

</details>

---

<a id="benchmarks--verification"></a>
## Бенчмарки и верификация

Все показатели ниже измерены в Docker Linux/amd64 на релизе **`v2.0.0`** и непрерывно контролируются в [`.github/workflows/ci.yml`](./.github/workflows/ci.yml).

<p align="center">
  <img src="./docs/brand/intermind-benchmarks-v2.svg" alt="Подтверждённые продакшен-бенчмарки и матрица проверок безопасности Intermind v2.0" width="100%" />
</p>

### Производительность и надёжность рантайма (`v2.0.0`)

| Метрика | Измерено (`v2.0.0`) | Порог / Цель | Команда проверки |
| :--- | :---: | :---: | :--- |
| **Холодный старт Wasm L1 `wasmi` и ABI WIT (3 операции)** | **`61.1 µs`** медиана (`p95 144 µs`) | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **Прогретый пул песочниц `AsyncMonty`** | **`0.56 ms`** медиана (`p95 0.96 ms`) | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **Проверка ослабленного `Biscuit` Ed25519** | **`~95 µs`** медиана (прогон 8 потоков / `2 000` оп.) | офлайн Ed25519 | `cargo test -p intermind-guard --test biscuit_concurrency_soak` |
| **Сжатие `zstd`+XXH64 на реальном `Loghub-2k` 24k** | **`8.01×`** без потерь (`188/188` bitflips отклонено) | `≥ 3.0×` | `cargo test -p intermind-agent --test loghub_compression_corpus` |
| **Нагрузочный прогон QUIC mTLS + TLS 1.3 Yamux** | **`144/144`** шифрованных пакетов (`6.64×`, `3/3` bitflips отклонено) | `0` утечек | `cargo test -p intermind-agent --test tunnel_live_soak` |
| **Многошаговый поиск `HippoRAG` (41 сервис / 2 000 фактов)** | **`10.2 ms`** ср. тёплый (`4.5×` быстрее `Hybrid`) | `< 250 ms` | `pytest tests/test_v131_datasets_and_retriever_scale.py` |
| **Федеративная топология Go, 1 хоп (звезда 100k)** | **`4.18 ms`** (лимит `≤ 8` хопов / `≤ 500` узлов) | `< 50 ms` | `go test -race ./modules/topology/...` |
| **Конкурентный дисковый тест `AtomicFileNginxReloader`** | **`26 321`** чтений без блокировки · **`0`** поврежд. · **`0`** лишних tmp | побайтово точно | `go test -race ./modules/nginx/...` |
| **Входной бандл фронтенда и цепочка поставок** | **`144 kB`** (`41.6 kB` gz · **`0`** CVE `pnpm audit`) | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |

### Открытые датасеты и проверка устойчивости к атакам

| Бенчмарк / Набор безопасности | Масштаб и покрытие | Подтверждённый результат | Команда воспроизведения |
| :--- | :--- | :---: | :--- |
| **[Loghub-2k](https://github.com/logpai/loghub)** *(встроенный, SHA-256)* | **12 реальных систем / 24 000 строк** (`Linux`, `Apache`, `OpenStack`, `HDFS`, `OpenSSH`, `Zookeeper`, `BGL`, `Spark`, `Hadoop`, `Proxifier`, `Thunderbird`, `HPC`) | **`0.12%`** общий FP · **`0.00%`** структ. FP · полнота canary **`240/240`** · дедуп **`97.65%`** (`77.8k` строк/с) | `python -m evals.dataset_benchmark --dataset loghub` |
| **[RCAEval](https://github.com/phamquiluan/RCAEval)** *(RE1 / RE2 / RE3)* | **10** канонических кейсов (Online Boutique, Sock Shop, Train Ticket + `--rcaeval-dir`) | **`10/10`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset rcaeval` |
| **[OpenRCA](https://github.com/microsoft/OpenRCA)** | **8** мультимодальных корпоративных кейсов (`Bank`, `Telecom`, `Market` + `--openrca-dir`) | **`8/8`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset openrca` |
| **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** и **[ITBench](https://github.com/ibm-research/ITBench)** | **4** задачи HotelReservation + **4** задачи SRE/FinOps (`--aiopslab-dir` / `--itbench-dir`) | **`4/4` и `4/4`** · `1.00` PAVE · проверено SHA-256 | `python -m evals.dataset_benchmark --dataset all` |
| **Red-team набор OWASP Agentic** | **100** кейсов: инъекции ASI01, shell/SQL ASI02, отравление памяти ASI06, подделка цитат и обход HITL | **`100/100`** заблокировано (`11.8 ms`, `0` утечек) | `python -m evals.redteam_benchmark` |
| **Состязательные и фаззинг-наборы Rust** | Корпус Shell/SQL/Biscuit + Unicode-фаззинг на стеке 2 MiB + бинарный фаззинг Wasm + живые HTTP/gRPC прогоны | **`248/248`** AST/Biscuit · **`1 000/1 000`** Wasm · **`8 000`** вызовов на стеке 2 MiB (`0` падений) | `cargo test --workspace --locked` |
| **Chaos Lab и мультиагентный E2E** | **8** детерминированных сценариев (K8s, DB, Nginx, DNS, TLS, OOM, PgBouncer) × восстановление + откат | **`31/31`** Chaos Lab · **`8/8`** хаос-бенчмарк (`PAVE 1.00`) | `python -m evals.chaos_benchmark` |

<details>
<summary>Автоматизированный CI-пайплайн GitHub Actions из 9 джобов (<code>1 182</code> теста + <code>73</code> Go-пакета с <code>-race</code>)</summary>

| Джоб | Инструменты | Результат (`v2.0.0`) |
| :--- | :--- | :--- |
| **1. Именование, публичная гигиена, контракты и L2-плагин** | `check_naming.py` + `check_public_hygiene.py` (`9`) + L2 MCP (`24`) + `buf lint` | 0 нарушений; **33 пройдено**; векторы Protobuf и RFC 8785 UTF-16 валидны |
| **2. Compose, секреты, датасеты, Dockerfiles и SBOM** | `docker compose config` + `validate_env.py` (`12`) + `fetch_datasets.py` (`8`) + `check_dockerfiles.py` (`8`) + `generate_sbom.py` (`4`) + шлюз SPDX | **32 пройдено**; `16/16` встроенных файлов `Loghub-2k` проверены по SHA-256; `4/4` Dockerfiles проверены; CycloneDX 1.5 SBOM (**773/773 = 100% SPDX**, `0` copyleft) |
| **3. Rust-воркспейс** | `cargo test --workspace --locked` (`RUSTFLAGS="-D warnings"`) | **203 пройдено** (`guard` 101, `plugin-host` 27, `agent` 75; `ebpf-aya` 75; `--no-default-features` 78) |
| **4. Плоскость управления Go** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` | **73 тестируемых пакета пройдено** (`-race`, 100% покрытие `modules/`, `OK - No warnings found`) |
| **5. Python harness и оценки** | `tach` + `pytest` + все 5 CLI оценок/бенчмарков + Live PG 17 и Rust Guard | **712 всего вживую** (696 офлайн + 14 PG 17 + 2 Rust Guard); `100/100` red-team; все 5 открытых бенчмарков; `8/8` chaos; `12/12` VCR; `5/5` вслепую |
| **6. Chaos Lab** | `pytest deploy/chaos-lab` | **31 пройдено** (8 детерминированных сценариев сбоев × восстановление + автооткат при регрессии) |
| **7. Веб-консоль и 6 локалей** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 пройдено** (25 файлов); `0` CVE; `112` модулей `0` нарушений; `144 kB` (`41.6 kB` gz) |
| **8. Интеграция Live PG 17 и NATS** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` **13** Go-миграций (`00001..00013`) + 6 миграций Alembic, живые `FORCE RLS` и `VerifyAuditChain` на PG 17, двусторонняя совместимость Go↔Python UTF-16 JCS, живой NATS JetStream |
| **9. Живой полностековый E2E Guard и автооткат TNR** | Реальные Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness | Живой TCP Путь A (восстановление K8s), Путь B (автооткат K8s) и Путь C (побайтовый автооткат Nginx на диске) при `simulated=false` |

</details>

---

## Релиз и дорожная карта

- **`v2.0.0` (текущий):** Продакшен-веха, объединяющая паритет версий всего стека (Rust/Go/Python/React), аудит соответствия с цепочкой хешей и защитой от подмены в PostgreSQL 17 (`00013`) и живой отзыв mTLS SVID, тенантную изоляцию `(workspace_id, incident_id)` в TNR/SSE/ChatOps, все 5 открытых AIOps-бенчмарков (`24 000` реальных строк `Loghub-2k` + `RCAEval` + `OpenRCA` + `AIOpsLab` + `ITBench`), `100/100` блокировку в red-team OWASP Agentic, документацию на 6 языках и **1 182 автоматизированных теста + 73 Go-пакета с `-race`**.
- **Полная история `v1.0.0`–`v1.37.0`:** Архивирована в [`CHANGELOG.md`](./CHANGELOG.md).
- **Дорожная карта `v2.x`:** Многоворкерный реестр потребления `HITLApprovalRegistry` на базе PostgreSQL, цикл автоматического переподключения с экспоненциальной задержкой и воспроизведением WAL для edge-агента, а также профиль запуска на живом Kubernetes-кластере для AIOpsLab/ITBench.

---

<a id="acknowledgements"></a>
## Благодарности

Intermind опирается на открытые рантаймы, стандарты протоколов и рецензируемые научные работы в области системной инженерии и AIOps.

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.svg" alt="Стек с открытым исходным кодом, протоколы и научная база Intermind" width="100%" />
</p>

### Статьи и бенчмарки

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)*
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)*
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)*
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)*
- **[Loghub: A Large Collection of System Log Datasets](https://github.com/logpai/loghub)** *(Zhu et al., IEEE ISSRE 2023)*
- **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** *(Microsoft Research)* и **[ITBench](https://github.com/ibm-research/ITBench)** *(IBM Research)*
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* · **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** · **[PASTE](https://arxiv.org/abs/2603.18897)** · **[SiteMind](https://github.com/DRAG0NM/SiteMind)**

### Открытые протоколы и стек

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

## Цитирование и лицензия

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

Данный репозиторий распространяется по модели source-available под лицензией **[PolyForm Noncommercial License 1.0.0](./LICENSE)** (`PolyForm-Noncommercial-1.0.0`). Разрешено личное, академическое, исследовательское, образовательное и иное некоммерческое использование; **коммерческое использование строго запрещено** без отдельной письменной коммерческой лицензии от автора. См. [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md), [`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json), [`SECURITY.md`](./SECURITY.md) и [`CONTRIBUTING.md`](./CONTRIBUTING.md).

<p align="center"><sub>Intermind · v2.0.0</sub></p>
