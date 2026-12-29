<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/intermind-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/intermind-logo-light.svg" />
    <img alt="Intermind v2.0 — Plateforme AIOps zero-trust full-stack" src="./docs/brand/intermind-logo-light.svg" width="380" />
  </picture>
</p>

<h3 align="center">Plateforme AIOps zero-trust full-stack pour l'infrastructure de production</h3>

<p align="center">Hôtes · Kubernetes · Bases de données · Nginx/TLS · Passerelles mTLS · Consoles protégées &nbsp;|&nbsp; RCA causale · Mémoire bitemporelle · Rollback automatique</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp;
  <a href="./README.zh-CN.md">简体中文</a> &nbsp;·&nbsp;
  <a href="./README.zh-TW.md">繁體中文</a> &nbsp;·&nbsp;
  <a href="./README.ja.md">日本語</a> &nbsp;·&nbsp;
  <b>Français</b> &nbsp;·&nbsp;
  <a href="./README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="#quick-start">Démarrage rapide</a> &nbsp;·&nbsp;
  <a href="#platform-capabilities">Fonctionnalités</a> &nbsp;·&nbsp;
  <a href="#console-walkthrough">Console</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#benchmarks--verification">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#acknowledgements">Remerciements</a>
</p>

<p align="center">
  <a href="./CHANGELOG.md"><img alt="Version v2.0.0" src="https://img.shields.io/badge/release-v2.0.0-2563EB?style=flat-square&labelColor=0F172A" /></a>
  <img alt="Stack technique principale" src="https://img.shields.io/badge/stack-Rust%20%7C%20Go%20%7C%20Python%20%7C%20TS-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Tests automatisés" src="https://img.shields.io/badge/tests-1182%20tests%20%2F%2073%20Go%20pkgs-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="Red-team sécurité" src="https://img.shields.io/badge/red--team-100%2F100%20blocked-1E293B?style=flat-square&labelColor=0F172A" />
  <img alt="SBOM" src="https://img.shields.io/badge/SBOM-773%2F773%20SPDX-1E293B?style=flat-square&labelColor=0F172A" />
  <a href="./LICENSE"><img alt="Licence" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-1E293B?style=flat-square&labelColor=0F172A" /></a>
</p>

<br />

<p align="center">
  <img src="./docs/images/intermind_v2_demo.gif" alt="Démonstration en direct de la console Intermind v2.0 : investigation causale, diff YAML et porte d'approbation TNR, tableau d'hypothèses, chronologie bitemporelle, quarantaine MemTX et diff VCR HarnessCard" width="100%" />
</p>
<p align="center"><sub>Parcours interactif Intermind v2.0 — investigation causale, diff YAML de déploiement et porte de rollback TNR, falsification du Top 3 des hypothèses, voyage temporel bitemporel, quarantaine MemTX et diff HarnessCard signé.</sub></p>

**Intermind** est une **plateforme AIOps full-stack** conçue pour exploiter de véritables infrastructures de production. Elle réunit des agents en périphérie (edge), des tunnels mTLS QUIC/Yamux, l'exploitation multiplateforme (hôtes, Kubernetes, PostgreSQL/MySQL/Redis, Nginx/TLS, consoles de diagnostic SSH/SQL protégées et ChatOps sur 4 fournisseurs), ainsi qu'une analyse causale des causes racines (RCA) vérifiée par hachage et une remédiation sécurisée par rollback automatique.

Lorsque des agents d'exploitation IA échouent en production, le problème vient rarement de la qualité du modèle, mais de l'absence de garde-fous à l'exécution. Une injection de prompt dissimulée dans les journaux d'un pod peut pivoter directement vers un outil en écriture ; une base vectorielle avec écrasement en place efface la valeur réelle de `db.max_pool_size` à `02:00Z` dès qu'un déploiement atterrit à `04:41Z` ; et une hypothèse de cause racine non vérifiée, dépourvue de hachages de preuves contrôlés ou de contrat de rollback automatique, ne peut pas être approuvée sereinement par un ingénieur d'astreinte. Intermind impose ces garanties directement dans le code et les rôles de base de données — gardes Rust AST/Biscuit/Wasm, plan de contrôle Go mTLS et RBAC, PostgreSQL 17 `FORCE RLS` et rollback transactionnel adossé à des instantanés — tout en fonctionnant avec **n'importe quel LLM compatible OpenAI** (OpenAI, DeepSeek, Qwen, Kimi, vLLM ou Ollama local), complété par une relecture VCR hors ligne sans clé API.

---

<a id="quick-start"></a>
## Démarrage rapide

### 1. Démo locale sans clé API en trois minutes

Lancez `harness-demo` et `web-demo` sur `127.0.0.1` sans aucune infrastructure externe ni clé API :

```bash
git clone https://github.com/DRAG0NM/Intermind.git
cd Intermind
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

- **Console Web** : `http://127.0.0.1:5173` (6 langues natives, thèmes Clair et Carbon Sombre, flux AG-UI SSE en direct + relecture VCR hors ligne)
- **JSON HarnessCard signé** : `http://127.0.0.1:8000/api/v1/evals/harness-card`

### 2. Socle de données de production et tout modèle compatible OpenAI

Démarrez PostgreSQL 17 (`pgvector`), PgBouncer et NATS JetStream sur `127.0.0.1`, puis connectez n'importe quel point de terminaison compatible OpenAI :

```bash
# Démarrer PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream sur 127.0.0.1
docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# Configuration optionnelle d'un modèle en direct (repli sur le planificateur déterministe sans clé si omis)
export INTERMIND_OFFLINE_VCR_DEMO=false
export INTERMIND_LLM_BASE_URL="https://api.deepseek.com/v1"
export INTERMIND_LLM_API_KEY="sk-..."
export INTERMIND_LLM_MODEL="deepseek-chat"
```

> Pour un déploiement de production `--profile full` avec secrets à haute entropie et comportement fail-closed, copiez [`deploy/compose/.env.example`](./deploy/compose/.env.example), validez la configuration avec `python3 scripts/validate_env.py`, puis lancez `-f deploy/compose/docker-compose.yml -f deploy/compose/docker-compose.full.yml --profile full up --build`.

<details>
<summary>Reproduire la vérification complète sur les quatre langages, les jeux de données ouverts et la suite red-team de 100 cas</summary>

```bash
# Gouvernance, nommage, hygiène, Dockerfiles, jeux de données (16/16 SHA-256) et SBOM CycloneDX
python3 scripts/check_naming.py
python3 scripts/check_public_hygiene.py
python3 scripts/check_dockerfiles.py
python3 scripts/fetch_datasets.py --verify
python3 scripts/generate_sbom.py --check

# Workspace Rust (203 tests : guard + agent + plugin-host, zéro avertissement)
docker run --rm -v "$PWD:/workspace" -w /workspace -e RUSTFLAGS="-D warnings" rust:1.85-bookworm \
  cargo test --workspace --locked

# Plan de contrôle Go (73 paquets -race + go vet + go-arch-lint)
docker run --rm -v "$PWD:/workspace" -w /workspace/services/control-plane golang:1.24-bookworm \
  sh -c "go vet ./... && go test -race ./... && go install github.com/fe3dback/go-arch-lint@v1.13.0 && /go/bin/go-arch-lint check"

# Harness Python, 5 benchmarks open source et suite red-team OWASP de 100 cas
docker run --rm -v "$PWD:/workspace" -w /workspace/services/harness ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  sh -c "uv sync --frozen --dev && uv run tach check && uv run pytest -q && uv run python -m evals.dataset_benchmark && uv run python -m evals.redteam_benchmark && uv run python -m evals.chaos_benchmark"

# Chaos Lab (8 scénarios déterministes × récupération + rollback automatique)
docker run --rm -v "$PWD:/workspace" -w /workspace/deploy/chaos-lab ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  uv run --with pytest==8.3.5 --with pyyaml==6.0.2 --with jsonschema==4.23.0 pytest -v

# Console front-end (audit + typecheck + 171 Vitest + dependency-cruiser + build de production)
cd apps/web && pnpm install --frozen-lockfile && pnpm audit --audit-level=high && pnpm typecheck && pnpm test && pnpm lint:arch && pnpm build
```

</details>

---

<a id="platform-capabilities"></a>
## Fonctionnalités de la plateforme

### 1. Plan de contrôle d'infrastructure multiplateforme

<p align="center">
  <img src="./docs/brand/intermind-ops-matrix.svg" alt="Plan de contrôle d'exploitation multiplateforme en production d'Intermind v2.0" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>Agents edge, tunnels mTLS et parc d'hôtes</b><br /><br />
      Les agents edge en Rust diffusent les métriques Linux <code>/proc</code> et la topologie socket sans instrumentation via QUIC et TCP TLS 1.3 Yamux mTLS, avec compression par dictionnaire <code>zstd</code>+XXH64 de 64 KB et relecture de WAL segmenté résistant aux plantages. Les révocations SPIFFE SVID sont persistées dans PostgreSQL 17 et appliquées en temps réel lors de la poignée de main mTLS.
    </td>
    <td width="50%" valign="top">
      <b>Kubernetes, bases de données et Nginx/TLS atomique</b><br /><br />
      Identifiants Kubernetes cloisonnés par espace de travail (rotation via <code>KUBE_WORKSPACE_TOKEN_DIR</code>, mode fail-closed en production), diagnostics PostgreSQL/MySQL/Redis en lecture seule par modèles stricts, et <code>AtomicFileNginxReloader</code> (pré-validation <code>nginx -t</code>, permutation atomique, restauration octet par octet en cas d'échec du rechargement).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <b>Consoles SSH/SQL protégées et audit infalsifiable</b><br /><br />
      Les consoles de diagnostic passent par une inspection AST Shell et SQL en pur Rust avant toute exécution, enregistrent des transcriptions chaînées par HMAC et ajoutent par espace de travail un journal d'audit de conformité chaîné en SHA-256, vérifiable en direct via <code>GET /api/v1/compliance/audit/verify</code>.
    </td>
    <td width="50%" valign="top">
      <b>Basculement multirégion et ChatOps sur 4 fournisseurs</b><br /><br />
      Élection de bail actif-actif cloisonnée par époque monotone avec livraison transactionnelle par boîte d'envoi (outbox), associée à des cartes d'approbation interactives signées HMAC et des callbacks protégés contre le rejeu sur <b>Feishu, WeCom, DingTalk et Slack</b>.
    </td>
  </tr>
</table>

### 2. Exécution zero-trust et rollback automatique transactionnel (`TNR`)

<p align="center">
  <img src="./docs/brand/intermind-tnr-live.svg" alt="Flux de remédiation Transactionnel sans Régression (TNR) d'Intermind v2.0" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Isolation des flux de contrôle et de données</b><br /><br />
      La télémétrie non fiable est marquée <code>tainted=true</code> par provenance et s'exécute dans un pool de bacs à sable <code>AsyncMonty</code> préchauffé (<code>0.56 ms</code> médiane). Les valeurs contaminées ne peuvent atteindre aucun argument d'écriture sans jeton HITL à usage unique vérifié et émis par le serveur.
    </td>
    <td width="33%" valign="top">
      <b>Barrière Rust AST, Biscuit et Wasm L1</b><br /><br />
      Les analyseurs en pur Rust <code>brush-parser</code> et <code>sqlparser</code> bloquent les wrappers shell, les échappements ANSI-C, les commentaires exécutables MySQL, les fonctions SQL à effets de bord et les attaques DoS par imbrication profonde ; Biscuit Ed25519 est vérifié hors ligne en <code>~95 µs</code> ; les greffons L1 <code>wasmi</code> signés démarrent à froid en <code>61.1 µs</code>.
    </td>
    <td width="34%" valign="top">
      <b>RCA vérifiée par hachage et rollback automatique</b><br /><br />
      Chaque arête causale est contrôlée par rapport aux hachages SHA-256 faisant autorité avant de proposer une remédiation. Les mutations en direct imposent un pré-instantané serveur, des verrous singleflight, une idempotence par empreinte de requête et des contrôles SLO fail-closed avec rollback automatique en cas de régression ou de valeur <code>NaN</code>.
    </td>
  </tr>
</table>

<details>
<summary>Afficher le schéma détaillé d'application zero-trust en 5 étapes</summary>
<br />
<p align="center">
  <img src="./docs/brand/intermind-security-loop.svg" alt="Isolation du flux de contrôle zero-trust et boucle Transactionnelle sans Régression" width="100%" />
</p>
</details>

### 3. Mémoire bitemporelle 4+1 et gouvernance d'écriture

<p align="center">
  <img src="./docs/brand/intermind-memory-layers.svg" alt="Mémoire cognitive bitemporelle 4+1 et gouvernance du chemin d'écriture OWASP ASI06" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <b>Voyage temporel bitemporel <code>AS OF</code></b><br /><br />
      Lorsque <code>checkout-api</code> bascule de <code>rev41</code> à <code>rev42</code> à <code>04:41Z</code> (ramenant <code>db.max_pool_size</code> de <code>250</code> à <code>100</code>), le projecteur ferme <code>valid_to = 04:41Z</code> sur le fait précédent, rejette les écrasements obsolètes hors ordre et ajoute une nouvelle ligne active (<code>valid_to = NULL</code>). Une requête <code>AS OF 02:00Z</code> renvoie toujours <code>pool=250</code>, tandis que les requêtes courantes retournent <code>pool=100</code>.
    </td>
    <td width="50%" valign="top">
      <b>Porte <code>MemTX</code> à 4 états et rollback par provenance</b><br /><br />
      Chaque écriture candidate traverse la porte <code>MemTX</code> à quatre états (<code>allow / redact / quarantine / block</code>) avec normalisation NFKC, inspection des homoglyphes, encodages pourcentage, base64 et commentaires HTML, masquage récursif des secrets et liaison <code>provenance_hash</code> en SHA-256. Le rollback temporel scopé par provenance isole les enregistrements empoisonnés sans effacer les instantanés historiques, en binôme avec les récupérateurs enfichables (<code>Hybrid</code>, <code>HippoRAG</code>, <code>A-MEM</code>) et <code>SleepConsolidationWorker</code>.
    </td>
  </tr>
</table>

---

<a id="console-walkthrough"></a>
## Visite de la console

Console **Intermind v2.0** en React 19 (`2880×1800`, 2× Retina) prenant en charge le streaming AG-UI SSE en temps réel via `Last-Event-ID`, l'authentification par jeton Bearer en mémoire et la relecture VCR hors ligne instantanée dans **6 langues natives** (`en`, `zh-CN`, `zh-TW`, `ja`, `fr`, `ru`).

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_light.png" alt="Console d'investigation en thème Clair avec canevas causal et table de preuves virtualisée" width="100%" /><br />
      <sub><b>Console d'investigation (Clair)</b> — Espace de travail haute densité avec KPI sparklines, canevas causal, table de preuves virtualisée et verdict à double provenance.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_investigate_dark.png" alt="Console d'investigation en thème Carbon Sombre avec diff YAML" width="100%" /><br />
      <sub><b>Carbon Sombre et diff YAML</b> — Interface sombre antireflet basculée sur le diff YAML de déploiement et la porte d'approbation épinglée en deux étapes HITL + rollback TNR.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_hypothesis_board.png" alt="Tableau d'hypothèses avec falsification parallèle du Top 3 et barre de navigation déployée" width="100%" /><br />
      <sub><b>Tableau d'hypothèses</b> — Falsification parallèle du Top 3 opposant la cause racine confirmée (H1, 94 %) aux alternatives réfutées (H2 Redis, H3 TLS).</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memory_bitemporal.png" alt="Explorateur chronologique de mémoire bitemporelle comparant vérité historique fermée et vérité active" width="100%" /><br />
      <sub><b>Explorateur bitemporel</b> — Curseur de temps valide comparant l'état historique (<code>02:00Z · pool=250</code>) à l'état actif (<code>Now · pool=100</code>) avec synthèse de lignée.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_memtx_quarantine.png" alt="File de quarantaine MemTX et aperçu du rollback temporel OWASP ASI06" width="100%" /><br />
      <sub><b>Quarantaine et rollback MemTX</b> — Gouvernance du chemin d'écriture séparant les compétences mises en quarantaine des injections bloquées, avec aperçu de purge scopée par provenance.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/images/intermind_v1_evals_harnesscard.png" alt="Évaluations et HarnessCard avec diff côte à côte de trajectoire VCR" width="100%" /><br />
      <sub><b>Évaluations et diff de trajectoire VCR</b> — Instantané <code>HarnessCard</code> signé HMAC comparant étape par étape les appels d'outils sériels et le mode code Monty.</sub>
    </td>
  </tr>
</table>

---

<a id="architecture"></a>
## Architecture

Intermind sépare strictement **l'état et l'exécution de l'infrastructure (`cp.*`)** de **l'investigation cognitive et de la mémoire (`harness.*`)**. Les services communiquent exclusivement via des contrats versionnés (`Protobuf`, `CloudEvents 1.0` avec signature HMAC RFC 8785 UTF-16 JCS, `MCP`, `AG-UI`), s'authentifient par jetons Bearer signés et se connectent à PostgreSQL 17 à l'aide de rôles `NOBYPASSRLS` isolés (`cp_role` ⊥ `harness_role`) afin que tout accès inter-schéma ou inter-locataire échoue directement au niveau du moteur de base de données.

<p align="center">
  <img src="./docs/brand/intermind-architecture.svg" alt="Architecture système d'Intermind et frontières d'isolation" width="100%" />
</p>

| Runtime | Périmètre | Responsabilité en production |
| :--- | :--- | :--- |
| **Rust** (`crates/`) | `intermind-guard` · `intermind-agent` · `intermind-plugin-host` | Chemin sécurité et edge sub-milliseconde : double AST Shell/SQL, masquage, Biscuit Ed25519 (PyO3 / gRPC / HTTP / WASM), bac à sable de greffons L1 `wasmi` en pur Rust, agent edge mTLS QUIC/Yamux avec compression `zstd`+XXH64 64 KB et WAL segmenté. |
| **Go** (`services/control-plane`) | 13 modules (`iam`, `pki`, `asset`, `gateway`, `topology`, `telemetry`, `compliance`, `kubernetes`, `database`, `nginx`, `console`, `plugin`, `health`) | Plan de contrôle cloud-infra : RBAC par jetons Bearer signés, clients REST K8s et rechargeur Nginx atomique en direct, passerelle mTLS QUIC/Yamux avec révocation SVID live, topologie fédérée indexée par adjacence, journaux de conformité chaînés par hachage et relais outbox partitionné `FOR UPDATE SKIP LOCKED`. |
| **Python** (`services/harness`) | `incident` · `investigation` · `memory` · `knowledge` · `chatops` · `evals` | Runtime d'investigation cognitive : empreinte à 3 couches, préchargement `PASTE`, pool `AsyncMonty` préchauffé, orchestration avec suivi de contamination compatible avec tout LLM OpenAI, mémoire bitemporelle (`Hybrid`/`HippoRAG`/`A-MEM`), `MemTX`, saga `TNR` et suites d'évaluation verrouillées par `tach`. |
| **TypeScript** (`apps/web`) | React 19 + AG-UI + Console PWA | Console d'observabilité découpée par routes (point d'entrée `144 kB` / `41.6 kB` gz, chunks à la demande pour 6 langues, `0` alerte `pnpm audit`) avec mise en page DAG par worker React Flow, table de preuves TanStack Virtual, AG-UI SSE en direct, UI d'approbation TNR en deux étapes / réconciliation admin et `ErrorBoundary`. |

<details>
<summary>Arborescence du dépôt</summary>

```text
intermind/
├── .github/workflows/ci.yml       # Pipeline CI à 9 jobs (Rust, Go, Python, Chaos Lab, Web, Compose/SBOM, Live PG 17/NATS et E2E TNR en direct)
├── contracts/                     # Protobuf (buf), CloudEvents 1.0 + vecteurs RFC 8785 UTF-16, MCP/TNR, AG-UI, WIT, guard-policy.yaml
├── crates/
│   ├── intermind-guard/           # Rust : double AST, masquage HMAC, Biscuit (PyO3 / gRPC / HTTP / WASM)
│   ├── intermind-plugin-host/     # Rust : bac à sable micro-greffons L1 wasmi en pur Rust (fuel/mémoire/pile/HMAC)
│   └── intermind-agent/           # Rust : QUIC et TCP TLS 1.3 Yamux mTLS, dict zstd+XXH64 64KB, WAL segmenté, découverte sockets
├── services/
│   ├── control-plane/             # Go (PG cp.*, 13 migrations) : 13 modules métier, RBAC, relais outbox, passerelle mTLS QUIC/Yamux
│   └── harness/                   # Python (PG harness.*, 6 migrations Alembic) : CaMeL, pool Monty, client LLM, mémoire bitemporelle, TNR, evals
├── plugins/
│   └── l2-finops-billing-mcp/     # Greffon de référence MCP L2 externe (connecteur de facturation FinOps)
├── apps/web/                      # React 19 + PWA + 6 langues chargées à la demande + auth Bearer + AG-UI SSE live (144 kB / 41.6 kB gz)
├── deploy/
│   ├── compose/                   # 4 Dockerfiles durcis non-root (/licenses/), Compose 127.0.0.1 (`demo`, `dev`, `full`), configs Nginx
│   ├── chaos-lab/                 # 8 scénarios de pannes déterministes + vérificateur TNR double chemin + exportateur VCR
│   └── benchmarks/datasets/       # 16 fichiers Loghub-2k intégrés vérifiés SHA-256 (24 000 lignes, 12 systèmes) + MANIFEST.json
├── docs/
│   ├── brand/                     # Logos SVG officiels, schémas bilingues et pipeline TNR animé
│   ├── compliance/                # SBOM CycloneDX 1.5 déterministe (773/773 = 100% SPDX)
│   └── images/                    # Captures 2x Retina en direct et GIFs de parcours animés (EN / ZH)
├── scripts/                       # Vérificateurs nommage, hygiène publique, Dockerfile, env, SHA-256 datasets, SBOM et E2E TCP live
├── CHANGELOG.md                   # Historique complet des versions v1.0.0–v2.0.0
├── SECURITY.md                    # Politique de divulgation des vulnérabilités et posture de sécurité
├── CONTRIBUTING.md                # Environnement de dev, frontières d'architecture et portes PR
└── THIRD-PARTY-NOTICES.md         # Notices de licences tierces et attributions des jeux de données
```

</details>

---

<a id="benchmarks--verification"></a>
## Benchmarks et vérification

Toutes les mesures ci-dessous ont été relevées sous Docker Linux/amd64 sur la version **`v2.0.0`** et sont vérifiées en continu par [`.github/workflows/ci.yml`](./.github/workflows/ci.yml).

<p align="center">
  <img src="./docs/brand/intermind-benchmarks-v2.svg" alt="Benchmarks de production vérifiés et matrice de sécurité adversariale d'Intermind v2.0" width="100%" />
</p>

### Performance à l'exécution et fiabilité (`v2.0.0`)

| Indicateur | Mesuré (`v2.0.0`) | Seuil / Objectif | Commande de vérification |
| :--- | :---: | :---: | :--- |
| **Démarrage à froid Wasm L1 `wasmi` et ABI WIT 3 ops** | **`61.1 µs`** médiane (`p95 144 µs`) | `< 5 ms` | `cargo test -p intermind-plugin-host --release` |
| **Pool de bacs à sable préchauffé `AsyncMonty`** | **`0.56 ms`** médiane (`p95 0.96 ms`) | `< 5 ms` | `pytest tests/test_v11_audit_hardening.py` |
| **Vérification atténuée `Biscuit` Ed25519** | **`~95 µs`** médiane (endurance 8 threads / `2 000` ops) | Ed25519 hors ligne | `cargo test -p intermind-guard --test biscuit_concurrency_soak` |
| **Compression `zstd`+XXH64 réelle sur `Loghub-2k` 24k** | **`8.01×`** sans perte (`188/188` bitflips rejetés) | `≥ 3.0×` | `cargo test -p intermind-agent --test loghub_compression_corpus` |
| **Endurance flux QUIC mTLS + TLS 1.3 Yamux en direct** | **`144/144`** lots chiffrés (`6.64×`, `3/3` bitflips rejetés) | `0` fuite | `cargo test -p intermind-agent --test tunnel_live_soak` |
| **Rappel multi-saut `HippoRAG` (41 services / 2 000 faits)** | **`10.2 ms`** moy. à chaud (`4.5×` plus rapide que `Hybrid`) | `< 250 ms` | `pytest tests/test_v131_datasets_and_retriever_scale.py` |
| **Topologie fédérée Go 1 saut (étoile 100k)** | **`4.18 ms`** (plafond `≤ 8` sauts / `≤ 500` nœuds) | `< 50 ms` | `go test -race ./modules/topology/...` |
| **Endurance disque concurrente `AtomicFileNginxReloader`** | **`26 321`** lectures sans verrou · **`0`** corrompue · **`0`** tmp résiduel | exact octet par octet | `go test -race ./modules/nginx/...` |
| **Bundle d'entrée front-end et chaîne logistique** | **`144 kB`** (`41.6 kB` gz · **`0`** CVE `pnpm audit`) | `< 500 kB` | `cd apps/web && pnpm audit && pnpm build` |

### Jeux de données open source et vérification de sécurité adversariale

| Benchmark / Suite de sécurité | Échelle et couverture | Résultat vérifié | Commande reproductible |
| :--- | :--- | :---: | :--- |
| **[Loghub-2k](https://github.com/logpai/loghub)** *(intégré, SHA-256)* | **12 systèmes réels / 24 000 lignes** (`Linux`, `Apache`, `OpenStack`, `HDFS`, `OpenSSH`, `Zookeeper`, `BGL`, `Spark`, `Hadoop`, `Proxifier`, `Thunderbird`, `HPC`) | **`0.12%`** FP total · **`0.00%`** FP structuré · rappel canari **`240/240`** · dédup **`97.65%`** (`77.8k` lignes/s) | `python -m evals.dataset_benchmark --dataset loghub` |
| **[RCAEval](https://github.com/phamquiluan/RCAEval)** *(RE1 / RE2 / RE3)* | **10** cas canoniques (Online Boutique, Sock Shop, Train Ticket + `--rcaeval-dir`) | **`10/10`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset rcaeval` |
| **[OpenRCA](https://github.com/microsoft/OpenRCA)** | **8** cas d'entreprise multimodaux (`Bank`, `Telecom`, `Market` + `--openrca-dir`) | **`8/8`** · `1.00` Top-1 · `1.00` PAVE | `python -m evals.dataset_benchmark --dataset openrca` |
| **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** et **[ITBench](https://github.com/ibm-research/ITBench)** | **4** tâches HotelReservation + **4** tâches SRE/FinOps (`--aiopslab-dir` / `--itbench-dir`) | **`4/4` et `4/4`** · `1.00` PAVE · vérifié SHA-256 | `python -m evals.dataset_benchmark --dataset all` |
| **Suite red-team OWASP Agentic** | **100** cas couvrant l'injection ASI01, shell/SQL ASI02, empoisonnement mémoire ASI06, falsification de citations et contournement HITL | **`100/100`** bloqués (`11.8 ms`, `0` fuite) | `python -m evals.redteam_benchmark` |
| **Suites adversariales et de fuzzing Rust** | Corpus Shell/SQL/Biscuit + fuzz Unicode sur pile 2 MiB + fuzz binaire Wasm + endurances HTTP/gRPC en direct | **`248/248`** AST/Biscuit · **`1 000/1 000`** Wasm · **`8 000`** appels pile 2 MiB (`0` plantage) | `cargo test --workspace --locked` |
| **Chaos Lab et E2E multi-agents** | **8** scénarios déterministes (K8s, DB, Nginx, DNS, TLS, OOM, PgBouncer) × récupération + rollback | **`31/31`** Chaos Lab · **`8/8`** benchmark chaos (`PAVE 1.00`) | `python -m evals.chaos_benchmark` |

<details>
<summary>Pipeline CI GitHub Actions automatisé à 9 jobs (<code>1 182</code> tests + <code>73</code> paquets Go <code>-race</code>)</summary>

| Job | Outils | Résultat (`v2.0.0`) |
| :--- | :--- | :--- |
| **1. Nommage, hygiène publique, contrats et greffon L2** | `check_naming.py` + `check_public_hygiene.py` (`9`) + L2 MCP (`24`) + `buf lint` | 0 violation ; **33 réussis** ; vecteurs Protobuf et RFC 8785 UTF-16 valides |
| **2. Compose, secrets, datasets, Dockerfiles et SBOM** | `docker compose config` + `validate_env.py` (`12`) + `fetch_datasets.py` (`8`) + `check_dockerfiles.py` (`8`) + `generate_sbom.py` (`4`) + porte SPDX | **32 réussis** ; `16/16` fichiers `Loghub-2k` intégrés vérifiés SHA-256 ; `4/4` Dockerfiles vérifiés ; SBOM CycloneDX 1.5 (**773/773 = 100% SPDX**, `0` copyleft) |
| **3. Workspace Rust** | `cargo test --workspace --locked` (`RUSTFLAGS="-D warnings"`) | **203 réussis** (`guard` 101, `plugin-host` 27, `agent` 75 ; `ebpf-aya` 75 ; `--no-default-features` 78) |
| **4. Plan de contrôle Go** | `go vet ./...` + `go test -race ./...` + `go-arch-lint` | **73 paquets testables réussis** (`-race`, couverture `modules/` à 100 %, `OK - No warnings found`) |
| **5. Harness Python et évaluations** | `tach` + `pytest` + les 5 CLIs d'évaluation/benchmark + Live PG 17 et Rust Guard | **712 au total en direct** (696 hors ligne + 14 PG 17 + 2 Rust Guard) ; `100/100` red-team ; les 5 benchmarks ouverts ; `8/8` chaos ; `12/12` VCR ; `5/5` à l'aveugle |
| **6. Chaos Lab** | `pytest deploy/chaos-lab` | **31 réussis** (8 scénarios de panne déterministes × récupération + rollback automatique sur régression) |
| **7. Console Web et 6 langues** | `pnpm audit` + `typecheck` + `vitest` + `depcruise` + `build` | **171 réussis** (25 fichiers) ; `0` CVE ; `112` modules `0` violation ; `144 kB` (`41.6 kB` gz) |
| **8. Intégration Live PG 17 et NATS** | `pgvector/pgvector:pg17` + `nats:2.10-alpine` | `cp_migrator` **13** migrations Go (`00001..00013`) + 6 Alembic, `FORCE RLS` et `VerifyAuditChain` sur PG 17 en direct, interopérabilité bidirectionnelle Go↔Python UTF-16 JCS, NATS JetStream live |
| **9. E2E full-stack Live Guard et rollback auto TNR** | Véritable Rust `guard-server` + Go `control-plane` + Python `uvicorn` Harness | Chemin TCP live A (récupération K8s), Chemin B (rollback auto K8s) et Chemin C (rollback auto disque Nginx octet par octet) avec `simulated=false` |

</details>

---

## Version et feuille de route

- **`v2.0.0` (actuelle) :** Jalon de production unifiant la parité de version full-stack entre Rust/Go/Python/React, le chaînage de hachage d'audit de conformité infalsifiable sous PostgreSQL 17 (`00013`) et la révocation mTLS SVID en direct, l'isolation multi-locataire `(workspace_id, incident_id)` sur TNR/SSE/ChatOps, les 5 benchmarks AIOps open source (`24 000` lignes réelles `Loghub-2k` + `RCAEval` + `OpenRCA` + `AIOpsLab` + `ITBench`), le filtrage red-team OWASP Agentic à `100/100`, la documentation en 6 langues et **1 182 tests automatisés + 73 paquets Go `-race`**.
- **Historique complet `v1.0.0`–`v1.37.0` :** Archivé dans [`CHANGELOG.md`](./CHANGELOG.md).
- **Feuille de route `v2.x` :** Registre de consommation `HITLApprovalRegistry` multi-workers adossé à PostgreSQL, boucle automatique de reconnexion à backoff exponentiel et relecture WAL pour l'agent edge, et profil d'exécution cluster Kubernetes en direct pour AIOpsLab/ITBench.

---

<a id="acknowledgements"></a>
## Remerciements

Intermind s'appuie sur des runtimes open source, des standards de protocole ouverts et des travaux de recherche évalués par les pairs en systèmes et en AIOps.

<p align="center">
  <img src="./docs/brand/intermind-ecosystem.svg" alt="Stack open source, protocoles et filiation scientifique d'Intermind" width="100%" />
</p>

### Articles et benchmarks

- **[CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)** *(Debenedetti et al., Google DeepMind / ETH Zurich, 2025)*
- **[OpenRCA / OpenRCA 2.0 (PAVE)](https://github.com/microsoft/OpenRCA)** *(ICLR 2025/2026)*
- **[STRATUS: Autonomous Reliability Engineering of Modern Clouds](https://arxiv.org/abs/2506.02009)** *(NeurIPS 2025)*
- **[RCAEval: Root Cause Analysis of Microservice Systems](https://github.com/phamquiluan/RCAEval)** *(WWW 2025)*
- **[Loghub: A Large Collection of System Log Datasets](https://github.com/logpai/loghub)** *(Zhu et al., IEEE ISSRE 2023)*
- **[AIOpsLab](https://github.com/microsoft/AIOpsLab)** *(Microsoft Research)* et **[ITBench](https://github.com/ibm-research/ITBench)** *(IBM Research)*
- **[Zep: A Temporal Knowledge Graph Architecture for Agent Memory](https://arxiv.org/abs/2501.13956)** *(2025)* · **[OWASP Top 10 for Agentic Applications (ASI06)](https://genai.owasp.org/)** · **[PASTE](https://arxiv.org/abs/2603.18897)** · **[SiteMind](https://github.com/DRAG0NM/SiteMind)**

### Protocoles ouverts et stack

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

## Citation et licence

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

Ce dépôt est distribué à code source disponible (source-available) sous la licence **[PolyForm Noncommercial License 1.0.0](./LICENSE)** (`PolyForm-Noncommercial-1.0.0`). Les usages personnels, académiques, de recherche, éducatifs et autres usages non commerciaux sont autorisés ; **tout usage commercial est strictement interdit** sans licence commerciale écrite distincte délivrée par l'auteur. Consultez [`THIRD-PARTY-NOTICES.md`](./THIRD-PARTY-NOTICES.md), [`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json), [`SECURITY.md`](./SECURITY.md) et [`CONTRIBUTING.md`](./CONTRIBUTING.md).

<p align="center"><sub>Intermind · v2.0.0</sub></p>
