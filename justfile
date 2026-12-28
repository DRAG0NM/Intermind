# Intermind Unified Developer Experience
# Cross-platform compatible (Linux / macOS / Windows PowerShell via `just`)

set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

# Show available recipes
default:
    @just --list

# Validate contracts and run all architecture lints, naming purity, hygiene & test suites
check: gen check-naming check-public-hygiene lint-arch test-rust test-go test-py test-web

# Enforce strict `intermind` naming purity across repository artifacts
check-naming:
    python3 scripts/check_naming.py

# Enforce public-release leak and hygiene checks across tracked repository files
check-public-hygiene:
    python3 scripts/check_public_hygiene.py

# Lint and generate cross-language protobuf stubs from contracts/
[working-directory: 'contracts']
gen:
    buf lint
    buf generate

# Start local PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream
dev-infra:
    docker compose -f deploy/compose/docker-compose.yml --profile dev up -d

# Stop local infrastructure
dev-infra-down:
    docker compose -f deploy/compose/docker-compose.yml --profile dev down

# Zero-Key 3-minute Offline VCR demo (no Postgres, NATS, or LLM API key required)
demo:
    docker compose -f deploy/compose/docker-compose.yml --profile demo up --build

# Upgrade an existing v1.6 PostgreSQL database to the least-privilege cp_migrator ownership model
upgrade-v16:
    docker compose -f deploy/compose/docker-compose.yml --profile upgrade-v16 run --rm upgrade-v16

# Run Rust workspace tests (intermind-guard, intermind-agent)
test-rust:
    cargo test --workspace

# Run Go control-plane tests
[working-directory: 'services/control-plane']
test-go:
    go test ./...

# Run Python harness tests
[working-directory: 'services/harness']
test-py:
    uv run pytest

# Run Web frontend typecheck & tests
[working-directory: 'apps/web']
test-web:
    pnpm typecheck
    pnpm test

# Run four-language architecture boundary gates
lint-arch: lint-arch-go lint-arch-py lint-arch-web

[working-directory: 'services/control-plane']
lint-arch-go:
    go-arch-lint check

[working-directory: 'services/harness']
lint-arch-py:
    uv run tach check

[working-directory: 'apps/web']
lint-arch-web:
    pnpm exec depcruise src --config .dependency-cruiser.cjs

# Verify SHA-256 integrity of vendored open-source benchmark datasets
verify-datasets:
    python3 scripts/fetch_datasets.py --verify

# Run open-source dataset benchmark (Loghub-2k + RCAEval + OpenRCA)
[working-directory: 'services/harness']
eval-datasets:
    uv run python -m evals.dataset_benchmark

# Run 50-case OWASP agentic red-team benchmark
[working-directory: 'services/harness']
eval-redteam:
    uv run python -m evals.redteam_benchmark
