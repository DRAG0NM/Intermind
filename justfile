# Intermind v2.2 Unified Developer Experience
# Cross-platform compatible (Linux / macOS / Windows PowerShell via `just`)

set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

# Show available recipes
default:
    @just --list

# Validate contracts and run all architecture lints, naming purity & test suites
check: gen check-naming lint-arch test-rust test-go test-py test-web

# Enforce strict `intermind` naming purity (forbids legacy `aiops`/`opshub` identifiers)
check-naming:
    python3 scripts/check_naming.py

# Lint and generate cross-language protobuf stubs from contracts/
gen:
    cd contracts && buf lint && buf generate

# Start local PostgreSQL 17 (pgvector) + PgBouncer + NATS JetStream
dev-infra:
    docker compose -f deploy/compose/docker-compose.yml up -d

# Stop local infrastructure
dev-infra-down:
    docker compose -f deploy/compose/docker-compose.yml down

# Zero-Key VCR offline demo (enabled in P2.5)
demo:
    docker compose -f deploy/compose/docker-compose.yml --profile demo up

# Run Rust workspace tests (intermind-guard, intermind-agent)
test-rust:
    cargo test --workspace

# Run Go control-plane tests
test-go:
    cd services/control-plane && go test ./...

# Run Python harness tests
test-py:
    cd services/harness && uv run pytest

# Run Web frontend typecheck & tests
test-web:
    cd apps/web && pnpm typecheck && pnpm test

# Run four-language architecture boundary gates
lint-arch:
    cd services/control-plane && go-arch-lint check
    cd services/harness && uv run tach check
    cd apps/web && pnpm exec depcruise src --config .dependency-cruiser.cjs
