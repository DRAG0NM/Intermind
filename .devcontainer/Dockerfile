# Intermind v2.2 Unified DevContainer
# Languages: Go 1.24+, Rust stable (+ wasm32-unknown-unknown), Python 3.12 + uv, Node 22 + pnpm
# Tooling: buf, just, go-arch-lint, tach, maturin, protobuf-compiler

FROM mcr.microsoft.com/devcontainers/base:ubuntu-24.04

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG GO_VERSION=1.24.2
ARG NODE_MAJOR=22
ARG TARGETARCH=amd64

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    GOPATH=/go \
    PATH=/usr/local/cargo/bin:/usr/local/go/bin:/go/bin:/usr/local/bin:${PATH}

# Base build & runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    git \
    jq \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    python3.12 \
    python3.12-venv \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Go 1.24+
RUN curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz" -o /tmp/go.tgz \
    && tar -C /usr/local -xzf /tmp/go.tgz \
    && rm /tmp/go.tgz \
    && mkdir -p /go/bin

# Rust stable + wasm32-unknown-unknown target
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal \
    && rustup target add wasm32-unknown-unknown \
    && rustup component add clippy rustfmt

# Node 22 + pnpm
RUN curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && corepack enable \
    && corepack prepare pnpm@latest --activate

# uv (Python 3.12 package manager) + tach + maturin
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh \
    && UV_TOOL_DIR=/usr/local/share/uv/tools UV_TOOL_BIN_DIR=/usr/local/bin uv tool install tach \
    && UV_TOOL_DIR=/usr/local/share/uv/tools UV_TOOL_BIN_DIR=/usr/local/bin uv tool install maturin

# buf CLI
RUN ARCH_NAME=$([ "${TARGETARCH}" = "arm64" ] && echo "aarch64" || echo "x86_64") \
    && BUF_VERSION=$(curl -fsSL https://api.github.com/repos/bufbuild/buf/releases/latest | jq -r '.tag_name') \
    && curl -fsSL "https://github.com/bufbuild/buf/releases/download/${BUF_VERSION}/buf-Linux-${ARCH_NAME}" -o /usr/local/bin/buf \
    && chmod +x /usr/local/bin/buf

# just command runner
RUN curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh | bash -s -- --to /usr/local/bin

# go-arch-lint (v1.13.0 is Go 1.24 compatible)
RUN go install github.com/fe3dback/go-arch-lint@v1.13.0

# Ensure non-root vscode user can write to Go/Cargo caches
RUN chown -R vscode:vscode /go /usr/local/cargo /usr/local/rustup

USER vscode
WORKDIR /workspace
