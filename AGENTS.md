# Intermind v2.2 — Agent & Contributor Guidelines

> **Authoritative Design Docs** (read before implementing any vertical slice):
> - Architecture Blueprint: [`../docs/refactor_design.md`](../docs/refactor_design.md)
> - Builder Execution Spec: [`../docs/implementation_spec.md`](../docs/implementation_spec.md)
> - UI Directions & Tokens: [`../docs/ui_directions.md`](../docs/ui_directions.md)

Follow **Karpathy Guidelines** (Think Before Coding · Simplicity First · Surgical Changes · Goal-Driven Execution) and **DDD** strictly. Do not touch any legacy v1 files outside `v2/`.

---

## 9 Anti-Hallucination, Naming Purity & Karpathy Coding Rules

Source: `docs/implementation_spec.md` §5 (verbatim).

1. **一次只切一个垂直切片（Surgical Changes）**：严禁单次任务同时修改 Rust + Go + Python + TS；按「先契约 (`contracts/`) → 再单语言模块 → 立刻跑对应单测与门禁」逐块推进。
2. **绝不自造依赖或 API**：严格只使用本文档第 1 节锁定的包名与第 4 节给出的真实调用签名（例如 `pydantic_monty.AsyncMonty`、`ag_ui.encoder.EventEncoder`、`.go-arch-lint.yml`、`tach.toml`）。
3. **PG 事务必带 `SET LOCAL`**：任何操作业务表或 `bi_temporal_facts` 的代码，必须在事务开头执行 `SET LOCAL app.current_workspace_id`，向量查询额外执行 `SET LOCAL hnsw.iterative_scan = relaxed_order;`。
4. **Go 领域层零框架泄露**：`modules/<x>/internal/domain/` 里绝不出现 `gorm:` struct tag 或 `gin.Context`；ORM 结构体放 `repo/model.go` 并手写显式转换函数。
5. **Python 跨子域只走 `public.py`**：永远从 `app.<domain>.public` 导入接口或 DTO，写完即跑 `tach check`。
6. **跨平台 UDS/TCP 兼容**：`intermind-guard` 客户端与服务端通过环境变量 `INTERMIND_GUARD_ADDR` 切换 `unix://`（Linux/Docker）与 `tcp://`（Windows 本地开发），禁止写死 `/tmp/*.sock`。
7. **禁止在 Prompt 前缀插入动态值**：构建 LLM Prompt 时严格保持 `[System] → [CodeMode Stubs] → [SOP Index] → [Dynamic Evidence]` 顺序，时间戳与会话 ID 只能放在尾部。
8. **每步必跑客观验收命令（Goal-Driven）**：每个子任务结束必须执行对应验证命令（`cargo test` / `go test ./... && go-arch-lint check` / `uv run pytest && uv run tach check` / `pnpm typecheck && pnpm test` / `python scripts/check_naming.py`），全绿才算完成。
9. **品牌与命名规范（`intermind` Product Naming）**：所有产品与工程标识（代码包名、模块名、二进制名、Docker 容器/镜像/卷名、环境变量、路由、契约前缀）统一以 `intermind` / `Intermind` 为标准，禁止混入历史遗留名称 `opshub`；行业品类词 `AIOps` 可在 README、文档、论文引用与评测说明中正常使用。由 `just check-naming`（`scripts/check_naming.py`）CI 门禁校验。

---

## Schema Ownership & Contract Rules

- **Go (`services/control-plane`)** exclusively owns PG schema `cp.*` (`cp_role`).
- **Python (`services/harness`)** exclusively owns PG schema `harness.*` (`harness_role`; background consolidation uses `sleep_worker_role`).
- Cross-schema SQL reads/writes are strictly forbidden. Cross-context communication uses `contracts/` (buf gRPC, CloudEvents over NATS JetStream, MCP + Biscuit tokens, AG-UI over SSE).
