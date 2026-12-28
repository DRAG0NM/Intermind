# Security Policy

Intermind treats security as a core architectural boundary. We appreciate responsible disclosure of vulnerabilities and work with researchers to triage, remediate, and publish fixes promptly.

## Supported Versions

Security fixes are backported to the latest minor release series only.

| Version | Supported |
| --- | --- |
| `v1.32.x` (latest) | Yes |
| `< v1.32.0` | No — please upgrade to the latest release |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Private Security Advisories**:

- **Report URL**: <https://github.com/DRAG0NM/Intermind/security/advisories/new>
- **Repository**: `DRAG0NM/Intermind`

### What to Include

To help us reproduce and triage quickly, please provide:

1. Affected component(s) and Intermind version / commit SHA.
2. Deployment profile (for example, `full`, `dev`, or standalone library).
3. Step-by-step reproduction instructions or a minimal proof of concept (without live production secrets or third-party data).
4. Security impact assessment (for example, privilege escalation, tenant isolation bypass, guard bypass, remote code execution, or secret exposure).
5. Any suggested mitigation or patch idea (optional).

### Response Timeline

| Stage | Target SLA |
| --- | --- |
| Initial acknowledgment | Within **3 business days** |
| Triage & severity assessment | Within **7 business days** |
| Fix & coordinated disclosure | Prioritized by severity; coordinated with the reporter once a patch and advisory are ready |

We follow coordinated vulnerability disclosure and ask that you give maintainers reasonable time to release a fix before publishing technical details.

## Architecture Security Boundaries

Intermind enforces defense-in-depth across four runtimes so individual agent or plugin failures fail closed:

- **Rust `intermind-guard` Policy & Redaction Engine**: Fail-closed shell AST inspection (`brush-parser`), multi-dialect SQL AST enforcement (`sqlparser`), Biscuit cryptographic capability token verification/attenuation (`biscuit-auth`), and outbound secret redaction. Unknown or unparseable syntax is denied by default.
- **OWASP ASI06 `MemTXGate`**: Screens inbound observations and memory writes for prompt injection, poisoning patterns, and untrusted taint propagation, quarantining suspicious payloads before they enter verified memory zones.
- **PostgreSQL 17 `FORCE RLS` & Least-Privilege Roles**: Every control-plane tenant table enforces `ENABLE` and `FORCE ROW LEVEL SECURITY`. Schema migrations run under a dedicated owner role (`cp_migrator`), while runtime traffic uses restricted non-owner roles (`cp_role`, `harness_role`, `sleep_role`) that cannot disable RLS or alter table definitions.
- **Signed RFC 8785 CloudEvents**: Cross-service events emitted between the Go control plane and Python harness are canonicalized using RFC 8785 UTF-16 JSON Canonicalization Scheme (JCS) and signed/verified with HMAC-SHA256 to prevent envelope tampering and cross-language digest drift.
- **STRATUS TNR HITL & At-Most-Once Fencing**: State-mutating remediation actions require explicit human-in-the-loop (HITL) approval tokens, monotonic lease epoch checks, and fencing guarantees to prevent duplicate or stale execution during failover.
- **L1 `wasmi` Zero-WASI Plugin Isolation**: Level 1 plugins execute inside a pure-Rust `wasmi` WebAssembly interpreter with zero WASI host imports (no filesystem, network, clock, or environment access), strict fuel metering, and bounded memory limits.

## Non-Goals & Out of Scope

The following items are generally considered out of scope for security advisories:

- **Offline VCR demo mode & ephemeral development keys**: `--profile demo` and explicit `--dev-ephemeral-secret` flags intentionally use ephemeral/non-production credentials for local evaluation without external infrastructure. Production deployments must use the strict `--profile full` overlay and pass `scripts/validate_env.py`.
- **Intentional weakening of fail-closed controls**: Reports that depend on disabling strict compose overlays, granting superuser credentials to runtime roles, or bypassing explicit operator approvals.
- **Simulated plugin data**: Stub outputs returned by development plugins such as `plugins/l2-finops-billing-mcp` (marked `simulated: true`).
- **Missing local host security**: Compromise of the underlying operating system, kernel, or container daemon root account.
- **Non-security licensing questions**: Intermind first-party source code is licensed under the **PolyForm Noncommercial License 1.0.0** (`PolyForm-Noncommercial-1.0.0`, see [LICENSE](./LICENSE)). Noncommercial licensing terms do not grant commercial production rights; however, valid security reports are welcome regardless of deployment type. For third-party dependency licenses and SBOM verification, see [THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md) and [`docs/compliance/sbom.cdx.json`](./docs/compliance/sbom.cdx.json).
