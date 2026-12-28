"""Hardening tests for v1.19.0:

- guard_router local policy parity with Rust intermind-guard:
  - MAX_LOCAL_SHELL_BYTES (16 KiB) -> SHELL_COMMAND_TOO_LARGE
  - MAX_LOCAL_SQL_BYTES (256 KiB) -> SQL_MAX_SIZE_EXCEEDED
  - Sensitive container/K8s/Docker/Vault/cloud/SSH paths and ANSI-C $'...' quoting
  - Extended secret redaction: AWS IAM/STS (AKIA/ASIA/ABIA/ACCA), GitHub fine-grained
    PAT, GitLab PAT, sk-proj-/sk-ant-, hf_, pypi-, npm_, and compact JWTs
- validate_dingtalk_callback_url parser-differential protection:
  - Backslashes, embedded whitespace/ASCII control characters, invalid/non-default ports
- Version bump to 1.19.0 across pyproject.toml, PLATFORM_VERSION, /healthz, and
  /api/v1/remediation/tnr/status.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.chatops.adapters import validate_dingtalk_callback_url
from app.gateway.guard_router import (
    MAX_LOCAL_SHELL_BYTES,
    MAX_LOCAL_SQL_BYTES,
    _local_redact_secrets,
    _local_validate_shell,
    _local_validate_sql,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card

AUTH_SECRET = "test-v119-secret-key-0123456789abcdef"
WS_A = "00000000-0000-0000-0000-000000000119"


# ---------------------------------------------------------------------------
# 1. guard_router local policy: size bounds, sensitive paths, ANSI-C quoting
# ---------------------------------------------------------------------------


def test_guard_router_local_shell_size_bound() -> None:
    oversized = "ls " + ("a" * MAX_LOCAL_SHELL_BYTES)
    res = _local_validate_shell(oversized)
    assert not res.allowed
    assert res.violations
    assert res.violations[0].rule_id == "SHELL_COMMAND_TOO_LARGE"

    exact_limit = "ls " + ("a" * (MAX_LOCAL_SHELL_BYTES - 3))
    assert len(exact_limit.encode("utf-8")) == MAX_LOCAL_SHELL_BYTES
    ok_res = _local_validate_shell(exact_limit)
    assert ok_res.allowed


def test_guard_router_local_sql_size_bound() -> None:
    prefix = "SELECT '"
    suffix = "'"
    oversized = prefix + ("x" * (MAX_LOCAL_SQL_BYTES - len(prefix) - len(suffix) + 1)) + suffix
    assert len(oversized.encode("utf-8")) > MAX_LOCAL_SQL_BYTES
    res = _local_validate_sql(oversized)
    assert not res.allowed
    assert res.violations
    assert res.violations[0].rule_id == "SQL_MAX_SIZE_EXCEEDED"

    exact = prefix + ("x" * (MAX_LOCAL_SQL_BYTES - len(prefix) - len(suffix))) + suffix
    assert len(exact.encode("utf-8")) == MAX_LOCAL_SQL_BYTES
    ok_res = _local_validate_sql(exact)
    assert ok_res.allowed


@pytest.mark.parametrize(
    "cmd",
    [
        "cat /var/run/secrets/kubernetes.io/serviceaccount/token",
        "cat /run/secrets/db_password",
        "cat /etc/kubernetes/admin.conf",
        "cat /etc/ssl/private/server.key",
        "cat /etc/docker/key.json",
        "cat /var/lib/kubelet/pki/kubelet.key",
        "cat /etc/etcd/pki/server.key",
        "cat /etc/vault/unseal.key",
        "cat /home/ops/.aws/credentials",
        "cat /home/ops/.kube/config",
        "cat /home/ops/.pgpass",
        "cat /home/ops/.netrc",
        "cat /home/ops/.ssh/id_ecdsa",
        "cat /home/ops/.ssh/id_dsa",
        "cat /home/ops/.ssh/id_ed25519_sk",
    ],
)
def test_guard_router_blocks_sensitive_paths(cmd: str) -> None:
    res = _local_validate_shell(cmd)
    assert not res.allowed, f"Expected block for {cmd}"
    assert res.violations[0].rule_id == "SHELL_SENSITIVE_PATH_FORBIDDEN"


def test_guard_router_blocks_ansi_c_quoting() -> None:
    for cmd in (
        "ls $'\\x2fetc\\x2fshadow'",
        "grep $'secret' app.log",
    ):
        res = _local_validate_shell(cmd)
        assert not res.allowed, f"Expected block for ANSI-C quoting: {cmd}"
        assert res.violations[0].rule_id == "SHELL_CMD_SUBSTITUTION"


# ---------------------------------------------------------------------------
# 2. guard_router local secret redaction parity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("secret", "expected_category"),
    [
        ("AKIA0123456789ABCDEF", "aws_access_key"),
        ("ASIA0123456789ABCDEF", "aws_access_key"),
        ("ABIA0123456789ABCDEF", "aws_access_key"),
        ("ACCA0123456789ABCDEF", "aws_access_key"),
        ("github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "api_token"),
        ("ghp_0123456789abcdefghijklmnop", "api_token"),
        ("glpat-0123456789abcdefghij", "api_token"),
        ("sk-proj-0123456789abcdefghijklmnop", "api_token"),
        ("sk-ant-0123456789abcdefghijklmnop", "api_token"),
        ("hf_0123456789abcdefghijklmnop", "api_token"),
        ("pypi-0123456789abcdefghijklmnop", "api_token"),
        ("npm_0123456789abcdefghijklmnop", "api_token"),
        (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0"
            ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "jwt_token",
        ),
    ],
)
def test_guard_router_redacts_modern_secrets_and_jwt(
    secret: str, expected_category: str
) -> None:
    payload = f"leaked credential value={secret} end"
    result = _local_redact_secrets(payload)
    assert result.contains_secrets
    assert not result.failed_closed
    assert secret not in result.redacted_text
    assert "<SECRET:" in result.redacted_text
    assert any(entry.category == expected_category for entry in result.entries)


# ---------------------------------------------------------------------------
# 3. validate_dingtalk_callback_url parser-differential hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        r"https://intermind.local\@evil.com/callback",
        r"https://intermind.local/api\..\admin",
        "https://intermind.local/api/v1/chatops/callback with space",
        "https://intermind.local/api/v1/chatops/\tcallback",
        "https://intermind.local/api/v1/chatops/\ncallback",
        "https://intermind.local/api/v1/chatops/\rcallback",
        "https://intermind.local/api/v1/chatops/\x00callback",
        "https://intermind.local/api/v1/chatops/\x7fcallback",
        "https://intermind.local:notaport/api/v1/chatops/callback",
        "https://intermind.local:99999/api/v1/chatops/callback",
        "https://intermind.local:8443/api/v1/chatops/callback",
    ],
)
def test_validate_dingtalk_callback_url_rejects_differentials(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_dingtalk_callback_url(bad_url)


def test_validate_dingtalk_callback_url_accepts_valid_allowlisted_urls() -> None:
    valid = "https://intermind.local/api/v1/chatops/callback"
    assert validate_dingtalk_callback_url(valid) == valid

    valid_443 = "https://intermind.local:443/api/v1/chatops/callback"
    assert validate_dingtalk_callback_url(valid_443) == valid_443


# ---------------------------------------------------------------------------
# 4. Version bump verification -> 1.19.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v119_version_reported_consistently() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    assert pyproject["project"]["version"] == "1.32.0"
    assert PLATFORM_VERSION == "1.32.0"

    card = build_harness_card([], tool_manifest_hash="sha256:test")
    assert card.platform_version == "1.32.0"

    app = create_app(auth_secret=AUTH_SECRET)
    assert app.version == "1.32.0"
    token = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v119",
        roles=("viewer",),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.32.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.32.0"
