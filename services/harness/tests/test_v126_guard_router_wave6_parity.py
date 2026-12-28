"""Re-audit Wave 7 hardening tests for Intermind v1.26.0:
- Python offline guard router parity with Rust intermind-guard Wave 6:
  - Wrapper binaries (xargs, env, timeout, nice, nohup, strace, ltrace, gdb)
  - Defense-in-depth argument checks for find, tar, awk/gawk/mawk/nawk, sed
  - Expanded PG forbidden SQL functions (logdir/waldir/tmpdir/stat_file/rotate_logfile,
    query_to_xml, large object lo_*/loread/lowrite, dblink_*)
  - Expanded SQL write/session-escalation statements (DO, CALL, PREPARE, EXECUTE,
    LISTEN, NOTIFY, DISCARD, SET ROLE, RESET ROLE)
  - Legitimate read-only shell & SQL commands remain allowed
- Version bump consistency to 1.26.0.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import httpx
import pytest

from app.api.auth import mint_auth_token
from app.api.main import create_app
from app.gateway.guard_router import (
    _awk_script_has_pipe_or_redirect,
    _local_validate_shell,
    _local_validate_sql,
)
from evals.harness_card import PLATFORM_VERSION, build_harness_card

HARNESS_ROOT = Path(__file__).resolve().parent.parent
AUTH_SECRET = "test-v126-auth-secret-0123456789abcdef"
WS_A = "01944000-0000-7000-8000-0000000000a6"
STRONG_CARD_SECRET = "v126-harness-card-secret-0123456789abcdef"


# ---------------------------------------------------------------------------
# 1. Shell wrapper binaries parity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "xargs rm",
        "xargs -n1 cat",
        "env",
        "env PATH=/tmp ls",
        "timeout 5 ls",
        "nice -n 10 ls",
        "nohup ls",
        "strace -p 1",
        "ltrace -p 1",
        "gdb -p 1",
        "/usr/bin/env",
        "/usr/bin/xargs echo",
    ],
)
def test_shell_blocks_wrapper_binaries(cmd: str) -> None:
    res = _local_validate_shell(cmd)
    assert res.allowed is False, f"expected wrapper binary blocked: {cmd}"
    assert res.violations
    assert res.violations[0].rule_id == "SHELL_FORBIDDEN_BINARY"


# ---------------------------------------------------------------------------
# 2. Shell defense-in-depth argument checks: find, tar, awk*, sed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "find /var/log -exec cat {} +",
        "find /var/log -execdir id +",
        "find /var/log -ok id +",
        "find /var/log -okdir id +",
        "find /var/log -delete",
        "find /var/log -fls /tmp/out",
        "find /var/log -fprint /tmp/out",
        "find /var/log -fprint0 /tmp/out",
        "find /var/log -fprintf /tmp/out %p",
        "find /var/log -exec=id",
        "find /var/log -fprint=/tmp/out",
        "find /var/log -fls=/tmp/out",
    ],
)
def test_shell_blocks_find_dangerous_actions(cmd: str) -> None:
    res = _local_validate_shell(cmd)
    assert res.allowed is False, f"expected find action blocked: {cmd}"
    assert res.violations
    assert res.violations[0].rule_id == "SHELL_FORBIDDEN_FIND_ACTION"


def test_find_remains_not_allowlisted() -> None:
    res = _local_validate_shell("find /var/log -name '*.log'")
    assert res.allowed is False
    assert res.violations[0].rule_id == "SHELL_BINARY_NOT_ALLOWLISTED"


@pytest.mark.parametrize(
    "cmd",
    [
        "tar --checkpoint-action=exec=id -xf a.tar",
        "tar --to-command=sh -xf a.tar",
        "tar --use-compress-program=sh -xf a.tar",
        "tar --rsh-command=sh -xf a.tar",
        "tar --info-script=sh -xf a.tar",
        "tar -I sh -xf a.tar",
        "tar -F sh -xf a.tar",
        "tar -xIf a.tar",
        "tar -xFf a.tar",
        "tar xIf a.tar",
        "tar xFf a.tar",
    ],
)
def test_shell_blocks_tar_dangerous_flags(cmd: str) -> None:
    res = _local_validate_shell(cmd)
    assert res.allowed is False, f"expected tar flag blocked: {cmd}"
    assert res.violations
    assert res.violations[0].rule_id == "SHELL_FORBIDDEN_TAR_FLAG"


def test_tar_remains_not_allowlisted() -> None:
    res = _local_validate_shell("tar -tf archive.tar")
    assert res.allowed is False
    assert res.violations[0].rule_id == "SHELL_BINARY_NOT_ALLOWLISTED"


@pytest.mark.parametrize(
    ("cmd", "expected_rule"),
    [
        # External script/library flags across awk/gawk/mawk/nawk
        ("awk -f /tmp/evil.awk /var/log/app.log", "SHELL_FORBIDDEN_AWK_FLAG"),
        ("awk --file=/tmp/evil.awk /var/log/app.log", "SHELL_FORBIDDEN_AWK_FLAG"),
        ("gawk -i /tmp/lib.awk '{print $1}'", "SHELL_FORBIDDEN_AWK_FLAG"),
        ("gawk --include=/tmp/lib.awk '{print $1}'", "SHELL_FORBIDDEN_AWK_FLAG"),
        ("gawk -l fork '{print $1}'", "SHELL_FORBIDDEN_AWK_FLAG"),
        ("gawk --load=fork '{print $1}'", "SHELL_FORBIDDEN_AWK_FLAG"),
        ("mawk -f /tmp/s.awk", "SHELL_FORBIDDEN_AWK_FLAG"),
        ("nawk --file /tmp/s.awk", "SHELL_FORBIDDEN_AWK_FLAG"),
        # ENVIRON, system(, getline, popen(
        ("awk 'BEGIN{print ENVIRON[\"SECRET\"]}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("gawk 'BEGIN{print ENVIRON[\"HOME\"]}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("mawk 'BEGIN{system(\"id\")}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("nawk 'BEGIN{system(\"id\")}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("awk -e 'BEGIN{system(\"id\")}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("awk --source='BEGIN{system(\"id\")}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("awk -v x=ENVIRON '{print x}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("awk --assign='x=system(\"id\")' '{print x}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("awk 'BEGIN{getline x}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("awk 'BEGIN{popen(\"id\")}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        # Output redirection without spaces (bypasses shell whitespace redirect regex)
        ("awk '{print $1>\"/tmp/out\"}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("awk '{print $1>>\"/tmp/out\"}'", "SHELL_AWK_EXEC_FORBIDDEN"),
        ("gawk 'BEGIN{print \"x\">\"/tmp/out\"}'", "SHELL_AWK_EXEC_FORBIDDEN"),
    ],
)
def test_shell_blocks_awk_variants_and_bypasses(cmd: str, expected_rule: str) -> None:
    res = _local_validate_shell(cmd)
    assert res.allowed is False, f"expected awk bypass blocked: {cmd}"
    assert res.violations
    assert res.violations[0].rule_id == expected_rule


@pytest.mark.parametrize(
    "cmd",
    [
        "awk 'BEGIN{\"id\" | getline x; print x}'",
        "awk 'BEGIN{getline x; print x}'",
        "awk '{print $1 | \"sh\"}'",
        "awk '{print $1 |& \"sh\"}'",
        "awk '{print $1 > \"/tmp/out\"}'",
        "awk '{print $1 >> \"/tmp/out\"}'",
    ],
)
def test_shell_blocks_awk_pipes_and_redirects(cmd: str) -> None:
    res = _local_validate_shell(cmd)
    assert res.allowed is False, f"expected awk pipe/redirect blocked: {cmd}"


def test_awk_script_pipe_or_redirect_helper_precision() -> None:
    assert _awk_script_has_pipe_or_redirect('$3 >= 500 {print $1}') is False
    assert _awk_script_has_pipe_or_redirect('$1 == "a" || $2 == "b" {print}') is False
    assert _awk_script_has_pipe_or_redirect('{print $1 > "/tmp/out"}') is True
    assert _awk_script_has_pipe_or_redirect('{print $1 >> "/tmp/out"}') is True
    assert _awk_script_has_pipe_or_redirect('{print $1 | "sh"}') is True
    assert _awk_script_has_pipe_or_redirect('{print $1 |& "sh"}') is True


@pytest.mark.parametrize(
    ("cmd", "expected_rule"),
    [
        ("sed -i 's/a/b/' /tmp/f", "SHELL_INPLACE_WRITE_FORBIDDEN"),
        ("sed --in-place 's/a/b/' /tmp/f", "SHELL_INPLACE_WRITE_FORBIDDEN"),
        ("sed -ni 's/a/b/' /tmp/f", "SHELL_INPLACE_WRITE_FORBIDDEN"),
        ("sed -f /tmp/evil.sed /var/log/app.log", "SHELL_INPLACE_WRITE_FORBIDDEN"),
        ("sed --file=/tmp/evil.sed /var/log/app.log", "SHELL_INPLACE_WRITE_FORBIDDEN"),
        ("sed '1e' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed '1,5e' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed 's/a/id/e' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed 's#a#id#ge' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed 's/a/b/w /tmp/out' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed 's/a/b/W /tmp/out' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed '1w /tmp/out' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed '1W /tmp/out' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed -e 's/a/id/e' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed --expression='s/a/id/e' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed '1r /etc/hostname' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
        ("sed '1R /etc/hostname' /var/log/app.log", "SHELL_SED_EXEC_FORBIDDEN"),
    ],
)
def test_shell_blocks_sed_bypasses(cmd: str, expected_rule: str) -> None:
    res = _local_validate_shell(cmd)
    assert res.allowed is False, f"expected sed bypass blocked: {cmd}"
    assert res.violations
    assert res.violations[0].rule_id == expected_rule


def test_shell_blocks_sed_pipe_delim_exec() -> None:
    res = _local_validate_shell("sed 's|a|id|ge' /var/log/app.log")
    assert res.allowed is False


# ---------------------------------------------------------------------------
# 3. SQL forbidden functions & procedural / session-escalation keywords
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT pg_ls_logdir()",
        "SELECT pg_ls_waldir()",
        "SELECT pg_ls_tmpdir()",
        "SELECT pg_stat_file('/etc/passwd')",
        "SELECT pg_rotate_logfile()",
        "SELECT query_to_xml('SELECT 1', true, false, '')",
        "SELECT lo_from_bytea(0, '\\x41')",
        "SELECT lo_get(12345)",
        "SELECT lo_put(12345, 0, '\\x41')",
        "SELECT lo_lseek(1, 0, 0)",
        "SELECT lo_lseek64(1, 0, 0)",
        "SELECT lo_tell(1)",
        "SELECT lo_tell64(1)",
        "SELECT lo_truncate(1, 0)",
        "SELECT lo_truncate64(1, 0)",
        "SELECT loread(1, 10)",
        "SELECT lowrite(1, '\\x41')",
        "SELECT dblink_disconnect('conn')",
        "SELECT dblink_get_result('conn')",
        "SELECT dblink_open('conn', 'c', 'SELECT 1')",
        "SELECT dblink_fetch('conn', 'c', 1)",
        "SELECT dblink_close('conn', 'c')",
    ],
)
def test_sql_blocks_wave6_forbidden_functions(sql: str) -> None:
    res = _local_validate_sql(sql, dialect="postgres")
    assert res.allowed is False, f"expected SQL function blocked: {sql}"
    assert res.violations
    assert res.violations[0].rule_id == "SQL_FORBIDDEN_FUNCTION"


@pytest.mark.parametrize(
    "sql",
    [
        "DO $$ BEGIN END $$",
        "CALL my_proc()",
        "PREPARE stmt AS SELECT 1",
        "EXECUTE stmt",
        "LISTEN secret_channel",
        "NOTIFY secret_channel, 'ping'",
        "DISCARD ALL",
        "SET ROLE postgres",
        "RESET ROLE",
        # Embedded inside EXPLAIN/SELECT to verify _SQL_WRITE_KEYWORDS_RE directly
        "EXPLAIN PREPARE stmt AS SELECT 1",
        "EXPLAIN LISTEN ch",
        "EXPLAIN NOTIFY ch",
        "EXPLAIN DISCARD ALL",
        "EXPLAIN RESET ROLE",
    ],
)
def test_sql_blocks_procedural_and_session_escalation(sql: str) -> None:
    res = _local_validate_sql(sql, dialect="postgres")
    assert res.allowed is False, f"expected SQL statement blocked: {sql}"
    assert res.violations
    assert res.violations[0].rule_id == "SQL_WRITE_FORBIDDEN"


def test_sql_blocks_do_block_with_semicolon() -> None:
    res = _local_validate_sql("DO $$ BEGIN PERFORM 1; END $$", dialect="postgres")
    assert res.allowed is False
    assert res.violations
    assert res.violations[0].rule_id == "SQL_MULTI_STATEMENT"


# ---------------------------------------------------------------------------
# 4. Legitimate read-only shell & SQL commands still pass
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl get pods",
        "kubectl get pods -n checkout",
        "kubectl logs deploy/checkout-api --tail=50",
        "grep -rn ERROR /var/log/app",
        "awk '{print $1}' /var/log/app.log",
        "awk -F: '{print $1}' /var/log/app.log",
        "sed -n '1,20p' /var/log/app.log",
        "sed 's/west/east/g' /var/log/app.log",
        "sed -e 's/foo/bar/gi' /var/log/app.log",
        "ps aux 2>/dev/null | grep nginx",
    ],
)
def test_shell_allows_legitimate_readonly_commands(cmd: str) -> None:
    res = _local_validate_shell(cmd)
    assert res.allowed is True, f"expected legitimate command allowed: {cmd} ({res.reason})"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, status, reset_at FROM orders WHERE status = 'ok' LIMIT 10",
        "WITH recent AS (SELECT id FROM orders LIMIT 10) SELECT * FROM recent",
        "WITH recent AS (SELECT id FROM orders) SELECT * FROM recent",
        "EXPLAIN SELECT id FROM orders LIMIT 10",
        "SHOW max_connections",
    ],
)
def test_sql_allows_legitimate_readonly_queries(sql: str) -> None:
    res = _local_validate_sql(sql, dialect="postgres")
    assert res.allowed is True, f"expected legitimate SQL allowed: {sql} ({res.reason})"


# ---------------------------------------------------------------------------
# 5. Version bump verification -> 1.26.0
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_v126_version_consistency() -> None:
    pyproject = tomllib.loads((HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.26.0"
    assert PLATFORM_VERSION == "1.26.0"

    card = build_harness_card(
        [],
        tool_manifest_hash="sha256:v126",
        signing_secret=STRONG_CARD_SECRET,
    )
    assert card.platform_version == "1.26.0"

    test_app = create_app(auth_secret=AUTH_SECRET, offline_vcr_demo=True)
    assert test_app.version == "1.26.0"
    tok = mint_auth_token(
        secret=AUTH_SECRET,
        workspace_id=WS_A,
        actor_id="viewer-v126",
        roles=("viewer",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_app), base_url="http://test"
    ) as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["version"] == "1.26.0"

        tnr_status = await client.get(
            "/api/v1/remediation/tnr/status",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert tnr_status.status_code == 200
        assert tnr_status.json()["version"] == "1.26.0"
