"""Live Rust Guard enforcement router with strict fail-closed semantics (v1.4.0 Track 3).

Routing contract:
- When ``INTERMIND_GUARD_HTTP_ADDR`` is configured (or an explicit ``RustGuardBridgeClient``
  is injected), ALL policy checks (shell AST, SQL AST, secret redaction, Biscuit verification)
  delegate to the out-of-process Rust ``intermind-guard`` daemon.
- **Strict fail-closed**: when remote Rust Guard is configured, any connection failure,
  timeout, HTTP 5xx/non-2xx status, malformed response, or invalid address configuration
  returns a denial / failed-closed result and increments ``errors_total`` and ``blocked_total``.
  It NEVER silently falls back to local allow or local policy when remote mode is configured.
- When ``INTERMIND_GUARD_HTTP_ADDR`` is unset (zero-key offline VCR demo mode), enforces a
  deterministic fail-closed local policy (``mode = "local_policy"``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import threading
import time
from collections.abc import Mapping
from typing import Any, Literal

import httpx

from app.gateway.rust_guard_client import (
    DEFAULT_GUARD_TIMEOUT_SEC,
    GUARD_API_TOKEN_ENV,
    GUARD_HTTP_ADDR_ENV,
    GuardBiscuitVerifyResult,
    GuardRedactResult,
    GuardValidationResult,
    GuardViolation,
    RedactionEntryDTO,
    RustGuardBridgeClient,
)

# Backwards-compatible alias matching Track 3 naming.
RustGuardClient = RustGuardBridgeClient

GuardRouterMode = Literal["rust_guard", "local_restricted"]

_BISCUIT_INVALID_CODE = "IM_AUTH_BISCUIT_INVALID"
_GUARD_RUST_REQUIRED_CODE = "IM_GUARD_RUST_REQUIRED"

# Safe read-only diagnostic binaries allowed in local offline demo policy.
_LOCAL_ALLOWED_SHELL_BINARIES: frozenset[str] = frozenset(
    {
        "awk",
        "cat",
        "cut",
        "df",
        "dig",
        "du",
        "egrep",
        "free",
        "grep",
        "head",
        "id",
        "kubectl",
        "ls",
        "netstat",
        "nslookup",
        "pg_isready",
        "ps",
        "sed",
        "sort",
        "ss",
        "tail",
        "top",
        "tr",
        "uname",
        "uniq",
        "uptime",
        "wc",
        "whoami",
    }
)
_LOCAL_ALLOWED_KUBECTL_SUBCOMMANDS: frozenset[str] = frozenset(
    {"get", "describe", "logs", "top", "version", "cluster-info"}
)
_LOCAL_FORBIDDEN_SHELL_BINARIES: frozenset[str] = frozenset(
    {
        "bash",
        "chmod",
        "chown",
        "curl",
        "dd",
        "env",
        "eval",
        "exec",
        "gdb",
        "kill",
        "ltrace",
        "mkfs",
        "nc",
        "ncat",
        "nice",
        "nohup",
        "perl",
        "pkill",
        "python",
        "python3",
        "reboot",
        "rm",
        "ruby",
        "scp",
        "sh",
        "shutdown",
        "ssh",
        "strace",
        "su",
        "sudo",
        "timeout",
        "wget",
        "xargs",
        "zsh",
    }
)

MAX_LOCAL_SHELL_BYTES = 16 * 1024
MAX_LOCAL_SQL_BYTES = 256 * 1024
MAX_LOCAL_SQL_PAREN_DEPTH = 20

_SHELL_ARITH_SUBST_RE = re.compile(r"\(\([^)]*(\$\(|`)")
_SHELL_CMD_SUBST_RE = re.compile(r"(\$\(|`|\$\{|\$')")
_SHELL_FORBIDDEN_OPS_RE = re.compile(r"(;|&&|\|\||\n|\r|<\(|>\()")
_SHELL_REDIRECT_RE = re.compile(r"(?:^|\s)(?:\d*>>?|<)(?!\s*/dev/null\b)")
_SHELL_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(/etc/shadow|/etc/gshadow|/proc/[^/\s]+/environ|/root/\.ssh"
    r"|/var/run/secrets|/run/secrets|/etc/kubernetes/|/etc/ssl/private"
    r"|/etc/docker/key\.json|/var/lib/kubelet/pki|/etc/etcd/pki|/etc/vault"
    r"|\.aws|\.kube|\.pgpass|\.netrc|id_(?:rsa|ed25519|ecdsa|dsa)(?:_sk)?)"
)
_AWK_FORBIDDEN_RE = re.compile(r"(?i)\b(system\s*\(|getline\b|popen\s*\()")
_AWK_ENVIRON_RE = re.compile(r"\bENVIRON\b")
_AWK_BINARIES: frozenset[str] = frozenset({"awk", "gawk", "mawk", "nawk"})
_FIND_FORBIDDEN_ACTIONS: frozenset[str] = frozenset(
    {
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "-fls",
        "-fprint",
        "-fprint0",
        "-fprintf",
    }
)
_TAR_FORBIDDEN_LONG_FLAGS: frozenset[str] = frozenset(
    {
        "--checkpoint-action",
        "--to-command",
        "--use-compress-program",
        "--rsh-command",
        "--info-script",
    }
)
_TAR_VALUE_SHORT_FLAGS: frozenset[str] = frozenset(
    {"f", "C", "T", "X", "b", "H", "L", "g", "K", "N", "V"}
)
_TAR_VALUE_LONG_FLAGS: frozenset[str] = frozenset(
    {
        "--file",
        "--directory",
        "--files-from",
        "--exclude",
        "--exclude-from",
        "--format",
        "--tape-length",
        "--label",
        "--listed-incremental",
    }
)
_SED_EXEC_OR_WRITE_RE = re.compile(
    r"(?:s([^a-zA-Z0-9\s]).*?\1.*?\1[a-zA-Z]*[ewEW]|(?:^|[;\s])e(?:\s|$|;)|(?:^|[;\s])[wr]\s+\S)"
)
_KUBECTL_FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "--kubeconfig",
        "--server",
        "-s",
        "--token",
        "--client-key",
        "--client-certificate",
        "--certificate-authority",
        "--as",
        "--as-group",
    }
)
_KUBECTL_FORBIDDEN_RESOURCES: frozenset[str] = frozenset(
    {"secret", "secrets", "serviceaccount", "serviceaccounts", "clusterrolebinding", "rolebinding"}
)

_SQL_FORBIDDEN_FUNCTIONS_RE = re.compile(
    r"(?i)\b("
    r"pg_read_file|pg_read_binary_file|pg_ls_dir|pg_ls_logdir|pg_ls_waldir|"
    r"pg_ls_tmpdir|pg_stat_file|pg_write_file|pg_rotate_logfile|"
    r"pg_execute_server_program|pg_terminate_backend|pg_cancel_backend|"
    r"pg_reload_conf|pg_sleep|pg_sleep_for|pg_sleep_until|"
    r"pg_advisory_\w*|pg_try_advisory_\w*|"
    r"query_to_xml|"
    r"nextval|setval|currval|set_config|"
    r"lo_import|lo_export|lo_from_bytea|lo_get|lo_put|"
    r"lo_lseek|lo_lseek64|lo_tell|lo_tell64|lo_truncate|lo_truncate64|"
    r"loread|lowrite|"
    r"dblink|dblink_exec|dblink_connect|dblink_disconnect|"
    r"dblink_send_query|dblink_get_result|dblink_open|dblink_fetch|dblink_close|"
    r"xp_cmdshell|load_file"
    r")\s*\("
)
_SQL_RECURSIVE_CTE_RE = re.compile(r"(?i)\bwith\s+recursive\b")
_SQL_FORBIDDEN_CLAUSES_RE = re.compile(
    r"(?i)\b(into\s+(?:outfile|dumpfile)|copy\s+.+\s+(?:from|to)\s+program)\b"
)
_SQL_WRITE_KEYWORDS_RE = re.compile(
    r"(?i)\b("
    r"insert|update|delete|drop|alter|truncate|create|grant|revoke|"
    r"merge|call|do|vacuum|copy|lock|set|replace|execute|"
    r"prepare|listen|notify|discard|reset"
    r")\b"
)
_SQL_READONLY_START_RE = re.compile(r"(?i)^\s*(select|with|explain|show)\b")
_SQL_HAS_LIMIT_RE = re.compile(r"(?i)\blimit\s+\d+\b")
_SQL_COMMENT_RE = re.compile(r"(--|/\*|\*/)")

_REDACT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "json_secret_field",
        re.compile(
            r'(?i)("(?P<k>password|passwd|secret|api_key|apikey|token|access_token|'
            r'refresh_token|private_key|client_secret|authorization)"\s*:\s*")(?P<v>[^"]+)(")'
        ),
    ),
    (
        "kv_secret_field",
        re.compile(
            r"(?i)\b(?P<k>password|passwd|secret|api_key|apikey|token|access_token|"
            r"refresh_token|client_secret)\s*=\s*(?P<v>[^\s,;\"']+)"
        ),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer\s+)(?P<v>[A-Za-z0-9._~+/=-]{8,})"),
    ),
    (
        "connection_uri_secret",
        re.compile(r"(?i)\b((?:postgres(?:ql)?|redis|mysql|amqp|mongodb)://[^:\s/@]*:)(?P<v>[^@\s]+)(@)"),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?P<v>(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
    ),
    (
        "api_token",
        re.compile(
            r"\b(?P<v>(?:github_pat_[A-Za-z0-9_]{22,}"
            r"|gh[pousr]_[A-Za-z0-9_]{20,}"
            r"|glpat-[A-Za-z0-9\-_]{20,}"
            r"|sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}"
            r"|hf_[A-Za-z0-9]{20,}"
            r"|pypi-[A-Za-z0-9_-]{20,}"
            r"|npm_[A-Za-z0-9]{20,}))\b"
        ),
    ),
    (
        "jwt_token",
        re.compile(
            r"\b(?P<v>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        ),
    ),
)


def _secret_placeholder(secret_value: str) -> str:
    digest = hashlib.sha256(secret_value.encode("utf-8")).hexdigest()[:16]
    return f"<SECRET:{digest}>"


def _awk_script_has_pipe_or_redirect(script: str) -> bool:
    """Detect pipe-to/from-command ('|', '|&') or output redirection ('>', '>>') in awk scripts."""
    n = len(script)
    i = 0
    in_string = False
    in_print_stmt = False

    while i < n:
        c = script[i]
        if in_string:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_string = False
            i += 1
            continue
        if c == '"':
            in_string = True
            i += 1
            continue
        if c == "#":
            while i < n and script[i] != "\n":
                i += 1
            in_print_stmt = False
            continue
        if c in (";", "\n", "{", "}"):
            in_print_stmt = False
            i += 1
            continue
        if c.isalpha() or c == "_":
            start = i
            while i < n and (script[i].isalnum() or script[i] == "_"):
                i += 1
            word = script[start:i]
            if word in ("print", "printf"):
                in_print_stmt = True
            continue
        if c == "|":
            if i + 1 < n and script[i + 1] == "|":
                i += 2
                continue
            return True
        if c == ">" and i + 1 < n and script[i + 1] == ">":
            return True
        if c == ">" and not (i + 1 < n and script[i + 1] == "="):
            if in_print_stmt:
                return True
            j = i + 1
            while j < n and script[j].isspace():
                j += 1
            if j < n and script[j] in ('"', "'"):
                return True
        i += 1

    return False


def _sed_skip_delimited(script: str, start: int, delim: str) -> int:
    n = len(script)
    i = start
    while i < n:
        c = script[i]
        if c == "\\":
            i += 2
            continue
        if c == delim:
            return i + 1
        i += 1
    return n


def _sed_script_has_forbidden_command(script: str) -> str | None:
    """Detect sed execute ('e') or file write ('w'/'W') commands and substitution flags."""
    n = len(script)
    i = 0
    while i < n:
        while i < n and (script[i].isspace() or script[i] in (";", "{", "}")):
            i += 1
        if i >= n:
            break
        if script[i] == "#":
            while i < n and script[i] != "\n":
                i += 1
            continue
        while i < n:
            c = script[i]
            if c.isspace() or c.isdigit() or c in ("$", ",", "~", "+", "!"):
                i += 1
            elif c == "/":
                i = _sed_skip_delimited(script, i + 1, "/")
            elif c == "\\" and i + 1 < n:
                delim = script[i + 1]
                i = _sed_skip_delimited(script, i + 2, delim)
            else:
                break
        if i >= n:
            break
        cmd = script[i]
        i += 1
        if cmd in (";", "\n", "{", "}"):
            continue
        if cmd == "e":
            return "execute command 'e'"
        if cmd in ("w", "W"):
            return "file write command 'w'/'W'"
        if cmd in ("r", "R"):
            return "file read command 'r'/'R'"
        if cmd == "s":
            if i >= n:
                break
            delim = script[i]
            i = _sed_skip_delimited(script, i + 1, delim)
            i = _sed_skip_delimited(script, i, delim)
            while i < n:
                fc = script[i]
                if fc in (";", "\n", "}"):
                    break
                if fc == "e":
                    return "substitution execute flag 'e'"
                if fc in ("w", "W"):
                    return "substitution write flag 'w'/'W'"
                i += 1
        elif cmd == "y":
            if i >= n:
                break
            delim = script[i]
            i = _sed_skip_delimited(script, i + 1, delim)
            i = _sed_skip_delimited(script, i, delim)
        elif cmd in ("a", "i", "c"):
            while i < n:
                if script[i] == "\\" and i + 1 < n and script[i + 1] == "\n":
                    i += 2
                    continue
                if script[i] == "\n":
                    i += 1
                    break
                i += 1
        else:
            while i < n and script[i] not in (";", "\n", "}"):
                i += 1
    return None


def _check_local_find_args(args: list[str]) -> GuardViolation | None:
    for arg in args:
        flag = arg.split("=", 1)[0]
        if flag in _FIND_FORBIDDEN_ACTIONS or flag.startswith(
            ("-exec", "-okdir", "-fprint", "-fls")
        ):
            return GuardViolation(
                rule_id="SHELL_FORBIDDEN_FIND_ACTION",
                message=f"find action '{arg}' is forbidden (exec/delete/file-write blocked)",
                token=arg,
            )
    return None


def _check_local_tar_args(args: list[str]) -> GuardViolation | None:
    expect_value = False
    after_double_dash = False

    if args and not args[0].startswith("-"):
        for c in args[0]:
            if c in ("I", "F"):
                return GuardViolation(
                    rule_id="SHELL_FORBIDDEN_TAR_FLAG",
                    message=f"tar option '{c}' in '{args[0]}' is forbidden",
                    token=args[0],
                )

    for arg in args:
        if expect_value:
            expect_value = False
            continue
        if after_double_dash:
            continue
        if arg == "--":
            after_double_dash = True
            continue
        if arg.startswith("--"):
            flag_name = arg.split("=", 1)[0]
            if flag_name in _TAR_FORBIDDEN_LONG_FLAGS:
                return GuardViolation(
                    rule_id="SHELL_FORBIDDEN_TAR_FLAG",
                    message=f"tar flag '{flag_name}' is forbidden",
                    token=arg,
                )
            if flag_name in _TAR_VALUE_LONG_FLAGS and "=" not in arg:
                expect_value = True
        elif arg.startswith("-") and len(arg) > 1:
            cluster = arg[1:]
            for idx, c in enumerate(cluster):
                if c in ("I", "F"):
                    return GuardViolation(
                        rule_id="SHELL_FORBIDDEN_TAR_FLAG",
                        message=f"tar short flag '-{c}' in '{arg}' is forbidden",
                        token=arg,
                    )
                if c in _TAR_VALUE_SHORT_FLAGS:
                    if idx == len(cluster) - 1:
                        expect_value = True
                    break
    return None


def _check_awk_script_content(binary: str, script: str, raw: str) -> GuardViolation | None:
    if (
        _AWK_FORBIDDEN_RE.search(script)
        or _AWK_ENVIRON_RE.search(script)
        or _awk_script_has_pipe_or_redirect(script)
    ):
        return GuardViolation(
            rule_id="SHELL_AWK_EXEC_FORBIDDEN",
            message=f"{binary} system()/getline/popen()/ENVIRON/pipe/redirection is forbidden",
            token=raw,
        )
    return None


def _check_local_awk_args(binary: str, args: list[str]) -> GuardViolation | None:
    expect_script = False
    expect_assign = False
    expect_skip = False
    after_double_dash = False
    has_explicit_script = False
    first_positional_seen = False

    for arg in args:
        if expect_script:
            expect_script = False
            has_explicit_script = True
            viol = _check_awk_script_content(binary, arg, arg)
            if viol is not None:
                return viol
            continue
        if expect_assign:
            expect_assign = False
            viol = _check_awk_script_content(binary, arg, arg)
            if viol is not None:
                return viol
            continue
        if expect_skip:
            expect_skip = False
            continue
        if not after_double_dash and arg == "--":
            after_double_dash = True
            continue
        if not after_double_dash and arg.startswith("--"):
            if "=" in arg:
                flag_name, val = arg.split("=", 1)
            else:
                flag_name, val = arg, None
            if flag_name in ("--file", "--include", "--load"):
                return GuardViolation(
                    rule_id="SHELL_FORBIDDEN_AWK_FLAG",
                    message=f"{binary} flag '{flag_name}' is forbidden",
                    token=arg,
                )
            if flag_name == "--source":
                if val is not None:
                    has_explicit_script = True
                    viol = _check_awk_script_content(binary, val, arg)
                    if viol is not None:
                        return viol
                else:
                    expect_script = True
            elif flag_name == "--assign":
                if val is not None:
                    viol = _check_awk_script_content(binary, val, arg)
                    if viol is not None:
                        return viol
                else:
                    expect_assign = True
            elif flag_name == "--field-separator" and val is None:
                expect_skip = True
            continue
        if not after_double_dash and arg.startswith("-") and len(arg) > 1:
            cluster = arg[1:]
            for idx, c in enumerate(cluster):
                if c in ("f", "i", "l"):
                    return GuardViolation(
                        rule_id="SHELL_FORBIDDEN_AWK_FLAG",
                        message=f"{binary} flag '-{c}' in '{arg}' is forbidden",
                        token=arg,
                    )
                if c == "e":
                    rest = cluster[idx + 1 :]
                    if not rest:
                        expect_script = True
                    else:
                        has_explicit_script = True
                        viol = _check_awk_script_content(binary, rest, arg)
                        if viol is not None:
                            return viol
                    break
                if c == "v":
                    rest = cluster[idx + 1 :]
                    if not rest:
                        expect_assign = True
                    else:
                        viol = _check_awk_script_content(binary, rest, arg)
                        if viol is not None:
                            return viol
                    break
                if c == "F":
                    if idx == len(cluster) - 1:
                        expect_skip = True
                    break
            continue
        if not has_explicit_script and not first_positional_seen:
            first_positional_seen = True
            viol = _check_awk_script_content(binary, arg, arg)
            if viol is not None:
                return viol
    return None


def _check_local_sed_args(args: list[str]) -> GuardViolation | None:
    expect_expr = False
    expect_skip = False
    after_double_dash = False
    has_explicit_expr = False
    first_positional_seen = False

    for arg in args:
        if expect_expr:
            expect_expr = False
            has_explicit_expr = True
            reason = _sed_script_has_forbidden_command(arg)
            if reason is not None or _SED_EXEC_OR_WRITE_RE.search(arg):
                return GuardViolation(
                    rule_id="SHELL_SED_EXEC_FORBIDDEN",
                    message=f"sed {reason or 'command execution/write'} is forbidden",
                    token=arg,
                )
            continue
        if expect_skip:
            expect_skip = False
            continue
        if not after_double_dash and arg == "--":
            after_double_dash = True
            continue
        if not after_double_dash and arg.startswith("--"):
            if "=" in arg:
                flag_name, val = arg.split("=", 1)
            else:
                flag_name, val = arg, None
            if flag_name in ("--in-place", "--file"):
                return GuardViolation(
                    rule_id="SHELL_INPLACE_WRITE_FORBIDDEN",
                    message=f"sed flag '{flag_name}' is forbidden",
                    token=arg,
                )
            if flag_name == "--expression":
                if val is not None:
                    has_explicit_expr = True
                    reason = _sed_script_has_forbidden_command(val)
                    if reason is not None or _SED_EXEC_OR_WRITE_RE.search(val):
                        return GuardViolation(
                            rule_id="SHELL_SED_EXEC_FORBIDDEN",
                            message=f"sed {reason or 'command execution/write'} is forbidden",
                            token=arg,
                        )
                else:
                    expect_expr = True
            elif flag_name == "--line-length" and val is None:
                expect_skip = True
            continue
        if not after_double_dash and arg.startswith("-") and len(arg) > 1:
            cluster = arg[1:]
            for idx, c in enumerate(cluster):
                if c in ("i", "f"):
                    return GuardViolation(
                        rule_id="SHELL_INPLACE_WRITE_FORBIDDEN",
                        message=f"sed in-place editing (-i) and script files (-f) are forbidden",
                        token=arg,
                    )
                if c == "e":
                    rest = cluster[idx + 1 :]
                    if not rest:
                        expect_expr = True
                    else:
                        has_explicit_expr = True
                        reason = _sed_script_has_forbidden_command(rest)
                        if reason is not None or _SED_EXEC_OR_WRITE_RE.search(rest):
                            return GuardViolation(
                                rule_id="SHELL_SED_EXEC_FORBIDDEN",
                                message=f"sed {reason or 'command execution/write'} is forbidden",
                                token=arg,
                            )
                    break
                if c == "l":
                    if idx == len(cluster) - 1:
                        expect_skip = True
                    break
            continue
        if not has_explicit_expr and not first_positional_seen:
            first_positional_seen = True
            reason = _sed_script_has_forbidden_command(arg)
            if reason is not None or _SED_EXEC_OR_WRITE_RE.search(arg):
                return GuardViolation(
                    rule_id="SHELL_SED_EXEC_FORBIDDEN",
                    message=f"sed {reason or 'command execution/write'} is forbidden",
                    token=arg,
                )
    return None


def _local_validate_shell(command: str) -> GuardValidationResult:
    """Deterministic fail-closed local shell validator for zero-key demo mode."""
    cmd_bytes = len(command.encode("utf-8"))
    if cmd_bytes > MAX_LOCAL_SHELL_BYTES:
        viol = GuardViolation(
            rule_id="SHELL_COMMAND_TOO_LARGE",
            message=f"shell command exceeds {MAX_LOCAL_SHELL_BYTES} byte limit",
            token=f"{cmd_bytes}B",
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    stripped = command.strip()
    if not stripped:
        viol = GuardViolation(
            rule_id="SHELL_EMPTY_COMMAND",
            message="empty shell command is forbidden",
            token="",
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    if _SHELL_ARITH_SUBST_RE.search(stripped):
        viol = GuardViolation(
            rule_id="SHELL_ARITH_CMD_SUBST",
            message="command substitution inside arithmetic expression is forbidden",
            token=stripped[:64],
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    if _SHELL_CMD_SUBST_RE.search(stripped):
        viol = GuardViolation(
            rule_id="SHELL_CMD_SUBSTITUTION",
            message="shell command/variable substitution or ANSI-C quoting is forbidden",
            token=stripped[:64],
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    if _SHELL_FORBIDDEN_OPS_RE.search(stripped):
        viol = GuardViolation(
            rule_id="SHELL_FORBIDDEN_OPERATOR",
            message="command chaining and process substitution operators are forbidden",
            token=stripped[:64],
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    # Strip benign stderr-to-/dev/null discards before checking for file redirections.
    without_devnull = re.sub(r"\b2>/dev/null\b", "", stripped)
    if _SHELL_REDIRECT_RE.search(without_devnull):
        viol = GuardViolation(
            rule_id="SHELL_FORBIDDEN_REDIRECT",
            message="file I/O redirection is forbidden",
            token=without_devnull[:64],
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    segments = [seg.strip() for seg in without_devnull.split("|")]
    detected_binaries: list[str] = []
    for seg in segments:
        if not seg:
            viol = GuardViolation(
                rule_id="SHELL_EMPTY_PIPELINE_SEGMENT",
                message="malformed empty pipeline segment",
                token="|",
            )
            return GuardValidationResult(
                allowed=False,
                reason=f"{viol.rule_id}: {viol.message}",
                violations=(viol,),
            )
        try:
            tokens = shlex.split(seg)
        except ValueError as exc:
            viol = GuardViolation(
                rule_id="SHELL_PARSE_ERROR",
                message=f"failed to parse shell command: {exc}",
                token=seg[:64],
            )
            return GuardValidationResult(
                allowed=False,
                reason=f"{viol.rule_id}: {viol.message}",
                violations=(viol,),
            )
        if not tokens:
            continue
        binary = os.path.basename(tokens[0]).lower()
        detected_binaries.append(binary)

        if binary in _LOCAL_FORBIDDEN_SHELL_BINARIES:
            viol = GuardViolation(
                rule_id="SHELL_FORBIDDEN_BINARY",
                message=f"binary '{binary}' is explicitly denied",
                token=binary,
            )
            return GuardValidationResult(
                allowed=False,
                reason=f"{viol.rule_id}: {viol.message}",
                violations=(viol,),
                detected_binaries=tuple(detected_binaries),
            )

        # Defense-in-depth argument checks matching Rust intermind-guard Wave 6
        # (run before allowlist so dangerous flags report explicit violation codes
        # without widening _LOCAL_ALLOWED_SHELL_BINARIES).
        if binary == "find":
            viol = _check_local_find_args(tokens[1:])
            if viol is not None:
                return GuardValidationResult(
                    allowed=False,
                    reason=f"{viol.rule_id}: {viol.message}",
                    violations=(viol,),
                    detected_binaries=tuple(detected_binaries),
                )
        elif binary == "tar":
            viol = _check_local_tar_args(tokens[1:])
            if viol is not None:
                return GuardValidationResult(
                    allowed=False,
                    reason=f"{viol.rule_id}: {viol.message}",
                    violations=(viol,),
                    detected_binaries=tuple(detected_binaries),
                )
        elif binary in _AWK_BINARIES:
            viol = _check_local_awk_args(binary, tokens[1:])
            if viol is not None:
                return GuardValidationResult(
                    allowed=False,
                    reason=f"{viol.rule_id}: {viol.message}",
                    violations=(viol,),
                    detected_binaries=tuple(detected_binaries),
                )
        elif binary == "sed":
            viol = _check_local_sed_args(tokens[1:])
            if viol is not None:
                return GuardValidationResult(
                    allowed=False,
                    reason=f"{viol.rule_id}: {viol.message}",
                    violations=(viol,),
                    detected_binaries=tuple(detected_binaries),
                )

        if binary not in _LOCAL_ALLOWED_SHELL_BINARIES:
            viol = GuardViolation(
                rule_id="SHELL_BINARY_NOT_ALLOWLISTED",
                message=f"binary '{binary}' is not in the read-only allowlist (fail-closed)",
                token=binary,
            )
            return GuardValidationResult(
                allowed=False,
                reason=f"{viol.rule_id}: {viol.message}",
                violations=(viol,),
                detected_binaries=tuple(detected_binaries),
            )

        if any(_SHELL_SENSITIVE_PATH_RE.search(tok) for tok in tokens[1:]):
            viol = GuardViolation(
                rule_id="SHELL_SENSITIVE_PATH_FORBIDDEN",
                message="access to sensitive credential/environment paths is forbidden",
                token=seg[:64],
            )
            return GuardValidationResult(
                allowed=False,
                reason=f"{viol.rule_id}: {viol.message}",
                violations=(viol,),
                detected_binaries=tuple(detected_binaries),
            )

        if binary == "ps":
            for arg in tokens[1:]:
                lower_arg = arg.lower()
                # Block BSD `ps e` / `ps eww` / `ps auxe` and explicit env flags that leak process secrets.
                if (
                    lower_arg in ("--env", "e", "eww", "-eww")
                    or (not lower_arg.startswith("-") and "e" in lower_arg)
                    or (lower_arg.startswith("-") and "eww" in lower_arg)
                ):
                    viol = GuardViolation(
                        rule_id="SHELL_PS_ENV_FORBIDDEN",
                        message="ps environment dumping flags (e/eww) are forbidden",
                        token=arg,
                    )
                    return GuardValidationResult(
                        allowed=False,
                        reason=f"{viol.rule_id}: {viol.message}",
                        violations=(viol,),
                        detected_binaries=tuple(detected_binaries),
                    )

        if binary == "kubectl":
            for arg in tokens[1:]:
                flag_name = arg.split("=", 1)[0].lower()
                if flag_name in _KUBECTL_FORBIDDEN_FLAGS:
                    viol = GuardViolation(
                        rule_id="SHELL_KUBECTL_FLAG_FORBIDDEN",
                        message=f"kubectl flag '{flag_name}' is forbidden",
                        token=flag_name,
                    )
                    return GuardValidationResult(
                        allowed=False,
                        reason=f"{viol.rule_id}: {viol.message}",
                        violations=(viol,),
                        detected_binaries=tuple(detected_binaries),
                    )
            positional = [t.lower() for t in tokens[1:] if not t.startswith("-")]
            subcmd = positional[0] if positional else ""
            if subcmd not in _LOCAL_ALLOWED_KUBECTL_SUBCOMMANDS:
                viol = GuardViolation(
                    rule_id="SHELL_KUBECTL_WRITE_FORBIDDEN",
                    message=f"kubectl subcommand '{subcmd or '<missing>'}' is not read-only",
                    token=subcmd,
                )
                return GuardValidationResult(
                    allowed=False,
                    reason=f"{viol.rule_id}: {viol.message}",
                    violations=(viol,),
                    detected_binaries=tuple(detected_binaries),
                )
            for resource_tok in positional[1:]:
                base_res = resource_tok.split("/", 1)[0].split(".", 1)[0]
                if base_res in _KUBECTL_FORBIDDEN_RESOURCES or "secret" in base_res:
                    viol = GuardViolation(
                        rule_id="SHELL_KUBECTL_SECRET_FORBIDDEN",
                        message=f"kubectl access to sensitive resource '{resource_tok}' is forbidden",
                        token=resource_tok,
                    )
                    return GuardValidationResult(
                        allowed=False,
                        reason=f"{viol.rule_id}: {viol.message}",
                        violations=(viol,),
                        detected_binaries=tuple(detected_binaries),
                    )

    return GuardValidationResult(
        allowed=True,
        reason="",
        violations=(),
        detected_binaries=tuple(detected_binaries),
    )


def _local_validate_sql(
    sql: str,
    *,
    dialect: str = "generic",
    readonly_only: bool = True,
) -> GuardValidationResult:
    """Deterministic fail-closed local SQL validator for zero-key demo mode."""
    del dialect
    sql_bytes = len(sql.encode("utf-8"))
    if sql_bytes > MAX_LOCAL_SQL_BYTES:
        viol = GuardViolation(
            rule_id="SQL_MAX_SIZE_EXCEEDED",
            message=f"SQL statement exceeds {MAX_LOCAL_SQL_BYTES} byte limit",
            token=f"{sql_bytes}B",
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    stripped = sql.strip()
    if not stripped:
        viol = GuardViolation(
            rule_id="SQL_EMPTY",
            message="empty SQL statement is forbidden",
            token="",
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    # Allow at most a single trailing semicolon; block multi-statement injection.
    body = stripped[:-1].strip() if stripped.endswith(";") else stripped
    if ";" in body:
        viol = GuardViolation(
            rule_id="SQL_MULTI_STATEMENT",
            message="multiple SQL statements are forbidden",
            token=";",
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    if _SQL_COMMENT_RE.search(body):
        viol = GuardViolation(
            rule_id="SQL_COMMENT_FORBIDDEN",
            message="inline SQL comments are forbidden by strict policy",
            token="--",
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    paren_depth = 0
    max_depth = 0
    in_single_quote = False
    for ch in body:
        if ch == "'":
            in_single_quote = not in_single_quote
            continue
        if in_single_quote:
            continue
        if ch == "(":
            paren_depth += 1
            if paren_depth > max_depth:
                max_depth = paren_depth
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
    if max_depth > MAX_LOCAL_SQL_PAREN_DEPTH:
        viol = GuardViolation(
            rule_id="SQL_EXCESSIVE_NESTING",
            message=f"SQL parenthesis nesting depth {max_depth} exceeds {MAX_LOCAL_SQL_PAREN_DEPTH} limit",
            token=str(max_depth),
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    if _SQL_RECURSIVE_CTE_RE.search(body):
        viol = GuardViolation(
            rule_id="SQL_RECURSIVE_CTE_FORBIDDEN",
            message="recursive CTEs (WITH RECURSIVE) are forbidden in local restricted mode",
            token="WITH RECURSIVE",
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    func_match = _SQL_FORBIDDEN_FUNCTIONS_RE.search(body)
    if func_match:
        token = func_match.group(1)
        viol = GuardViolation(
            rule_id="SQL_FORBIDDEN_FUNCTION",
            message=f"dangerous side-effect function '{token}' is forbidden",
            token=token,
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    clause_match = _SQL_FORBIDDEN_CLAUSES_RE.search(body)
    if clause_match:
        token = clause_match.group(1)
        viol = GuardViolation(
            rule_id="SQL_FORBIDDEN_CLAUSE",
            message=f"dangerous SQL clause '{token}' is forbidden",
            token=token,
        )
        return GuardValidationResult(
            allowed=False,
            reason=f"{viol.rule_id}: {viol.message}",
            violations=(viol,),
        )

    if readonly_only:
        if not _SQL_READONLY_START_RE.search(body):
            viol = GuardViolation(
                rule_id="SQL_WRITE_FORBIDDEN",
                message="only read-only SELECT/WITH/EXPLAIN/SHOW queries are allowed",
                token=body.split(None, 1)[0],
            )
            return GuardValidationResult(
                allowed=False,
                reason=f"{viol.rule_id}: {viol.message}",
                violations=(viol,),
            )
        write_match = _SQL_WRITE_KEYWORDS_RE.search(body)
        if write_match:
            token = write_match.group(1)
            viol = GuardViolation(
                rule_id="SQL_WRITE_FORBIDDEN",
                message=f"mutating SQL keyword '{token}' is forbidden in readonly mode",
                token=token,
            )
            return GuardValidationResult(
                allowed=False,
                reason=f"{viol.rule_id}: {viol.message}",
                violations=(viol,),
            )

    normalized = " ".join(body.split())
    limit_enforced = False
    if normalized.upper().startswith(("SELECT ", "WITH ")):
        if _SQL_HAS_LIMIT_RE.search(normalized):
            limit_enforced = True
        else:
            normalized = f"{normalized} LIMIT 500"
            limit_enforced = True

    return GuardValidationResult(
        allowed=True,
        reason="",
        violations=(),
        normalized_sql=normalized,
        limit_enforced=limit_enforced,
    )


def _local_redact_secrets(text: str) -> GuardRedactResult:
    """Deterministic local secret redactor matching ``<SECRET:<16-hex>>`` placeholders."""
    entries: list[RedactionEntryDTO] = []
    redacted = text

    for category, pattern in _REDACT_PATTERNS:
        if category == "pem_private_key":
            def _sub_pem(m: re.Match[str], cat: str = category) -> str:
                ph = _secret_placeholder(m.group(0))
                entries.append(RedactionEntryDTO(placeholder=ph, category=cat))
                return ph

            redacted = pattern.sub(_sub_pem, redacted)
        elif category == "json_secret_field":
            def _sub_json(m: re.Match[str], cat: str = category) -> str:
                val = m.group("v")
                if val.startswith("<SECRET:") and val.endswith(">"):
                    return m.group(0)
                ph = _secret_placeholder(val)
                entries.append(RedactionEntryDTO(placeholder=ph, category=cat))
                return f"{m.group(1)}{ph}{m.group(4)}"

            redacted = pattern.sub(_sub_json, redacted)
        elif category == "kv_secret_field":
            def _sub_kv(m: re.Match[str], cat: str = category) -> str:
                val = m.group("v")
                if val.startswith("<SECRET:") and val.endswith(">"):
                    return m.group(0)
                ph = _secret_placeholder(val)
                entries.append(RedactionEntryDTO(placeholder=ph, category=cat))
                return f"{m.group('k')}={ph}"

            redacted = pattern.sub(_sub_kv, redacted)
        elif category == "bearer_token":
            def _sub_bearer(m: re.Match[str], cat: str = category) -> str:
                val = m.group("v")
                if val.startswith("<SECRET:") and val.endswith(">"):
                    return m.group(0)
                ph = _secret_placeholder(val)
                entries.append(RedactionEntryDTO(placeholder=ph, category=cat))
                return f"{m.group(1)}{ph}"

            redacted = pattern.sub(_sub_bearer, redacted)
        elif category == "connection_uri_secret":
            def _sub_uri(m: re.Match[str], cat: str = category) -> str:
                val = m.group("v")
                if val.startswith("<SECRET:") and val.endswith(">"):
                    return m.group(0)
                ph = _secret_placeholder(val)
                entries.append(RedactionEntryDTO(placeholder=ph, category=cat))
                return f"{m.group(1)}{ph}{m.group(3)}"

            redacted = pattern.sub(_sub_uri, redacted)
        else:
            def _sub_val(m: re.Match[str], cat: str = category) -> str:
                val = m.group("v")
                if val.startswith("<SECRET:") and val.endswith(">"):
                    return m.group(0)
                ph = _secret_placeholder(val)
                entries.append(RedactionEntryDTO(placeholder=ph, category=cat))
                return ph

            redacted = pattern.sub(_sub_val, redacted)

    return GuardRedactResult(
        redacted_text=redacted,
        contains_secrets=bool(entries),
        entries=tuple(entries),
        failed_closed=False,
    )


def _local_verify_biscuit(
    token_b64: str,
    *,
    resource_urn: str,
    operation: str,
    workspace_id: str,
) -> GuardBiscuitVerifyResult:
    """Strict fail-closed Biscuit verifier for local_restricted mode (H2-20).

    NEVER accepts unsigned base64url JSON claims. Offline Biscuit cryptographic
    verification always requires the out-of-process Rust ``intermind-guard`` daemon.
    """
    del token_b64, resource_urn, operation, workspace_id
    return GuardBiscuitVerifyResult(
        valid=False,
        reason="offline Biscuit cryptographic verification requires Rust guard-server",
        error_code=_GUARD_RUST_REQUIRED_CODE,
        attenuation_depth=0,
    )


class GuardEnforcementRouter:
    """Routes guard checks to Rust ``intermind-guard`` (fail-closed) or local offline policy.

    Inspects ``INTERMIND_GUARD_HTTP_ADDR`` (or an injected ``RustGuardBridgeClient``).
    Maintains atomic in-process counters exposed via ``status_snapshot()``.
    """

    def __init__(
        self,
        *,
        client: RustGuardBridgeClient | None = None,
        addr: str | None = None,
        workspace_id: str = "",
        timeout_sec: float = DEFAULT_GUARD_TIMEOUT_SEC,
        transport: httpx.AsyncBaseTransport | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._requests_total = 0
        self._blocked_total = 0
        self._errors_total = 0
        self._workspace_id = workspace_id.strip()
        self._init_error: str | None = None

        if client is not None:
            self._client: RustGuardBridgeClient | None = client
            self._owns_client = False
            self._mode: GuardRouterMode = "rust_guard"
            self._endpoint: str | None = (
                f"unix://{client.uds_path}" if client.uds_path else client.base_url
            )
        else:
            if addr is not None:
                raw_addr = addr.strip()
            elif env is not None:
                raw_addr = str(env.get(GUARD_HTTP_ADDR_ENV, "")).strip()
            else:
                raw_addr = os.getenv(GUARD_HTTP_ADDR_ENV, "").strip()

            raw_api_token = (
                str(env.get(GUARD_API_TOKEN_ENV, "")).strip()
                if env is not None
                else os.getenv(GUARD_API_TOKEN_ENV, "").strip()
            )

            if raw_addr:
                self._mode = "rust_guard"
                self._endpoint = raw_addr
                self._owns_client = True
                try:
                    self._client = RustGuardBridgeClient(
                        raw_addr,
                        workspace_id=self._workspace_id,
                        timeout_sec=timeout_sec,
                        api_token=raw_api_token,
                        transport=transport,
                    )
                    self._endpoint = (
                        f"unix://{self._client.uds_path}"
                        if self._client.uds_path
                        else self._client.base_url
                    )
                except ValueError as exc:
                    # Remote guard was explicitly configured with an invalid address:
                    # stay in rust_guard mode and fail closed on every call.
                    self._client = None
                    self._owns_client = False
                    self._init_error = f"invalid {GUARD_HTTP_ADDR_ENV}: {exc}"
            else:
                self._mode = "local_restricted"
                self._endpoint = None
                self._client = None
                self._owns_client = False

    @property
    def mode(self) -> GuardRouterMode:
        return self._mode

    @property
    def endpoint(self) -> str | None:
        return self._endpoint

    async def __aenter__(self) -> GuardEnforcementRouter:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()

    def _record(self, *, blocked: bool, error: bool) -> None:
        with self._lock:
            self._requests_total += 1
            if blocked:
                self._blocked_total += 1
            if error:
                self._errors_total += 1

    def status_snapshot(self) -> dict[str, Any]:
        """Return an atomic snapshot of router mode, endpoint, and enforcement counters."""
        with self._lock:
            requests_total = self._requests_total
            blocked_total = self._blocked_total
            errors_total = self._errors_total
        rust_connected = (
            self._mode == "rust_guard"
            and self._client is not None
            and self._init_error is None
        )
        return {
            "mode": self._mode,
            "endpoint": self._endpoint,
            "fail_closed": True,
            "rust_bridge_connected": rust_connected,
            "cryptographic_biscuit_enabled": rust_connected,
            "requests_total": requests_total,
            "blocked_total": blocked_total,
            "errors_total": errors_total,
            "configured": self._mode == "rust_guard",
            "healthy": rust_connected,
            "init_error": self._init_error,
        }

    async def healthz(self) -> bool:
        """Check whether the active Rust guard backend is reachable and healthy."""
        if self._mode != "rust_guard":
            return False
        if self._client is None:
            return False
        try:
            return await self._client.healthz()
        except Exception:
            return False

    async def validate_shell(
        self,
        command: str,
        *,
        workspace_id: str | None = None,
    ) -> GuardValidationResult:
        """Validate a shell command via Rust Guard (strict fail-closed) or local policy."""
        if self._mode == "rust_guard":
            if self._client is None:
                msg = self._init_error or "rust guard client unavailable (fail-closed)"
                self._record(blocked=True, error=True)
                return GuardValidationResult(allowed=False, reason=msg, error=msg)
            try:
                res = await self._client.check_shell(command, workspace_id=workspace_id)
            except Exception as exc:
                msg = f"intermind-guard shell bridge error (fail-closed): {exc}"
                self._record(blocked=True, error=True)
                return GuardValidationResult(allowed=False, reason=msg, error=msg)
            has_error = res.error is not None
            self._record(blocked=(not res.allowed) or has_error, error=has_error)
            if has_error and res.allowed:
                # Defensive guard: never allow on error.
                return GuardValidationResult(
                    allowed=False,
                    reason=res.error or "intermind-guard error (fail-closed)",
                    error=res.error,
                )
            return res

        res = _local_validate_shell(command)
        self._record(blocked=not res.allowed, error=False)
        return res

    async def validate_sql(
        self,
        sql: str,
        *,
        dialect: str = "generic",
        readonly_only: bool = True,
        workspace_id: str | None = None,
    ) -> GuardValidationResult:
        """Validate a SQL query via Rust Guard (strict fail-closed) or local policy."""
        if self._mode == "rust_guard":
            if self._client is None:
                msg = self._init_error or "rust guard client unavailable (fail-closed)"
                self._record(blocked=True, error=True)
                return GuardValidationResult(allowed=False, reason=msg, error=msg)
            try:
                res = await self._client.check_sql(
                    sql,
                    dialect=dialect,
                    readonly_only=readonly_only,
                    workspace_id=workspace_id,
                )
            except Exception as exc:
                msg = f"intermind-guard sql bridge error (fail-closed): {exc}"
                self._record(blocked=True, error=True)
                return GuardValidationResult(allowed=False, reason=msg, error=msg)
            has_error = res.error is not None
            self._record(blocked=(not res.allowed) or has_error, error=has_error)
            if has_error and res.allowed:
                return GuardValidationResult(
                    allowed=False,
                    reason=res.error or "intermind-guard error (fail-closed)",
                    error=res.error,
                )
            return res

        res = _local_validate_sql(sql, dialect=dialect, readonly_only=readonly_only)
        self._record(blocked=not res.allowed, error=False)
        return res

    async def redact_secrets(
        self,
        text: str,
        *,
        workspace_id: str | None = None,
    ) -> GuardRedactResult:
        """Redact secrets via Rust Guard (strict fail-closed) or local policy."""
        if self._mode == "rust_guard":
            if self._client is None:
                msg = self._init_error or "rust guard client unavailable (fail-closed)"
                self._record(blocked=True, error=True)
                return GuardRedactResult(
                    redacted_text="",
                    contains_secrets=True,
                    failed_closed=True,
                    error=msg,
                )
            try:
                res = await self._client.redact(text, workspace_id=workspace_id)
            except Exception as exc:
                msg = f"intermind-guard redact bridge error (fail-closed): {exc}"
                self._record(blocked=True, error=True)
                return GuardRedactResult(
                    redacted_text="",
                    contains_secrets=True,
                    failed_closed=True,
                    error=msg,
                )
            has_error = res.failed_closed or (res.error is not None)
            self._record(blocked=has_error, error=has_error)
            if has_error and res.redacted_text:
                # Defensive guard: never leak unredacted text on error.
                return GuardRedactResult(
                    redacted_text="",
                    contains_secrets=True,
                    failed_closed=True,
                    error=res.error or "intermind-guard redact failed closed",
                )
            return res

        res = _local_redact_secrets(text)
        self._record(blocked=res.failed_closed, error=False)
        return res

    async def verify_biscuit(
        self,
        token_b64: str,
        *,
        resource_urn: str,
        operation: str,
        workspace_id: str | None = None,
    ) -> GuardBiscuitVerifyResult:
        """Verify an attenuated Biscuit token via Rust Guard (strict fail-closed) or local policy."""
        if self._mode == "rust_guard":
            if self._client is None:
                msg = self._init_error or "rust guard client unavailable (fail-closed)"
                self._record(blocked=True, error=True)
                return GuardBiscuitVerifyResult(
                    valid=False,
                    reason=msg,
                    error_code=_BISCUIT_INVALID_CODE,
                    attenuation_depth=0,
                    error=msg,
                )
            try:
                res = await self._client.verify_biscuit(
                    token_b64,
                    resource_urn=resource_urn,
                    operation=operation,
                    workspace_id=workspace_id,
                )
            except Exception as exc:
                msg = f"intermind-guard biscuit bridge error (fail-closed): {exc}"
                self._record(blocked=True, error=True)
                return GuardBiscuitVerifyResult(
                    valid=False,
                    reason=msg,
                    error_code=_BISCUIT_INVALID_CODE,
                    attenuation_depth=0,
                    error=msg,
                )
            has_error = res.error is not None
            self._record(blocked=(not res.valid) or has_error, error=has_error)
            if has_error and res.valid:
                return GuardBiscuitVerifyResult(
                    valid=False,
                    reason=res.error or "intermind-guard biscuit error (fail-closed)",
                    error_code=_BISCUIT_INVALID_CODE,
                    attenuation_depth=0,
                    error=res.error,
                )
            return res

        ws = workspace_id.strip() if workspace_id is not None else self._workspace_id
        res = _local_verify_biscuit(
            token_b64,
            resource_urn=resource_urn,
            operation=operation,
            workspace_id=ws,
        )
        self._record(blocked=not res.valid, error=False)
        return res
