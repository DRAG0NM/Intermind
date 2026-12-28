"""Stdlib-only unit tests for scripts/validate_env.py."""

from __future__ import annotations

import hashlib
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import validate_env  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parent.parent


def make_valid_secrets() -> dict[str, str]:
    """Generate 15 deterministic, distinct, high-entropy test secrets."""
    return {
        key: hashlib.sha256(f"intermind-unit-test:{key}".encode("utf-8")).hexdigest()
        for key in validate_env.REQUIRED_SECRET_KEYS
    }


class ValidateEnvSecretsTests(unittest.TestCase):
    def test_valid_distinct_high_entropy_secrets_pass(self) -> None:
        env = make_valid_secrets()
        self.assertEqual(len(env), 15)
        self.assertEqual(len(set(env.values())), 15)
        self.assertEqual(validate_env.validate_secrets(env), [])

    def test_missing_or_empty_secret_fails(self) -> None:
        env = make_valid_secrets()
        del env["INTERMIND_DB_PASSWORD"]
        env["INTERMIND_NATS_TOKEN"] = "   "

        errors = validate_env.validate_secrets(env)
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("INTERMIND_DB_PASSWORD: missing or empty" in e for e in errors))
        self.assertTrue(any("INTERMIND_NATS_TOKEN: missing or empty" in e for e in errors))

    def test_short_secret_fails(self) -> None:
        env = make_valid_secrets()
        short_val = "a1b2c3d4e5f6g7h8i9j0"  # 20 chars < 32
        env["INTERMIND_AUTH_SECRET"] = short_val

        errors = validate_env.validate_secrets(env)
        self.assertEqual(len(errors), 1)
        self.assertIn("INTERMIND_AUTH_SECRET", errors[0])
        self.assertIn("length 20 < minimum 32", errors[0])
        self.assertNotIn(short_val, errors[0])

    def test_low_entropy_secret_fails(self) -> None:
        env = make_valid_secrets()
        low_entropy = "abc1234" * 6  # 42 chars, 7 distinct < 8
        env["INTERMIND_GUARD_HMAC_KEY"] = low_entropy

        errors = validate_env.validate_secrets(env)
        self.assertEqual(len(errors), 1)
        self.assertIn("INTERMIND_GUARD_HMAC_KEY", errors[0])
        self.assertIn("low entropy", errors[0])
        self.assertNotIn(low_entropy, errors[0])

    def test_guard_hmac_hex_decoded_length_enforced(self) -> None:
        # 32-char hex string decodes to only 16 bytes (rejected by guard-server at boot).
        env = make_valid_secrets()
        short_hex = "0123456789abcdef0123456789abcdef"  # 32 hex chars == 16 bytes
        env["INTERMIND_GUARD_HMAC_KEY"] = short_hex

        errors = validate_env.validate_secrets(env)
        self.assertEqual(len(errors), 1)
        self.assertIn("INTERMIND_GUARD_HMAC_KEY", errors[0])
        self.assertIn("hex-decoded length 16 bytes < minimum 32 bytes", errors[0])
        self.assertNotIn(short_hex, errors[0])

        # 62-char hex string decodes to 31 bytes (< 32).
        env["INTERMIND_GUARD_HMAC_KEY"] = "0123456789abcdef" * 3 + "fedcba98765432"
        errors = validate_env.validate_secrets(env)
        self.assertEqual(len(errors), 1)
        self.assertIn("hex-decoded length 31 bytes < minimum 32 bytes", errors[0])

        # 64-char hex string decodes to 32 bytes (passes).
        env["INTERMIND_GUARD_HMAC_KEY"] = hashlib.sha256(b"guard-hmac-64-hex").hexdigest()
        self.assertEqual(validate_env.validate_secrets(env), [])

        # 32-byte non-hex high-entropy string is used as raw bytes (passes).
        env["INTERMIND_GUARD_HMAC_KEY"] = "gH!kL9#mN2$pQ5%rT8&vX1*zB4@dF7^j"
        self.assertEqual(validate_env.validate_secrets(env), [])

        # Odd-length hex string falls back to raw UTF-8 bytes in Rust hex::decode (passes).
        env["INTERMIND_GUARD_HMAC_KEY"] = "0123456789abcdef0123456789abcdef1"
        self.assertEqual(validate_env.validate_secrets(env), [])

    def test_placeholder_substring_fails(self) -> None:
        env = make_valid_secrets()
        placeholder_val = "0123456789abcdef_ChangeMe_fedcba9876543210"
        env["INTERMIND_EVENT_SIGNING_SECRET"] = placeholder_val

        errors = validate_env.validate_secrets(env)
        self.assertEqual(len(errors), 1)
        self.assertIn("INTERMIND_EVENT_SIGNING_SECRET", errors[0])
        self.assertIn("changeme", errors[0])
        self.assertNotIn(placeholder_val, errors[0])

    def test_embedded_whitespace_and_control_chars_fail(self) -> None:
        cases = {
            "space": "a1b2c3d4e5f60718 9a0b1c2d3e4f5061",
            "tab": "a1b2c3d4e5f60718\t9a0b1c2d3e4f5061",
            "newline": "a1b2c3d4e5f60718\n9a0b1c2d3e4f5061",
            "nul": "a1b2c3d4e5f60718\x009a0b1c2d3e4f5061",
            "esc": "a1b2c3d4e5f60718\x1b9a0b1c2d3e4f5061",
            "del": "a1b2c3d4e5f60718\x7f9a0b1c2d3e4f5061",
        }
        for label, bad_val in cases.items():
            with self.subTest(char=label):
                env = make_valid_secrets()
                env["INTERMIND_CONSOLE_CHAIN_KEY"] = bad_val
                errors = validate_env.validate_secrets(env)
                self.assertEqual(len(errors), 1)
                self.assertIn("INTERMIND_CONSOLE_CHAIN_KEY", errors[0])
                self.assertIn("contains forbidden whitespace or control characters", errors[0])
                self.assertNotIn(bad_val, errors[0])

    def test_secret_reuse_across_roles_fails_without_leaking_value(self) -> None:
        reuse_pairs = (
            ("INTERMIND_DB_PASSWORD", "INTERMIND_CP_DB_PASSWORD"),
            ("INTERMIND_AUTH_SECRET", "INTERMIND_APPROVAL_HMAC_SECRET"),
        )
        for first_key, second_key in reuse_pairs:
            with self.subTest(first_key=first_key, second_key=second_key):
                env = make_valid_secrets()
                shared_secret = env[first_key]
                env[second_key] = shared_secret

                errors = validate_env.validate_secrets(env)
                self.assertEqual(len(errors), 1)
                self.assertIn(second_key, errors[0])
                self.assertIn(f"reuses secret value from {first_key}", errors[0])
                self.assertIn("must be distinct", errors[0])
                self.assertNotIn(shared_secret, errors[0])

    def test_main_from_env_rejects_reuse_without_leaking(self) -> None:
        env = make_valid_secrets()
        shared_secret = env["INTERMIND_AUTH_SECRET"]
        env["INTERMIND_APPROVAL_HMAC_SECRET"] = shared_secret
        stderr_buf = io.StringIO()
        with mock.patch.dict(validate_env.os.environ, env, clear=True), redirect_stderr(stderr_buf):
            code = validate_env.main(["--from-env"])
        self.assertEqual(code, 1)
        output = stderr_buf.getvalue()
        self.assertIn("INTERMIND_APPROVAL_HMAC_SECRET", output)
        self.assertIn("reuses secret value from INTERMIND_AUTH_SECRET", output)
        self.assertNotIn(shared_secret, output)


class ParseEnvFileTests(unittest.TestCase):
    def test_parses_comments_export_and_quoted_values(self) -> None:
        content = "\n".join(
            [
                "# Leading comment",
                "",
                "   # Indented comment",
                "PLAIN_KEY=alpha_value",
                "export EXPORTED_KEY=beta_value",
                'DOUBLE_QUOTED="gamma_value"',
                "SINGLE_QUOTED='delta_value'",
                "export QUOTED_EXPORT = 'epsilon=123'",
                "EMPTY_KEY=",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text(content, encoding="utf-8")
            parsed = validate_env.parse_env_file(env_path)

        self.assertEqual(
            parsed,
            {
                "PLAIN_KEY": "alpha_value",
                "EXPORTED_KEY": "beta_value",
                "DOUBLE_QUOTED": "gamma_value",
                "SINGLE_QUOTED": "delta_value",
                "QUOTED_EXPORT": "epsilon=123",
                "EMPTY_KEY": "",
            },
        )

    def test_rejects_malformed_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text("VALID=ok\nMALFORMED_LINE_NO_EQUALS\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                validate_env.parse_env_file(env_path)
        self.assertIn("expected KEY=VALUE syntax", str(ctx.exception))
        self.assertIn(":2:", str(ctx.exception))

    def test_env_example_is_rejected(self) -> None:
        env_example = REPO_ROOT / "deploy" / "compose" / ".env.example"
        self.assertTrue(env_example.is_file(), f"missing {env_example}")
        parsed = validate_env.parse_env_file(env_example)
        errors = validate_env.validate_secrets(parsed)
        self.assertEqual(len(errors), len(validate_env.REQUIRED_SECRET_KEYS))


if __name__ == "__main__":
    unittest.main()
