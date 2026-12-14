"""Cryptographic primitives: tokens, passwords, redaction, and rate limiting."""
from __future__ import annotations

import unittest

from core.server.security import (
    SlidingWindowLimiter,
    TokenError,
    TokenSigner,
    b64url_decode,
    b64url_encode,
    constant_time_equal,
    hash_password,
    new_csrf_token,
    new_refresh_token,
    redact_mapping,
    redact_text,
    security_headers,
    token_digest,
    verify_password,
)

SECRET = b"s" * 48


class TokenSignerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.signer = TokenSigner(SECRET)

    def _issue(self, now: int = 1_000_000, ttl: int = 900) -> str:
        token, _ = self.signer.issue_access(
            user_id="user-1", tenant_id="tenant-1", session_id="session-1",
            role="owner", ttl_seconds=ttl, now=now,
        )
        return token

    def test_round_trip(self) -> None:
        token = self._issue()
        claims = self.signer.verify_access(token, now=1_000_100)
        self.assertEqual(claims.user_id, "user-1")
        self.assertEqual(claims.tenant_id, "tenant-1")
        self.assertEqual(claims.role, "owner")
        self.assertTrue(claims.token_id)

    def test_signature_from_another_secret_is_rejected(self) -> None:
        token = self._issue()
        other = TokenSigner(b"x" * 48)
        with self.assertRaises(TokenError):
            other.verify_access(token, now=1_000_100)

    def test_tampered_payload_is_rejected(self) -> None:
        token = self._issue()
        prefix, payload, signature = token.split(".")
        payload = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB")
        with self.assertRaises(TokenError):
            self.signer.verify_access(f"{prefix}.{payload}.{signature}", now=1_000_100)

    def test_expired_token_is_rejected(self) -> None:
        token = self._issue(ttl=60)
        with self.assertRaises(TokenError):
            self.signer.verify_access(token, now=1_000_060)

    def test_wrong_prefix_is_rejected(self) -> None:
        token = "ac2." + self._issue()[4:]
        with self.assertRaises(TokenError):
            self.signer.verify_access(token, now=1_000_100)

    def test_ttl_policy_is_enforced_on_issue(self) -> None:
        with self.assertRaises(ValueError):
            self.signer.issue_access(
                user_id="u", tenant_id="t", session_id="s", role="owner",
                ttl_seconds=7200, now=1_000_000,
            )

    def test_short_secret_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            TokenSigner(b"short")

    def test_b64url_rejects_non_canonical_input(self) -> None:
        self.assertEqual(b64url_decode(b64url_encode(b"hello")), b"hello")
        with self.assertRaises(TokenError):
            b64url_decode("a+b/")
        with self.assertRaises(TokenError):
            b64url_decode("")


class PasswordTests(unittest.TestCase):
    def test_hash_and_verify(self) -> None:
        encoded = hash_password("correct horse battery staple")
        self.assertTrue(encoded.startswith("scrypt$"))
        self.assertTrue(verify_password("correct horse battery staple", encoded))
        self.assertFalse(verify_password("wrong password value", encoded))

    def test_short_password_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            hash_password("too-short")

    def test_malformed_hash_is_rejected(self) -> None:
        self.assertFalse(verify_password("whatever-password", "scrypt$bad"))
        self.assertFalse(verify_password("whatever-password", "bcrypt$1$2$3$4$5"))


class RedactionTests(unittest.TestCase):
    def test_authorization_header_is_redacted(self) -> None:
        self.assertIn("[REDACTED]", redact_text("Authorization: Bearer abcdefghijklmnop"))
        self.assertNotIn("abcdefghijklmnop", redact_text("Authorization: Bearer abcdefghijklmnop"))

    def test_key_value_secret_is_redacted(self) -> None:
        result = redact_text("password=hunter2hunter2")
        self.assertNotIn("hunter2hunter2", result)

    def test_mapping_redaction_is_recursive(self) -> None:
        redacted = redact_mapping({
            "email": "owner@example.com",
            "password": "secret-value",
            "nested": {"refresh_token": "rf1.value", "safe": 1},
            "items": [{"api_key": "abc123"}],
        })
        self.assertEqual(redacted["email"], "owner@example.com")
        self.assertEqual(redacted["password"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["refresh_token"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["safe"], 1)
        self.assertEqual(redacted["items"][0]["api_key"], "[REDACTED]")


class RateLimiterTests(unittest.TestCase):
    def test_limiter_enforces_window(self) -> None:
        limiter = SlidingWindowLimiter(default_limit=3, window_seconds=60)
        self.assertTrue(limiter.allow("k", now=100))
        self.assertTrue(limiter.allow("k", now=101))
        self.assertTrue(limiter.allow("k", now=102))
        self.assertFalse(limiter.allow("k", now=103))
        self.assertTrue(limiter.allow("other", now=103))
        self.assertTrue(limiter.allow("k", now=200))

    def test_per_call_limit_override(self) -> None:
        limiter = SlidingWindowLimiter(default_limit=10)
        self.assertTrue(limiter.allow("auth", limit=1, now=1))
        self.assertFalse(limiter.allow("auth", limit=1, now=2))

    def test_invalid_configuration_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            SlidingWindowLimiter(default_limit=0)


class MiscSecurityTests(unittest.TestCase):
    def test_token_generators_are_prefixed_and_random(self) -> None:
        refresh = new_refresh_token()
        self.assertTrue(refresh.startswith("rf1."))
        self.assertNotEqual(refresh, new_refresh_token())
        self.assertNotEqual(new_csrf_token(), new_csrf_token())

    def test_token_digest_is_stable_and_not_the_token(self) -> None:
        self.assertEqual(token_digest("abc"), token_digest("abc"))
        self.assertNotIn("abc", token_digest("abc"))

    def test_constant_time_equal(self) -> None:
        self.assertTrue(constant_time_equal("value", "value"))
        self.assertFalse(constant_time_equal("value", "other"))
        self.assertFalse(constant_time_equal("value", None))  # type: ignore[arg-type]

    def test_security_headers(self) -> None:
        headers = security_headers(production=True)
        self.assertIn("Strict-Transport-Security", headers)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertNotIn("Strict-Transport-Security", security_headers(production=False))


if __name__ == "__main__":
    unittest.main()
