from __future__ import annotations

import unittest

from core.licensing.oauth import CoreOAuthError, parse_service_token_response


def valid_response():
    return {
        "ok": True,
        "token": "a" * 64,
        "tokenType": "Bearer",
        "expiresIn": 900,
        "refreshToken": "r" * 64,
        "refreshExpiresIn": 2_592_000,
        "tokenScope": "core_service",
    }


class ServiceOAuthResponseTests(unittest.TestCase):
    def test_valid_service_token_response_is_parsed(self):
        result = parse_service_token_response(valid_response())

        self.assertEqual(result.access_token, "a" * 64)
        self.assertEqual(result.expires_in, 900)
        self.assertEqual(result.refresh_token, "r" * 64)
        self.assertEqual(result.refresh_expires_in, 2_592_000)
        self.assertNotIn("a" * 64, repr(result))
        self.assertNotIn("r" * 64, repr(result))

    def test_non_object_or_unsuccessful_response_is_rejected(self):
        for response in (None, [], {}, {"ok": False}):
            with self.subTest(response_type=type(response).__name__):
                with self.assertRaises(CoreOAuthError):
                    parse_service_token_response(response)

    def test_boolean_or_out_of_range_access_lifetime_is_rejected(self):
        for value in (True, False, 0, -1, 901, "900", None):
            with self.subTest(value=value):
                response = valid_response()
                response["expiresIn"] = value
                with self.assertRaises(CoreOAuthError):
                    parse_service_token_response(response)

    def test_boolean_or_out_of_range_refresh_lifetime_is_rejected(self):
        for value in (True, False, 59, 2_592_001, "2592000", None):
            with self.subTest(value=value):
                response = valid_response()
                response["refreshExpiresIn"] = value
                with self.assertRaises(CoreOAuthError):
                    parse_service_token_response(response)

    def test_invalid_scope_and_token_characters_are_rejected(self):
        cases = []
        response = valid_response()
        response["tokenScope"] = "user"
        cases.append(response)
        response = valid_response()
        response["refreshToken"] = "r" * 63 + "\n"
        cases.append(response)
        response = valid_response()
        response["token"] = "a" * 63 + "\r"
        cases.append(response)
        for response in cases:
            with self.subTest(scope=response.get("tokenScope")):
                with self.assertRaises(CoreOAuthError):
                    parse_service_token_response(response)


if __name__ == "__main__":
    unittest.main()
