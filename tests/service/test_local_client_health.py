from unittest.mock import patch

import pytest

from core.service.local_client import LocalAuthorizationClient, LocalServiceStatus


def test_health_decodes_read_only_status() -> None:
    response = type(
        "Response",
        (),
        {
            "__enter__": lambda self: self,
            "__exit__": lambda self, exc_type, exc, tb: None,
            "read": lambda self: b'{"service":"axyron-core","status":"ok","api":"v1"}',
        },
    )()

    with patch("core.service.local_client.urlopen", return_value=response):
        result = LocalAuthorizationClient().health()

    assert result == LocalServiceStatus("axyron-core", "ok", "v1")


def test_health_rejects_invalid_payload() -> None:
    response = type(
        "Response",
        (),
        {
            "__enter__": lambda self: self,
            "__exit__": lambda self, exc_type, exc, tb: None,
            "read": lambda self: b'{"service":"axyron-core","status":7,"api":"v1"}',
        },
    )()

    with patch("core.service.local_client.urlopen", return_value=response):
        with pytest.raises(RuntimeError, match="invalid fields"):
            LocalAuthorizationClient().health()
