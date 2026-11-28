from __future__ import annotations

import json
from unittest.mock import patch

from core.cli import main
from core.service.local_client import LocalAuthorizationResult


def test_cli_authorize_uses_environment_token_and_returns_success(monkeypatch, capsys):
    monkeypatch.setenv("AXYRON_LOCAL_TOKEN", "secret-token")

    with patch(
        "core.cli.LocalAuthorizationClient.authorize",
        return_value=LocalAuthorizationResult(True, "authorized"),
    ) as authorize:
        monkeypatch.setattr(
            "sys.argv",
            [
                "axyron-core",
                "authorize",
                "--task-type",
                "scan",
                "--target",
                "asset-1",
                "--requested-by",
                "principal-1",
                "--agent-id",
                "agent-1",
                "--agent-name",
                "scanner",
                "--supported-task-types",
                "scan,report",
            ],
        )
        assert main() == 0

    authorize.assert_called_once()
    assert authorize.call_args.kwargs["bearer_token"] == "secret-token"
    output = json.loads(capsys.readouterr().out)
    assert output == {"allowed": True, "reason": "authorized"}


def test_cli_authorize_denial_is_nonzero_and_does_not_print_token(monkeypatch, capsys):
    monkeypatch.setenv("AXYRON_LOCAL_TOKEN", "secret-token")

    with patch(
        "core.cli.LocalAuthorizationClient.authorize",
        return_value=LocalAuthorizationResult(False, "capability-denied"),
    ):
        monkeypatch.setattr(
            "sys.argv",
            [
                "axyron-core",
                "authorize",
                "--task-type",
                "scan",
                "--target",
                "asset-1",
                "--requested-by",
                "principal-1",
                "--agent-id",
                "agent-1",
                "--agent-name",
                "scanner",
                "--supported-task-types",
                "scan",
            ],
        )
        assert main() == 3

    output = capsys.readouterr().out
    assert "capability-denied" in output
    assert "secret-token" not in output


def test_cli_authorize_requires_bearer_token(monkeypatch, capsys):
    monkeypatch.delenv("AXYRON_LOCAL_TOKEN", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        [
            "axyron-core",
            "authorize",
            "--task-type",
            "scan",
            "--target",
            "asset-1",
            "--requested-by",
            "principal-1",
            "--agent-id",
            "agent-1",
            "--agent-name",
            "scanner",
            "--supported-task-types",
            "scan",
        ],
    )

    assert main() == 2
    assert "requires --token or AXYRON_LOCAL_TOKEN" in capsys.readouterr().out


def test_cli_serve_requires_trusted_key_path_when_license_is_required(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["axyron-core", "serve", "--require-license"],
    )
    assert main() == 2
    output = capsys.readouterr().out
    assert "license enforcement requires --license-public-keys" in output
