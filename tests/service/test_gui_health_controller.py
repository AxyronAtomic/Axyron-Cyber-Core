from unittest.mock import Mock

from core.gui.controller import AuthorizationViewModel
from core.service.local_client import LocalServiceStatus


def test_gui_controller_exposes_read_only_health() -> None:
    client = Mock()
    client.health.return_value = LocalServiceStatus("axyron-core", "ok", "v1")
    view_model = AuthorizationViewModel(client=client, bearer_token_provider=lambda: "unused")

    assert view_model.health() == LocalServiceStatus("axyron-core", "ok", "v1")
    client.health.assert_called_once_with()
