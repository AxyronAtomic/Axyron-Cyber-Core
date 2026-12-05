from __future__ import annotations

import unittest
from unittest.mock import patch

from core.gui.app import AxyronCoreApp


class _Widget:
    def __init__(self):
        self.values = []

    def configure(self, **kwargs):
        self.values.append(kwargs)


class _Connection:
    class _TokenProvider:
        active = True

    token_provider = _TokenProvider()

    def __init__(self, *, fail=False):
        self.fail = fail
        self.logout_called = False

    async def logout(self):
        self.logout_called = True
        if self.fail:
            raise RuntimeError("temporary Platform outage")


class _ImmediateThread:
    def __init__(self, *, target, name=None, daemon=None):
        self.target = target

    def start(self):
        self.target()


class GuiRemoteLogoutTests(unittest.TestCase):
    def _app(self, connection):
        app = AxyronCoreApp.__new__(AxyronCoreApp)
        app._platform_connection = connection
        app.platform_connect_button = _Widget()
        app.platform_disconnect_button = _Widget()
        app.platform_status = _Widget()
        app.platform_detail = _Widget()
        app._ui_after = lambda _delay, callback: callback()
        return app

    def test_logout_button_path_calls_remote_revoke_before_success_callback(self):
        connection = _Connection()
        app = self._app(connection)
        completed = []
        app._platform_logout_succeeded = lambda current: completed.append(current)

        with patch("core.gui.app.threading.Thread", _ImmediateThread):
            app._logout_platform()

        self.assertTrue(connection.logout_called)
        self.assertEqual(completed, [connection])
        self.assertIn({"state": "disabled"}, app.platform_disconnect_button.values)

    def test_transient_remote_failure_keeps_session_and_reports_retry_path(self):
        connection = _Connection(fail=True)
        app = self._app(connection)
        failures = []
        app._platform_logout_failed = (
            lambda current, message, *, session_active:
                failures.append((current, message, session_active))
        )

        with patch("core.gui.app.threading.Thread", _ImmediateThread):
            app._logout_platform()

        self.assertTrue(connection.logout_called)
        self.assertEqual(len(failures), 1)
        self.assertIs(failures[0][0], connection)
        self.assertIn("temporary Platform outage", failures[0][1])
        self.assertTrue(failures[0][2])


if __name__ == "__main__":
    unittest.main()
