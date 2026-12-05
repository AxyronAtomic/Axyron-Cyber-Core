"""Native browser authorization for AXYRON-CORE.

Uses OAuth 2.0 authorization-code + PKCE with a loopback callback.
No bearer token is placed in the browser URL.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import http.server
import secrets
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import dataclass, field

from core.platform.client import PlatformAPIClient, PlatformAPIError


class CoreOAuthError(RuntimeError):
    """Safe native authorization failure."""


@dataclass(frozen=True, slots=True)
class CoreOAuthResult:
    access_token: str = field(repr=False)
    token_type: str
    expires_in: int
    refresh_token: str = field(repr=False)
    refresh_expires_in: int


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _pkce_verifier() -> str:
    return _b64url(secrets.token_bytes(32))


def _pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    server_version = "AXYRON-CORE-OAuth/1.0"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/callback":
            self.send_error(404)
            return
        if self.client_address[0] != "127.0.0.1":
            self.send_error(403)
            return
        expected_host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != expected_host:
            self.send_error(400)
            return
        try:
            query = urllib.parse.parse_qs(
                parsed.query, keep_blank_values=True, strict_parsing=True,
            )
        except ValueError:
            self.send_error(400)
            return
        allowed = {"state", "code", "error", "error_description"}
        if (set(query) - allowed or any(len(values) != 1 for values in query.values())
                or query.get("state") != [self.server.expected_state]):
            self.send_error(400)
            return
        self.server.result = {key: values[0] for key, values in query.items()}
        body = b"<html><body><h2>AXYRON-CORE authorization complete.</h2><p>You can return to AXYRON-CORE.</p></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, _format: str, *args) -> None:
        return


class _CallbackServer(http.server.ThreadingHTTPServer):
    result: dict[str, str]
    expected_state: str


async def authorize_in_browser(
    api: PlatformAPIClient,
    *,
    web_base_url: str = "https://axyronatomic.com",
    timeout_seconds: float = 180.0,
) -> CoreOAuthResult:
    """Open the system browser and complete a PKCE loopback authorization."""
    if not isinstance(web_base_url, str) or not web_base_url.strip():
        raise ValueError("web_base_url must be the trusted AXYRON ATOMIC origin")
    try:
        origin = urllib.parse.urlsplit(web_base_url)
        valid_origin = (
            origin.scheme == "https"
            and origin.hostname == "axyronatomic.com"
            and origin.username is None
            and origin.password is None
            and origin.port in (None, 443)
            and origin.path in ("", "/")
            and not origin.query
            and not origin.fragment
        )
    except ValueError:
        valid_origin = False
    if not valid_origin:
        raise ValueError("web_base_url must be exactly https://axyronatomic.com")
    if timeout_seconds <= 0 or timeout_seconds > 600:
        raise ValueError("timeout_seconds must be between 0 and 600 seconds")

    verifier = _pkce_verifier()
    challenge = _pkce_challenge(verifier)
    state = _b64url(secrets.token_bytes(24))

    server = _CallbackServer(("127.0.0.1", 0), _CallbackHandler)
    server.result = {}
    server.expected_state = state
    callback = f"http://127.0.0.1:{server.server_address[1]}/callback"
    params = urllib.parse.urlencode({
        "redirect_uri": callback,
        "state": state,
        "code_challenge": challenge,
    })
    authorization_url = web_base_url.rstrip("/") + "/core/authorize?" + params

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        if not webbrowser.open(authorization_url, new=1, autoraise=True):
            raise CoreOAuthError("could not open the system browser")
        deadline = time.monotonic() + timeout_seconds
        while not server.result and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
        result = dict(server.result)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    if not result:
        raise CoreOAuthError("browser authorization timed out")
    if result.get("state") != state:
        raise CoreOAuthError("browser authorization state mismatch")
    if result.get("error"):
        raise CoreOAuthError("browser authorization failed")
    code = result.get("code")
    if not code:
        raise CoreOAuthError("browser authorization returned no code")

    try:
        response = await api.post_json_public(
            "api/core/oauth/token",
            {
                "code": code,
                "codeVerifier": verifier,
                "redirectUri": callback,
            },
        )
    except (PlatformAPIError, ValueError, TypeError):
        raise CoreOAuthError("Platform token exchange failed") from None

    return parse_service_token_response(response)


def parse_service_token_response(response: object) -> CoreOAuthResult:
    """Validate the complete initial OAuth service-token contract."""
    if not isinstance(response, dict) or response.get("ok") is not True:
        raise CoreOAuthError("Platform returned an invalid service-token response")
    token = response.get("token")
    token_type = response.get("tokenType")
    expires_in = response.get("expiresIn")
    refresh_token = response.get("refreshToken")
    refresh_expires_in = response.get("refreshExpiresIn")
    if (not isinstance(token, str) or not 32 <= len(token) <= 256
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in token)):
        raise CoreOAuthError("Platform returned an invalid access token")
    if (token_type != "Bearer" or not isinstance(expires_in, int)
            or isinstance(expires_in, bool) or not 1 <= expires_in <= 900):
        raise CoreOAuthError("Platform returned invalid access-token metadata")
    if (not isinstance(refresh_token, str) or not 32 <= len(refresh_token) <= 256
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in refresh_token)
            or not isinstance(refresh_expires_in, int)
            or isinstance(refresh_expires_in, bool)
            or not 60 <= refresh_expires_in <= 2_592_000
            or response.get("tokenScope") != "core_service"):
        raise CoreOAuthError("Platform returned invalid service refresh-token metadata")
    return CoreOAuthResult(token, token_type, expires_in, refresh_token, refresh_expires_in)
