"""Static web panel assets.

Only three allowlisted files are served. There is no directory listing, no
user-controlled path resolution, and the panel performs every action against
the authenticated ``/api/v1`` routes. Security headers (including CSP) are
applied by the request finaliser.
"""
from __future__ import annotations

from pathlib import Path

from core.server.http import HTTPError, Response

WEB_ROOT = Path(__file__).resolve().parent / "web"

_ASSETS: dict[str, tuple[str, str]] = {
    "app.js": ("assets/app.js", "text/javascript; charset=utf-8"),
    "styles.css": ("assets/styles.css", "text/css; charset=utf-8"),
    "favicon.svg": ("assets/favicon.svg", "image/svg+xml"),
}


def _read(relative: str, media_type: str) -> Response:
    path = WEB_ROOT / relative
    try:
        data = path.read_bytes()
    except OSError:
        raise HTTPError(500, "asset-unavailable") from None
    return Response.raw(data, media_type=media_type, headers={"Cache-Control": "no-cache"})


def render_index() -> Response:
    return _read("index.html", "text/html; charset=utf-8")


def render_asset(name: str) -> Response:
    entry = _ASSETS.get(name)
    if entry is None:
        raise HTTPError(404, "asset-not-found")
    return _read(*entry)
