"""Who may use the endpoints that start programs in the virtual machine.

HTTP middleware does not cover WebSockets, and a web page the user has open can send
requests to 127.0.0.1. So both kinds of request are checked here.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from starlette.requests import HTTPConnection

_NAMES = {"localhost", "127.0.0.1", "::1"}
_DEV_PORT = 5173


def is_loopback(host: str | None) -> bool:
    try:
        address = ipaddress.ip_address((host or "").split("%", 1)[0])
    except ValueError:
        return False
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


def refusal(connection: HTTPConnection, *, origin_required: bool = False) -> str | None:
    """Why this caller is refused, or None when it is the user's own dashboard."""
    # LOCALRUN_ALLOW_REMOTE_UI opens reading to other machines, never this.
    if not connection.client or not is_loopback(connection.client.host):
        return "The sandbox can only be used from this computer."
    try:
        host = urlsplit(f"//{connection.headers.get('host', '')}")
        host_name, host_port = host.hostname, host.port
        origin_text = connection.headers.get("origin")
        origin = urlsplit(origin_text) if origin_text else None
        origin_name, origin_port = (origin.hostname, origin.port) if origin else (None, None)
    except ValueError:
        return "The request has a malformed Host or Origin."
    if host_name not in _NAMES:  # DNS rebinding: a foreign name that points here
        return "The request was sent to an unexpected host name."
    if connection.headers.get("sec-fetch-site", "same-origin") not in {"same-origin", "none"}:
        return "The request came from another website."
    if origin is None:
        return "The request has no Origin." if origin_required else None
    if origin.scheme != "http" or origin_name not in _NAMES or origin_port not in {host_port, _DEV_PORT}:
        return "The request came from another website."
    return None


def require_dashboard(request: Request) -> None:
    if reason := refusal(request):
        raise HTTPException(403, reason)
