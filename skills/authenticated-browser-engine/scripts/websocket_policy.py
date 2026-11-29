"""Bounded WebSocket admission for explicitly approved browser test accounts.

Playwright HTTP route interception does not cover WebSocket upgrades. Default
is to close sockets without contacting the remote endpoint. Optional bounded
mode is covered by the operator-approved SHA-256 plan, exact-origin policy
and one shared ledger reservation for every outbound frame.
"""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit


def websocket_http_url(value: str) -> str | None:
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("ws", "wss") or not parsed.netloc or parsed.username:
            return None
        scheme = "https" if parsed.scheme == "wss" else "http"
        return urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    except (TypeError, ValueError):
        return None


def route_websocket(socket, ledger, config: dict) -> None:
    if config.get("websocket_policy") != "bounded":
        socket.close(code=1008, reason="WebSocket requires operator approval")
        return
    target = websocket_http_url(socket.url)
    # Reserve one unit for the outbound HTTP Upgrade, and ensure exact
    # approved application/IdP origin. Never save query tokens to evidence.
    if not target or not ledger.request(target):
        socket.close(code=1008, reason="WebSocket origin or quota denied")
        return

    max_frames = config["max_websocket_frames"]
    max_bytes = config["max_websocket_message_bytes"]
    used = 0
    try:
        remote = socket.connect_to_server()
    except Exception:
        socket.close(code=1011, reason="WebSocket upstream unavailable")
        return

    def size(message) -> int:
        if isinstance(message, str):
            return len(message.encode("utf-8"))
        if isinstance(message, bytes):
            return len(message)
        return max_bytes + 1

    def decline() -> None:
        try:
            socket.close(code=1008, reason="WebSocket operation quota exhausted")
        except Exception:
            pass
        try:
            remote.close(code=1008)
        except Exception:
            pass

    def client_to_server(message) -> None:
        nonlocal used
        if used >= max_frames or size(message) > max_bytes or not ledger.request(target):
            decline()
            return
        used += 1
        try:
            remote.send(message)
        except Exception:
            decline()

    def server_to_client(message) -> None:
        nonlocal used
        if used >= max_frames or size(message) > max_bytes:
            decline()
            return
        used += 1
        try:
            socket.send(message)
        except Exception:
            decline()

    # Register both handlers. Playwright otherwise auto-forwards frames
    # without enforcing per-frame limits or outbound request reservations.
    socket.on_message(client_to_server)
    remote.on_message(server_to_client)
