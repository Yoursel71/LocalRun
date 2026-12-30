"""The only door between the guest and LocalRun.

The guest talks to a socket that serves this wrapper, never the main application. It
passes agent calls through, marks them as coming from the guest, and refuses the rest.
"""
from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from pathlib import Path

GUEST_ADDRESS = "10.10.10.2"
MAX_REQUEST = 16 * 1024 * 1024
MAX_RUN = 1024 * 1024 * 1024  # a sample that floods the agent address cannot fill the disk


class _TooLarge(Exception):
    pass


class GuestGateway:
    def __init__(self, app, max_request: int = MAX_REQUEST, max_run: int = MAX_RUN) -> None:
        self.app, self.max_request, self.remaining = app, max_request, max_run

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        path = scope["path"]
        if not path.startswith("/api/agent/") or ".." in path or "//" in path or "\\" in path:
            await _refuse(send, 403, "Only the agent address is available to the guest.")
            return
        received = 0
        too_large = started = False

        async def limited():
            nonlocal received, too_large
            message = await receive()
            size = len(message.get("body", b""))
            received += size
            self.remaining -= size
            if received > self.max_request or self.remaining < 0:
                too_large = True
                raise _TooLarge
            return message

        async def tracked(message):
            nonlocal started
            if too_large and not started:
                return  # the framework answers a broken body with its own error
            started = True
            await send(message)

        guest_scope = {**scope, "client": (GUEST_ADDRESS, 0), "localrun.guest": True}
        try:
            await self.app(guest_scope, limited, tracked)
        except _TooLarge:
            pass
        if too_large and not started:
            await _refuse(send, 413, "The guest sent too much data.")


async def _refuse(send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


@contextmanager
def serve_guest(app, socket_path: Path):
    """Serve the gateway on a Unix socket for as long as one run lasts."""
    import uvicorn
    # The self-test is silent for longer than uvicorn's five seconds. If the connection closed
    # meanwhile, the runner's next request would be lost; so it stays open for the longest run.
    server = uvicorn.Server(uvicorn.Config(GuestGateway(app), uds=str(socket_path), lifespan="off", log_level="warning", access_log=False, ws="none", timeout_keep_alive=1800))
    thread = threading.Thread(target=server.run, name="localrun-guest-gateway", daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("The guest gateway did not start.")
            time.sleep(0.02)
        yield
    finally:
        server.should_exit = True
        thread.join(5)
        socket_path.unlink(missing_ok=True)
