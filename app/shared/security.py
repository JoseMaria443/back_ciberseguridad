import hashlib
import json
import time
from collections import OrderedDict

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

DOC_PATHS = ("/docs", "/redoc")

BASE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}

API_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


async def _json(send: Send, status: int, body: dict, extra: list[tuple[bytes, bytes]] | None = None) -> None:
    payload = json.dumps(body).encode()
    headers = [(b"content-type", b"application/json"),
               (b"content-length", str(len(payload)).encode())] + (extra or [])
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_doc = scope["path"].startswith(DOC_PATHS)

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in BASE_HEADERS.items():
                    headers[name] = value
                if not is_doc:
                    for name, value in API_HEADERS.items():
                        headers[name] = value
            await send(message)

        await self.app(scope, receive, wrapped)


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int = 65536):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for name, value in scope["headers"]:
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    await _json(send, 400, {"detail": "Content-Length invalido"})
                    return
                if declared > self.max_bytes:
                    await _json(send, 413, {"detail": "Cuerpo demasiado grande"})
                    return

        received = 0
        exceeded = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        async def guarded_send(message: Message) -> None:
            if not exceeded:
                await send(message)
            elif message["type"] == "http.response.start":
                await _json(send, 413, {"detail": "Cuerpo demasiado grande"})

        await self.app(scope, limited_receive, guarded_send)


class FixedWindow:
    def __init__(self, limit: int, window: float = 60.0, max_keys: int = 5000, clock=time.monotonic):
        self.limit, self.window, self.max_keys, self._clock = limit, window, max_keys, clock
        self._entries: OrderedDict[str, list] = OrderedDict()

    def hit(self, key: str) -> int:
        now = self._clock()
        entry = self._entries.get(key)
        if entry is None or now - entry[0] >= self.window:
            entry = [now, 0]
        entry[1] += 1
        self._entries[key] = entry
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_keys:
            self._entries.popitem(last=False)
        if entry[1] > self.limit:
            return int(self.window - (now - entry[0])) + 1
        return 0


def _group(path: str) -> str | None:
    if path in ("/api/v1/events", "/api/v1/heartbeat"):
        return "ingest"
    if path == "/api/v1/auth/login":
        return "login"
    if path.startswith("/api/v1/"):
        return "read"
    return None


def _identity(scope: Scope, group: str) -> str:
    if group != "login":
        headers = dict(scope["headers"])
        credential = (headers.get(b"x-api-key") if group == "ingest"
                      else headers.get(b"authorization") or headers.get(b"x-admin-key"))
        if credential:
            return "c:" + hashlib.sha256(credential).hexdigest()[:16]
    client = scope.get("client")
    return "ip:" + (client[0] if client else "unknown")


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp, limits: dict[str, int], window: float = 60.0):
        self.app = app
        self._windows = {group: FixedWindow(limit, window) for group, limit in limits.items()}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] == "OPTIONS":
            await self.app(scope, receive, send)
            return
        group = _group(scope["path"])
        if group is not None and group in self._windows:
            retry = self._windows[group].hit(_identity(scope, group))
            if retry:
                await _json(send, 429, {"detail": "Demasiadas peticiones"},
                            [(b"retry-after", str(retry).encode())])
                return
        await self.app(scope, receive, send)
