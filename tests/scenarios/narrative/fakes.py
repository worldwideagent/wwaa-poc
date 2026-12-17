"""Tiny ASGI pages for narrative tests; no listener or network socket is created."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs

import anyio
import httpx

_ASGIApp = Any


class SyncASGITransport(httpx.BaseTransport):
    """Run httpx's async-only ASGI transport synchronously and buffer its response."""

    def __init__(self, app: _ASGIApp) -> None:
        self.inner = httpx.ASGITransport(app=app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Execute one request through the in-process ASGI callable."""
        body = request.read()
        async_request = httpx.Request(request.method, request.url, headers=request.headers, content=body)

        async def exchange() -> httpx.Response:
            response = await self.inner.handle_async_request(async_request)
            content = await response.aread()
            return httpx.Response(
                response.status_code,
                headers=response.headers,
                content=content,
                request=request,
            )

        return anyio.run(exchange)


async def _body(receive: Any) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            return b"".join(chunks)


async def _respond(
    send: Any,
    status: int,
    body: str = "",
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    response_headers = [(b"content-type", b"text/html; charset=utf-8"), (b"referrer-policy", b"same-origin")]
    response_headers.extend(headers or [])
    await send({"type": "http.response.start", "status": status, "headers": response_headers})
    await send({"type": "http.response.body", "body": body.encode("utf-8")})


@dataclass
class FakeSite:
    """Forms, redirects, polling, and an Origin-enforcing endpoint."""

    requests: list[dict[str, str]] = field(default_factory=list)
    saved_region: str = ""
    slow_reads: int = 0

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        headers = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        method = scope["method"]
        path = scope["path"]
        body = (await _body(receive)).decode("utf-8")
        self.requests.append(
            {
                "method": method,
                "path": path,
                "origin": headers.get("origin", ""),
                "referer": headers.get("referer", ""),
                "content_type": headers.get("content-type", ""),
                "cookie": headers.get("cookie", ""),
                "body": body,
            }
        )
        if method == "GET" and path == "/":
            await _respond(
                send,
                200,
                """<html><body><h1>Fake home</h1>
                <a href='/redirect' aria-label='Continue to result'>Continue</a>
                <a href='http://foreign.test/'>Foreign destination</a>
                <form method='post' action='/submit'>
                  <input type='hidden' name='_csrf' value='anti-forgery-value'>
                  <label>Coarse region <input name='region' value='old'></label>
                  <input type='checkbox' name='unchecked' value='no'>
                  <input type='checkbox' name='checked' value='yes' checked>
                  <button type='submit'>Save changes</button>
                </form>
                <form method='get' action='/lookup'>
                  <label for='query'>Visible query</label><input id='query' name='q'>
                  <button type='submit'>Look up</button>
                </form>
                </body></html>""",
                headers=[(b"set-cookie", b"fake_session=persona-cookie; Path=/; HttpOnly")],
            )
            return
        if method == "POST" and path == "/submit":
            if headers.get("origin") != "http://pages.test":
                await _respond(send, 403, "Origin refused")
                return
            values = parse_qs(body)
            if values.get("_csrf") != ["anti-forgery-value"]:
                await _respond(send, 403, "CSRF refused")
                return
            self.saved_region = values.get("region", [""])[0]
            await _respond(send, 303, headers=[(b"location", b"/result")])
            return
        if method == "GET" and path == "/result":
            await _respond(send, 200, f"<html><body>Saved {self.saved_region}</body></html>")
            return
        if method == "GET" and path == "/lookup":
            query = parse_qs(scope.get("query_string", b"").decode())
            await _respond(send, 200, f"<html><body>Found {query.get('q', [''])[0]}</body></html>")
            return
        if method == "GET" and path == "/redirect":
            await _respond(send, 302, headers=[(b"location", b"/final")])
            return
        if method == "GET" and path == "/final":
            await _respond(send, 200, "<html><body>Redirect finished</body></html>")
            return
        if method == "GET" and path == "/cross-redirect":
            await _respond(send, 302, headers=[(b"location", b"http://foreign.test/final")])
            return
        if method == "GET" and path == "/slow":
            self.slow_reads += 1
            text = "Ready eventually" if self.slow_reads >= 3 else "Still waiting"
            await _respond(send, 200, f"<html><body>{text}</body></html>")
            return
        await _respond(send, 404, "Missing page")


@dataclass
class FakeApprovalSite:
    """Inbox, code card, and result page for the replaceable approval driver."""

    code: str = "739104"
    public_origin: str = "http://owner.test"
    submissions: list[dict[str, str]] = field(default_factory=list)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        path = scope["path"]
        method = scope["method"]
        headers = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        body = (await _body(receive)).decode("utf-8")
        if method == "GET" and path == "/":
            await _respond(
                send,
                200,
                "<html><body><h1>Pending requests</h1><a href='/approvals/m1'>Review mandate</a></body></html>",
            )
            return
        if method == "GET" and path == "/approvals/m1":
            await _respond(
                send,
                200,
                f"""<html><body><h1>Mandate approval</h1>
                <p>Type this code: <output id='approval-code'>{self.code}</output></p>
                <form method='post' action='/approvals/m1'>
                  <input type='hidden' name='csrf' value='owner-csrf'>
                  <label>Approval code <input name='approval_code'></label>
                  <button type='submit'>Approve mandate</button>
                </form></body></html>""",
            )
            return
        if method == "POST" and path == "/approvals/m1":
            values = parse_qs(body)
            self.submissions.append({"origin": headers.get("origin", ""), "body": body})
            if headers.get("origin") != self.public_origin or values.get("approval_code") != [self.code]:
                await _respond(send, 403, "Approval refused")
                return
            await _respond(send, 303, headers=[(b"location", b"/approvals/m1/result")])
            return
        if method == "GET" and path == "/approvals/m1/result":
            await _respond(send, 200, "<html><body>Mandate approved</body></html>")
            return
        await _respond(send, 404, "Missing approval page")


class HostRouter:
    """Select an ASGI application by the public Host header."""

    def __init__(self, applications: dict[str, _ASGIApp]) -> None:
        self.applications = applications

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        host = headers.get("host", "").split(":", 1)[0]
        application = self.applications[host]
        await application(scope, receive, send)
