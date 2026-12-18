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
    """Inbox, code card, and result page using the owner console's visible labels."""

    code: str = "739104"
    public_origin: str = "http://owner.test"
    accounts: tuple[str, ...] = ("sam",)
    submissions: list[dict[str, str]] = field(default_factory=list)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        path = scope["path"]
        method = scope["method"]
        headers = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        body = (await _body(receive)).decode("utf-8")
        if method == "GET" and path == "/":
            cards = []
            for account in self.accounts:
                cards.append(
                    "<article>"
                    "<h2>Issue Root Mandate</h2>"
                    f"<p>Owner account {account}</p>"
                    f"<a href='/approvals/{account}'>Review Verified Card</a>"
                    "</article>"
                )
            await _respond(
                send,
                200,
                "<html><body><h1>Pending requests</h1>" + "".join(cards) + "</body></html>",
            )
            return
        account = path.removeprefix("/approvals/").split("/", 1)[0]
        if not path.startswith("/approvals/") or account not in self.accounts:
            await _respond(send, 404, "Missing approval page")
            return
        if method == "GET" and path == f"/approvals/{account}":
            await _respond(
                send,
                200,
                f"""<html><body><h1>Issue Root Mandate</h1>
                <p>Owner account {account}</p>
                <p>Type this code: <code id='approval-code-display'>{self.code}</code></p>
                <form method='post' action='/approvals/{account}'>
                  <input type='hidden' name='csrf_token' value='owner-csrf'>
                  <label for='approval_code'>Type confirmation code to approve</label>
                  <input id='approval_code' name='approval_code'>
                  <button type='submit'>Approve &amp; Sign with Cold Root</button>
                </form>
                <form method='post' action='/approvals/{account}'>
                  <input type='hidden' name='csrf_token' value='owner-csrf'>
                  <button type='submit'>Decline Request</button>
                </form></body></html>""",
            )
            return
        if method == "POST" and path == f"/approvals/{account}":
            values = parse_qs(body)
            self.submissions.append({"origin": headers.get("origin", ""), "body": body, "path": path})
            if headers.get("origin") != self.public_origin or values.get("approval_code") != [self.code]:
                await _respond(send, 403, "Approval refused")
                return
            location = f"/approvals/{account}/result".encode()
            await _respond(send, 303, headers=[(b"location", location)])
            return
        if method == "GET" and path == f"/approvals/{account}/result":
            await _respond(send, 200, "<html><body><h1>Issue Root Mandate</h1><p>APPROVED</p></body></html>")
            return
        await _respond(send, 404, "Missing approval page")


@dataclass
class FakeInspectorSite:
    """Home, one verified block, and a tamper check that fails on an altered copy."""

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        path = scope["path"]
        method = scope["method"]
        await _body(receive)
        query = parse_qs(scope.get("query_string", b"").decode())
        if method == "GET" and path == "/":
            await _respond(
                send,
                200,
                "<html><body><h2>Latest finalized checkpoint</h2>"
                "<a href='/blocks/7'>Inspect block</a></body></html>",
            )
            return
        if method == "GET" and path == "/blocks/7":
            await _respond(
                send,
                200,
                "<html><body><strong>VERIFIED</strong>"
                "<span class='badge'>HOLD_RELEASE</span>"
                "<a href='/blocks/7/verify?tampered=true&amp;mode=body'>Check an altered copy (one byte of the body changed)</a>"
                "</body></html>",
            )
            return
        if method == "GET" and path == "/blocks/7/verify":
            if query.get("tampered") == ["true"]:
                await _respond(send, 200, "<html><body><p>The altered copy does not match what the validators signed, so it is rejected.</p>"
                    "<h2>FAIL · at least one named check failed</h2></body></html>")
                return
            await _respond(send, 200, "<html><body><strong>VERIFIED</strong></body></html>")
            return
        await _respond(send, 404, "Missing inspector page")


class HostRouter:
    """Select an ASGI application by the public Host header."""

    def __init__(self, applications: dict[str, _ASGIApp]) -> None:
        self.applications = applications

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        host = headers.get("host", "").split(":", 1)[0]
        application = self.applications[host]
        await application(scope, receive, send)
