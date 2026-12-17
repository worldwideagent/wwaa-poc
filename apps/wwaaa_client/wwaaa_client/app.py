"""Guest application factory.

The only bridge to a node is the data port passed to ``create_app``. An empty
``WWAA_NODE_URL`` selects the in-memory fixture. A configured URL selects
``SdkLocalAgentPort``, which is still a marked stub (package 0S).

FastAPI's documentation routes are off. Pages are same-origin: no CDN, no
external script, no approval form. The owner console link, when one is shown,
is the URL the node returned.
"""

from __future__ import annotations

import secrets

from fastapi import FastAPI
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.staticfiles import StaticFiles

from wwaaa_client.fixture import FixturePort
from wwaaa_client.port import LocalAgentPort, PortConflict
from wwaaa_client.proposer import ScriptedProposer
from wwaaa_client.sdk_port import SdkLocalAgentPort, SdkPortNotReady
from wwaaa_client.settings import Settings
from wwaaa_client.web import account, browse, journey
from wwaaa_client.web.errors import ClientError
from wwaaa_client.web.render import STATIC_DIR, render_page

# Appendix G: the page trusts only its own origin.
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; connect-src 'self'"
)


def build_port(settings: Settings) -> LocalAgentPort:
    """Fixture when no node is configured, otherwise the SDK-shaped stub."""
    if settings.node_url == "":
        return FixturePort.at("ready")
    return SdkLocalAgentPort(settings.node_url, settings.app_token)


def create_app(port: LocalAgentPort, settings: Settings | None = None) -> FastAPI:
    """Build the guest UI around ``port``.

    ``settings`` defaults to the environment. Tests pass a public origin of
    ``http://testserver`` so the host check matches the test client.
    """
    chosen = settings if settings is not None else Settings.from_env()
    app = FastAPI(title="wwaaa guest", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.port = port
    app.state.settings = chosen
    app.state.proposer = ScriptedProposer()
    app.state.csrf_token = secrets.token_urlsafe(32)
    _install_handlers(app)
    app.include_router(browse.reads)
    app.include_router(browse.writes)
    app.include_router(journey.reads)
    app.include_router(journey.writes)
    app.include_router(account.reads)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    # Outermost middleware is added last. Headers wrap the host gate so a
    # rejected host still gets the content-security policy.
    app.add_middleware(HostGate)
    app.add_middleware(SecurityHeaders)
    return app


def _install_handlers(app: FastAPI) -> None:
    @app.exception_handler(ClientError)
    async def client_error(request: Request, exc: ClientError) -> HTMLResponse:
        return render_page(
            request,
            "error.html",
            status_code=exc.status_code,
            title=exc.title,
            message=exc.message,
        )

    @app.exception_handler(SdkPortNotReady)
    async def sdk_not_ready(request: Request, exc: SdkPortNotReady) -> HTMLResponse:
        # The exception text can name an internal method. The page does not.
        del exc
        return render_page(
            request,
            "error.html",
            status_code=503,
            title="Node",
            message="This app is pointed at a node, and the SDK adapter is not wired yet.",
        )

    @app.exception_handler(PortConflict)
    async def conflict(request: Request, exc: PortConflict) -> HTMLResponse:
        del exc
        return render_page(
            request,
            "error.html",
            status_code=409,
            title="Conflict",
            message="That idempotency key was already used for a different draft.",
        )

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> HTMLResponse:
        if exc.status_code == 404:
            return render_page(
                request,
                "error.html",
                status_code=404,
                title="Not found",
                message="The node has no page here.",
            )
        return render_page(
            request,
            "error.html",
            status_code=exc.status_code,
            title="Rejected",
            message="This page does not accept that request.",
        )


class HostGate:
    """Reject a request whose Host is not a published name for this process.

    Published names are the configured public origin's host, plus localhost
    and 127.0.0.1 on that same port. The page is served on the bind address
    as well as the public name (ruling 6).
    """

    def __init__(self, app: object) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: object, send: object) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)  # type: ignore[operator]
            return
        request = Request(scope)
        if not request.app.state.settings.host_accepted(request.headers.get("host", "")):
            response = render_page(
                request,
                "error.html",
                status_code=403,
                title="Rejected",
                message="This page does not accept that request.",
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)  # type: ignore[operator]


class SecurityHeaders:
    """Attach the same-origin policy to every response.

    ``Referrer-Policy`` is ``same-origin``, never ``no-referrer``. With
    ``no-referrer``, a browser sends ``Origin: null`` on an ordinary
    same-origin form POST, and the origin check then refuses every real
    submission (ruling 6). ``Origin: null`` itself stays refused.
    """

    def __init__(self, app: object) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: object, send: object) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)  # type: ignore[operator]
            return

        async def send_with(message: dict) -> None:
            if message["type"] == "http.response.start":
                headers = list(message["headers"])
                headers.append((b"content-security-policy", CSP.encode("ascii")))
                headers.append((b"x-content-type-options", b"nosniff"))
                headers.append((b"referrer-policy", b"same-origin"))
                message = {**message, "headers": headers}
            await send(message)  # type: ignore[operator]

        await self.app(scope, receive, send_with)  # type: ignore[operator]
