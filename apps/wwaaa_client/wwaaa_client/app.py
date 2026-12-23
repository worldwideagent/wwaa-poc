"""Guest application factory.

The only bridge to a node is the data port passed to ``create_app``. An empty
node URL and an empty app token select the in-memory fixture. Either one of
them selects ``SdkLocalAgentPort``. Inbound work is the port's event poller,
started and stopped with this process. The node does not call the app.

FastAPI's documentation routes are off. Pages are same-origin: no CDN, no
external script, no approval form. The owner console link, when one is shown,
is the URL the node returned.
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.staticfiles import StaticFiles

from wwaaa_client.fixture import FixturePort
from wwaaa_client.port import LocalAgentPort, PortConflict, RawDraftRejected
from wwaaa_client.proposer import ScriptedProposer
from wwaaa_client.proposer.live import LiveProposer, LiveProposerNotEnabled
from wwaaa_client.sdk_port import MISSING_CONFIG, DraftStatusUnknown, NodeAccessError, SdkLocalAgentPort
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
    """Fixture only when neither a node URL nor an app token is configured.

    One of the two, without the other, stays on the SDK port and says the
    configuration is incomplete. It does not open the sample catalogue.
    """
    if settings.node_url == "" and settings.app_token == "":
        return FixturePort.at("ready")
    mandate = {
        "mandate_limit": settings.mandate_limit,
        "mandate_duration_epochs": settings.mandate_duration_epochs,
    }
    if settings.node_url == "" or settings.app_token == "":
        return SdkLocalAgentPort(
            settings.node_url,
            settings.app_token,
            unconfigured=MISSING_CONFIG,
            **mandate,
        )
    return SdkLocalAgentPort(settings.node_url, settings.app_token, **mandate)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Start the event poller with the process and stop it on shutdown.

    The fixture has no inbox. A node port polls ``GET /agent/v1/events`` on
    a background thread. Nothing here accepts a draft because a deadline passed.
    """
    inbox = getattr(app.state.port, "inbox", None)
    app.state.inbox = inbox
    if inbox is not None:
        inbox.start()
    try:
        yield
    finally:
        if inbox is not None:
            inbox.close()


def create_app(port: LocalAgentPort, settings: Settings | None = None) -> FastAPI:
    """Build the guest UI around ``port``.

    ``settings`` defaults to the environment. Tests pass a public origin of
    ``http://testserver`` so the host check matches the test client.
    """
    chosen = settings if settings is not None else Settings.from_env()
    app = FastAPI(
        title="wwaaa guest",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    app.state.port = port
    app.state.settings = chosen
    if chosen.ollama_base_url:
        if not chosen.node_url or not chosen.app_token:
            raise LiveProposerNotEnabled("The live proposer requires a node-connected guest app.")
        app.state.proposer = LiveProposer(chosen.ollama_base_url, chosen.ollama_model, chosen.ollama_timeout)
    else:
        app.state.proposer = ScriptedProposer()
    app.state.csrf_token = secrets.token_urlsafe(32)
    app.state.inbox = getattr(port, "inbox", None)

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        """Report process liveness from local state without contacting the node."""
        standalone = chosen.node_url == "" and chosen.app_token == ""
        payload: dict[str, str | bool] = {
            "app": "wwaaa-client-app",
            "mode": "standalone" if standalone else "node",
        }
        if not standalone:
            payload["node_contact_succeeded"] = bool(
                getattr(port, "node_contact_succeeded", False)
            )
        return JSONResponse(payload, headers={"Cache-Control": "no-store"})

    _install_handlers(app)
    app.include_router(browse.reads)
    app.include_router(browse.writes)
    app.include_router(journey.reads)
    app.include_router(journey.writes)
    app.include_router(account.reads)
    app.include_router(account.writes)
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

    @app.exception_handler(DraftStatusUnknown)
    async def draft_status_unknown(request: Request, exc: DraftStatusUnknown) -> HTMLResponse:
        # The node may still finish the write, so no page says that it failed.
        return render_page(
            request,
            "status_unknown.html",
            status_code=200,
            title="Status unknown",
            message=exc.message,
        )

    @app.exception_handler(NodeAccessError)
    async def node_access(request: Request, exc: NodeAccessError) -> HTMLResponse:
        # The page repeats the fixed sentence. It does not echo a URL, a token,
        # or a traceback, and it does not switch to sample data.
        path = request.url.path
        retry = path if path.startswith("/") and not path.startswith("//") else "/search"
        if path.startswith("/wallet/"):
            # Wallet actions are POST-only. Let the user review current state first.
            retry = "/wallet"
        return render_page(
            request,
            "error.html",
            status_code=exc.status_code,
            title="Node",
            message=exc.message,
            retry_path=retry,
        )

    @app.exception_handler(RawDraftRejected)
    async def raw_draft_rejected(request: Request, exc: RawDraftRejected) -> HTMLResponse:
        return render_page(
            request,
            "error.html",
            status_code=exc.status_code,
            title="Malformed draft",
            message=f"{exc.code}: {exc.reason_code}. The gate was not reached and no operation was created.",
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
    as well as the public name (ruling 6). The unauthenticated liveness route
    also answers on the container's private health-check address.
    """

    def __init__(self, app: object) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: object, send: object) -> None:
        if scope["type"] != "http" or scope.get("path") == "/healthz":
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
