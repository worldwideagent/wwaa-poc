"""FastAPI GET routes and server-rendered views for the read-only inspector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi import Path as RoutePath
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from starlette.responses import FileResponse, RedirectResponse, Response
from wwaa_core.canonical import parse_index
from wwaa_core.errors import Decision

from wwaa_services.agent_node.mesh_contract import InspectClient
from wwaa_services.ledger_node.contract import SequencerClient

from .anchors import VerificationAnchors
from .journal import format_amount, matching_transactions, summarize_journal
from .readers import collect_hooks, unavailable_status
from .security import install_security
from .verification import block_sequence, signature_rows, tampered_checkpoint, tampered_vote, verify_block

_PACKAGE_DIR = Path(__file__).resolve().parent
_JOURNAL_PAGE_SIZE = 100


def _templates() -> Jinja2Templates:
    environment = Environment(
        loader=FileSystemLoader(_PACKAGE_DIR / "templates"),
        autoescape=True,
        auto_reload=False,
    )
    environment.globals["money"] = format_amount
    environment.globals["json_text"] = lambda value: json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    )
    environment.globals["clip"] = lambda value, size=160: (
        value if len(value) <= size else f"{value[:size]}…"
    )
    return Jinja2Templates(env=environment)


def _wire(value: Any) -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json", by_alias=True)
    return dict(value)


def create_app(
    ledger: SequencerClient,
    nodes: dict[str, InspectClient] | None = None,
    *,
    anchors: VerificationAnchors | None = None,
    genesis_path: str = "/etc/wwaa/genesis/genesis.json",
    public_origin: str = "http://inspector.localhost:8080",
) -> FastAPI:
    """Build the documentation-free inspector around read-only contract clients."""
    app = FastAPI(
        title="WWAA PoC Inspector — unofficial local review view",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.ledger = ledger
    if anchors is None:
        try:
            anchors = VerificationAnchors.load(genesis_path)
        except ValueError:
            anchors = None
    app.state.anchors = anchors
    if nodes is None:
        endpoints = dict(anchors.node_urls) if anchors is not None else {}
        readers = {node_id: InspectClient(url, timeout=5.0) for node_id, url in endpoints.items()}
    else:
        readers = nodes
        endpoints = {
            node_id: anchors.node_urls.get(node_id, "in-process") if anchors else "in-process"
            for node_id in readers
        }
    app.state.nodes = readers
    app.state.node_urls = endpoints
    install_security(app, public_origin)
    templates = _templates()

    def upstream(call: Any) -> Any:
        try:
            return call()
        except HTTPException:
            raise
        except Exception as exc:
            status = unavailable_status(exc)
            detail = (
                "Upstream record was not found"
                if status == 404
                else f"Upstream read is unavailable ({type(exc).__name__})"
            )
            raise HTTPException(status_code=status, detail=detail) from exc

    def genesis_context() -> dict[str, Any]:
        return {
            "genesis_digest": anchors.genesis_digest if anchors else None,
            "validator_set_digest": anchors.validator_set_digest if anchors else None,
        }

    def common(request: Request, active_nav: str) -> dict[str, Any]:
        return {
            "request": request,
            "active_nav": active_nav,
            "health": upstream(ledger.get_healthz),
            "hook_summary": collect_hooks(
                readers,
                genesis_hooks_enabled=anchors.demo_hooks_enabled if anchors else False,
            ),
            "nodes": sorted(readers),
            **genesis_context(),
        }

    def render(
        request: Request,
        name: str,
        active_nav: str,
        context: dict[str, Any] | None = None,
    ) -> Response:
        return templates.TemplateResponse(
            request=request,
            name=name,
            context={**common(request, active_nav), **(context or {})},
        )

    def checkpoint(seq: int) -> dict[str, Any]:
        return _wire(upstream(lambda: ledger.get_checkpoint(str(seq))))

    def checkpoint_with_previous(seq: int) -> tuple[dict[str, Any], dict[str, Any] | None]:
        block = checkpoint(seq)
        previous = checkpoint(seq - 1) if seq > 0 else None
        return block, previous

    def journal(after_seq: str | None = None) -> Any:
        return upstream(
            lambda: ledger.get_ledger_journal(after_seq=after_seq, limit=_JOURNAL_PAGE_SIZE)
        )

    @app.get("/", include_in_schema=False)
    def home(request: Request) -> Response:
        latest = _wire(upstream(ledger.get_latest_checkpoint))
        return render(
            request,
            "home.html",
            "home",
            {"latest": latest, "latest_seq": block_sequence(latest)},
        )

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, Any]:
        health = upstream(ledger.get_healthz)
        return {
            "status": "ok" if health.status == "ok" and app.state.anchors is not None else "degraded",
            "service": "inspector",
            "latest_checkpoint_seq": health.latest_checkpoint_seq,
            "verification_anchors": "available" if app.state.anchors is not None else "unavailable",
            **genesis_context(),
        }

    @app.get("/partials/head", include_in_schema=False)
    def head_partial(request: Request) -> Response:
        return templates.TemplateResponse(
            request=request,
            name="_head.html",
            context={
                "request": request,
                "health": upstream(ledger.get_healthz),
                "hook_summary": collect_hooks(
                    readers,
                    genesis_hooks_enabled=anchors.demo_hooks_enabled if anchors else False,
                ),
                **genesis_context(),
            },
        )

    @app.get("/ledger/accounts", include_in_schema=False)
    def accounts(request: Request, after_seq: str | None = Query(default=None)) -> Response:
        page = journal(after_seq)
        return render(
            request,
            "accounts.html",
            "accounts",
            {"page": page, "summary": summarize_journal(page.entries)},
        )

    @app.get("/ledger/journal", include_in_schema=False)
    def journal_page(request: Request, after_seq: str | None = Query(default=None)) -> Response:
        page = journal(after_seq)
        return render(
            request,
            "journal.html",
            "journal",
            {"page": page, "summary": summarize_journal(page.entries)},
        )

    @app.get("/blocks", include_in_schema=False)
    def blocks(request: Request) -> Response:
        health = upstream(ledger.get_healthz)
        latest_seq = parse_index(health.latest_checkpoint_seq)
        rows = [checkpoint(seq) for seq in range(latest_seq + 1)]
        return render(request, "blocks.html", "blocks", {"blocks": list(reversed(rows))})

    @app.get("/blocks/{seq}", include_in_schema=False)
    def block_page(request: Request, seq: int = RoutePath(ge=0)) -> Response:
        block, previous = checkpoint_with_previous(seq)
        report = verify_block(block, previous=previous, anchors=app.state.anchors)
        return render(
            request,
            "block.html",
            "blocks",
            {
                "block": block,
                "report": report,
                "signatures": signature_rows(block),
                "validator_set": app.state.anchors.validator_set if app.state.anchors else None,
            },
        )

    @app.get("/blocks/{seq}/verify", include_in_schema=False)
    def block_verify(
        request: Request,
        seq: int = RoutePath(ge=0),
        tampered: bool = Query(default=False),
        mode: Literal["body", "vote"] = Query(default="body"),
    ) -> Response:
        block, previous = checkpoint_with_previous(seq)
        report = verify_block(
            block,
            previous=previous,
            anchors=app.state.anchors,
            tampered=mode if tampered else False,
        )
        return render(
            request,
            "verify.html",
            "blocks",
            {
                "block": block,
                "report": report,
                "signatures": signature_rows(block),
                "validator_set": app.state.anchors.validator_set if app.state.anchors else None,
                "altered": (
                    tampered_checkpoint(block)
                    if tampered and mode == "body"
                    else tampered_vote(block)
                    if tampered
                    else None
                ),
            },
        )

    @app.get("/flow/{node}", include_in_schema=False)
    def flow(request: Request, node: str) -> Response:
        client = readers.get(node)
        if client is None:
            raise HTTPException(status_code=404, detail="Node reader is not configured")
        response = upstream(lambda: client.get_inspect_flow(limit=200))
        allow_count = sum(entry.decision is Decision.ALLOW for entry in response.entries)
        connections = parse_index(response.signer_accept_count) + parse_index(
            response.signer_refuse_count
        )
        return render(
            request,
            "flow.html",
            "flow",
            {
                "flow": _wire(response),
                "allow_count": allow_count,
                "signer_connections": connections,
                "counters_match": allow_count == connections,
            },
        )

    @app.get("/spine/{node}", include_in_schema=False)
    def spine(request: Request, node: str) -> Response:
        client = readers.get(node)
        if client is None:
            raise HTTPException(status_code=404, detail="Node reader is not configured")
        response = upstream(lambda: client.get_inspect_spine(limit=200))
        classes = sorted({entry.spine_class for entry in response.revisions})
        return render(
            request,
            "spine.html",
            "spine",
            {"spine": response, "classes": classes},
        )

    @app.get("/royalty/{utilization_event_id}", include_in_schema=False)
    def royalty(request: Request, utilization_event_id: str) -> Response:
        after_seq: str | None = None
        matches: list[dict[str, Any]] = []
        for _ in range(20):
            page = journal(after_seq)
            matches.extend(matching_transactions(page.entries, utilization_event_id))
            if not page.has_more or page.next_after_seq is None:
                break
            after_seq = page.next_after_seq
        if page.has_more:
            raise HTTPException(
                status_code=503,
                detail="Journal scan limit reached before the fee split could be established",
            )
        summary = summarize_journal(matches)
        return render(
            request,
            "royalty.html",
            "royalty",
            {
                "event_id": utilization_event_id,
                "entries": matches,
                "summary": summary,
            },
        )

    @app.get("/effects", include_in_schema=False)
    def effects(request: Request) -> Response:
        responses = {
            node_id: upstream(client.get_inspect_effects)
            for node_id, client in sorted(readers.items())
        }
        return render(request, "effects.html", "effects", {"responses": responses})

    @app.get("/imports/{bundle_id}", include_in_schema=False)
    def imports(request: Request, bundle_id: str) -> Response:
        responses = {
            node_id: upstream(lambda client=client: client.get_inspect_import(bundle_id))
            for node_id, client in sorted(readers.items())
        }
        return render(
            request,
            "imports.html",
            "imports",
            {"bundle_id": bundle_id, "responses": responses},
        )

    @app.get("/hooks", include_in_schema=False)
    def hooks(request: Request) -> Response:
        return render(request, "hooks.html", "hooks", {})

    @app.get("/static/vendor/htmx.min.js", include_in_schema=False)
    def htmx() -> FileResponse:
        asset = Path(__file__).resolve().parents[3] / "third_party" / "htmx" / "htmx.min.js"
        if not asset.is_file():
            raise HTTPException(status_code=503, detail="Vendored polling asset is unavailable")
        return FileResponse(asset, media_type="text/javascript")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> RedirectResponse:
        return RedirectResponse(url="/static/icon.svg", status_code=307)

    app.mount("/static", StaticFiles(directory=_PACKAGE_DIR / "static"), name="static")
    return app
