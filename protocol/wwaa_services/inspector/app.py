"""FastAPI GET routes and server-rendered views for the read-only inspector."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi import Path as RoutePath
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from starlette.responses import FileResponse, RedirectResponse, Response
from wwaa_core.canonical import parse_index
from wwaa_core.errors import Decision
from wwaa_ledger.txtypes import LedgerOp

from wwaa_services.agent_node.mesh_contract import InspectClient
from wwaa_services.ledger_node.contract import SequencerClient

from .anchors import VerificationAnchors
from .journal import (
    JOURNAL_PAGE_SIZE,
    JOURNAL_SCAN_MAX_PAGES,
    CoverageBreach,
    JournalTxItem,
    collapse_clock_advances,
    coverage_breach,
    format_amount,
    last_lien_payouts,
    matching_transactions,
    op_counts_by_checkpoint,
    scan_journal,
    summarize_journal,
)
from .readers import RetiredWriter, collect_hooks, unavailable_status, verified_retirement
from .security import install_security
from .verification import block_sequence, signature_rows, tampered_checkpoint, tampered_vote, verify_block

_PACKAGE_DIR = Path(__file__).resolve().parent
_JOURNAL_PAGE_SIZE = JOURNAL_PAGE_SIZE
_JOURNAL_SCAN_MAX_PAGES = JOURNAL_SCAN_MAX_PAGES
_JOURNAL_OP_FILTERS: tuple[LedgerOp, ...] = (
    LedgerOp.HOLD_OPEN,
    LedgerOp.HOLD_SETTLE,
    LedgerOp.HOLD_RELEASE,
    LedgerOp.HOLD_DISPOSE,
    LedgerOp.HOLD_REFUND_BREACH,
)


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
        title="WWAA Inspector — local review view of the working concept",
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

    def read_node(node: str, call: Any) -> Any:
        try:
            return upstream(call)
        except HTTPException as exc:
            # A live but invalid reader response must still fail the inspection.
            if exc.status_code != 503 or not isinstance(exc.__cause__, (httpx.TransportError, OSError)):
                raise
            retirement = upstream(lambda: verified_retirement(ledger, anchors, node))
            if retirement is None:
                raise
            return retirement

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

    def journal(after_seq: str | None = None, *, op: LedgerOp | None = None) -> Any:
        if op is None:
            return upstream(
                lambda: ledger.get_ledger_journal(after_seq=after_seq, limit=_JOURNAL_PAGE_SIZE)
            )
        return upstream(
            lambda: ledger.get_ledger_journal(after_seq=after_seq, limit=_JOURNAL_PAGE_SIZE, op=op)
        )

    def read_breach(hold_id: str) -> CoverageBreach | None:
        try:
            return coverage_breach(upstream(lambda: ledger.get_ledger_hold(hold_id)))
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
            # The page itself exists. What is missing is a hold that its transactions name.
            detail = "A hold that this page names was not found, so its coverage cannot be shown"
            raise HTTPException(status_code=503, detail=detail) from exc

    def coverage_breaches(entries: Iterable[Any]) -> dict[str, CoverageBreach]:
        """Find the transactions that closed a hold with less than it owed.

        The operation name and the postings do not show it: a breach has the same
        operations as a full payment. The hold itself carries the open claims.
        """
        found = {}
        for hold_id, (_seq, epoch, tx_id) in last_lien_payouts(entries).items():
            breach = read_breach(hold_id)
            if breach is not None and breach.closed_epoch == epoch:
                found[tx_id] = breach
        return found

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
            {
                "page": page,
                "summary": summarize_journal(page.entries),
                "breaches": coverage_breaches(page.entries),
            },
        )

    @app.get("/ledger/journal", include_in_schema=False)
    def journal_page(
        request: Request,
        after_seq: str | None = Query(default=None),
        order: Literal["newest", "oldest"] | None = Query(default=None),
        op: LedgerOp | None = Query(default=None),
        page: int = Query(default=1, ge=1),
    ) -> Response:
        effective_order: Literal["newest", "oldest"] = (
            order if order is not None else ("oldest" if after_seq is not None else "newest")
        )
        selected_op = op.value if op is not None else None
        if effective_order == "oldest":
            response_page = journal(after_seq, op=op)
            items = collapse_clock_advances(response_page.entries, newest_first=False)
            summary = summarize_journal(response_page.entries)
            has_more = bool(response_page.has_more and response_page.next_after_seq is not None)
            next_after_seq = response_page.next_after_seq if has_more else None
            has_prev = False
            scan_truncated = False
        else:
            scan = scan_journal(
                lambda cursor: journal(cursor, op=op),
                max_pages=_JOURNAL_SCAN_MAX_PAGES,
            )
            all_items = collapse_clock_advances(scan.entries, newest_first=True)
            start = (page - 1) * _JOURNAL_PAGE_SIZE
            end = start + _JOURNAL_PAGE_SIZE
            items = all_items[start:end]
            displayed_entries = [item.entry for item in items if isinstance(item, JournalTxItem)]
            summary = summarize_journal(displayed_entries)
            has_more = end < len(all_items)
            next_after_seq = None
            has_prev = page > 1
            scan_truncated = scan.truncated

        return render(
            request,
            "journal.html",
            "journal",
            {
                "items": items,
                "breaches": coverage_breaches(
                    item.entry for item in items if isinstance(item, JournalTxItem)
                ),
                "summary": summary,
                "order": effective_order,
                "selected_op": selected_op,
                "op_filters": tuple(item.value for item in _JOURNAL_OP_FILTERS),
                "page_num": page,
                "has_more": has_more,
                "has_prev": has_prev,
                "next_after_seq": next_after_seq,
                "scan_truncated": scan_truncated,
                "scan_max_rows": _JOURNAL_SCAN_MAX_PAGES * _JOURNAL_PAGE_SIZE,
            },
        )

    @app.get("/blocks", include_in_schema=False)
    def blocks(request: Request) -> Response:
        health = upstream(ledger.get_healthz)
        latest_seq = parse_index(health.latest_checkpoint_seq)
        rows = [checkpoint(seq) for seq in range(latest_seq + 1)]
        scan = scan_journal(journal, max_pages=_JOURNAL_SCAN_MAX_PAGES)
        op_counts = op_counts_by_checkpoint(scan.entries)
        breaches = coverage_breaches(scan.entries)
        breaches_by_checkpoint: dict[str, list[CoverageBreach]] = {}
        for entry in scan.entries:
            breach = breaches.get(entry["transaction"]["tx_id"])
            if breach is not None:
                breaches_by_checkpoint.setdefault(str(entry["checkpoint_seq"]), []).append(breach)
        block_rows = []
        for block in reversed(rows):
            seq = block_sequence(block)
            block_rows.append(
                {
                    "block": block,
                    "seq": seq,
                    "is_latest": seq == latest_seq,
                    "epoch": block["body"]["epoch"],
                    "op_counts": op_counts.get(seq, ()),
                    "breaches": breaches_by_checkpoint.get(str(seq), ()),
                    "scan_incomplete": scan.truncated
                    and (scan.max_checkpoint_seq is None or seq >= scan.max_checkpoint_seq),
                }
            )
        return render(
            request,
            "blocks.html",
            "blocks",
            {
                "blocks": block_rows,
                "latest_seq": latest_seq,
                "scan_truncated": scan.truncated,
                "scan_max_rows": _JOURNAL_SCAN_MAX_PAGES * _JOURNAL_PAGE_SIZE,
            },
        )

    @app.get("/blocks/{seq}", include_in_schema=False)
    def block_page(request: Request, seq: int = RoutePath(ge=0)) -> Response:
        block, previous = checkpoint_with_previous(seq)
        report = verify_block(block, previous=previous, anchors=app.state.anchors)
        scan = scan_journal(
            journal,
            max_pages=_JOURNAL_SCAN_MAX_PAGES,
            target_checkpoint_seq=seq,
        )
        block_items = collapse_clock_advances(scan.entries, newest_first=False)
        return render(
            request,
            "block.html",
            "blocks",
            {
                "block": block,
                "report": report,
                "signatures": signature_rows(block),
                "validator_set": app.state.anchors.validator_set if app.state.anchors else None,
                "block_items": block_items,
                "breaches": coverage_breaches(scan.entries),
                "block_tx_count": len(scan.entries),
                "scan_truncated": scan.truncated,
                "scan_max_rows": _JOURNAL_SCAN_MAX_PAGES * _JOURNAL_PAGE_SIZE,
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
        response = read_node(node, lambda: client.get_inspect_flow(limit=200))
        if isinstance(response, RetiredWriter):
            return render(request, "retired.html", "flow", {"retired": response})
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
        response = read_node(node, lambda: client.get_inspect_spine(limit=200))
        if isinstance(response, RetiredWriter):
            return render(request, "retired.html", "spine", {"retired": response})
        classes = sorted({entry.spine_class for entry in response.revisions})
        return render(
            request,
            "spine.html",
            "spine",
            {"spine": response, "classes": classes},
        )

    @app.get("/royalty/{utilization_event_id}", include_in_schema=False)
    def royalty(request: Request, utilization_event_id: str) -> Response:
        scan = scan_journal(journal, max_pages=_JOURNAL_SCAN_MAX_PAGES)
        if scan.truncated:
            raise HTTPException(
                status_code=503,
                detail="Journal scan limit reached before the fee split could be established",
            )
        matches = matching_transactions(scan.entries, utilization_event_id)
        summary = summarize_journal(matches)
        return render(
            request,
            "royalty.html",
            "royalty",
            {
                "event_id": utilization_event_id,
                "entries": matches,
                "summary": summary,
                "breaches": coverage_breaches(matches),
            },
        )

    @app.get("/effects", include_in_schema=False)
    def effects(request: Request) -> Response:
        responses, retired, breaches = {}, [], {}
        for node_id, client in sorted(readers.items()):
            record = read_node(node_id, client.get_inspect_effects)
            if isinstance(record, RetiredWriter):
                retired.append(record)
            else:
                responses[node_id] = record
                breaches[node_id] = [
                    breach
                    for hold in record.summary["holds"]
                    if hold["state"] == "COVERAGE_BREACH"
                    and (breach := read_breach(hold["hold_id"])) is not None
                ]
        return render(
            request,
            "effects.html",
            "effects",
            {"responses": responses, "retirements": retired, "breaches": breaches},
        )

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
        asset = _PACKAGE_DIR / "static" / "vendor" / "htmx.min.js"
        if not asset.is_file():
            raise HTTPException(status_code=503, detail="Vendored polling asset is unavailable")
        return FileResponse(asset, media_type="text/javascript")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> RedirectResponse:
        return RedirectResponse(url="/static/icon.svg", status_code=307)

    app.mount("/static", StaticFiles(directory=_PACKAGE_DIR / "static"), name="static")
    return app
