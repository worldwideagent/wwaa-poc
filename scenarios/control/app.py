"""FastAPI application factory for the WWAA-PoC demo control page.

Serves a single server-rendered page (Jinja2 with strict autoescape, vendored
htmx with Subresource Integrity, hand-written responsive CSS, docs routes off)
for running the demonstration:
- Forward-only demo clock (fixed positive steps only; no route or parameter can
  move the clock backwards).
- One-shot fault injection (drop next acknowledgement to demonstrate UNKNOWN
  and safe reconciliation).
- Act 3 exit drill (fence first client and export active state; the fenced node
  then exits by itself).
- Six red-team attack cards (RT1..RT6) showing expected vs observed outcomes
  with pass/fail marks.
- Session control journal (and notice that every use is also recorded in the
  ledger's journal).
- Prominent ON / OFF banner; when OFF, buttons are disabled and POST actions
  return 404 (PLAN.md Rule 14).

The control page belongs to the demo harness, never to the protocol plane and
never to an application. It never talks to an app and holds no app token.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import FastAPI, Form, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape

from scenarios.control.catalog import (
    ATTACK_ORDER,
    ATTACK_SPECS,
    build_clock_presets,
    compute_clock_delta,
)
from scenarios.control.config import ControlSettings
from scenarios.control.fixture_port import InMemoryControlPort
from scenarios.control.http_port import HttpControlPort
from scenarios.control.models import (
    AttackId,
    AttackResult,
    ClockState,
    ClockStepKey,
    ControlDisabledError,
    ControlPortError,
    FaultKind,
    FaultTarget,
)
from scenarios.control.port import ControlPort
from scenarios.control.security import (
    CSRF_FIELD_NAME,
    ControlSecurityMiddleware,
    attach_csrf_cookie,
    get_or_create_csrf_token,
    verify_csrf,
    verify_origin,
)

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = PACKAGE_DIR / "templates"
STATIC_DIR = PACKAGE_DIR / "static"

HTMX_INTEGRITY = "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg"

# Same decimal index shape the hook speaks. Anything else is refused so a
# notice query cannot be echoed into the page.
_EPOCH_QUERY_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})$")


def _submitted_basis_epoch(raw: str | None, live: int) -> int:
    """Epoch the clicked button was rendered against, or the live epoch if absent.

    A blank field is the same as a missing one (callers that predate the
    field). Anything else that is not a canonical index is refused.
    """
    if raw is None:
        return live
    text = raw.strip()
    if not text:
        return live
    if _EPOCH_QUERY_RE.fullmatch(text) is None:
        raise ValueError("basis epoch is not an index string")
    return int(text)

_STATIC_NOTICES: dict[str, tuple[str, str]] = {
    "clock_advanced": ("ok", "Demo clock advanced forward and recorded in the journal."),
    "fault_armed": (
        "ok",
        "Armed one-shot acknowledgement drop (next operation enters UNKNOWN until reconciled).",
    ),
    "exit_drill_started": (
        "ok",
        "First client fenced and bundle exported; the fenced node exits by itself.",
    ),
}


def _drill_notice(result: AttackResult) -> tuple[str, str]:
    spec = ATTACK_SPECS[result.attack_id]
    if result.status == "unavailable":
        return "error", f"{spec.code} · No result. {result.observed_outcome}"
    if result.status == "passed":
        return "ok", f"{spec.code} · PASS · {result.verdict}"
    return "error", f"{spec.code} · FAIL · {result.verdict}"


def format_clock_advance_notice(previous: int, current: int, clock: ClockState) -> str:
    """Sentence shared by the htmx board and the full-page redirect.

    The parenthetical names a milestone only when the new epoch is that
    milestone. Check-out is epoch 72 in Act 1; the hold limit is epoch 168.
    """
    hours = current - previous
    if current == clock.checkout_epoch:
        milestone = " (check-out)"
    elif current == clock.hold_limit_epoch:
        milestone = " (hold limit)"
    else:
        milestone = ""
    return f"Demo clock advanced forward · +{hours} h: epoch {previous} → {current}{milestone}"


def clock_notice_from_query(
    epoch_from: str | None,
    epoch_to: str | None,
    clock: ClockState,
) -> str | None:
    """Return the shared clock sentence, or None when ``from``/``to`` are refused.

    Both values must be canonical non-negative integers and the new epoch must
    be strictly later. A missing, signed, padded, or backwards pair keeps the
    generic notice.
    """
    if (
        epoch_from is None
        or epoch_to is None
        or _EPOCH_QUERY_RE.fullmatch(epoch_from) is None
        or _EPOCH_QUERY_RE.fullmatch(epoch_to) is None
    ):
        return None
    previous = int(epoch_from)
    current = int(epoch_to)
    if current <= previous:
        return None
    return format_clock_advance_notice(previous, current, clock)


def _resolve_notice(
    notice: str | None,
    epoch_from: str | None,
    epoch_to: str | None,
    clock: ClockState,
) -> tuple[str | None, str | None]:
    """Map a notice key to ``(kind, text)``, refining the clock notice when epochs parse."""
    pair = _STATIC_NOTICES.get(notice or "")
    if pair is None:
        return None, None
    kind, text = pair
    if notice == "clock_advanced":
        detailed = clock_notice_from_query(epoch_from, epoch_to, clock)
        if detailed is not None:
            text = detailed
    return kind, text


def _notice_location(notice_key: str, extra: dict[str, str] | None = None) -> str:
    """Build the post/redirect/get location. Extra pairs stay in insertion order."""
    pairs = [("notice", notice_key)]
    if extra:
        pairs.extend(extra.items())
    anchor = f"#{notice_key}" if notice_key in ATTACK_ORDER else ""
    return "/?" + urlencode(pairs) + anchor


def _build_jinja_env() -> Environment:
    """Create a strictly autoescaping Jinja2 environment."""
    return Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(
            enabled_extensions=("html", "htm", "xml"),
            default_for_string=True,
            default=True,
        ),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _resolve_port(port: ControlPort | None, settings: ControlSettings) -> ControlPort:
    if port is not None:
        return port
    if settings.endpoints.is_configured and settings.control_token:
        return HttpControlPort(
            endpoints=settings.endpoints,
            control_token=settings.control_token,
            timeout_seconds=settings.http_timeout_seconds,
        )
    return InMemoryControlPort.for_state(settings.fixture_state)


def create_app(
    port: ControlPort | None = None,
    *,
    settings: ControlSettings | None = None,
) -> FastAPI:
    """Create the FastAPI demo control application backed by ``port``."""
    resolved_settings = settings or ControlSettings()
    resolved_port = _resolve_port(port, resolved_settings)
    jinja_env = _build_jinja_env()

    app = FastAPI(
        title="WWAA-PoC Demo Control",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.port = resolved_port
    app.state.settings = resolved_settings
    app.state.jinja_env = jinja_env

    app.add_middleware(
        ControlSecurityMiddleware,
        allowed_origins=resolved_settings.allowed_origins,
    )
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def _build_context(
        *,
        csrf_token: str,
        notice_kind: str | None = None,
        notice_text: str | None = None,
        notice: str | None = None,
        epoch_from: str | None = None,
        epoch_to: str | None = None,
    ) -> dict[str, Any]:
        snapshot = resolved_port.get_snapshot()
        if notice_text is None and notice:
            if notice in ATTACK_ORDER:
                result = snapshot.attacks[notice]
                if result.status != "not_run":
                    notice_kind, notice_text = _drill_notice(result)
            elif not (notice == "exit_drill_started" and snapshot.live):
                notice_kind, notice_text = _resolve_notice(notice, epoch_from, epoch_to, snapshot.clock)
        attack_cards = [
            {
                "spec": ATTACK_SPECS[attack_id],
                "result": snapshot.attacks[attack_id],
            }
            for attack_id in ATTACK_ORDER
        ]
        clock_presets = build_clock_presets(
            snapshot.clock,
            controls_enabled=snapshot.controls_enabled,
        )
        return {
            "snapshot": snapshot,
            "clock_presets": clock_presets,
            "attack_cards": attack_cards,
            "guest_origin": resolved_settings.guest_origin,
            "nomad_origin": resolved_settings.nomad_origin,
            "passed_count": sum(r.status == "passed" for r in snapshot.attacks.values()),
            "csrf_token": csrf_token,
            "csrf_field_name": CSRF_FIELD_NAME,
            "htmx_integrity": HTMX_INTEGRITY,
            "notice_kind": notice_kind,
            "notice_text": notice_text,
        }

    def _render(
        template_name: str,
        context: dict[str, Any],
        status_code: int = 200,
    ) -> HTMLResponse:
        html = jinja_env.get_template(template_name).render(**context)
        return HTMLResponse(content=html, status_code=status_code)

    def _post_response(
        request: Request,
        *,
        csrf_token: str,
        notice_key: str,
        notice_kind: str,
        notice_text: str,
        notice_query: dict[str, str] | None = None,
    ) -> Response:
        if request.headers.get("hx-request") == "true":
            return _render(
                "partials/board.html",
                _build_context(
                    csrf_token=csrf_token,
                    notice_kind=notice_kind,
                    notice_text=notice_text,
                ),
            )
        return RedirectResponse(
            url=_notice_location(notice_key, notice_query),
            status_code=303,
        )

    def _require_post_guards(request: Request, csrf_field: str | None) -> str:
        verify_origin(request, resolved_settings.allowed_origins)
        return verify_csrf(request, csrf_field)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        """Liveness check for compose and topology smoke checks (Reference C1 section 3)."""
        return {"status": "ok", "service": "demo-control"}

    @app.get("/", response_class=HTMLResponse)
    def control_page(
        request: Request,
        notice: str | None = Query(default=None),
        epoch_from: str | None = Query(default=None, alias="from"),
        epoch_to: str | None = Query(default=None, alias="to"),
    ) -> HTMLResponse:
        """Render the single demo control page."""
        csrf_token, is_new = get_or_create_csrf_token(request)
        response = _render(
            "control.html",
            _build_context(
                csrf_token=csrf_token,
                notice=notice,
                epoch_from=epoch_from,
                epoch_to=epoch_to,
            ),
        )
        if is_new:
            attach_csrf_cookie(response, csrf_token)
        return response

    @app.get("/partials/board", response_class=HTMLResponse)
    def board_partial(request: Request) -> HTMLResponse:
        """Read-only partial refresh of the control board for htmx."""
        csrf_token, is_new = get_or_create_csrf_token(request)
        response = _render(
            "partials/board.html",
            _build_context(csrf_token=csrf_token),
        )
        if is_new:
            attach_csrf_cookie(response, csrf_token)
        return response

    @app.post("/v1/clock/advance", response_model=None)
    def advance_clock(
        request: Request,
        step: ClockStepKey = Form(...),
        basis_epoch: str | None = Form(default=None),
        csrf_field: str | None = Form(default=None, alias=CSRF_FIELD_NAME),
    ) -> Response:
        """Advance the demo ledger clock strictly forward by one of the fixed presets.

        ``basis_epoch`` is the epoch the button was rendered against. The hook
        key is derived from that epoch and the step, so a retry of the same
        button is a replay even after the log has moved on.
        """
        csrf_token = _require_post_guards(request, csrf_field)
        snapshot = resolved_port.get_snapshot()
        if not snapshot.controls_enabled:
            raise HTTPException(status_code=404, detail="Demo controls are OFF")
        try:
            basis = _submitted_basis_epoch(basis_epoch, snapshot.clock.epoch)
            basis_clock = snapshot.clock.model_copy(update={"epoch": basis})
            hours, reason = compute_clock_delta(step, basis_clock)
            result = resolved_port.advance_clock(
                hours,
                reason=reason,
                step=step,
                basis_epoch=basis,
            )
        except ControlDisabledError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ControlPortError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        # Milestones live on the clock the step was computed from. The notice
        # uses the epochs the port reported, which are also the redirect query.
        notice_text = format_clock_advance_notice(
            result.previous_epoch,
            result.current_epoch,
            snapshot.clock,
        )
        return _post_response(
            request,
            csrf_token=csrf_token,
            notice_key="clock_advanced",
            notice_kind="ok",
            notice_text=notice_text,
            notice_query={
                "from": str(result.previous_epoch),
                "to": str(result.current_epoch),
            },
        )

    @app.post("/v1/faults", response_model=None)
    def inject_fault(
        request: Request,
        fault: FaultKind = Form(default="drop_ack_once"),
        target_node: FaultTarget = Form(default="sam-node"),
        csrf_field: str | None = Form(default=None, alias=CSRF_FIELD_NAME),
    ) -> Response:
        """Arm the closed one-shot fault hook (drop next acknowledgement)."""
        csrf_token = _require_post_guards(request, csrf_field)
        if fault != "drop_ack_once":
            raise HTTPException(status_code=422, detail="Unsupported fault kind")
        try:
            result = resolved_port.inject_drop_ack_once(target_node=target_node)
        except ControlDisabledError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except ControlPortError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        return _post_response(
            request,
            csrf_token=csrf_token,
            notice_key="fault_armed",
            notice_kind="ok",
            notice_text=(
                f"Armed drop_ack_once on {result.target_node} "
                f"({result.ledger_journal_ref})."
            ),
        )

    @app.post("/v1/drills/exit", response_model=None)
    def start_exit_drill(
        request: Request,
        csrf_field: str | None = Form(default=None, alias=CSRF_FIELD_NAME),
    ) -> Response:
        """Fence the first client and trigger active-state export (fenced node exits itself)."""
        csrf_token = _require_post_guards(request, csrf_field)
        try:
            result = resolved_port.start_exit_drill()
        except ControlDisabledError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ControlPortError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        return _post_response(
            request,
            csrf_token=csrf_token,
            notice_key="exit_drill_started",
            notice_kind="ok",
            notice_text=(
                f"Exit drill started: {result.fenced_client} fenced at policy epoch "
                f"{result.policy_epoch} and exported; node exits by itself."
            ),
        )

    @app.post("/v1/redteam/{attack_id}", response_model=None)
    def run_redteam_attack(
        request: Request,
        attack_id: AttackId,
        csrf_field: str | None = Form(default=None, alias=CSRF_FIELD_NAME),
    ) -> Response:
        """Run one of the six red-team attacks (rt1..rt6) via the ControlPort."""
        csrf_token = _require_post_guards(request, csrf_field)
        try:
            result = resolved_port.run_attack(attack_id)
        except ControlDisabledError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except ControlPortError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        kind, message = _drill_notice(result)
        return _post_response(
            request,
            csrf_token=csrf_token,
            notice_key=attack_id,
            notice_kind=kind,
            notice_text=message,
        )

    return app
