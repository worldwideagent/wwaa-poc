"""OpenStay T17. One loopback controller, fresh isolated SDK process on every action."""

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
from html import escape
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

ROOT = Path(__file__).resolve().parents[1]
SDK = Path(os.environ.get("WWAA_SDK_DIR", ROOT / "run/wwaa-reference-v56")).resolve()
PINNED = json.loads((ROOT / "tools/ci/pins.json").read_text(encoding="utf-8"))["sdk"]["revision"]
LANES = ["ORDER", "INVENTORY", "PAYMENT", "EVIDENCE", "BUDGET", "CHOICE", "AGENTS"]
ACTIONS = {
    "start": "Book A · lose reply and request closure",
    "capture": "Deliver capture",
    "void": "Deliver void",
    "race": "Race capture and void",
    "deliver": "Deliver or replay payment",
    "refund6": "Request 6 back",
    "refund8": "Refund all 8",
    "remedy": "Deliver or replay refund",
    "agents": "I still need one stay · race B and C at 7",
    "free": "Race for one free stay",
    "dispatch": "Confirm need and dispatch winner",
    "replacement": "Deliver or replay replacement payment",
    "outage": "Pause payment channel",
    "restart": "Restart and resume",
}


class StepFailed(Exception):
    """A step did not run. The text says why and what to check."""


def git(*args):
    """Return what git prints about the SDK checkout, or None when it is not a Git checkout."""
    try:
        found = subprocess.run(
            ["git", "-C", str(SDK), *args], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return found.stdout.strip() if found.returncode == 0 else None


def checked_out():
    """Return the commit of the SDK checkout, or None when it is not a Git checkout."""
    return git("rev-parse", "HEAD")


def require_sdk():
    if not (SDK / "wwaa_core/commerce.py").is_file():
        raise StepFailed(
            f"No public SDK at {SDK}. Check out commit {PINNED} and set WWAA_SDK_DIR to it. See docs/design/T17.md."
        )


def require_pinned():
    """End unless the SDK is the pinned commit without changes. Another one can pass and still prove nothing."""
    require_sdk()
    found = checked_out()
    if found != PINNED:
        raise StepFailed(
            f"The SDK at {SDK} is at commit {found or 'unknown'}. tools/ci/pins.json names commit {PINNED}. "
            "Check out that commit. See docs/design/T17.md."
        )
    if git("status", "--porcelain", "--untracked-files=no") != "":
        raise StepFailed(f"The SDK at {SDK} has local changes, so it is not commit {PINNED}. See docs/design/T17.md.")


def step(directory, action):
    require_sdk()
    # Import only the external SDK in this subprocess. No Compose package or keys.
    proc = subprocess.run(
        [sys.executable, "-B", "-P", str(ROOT / "tools/t17_adapter.py"), str(directory), action],
        env={"PYTHONPATH": str(SDK), "PYTHONNOUSERSITE": "1", "PATH": os.defpath},
        cwd=directory,
        capture_output=True,
        text=True,
        timeout=35,
        check=False,
    )
    if proc.returncode:
        raise StepFailed(
            f"The step {action} failed with the SDK at commit {checked_out() or 'unknown'}. "
            f"This exercise was checked with commit {PINNED}. The step printed:\n{proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def render(v, token):
    def button(action):
        label = "Restore payment channel" if action == "outage" and v["outage"] else ACTIONS[action]
        return f'<button name="action" value="{action}">{label}</button>'

    buttons = ["start"]
    replacement = ""
    hint = "Reserve 8 of 100 test credits. Hold back the capture and both payment replies."
    if v["generation"]:
        buttons = ["capture", "void", "race", "outage", "restart"]
        hint = "Missing payment evidence. Choose a payment order, then deliver the owner reply."
        if v["held"]:
            buttons.append("deliver")
        if v["observed"] == "EFFECT_FINAL":
            hint = "The charge won. Choose an authorized refund before reserving a replacement."
            buttons.extend(["refund6", "refund8"] if not v["pending"] else [])
        if v["pending"] or v["observed"] == "EFFECT_REVERSED":
            buttons.append("remedy")
            if v["pending"]:
                hint = "The refund is still unobserved. Deliver its receipt to the broker."
        if v["generation"] == 1:
            buttons.extend(["agents", "free"])
            if v["status"] == "RELEASED":
                hint = "A is closed. Confirm one remaining stay and race the agents."
        elif v["sent"]:
            buttons.append("replacement")
            observed = v["replacement_observed"]
            replacement = f"<p>{escape(v['winner'])} · Payment seen by broker · {escape(observed)}</p>"
            if observed == "UNKNOWN":
                hint = f"Stay {v['winner']} dispatched. Deliver the replacement payment reply."
            else:
                hint = f"Stay {v['winner']} dispatched. Replay old evidence to check the budget."
        else:
            hint = f"Stay {v['winner']} reserved. Confirm the need again to send it."
            buttons.append("dispatch")
        if v["outage"]:
            hint = "Payment channel offline. Restore it and replay the missing evidence."
    timelines = ""
    for lane in LANES:
        lines = "".join(
            f"<li><small>{i:02}</small> {escape(text)}</li>"
            for i, (kind, text) in enumerate(v["events"], 1)
            if kind == lane
        )
        timelines += f"<section><h2>{lane.title()}</h2><ul>{lines or '<li>Waiting</li>'}</ul></section>"
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenStay · Payment race</title>
<style>
*{{box-sizing:border-box}}body{{font:16px/1.55 system-ui;color:#193e40;margin:0 auto;background:#f4f2ec;max-width:1100px;padding:1rem}}
h1{{font-size:clamp(2rem,5vw,3rem);line-height:1.1;margin:.8rem 0}}
h2{{font-size:1.1rem;margin:0}}b,small{{color:#8d4524}}small{{font-variant-numeric:tabular-nums}}
header,section{{border:1px solid #cdd6cf;border-radius:14px;background:white;padding:1.1rem}}
main,form{{display:grid;gap:.65rem;margin:1rem 0;grid-template-columns:repeat(auto-fit,minmax(min(100%,245px),1fr))}}
button{{background:#165957;color:white;border:0;border-radius:8px;min-height:48px;cursor:pointer;padding:.7rem;font:600 1rem/1.4 system-ui}}
button:hover{{background:#0c3938}}button:focus-visible{{outline:3px solid #cc6525}}
ul{{margin:.4rem 0 0;padding:0;list-style:none}}li{{padding:.45rem 0;border-top:1px solid #e4e6e0;overflow-wrap:anywhere}}
strong{{font-size:1.25rem}}p{{margin:.6rem 0}}
</style><b>OpenStay &nbsp; / &nbsp; CLS-T17</b><h1>Who won the payment race?</h1>
<p>Local proof of concept · separate simulated owners on one machine · no real money</p>
<header><strong>{v["available"]} credits available · generation {v["generation"]}</strong>
<p>A · {escape(v["status"])} &nbsp; Payment seen by broker · {escape(v["observed"])}</p>
<p>A charged {v["gross"]} · refunded {v["refund"]} · net {v["gross"] - v["refund"]} · budget used {100 - v["available"]}</p>
{replacement}
<b role="status">{escape(v["error"] or hint)}</b></header>
<form method="post"><input type="hidden" name="token" value="{token}">
{"".join(map(button, buttons))}</form>
<p>Numbers show the order of observations. A committed owner decision can still be missing at the broker.</p>
<main>{timelines}</main></html>"""


def serve(directory):
    token = secrets.token_urlsafe(32)
    lock = threading.Lock()
    view = step(directory, "inspect")
    api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @api.exception_handler(StepFailed)
    def failed(_request, exc):
        print(exc, file=sys.stderr, flush=True)
        return PlainTextResponse("This step failed. The terminal shows the reason.", status_code=500)

    @api.get("/")
    def home(request: Request):
        if request.headers.get("host") != host:
            raise HTTPException(403)
        return HTMLResponse(
            render(view, token),
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            },
        )

    @api.post("/")
    def act(request: Request, token_value: str = Form(alias="token"), action: str = Form()):
        nonlocal view
        if (
            request.headers.get("host") != host
            or request.headers.get("origin") != origin
            or action not in ACTIONS
            or not secrets.compare_digest(token.encode(), token_value.encode())
        ):
            raise HTTPException(403)
        with lock:
            view = step(directory, action)
        return RedirectResponse("/", status_code=303)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host = f"127.0.0.1:{sock.getsockname()[1]}"
        origin = f"http://{host}"
        print(f"Open {origin}/ · Ctrl+C discards this disposable fixture.", flush=True)
        uvicorn.run(api, fd=sock.fileno(), proxy_headers=False, access_log=False)


def check():
    for first, remedy, expected in [("void", None, 93), ("capture", "refund6", 91), ("race", "refund8", 93)]:
        with tempfile.TemporaryDirectory() as directory:

            def run(action, balance=None):
                v = step(directory, action)
                if v["error"] or (balance is not None and v["available"] != balance):
                    raise AssertionError((action, v["error"], v["available"], balance))
                return v

            run("start", 92)
            run(first, 92)
            run("outage")
            run("deliver", 92)
            run("restart", 92)
            if run("free", 92)["winner"]:
                raise AssertionError("premature free replacement")
            run("outage")
            observed = run("deliver")["observed"]
            if observed == "EFFECT_FINAL":
                if run("agents", 92)["winner"]:
                    raise AssertionError("unreversed payment")
                run(remedy, 92)
                # Capture can replay its earlier reply while a delayed void
                # reports a reversal. Neither delivers the remedy to the broker.
                run("race", 92)
                pending = run("deliver", 92)
                if not pending["pending"] or pending["observed"] != "EFFECT_FINAL":
                    raise AssertionError("replay replaced the original evidence")
                run("remedy", expected + 7)
                run("race", expected + 7)
                run("remedy", expected + 7)
            run("deliver", expected + 7)
            if not run("agents", expected)["winner"]:
                raise AssertionError("neither agent admitted")
            if first == "void":
                run("outage", expected)
            dispatched = run("dispatch", expected)
            if not dispatched["sent"]:
                raise AssertionError("dispatch missing")
            if first == "void":
                if 'value="replacement"' not in render(dispatched, "test"):
                    raise AssertionError("missing replacement payment control")
                for view in (dispatched, run("restart", expected), run("replacement", expected)):
                    if not view["outage"] or view["replacement_observed"] != "UNKNOWN":
                        raise AssertionError("replacement evidence crossed a paused channel")
                if run("outage", expected)["replacement_observed"] != "UNKNOWN":
                    raise AssertionError("restoring the channel delivered a reply implicitly")
                run("replacement", expected)
            elif dispatched["replacement_observed"] != "EFFECT_FINAL":
                raise AssertionError("replacement evidence missing on a working channel")
            if run("replacement", expected)["replacement_observed"] != "EFFECT_FINAL":
                raise AssertionError("replacement payment replay failed")
            run("capture", expected)
            run("deliver", expected)
            print("PASS", first, observed, expected, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args()
    try:
        require_pinned()
        if options.check:
            check()
        else:
            with tempfile.TemporaryDirectory() as session:
                serve(session)
    except StepFailed as failure:
        sys.exit(str(failure))
