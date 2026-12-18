# ruff: noqa: UP006, UP031, UP035, UP045
"""Rule 10: join signer envelope audits to the node's gate decisions."""
from __future__ import annotations

import json
from typing import Dict, List, Optional, Tuple

from tools.stack_probe import snippets
from tools.stack_probe.access import AccessError, StackAccess
from tools.stack_probe.core import (
    NOT_RUN,
    StackProbeOptions,
    exec_json,
    failures,
    listener_port,
    outcome,
    running_containers,
    signer_pairs,
)

ENVELOPE_OP = "SIGN_WWAP_ENVELOPE"
SOCKET_OPERATIONS = {
    "delegate": {
        "SIGN_DISPATCH",
        "SIGN_WWAP_ENVELOPE",
        "SIGN_CHILD_MANDATE",
        "PREPARE_ROTATION",
        "APPLY_POLICY_UPDATE",
        "GET_PUBLIC",
        "GET_STATS",
    },
    "adjudicator": {"SIGN_SPINE_DECISION", "GET_PUBLIC", "GET_STATS"},
    "kem": {"KEM_DECAPSULATE", "GET_PUBLIC", "GET_STATS"},
}


def _options(options: Optional[StackProbeOptions]) -> StackProbeOptions:
    return options if options is not None else StackProbeOptions()


def _node_and_flow(access: StackAccess, manifest: Dict, inspector: Dict, node: str, opts: StackProbeOptions):
    service = (manifest.get("services") or {}).get(node) or {}
    port = None
    for item in service.get("endpoints") or []:
        for listener in item.get("listeners") or []:
            if listener.get("name") == "wwap":
                port = listener_port(listener, opts)
    if port is None:
        return None, "%s has no mesh listener" % node
    container = str(inspector.get("Name") or "").lstrip("/")
    url = "http://%s:%d/inspect/v1/flow?limit=500" % (node, port)
    answer, error = exec_json(access, container, snippets.HTTP, {"url": url, "method": "GET"})
    if error or not isinstance(answer, dict) or answer.get("status") != 200:
        return None, "%s flow via inspector returned %s (%s)" % (node, (answer or {}).get("status"), error)
    try:
        return json.loads(answer.get("body") or ""), None
    except ValueError:
        return None, "%s flow returned invalid JSON" % node


def _audit(access: StackAccess, signer: Dict) -> Tuple[Optional[List[Dict]], Optional[str]]:
    container = str(signer.get("Name") or "").lstrip("/")
    answer, error = exec_json(access, container, snippets.AUDIT)
    if error is None and isinstance(answer, dict):
        if answer.get("error"):
            return None, "signer audit read failed: %s" % answer["error"]
        entries = answer.get("entries")
        if isinstance(entries, list):
            return entries, None
    try:
        lines = access.container_logs(container)
    except AccessError as exc:
        return None, "%s; stdout fallback failed: %s" % (error, exc)
    entries = []
    for line in lines:
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and "op" in value and "result" in value:
            entries.append(value)
    if not entries:
        return None, "no readable audit file or JSON audit log lines"
    return entries, None


def _gate_allowed(entry: Dict) -> bool:
    """True for a gate ALLOW, including ruling 23's lost-ack record.

    Ruling 23 (docs/design/RULINGS.md): after a lost acknowledgement the node's
    own result is Decision INDETERMINATE, Sub-state PENDING, Stage UNKNOWN, and
    the gate allowed the draft and the signer signed it once. Stage UNKNOWN is
    reached only by DISPATCHED -LOSE_ACK-> UNKNOWN
    (protocol/wwaa_core/wwap/operation.py:111). A gate INDETERMINATE (stage
    DRAFT, signer not invoked) does not match.
    """
    if entry.get("decision") == "ALLOW":
        return True
    return (
        entry.get("decision") == "INDETERMINATE"
        and entry.get("signer_invoked") is True
        and entry.get("stage") == "UNKNOWN"
        and list(entry.get("reason_codes") or []) == ["EFFECT_UNKNOWN"]
    )


def allow_join(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    inspector = running.get("inspector")
    if inspector is None:
        return outcome(10, "signer.allow-join", NOT_RUN, "inspector is not running", opts)
    problems = []
    unavailable = []
    total_audits = 0
    total_allows = 0
    for signer_name, node in signer_pairs(manifest):
        if signer_name not in running or node not in running:
            unavailable.append("%s/%s not running" % (signer_name, node))
            continue
        flow, flow_error = _node_and_flow(access, manifest, inspector, node, opts)
        audits, audit_error = _audit(access, running[signer_name])
        if flow_error or audit_error:
            unavailable.append("%s: %s" % (signer_name, flow_error or audit_error))
            continue
        decisions = (flow or {}).get("entries") or []
        envelope_audits = [
            entry for entry in audits or []
            if entry.get("op") == ENVELOPE_OP and entry.get("result") == "SIGNED"
        ]
        total_audits += len(envelope_audits)
        if any(not entry.get("action_intent_digest") for entry in envelope_audits):
            unavailable.append("%s audit lacks action_intent_digest" % signer_name)
            continue
        if any(not entry.get("mandate_digest") for entry in envelope_audits):
            unavailable.append("%s audit lacks mandate_digest" % signer_name)
            continue
        by_digest = {}
        for entry in decisions:
            digest = entry.get("action_intent_digest")
            if digest:
                by_digest.setdefault(digest, []).append(entry)
        allows = [entry for entry in decisions if _gate_allowed(entry)]
        total_allows += len(allows)
        for audit in envelope_audits:
            digest = audit["action_intent_digest"]
            matches = [entry for entry in by_digest.get(digest, []) if _gate_allowed(entry)]
            denied = [
                entry for entry in by_digest.get(digest, [])
                if entry.get("decision") in ("DENY", "INDETERMINATE") and not _gate_allowed(entry)
            ]
            if denied:
                problems.append("%s audit %s has %s decision for %s" % (
                    signer_name, audit.get("seq"), denied[0]["decision"], digest))
            if len(matches) != 1:
                problems.append("%s audit seq %s digest %s has %d ALLOW decisions, expected 1" % (
                    signer_name, audit.get("seq"), digest, len(matches)))
        for decision in allows:
            digest = decision.get("action_intent_digest")
            count = sum(entry.get("action_intent_digest") == digest for entry in envelope_audits)
            if count != 1:
                problems.append("%s ALLOW operation %s digest %s has %d envelope audits, expected 1" % (
                    node, decision.get("operation_id"), digest, count))
        if len(envelope_audits) != len(allows):
            problems.append("%s/%s counts differ: %d envelope audits, %d ALLOW decisions" % (
                signer_name, node, len(envelope_audits), len(allows)))
    if problems:
        return failures(10, "signer.allow-join", problems, "", opts)
    if unavailable:
        return outcome(10, "signer.allow-join", NOT_RUN, "; ".join(unavailable[:20]), opts)
    return outcome(10, "signer.allow-join", "PASS", (
        "%d envelope audits with mandate digests join %d ALLOW decisions one-to-one" % (total_audits, total_allows)
    ), opts)


def socket_operations(access: StackAccess, manifest: Dict, options: Optional[StackProbeOptions] = None):
    opts = _options(options)
    running = running_containers(access)
    problems = []
    unavailable = []
    checked = 0
    for signer_name, _node in signer_pairs(manifest):
        if signer_name not in running:
            unavailable.append("%s not running" % signer_name)
            continue
        audits, error = _audit(access, running[signer_name])
        if error:
            unavailable.append("%s: %s" % (signer_name, error))
            continue
        for entry in audits or []:
            checked += 1
            socket_name = str(entry.get("socket") or "")
            operation = str(entry.get("op") or "")
            if operation in ("PEER_UID_REJECTED", "MALFORMED_FRAME"):
                continue
            allowed = SOCKET_OPERATIONS.get(socket_name)
            if allowed is None or operation not in allowed:
                problems.append("%s audit seq %s: operation %s is not allowed on %s socket" % (
                    signer_name, entry.get("seq"), operation, socket_name or "unknown"))
    if problems:
        return failures(10, "signer.socket-operations", problems, "", opts)
    if unavailable:
        return outcome(10, "signer.socket-operations", NOT_RUN, "; ".join(unavailable), opts)
    return outcome(10, "signer.socket-operations", "PASS", "%d audit operations match socket allow-lists" % checked, opts)
