"""Mandate chain and attenuation verification using real post-quantum signatures.

Spec alignment and PoC departures:
- Signature verification uses pure FIPS 205 SLH-DSA via
  ``wwaa_core.crypto_pq.public.verify`` under context ``b"wwaa-poc/v1"``
  (Review U-01, U-05; never imports ``crypto_pq.secret``).
- Algorithm suite, enrolled keys, and active policy epoch come exclusively
  from the caller-supplied block-attested ``AccountStateSnapshot``
  (spec p.576, Review U-07, U-09).
- Sub-agent mandate attenuation is a PoC extension beyond WWAA v5.3
  (Appendix D.5, modelled on RGT-005/007 pp.108-109 and RES-010 p.375).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, parse_amount, parse_hex, parse_index
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import SUITES, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates._pending_contract import normalize_per_action_limits
from wwaa_core.mandates.builder import (
    CHILD_MANDATE_SCHEMA,
    CHILD_MANDATE_TYPE,
    CHILD_SIGN_SUITE,
    ROOT_MANDATE_SCHEMA,
    ROOT_MANDATE_TYPE,
    ROOT_SIGN_SUITE,
    key_id_for_record,
    keyset_commitment,
    mandate_digest,
    mandate_type_id,
)
from wwaa_core.mandates.models import (
    AccountStateSnapshot,
    MandateVerificationResult,
    SignedMandate,
)
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignPurpose


def _append_unique(reasons: list[ReasonCode], code: ReasonCode) -> None:
    if code not in reasons:
        reasons.append(code)


def audience_permits(mandate_audience: str, target_audience: str) -> bool:
    """Return True when ``target_audience`` is equal to or a colon-delimited narrowing of ``mandate_audience``.

    Using colon-delimited hierarchical narrowing guarantees transitivity and
    prevents accidental prefix widening (e.g. ``aud-1`` does not match ``aud-10``).
    """
    return target_audience == mandate_audience or target_audience.startswith(mandate_audience + ":")


def asset_limits_map(rows: Sequence[Mapping[str, Any]]) -> dict[str, int] | None:
    """Convert ``per_asset_limits`` / ``fee_limits`` rows to ``{asset_id: int}``.

    Returns ``None`` if a duplicate ``asset_id`` is encountered.
    """
    out: dict[str, int] = {}
    for row in rows:
        asset_id = row["asset_id"]
        if asset_id in out:
            return None
        out[asset_id] = parse_amount(row["max_amount"])
    return out


def mandate_per_action_limits(body: Mapping[str, Any]) -> dict[tuple[str, str], int] | None:
    """Extract ``per_action_limits`` from a mandate body as ``{(action_kind, asset_id): int}``.

    Returns ``{}`` when the optional key is absent. Returns ``None`` if a
    duplicate ``(action_kind, asset_id)`` pair is encountered.
    """
    rows = body.get("per_action_limits")
    if rows is None:
        return {}
    out: dict[tuple[str, str], int] = {}
    for row in rows:
        key = (str(row["action_kind"]), str(row["asset_id"]))
        if key in out:
            return None
        out[key] = parse_amount(row["max_amount"])
    return out


def _merge_per_action_caps(
    body_caps: Mapping[tuple[str, str], int],
    side_caps: Mapping[tuple[str, str], int],
) -> dict[tuple[str, str], int]:
    """Merge body and optional side-map caps conservatively (min cap wins)."""
    merged = dict(body_caps)
    for key, val in side_caps.items():
        if key in merged:
            merged[key] = min(merged[key], val)
        else:
            merged[key] = val
    return merged


def check_attenuation(
    parent: Mapping[str, Any],
    child: Mapping[str, Any],
    *,
    parent_per_action_limits: Mapping[tuple[str, str], int | str] | None = None,
    child_per_action_limits: Mapping[tuple[str, str], int | str] | None = None,
) -> tuple[ReasonCode, ...]:
    """Verify that ``child`` strictly narrows (never widens) ``parent`` across every dimension.

    Dimensions checked (Appendix D.5, RGT-005/007 pp.108-109):
    - principal equality (``PRINCIPAL_MISMATCH`` if different)
    - parent digest binding
    - delegation depth (parent depth >= 1 and child depth < parent depth)
    - allowed actions (subset)
    - recipient rules (subset)
    - purpose rules (subset)
    - data scope (subset)
    - tool bindings (subset)
    - audience (equal or colon-delimited sub-audience)
    - per-asset limits, fee limits, and optional per-action limits (subset of assets, <= parent cap)
    - expiry (child expires_at <= parent expires_at)
    - policy_digest, budget_authority_id, refund_rule_digest (equal)
    - budget window_epochs (<= parent)
    - pinned procedure_digest, runtime_profile_digest, challenge_policy (preserved if set on parent)
    """
    reasons: list[ReasonCode] = []
    try:
        parent_type = mandate_type_id(parent)
        child_type = mandate_type_id(child)
        validated_parent = validate(parent_type, dict(parent))
        validated_child = validate(child_type, dict(child))
    except (ValueError, SchemaError, CanonicalError):
        return (ReasonCode.UNTYPED_PROPOSAL,)

    if child_type != CHILD_MANDATE_TYPE:
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if validated_child["principal_id"] != validated_parent["principal_id"]:
        _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)

    expected_parent_digest = digest_text(record_digest(parent_type, validated_parent))
    if validated_child["attenuation"]["parent_mandate_digest"] != expected_parent_digest:
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    parent_depth = parse_index(validated_parent["attenuation"]["depth_remaining"])
    child_depth = parse_index(validated_child["attenuation"]["depth_remaining"])
    if parent_depth == 0 or child_depth >= parent_depth:
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if not set(validated_child["allowed_actions"]).issubset(set(validated_parent["allowed_actions"])):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if not set(validated_child["recipient_rules"]).issubset(set(validated_parent["recipient_rules"])):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if not set(validated_child["purpose_rules"]).issubset(set(validated_parent["purpose_rules"])):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if not set(validated_child["data_scope"]).issubset(set(validated_parent["data_scope"])):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if not set(validated_child["tool_bindings"]).issubset(set(validated_parent["tool_bindings"])):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if not audience_permits(validated_parent["audience"], validated_child["audience"]):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    parent_assets = asset_limits_map(validated_parent["per_asset_limits"])
    child_assets = asset_limits_map(validated_child["per_asset_limits"])
    if parent_assets is None or child_assets is None:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    else:
        for asset_id, child_cap in child_assets.items():
            if asset_id not in parent_assets or child_cap > parent_assets[asset_id]:
                _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    parent_fees = asset_limits_map(validated_parent["fee_limits"])
    child_fees = asset_limits_map(validated_child["fee_limits"])
    if parent_fees is None or child_fees is None:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    else:
        for asset_id, child_fee_cap in child_fees.items():
            if asset_id not in parent_fees or child_fee_cap > parent_fees[asset_id]:
                _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    parent_body_act = mandate_per_action_limits(validated_parent)
    child_body_act = mandate_per_action_limits(validated_child)
    if parent_body_act is None or child_body_act is None:
        _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
    else:
        try:
            p_side = normalize_per_action_limits(parent_per_action_limits)
            c_side = normalize_per_action_limits(child_per_action_limits)
        except (ValueError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
        else:
            p_act = _merge_per_action_caps(parent_body_act, p_side)
            c_act = _merge_per_action_caps(child_body_act, c_side)
            if (p_act or c_act) and parent_assets is not None and child_assets is not None:
                _check_per_action_attenuation(
                    reasons,
                    validated_parent=validated_parent,
                    validated_child=validated_child,
                    parent_assets=parent_assets,
                    child_assets=child_assets,
                    parent_action_caps=p_act,
                    child_action_caps=c_act,
                )

    if parse_index(validated_child["expires_at"]) > parse_index(validated_parent["expires_at"]):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if validated_child["policy_digest"] != validated_parent["policy_digest"]:
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    if validated_child["budget_authority_id"] != validated_parent["budget_authority_id"]:
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    p_win = validated_parent["budget_window_and_refund_rule"]
    c_win = validated_child["budget_window_and_refund_rule"]
    if parse_index(c_win["window_epochs"]) > parse_index(p_win["window_epochs"]):
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)
    if c_win["refund_rule_digest"] != p_win["refund_rule_digest"]:
        _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    for pinned_field in ("procedure_digest", "runtime_profile_digest", "challenge_policy"):
        parent_val = validated_parent[pinned_field]
        if parent_val is not None and validated_child[pinned_field] != parent_val:
            _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)

    return tuple(reasons)


def _check_per_action_attenuation(
    reasons: list[ReasonCode],
    *,
    validated_parent: Mapping[str, Any],
    validated_child: Mapping[str, Any],
    parent_assets: Mapping[str, int],
    child_assets: Mapping[str, int],
    parent_action_caps: Mapping[tuple[str, str], int],
    child_action_caps: Mapping[tuple[str, str], int],
) -> None:
    child_actions = set(validated_child["allowed_actions"])
    parent_actions = set(validated_parent["allowed_actions"])
    for (action_kind, asset_id), child_cap in child_action_caps.items():
        if action_kind not in parent_actions or asset_id not in parent_assets:
            _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)
            continue
        parent_effective = parent_action_caps.get((action_kind, asset_id), parent_assets[asset_id])
        if child_cap > parent_effective:
            _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)
        if asset_id in child_assets and child_cap > child_assets[asset_id]:
            _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)
    for (action_kind, asset_id), parent_cap in parent_action_caps.items():
        if action_kind in child_actions and asset_id in child_assets:
            child_effective = child_action_caps.get((action_kind, asset_id), child_assets[asset_id])
            if child_effective > parent_cap:
                _append_unique(reasons, ReasonCode.DELEGATION_WIDENING)


def verify_signature_block(
    sig_block: Mapping[str, Any],
    *,
    expected_purpose: SignPurpose,
    expected_payload_digest: str,
    expected_suite: str,
    key_record: Mapping[str, Any],
    expected_key_id: str | None = None,
) -> tuple[ReasonCode, ...]:
    """Cryptographically verify a detached ``signature.block`` against an enrolled ``key`` record.

    The verification suite is taken from the enrolled ``key_record`` (Review U-07),
    never trusted from the envelope or signature block alone.
    """
    reasons: list[ReasonCode] = []
    try:
        validated_sig = validate("signature.block", dict(sig_block))
    except (ValueError, SchemaError, CanonicalError):
        return (ReasonCode.UNTYPED_PROPOSAL,)

    try:
        validated_key = validate("key", dict(key_record))
        computed_key_id = key_id_for_record(validated_key)
    except (ValueError, SchemaError, CanonicalError):
        return (ReasonCode.KEY_NOT_IN_KEYSET,)

    enrolled_suite = validated_key["suite_id"]
    if expected_key_id is not None and computed_key_id != expected_key_id:
        _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
    if validated_sig["key_id"] != computed_key_id:
        _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
    if enrolled_suite != expected_suite:
        _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
    if validated_sig["alg"] != enrolled_suite or validated_sig["ctx"]["suite_id"] != enrolled_suite:
        _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    ctx = validated_sig["ctx"]
    if ctx["purpose"] != expected_purpose.value:
        _append_unique(reasons, ReasonCode.GRANT_RESTRICTED)
    if ctx["payload_digest"] != expected_payload_digest:
        _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

    if reasons:
        return tuple(reasons)

    try:
        pk_bytes = parse_hex(validated_key["public_key"])
        sig_bytes = parse_hex(validated_sig["sig"])
        ctx_bytes = dumps(ctx)
    except (ValueError, CanonicalError):
        return (ReasonCode.EVIDENCE_SIGNATURE_INVALID,)

    expected_sig_len = int(SUITES[enrolled_suite]["signature_bytes"])
    if len(sig_bytes) != expected_sig_len:
        return (ReasonCode.EVIDENCE_SIGNATURE_INVALID,)

    if not pq_verify(enrolled_suite, pk_bytes, ctx_bytes, sig_bytes):
        return (ReasonCode.EVIDENCE_SIGNATURE_INVALID,)
    return ()


def _key_matches_binding(binding: str | frozenset[str], key_id: str) -> bool:
    if isinstance(binding, str):
        return binding == key_id
    return key_id in binding


def resolve_delegate_binding(
    delegate_id: str,
    delegate_bindings: Mapping[str, str | frozenset[str]],
    known_keys: Mapping[str, Mapping[str, Any]],
    *,
    delegate_key_id: str | None = None,
) -> str | frozenset[str] | None:
    """Resolve a mandate's delegate to bound key id(s) (Ruling 16 / Finding 20).

    Checks, in order:
    1. Explicit ``delegate_key_id`` carried on the mandate body (Ruling 16).
    2. ``delegate_bindings[delegate_id]`` from the attested account snapshot.
    3. Direct 128-hex digest ``delegate_id`` when ``s512:<delegate_id>`` is in
       ``known_keys``.
    Returns ``None`` for any unbound label.
    """
    if isinstance(delegate_key_id, str) and delegate_key_id:
        return delegate_key_id
    binding = delegate_bindings.get(delegate_id)
    if binding is not None:
        return binding
    if len(delegate_id) == 128:
        candidate = f"s512:{delegate_id}"
        if candidate in known_keys:
            return candidate
    return None


def _resolve_ledger_epoch(
    ledger_epoch: int | None,
    current_epoch: int | None,
) -> int:
    """Resolve ``ledger_epoch`` or its backwards-compatible ``current_epoch`` alias."""
    if ledger_epoch is not None and current_epoch is not None:
        if ledger_epoch != current_epoch:
            raise ValueError("ledger_epoch and current_epoch alias disagree")
        return ledger_epoch
    if ledger_epoch is not None:
        return ledger_epoch
    if current_epoch is not None:
        return current_epoch
    raise TypeError("ledger_epoch (or current_epoch alias) is required")


def verify_mandate_chain(
    chain: Sequence[SignedMandate],
    snapshot: AccountStateSnapshot,
    *,
    ledger_epoch: int | None = None,
    current_epoch: int | None = None,
    check_policy_freshness: bool = True,
    per_action_limits: Mapping[str, Mapping[tuple[str, str], int | str]] | None = None,
) -> MandateVerificationResult:
    """Verify a root-to-leaf mandate chain against a block-attested ``AccountStateSnapshot``.

    Epoch separation:
    - ``ledger_epoch`` (alias ``current_epoch``) is the ledger's logical clock
      (counted in hours). It is compared ONLY with mandate ``expires_at`` and
      signed-context ``validity_and_fence`` (``not_before``, ``expires_at``).
    - ``policy_epoch`` is the account's monotonic policy counter read from
      ``snapshot.policy_state`` and ``snapshot.keyset``. It is compared ONLY
      against each signature context's ``policy_epoch`` (never ``ledger_epoch``).

    When ``check_policy_freshness`` is ``False`` (used by the gate when the status
    watermark is stale), structural, cryptographic, and attenuation checks still
    run, but policy-epoch/keyset revocation checks are withheld so stale state
    yields ``INDETERMINATE (STALE)`` rather than a false ``DENY`` (spec p.111, CRY-034).
    """
    resolved_ledger_epoch = _resolve_ledger_epoch(ledger_epoch, current_epoch)
    if (
        isinstance(resolved_ledger_epoch, bool)
        or not isinstance(resolved_ledger_epoch, int)
        or resolved_ledger_epoch < 0
    ):
        return MandateVerificationResult(
            valid=False,
            reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
            mandate_digests=(),
        )
    reasons: list[ReasonCode] = []
    if not chain:
        return MandateVerificationResult(
            valid=False,
            reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
            mandate_digests=(),
        )

    try:
        policy_state = validate("account.policy_state", dict(snapshot.policy_state))
        keyset = validate("keyset", dict(snapshot.keyset))
    except (ValueError, SchemaError, CanonicalError):
        return MandateVerificationResult(
            valid=False,
            reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
            mandate_digests=(),
        )

    if (
        keyset["account_id"] != policy_state["account_id"]
        or keyset["policy_epoch"] != policy_state["policy_epoch"]
        or keyset_commitment(keyset) != policy_state["keyset_commitment"]
    ):
        return MandateVerificationResult(
            valid=False,
            reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
            mandate_digests=(),
        )

    validated_bodies: list[dict[str, Any]] = []
    digests: list[str] = []
    action_caps_by_digest = per_action_limits or {}

    for idx, signed_mandate in enumerate(chain):
        if not isinstance(signed_mandate, SignedMandate):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return MandateVerificationResult(False, tuple(reasons), tuple(digests))

        expected_schema = ROOT_MANDATE_SCHEMA if idx == 0 else CHILD_MANDATE_SCHEMA
        expected_type = ROOT_MANDATE_TYPE if idx == 0 else CHILD_MANDATE_TYPE
        raw_body = signed_mandate.body
        raw_sig = signed_mandate.signature
        if not isinstance(raw_body, Mapping) or raw_body.get("schema") != expected_schema:
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return MandateVerificationResult(False, tuple(reasons), tuple(digests))

        try:
            body = validate(expected_type, dict(raw_body))
            sig_block = validate("signature.block", dict(raw_sig))
        except (ValueError, SchemaError, CanonicalError):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)
            return MandateVerificationResult(False, tuple(reasons), tuple(digests))

        if (
            asset_limits_map(body["per_asset_limits"]) is None
            or asset_limits_map(body["fee_limits"]) is None
            or mandate_per_action_limits(body) is None
        ):
            _append_unique(reasons, ReasonCode.UNTYPED_PROPOSAL)

        m_digest = mandate_digest(body)
        validated_bodies.append(body)
        digests.append(m_digest)

        ctx = sig_block["ctx"]
        issuer_key_id = body["attenuation"]["issuer_key_id"]
        sig_key_id = sig_block["key_id"]
        if issuer_key_id != sig_key_id:
            _append_unique(reasons, ReasonCode.EVIDENCE_SIGNATURE_INVALID)

        if body["principal_id"] != policy_state["account_id"] or ctx["account_id"] != body["principal_id"]:
            _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)

        if idx == 0:
            _verify_root_link(
                reasons,
                body=body,
                sig_block=sig_block,
                m_digest=m_digest,
                policy_state=policy_state,
                keyset=keyset,
                snapshot=snapshot,
                check_policy_freshness=check_policy_freshness,
            )
        else:
            parent_body = validated_bodies[idx - 1]
            parent_digest = digests[idx - 1]
            _verify_child_link(
                reasons,
                parent_body=parent_body,
                parent_digest=parent_digest,
                child_body=body,
                child_digest=m_digest,
                sig_block=sig_block,
                policy_state=policy_state,
                keyset=keyset,
                snapshot=snapshot,
                check_policy_freshness=check_policy_freshness,
                parent_per_action_limits=action_caps_by_digest.get(parent_digest),
                child_per_action_limits=action_caps_by_digest.get(m_digest),
            )

        if resolved_ledger_epoch >= parse_index(body["expires_at"]):
            _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)
        vf = ctx["validity_and_fence"]
        if resolved_ledger_epoch < parse_index(vf["not_before"]) or resolved_ledger_epoch >= parse_index(
            vf["expires_at"]
        ):
            _append_unique(reasons, ReasonCode.MANDATE_EXPIRED)

    leaf = validated_bodies[-1]
    leaf_delegate_key_id: str | None = None
    leaf_binding = resolve_delegate_binding(
        leaf["delegate_id"],
        snapshot.delegate_bindings,
        snapshot.keys,
        delegate_key_id=leaf.get("delegate_key_id"),
    )
    if leaf_binding is None:
        _append_unique(
            reasons,
            ReasonCode.KEY_NOT_IN_KEYSET if check_policy_freshness else ReasonCode.VERIFICATION_UNAVAILABLE,
        )
    elif isinstance(leaf_binding, str):
        leaf_delegate_key_id = leaf_binding
        if check_policy_freshness and leaf_binding not in keyset["delegate_key_ids"]:
            _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
    else:
        active_bound = [k for k in leaf_binding if k in keyset["delegate_key_ids"]]
        if active_bound:
            leaf_delegate_key_id = active_bound[0]
        elif check_policy_freshness:
            _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)

    return MandateVerificationResult(
        valid=len(reasons) == 0,
        reason_codes=tuple(reasons),
        mandate_digests=tuple(digests),
        effective_mandate=leaf,
        leaf_delegate_key_id=leaf_delegate_key_id,
    )


def _verify_root_link(
    reasons: list[ReasonCode],
    *,
    body: Mapping[str, Any],
    sig_block: Mapping[str, Any],
    m_digest: str,
    policy_state: Mapping[str, Any],
    keyset: Mapping[str, Any],
    snapshot: AccountStateSnapshot,
    check_policy_freshness: bool,
) -> None:
    sig_key_id = sig_block["key_id"]
    ctx = sig_block["ctx"]
    cold_root_id = keyset["cold_root_key_id"]

    if sig_key_id != cold_root_id:
        _append_unique(reasons, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)

    if check_policy_freshness:
        if (
            body["policy_digest"] != policy_state["active_policy_root"]
            or ctx["policy_epoch"] != policy_state["policy_epoch"]
        ):
            _append_unique(reasons, ReasonCode.POLICY_EPOCH_SUPERSEDED)
        if ctx["keyset_commitment"] != policy_state["keyset_commitment"]:
            _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)

    key_rec = snapshot.keys.get(sig_key_id)
    if key_rec is None:
        if sig_key_id == cold_root_id:
            _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
        else:
            _append_unique(reasons, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)
        return

    if key_rec.get("suite_id") != ROOT_SIGN_SUITE:
        _append_unique(reasons, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)

    sig_reasons = verify_signature_block(
        sig_block,
        expected_purpose=SignPurpose.ROOT_MANDATE,
        expected_payload_digest=m_digest,
        expected_suite=ROOT_SIGN_SUITE,
        key_record=key_rec,
        expected_key_id=sig_key_id,
    )
    for code in sig_reasons:
        if code is ReasonCode.KEY_NOT_IN_KEYSET and sig_key_id != cold_root_id:
            _append_unique(reasons, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT)
        else:
            _append_unique(reasons, code)


def _verify_child_link(
    reasons: list[ReasonCode],
    *,
    parent_body: Mapping[str, Any],
    parent_digest: str,
    child_body: Mapping[str, Any],
    child_digest: str,
    sig_block: Mapping[str, Any],
    policy_state: Mapping[str, Any],
    keyset: Mapping[str, Any],
    snapshot: AccountStateSnapshot,
    check_policy_freshness: bool,
    parent_per_action_limits: Mapping[tuple[str, str], int | str] | None,
    child_per_action_limits: Mapping[tuple[str, str], int | str] | None,
) -> None:
    sig_key_id = sig_block["key_id"]
    ctx = sig_block["ctx"]

    for code in check_attenuation(
        parent_body,
        child_body,
        parent_per_action_limits=parent_per_action_limits,
        child_per_action_limits=child_per_action_limits,
    ):
        _append_unique(reasons, code)

    if ctx["authority_id"] != parent_body["delegate_id"]:
        _append_unique(reasons, ReasonCode.PRINCIPAL_MISMATCH)

    parent_binding = resolve_delegate_binding(
        parent_body["delegate_id"],
        snapshot.delegate_bindings,
        snapshot.keys,
        delegate_key_id=parent_body.get("delegate_key_id"),
    )
    if parent_binding is None:
        _append_unique(
            reasons,
            ReasonCode.KEY_NOT_IN_KEYSET if check_policy_freshness else ReasonCode.VERIFICATION_UNAVAILABLE,
        )
    elif not _key_matches_binding(parent_binding, sig_key_id):
        _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)

    if check_policy_freshness:
        if (
            child_body["policy_digest"] != policy_state["active_policy_root"]
            or ctx["policy_epoch"] != policy_state["policy_epoch"]
        ):
            _append_unique(reasons, ReasonCode.POLICY_EPOCH_SUPERSEDED)
        if sig_key_id not in keyset["delegate_key_ids"]:
            _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
        if ctx["keyset_commitment"] != policy_state["keyset_commitment"]:
            _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)

    key_rec = snapshot.keys.get(sig_key_id)
    if key_rec is None:
        if check_policy_freshness:
            _append_unique(reasons, ReasonCode.KEY_NOT_IN_KEYSET)
        else:
            _append_unique(reasons, ReasonCode.VERIFICATION_UNAVAILABLE)
        return

    sig_reasons = verify_signature_block(
        sig_block,
        expected_purpose=SignPurpose.CHILD_MANDATE,
        expected_payload_digest=child_digest,
        expected_suite=CHILD_SIGN_SUITE,
        key_record=key_rec,
        expected_key_id=sig_key_id,
    )
    for code in sig_reasons:
        _append_unique(reasons, code)
