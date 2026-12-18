"""Server-side checkpoint, quorum, and previous-link verification."""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import parse_hex, parse_index
from wwaa_core.crypto_pq.public import verify as public_verify
from wwaa_ledger.checkpoint import verify_checkpoint
from wwaa_ledger.quorum import SigningProfile

from .anchors import VerificationAnchors


@dataclass(frozen=True, slots=True)
class CheckResult:
    """One named verification check suitable for a reviewer-facing result table."""

    name: str
    passed: bool
    detail: str


_BODY_PLAIN_RESULT = (
    "The altered copy does not match what the validators signed, so it is rejected."
)


@dataclass(frozen=True, slots=True)
class VerificationReport:
    """Complete local verification outcome for an original or altered copy."""

    valid: bool
    tampered: bool
    profile: str
    checks: tuple[CheckResult, ...]
    tamper_kind: str = "none"
    rejected_votes: tuple[str, ...] = ()
    plain_result: str | None = None


def tampered_checkpoint(block: Mapping[str, Any]) -> dict[str, Any]:
    """Flip one history-root byte in a deep copy covered by the signed body digest."""
    altered = copy.deepcopy(dict(block))
    root = altered["body"]["history_root"]
    suite, encoded = root.split(":", 1)
    raw = bytearray(parse_hex(encoded))
    raw[0] ^= 1
    altered["body"]["history_root"] = f"{suite}:{raw.hex()}"
    return altered


def tampered_vote(block: Mapping[str, Any]) -> dict[str, Any]:
    """Flip one byte of the first detached vote in a deep copy."""
    altered = copy.deepcopy(dict(block))
    signature = altered["signatures"][0]["signature"]
    raw = bytearray(parse_hex(signature["sig"]))
    raw[0] ^= 1
    signature["sig"] = raw.hex()
    return altered


def _failure_name(reason: str) -> str:
    if "body_digest" in reason or "checkpoint body" in reason:
        return "checkpoint body digest"
    if any(token in reason for token in ("compartment", "omniroot", "tx_root", "history_root")):
        return "checkpoint commitments"
    if "profile" in reason or "status" in reason:
        return "finalized checkpoint profile"
    return "validator signatures and quorum"


def _rejected_vote_rows(candidate: Mapping[str, Any], result: Any) -> tuple[tuple[str, str], ...]:
    if result.quorum is None:
        return ()
    rows: list[tuple[str, str]] = []
    signatures = candidate.get("signatures", [])
    for rejection in result.quorum.rejected:
        validator = rejection.key_id or "unknown validator"
        if 0 <= rejection.index < len(signatures):
            validator = signatures[rejection.index]["signature"]["ctx"]["account_id"]
        rows.append((str(validator), str(rejection.reason)))
    return tuple(rows)


def _join_names(names: tuple[str, ...]) -> str:
    if len(names) == 2:
        return f"{names[0]} and {names[1]}"
    return ", ".join(names[:-1]) + f", and {names[-1]}"


def _plain_vote_result(
    *,
    valid_count: int,
    vote_total: int,
    threshold: int,
    rejected_validators: tuple[str, ...],
) -> str:
    """One sentence for a corrupted-vote copy, using the report's own counts and names."""
    meets = valid_count >= threshold
    head = "Still final" if meets else "Not final"
    relation = "meet" if meets else "do not meet"
    sentence = (
        f"{head}: {valid_count} of {vote_total} valid votes {relation} "
        f"the threshold of {threshold}"
    )
    names = tuple(dict.fromkeys(name for name in rejected_validators if name))
    if len(names) == 1:
        sentence += f"; the corrupted vote from {names[0]} was rejected"
    elif names:
        sentence += f"; the corrupted votes from {_join_names(names)} were rejected"
    return f"{sentence}."


def _report(
    valid: bool,
    mode: str,
    profile: str,
    checks: tuple[CheckResult, ...],
    *,
    rejected_votes: tuple[str, ...] = (),
    plain_result: str | None = None,
) -> VerificationReport:
    if mode == "body":
        plain_result = _BODY_PLAIN_RESULT
    return VerificationReport(
        valid,
        mode != "none",
        profile,
        checks,
        tamper_kind=mode,
        rejected_votes=rejected_votes,
        plain_result=plain_result,
    )


def verify_block(
    block: Mapping[str, Any],
    *,
    previous: Mapping[str, Any] | None,
    anchors: VerificationAnchors | None,
    tampered: bool | str = False,
) -> VerificationReport:
    """Verify real signatures and the preceding chain link, naming every failure."""
    if tampered is True:
        mode = "body"
    elif tampered is False:
        mode = "none"
    else:
        mode = str(tampered)
    if mode not in {"none", "body", "vote"}:
        raise ValueError("tamper mode must be body or vote")
    if mode == "body":
        candidate = tampered_checkpoint(block)
    elif mode == "vote":
        candidate = tampered_vote(block)
    else:
        candidate = copy.deepcopy(dict(block))
    profile = str(candidate.get("signing_profile", "unknown"))
    if anchors is None:
        return _report(
            False,
            mode,
            profile,
            (
                CheckResult(
                    "public verification anchors",
                    False,
                    "INDETERMINATE: public genesis anchors are unavailable",
                ),
            ),
        )

    checks: list[CheckResult] = []
    try:
        expected_profile = SigningProfile.parse(profile)
    except ValueError:
        checks.append(CheckResult("finalized checkpoint profile", False, "unknown signing profile"))
        return _report(False, mode, profile, tuple(checks))

    result = verify_checkpoint(
        candidate,
        validator_set=anchors.validator_set,
        key_records=anchors.key_records,
        expected_profile=expected_profile,
        expected_execution_domain_digest=anchors.execution_domain_digest,
        verify_fn=public_verify,
    )
    rejected_rows = _rejected_vote_rows(candidate, result)
    rejected_votes = tuple(f"{name}, {reason}" for name, reason in rejected_rows)
    plain_result = None
    quorum = result.quorum
    if mode == "vote" and quorum is not None:
        signatures = candidate.get("signatures") or ()
        plain_result = _plain_vote_result(
            valid_count=quorum.valid_count,
            vote_total=len(signatures),
            threshold=quorum.threshold,
            rejected_validators=tuple(name for name, _reason in rejected_rows),
        )
    signature_name = "validator signatures and quorum"
    if result.valid:
        detail = (
            f"{result.quorum.valid_count} valid distinct votes; "
            f"threshold {result.quorum.threshold}"
            if result.quorum is not None
            else "checkpoint verified"
        )
        checks.append(CheckResult(signature_name, True, detail))
    else:
        reason = result.reason or "checkpoint verification failed"
        signature_name = _failure_name(reason)
        detail = "; ".join(dict.fromkeys([reason, *rejected_votes]))
        checks.append(CheckResult(signature_name, False, detail))

    body = candidate.get("body", {})
    sequence_text = body.get("sequence") if isinstance(body, dict) else None
    link_passed = False
    link_detail = "checkpoint sequence is invalid"
    try:
        sequence = parse_index(sequence_text)
        if sequence == 0:
            link_passed = previous is None and body.get("previous_checkpoint_digest") is None
            link_detail = (
                "genesis has no predecessor"
                if link_passed
                else "genesis must have a null previous digest and no supplied predecessor"
            )
        elif previous is None:
            link_detail = "INDETERMINATE: preceding checkpoint is unavailable"
        else:
            previous_body = previous.get("body", {})
            expected_sequence = parse_index(previous_body["sequence"]) + 1
            expected_digest = previous["body_digest"]
            link_passed = (
                sequence == expected_sequence
                and body.get("previous_checkpoint_digest") == expected_digest
            )
            link_detail = (
                f"links to checkpoint {expected_sequence - 1} body digest"
                if link_passed
                else "previous_checkpoint_digest or sequence does not match the preceding checkpoint"
            )
    except (TypeError, ValueError, KeyError):
        pass
    checks.append(CheckResult("previous checkpoint chain link", link_passed, link_detail))
    valid = all(check.passed for check in checks)
    if quorum is not None and quorum.valid_count < quorum.threshold:
        valid = False
    return _report(
        valid,
        mode,
        profile,
        tuple(checks),
        rejected_votes=rejected_votes,
        plain_result=plain_result,
    )


def signature_rows(block: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    """Extract display-only signature algorithm, decoded size, key, and profile."""
    rows: list[dict[str, Any]] = []
    for index, vote in enumerate(block.get("signatures", [])):
        signature = vote["signature"]
        rows.append(
            {
                "index": index,
                "algorithm": signature["alg"],
                "size": len(parse_hex(signature["sig"])),
                "key_id": signature["key_id"],
                "validator_id": signature["ctx"]["account_id"],
                "profile": vote.get("signing_profile", SigningProfile.PRODUCTION_128S.value),
                "profile_marker": vote.get("signing_profile", "unmarked production vote"),
            }
        )
    return tuple(rows)


def block_sequence(block: Mapping[str, Any]) -> int:
    """Return the logical checkpoint sequence from a validated block mapping."""
    return parse_index(block["body"]["sequence"])


def previous_blocks(blocks: Sequence[Mapping[str, Any]], sequence: int) -> Mapping[str, Any] | None:
    """Find the immediately preceding block in an already fetched sequence."""
    if sequence == 0:
        return None
    for block in blocks:
        if block_sequence(block) == sequence - 1:
            return block
    return None
