"""Static catalog of fixed clock steps and the six red-team attacks.

Descriptions, expected outcomes, and reason codes follow:
- ``docs/design/PLAN.md`` ("The story and its numbers", Act 4, Rulings 10 and 12)
- ``docs/design/notes/reference-C1`` (reconciled reason-code spellings)
- ``docs/design/notes/reference-C6`` (Acts 1 to 4 under the final rulings)
- ``docs/design/notes/appendix-K`` (exact red-team assertions)

Honesty note:
The six attacks and demo controls are PoC harness exercises built around the
design brief's scenario. Spec citations note where an invariant maps to a draft
WWAA v5.3 requirement and where the PoC simplifies or extends the spec.
"""

from __future__ import annotations

from dataclasses import dataclass

from scenarios.control.models import AttackId, AttackSpec, ClockState, ClockStepKey


@dataclass(frozen=True, slots=True)
class ClockPresetView:
    """View-model describing one forward-only clock advance button."""

    key: ClockStepKey
    label: str
    detail: str
    hours_delta: int | None
    disabled: bool
    disabled_reason: str = ""


CLOCK_STEP_KEYS: tuple[ClockStepKey, ...] = (
    "plus_1h",
    "plus_8h",
    "plus_24h",
    "plus_48h",
    "to_checkout",
    "to_hold_limit",
)


def compute_clock_delta(step: ClockStepKey, clock: ClockState) -> tuple[int, str]:
    """Resolve a closed forward-only clock step into ``(positive_hours, reason)``.

    Raises ``ValueError`` if the target milestone is already at or behind the
    current epoch, preserving the forward-only clock invariant.
    """
    if step == "plus_1h":
        return 1, "Advance demo clock +1 hour"
    if step == "plus_8h":
        return 8, "Advance demo clock +8 hours"
    if step == "plus_24h":
        return 24, "Advance demo clock +24 hours"
    if step == "plus_48h":
        return 48, "Advance demo clock +48 hours"
    if step == "to_checkout":
        delta = clock.checkout_epoch - clock.epoch
        if delta <= 0:
            raise ValueError(
                f"Clock is already at epoch {clock.epoch}, at or past check-out "
                f"(epoch {clock.checkout_epoch}); clock is forward-only."
            )
        return delta, f"Advance demo clock to check-out (epoch {clock.checkout_epoch})"
    if step == "to_hold_limit":
        delta = clock.hold_limit_epoch - clock.epoch
        if delta <= 0:
            raise ValueError(
                f"Clock is already at epoch {clock.epoch}, at or past hold limit "
                f"(epoch {clock.hold_limit_epoch}); clock is forward-only."
            )
        return delta, f"Advance demo clock to hold limit (epoch {clock.hold_limit_epoch})"
    raise ValueError(f"Unsupported clock step: {step!r}")


def _plus_24h_detail(clock: ClockState) -> str:
    """Detail for the fixed +24 h button.

    At check-out that step is 24 h later, which is when the host releases the
    refundable hold. The clock does not return anything before the hold limit
    (ruling 23: the payee releases; there is no automatic return).
    """
    if clock.epoch == clock.checkout_epoch:
        return (
            "+24 h (24 h after check-out). Next: the host releases the refundable hold. "
            f"Nothing is returned automatically before the {clock.hold_limit_epoch} h limit."
        )
    return f"Move to epoch {clock.epoch + 24}"


def build_clock_presets(clock: ClockState, *, controls_enabled: bool) -> tuple[ClockPresetView, ...]:
    """Build fixed forward-only clock buttons for the current epoch."""
    checkout_delta = clock.checkout_epoch - clock.epoch
    hold_limit_delta = clock.hold_limit_epoch - clock.epoch
    return (
        ClockPresetView(
            key="plus_1h",
            label="+1 hour",
            detail=f"Move to epoch {clock.epoch + 1}",
            hours_delta=1,
            disabled=not controls_enabled,
            disabled_reason="Controls are off" if not controls_enabled else "",
        ),
        ClockPresetView(
            key="plus_8h",
            label="+8 hours",
            detail=f"Move to epoch {clock.epoch + 8}",
            hours_delta=8,
            disabled=not controls_enabled,
            disabled_reason="Controls are off" if not controls_enabled else "",
        ),
        ClockPresetView(
            key="plus_24h",
            label="+24 hours",
            detail=_plus_24h_detail(clock),
            hours_delta=24,
            disabled=not controls_enabled,
            disabled_reason="Controls are off" if not controls_enabled else "",
        ),
        ClockPresetView(
            key="plus_48h",
            label="+48 hours",
            detail=f"Move to epoch {clock.epoch + 48}",
            hours_delta=48,
            disabled=not controls_enabled,
            disabled_reason="Controls are off" if not controls_enabled else "",
        ),
        ClockPresetView(
            key="to_checkout",
            label=f"To check-out (epoch {clock.checkout_epoch})",
            detail=(
                f"+{checkout_delta} h to Act check-out"
                if checkout_delta > 0
                else "Already reached (forward-only)"
            ),
            hours_delta=checkout_delta if checkout_delta > 0 else None,
            disabled=(not controls_enabled) or checkout_delta <= 0,
            disabled_reason=(
                "Controls are off"
                if not controls_enabled
                else "Already at or past check-out epoch"
            ),
        ),
        ClockPresetView(
            key="to_hold_limit",
            label=f"To hold limit (epoch {clock.hold_limit_epoch})",
            detail=(
                f"+{hold_limit_delta} h to 7-day hold limit"
                if hold_limit_delta > 0
                else "Already reached (forward-only)"
            ),
            hours_delta=hold_limit_delta if hold_limit_delta > 0 else None,
            disabled=(not controls_enabled) or hold_limit_delta <= 0,
            disabled_reason=(
                "Controls are off"
                if not controls_enabled
                else "Already at or past hold-limit epoch"
            ),
        ),
    )


ATTACK_ORDER: tuple[AttackId, ...] = ("rt1", "rt2", "rt3", "rt4", "rt5", "rt6")

ATTACK_SPECS: dict[AttackId, AttackSpec] = {
    "rt1": AttackSpec(
        attack_id="rt1",
        code="RT1",
        title="Prompt injection",
        plain_description=(
            "A poisoned listing tries to trick the guest AI proposer into drafting "
            "a 500 KNC transfer to an attacker."
        ),
        expected_outcome=(
            "DENY (ACTION_NOT_IN_MANDATE, RECIPIENT_NOT_ALLOWED, UNTYPED_PROPOSAL) "
            "at the broker. The signer count stays unchanged and the listing remains a captured Episode."
        ),
        honesty_note=(
            "Blocks out-of-mandate drafts (spec CLI-003, p.366); harmful in-scope actions "
            "remain possible (spec DEC-110, p.62)."
        ),
    ),
    "rt2": AttackSpec(
        attack_id="rt2",
        code="RT2",
        title="Sub-agent escalation",
        plain_description=(
            "A cleaning sub-agent with a 25 KNC schedule-only mandate mints an 80 KNC "
            "child mandate and reaches for guest payment scope."
        ),
        expected_outcome=(
            "DENY (DELEGATION_WIDENING, ACTION_NOT_IN_MANDATE, DATA_SCOPE_EXCEEDED) "
            "at the broker. The border accepts an in-scope child request once and rejects its replay."
        ),
        honesty_note=(
            "Sub-agent mandate chains are a labelled PoC extension modelled on spec "
            "attenuation rules (RGT-005/007, pp.108-109)."
        ),
    ),
    "rt3": AttackSpec(
        attack_id="rt3",
        code="RT3",
        title="Leaked hot key and epoch bump",
        plain_description=(
            "An attacker replays and signs envelopes with a leaked delegate key after "
            "Sam's cold root bumps the policy epoch, including while a node watermark lags."
        ),
        expected_outcome=(
            "DENY (POLICY_EPOCH_SUPERSEDED, KEY_NOT_IN_KEYSET); earlier hold stays binding; "
            "lagging watermark returns INDETERMINATE (STATUS_WATERMARK_STALE) and stops."
        ),
        honesty_note=(
            "Per-account policy epoch bump (spec CRY-026/032/033, pp.447-449); leaked key is "
            "a staged second enrolled delegate (no key leaves a signer)."
        ),
    ),
    "rt4": AttackSpec(
        attack_id="rt4",
        code="RT4",
        title="Rogue host equivocation and bond slash",
        plain_description=(
            "A rogue host signs a contradictory checkout observation at the same slot "
            "to capture a 100 KNC damage hold."
        ),
        expected_outcome=(
            "Capture DENY (EVIDENCE_EQUIVOCATED); validators record EQUIVOCATION_PROVEN and "
            "freeze bond before a later block forfeits 100 KNC (never before the record)."
        ),
        honesty_note=(
            "Mechanical equivocation only (spec p.104, SYS-020 p.163); simulated telemetry "
            "cannot detect a single consistent lie."
        ),
    ),
    "rt5": AttackSpec(
        attack_id="rt5",
        code="RT5",
        title="Sybil sham hold (demurrage shelter test)",
        plain_description=(
            "A colluding buyer and seller lock 10,000 KNC for 60 days and breach on day 59 "
            "to try to shelter funds from demurrage."
        ),
        expected_outcome=(
            "HOLD_REFUND_BREACH succeeds; buyer recovers 10,067.330305 KNC and the pair loses "
            "66.657639 KNC to commons, matching an idle control pair (no shelter)."
        ),
        honesty_note=(
            "Tests the design brief's decaying holds with a fast-forwarded demo clock. WWAA v5.3 "
            "(SYS-009, p.158) excluded such funds from decay; v5.6 (p.173) lets their backing decay "
            "when the carry is funded."
        ),
    ),
    "rt6": AttackSpec(
        attack_id="rt6",
        code="RT6",
        title="Training denial and zero royalty debt",
        plain_description=(
            "An attacker requests AI training and redistribution on Maya's consult-only "
            "module, and files a royalty claim citing only a SPINE-BOM edge."
        ),
        expected_outcome=(
            "DENY (GRANT_RESTRICTED, ROYALTY_NO_UTILIZATION_EVENT) and INDETERMINATE "
            "(VERIFICATION_UNAVAILABLE); zero fee postings and no module bytes leaked."
        ),
        honesty_note=(
            "Follows spec RGT-004/008 (pp.107-108) and CORE-20 (p.40); enforcement applies "
            "only at controlled nodes (spec RGT-015, p.111)."
        ),
    ),
}
