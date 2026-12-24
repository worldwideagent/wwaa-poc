#!/usr/bin/env python3
"""Independently recompute the committed PoC money fixture.

This host-side Python 3.9 tool intentionally shares no code with wwaa_core.
All arithmetic uses integers; JSON output is stable for byte-for-byte checks.
"""

import argparse
import json
from pathlib import Path

ALPHA_Q = 18446658111251684873
Q64_ONE = 1 << 64


def index(epoch):
    """Compute the iterated index independently of the protocol package."""
    value = Q64_ONE
    for _ in range(epoch):
        value = (value * ALPHA_Q) >> 64
    return value


def ceil_div(numerator, denominator):
    """Divide integers with upward rounding."""
    return -(-numerator // denominator)


def live(booked, ref, epoch):
    """Value an independently represented anchored amount."""
    return booked * index(epoch) // index(ref)


def opened(principal, limit, window=0):
    """Recompute carry, lock, and lien for a hold opened at epoch zero.

    Both last through the claim window. With a window, the lock is worth one unit more than the
    principal at the end, because paying the undisputed part at the limit can drop a fraction.
    """
    end = limit + window
    locked = ceil_div((principal + (1 if window else 0)) * index(0), index(end))
    carry = locked - principal
    lien = ceil_div(carry * index(0), index(end))
    return carry, locked, lien


def terminal(principal, limit, epoch, window=0):
    """Recompute intermediate values shared by terminal hold operations."""
    carry, locked, lien = opened(principal, limit, window)
    hold_live = live(locked, 0, epoch)
    lien_live = live(lien, 0, epoch)
    return {
        "principal": principal,
        "time_limit": limit,
        "claim_window": window,
        "terminal_epoch": epoch,
        "carry": carry,
        "locked": locked,
        "lien": lien,
        "hold_live": hold_live,
        "hold_decay": locked - hold_live,
        "lien_live": lien_live,
        "lien_decay": lien - lien_live,
        "bond_release": lien_live,
    }


def act_one():
    """Recompute both Act 1 holds and their aggregate payer cost."""
    primary = terminal(400000000, 168, 72)
    primary["payee_amount"] = primary["principal"]
    primary["payer_rebate"] = primary["carry"] - primary["hold_decay"]
    secondary = terminal(100000000, 168, 96, window=24)
    secondary["payee_amount"] = 0
    secondary["payer_returned"] = secondary["hold_live"]
    return {
        "primary": primary,
        "secondary": secondary,
        "locked_total": primary["locked"] + secondary["locked"],
        "liens_total": primary["lien"] + secondary["lien"],
        "payer_net_cost": (
            primary["locked"] + secondary["locked"]
            - primary["payer_rebate"] - secondary["payer_returned"]
        ),
    }


def act_two():
    """Recompute Act 2's nested fee split and decay-offset commons leg."""
    result = terminal(410000000, 168, 72)
    fee = 10000000
    publisher, upstream, commons_gross = split(fee, [70, 28, 2])
    upstream_first, upstream_second = split(upstream, [60, 40])
    offset = min(commons_gross, result["hold_decay"])
    result.update({
        "base_payee_amount": 400000000,
        "fee": fee,
        "publisher_amount": publisher,
        "upstream_pool": upstream,
        "upstream_first": upstream_first,
        "upstream_second": upstream_second,
        "commons_gross": commons_gross,
        "commons_offset": offset,
        "commons_net": commons_gross - offset,
        "payee_amount": 400000000 + publisher + upstream,
        "payer_rebate": result["carry"] - result["hold_decay"] + offset,
        "payer_net_cost": 410000000,
    })
    return result


def act_three():
    """Recompute flag-only freezing, partial settlement, and disposition."""
    initial = opened(400000000, 168)
    carry, locked, lien = initial
    live_at_freeze = live(locked, 0, 48)
    live_at_settle = live(locked, 0, 72)
    remainder = live_at_settle - 350000000
    live_at_disposition = live(remainder, 72, 80)
    live_at_limit = live(remainder, 72, 168)
    return {
        "principal": 400000000,
        "time_limit": 168,
        "carry": carry,
        "locked": locked,
        "lien": lien,
        "frozen_slice": 50000000,
        "freeze_epoch": 48,
        "live_at_freeze": live_at_freeze,
        "settle_epoch": 72,
        "settle_decay": locked - live_at_settle,
        "settle_payee": 350000000,
        "remainder": remainder,
        "disposition_epoch": 80,
        "disposition_decay": remainder - live_at_disposition,
        "payer_returned": live_at_disposition,
        "payer_net_cost": 350000000 + locked - live_at_settle + remainder - live_at_disposition,
        "lien_live_at_disposition": live(lien, 0, 80),
        "lien_decay_at_disposition": lien - live(lien, 0, 80),
        "slack_at_limit": live_at_limit - 50000000,
    }


def attack_four():
    """Recompute the hold of the rogue seller; its terms name no claim window."""
    return terminal(100000000, 168, 96)


def attack_five():
    """Recompute the sham pair and an idle control with identical balances."""
    result = terminal(10000000000, 1440, 1416)
    result.update({
        "payer_recovered": result["hold_live"] + result["hold_decay"],
        "seller_returned": result["lien_live"] - result["hold_decay"],
        "pair_loss": result["hold_decay"] + result["lien_decay"],
    })
    control_lock_decay = result["locked"] - live(result["locked"], 0, 1416)
    control_lien_decay = result["lien"] - live(result["lien"], 0, 1416)
    result["control_pair_loss"] = control_lock_decay + control_lien_decay
    return result


def split(total, weights):
    """Largest-remainder split of an integer total; earlier entries win equal remainders."""
    weight_sum = sum(weights)
    shares = [total * weight // weight_sum for weight in weights]
    by_remainder = sorted(
        range(len(weights)),
        key=lambda position: (-(total * weights[position] % weight_sum), position),
    )
    for position in by_remainder[: total - sum(shares)]:
        shares[position] += 1
    return shares


def fee_offset_at(principal, limit, commons_gross, epoch):
    """Recompute the commons leg and payer rebate of one settlement epoch."""
    result = terminal(principal, limit, epoch)
    offset = min(commons_gross, result["hold_decay"])
    return {
        "epoch": epoch,
        "hold_decay": result["hold_decay"],
        "commons_net": commons_gross - offset,
        "payer_rebate": result["carry"] - result["hold_decay"] + offset,
    }


def fault_at(principal, limit, epoch, payer_award):
    """Recompute a disposition of the whole hold that names the seller's fault.

    The loss is what the locked money lost up to this epoch. The payer's part of it goes by
    principal, rounded up. The lien pays that part as far as it reaches, and what the hold could
    not pay of the award is inside that part. What is left of the lien goes back to the seller.
    """
    _carry, locked, lien = opened(principal, limit)
    hold_live, lien_live = live(locked, 0, epoch), live(lien, 0, epoch)
    payee_award = principal - payer_award
    if hold_live >= principal:
        from_hold, payee_paid = hold_live - payee_award, payee_award
        shortfall = 0
    else:
        payee_paid, from_hold = split(hold_live, [payee_award, payer_award])
        shortfall = payer_award - from_hold
    due = ceil_div((locked - hold_live) * payer_award, principal)
    paid = min(due, lien_live)
    return {
        "principal": principal,
        "time_limit": limit,
        "epoch": epoch,
        "payer_award": payer_award,
        "payee_award": payee_award,
        "hold_live": hold_live,
        "lien_live": lien_live,
        "payer_shortfall": shortfall,
        "due_from_lien": due,
        "paid_by_lien": paid,
        "payer_amount": from_hold + paid,
        "payee_amount": payee_paid,
        "payer_open": due - paid,
        "payee_open": payee_award - payee_paid,
        "bond_release": lien_live - paid,
    }


def fault_before_remainder():
    """Recompute a slice of 50 that goes back with a named fault while 350 of the hold stay open.

    Later the seller's breach ends the rest too. Together the payer then has the whole locked
    amount back, as if the hold had been refunded in one step.
    """
    _carry, locked, lien = opened(400000000, 168)
    hold_live, lien_live = live(locked, 0, 72), live(lien, 0, 72)
    loss = locked - hold_live
    rest = hold_live - 50000000
    kept = ceil_div(loss * 7, 8)
    # The lien must still be worth the loss that the rest can have when its carry ends.
    secured = ceil_div((rest + kept - 350000000) * index(72), index(168))
    paid = min(ceil_div(loss, 8), loss - kept, lien_live - secured)
    open_live = live(rest, 72, 120)
    refund = rest + kept
    return {
        "principal": 400000000,
        "time_limit": 168,
        "slice": 50000000,
        "slice_epoch": 72,
        "refund_epoch": 120,
        "paid_by_lien": paid,
        "payer_amount": 50000000 + paid,
        "lien_left": lien_live - paid,
        "payer_refund": refund,
        "payer_total": 50000000 + paid + refund,
        "locked": locked,
        "bond_release": live(lien_live - paid, 72, 120) - (refund - open_live),
    }


def fault_after_the_limit():
    """Recompute a fault named inside the claim window, when the default at the limit has run.

    40 of 100 are in dispute. At the limit the default gives the rest back, and the slice keeps what
    it needs to the end of the window and its part, two fifths, of the loss so far. All of the slice
    then goes to the payer. The lien pays that part and what the slice lost since.
    """
    _carry, locked, lien = opened(100000000, 168, 24)
    at_limit = live(locked, 0, 168)
    kept = min(at_limit, ceil_div(40000000 * index(168), index(192)))
    reference = kept + ceil_div((locked - at_limit) * 2, 5)
    slice_live, lien_live = live(kept, 168, 180), live(lien, 0, 180)
    paid = reference - slice_live
    return {
        "principal": 100000000,
        "time_limit": 168,
        "claim_window": 24,
        "slice": 40000000,
        "epoch": 180,
        "payer_returned_at_limit": at_limit - kept,
        "slice_live": slice_live,
        "slice_reference": reference,
        "paid_by_lien": paid,
        "payer_amount": slice_live + paid,
        "bond_release": lien_live - paid,
    }


def rule_checks():
    """Recompute figures that pin a rule's edge rather than a step of the story.

    Sources: appendix V (zero slack at the limit, the fee-offset boundary, the
    slice awarded to the payee, the uneven split, the bond's value at +96 h)
    and the allocation example on public-spec p. 127 as research-02 records it.
    """
    at_limit = {}
    for name, principal, limit, window in (
        ("act1_primary", 400000000, 168, 0),
        ("act1_secondary", 100000000, 168, 24),
        ("act2", 410000000, 168, 0),
        ("attack5", 10000000000, 1440, 0),
    ):
        carry, locked, lien = opened(principal, limit, window)
        at_limit[name] = {
            "principal": principal,
            "time_limit": limit,
            "claim_window": window,
            "carry": carry,
            "hold_live": live(locked, 0, limit + window),
            "hold_live_one_unit_less_locked": live(locked - 1, 0, limit + window),
            "lien_live": live(lien, 0, limit + window),
        }

    _carry, locked, lien = opened(400000000, 168)
    remainder = live(locked, 0, 72) - 350000000
    slice_live = live(remainder, 72, 80)

    # A breach refund after a slice of 50 left the hold: of the loss up to then, the 350 that
    # remain open are owed seven eighths, rounded up; the lien pays that and all later loss.
    live_at_slice = live(locked, 0, 72)
    reference = live_at_slice - 50000000 + ceil_div((locked - live_at_slice) * 7, 8)
    open_live = live(live_at_slice - 50000000, 72, 120)

    pool = split(15000, [70, 28, 2])
    upstream = split(pool[1], [60, 40])
    first = split(upstream[0], [75, 25])

    posted = 150000000
    liens = opened(400000000, 168)[2] + opened(100000000, 168, 24)[2]
    free_live = live(posted - liens, 0, 96)

    # Act 1's second hold with 40 of its 100 in dispute until the claim window ends. At the limit
    # the undisputed 60 leave with everything the slice does not need for the next 24 hours.
    _, windowed, _ = opened(100000000, 168, 24)
    limit_live = live(windowed, 0, 168)
    slice_booked = ceil_div(40000000 * index(168), index(192))
    slice_end = live(slice_booked, 168, 192)

    # A slice of 100 funded for 24 hours and closed at hour 48. The hold is then below its
    # principal, but a commons fee larger than the decay still leaves the awards whole.
    _, slice_locked, _ = opened(100000000, 24)
    late_live = live(slice_locked, 0, 48)
    fee_net = 200000 - (slice_locked - late_live)
    late_paid = split(late_live, [60000000, 40000000])
    return {
        "at_limit": at_limit,
        "fee_offset_boundary": {
            "principal": 410000000,
            "time_limit": 168,
            "commons_gross": 200000,
            "last_positive": fee_offset_at(410000000, 168, 200000, 104),
            "first_zero": fee_offset_at(410000000, 168, 200000, 105),
        },
        "slice_awarded_to_payee": {
            "epoch": 80,
            "payee_amount": 50000000,
            "payer_amount": slice_live - 50000000,
        },
        "breach_after_slice": {
            "principal": 400000000,
            "time_limit": 168,
            "slice": 50000000,
            "slice_epoch": 72,
            "refund_epoch": 120,
            "reference_after_slice": reference,
            "payer_refund": reference,
            "hold_live": open_live,
            "paid_by_lien": reference - open_live,
            "bond_release": live(lien, 0, 120) - (reference - open_live),
        },
        "slice_through_window": {
            "principal": 100000000,
            "time_limit": 168,
            "claim_window": 24,
            "slice": 40000000,
            "hold_live_at_limit": limit_live,
            "payer_returned_at_limit": limit_live - slice_booked,
            "slice_booked": slice_booked,
            "slice_live_at_end": slice_end,
            "payee_amount": 40000000,
            "payer_rest": slice_end - 40000000,
        },
        "slice_closed_late": {
            "principal": 100000000,
            "time_limit": 24,
            "epoch": 48,
            "hold_live": late_live,
            "with_fee": {
                "payee_awards": [90000000, 9800000],
                "commons_gross": 200000,
                "commons_net": fee_net,
                "payer_amount": late_live - 99800000 - fee_net,
            },
            "breached": {
                "payee_award": 60000000,
                "payer_award": 40000000,
                "payee_paid": late_paid[0],
                "payer_paid": late_paid[1],
                "payee_open": 60000000 - late_paid[0],
                "payer_open": 40000000 - late_paid[1],
            },
        },
        "proven_fault": {
            "whole_to_payer": fault_at(400000000, 168, 72, 400000000),
            "shared": fault_at(400000000, 168, 72, 100000000),
            "nothing_to_payer": fault_at(400000000, 168, 72, 0),
            "late_lien_covers_shortfall": fault_at(100000000, 24, 48, 100000000),
            "late_lien_below_shortfall": fault_at(100000000, 24, 72, 100000000),
            "late_shared": fault_at(100000000, 24, 48, 40000000),
            "before_remainder": fault_before_remainder(),
            "after_the_limit": fault_after_the_limit(),
        },
        "uneven_split": {
            "total": 10000001,
            "weights": [70, 28, 2],
            "shares": split(10000001, [70, 28, 2]),
        },
        "nested_split": {
            "total": 15000,
            "publisher": pool[0],
            "upstream_pool": pool[1],
            "first_retained": first[0],
            "first_forwarded": first[1],
            "second": upstream[1],
            "clearing": pool[2],
        },
        "bond_cover": {
            "posted": posted,
            "open_liens": liens,
            "epoch": 96,
            "posted_live": live(posted, 0, 96),
            "free_cover": free_live,
            "first_loss_claim": 100000000,
            "first_loss_paid": min(100000000, free_live),
            "second_loss_claim": 400000000,
            "second_loss_paid": min(400000000, free_live),
            "second_loss_shortfall": 400000000 - min(400000000, free_live),
        },
    }


def generate():
    """Return the complete stable-name golden fixture."""
    checkpoints = [0, 24, 48, 72, 80, 96, 104, 105, 168, 192, 1416, 1440, 8760]
    return {
        "format": "wwaa-poc/money-golden/v1",
        "asset_id": "knc:fixture:wwaa-poc",
        "exponent": 6,
        "alpha_q": ALPHA_Q,
        "index": {str(epoch): index(epoch) for epoch in checkpoints},
        "act1": act_one(),
        "act2": act_two(),
        "act3": act_three(),
        "attack4": attack_four(),
        "attack5": attack_five(),
        "bond_schedule": {"first": 100000000, "second": 400000000},
        "rule_checks": rule_checks(),
    }


def main():
    """Write deterministic JSON to the requested output path."""
    parser = argparse.ArgumentParser()
    default = Path(__file__).resolve().parents[1].joinpath("tests", "fixtures", "contract", "golden_numbers.json")
    parser.add_argument("--output", type=Path, default=default)
    args = parser.parse_args()
    text = json.dumps(generate(), indent=2, sort_keys=True) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
