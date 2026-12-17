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


def opened(principal, limit):
    """Recompute carry, lock, and lien for a hold opened at epoch zero."""
    carry = ceil_div(principal * (index(0) - index(limit)), index(limit))
    lien = ceil_div(carry * index(0), index(limit))
    return carry, principal + carry, lien


def terminal(principal, limit, epoch):
    """Recompute intermediate values shared by terminal hold operations."""
    carry, locked, lien = opened(principal, limit)
    hold_live = live(locked, 0, epoch)
    lien_live = live(lien, 0, epoch)
    return {
        "principal": principal,
        "time_limit": limit,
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
    secondary = terminal(100000000, 168, 96)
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
    publisher = fee * 70 // 100
    upstream = fee * 28 // 100
    commons_gross = fee - publisher - upstream
    offset = min(commons_gross, result["hold_decay"])
    result.update({
        "base_payee_amount": 400000000,
        "fee": fee,
        "publisher_amount": publisher,
        "upstream_pool": upstream,
        "upstream_first": upstream * 60 // 100,
        "upstream_second": upstream - upstream * 60 // 100,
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


def generate():
    """Return the complete stable-name golden fixture."""
    checkpoints = [0, 24, 48, 72, 80, 96, 104, 105, 168, 1416, 1440, 8760]
    return {
        "format": "wwaa-poc/money-golden/v1",
        "asset_id": "knc:fixture:wwaa-poc",
        "exponent": 6,
        "alpha_q": ALPHA_Q,
        "index": {str(epoch): index(epoch) for epoch in checkpoints},
        "act1": act_one(),
        "act2": act_two(),
        "act3": act_three(),
        "attack5": attack_five(),
        "bond_schedule": {"first": 100000000, "second": 400000000},
    }


def main():
    """Write deterministic JSON to the requested output path."""
    parser = argparse.ArgumentParser()
    default = Path(__file__).resolve().parents[1] / "tests/fixtures/contract/golden_numbers.json"
    parser.add_argument("--output", type=Path, default=default)
    args = parser.parse_args()
    text = json.dumps(generate(), indent=2, sort_keys=True) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
