"""ISSUE_FIXTURE: mint the fixture asset and credit one spendable account.

This operation is a PoC genesis tool. The public draft does not define it.
The issuer row stores the positive supply; the beneficiary is credited the
same number of units. Any decay already on the beneficiary is swept first.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_amount

from wwaa_ledger.handlers.context import frame
from wwaa_ledger.sql.effects import Effect


def apply_issue(payload: Mapping[str, Any]) -> Effect:
    """Mint ``amount`` onto ``beneficiary_account``.

    The payload names the asset. ``Books`` refuses anything other than the
    fixture asset: this package keeps one asset on the books.
    """
    books = frame().books
    books.ensure_asset(str(payload["asset_id"]), int(payload["exponent"]))
    amount = parse_amount(payload["amount"])
    books.mint(str(payload["beneficiary_account"]), amount)
    return Effect(books.postings(), books.accounts(), {"amount": amount})
