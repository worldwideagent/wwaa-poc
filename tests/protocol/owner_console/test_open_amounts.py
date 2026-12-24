"""The inbox shows what each node still holds for its owner, whether the ledger answers or not."""

from __future__ import annotations

import re
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Stage
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.agent_node.mesh_contract import OpenAmountSummary

from .conftest import NODE_STANDBY, OWNER_PRIMARY, OWNER_SECONDARY, PUBLIC_ORIGIN, ConsoleHarness


def held(account_id: str, amount: str) -> OpenAmountSummary:
    return OpenAmountSummary(
        account_id=account_id,
        operation_id="op-" + amount,
        action_kind=ActionKind.PAY_HOLD,
        stage=Stage.UNKNOWN,
        asset_id=FIXTURE_ASSET_ID,
        exponent=6,
        amount=amount,
        since_epoch="4",
        approved_by_owner=False,
    )


@pytest.mark.parametrize("ledger_answers", [True, False])
def test_every_node_speaks_only_for_its_own_owner(
    console_harness: ConsoleHarness, monkeypatch: pytest.MonkeyPatch, ledger_answers: bool
) -> None:
    # The first owner has moved to the standby node, which the genesis file binds to nobody.
    console_harness.standby_backend.open_amounts = [held(OWNER_PRIMARY, "1000001")]
    console_harness.node2_backend.open_amounts = [
        held(OWNER_SECONDARY, "2000002"), held(OWNER_PRIMARY, "3000003")
    ]
    if not ledger_answers:
        def gone(account_id: str) -> Any:
            raise httpx.ConnectError(account_id)

        monkeypatch.setattr(console_harness.service.sequencer_client, "get_account_status", gone)

    def inbox(query: str) -> str:
        with httpx.Client(
            transport=SyncASGITransport(console_harness.app), base_url=PUBLIC_ORIGIN
        ) as client:
            page = client.get("/inbox" + query)
        return " ".join(re.sub("<[^>]*>", " ", page.text).split())

    first, second, everyone = inbox(f"?owner={OWNER_PRIMARY}"), inbox(f"?owner={OWNER_SECONDARY}"), inbox("")
    # A ledger that answers says which nodes act for an owner. Without it a standby node is asked too.
    assert ("1.000001" in first and NODE_STANDBY in first) == (not ledger_answers)
    assert "2.000002" not in first
    assert "2.000002" in second and "1.000001" not in second
    assert "1.000001" in everyone and "2.000002" in everyone
    # The second node is bound to its owner and cannot report anything for somebody else.
    assert "3.000003" not in first + second + everyone
