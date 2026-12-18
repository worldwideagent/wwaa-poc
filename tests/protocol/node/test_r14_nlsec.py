"""Round 14: settlement bond-lien twin, failed hold reads, NLSEC-02, Ruling 23, NLSEC-05.

Each test states whether it runs against ``InProcessLedger`` or ``FakeLedgerSequencer``.
"""

from __future__ import annotations

from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_services.ledger_node.contract import LedgerHoldResponse

from tests.protocol.node.conftest import NodeTestCluster
from tests.stubnode.act1 import ACT1_PRIMARY_BOND_LIEN_RELEASED

_TERM = "s512:" + ("ab" * 64)


def _act1_primary_hold() -> dict[str, object]:
    return {
        "principal_amount": "400000000",
        "carry_amount": "313278",
        "locked_amount": "400313278",
        "opened_epoch": 0,
        "max_hold_epochs": "168",
        "asset_id": FIXTURE_ASSET_ID,
    }


def _ledger_hold(*, state: str, bond_lien_released: str | None = None) -> LedgerHoldResponse:
    return LedgerHoldResponse(
        hold_id="hold-act1-primary",
        term_cid=_TERM,
        payer_account="spendable:sam",
        hold_account="hold:hold-act1-primary",
        asset_id=FIXTURE_ASSET_ID,
        exponent=6,
        principal_amount="400000000",
        carry_amount="313278",
        locked_amount="400313278",
        booked="0",
        ref_epoch="72",
        live_amount="0",
        state=state,  # type: ignore[arg-type]
        max_hold_epochs="168",
        bond_lien_released=bond_lien_released,
    )


def test_r14_bond_lien_released_on_settled_only(cluster: NodeTestCluster) -> None:
    """Ledger: none (figure helper). SETTLED copies the ledger field, else settle().bond_release; RELEASED omits it."""
    status = cluster.sam.engine.status
    hold = _act1_primary_hold()
    computed = status._compute_hold_settlement_figures(hold, _ledger_hold(state="SETTLED"))
    assert computed["bond_lien_released"] == ACT1_PRIMARY_BOND_LIEN_RELEASED
    preferred = status._compute_hold_settlement_figures(
        hold, _ledger_hold(state="SETTLED", bond_lien_released="42")
    )
    assert preferred["bond_lien_released"] == "42"
    released = status._compute_hold_settlement_figures(hold, _ledger_hold(state="RELEASED"))
    assert "bond_lien_released" not in released
