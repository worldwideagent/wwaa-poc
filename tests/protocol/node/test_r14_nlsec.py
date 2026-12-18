"""Round 14: settlement bond-lien twin, failed hold reads, NLSEC-02, Ruling 23, NLSEC-05.

Each test states whether it runs against ``InProcessLedger`` or ``FakeLedgerSequencer``.
"""

from __future__ import annotations

from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_services.ledger_node.contract import LedgerClientError, LedgerHoldResponse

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


def test_r14_list_holds_omits_row_when_ledger_read_fails(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. A failed hold read omits the row; it is not listed as stored OPEN."""
    cluster.sam.engine.store.upsert_known_hold(
        {
            "hold_id": "hold-r14-unread",
            "term_cid": _TERM,
            "payer_account_id": "sam",
            "payee_account_id": "alex",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "principal_amount": "400000000",
            "carry_amount": "313278",
            "locked_amount": "400313278",
            "max_hold_epochs": "168",
            "release_rule_digest": _TERM,
            "opened_epoch": 0,
            "settled_at_epoch": None,
            "state": "OPEN",
            "operation_id": None,
            "last_event_state": "OPEN",
        }
    )
    original = cluster.sam.engine.ledger.get_ledger_hold

    def _raise_503(hold_id: str) -> LedgerHoldResponse:
        del hold_id
        raise LedgerClientError(
            status_code=503,
            code="VERIFICATION_UNAVAILABLE",
            detail="ledger hold read failed",
        )

    def _raise_runtime(hold_id: str) -> LedgerHoldResponse:
        del hold_id
        raise RuntimeError("ledger transport down")

    cluster.sam.engine.ledger.get_ledger_hold = _raise_503  # type: ignore[method-assign]
    try:
        assert cluster.sam.app_client.list_holds().holds == []
    finally:
        cluster.sam.engine.ledger.get_ledger_hold = original  # type: ignore[method-assign]
    cluster.sam.engine.ledger.get_ledger_hold = _raise_runtime  # type: ignore[method-assign]
    try:
        assert cluster.sam.app_client.list_holds().holds == []
    finally:
        cluster.sam.engine.ledger.get_ledger_hold = original  # type: ignore[method-assign]
    # Once the ledger answers, the same row is listed.
    reported = _ledger_hold(state="OPEN").model_copy(update={"hold_id": "hold-r14-unread"})

    def _report(hold_id: str) -> LedgerHoldResponse:
        assert hold_id == "hold-r14-unread"
        return reported

    cluster.sam.engine.ledger.get_ledger_hold = _report  # type: ignore[method-assign]
    try:
        listed = cluster.sam.app_client.list_holds().holds
    finally:
        cluster.sam.engine.ledger.get_ledger_hold = original  # type: ignore[method-assign]
    assert [h.hold_id for h in listed] == ["hold-r14-unread"]
    assert listed[0].state == "OPEN"
    assert listed[0].live_amount == reported.live_amount
