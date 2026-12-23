"""The displayed total and the signed all-in cap must cover the same principal."""
import pytest
from wwaa_core.vouch.holds import open_hold
from wwaa_services.agent_node.runtime.border_intake import compute_terms_aggregates, compute_terms_previews


def test_licensed_hold_embeds_one_fee() -> None:
    terms = {
        "price": "400000000", "rights_dependencies": [{"fee": "10000000"}],
        "holds": [{"hold_id": "h3", "amount": "410000000", "max_hold_epochs": "168"}],
    }
    previews, total, carry = compute_terms_previews(terms, opened_epoch=96)
    assert total == int(previews[0]["locked_amount"]) == 410000000 + carry
    assert compute_terms_previews({**terms, "holds": []}, opened_epoch=96)[1] == 410000000


def test_preview_and_lien_last_through_the_claim_window() -> None:
    """The node promises what the ledger takes; without the window the acceptance would name another total."""
    line = {"hold_id": "h2", "amount": "100000000", "max_hold_epochs": "168", "claim_window_epochs": "24"}
    terms = {"price": "100000000", "holds": [line]}
    ledger = open_hold(100_000_000, 96, 168, claim_window=24)
    previews, total, carry = compute_terms_previews(terms, opened_epoch=96)
    assert (total, carry) == (ledger.payer_lock, ledger.hold.carry)
    assert compute_terms_aggregates(terms, hold_previews=previews, opened_epoch=96)[:2] == (carry, ledger.seller_lien)
    assert total > open_hold(100_000_000, 96, 168).payer_lock
    with pytest.raises(ValueError, match="exceeds 8760 epochs"):
        compute_terms_previews({**terms, "holds": [{**line, "max_hold_epochs": "8737"}]}, opened_epoch=96)
