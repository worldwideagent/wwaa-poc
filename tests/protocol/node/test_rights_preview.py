"""The displayed total and the signed all-in cap must cover the same principal."""
from wwaa_services.agent_node.runtime.border_intake import compute_terms_previews


def test_licensed_hold_embeds_one_fee() -> None:
    terms = {
        "price": "400000000", "rights_dependencies": [{"fee": "10000000"}],
        "holds": [{"hold_id": "h3", "amount": "410000000", "max_hold_epochs": "168"}],
    }
    previews, total, carry = compute_terms_previews(terms, opened_epoch=96)
    assert total == int(previews[0]["locked_amount"]) == 410000000 + carry
    assert compute_terms_previews({**terms, "holds": []}, opened_epoch=96)[1] == 410000000
