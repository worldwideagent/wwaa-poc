"""Demurrage on the stay card names the hold the amount came from.

The finished card showed "Demurrage to commons" twice, 0.134292 and 0.044767,
with no way to tell the stay hold from the refundable hold. The display
strings stay the node's own text.
"""

from conftest import ClientFactory
from openstay_host import FixtureState
from test_act1_real_feed import _hold, _published
from test_round11_stay_card import (
    _hold_open,
    _hold_released,
    _hold_settled,
    _page,
    _pointer,
    _quote_offer,
    _quote_request,
    _section,
    _span,
)

from tests.stubnode.act1 import (
    ACT1_PRIMARY_DEMURRAGE,
    ACT1_PRIMARY_LOCKED,
    ACT1_PRIMARY_PRINCIPAL,
    ACT1_SECONDARY_DEMURRAGE,
    ACT1_SECONDARY_LOCKED,
    ACT1_SECONDARY_PRINCIPAL,
    fixture_digest,
    format_stub_display,
)


def _settled(page: str) -> str:
    visible = page.split('<details class="node-activity"', 1)[0]
    return _section(visible, "Settled amounts")


def test_fixture_demurrage_names_the_stay_hold(client_factory: ClientFactory) -> None:
    """A terms-matched hold id supplies the name. The amount string is unchanged."""
    page = client_factory(FixtureState.OBSERVED).get("/stays").text
    settled = _settled(page)
    assert "Demurrage to commons (stay hold)" in settled
    assert ">Demurrage to commons<" not in settled
    assert "0.134292 KNC" in settled


def test_each_demurrage_names_the_hold_it_came_from(client_factory: ClientFactory) -> None:
    """Two hold events, two demurrage figures, each labelled from that event's hold."""
    stub, _transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    _quote_request(stub, fixture_digest(90), "ab" * 64)
    _quote_offer(stub, term_cid)
    stub.push_event(
        "notice.acceptance",
        operation_id="cd" * 64,
        episode_id=fixture_digest(91),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"max_total": "500402792", "term_cid": term_cid},
    )
    _hold_open(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    _hold_open(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    settled = _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    released = _hold_released(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    stub._holds = [
        _hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "RELEASED", ACT1_SECONDARY_PRINCIPAL),
    ]
    table = _settled(_page(port, client))
    stay_decay = format_stub_display(ACT1_PRIMARY_DEMURRAGE)
    bond_decay = format_stub_display(ACT1_SECONDARY_DEMURRAGE)
    stay_label = "Demurrage to commons (stay hold)"
    bond_label = "Demurrage to commons (refundable hold)"
    stay_at = table.find(stay_label)
    bond_at = table.find(bond_label)
    assert stay_at != -1
    assert stay_at < bond_at
    assert table.find(stay_decay, stay_at) < bond_at
    assert table.find(bond_decay, bond_at) != -1
    assert ">Demurrage to commons<" not in table
    assert _span(stay_decay, _pointer(settled, "demurrage")) in table
    assert _span(bond_decay, _pointer(released, "demurrage")) in table
