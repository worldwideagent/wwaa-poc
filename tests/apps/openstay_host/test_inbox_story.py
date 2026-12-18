"""Host inbox story: door-code state, step order, and terminal controls."""

from conftest import ClientFactory
from test_act1_real_feed import _fresh, _hold

from tests.stubnode.act1 import fixture_digest

_MISSING_OPERATION = "ab" * 64
_SENT = "Door code sent · sealed to sam's key · static, not person-bound"


def _accept_and_seal(client_factory: ClientFactory, *, finalized_holds: bool):
    stub, _transport, port, client = _fresh(client_factory)
    term_cid = fixture_digest(31)
    episode = fixture_digest(32)
    stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=episode,
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"max_total": "500391598"},
    )
    stub.push_event(
        "operation.updated",
        operation_id=_MISSING_OPERATION,
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={
            "action_kind": "DELIVER_SEALED",
            "stage": "CONFIRMED",
            "decision": "ALLOW",
        },
    )
    if finalized_holds:
        stub._holds = [
            _hold("h1", term_cid, "OPEN", "400000000"),
            _hold("h2", term_cid, "OPEN", "100000000"),
        ]
    else:
        stub._holds = []
    port._poll_once()
    return client.get("/stays").text


def test_confirmed_sealed_delivery_replaces_the_access_form(client_factory: ClientFactory) -> None:
    page = _accept_and_seal(client_factory, finalized_holds=True)
    visible = page.split("<details", 1)[0]
    assert _SENT in visible
    assert "<h2>Send access code</h2>" not in page
    assert "Send a new code" in page
    assert "Send through node sealed delivery" in page
    assert 'name="recipient_authority_id" value="sam"' in page


def test_second_code_is_omitted_when_no_hold_is_finalized(client_factory: ClientFactory) -> None:
    page = _accept_and_seal(client_factory, finalized_holds=False)
    assert _SENT in page
    assert "Send a new code" not in page
    assert "<h2>Send access code</h2>" not in page
    assert "Send through node sealed delivery" not in page
