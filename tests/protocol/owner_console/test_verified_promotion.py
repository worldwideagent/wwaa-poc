"""Owner consent displays only preimages of the signed SPINE target digest."""

import base64

import httpx
from wwaa_core.canonical import dumps
from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest
from wwaa_core.types.spine import SpineRevision
from wwaa_services.agent_node.border_contract import SyncASGITransport

from .conftest import PUBLIC_ORIGIN, ConsoleHarness, make_promotion_card_response


def test_promotion_target_verified_before_display(console_harness: ConsoleHarness) -> None:
    response, approval = make_promotion_card_response()
    target = {
        **SpineRevision.example,
        "object_id": "verified-automation",
        "spine_class": "PROCEDURES",
        "source_episode_digest": response.subject_digest,
    }
    approval["subject_digest"] = digest_text(record_digest("spine.revision", target))
    digest = digest_text(record_digest("spine.owner_approval", approval))
    verified = response.model_copy(update={
        "approval_request_digest": digest,
        "subject_digest": approval["subject_digest"],
        "canonical_payload_b64": base64.b64encode(dumps(approval)).decode("ascii"),
        "canonical_payload_digest": digest,
        "promotion_target": target,
    })
    backend = console_harness.node1_backend
    backend.add_card(verified)
    with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(console_harness.app)) as client:
        path = f"/approve/{digest}"
        page = client.get(path)
        assert page.status_code == 200
        assert "verified-automation" in page.text and "SPINE_PROMOTE_PROCEDURES" in page.text
        assert response.subject_digest in page.text
        for change in (
            {"promotion_target": {**target, "object_id": "injected-title"}},
            {"promotion_target": {**target, "spine_class": "STATE"}},
            {"promotion_payload": {"label": "injected-title"}},
        ):
            backend.add_card(verified.model_copy(update=change))
            refused = client.get(path)
            assert refused.status_code == 422
            assert "injected-title" not in refused.text
    assert backend.submissions == []
