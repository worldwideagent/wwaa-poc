"""New response members and event kinds from a newer node do not stop an older application."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import wwaa_app_sdk
from pydantic import ValidationError
from wwaa_app_sdk import (
    AgentClient,
    AgentEvent,
    AppTermsObject,
    BomArtifact,
    DraftIntentRequest,
    EventFeedResponse,
    HealthResponse,
    OperationResponse,
    PinnedTermsResponse,
    ReasonCode,
    error_from_response,
)

_NODE = "http://node.test:7100"
_TOKEN = "fixture-token-not-a-secret"


def _event(seq: int, kind: str, payload: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "seq": str(seq), "event_id": f"evt-{seq}", "kind": kind, "verification": {"verified": True, "new_label": "x"},
        "payload": payload or {}, **extra,
    }


def _feed(pages: list[list[dict[str, Any]]]) -> Callable[[httpx.Request], httpx.Response]:
    events = [event for page in pages for event in page]

    def answer(request: httpx.Request) -> httpx.Response:
        after = int(request.url.params.get("cursor", "0"))
        limit = int(request.url.params.get("limit", "50"))
        left = [event for event in events if int(event["seq"]) > after]
        page = left[:limit]
        return httpx.Response(200, json={
            "events": page, "next_cursor": page[-1]["seq"] if page else str(after),
            "has_more": len(left) > limit, "new_member": {"a": 1},
        })
    return answer


def test_an_unknown_event_kind_is_delivered_and_the_feed_moves_on() -> None:
    answer = _feed([[_event(1, "operation.updated"), _event(2, "closure.updated", {"new": True}),
                     _event(3, "operation.updated", other="member")]])
    with AgentClient(_NODE, _TOKEN, transport=httpx.MockTransport(answer)) as client:
        poller = client.poller(wait_ms=0)
        seen = list(poller.iter_events(max_polls=2, stop_when_empty=True))
    assert [event.kind for event in seen] == ["operation.updated", "closure.updated", "operation.updated"]
    assert seen[1].payload == {"new": True}
    assert poller.last_cursor == "3"


def test_a_known_event_payload_is_still_checked() -> None:
    bad = _event(1, "hold.updated", {"locked_amount": 1.5})
    with pytest.raises(ValidationError):
        AgentEvent.model_validate(bad)


def test_a_new_problem_member_keeps_the_operation_and_the_retry_flag() -> None:
    body = {
        "type": "about:blank", "code": "VERIFICATION_UNAVAILABLE", "title": "Verification Unavailable",
        "status": 503, "detail": "unknown", "reason_codes": ["EFFECT_UNKNOWN", "SOMETHING_NEW"],
        "operation_id": "op-77", "retryable": False, "next_check": "later",
    }
    error = error_from_response(httpx.Response(503, json=body))
    assert error.operation_id == "op-77"
    assert error.retryable is False
    assert error.reason_codes[0] is ReasonCode.EFFECT_UNKNOWN
    assert [reason.value for reason in error.reason_codes] == ["EFFECT_UNKNOWN", "SOMETHING_NEW"]


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(503, text="busy"),
        httpx.Response(429, json=["not", "a", "problem"]),
        httpx.Response(503, json={"code": 5, "operation_id": "op-9", "retryable": "yes"}),
    ],
)
def test_an_unreadable_error_body_is_not_called_retryable(response: httpx.Response) -> None:
    assert error_from_response(response).retryable is False


def test_an_incomplete_problem_keeps_the_operation() -> None:
    error = error_from_response(httpx.Response(503, json={"code": 5, "operation_id": "op-9"}))
    assert error.operation_id == "op-9"


def test_a_new_critical_member_is_refused() -> None:
    page = {"events": [], "next_cursor": "0", "has_more": False}
    assert EventFeedResponse.model_validate({**page, "critical_extensions": []}).events == []
    with pytest.raises(ValidationError, match="critical"):
        EventFeedResponse.model_validate({**page, "critical_extensions": ["org.example.split"]})


def test_an_unknown_stage_still_stops_the_caller() -> None:
    row = {
        "operation_id": "op-1", "original_operation_id": "op-1", "proposal_id": "p-1", "action_kind": "DISCOVER",
        "decision": "ALLOW", "reason_codes": ["SOMETHING_NEW"], "stage": "CONFIRMED", "exposure": [],
        "receipts": [], "signer_invoked": True, "added": 1,
    }
    known = OperationResponse.model_validate(row)
    assert known.reason_codes[0].value == "SOMETHING_NEW"
    assert known.model_dump(mode="json")["reason_codes"] == ["SOMETHING_NEW"]
    for member in ("stage", "decision", "action_kind"):
        with pytest.raises(ValidationError):
            OperationResponse.model_validate({**row, member: "SOMETHING_NEW"})


def test_requests_stay_closed() -> None:
    with pytest.raises(ValidationError):
        DraftIntentRequest.model_validate({
            "proposal_id": "p-1", "action_kind": "DISCOVER", "purpose": "example:discover", "data_scope": [],
            "recipient_authority_id": "acct-peer", "proposed_params": {}, "expires_at": "100", "typo": 1,
        })
    with pytest.raises(ValidationError):
        AppTermsObject.model_validate({"app_schema_cid": "s512:" + "0" * 128, "body": {}, "typo": 1})


def test_a_model_used_both_ways_is_open_only_in_responses() -> None:
    field = PinnedTermsResponse.model_fields["app_terms"].annotation
    assert "AppTermsObjectRead" in str(field)
    from wwaa_app_sdk.models import AppTermsObjectRead, BomArtifactRead

    assert issubclass(AppTermsObjectRead, AppTermsObject)
    assert issubclass(BomArtifactRead, BomArtifact)
    assert AppTermsObjectRead.model_config["extra"] == "ignore"
    assert AppTermsObject.model_config["extra"] == "forbid"
    assert HealthResponse.model_config["extra"] == "ignore"


def test_sdk_names_the_edition_of_the_contract_snapshot() -> None:
    snapshot = Path(wwaa_app_sdk.__file__).parent / "openapi/local_agent_api.v1.openapi.json"
    edition = json.loads(snapshot.read_text(encoding="utf-8"))["info"]["x-specification-edition"]
    assert wwaa_app_sdk.SPECIFICATION_EDITION == edition
