"""The node's warning event has no stage. It must not stop the oracle's event loop."""

from __future__ import annotations

from turnover_oracle.handler import ConsultationHandlerLoop
from turnover_oracle.sdk_port import SdkPublisherDataPort

from tests.stubnode import build_act1_stub_node


def test_operation_update_without_a_stage_is_passed_over() -> None:
    stub = build_act1_stub_node()
    stub.push_event(
        "operation.updated", operation_id="op-observe-twice",
        payload={
            "operation_id": "op-observe-twice", "reason": "EQUIVOCATION_PROVEN",
            "hold_id": None, "observation_slot": "checkout",
        },
    )
    port = SdkPublisherDataPort(
        node_url="http://sam-node:7100/agent/v1", app_token=stub.token, transport=stub.transport(), poll_wait_ms=0
    )
    try:
        batch = port.poll_events(kinds=("request.evaluation", "operation.updated"))
        assert [event.payload["reason"] for event in batch.events] == ["EQUIVOCATION_PROVEN"]
        loop = ConsultationHandlerLoop(port)
        assert loop.process_once() == []
        assert loop.process_once() == []
    finally:
        port.close()
