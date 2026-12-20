"""Recorded, offline acceptance fixture. Real service assertions run via make test-stack."""

from __future__ import annotations

from wwaa_app_sdk import AgentClient

from tests.stubnode import StubNode, build_act1_stub_node


class RecordedStack:
    """Adapt the recorded Local Agent API stub without imitating cryptography."""

    def __init__(self) -> None:
        self.node: StubNode = build_act1_stub_node(simulate_lost_ack=False)
        self.guest_app = AgentClient(
            "http://sam-node:7100",
            self.node.token,
            transport=self.node.transport(),
        )
        self.host_app = AgentClient(
            "http://sam-node:7100",
            self.node.token,
            transport=self.node.transport(),
        )
        self._logical_hour = 0

    def close(self) -> None:
        """Close both SDK clients."""
        self.guest_app.close()
        self.host_app.close()

    def approve(self, approval_request_digest: str) -> None:
        """Resolve only the stub's approval status; no signature is represented."""
        self.node._approvals[approval_request_digest]["status"] = "APPROVED"

    def advance_clock(self, hours: int) -> None:
        """Record logical time; recorded terminal transitions occur on later drafts."""
        if hours <= 0:
            raise ValueError("hours must be positive")
        self._logical_hour += hours

    def drop_next_acknowledgement(self) -> None:
        """Arm the stub's built-in lost-acknowledgement transition for the next hold."""
        self.node.simulate_lost_ack = True

    def signer_accepts(self, node_id: str) -> int:
        """Count unique recorded operations whose responses say the signer was invoked."""
        del node_id
        return sum(
            operation.signer_invoked
            for operation in self.guest_app.list_operations(limit=200).operations
        )
