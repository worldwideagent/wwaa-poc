"""Parametrised service and recorded-stub fixtures for ACC end-to-end tests."""

from __future__ import annotations

import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, Literal

import pytest

_SDK_ROOT = str(Path(__file__).resolve().parents[2] / "sdk")
if _SDK_ROOT not in sys.path:
    sys.path.insert(0, _SDK_ROOT)

from wwaa_app_sdk import AgentClient  # noqa: E402

from tests.e2e.stack_api import Act1Stack  # noqa: E402
from tests.stubnode import StubNode, build_act1_stub_node  # noqa: E402

SERVICE_XFAIL_REASON = "node and ledger services not merged yet"


class _StubStack:
    """Adapt the recorded Local Agent API stub without imitating cryptography."""

    implementation: Literal["services", "stub"] = "stub"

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

    def latest_checkpoint(self) -> Mapping[str, Any] | None:
        """Return None: the recorded stub has no chain."""
        return None

    def signer_accepts(self, node_id: str) -> int:
        """Count unique recorded operations whose responses say the signer was invoked."""
        del node_id
        return sum(
            operation.signer_invoked
            for operation in self.guest_app.list_operations(limit=200).operations
        )

    def cold_root_signatures(self) -> int:
        """Return zero: the recorded stub performs no cold-root ceremony."""
        return 0


@pytest.fixture(
    params=[
        pytest.param(
            "services",
            marks=pytest.mark.xfail(strict=False, reason=SERVICE_XFAIL_REASON),
        ),
        pytest.param("stub"),
    ],
    ids=["services", "stub"],
)
def stack(request: pytest.FixtureRequest) -> Iterator[Act1Stack]:
    """Yield the future service stack or execute against today's recorded stub."""
    if request.param == "services":
        pytest.fail(SERVICE_XFAIL_REASON)
    stub = _StubStack()
    try:
        yield stub
    finally:
        stub.close()
