"""Service contract consumed by the Act 1 end-to-end acceptance tests."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal, Protocol

from wwaa_app_sdk import AgentClient


class Act1Stack(Protocol):
    """A fresh, isolated Act 1 environment with demo controls and audit reads.

    Implementations must reset Sam, Alex, their nodes and signers, the logical
    clock, and the ledger between tests. The two clients are the only way the
    test submits application work. Control and audit members are harness-side;
    they must never be exposed as application capabilities.
    """

    @property
    def implementation(self) -> Literal["services", "stub"]:
        """Identify the real services or the recorded, non-cryptographic stub."""
        ...

    @property
    def guest_app(self) -> AgentClient:
        """Return Sam's application client with read, draft and sealed.open access."""
        ...

    @property
    def host_app(self) -> AgentClient:
        """Return Alex's application client with read, draft and sealed.open access."""
        ...

    def approve(self, approval_request_digest: str) -> None:
        """Complete the named owner-console approval exactly once.

        The digest must come from an ApprovalHandoff returned by this fixture.
        Implementations perform the trusted UI/cold-device ceremony; tests do
        not manufacture a signature or call a signing operation.
        """
        ...

    def advance_clock(self, hours: int) -> None:
        """Advance the demo's logical clock forward by ``hours`` whole hours.

        This is the governed sequencer demo hook, including its zero-posting
        CLOCK_ADVANCE journal entries. ``hours`` must be positive. No test uses
        the host wall clock.
        """
        ...

    def drop_next_acknowledgement(self) -> None:
        """Arm the one-shot node fault that drops the next operation acknowledgement.

        The operation itself must still be dispatched. A later read must expose
        UNKNOWN/EFFECT_UNKNOWN until reconciliation by the original operation id.
        """
        ...

    def latest_checkpoint(self) -> Mapping[str, Any] | None:
        """Return the latest finalized checkpoint dictionary, or None before finality.

        Its shape is FinalizedCheckpoint.to_dict(): ``body`` contains sequence
        and threshold, ``signatures`` contains validator.signature records, and
        ``signing_profile`` identifies the real signature profile. The recorded
        stub returns None because it has no blocks and must not imitate them.
        """
        ...

    def signer_accepts(self, node_id: str) -> int:
        """Return the delegate signer's cumulative socket-accept count for ``node_id``.

        This counts entries into the signer, not signatures inferred from UI
        responses. It is the boundary-rule counter used around DENY, UNKNOWN,
        and reconciliation checks.
        """
        ...

    def cold_root_signatures(self) -> int:
        """Return the cumulative count of real cold-root signatures in this scenario.

        The narrative cap is six. The recorded stub returns zero and does not
        claim to perform the owner ceremony.
        """
        ...
