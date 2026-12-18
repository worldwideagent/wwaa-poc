"""Closed list of node-verified facts permitted to enter SPINE ``STATE`` (Ruling 15).

Boundary rule:
- An application proposes memory promotions; it NEVER commits them. Every
  application promotion proposal (into ``STATE``, ``INVARIANTS``, ``NOTES``, or
  ``PROCEDURES``) waits for owner cold-root approval and never reaches
  ``adjudicator.sock`` on its own.
- Only facts that the agent node itself verified against attested ledger
  finality (listed exhaustively in ``NodeVerifiedStateFact`` below) may be
  committed directly into ``STATE`` via ``adjudicator.sock``.
"""

from __future__ import annotations

from enum import StrEnum


class NodeVerifiedStateFact(StrEnum):
    """Exhaustive set of node-verified fact kinds eligible for direct ``STATE`` promotion.

    - ``LEDGER_FINALIZED_HOLDS``: hold lines confirmed ``FINAL`` on the ledger
      after a payer's ``PAY_HOLD`` operation reaches checkpoint finality.
    - ``FINALIZED_PINNED_TERMS``: the canonical ``terms`` record bound to a
      ``PAY_HOLD`` operation after the ledger confirms its hold(s) ``FINAL``.
    - ``FINAL_HOLD_RECEIPT``: the terminal settlement/release receipt recorded
      once every hold line of a finalized ``PAY_HOLD`` operation reaches a
      terminal state on the ledger.
    """

    LEDGER_FINALIZED_HOLDS = "protocol:holds_confirmed"
    FINALIZED_PINNED_TERMS = "protocol:pinned_terms"
    FINAL_HOLD_RECEIPT = "protocol:receipt_final"


ALLOWED_NODE_STATE_FACTS: frozenset[NodeVerifiedStateFact] = frozenset(NodeVerifiedStateFact)

__all__ = ["ALLOWED_NODE_STATE_FACTS", "NodeVerifiedStateFact"]
