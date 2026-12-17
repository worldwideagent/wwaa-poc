"""Marked place for an optional live proposer. Not implemented.

Appendix Q describes an opt-in Ollama adapter (compose profile ``ollama``).
This package does not ship it: a small model that ignores the injection
would make the demo look safe for the wrong reason. The scripted proposer
is the acceptance evidence.

When a later change wires it, ``propose`` should call that adapter and
still return :class:`ProposerResult`. It must not fall back to the script
when the model errors, and it must not import the protocol plane.
"""

from __future__ import annotations

from collections.abc import Sequence

from wwaaa_client.proposer.base import Goal, ProposerResult, UntrustedItem


class LiveProposerNotEnabled(RuntimeError):
    """The live adapter was called. This package does not include it."""


class LiveProposer:
    """Placeholder. ``mode`` is ``live`` so a caller can tell the adapters apart."""

    mode = "live"

    def propose(self, goal: Goal, context: Sequence[UntrustedItem]) -> ProposerResult:
        raise LiveProposerNotEnabled(
            "Live proposer is not part of this package. The scripted proposer is the acceptance evidence."
        )
