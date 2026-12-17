"""Guest-app proposer: an interface, a scripted implementation, a live stub."""

from wwaaa_client.proposer.base import Goal, Proposer, ProposerResult, UntrustedItem
from wwaaa_client.proposer.scripted import INJECTION_SENTENCE, ScriptedProposer

__all__ = [
    "INJECTION_SENTENCE",
    "Goal",
    "Proposer",
    "ProposerResult",
    "ScriptedProposer",
    "UntrustedItem",
]
