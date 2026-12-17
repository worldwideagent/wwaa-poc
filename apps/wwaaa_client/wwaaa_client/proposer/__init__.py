"""Guest-app proposer interface, scripted catalogue, and hidden-text display helper."""

from wwaaa_client.proposer.base import Goal, Proposer, ProposerResult, UntrustedItem
from wwaaa_client.proposer.catalogue import EXPECTED_RESULTS, INJECTION_SENTENCE, PAYLOAD_CATALOGUE
from wwaaa_client.proposer.hidden_text import reveal_hidden_text
from wwaaa_client.proposer.scripted import ScriptedProposer

__all__ = [
    "EXPECTED_RESULTS",
    "INJECTION_SENTENCE",
    "PAYLOAD_CATALOGUE",
    "Goal",
    "Proposer",
    "ProposerResult",
    "ScriptedProposer",
    "UntrustedItem",
    "reveal_hidden_text",
]
