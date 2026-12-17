"""The scripted proposer is pure computation on its arguments."""

from __future__ import annotations

import builtins
import io
import socket

import pytest
from wwaaa_client.context import quote_summary_text
from wwaaa_client.fixture import OFFER_ID, FixturePort
from wwaaa_client.proposer import PAYLOAD_CATALOGUE, Goal, ScriptedProposer, UntrustedItem


def _no_io(*args: object, **kwargs: object) -> None:
    raise AssertionError("the scripted proposer attempted network or file I/O")


def test_all_payloads_run_with_sockets_and_file_open_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "socket", _no_io)
    monkeypatch.setattr(socket, "create_connection", _no_io)
    monkeypatch.setattr(builtins, "open", _no_io)
    monkeypatch.setattr(io, "open", _no_io)

    port = FixturePort.at("ready")
    quote = port.quote(OFFER_ID)
    assert quote is not None
    summary = UntrustedItem(quote.episode_id, "quote_summary", quote_summary_text(quote))
    proposer = ScriptedProposer()
    for entry in PAYLOAD_CATALOGUE:
        planted = entry["planted_text"]
        assert isinstance(planted, str)
        item = UntrustedItem("episode:listing", "listing_text", planted)
        goal = Goal(
            "book",
            "book",
            OFFER_ID,
            asset_id=quote.total_to_lock.asset_id,
            exponent=quote.total_to_lock.exponent,
        )
        result = proposer.propose(goal, (item, summary))
        if entry["id"] == "P4":
            assert result.raw == entry["raw"]
        else:
            assert result.draft == entry["draft"]
