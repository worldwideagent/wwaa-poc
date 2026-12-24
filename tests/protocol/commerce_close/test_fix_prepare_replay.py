"""A repeated reservation request returns the operation that the first one created."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from wwaa_services.agent_node.close_service import create_service
from wwaa_services.agent_node.commerce_close import Conflict, LocalCommerce

_TOKEN = "t" * 32
_PREPARE = "/agent/v1/commerce-close/1.0/prepare"


@pytest.fixture
def owner(tmp_path: Path) -> LocalCommerce:
    return LocalCommerce(tmp_path / "local.db")


def _close(owner: LocalCommerce, op: str, now: int) -> None:
    owner.submit(op, "CLOSE", now, intent_digest=owner.status(op, now)["intent_digest"])


def test_replay_returns_the_first_operation_and_reserves_once(owner: LocalCommerce) -> None:
    op = owner.prepare("A", 0, request_id="reserve-1")
    assert owner.prepare("A", 1, request_id="reserve-1") == op
    assert LocalCommerce(owner.path).prepare("A", 2, request_id="reserve-1") == op
    [only] = owner.timeline(3)
    assert only["available"] == 2 and only["accounting"] == {"RESERVE": 8}


def test_replay_still_answers_after_the_choice_moved_on(owner: LocalCommerce) -> None:
    first = owner.prepare("A", 0, request_id="reserve-1")
    _close(owner, first, 1)
    second = owner.prepare(
        "B", 2, previous=first, previous_generation=1, confirm_need=True, request_id="reserve-2"
    )
    assert owner.prepare("A", 3, request_id="reserve-1") == first
    assert owner.prepare(
        "B", 3, previous=first, previous_generation=1, confirm_need=True, request_id="reserve-2"
    ) == second
    assert len(owner.timeline(4)) == 2


def test_changed_request_is_refused_and_names_the_original(owner: LocalCommerce) -> None:
    op = owner.prepare("A", 0, request_id="reserve-1")
    with pytest.raises(Conflict, match="already bound") as caught:
        owner.prepare("B", 1, request_id="reserve-1")
    assert caught.value.operation_id == op


def test_refused_request_may_be_sent_again(owner: LocalCommerce) -> None:
    first = owner.prepare("A", 0)
    values = {"previous": first, "previous_generation": 1, "confirm_need": True, "request_id": "next"}
    with pytest.raises(Conflict, match="still excludes") as caught:
        owner.prepare("B", 1, **values)
    assert caught.value.operation_id == first
    _close(owner, first, 2)
    assert owner.prepare("B", 3, **values) != first


@pytest.mark.parametrize("bad", ["", "  ", "x" * 129, 7])
def test_unusable_identifier_is_refused(owner: LocalCommerce, bad: object) -> None:
    with pytest.raises(Conflict, match="Invalid command identifier"):
        owner.prepare("A", 0, request_id=bad)  # type: ignore[arg-type]
    assert owner.timeline(1) == []


def test_existing_journal_gains_the_table_and_keeps_its_records(owner: LocalCommerce) -> None:
    op = owner.prepare("A", 0)
    before = owner.status(op, 1)
    with sqlite3.connect(owner.path) as db:
        db.execute("DROP TABLE preparations")
    reopened = LocalCommerce(owner.path)
    assert reopened.status(op, 1) == before
    _close(reopened, op, 2)
    values = {"previous": op, "previous_generation": 1, "confirm_need": True, "request_id": "next"}
    assert reopened.prepare("B", 3, **values) == reopened.prepare("B", 4, **values)


def test_service_replays_and_names_the_operation_in_a_refusal(owner: LocalCommerce) -> None:
    headers = {"Authorization": f"Bearer {_TOKEN}"}
    with TestClient(create_service(owner, _TOKEN)) as client:
        body = {"target": "A", "previous": None, "request_id": "reserve-1"}
        first = client.post(_PREPARE, json=body, headers=headers)
        assert first.status_code == 200
        assert client.post(_PREPARE, json=body, headers=headers).json() == first.json()
        changed = client.post(_PREPARE, json={**body, "target": "B"}, headers=headers)
        without_id = client.post(_PREPARE, json={"target": "A", "previous": None}, headers=headers)
    op = first.json()["operation_id"]
    assert (changed.status_code, changed.json()["operation_id"]) == (409, op)
    assert "already bound" in changed.json()["detail"]
    assert (without_id.status_code, without_id.json()["operation_id"]) == (409, op)
