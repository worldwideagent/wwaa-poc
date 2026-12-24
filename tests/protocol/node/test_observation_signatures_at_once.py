"""Concurrent observation signatures must merge before evidence settlement."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor, wait
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from wwaa_core.errors import Stage
from wwaa_services.agent_node.runtime.border_intake import BorderIntake, _evidence_settlement_operation_id
from wwaa_services.agent_node.store import NodeStore

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_two_requests_at_once import _observe_draft

WAIT_FOR_SECOND_S = 2.0
PROCESS_SECOND_WAIT_S = 1.0
JOIN_TIMEOUT_S = 20.0

# Records one signature and waits between reading the row and saving it until the parent writes a line.
_CHILD_SCRIPT = '''
import json
import sys
from types import SimpleNamespace

from wwaa_services.agent_node.runtime.border_intake import BorderIntake
from wwaa_services.agent_node.store import NodeStore

store = NodeStore(sys.argv[1])
real_get = store.get_observation


def pause_after_read(obs_key):
    row = real_get(obs_key)
    print("ready", flush=True)
    sys.stdin.readline()
    return row


store.get_observation = pause_after_read
border = BorderIntake(SimpleNamespace(store=store, account_id="child"))
border.record_observation_signature(**json.loads(sys.argv[2]))
store.close()
'''


def _prepare_observation_pair(
    cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    *,
    suffix: str,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Sign both statements while keeping Alex's observation row empty for the race."""
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"
    assert alex.engine.store.get_observation(obs_key) is None

    sam_peer = sam.engine.peer_client_for("alex")
    assert sam_peer is not None
    sam_envelopes: list[dict[str, Any]] = []

    def hold_sam_envelope(envelope: dict[str, Any]) -> Any:
        sam_envelopes.append(envelope)
        raise httpx.ConnectError("hold Sam's envelope for the race")

    with monkeypatch.context() as patch:
        patch.setattr(sam_peer, "post_consultations", hold_sam_envelope)
        sam_obs = sam.app_client.submit_draft(
            _observe_draft(pinned.term_cid, f"obs-sam-{suffix}", "alex"),
            idempotency_key=f"obs-sam-{suffix}",
        )
    assert sam_obs.stage is Stage.UNKNOWN
    assert len(sam_envelopes) == 1
    assert alex.engine.store.get_observation(obs_key) is None

    alex_peer = alex.engine.peer_client_for("sam")
    assert alex_peer is not None
    alex_envelopes: list[dict[str, Any]] = []
    local_calls: list[dict[str, Any]] = []

    def hold_alex_envelope(envelope: dict[str, Any]) -> Any:
        alex_envelopes.append(envelope)
        raise httpx.ConnectError("hold Alex's envelope for the race")

    def keep_local_call(**kwargs: Any) -> None:
        local_calls.append(kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(alex_peer, "post_consultations", hold_alex_envelope)
        patch.setattr(alex.engine.border, "store_observation_signature", lambda **_kwargs: ([], False))
        patch.setattr(alex.engine.border, "record_observation_signature", keep_local_call)
        alex_obs = alex.app_client.submit_draft(
            _observe_draft(pinned.term_cid, f"obs-alex-{suffix}", "sam"),
            idempotency_key=f"obs-alex-{suffix}",
        )
    assert alex_obs.stage is Stage.UNKNOWN
    assert len(alex_envelopes) == 1 and len(local_calls) == 1
    sam_env = sam_envelopes[0]
    local_call = local_calls[0]
    assert sam_env["payload"] == local_call["statement"]
    assert sam_env["att"][0]["key_id"] != local_call["signature_block"]["key_id"]
    assert alex.engine.store.get_observation(obs_key) is None
    return sam_env, local_call, obs_key


def _record_local_call(border: BorderIntake, local_call: dict[str, Any]) -> None:
    border.record_observation_signature(**local_call)


@pytest.mark.parametrize("first", ["peer", "own"], ids=["peer-first", "own-first"])
def test_both_signatures_at_once_settle_the_hold_once(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    first: str,
) -> None:
    """Neither arrival order may lose a signature or skip the hold settlement."""
    suffix = f"race-{first}"
    sam_env, local_call, obs_key = _prepare_observation_pair(fresh_real_cluster, monkeypatch, suffix=suffix)
    alex = fresh_real_cluster.alex
    border = alex.engine.border
    settle_op_id = _evidence_settlement_operation_id(local_call["statement_digest"])
    assert settle_op_id is not None
    assert alex.engine.store.get_observation(obs_key) is None

    at_gap = threading.Event()
    go_on = threading.Event()
    second_done = threading.Event()
    paused = False
    sent_operations: Counter[str] = Counter()
    real_get = alex.engine.store.get_observation
    real_submit = alex.engine.ledger.submit_ledger_op

    def pause_after_lookup(key: str) -> dict[str, Any] | None:
        nonlocal paused
        row = real_get(key)
        if key == obs_key and not paused:
            paused = True
            at_gap.set()
            if not go_on.wait(JOIN_TIMEOUT_S):
                raise TimeoutError("first observation signature was not released")
        return row

    def count_submissions(body: Any, **kwargs: Any) -> Any:
        sent_operations[body.operation_id] += 1
        return real_submit(body, **kwargs)

    peer_call = partial(border.handle_envelope, "consultations", sam_env)
    own_call = partial(_record_local_call, border, local_call)
    first_call, second_call = (peer_call, own_call) if first == "peer" else (own_call, peer_call)

    def run_second() -> Any:
        try:
            return second_call()
        finally:
            second_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(alex.engine.store, "get_observation", pause_after_lookup)
        patch.setattr(alex.engine.ledger, "submit_ledger_op", count_submissions)
        first_future = pool.submit(first_call)
        second_future: Future[Any] | None = None
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "first signature did not finish reading the observation"
            second_future = pool.submit(run_second)
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            go_on.set()
        first_future.result(timeout=JOIN_TIMEOUT_S)
        assert second_future is not None
        second_future.result(timeout=JOIN_TIMEOUT_S)

    row = alex.engine.store.get_observation(obs_key)
    assert row is not None
    key_ids = {signature["key_id"] for signature in row["signatures"]}
    assert key_ids == {sam_env["att"][0]["key_id"], local_call["signature_block"]["key_id"]}
    assert len(row["signatures"]) == 2 and row["settled"] is True
    assert fresh_real_cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "SETTLED"
    assert sent_operations == Counter({settle_op_id: 1})
    settle_row = alex.engine.store.get_operation(settle_op_id)
    assert settle_row is not None and settle_row["stage"] == Stage.CONFIRMED.value


def test_observation_signatures_from_two_processes(tmp_path: Path) -> None:
    """The node runs as one process. Should two ever share the file, the database lets one wait for the other."""
    db_path = tmp_path / "shared-node.sqlite"
    common = {
        "term_cid": "term-process-race",
        "slot": "slot-a",
        "statement": {"value": "same-statement"},
        "statement_digest": "digest-process-race",
        "epoch": 7,
    }
    child_request = {**common, "signature_block": {"key_id": "key-a"}}

    with NodeStore(db_path) as store, ThreadPoolExecutor(max_workers=2) as pool:
        border = BorderIntake(SimpleNamespace(store=store, account_id="parent"))  # type: ignore[arg-type]
        child = subprocess.Popen(
            [sys.executable, "-c", _CHILD_SCRIPT, str(db_path), json.dumps(child_request)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        )
        try:
            assert child.stdin is not None and child.stdout is not None
            # A library may write a line of its own first.
            said_ready = pool.submit(lambda lines: "ready\n" in lines, child.stdout)
            assert said_ready.result(timeout=JOIN_TIMEOUT_S), "the child ended before it read the row"
            second = pool.submit(
                border.record_observation_signature, **common, signature_block={"key_id": "key-b"}
            )
            # Shorter than the time that SQLite waits for a lock.
            wait([second], timeout=PROCESS_SECOND_WAIT_S)
            child.stdin.write("go\n")
            child.stdin.close()
            assert child.wait(timeout=JOIN_TIMEOUT_S) == 0
            second.result(timeout=JOIN_TIMEOUT_S)
        finally:
            child.kill()
            child.wait()
        row = store.get_observation("term-process-race:slot-a")

    assert row is not None
    assert [signature["key_id"] for signature in row["signatures"]] == ["key-a", "key-b"]


def test_a_known_signature_changes_nothing(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reprocessing a known signature must preserve the settled evidence without another ledger operation."""
    sam_env, local_call, obs_key = _prepare_observation_pair(
        fresh_real_cluster, monkeypatch, suffix="duplicate"
    )
    alex = fresh_real_cluster.alex
    border = alex.engine.border
    border.record_observation_signature(**local_call)
    response = border.handle_envelope("consultations", sam_env)
    assert response.accepted is True
    before = alex.engine.store.get_observation(obs_key)
    assert before is not None and before["settled"] is True
    assert len(before["signatures"]) == 2

    sent_operations: Counter[str] = Counter()
    real_submit = alex.engine.ledger.submit_ledger_op

    def count_submissions(body: Any, **kwargs: Any) -> Any:
        sent_operations[body.operation_id] += 1
        return real_submit(body, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(alex.engine.ledger, "submit_ledger_op", count_submissions)
        border.record_observation_signature(
            term_cid=local_call["term_cid"],
            slot=local_call["slot"],
            statement=sam_env["payload"],
            statement_digest=local_call["statement_digest"],
            signature_block=sam_env["att"][0],
            epoch=local_call["epoch"],
            from_peer=True,
        )

    assert alex.engine.store.get_observation(obs_key) == before
    assert sent_operations == Counter()
