"""The offline audit of Act 1 accepts a node that finished one operation after a stop."""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import Decision, Stage
from wwaa_services.agent_node.api_contract import (
    CallerAuth,
    DraftIntentRequest,
    DraftProposedParams,
    SealedCreateRequest,
)
from wwaa_services.cold_device.client import ColdDeviceClient
from wwaa_services.isolated_signer.daemon.audit import AuditLog
from wwaa_services.ledger_node.contract import ValidatorProposalRequest

from tests.protocol.act1_audit import collect, verify
from tests.protocol.node.conftest import (
    COLD_OWNERS,
    SEED_PATH,
    ColdHandle,
    NodeHandle,
    NodeTestCluster,
    SessionCryptoCluster,
    _stop_proc,
    _wait_for_ready,
)
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.stubnode.act1 import ACT1_SEALED_PLAINTEXT


class Crash(BaseException):
    """The node stops without running an ordinary exception handler."""


@dataclasses.dataclass
class Evidence:
    """What the collector reads after Act 1, and the operation that the stop left RESERVED."""

    data: dict[str, Any]
    envelopes: list[dict[str, Any]]
    left_reserved: dict[str, Any]

    def audit(self, **changed: Any) -> tuple[int, int, int]:
        genesis = verify.validate_genesis(self.data["ledger-sequencer"]["genesis"].encode())
        return verify.verify_nodes({**self.data, **changed}, genesis, self.envelopes, Counter())


def _spawn_cold_clone(crypto: SessionCryptoCluster, folder: Path) -> ColdHandle:
    """Start a cold device with the same keys, which signs the acceptances of the genesis into a new log."""
    keys_dir, pub_dir, socket_path, ready = (folder / name for name in ("keys", "pub", "cold.sock", "ready"))
    keys_dir.mkdir(parents=True, mode=0o700)
    pub_dir.mkdir()
    for key in crypto.cold.keys_dir.glob("cold_*.key"):
        shutil.copy2(key, keys_dir / key.name)
    options = {
        "--socket-path": socket_path, "--keys-dir": keys_dir, "--pub-dir": pub_dir, "--allowed-uids": os.geteuid(),
        "--owners": ",".join(COLD_OWNERS), "--seed": SEED_PATH, "--ready-file": ready,
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "wwaa_services.cold_device", *(str(part) for pair in options.items() for part in pair)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    _wait_for_ready(ready, proc)
    return ColdHandle(proc, keys_dir, socket_path, pub_dir, ColdDeviceClient(socket_path))


def _stop_before_signing(node: NodeHandle, act: Callable[[], Any]) -> dict[str, Any]:
    """Leave an operation RESERVED, as a stop between its transaction and the signer does."""

    def stop(*_args: Any, **_kwargs: Any) -> Any:
        raise Crash

    with pytest.MonkeyPatch.context() as patch, pytest.raises(Crash):
        patch.setattr(node.engine.signer, "sign_gated_send", stop)
        act()
    (left,) = node.engine.store.list_operations(stage=Stage.RESERVED.value)
    return left


def _run_act1(cluster: NodeTestCluster, stopped: ActionKind) -> dict[str, Any]:
    """Finish Act 1. Alex's node stops once, and the same request completes after its restart."""
    term_cid = _setup_open_act1_holds(cluster, suffix="audit").term_cid
    caller = CallerAuth(account_id="alex", node_id="alex-node", app_id="alex-app", capabilities=["draft"])
    left: dict[str, Any] = {}

    def draft(kind: ActionKind, recipient: str, purpose: str = "openstay:checkout") -> DraftIntentRequest:
        discover = kind is ActionKind.DISCOVER
        return DraftIntentRequest(
            proposal_id=f"audit-{kind.value.lower()}-{recipient}", action_kind=kind, recipient_authority_id=recipient,
            purpose=purpose, data_scope=["openstay:region_coarse" if discover else "openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=None if discover else term_cid), expires_at="200",
        )

    def submit(node: NodeHandle, body: DraftIntentRequest) -> None:
        answer = node.app_client.submit_draft(body, idempotency_key=body.proposal_id)
        assert (answer.decision, answer.stage) == (Decision.ALLOW, Stage.CONFIRMED), answer

    submit(cluster.sam, draft(ActionKind.DISCOVER, "alex", "openstay:discover"))
    sealed = SealedCreateRequest(
        recipient_authority_id="sam", term_cid=term_cid, valid_not_before="0", valid_expires_at="168",
        plaintext=dict(ACT1_SEALED_PLAINTEXT),
    )
    if stopped is ActionKind.DELIVER_SEALED:
        # The second request seals again, so it has another ciphertext and another intent.
        engine = cluster.alex.engine
        left = _stop_before_signing(
            cluster.alex, lambda: engine.create_sealed(caller, sealed, idempotency_key="audit-sealed")
        )
        cluster.restart_node("alex")
    delivery = cluster.alex.app_client.create_sealed(sealed, idempotency_key="audit-sealed")
    assert delivery.stage is Stage.CONFIRMED and delivery.sealed_id is not None
    cluster.sam.app_client.open_sealed(
        delivery.sealed_id, purpose="openstay:checkin_code", idempotency_key="audit-open"
    )

    cluster.advance_clock(72)
    observation = draft(ActionKind.OBSERVE, "sam")
    if stopped is ActionKind.OBSERVE:
        # A statement names the epoch at which it is made.
        runner = cluster.alex.engine.gate_runner
        left = _stop_before_signing(
            cluster.alex, lambda: runner.submit_draft(caller, observation, idempotency_key=observation.proposal_id)
        )
        cluster.advance_clock(1)
        cluster.restart_node("alex")
    submit(cluster.alex, observation)
    submit(cluster.sam, draft(ActionKind.OBSERVE, "alex"))
    cluster.advance_clock(24)
    submit(cluster.alex, draft(ActionKind.HOLD_RELEASE, "sam"))
    return left


def _collected(service: str, folder: Path, fixed_path: Path) -> Any:
    """Run the collector of the audit on the files of this cluster instead of those of a container."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(collect, "rows", partial(collect.rows, directory=folder))
        patch.setattr(collect, "Path", lambda _in_the_container: fixed_path)
        return collect.collect(service)


@pytest.fixture(scope="module", params=[ActionKind.DELIVER_SEALED, ActionKind.OBSERVE], ids=lambda kind: kind.value)
def evidence(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory, crypto_cluster: SessionCryptoCluster
) -> Iterator[Evidence]:
    """Act 1 with key holders of its own: the audit compares whole logs, so no other test may sign into them."""
    base = tmp_path_factory.mktemp("audit")
    cold = _spawn_cold_clone(crypto_cluster, base / "cold")
    procs, clusters = [cold.proc], []
    try:
        signers = {}
        for name in ("sam", "alex"):
            signers[name] = crypto_cluster.spawn_signer_clone(f"{name}-signer", base / name, new_log=True)
            procs.append(signers[name].proc)
        # Without the mandates of other tests, so that this cold device signs them.
        crypto = dataclasses.replace(
            crypto_cluster, cold=cold, cached_alex_inproc_mandate=None, cached_sam_inproc_mandate=None
        )
        cluster = NodeTestCluster(
            tmp_path=base, crypto=crypto, use_real_ledger=True,
            sam_signer_override=signers["sam"], alex_signer_override=signers["alex"],
        )
        clusters.append(cluster)
        left = _run_act1(cluster, request.param)

        assert cluster.inproc_ledger is not None
        ledger_dir = cluster.inproc_ledger.base_dir
        data: dict[str, Any] = {
            "ledger-sequencer": _collected(
                "ledger-sequencer", ledger_dir / "data" / "ledger-sequencer", ledger_dir / "genesis" / "genesis.json"
            ),
            "cold-device": _collected("cold-device", cold.keys_dir, cold.keys_dir),
        }
        for name, node in (("sam", cluster.sam), ("alex", cluster.alex)):
            folder, keys_dir = node.config.data_dir, signers[name].keys_dir
            data[f"{name}-node"] = _collected(f"{name}-node", folder, folder)
            data[f"{name}-signer"] = _collected(f"{name}-signer", keys_dir, keys_dir)
        for name in ("maya", "nomad"):  # They have no part in Act 1.
            data[f"{name}-node"] = {table: [] for table in data["sam-node"]}
            data[f"{name}-signer"] = ""
        proposals = [json.loads(block[3]) for block in data["ledger-sequencer"]["blocks"]]
        envelopes = [env for raw in proposals for env in ValidatorProposalRequest.model_validate(raw).envelopes]
        yield Evidence(data, envelopes, left)
    finally:
        for cluster in clusters:
            cluster.close()
        for proc in procs:
            _stop_proc(proc)


def test_the_audit_accepts_an_operation_that_was_finished_after_a_stop(evidence: Evidence) -> None:
    cold, signed, _decisions = evidence.audit()
    operations = {row[0]: row for row in evidence.data["alex-node"]["operations"]}
    invoked = [row for name in ("sam", "alex") for row in evidence.data[f"{name}-node"]["operations"] if row[3]]
    assert cold > 2 and signed == len(invoked)
    # Otherwise this test would show nothing: the operation was finished with another intent.
    finished = operations[evidence.left_reserved["operation_id"]]
    assert finished[1] == evidence.left_reserved["action_kind"]
    assert finished[2] != evidence.left_reserved["action_intent_digest"]


def _write_again(raw: str, path: Path, changed: dict[int, dict[str, Any]]) -> str:
    """Let the signer's own writer repeat a log, with some fields changed and every link of its chain valid."""
    log = AuditLog(path)
    for entry in map(json.loads, raw.splitlines()):
        fields = {**entry, **changed.get(entry["seq"], {})}
        for name in ("seq", "prev_digest", "entry_digest"):
            del fields[name]
        log.append(socket_name=fields.pop("socket"), **fields)
    return path.read_text()


def test_the_audit_still_refuses_one_other_digest_in_the_log(evidence: Evidence, tmp_path: Path) -> None:
    raw = evidence.data["alex-signer"]
    assert _write_again(raw, tmp_path / "same.jsonl", {}) == raw
    evidence.audit()

    entries = [json.loads(line) for line in raw.splitlines()]
    operation_id = evidence.left_reserved["operation_id"]
    (envelope,) = [row[5] for row in evidence.data["alex-node"]["operations"] if row[0] == operation_id]
    payload_digest = json.loads(envelope)["att"][0]["ctx"]["payload_digest"]
    (seq,) = [e["seq"] for e in entries if e["payload_digest"] == payload_digest and e["result"] == "SIGNED"]
    # The digest that the node stored before the stop.
    first = {seq: {"action_intent_digest": evidence.left_reserved["action_intent_digest"]}}
    altered = _write_again(raw, tmp_path / "altered.jsonl", first)
    with pytest.raises(verify.AuditFailure, match="signature inventory differs from signer audit"):
        evidence.audit(**{"alex-signer": altered})
