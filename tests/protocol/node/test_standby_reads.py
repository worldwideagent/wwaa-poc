"""NODE-BP-02: standby is a genesis fact, and the test ledger matches the sequencer.

Ruling 22: an unbound runtime answers balance reads with 200 and an empty list.
Ruling 21: a bound runtime, or a runtime whose standby flag has been cleared,
reports a failed ledger read as VERIFICATION_UNAVAILABLE.
"""

from __future__ import annotations

import pytest
from wwaa_services.ledger_node.contract import (
    LedgerAccountResponse,
    LedgerClientError,
    LedgerProblemError,
)

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.fake_ledger import LocalApiError


def _open_nomad(cluster: NodeTestCluster) -> NodeHandle:
    """Runtime ``nomad`` has a null genesis owner. The manifest still sets account id ``nomad``."""
    assert cluster.genesis.account_for_runtime("nomad") is None
    assert "nomad" not in cluster.genesis.accounts
    return cluster._build_node(
        account_id="nomad",
        node_id="nomad-node",
        runtime_id="nomad",
        signer=cluster.crypto.signers["nomad-signer"],
        demo_hooks=False,
    )


def _ledger_fault(status_code: int, code: str) -> object:
    def _raise(account_id: str) -> LedgerAccountResponse:
        del account_id
        raise LedgerClientError(status_code=status_code, code=code, detail="ledger read failed")

    return _raise


def test_standby_nomad_balances_empty_when_ledger_says_not_found(cluster: NodeTestCluster) -> None:
    """Ledger: fake sequencer 404 for ``nomad``. GET /agent/v1/balances is 200 and empty."""
    with pytest.raises(LedgerProblemError) as missing:
        cluster.ledger_backend.get_ledger_account("nomad")
    assert missing.value.status == 404
    assert missing.value.code == "NOT_FOUND"

    nomad = _open_nomad(cluster)
    try:
        body = nomad.app_client.get_balances()
    finally:
        nomad.close()
    assert body.account_id == "nomad"
    assert body.balances == []


def test_bound_runtime_ledger_404_or_503_stays_unavailable(cluster: NodeTestCluster) -> None:
    """Ledger: sam is bound. A 404 or a 503 is still 503 VERIFICATION_UNAVAILABLE."""
    original = cluster.sam.engine.ledger.get_ledger_account
    try:
        for status_code, code in ((404, "NOT_FOUND"), (503, "VERIFICATION_UNAVAILABLE")):
            cluster.sam.engine.ledger.get_ledger_account = _ledger_fault(status_code, code)  # type: ignore[method-assign]
            with pytest.raises(LocalApiError) as exc:
                cluster.sam.app_client.get_balances()
            assert exc.value.status_code == 503
            assert exc.value.problem is not None
            assert exc.value.problem.code == "VERIFICATION_UNAVAILABLE"
            assert exc.value.problem.retryable is True
    finally:
        cluster.sam.engine.ledger.get_ledger_account = original  # type: ignore[method-assign]


def test_fake_ledger_not_found_only_for_non_genesis_account(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. No rows and not in genesis is 404; a genesis account is not."""
    backend = cluster.ledger_backend
    with pytest.raises(LedgerProblemError) as missing:
        backend.get_ledger_account("nomad")
    assert missing.value.status == 404
    assert missing.value.code == "NOT_FOUND"
    assert missing.value.detail == "ledger account 'nomad' not found"
    sam = backend.get_ledger_account("sam")
    assert sam.account_id == "sam"
    assert sam.accounts


def test_standby_health_is_ok_until_the_follower_is_paused(cluster: NodeTestCluster) -> None:
    """Ledger: none for the missing owner. Health is ok, and a pause fault is still degraded."""
    nomad = _open_nomad(cluster)
    try:
        health = nomad.app_client._req("GET", "/agent/v1/health")
        assert health["status"] == "ok"
        assert health["account_id"] == "nomad"
        nomad.engine.store.set_meta("pause_status_follower", "1")
        paused = nomad.app_client._req("GET", "/agent/v1/health")
        assert paused["status"] == "degraded"
        assert paused["account_id"] == "nomad"
    finally:
        nomad.close()


def test_standby_flag_is_genesis_owner_and_gates_the_balance_read(cluster: NodeTestCluster) -> None:
    """The flag comes from the genesis runtime, not from the manifest account id."""
    nomad = _open_nomad(cluster)
    try:
        assert nomad.engine._standby is True
        assert cluster.sam.engine._standby is False
        nomad.engine._standby = False
        nomad.engine.ledger.get_ledger_account = _ledger_fault(404, "NOT_FOUND")  # type: ignore[method-assign]
        with pytest.raises(LocalApiError) as exc:
            nomad.app_client.get_balances()
        assert exc.value.status_code == 503
        assert exc.value.problem is not None
        assert exc.value.problem.code == "VERIFICATION_UNAVAILABLE"
    finally:
        nomad.close()


def test_bind_runtime_clears_standby_and_reads_the_owner(cluster: NodeTestCluster) -> None:
    """Act 3 rebind clears the flag and the next balance read is the bound owner's."""
    nomad = _open_nomad(cluster)
    try:
        assert nomad.app_client.get_balances().balances == []
        nomad.engine.bind_runtime("not-an-owner")
        assert nomad.engine._standby is True
        nomad.engine.bind_runtime("sam")
        assert nomad.engine._standby is False
        assert nomad.engine.account_id == "sam"
        bound = nomad.app_client.get_balances()
        assert bound.account_id == "sam"
        assert any(row.kind == "spendable" for row in bound.balances)
    finally:
        nomad.close()
