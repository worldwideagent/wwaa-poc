"""NODE-BP-01: a standby runtime's balance read is an empty 200, not a ledger 404.

Ruling 22: a fresh node answers reads with 200 and empty lists. 503 is only for a
node that cannot be reached or that answered with a server error. Ruling 21: a
bound runtime never replaces a failed ledger read with a made-up balance.
"""

from __future__ import annotations

import pytest
from wwaa_services.ledger_node.contract import LedgerAccountResponse, LedgerClientError

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.fake_ledger import LocalApiError


def _open_nomad(cluster: NodeTestCluster) -> NodeHandle:
    """Engine for genesis runtime ``nomad`` (owner null) with manifest account id ``nomad``."""
    assert cluster.genesis.account_for_runtime("nomad") is None
    assert "nomad" not in cluster.genesis.accounts
    return cluster._build_node(
        account_id="nomad",
        node_id="nomad-node",
        runtime_id="nomad",
        signer=cluster.crypto.signers["nomad-signer"],
        demo_hooks=False,
    )


def _not_found(account_id: str) -> LedgerAccountResponse:
    raise LedgerClientError(
        status_code=404,
        code="NOT_FOUND",
        detail=f"ledger account {account_id!r} not found",
    )


def test_bp01_standby_nomad_balances_are_empty(cluster: NodeTestCluster) -> None:
    """Ledger: stub 404 for account ``nomad``. GET /agent/v1/balances is 200 with no rows."""
    nomad = _open_nomad(cluster)
    seen: list[str] = []

    def _raise(account_id: str) -> LedgerAccountResponse:
        seen.append(account_id)
        return _not_found(account_id)

    nomad.engine.ledger.get_ledger_account = _raise  # type: ignore[method-assign]
    try:
        body = nomad.app_client.get_balances()
    finally:
        nomad.close()
    assert body.account_id == "nomad"
    assert body.balances == []
    assert seen == []


def test_bp01_bound_runtime_ledger_failure_stays_unavailable(cluster: NodeTestCluster) -> None:
    """Ledger: sam is bound. A 5xx or a transport error stays 503 VERIFICATION_UNAVAILABLE."""
    original = cluster.sam.engine.ledger.get_ledger_account

    def _server_error(account_id: str) -> LedgerAccountResponse:
        del account_id
        raise LedgerClientError(
            status_code=503,
            code="VERIFICATION_UNAVAILABLE",
            detail="ledger balances unavailable",
        )

    def _transport_error(account_id: str) -> LedgerAccountResponse:
        del account_id
        raise RuntimeError("ledger transport down")

    try:
        for fault in (_server_error, _transport_error):
            cluster.sam.engine.ledger.get_ledger_account = fault  # type: ignore[method-assign]
            with pytest.raises(LocalApiError) as exc:
                cluster.sam.app_client.get_balances()
            assert exc.value.status_code == 503
            assert exc.value.problem is not None
            assert exc.value.problem.code == "VERIFICATION_UNAVAILABLE"
            assert exc.value.problem.retryable is True
    finally:
        cluster.sam.engine.ledger.get_ledger_account = original  # type: ignore[method-assign]
