"""Round 8: operation status is per account (ruling 21)."""

from __future__ import annotations

import pytest
from wwaa_core.errors import Stage
from wwaa_services.ledger_node.contract import (
    LedgerOperationStatusResponse,
    SequencerClient,
    SyncASGITransport,
    create_sequencer_app,
    export_sequencer_openapi,
)


def _operation_get() -> dict:
    return export_sequencer_openapi()["paths"]["/wwap/v1/operations/{operation_id}"]["get"]


@pytest.mark.xfail(strict=True, reason="round 8: operation status has no account_id query")
@pytest.mark.unit
def test_operation_status_documents_optional_account_scope() -> None:
    """The status route takes an optional account and names the 404 and 409 answers."""
    operation = _operation_get()
    params = [item for item in operation["parameters"] if item["name"] == "account_id"]
    assert len(params) == 1
    assert params[0]["in"] == "query"
    assert params[0].get("required") is not True
    assert "account" in operation["responses"]["404"]["description"].lower()
    assert "ambiguous" in operation["responses"]["409"]["description"].lower()


class _RecordingBackend:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    def get_ledger_operation(
        self,
        operation_id: str,
        *,
        account_id: str | None = None,
    ) -> LedgerOperationStatusResponse:
        self.calls.append((operation_id, account_id))
        return LedgerOperationStatusResponse(
            operation_id=operation_id,
            original_operation_id=operation_id,
            status="UNKNOWN",
            stage=Stage.UNKNOWN,
        )


@pytest.mark.xfail(strict=True, reason="round 8: operation status does not forward account_id")
@pytest.mark.unit
def test_operation_status_forwards_account_id_only_when_set() -> None:
    """The client and route pass account_id through, and omit the query when it is unset."""
    backend = _RecordingBackend()
    app = create_sequencer_app(backend)
    with SequencerClient("http://ledger-sequencer:7200", transport=SyncASGITransport(app)) as client:
        client.get_ledger_operation("op-1")
        client.get_ledger_operation("op-1", account_id="acct-sam")
    assert backend.calls == [("op-1", None), ("op-1", "acct-sam")]
