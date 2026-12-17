"""Tests for SDK typed error mapping, token redaction, EventPoller, and stub schema enforcement."""

from __future__ import annotations

import pytest
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    CapabilityMissingError,
    Decision,
    DraftIntentRequest,
    DraftProposedParams,
    IdempotencyKeyReusedError,
    NotFoundError,
    NotImplementedApiError,
    ProposalTooLargeError,
    QuotaLimitError,
    ReasonCode,
    RevisionConflictError,
    SchemaInvalidError,
    TokenInvalidError,
    UnsupportedAppSchemaError,
    VerificationUnavailableError,
)

from tests.stubnode import SchemaValidationError, act1, build_act1_stub_node


@pytest.mark.unit
@pytest.mark.parametrize(
    ("status", "code", "exc_type"),
    [
        (400, "SCHEMA_INVALID", SchemaInvalidError),
        (401, "TOKEN_INVALID", TokenInvalidError),
        (403, "CAPABILITY_MISSING", CapabilityMissingError),
        (404, "NOT_FOUND", NotFoundError),
        (409, "IDEMPOTENCY_KEY_REUSED", IdempotencyKeyReusedError),
        (409, "REVISION_CONFLICT", RevisionConflictError),
        (413, "PROPOSAL_TOO_LARGE", ProposalTooLargeError),
        (422, "UNSUPPORTED_APP_SCHEMA", UnsupportedAppSchemaError),
        (429, "QUOTA_LIMIT", QuotaLimitError),
        (501, "NOT_IMPLEMENTED", NotImplementedApiError),
        (503, "VERIFICATION_UNAVAILABLE", VerificationUnavailableError),
    ],
)
def test_every_problem_code_maps_to_typed_exception(
    status: int,
    code: str,
    exc_type: type[Exception],
) -> None:
    stub = build_act1_stub_node()
    stub.inject_error(
        "submit_draft",
        status=status,
        code=code,
        detail=f"simulated {code}",
        op_ref="op-err-1",
        retryable=(status in {429, 503}),
    )
    with AgentClient("http://sam-node:7100", stub.token, transport=stub.transport()) as client:
        with pytest.raises(exc_type) as exc_info:
            client.submit_draft(
                DraftIntentRequest(
                    proposal_id="prop-err",
                    action_kind=ActionKind.DISCOVER,
                    purpose="openstay:discover",
                    data_scope=[],
                    recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                    proposed_params=DraftProposedParams(),
                    expires_at="100",
                ),
                idempotency_key="k-err",
            )
    err = exc_info.value
    assert err.status_code == status  # type: ignore[attr-defined]
    assert err.code == code  # type: ignore[attr-defined]
    assert err.operation_id == "op-err-1"  # type: ignore[attr-defined]
    assert err.retryable is (status in {429, 503})  # type: ignore[attr-defined]


@pytest.mark.unit
def test_auth_and_capability_errors_and_token_redaction() -> None:
    stub = build_act1_stub_node()

    with AgentClient("http://sam-node:7100", "wrong-token", transport=stub.transport()) as bad:
        assert "wrong-token" not in repr(bad)
        with pytest.raises(TokenInvalidError):
            bad.get_health()

    with AgentClient("http://sam-node:7100", "stub-token-readonly", transport=stub.transport()) as ro:
        assert ro.get_health().status == "ok"
        with pytest.raises(CapabilityMissingError):
            ro.open_sealed(act1.ACT1_SEALED_ID, purpose="openstay:access", idempotency_key="k-1")

    with AgentClient("http://sam-node:7100", "stub-token-no-sealed", transport=stub.transport()) as ns:
        with pytest.raises(CapabilityMissingError):
            ns.open_sealed(act1.ACT1_SEALED_ID, purpose="openstay:access", idempotency_key="k-2")


@pytest.mark.unit
def test_poller_cursor_persistence_and_kind_filtering() -> None:
    stub = build_act1_stub_node(simulate_lost_ack=False)
    with AgentClient("http://sam-node:7100", stub.token, transport=stub.transport()) as client:
        # Emit first batch of events via discovery.
        client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-p1",
                action_kind=ActionKind.DISCOVER,
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                proposed_params=DraftProposedParams(),
                expires_at="168",
            ),
            idempotency_key="poll-1",
        )

        saved_cursors: list[str] = []
        poller1 = client.poller(wait_ms=0, limit=1)
        batch1 = list(poller1.iter_events(max_polls=3, stop_when_empty=True, on_cursor=saved_cursors.append))
        assert len(batch1) == 2
        assert saved_cursors[-1] == batch1[-1].seq

        # Caller persists cursor and later starts a brand-new poller from that cursor.
        persisted_cursor = saved_cursors[-1]
        poller2 = client.poller(wait_ms=0)
        empty_page = poller2.poll_once(cursor=persisted_cursor)
        assert empty_page.events == []
        assert empty_page.next_cursor == persisted_cursor

        # Trigger new events; resumed poller receives only the new events.
        client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-p2",
                action_kind=ActionKind.PAY_HOLD,
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
                expires_at="168",
            ),
            idempotency_key="poll-2",
        )
        filtered = poller2.poll_once(cursor=persisted_cursor, kinds=["sealed.received"])
        assert len(filtered.events) == 1
        assert filtered.events[0].kind == "sealed.received"
        assert int(filtered.events[0].seq) > int(persisted_cursor)


@pytest.mark.unit
def test_stub_node_validator_catches_invalid_response_schema() -> None:
    """Negative control: prove the stub node's OpenAPI response validator actually fires."""
    stub = build_act1_stub_node()
    matched = stub.validator.match("GET", "/agent/v1/health")
    assert matched is not None
    with pytest.raises(SchemaValidationError):
        stub.validator.validate_response(
            matched,
            status_code=200,
            media_type="application/json",
            headers={"Content-Type": "application/json"},
            json_body={"status": "ok", "unexpected_field": 123},
        )


@pytest.mark.unit
def test_submit_draft_raw_forwards_bytes_and_stub_refuses_duplicate_keys_and_floats() -> None:
    stub = build_act1_stub_node()
    with AgentClient("http://sam-node:7100", stub.token, transport=stub.transport()) as client:
        # 1. Valid raw JSON bytes pass through unparsed and evaluate normally.
        valid_raw = (
            b'{"proposal_id":"prop-raw-ok","action_kind":"DISCOVER",'
            b'"purpose":"openstay:discover","data_scope":["openstay:region_coarse"],'
            b'"recipient_authority_id":"acct-alex","proposed_params":{},"expires_at":"168"}'
        )
        ok = client.submit_draft_raw(valid_raw, idempotency_key="raw-ok-1")
        assert ok.decision is Decision.ALLOW
        assert ok.proposal_id == "prop-raw-ok"
        ops_before = len(client.list_operations().operations)

        # 2. Duplicate-key raw JSON body is refused with 400 + UNTYPED_PROPOSAL; nothing evaluated.
        dup_raw = (
            b'{"proposal_id":"prop-a","proposal_id":"prop-b","action_kind":"DISCOVER",'
            b'"purpose":"openstay:discover","data_scope":["openstay:region_coarse"],'
            b'"recipient_authority_id":"acct-alex","proposed_params":{},"expires_at":"168"}'
        )
        with pytest.raises(SchemaInvalidError) as exc_dup:
            client.submit_draft_raw(dup_raw, idempotency_key="raw-dup-1")
        assert exc_dup.value.status_code == 400
        assert ReasonCode.UNTYPED_PROPOSAL in exc_dup.value.reason_codes
        assert len(client.list_operations().operations) == ops_before

        # 3. Float amount raw JSON body is refused with 400 + UNTYPED_PROPOSAL; nothing evaluated.
        float_raw = (
            b'{"proposal_id":"prop-flt","action_kind":"DISCOVER",'
            b'"purpose":"openstay:discover","data_scope":["openstay:region_coarse"],'
            b'"recipient_authority_id":"acct-alex",'
            b'"proposed_params":{"app_terms":{"amount":12.5}},"expires_at":"168"}'
        )
        with pytest.raises(SchemaInvalidError) as exc_flt:
            client.submit_draft_raw(float_raw, idempotency_key="raw-flt-1")
        assert exc_flt.value.status_code == 400
        assert ReasonCode.UNTYPED_PROPOSAL in exc_flt.value.reason_codes
        assert len(client.list_operations().operations) == ops_before

        # 4. Negative zero raw JSON body is refused with 400 + UNTYPED_PROPOSAL.
        negzero_raw = (
            b'{"proposal_id":"prop-nz","action_kind":"DISCOVER",'
            b'"purpose":"openstay:discover","data_scope":["openstay:region_coarse"],'
            b'"recipient_authority_id":"acct-alex",'
            b'"proposed_params":{"app_terms":{"delta":-0}},"expires_at":"168"}'
        )
        with pytest.raises(SchemaInvalidError) as exc_nz:
            client.submit_draft_raw(negzero_raw, idempotency_key="raw-nz-1")
        assert exc_nz.value.status_code == 400
        assert ReasonCode.UNTYPED_PROPOSAL in exc_nz.value.reason_codes
        assert len(client.list_operations().operations) == ops_before
