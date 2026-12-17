"""Runtime tests of the FastAPI Local Agent API router, auth, validation and 501 errors."""

from __future__ import annotations

from typing import Any

import pytest
from starlette.testclient import TestClient
from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.errors import API_ERROR_STATUS, ApiErrorCode, Decision, ReasonCode, Stage, SubState
from wwaa_services.agent_node.api_contract import (
    PROBLEM_MEDIA_TYPE,
    ApiProblemError,
    CallerAuth,
    DraftDecisionResponse,
    DraftIntentRequest,
    EpisodeIngestRequest,
    EpisodeIngestResponse,
    HealthResponse,
    SealedOpenRequest,
    SealedOpenResponse,
    UnimplementedNodeBackend,
    create_agent_api_app,
)

SAMPLE_DIGEST = "s512:" + "ab" * 64

TOKENS: dict[str, CallerAuth] = {
    "tok-full": CallerAuth(
        account_id="acct-a",
        node_id="node-a",
        app_id="app-full",
        capabilities=["read", "draft", "ingest", "sealed.open"],
    ),
    "tok-read": CallerAuth(
        account_id="acct-a",
        node_id="node-a",
        app_id="app-read",
        capabilities=["read"],
    ),
    "tok-draft": CallerAuth(
        account_id="acct-a",
        node_id="node-a",
        app_id="app-draft",
        capabilities=["read", "draft"],
    ),
}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _sample_draft_payload() -> dict[str, Any]:
    return {
        "proposal_id": "prop-1",
        "action_kind": ActionKind.DISCOVER.value,
        "purpose": "poc:discover",
        "data_scope": ["poc:summary"],
        "recipient_authority_id": "acct-b",
        "proposed_params": {"term_cid": None, "in_reply_to": None, "app_terms": None},
        "expires_at": "100",
        "source_manifest_digest": None,
    }


@pytest.mark.unit
def test_missing_or_invalid_bearer_token_returns_401_problem_json() -> None:
    client = TestClient(create_agent_api_app(UnimplementedNodeBackend(TOKENS)))

    for headers in ({}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer unknown"}):
        resp = client.get("/agent/v1/health", headers=headers)
        assert resp.status_code == 401
        assert resp.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        body = resp.json()
        assert body["code"] == ApiErrorCode.TOKEN_INVALID.value
        assert body["status"] == 401


@pytest.mark.unit
def test_capability_checks_enforce_exact_four_capabilities() -> None:
    client = TestClient(create_agent_api_app(UnimplementedNodeBackend(TOKENS)))

    # read token cannot submit drafts (needs draft).
    r1 = client.post(
        "/agent/v1/drafts",
        headers={**_auth("tok-read"), "Idempotency-Key": "k-1"},
        json=_sample_draft_payload(),
    )
    assert r1.status_code == 403
    assert r1.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    assert r1.json()["code"] == ApiErrorCode.CAPABILITY_MISSING.value

    # draft token cannot ingest episodes (needs ingest).
    r2 = client.post(
        "/agent/v1/spine/episodes",
        headers={**_auth("tok-draft"), "Idempotency-Key": "k-2"},
        json={
            "object_id": "obj-1",
            "purpose": "poc:ingest",
            "app_schema_cid": SAMPLE_DIGEST,
            "payload": {"k": "v"},
        },
    )
    assert r2.status_code == 403
    assert r2.json()["code"] == ApiErrorCode.CAPABILITY_MISSING.value

    # draft token cannot open sealed payloads (needs sealed.open).
    r3 = client.post(
        "/agent/v1/sealed/sealed-1/open",
        headers={**_auth("tok-draft"), "Idempotency-Key": "k-3"},
        json={"purpose": "poc:open"},
    )
    assert r3.status_code == 403
    assert r3.json()["code"] == ApiErrorCode.CAPABILITY_MISSING.value


@pytest.mark.unit
def test_unimplemented_backend_answers_501_problem_json() -> None:
    client = TestClient(create_agent_api_app(UnimplementedNodeBackend(TOKENS)))

    r_get = client.get("/agent/v1/health", headers=_auth("tok-full"))
    assert r_get.status_code == 501
    assert r_get.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    assert r_get.json()["code"] == "NOT_IMPLEMENTED"

    r_post = client.post(
        "/agent/v1/drafts",
        headers={**_auth("tok-full"), "Idempotency-Key": "k-501"},
        json=_sample_draft_payload(),
    )
    assert r_post.status_code == 501
    assert r_post.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    assert r_post.json()["code"] == "NOT_IMPLEMENTED"


@pytest.mark.unit
def test_validation_rejects_missing_idempotency_extra_fields_and_floats() -> None:
    client = TestClient(create_agent_api_app(UnimplementedNodeBackend(TOKENS)))

    # Missing Idempotency-Key on POST.
    r_no_idem = client.post(
        "/agent/v1/drafts",
        headers=_auth("tok-full"),
        json=_sample_draft_payload(),
    )
    assert r_no_idem.status_code == 400
    assert r_no_idem.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    assert r_no_idem.json()["code"] == ApiErrorCode.SCHEMA_INVALID.value

    # Extra field forbidden on strict model.
    bad_extra = {**_sample_draft_payload(), "unexpected_field": "nope"}
    r_extra = client.post(
        "/agent/v1/drafts",
        headers={**_auth("tok-full"), "Idempotency-Key": "k-extra"},
        json=bad_extra,
    )
    assert r_extra.status_code == 400
    assert r_extra.json()["code"] == ApiErrorCode.SCHEMA_INVALID.value

    # Float amount rejected on terms draft.
    r_float = client.post(
        "/agent/v1/terms-drafts",
        headers={**_auth("tok-full"), "Idempotency-Key": "k-float"},
        json={
            "protocol_terms": {
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "price": 400.5,
                "completion_predicate_digest": SAMPLE_DIGEST,
                "dispute_policy_digest": SAMPLE_DIGEST,
            },
            "app_terms": {"app_schema_cid": SAMPLE_DIGEST, "body": {}},
        },
    )
    assert r_float.status_code == 400
    assert r_float.json()["code"] == ApiErrorCode.SCHEMA_INVALID.value


class _MiniBackend(UnimplementedNodeBackend):
    def __init__(self) -> None:
        super().__init__(TOKENS)
        self.next_draft: DraftDecisionResponse | None = None
        self.raise_error: ApiProblemError | None = None

    def get_health(self, caller: CallerAuth) -> HealthResponse:
        if self.raise_error is not None:
            raise self.raise_error
        return HealthResponse(
            status="ok",
            node_id=caller.node_id,
            account_id=caller.account_id,
            policy_epoch="1",
            watermark="2",
        )

    def submit_draft(
        self,
        caller: CallerAuth,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        assert self.next_draft is not None
        return self.next_draft

    def ingest_episode(
        self,
        caller: CallerAuth,
        body: EpisodeIngestRequest,
        *,
        idempotency_key: str,
    ) -> EpisodeIngestResponse:
        return EpisodeIngestResponse(
            revision_digest=SAMPLE_DIGEST,
            object_id=body.object_id,
            source_label="app:unverified",
        )

    def open_sealed(
        self,
        caller: CallerAuth,
        sealed_id: str,
        body: SealedOpenRequest,
        *,
        idempotency_key: str,
    ) -> SealedOpenResponse:
        return SealedOpenResponse(
            sealed_id=sealed_id,
            term_cid=SAMPLE_DIGEST,
            sender_authority_id="acct-b",
            episode_digest=SAMPLE_DIGEST,
            plaintext={"secret": "value"},
        )


@pytest.mark.unit
def test_draft_status_codes_open_sealed_no_store_and_episode_201() -> None:
    backend = _MiniBackend()
    client = TestClient(create_agent_api_app(backend))

    cases = [
        (Decision.DENY, None, [ReasonCode.ACTION_NOT_IN_MANDATE], Stage.DENIED, False, 200),
        (
            Decision.INDETERMINATE,
            SubState.PENDING,
            [ReasonCode.EFFECT_UNKNOWN],
            Stage.UNKNOWN,
            True,
            202,
        ),
        (Decision.ALLOW, None, [], Stage.DISPATCHED, True, 202),
        (Decision.ALLOW, None, [], Stage.CONFIRMED, True, 200),
    ]
    for idx, (decision, sub_state, reasons, stage, signer, expected_http) in enumerate(cases):
        backend.next_draft = DraftDecisionResponse(
            operation_id=f"op-{idx}",
            original_operation_id=f"op-{idx}",
            proposal_id="prop-1",
            decision=decision,
            sub_state=sub_state,
            reason_codes=reasons,
            stage=stage,
            signer_invoked=signer,
        )
        resp = client.post(
            "/agent/v1/drafts",
            headers={**_auth("tok-full"), "Idempotency-Key": f"k-d-{idx}"},
            json=_sample_draft_payload(),
        )
        assert resp.status_code == expected_http
        assert resp.json()["decision"] == decision.value

    r_ep = client.post(
        "/agent/v1/spine/episodes",
        headers={**_auth("tok-full"), "Idempotency-Key": "k-ep"},
        json={
            "object_id": "ep-1",
            "purpose": "poc:ingest",
            "app_schema_cid": SAMPLE_DIGEST,
            "payload": {"data": "raw"},
        },
    )
    assert r_ep.status_code == 201
    assert r_ep.json()["status"] == "CAPTURED"

    r_open = client.post(
        "/agent/v1/sealed/sealed-1/open",
        headers={**_auth("tok-full"), "Idempotency-Key": "k-open"},
        json={"purpose": "poc:open"},
    )
    assert r_open.status_code == 200
    assert r_open.headers["cache-control"] == "no-store"
    assert r_open.json()["plaintext"] == {"secret": "value"}


@pytest.mark.unit
@pytest.mark.parametrize("code", list(ApiErrorCode))
def test_every_api_error_code_maps_to_registered_http_status(code: ApiErrorCode) -> None:
    backend = _MiniBackend()
    backend.raise_error = ApiProblemError.from_api_error(code, f"boom {code.value}")
    client = TestClient(create_agent_api_app(backend))

    resp = client.get("/agent/v1/health", headers=_auth("tok-full"))
    assert resp.status_code == API_ERROR_STATUS[code]
    assert resp.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    body = resp.json()
    assert body["code"] == code.value
    assert body["status"] == API_ERROR_STATUS[code]
