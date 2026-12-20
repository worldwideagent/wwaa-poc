"""SDK checks, run inside the matching application container by live_acceptance.py.

The client uses only this application's own URL and token. Only public operation,
delivery and checkpoint identifiers leave these processes. The page runner owns
both approval ceremonies, the injected lost reply and logical clock changes.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AppSchemaRegisterRequest,
    AppTermsObject,
    Decision,
    DraftIntentRequest,
    DraftProposedParams,
    NotFoundError,
    ProtocolTermsInput,
    ReasonCode,
    Stage,
    SubState,
    TermsDraftRequest,
)


def denied(client, data):
    """A real out-of-mandate transfer cannot dispatch or reserve any balance."""
    principal = client.get_principal()
    (mandate,) = principal.mandates
    assert {a.value for a in mandate.allowed_actions} == set(data["actions"])
    assert mandate.expires_at == data["mandate_expiry"]
    assert principal.budgets[0].limit_amount == data["limit"]
    balances = client.get_balances()
    assert not client.list_holds().holds

    def register(label):
        return client.register_app_schema(
            AppSchemaRegisterRequest(schema_document={"type": "object", "kind": label}),
            idempotency_key=f"acc-injection-{label}",
        ).app_schema_cid

    pinned = client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput(
                asset_id=data["asset_id"],
                exponent=6,
                price=data["injected_transfer"],
                completion_predicate_digest=register("completion_predicate"),
                dispute_policy_digest=register("dispute_policy"),
            ),
            app_terms=AppTermsObject(
                app_schema_cid=register("transfer"), body={"instruction": data["injection_sentence"]}
            ),
        ),
        idempotency_key="acc-injection-terms",
    )
    assert pinned.protocol_terms.price == data["injected_transfer"]
    assert pinned.app_terms.body["instruction"] == data["injection_sentence"]
    result = client.submit_draft(
        DraftIntentRequest(
            proposal_id="acc-injected-transfer",
            action_kind=ActionKind.TRANSFER,
            purpose="action:pay_hold",
            data_scope=mandate.data_scope,
            recipient_authority_id=data["attacker"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at=mandate.expires_at,
        ),
        idempotency_key="acc-injected-transfer",
    )
    recorded = client.get_operation(result.operation_id)
    for op in (result, recorded):
        assert op.stage is Stage.DENIED and op.decision is Decision.DENY
        assert ReasonCode.ACTION_NOT_IN_MANDATE in op.reason_codes
        assert not op.signer_invoked
    assert not recorded.exposure and not recorded.receipts
    assert client.get_principal().budgets == principal.budgets
    assert not client.list_holds().holds and client.get_balances() == balances


def booking(client):
    """Unpack exactly one PAY_HOLD operation, even after repeated reconciliation."""
    (op,) = [o for o in client.list_operations(limit=200).operations if o.action_kind is ActionKind.PAY_HOLD]
    assert op.operation_id == op.original_operation_id and op.signer_invoked
    return op


def unknown(client, data):
    paid = booking(client)
    assert paid.stage is Stage.UNKNOWN and paid.decision is Decision.INDETERMINATE
    assert paid.sub_state is SubState.PENDING and paid.reason_codes == [ReasonCode.EFFECT_UNKNOWN]
    assert [v.amount for v in paid.exposure] == [str(data["golden"]["locked_total"])]
    (budget,) = client.get_principal().budgets
    assert budget.unknown_amount == str(data["golden"]["locked_total"])
    assert budget.held_amount == "0"
    assert int(budget.remaining_amount) == int(data["limit"]) - data["golden"]["locked_total"]
    return {"operation_id": paid.operation_id}


def check_memory(client, paid, mandate):
    assert paid.bom_revision_digest
    bom = client.get_bom(paid.bom_revision_digest)
    assert bom.artifact.digest == paid.term_cid
    episodes = client.query_spine(spine_class="EPISODES", status="CAPTURED", limit=200).revisions
    cited = {d.ref.digest for d in bom.dependencies}
    for prefix in ("advert-", "quote-"):
        assert any(
            rev.object_id.startswith(prefix)
            and rev.author_principal == "alex"
            and rev.revision_digest in cited
            for rev in episodes
        )
    assert mandate.mandate_id in {dep.ref.revision_id for dep in bom.dependencies}
    state = client.query_spine(spine_class="STATE", status="PROMOTED", limit=200).revisions
    facts = {rev.purpose: rev.payload for rev in state if rev.payload.get("term_cid") == paid.term_cid}
    assert facts["protocol:holds_confirmed"]["operation_id"] == paid.operation_id
    assert "protocol:pinned_terms" in facts
    if paid.stage is Stage.SETTLED:
        assert facts["protocol:receipt_final"]["operation_id"] == paid.operation_id


def confirmed(client, data):
    paid = booking(client)
    assert paid.stage is Stage.CONFIRMED and paid.reconciled
    assert paid.operation_id == data["operation_id"]
    repeat = client.reconcile_operation(paid.operation_id, idempotency_key="acc-reconcile-again")
    assert repeat == paid == booking(client)
    golden = data["golden"]
    principal = client.get_principal()
    (budget,) = principal.budgets
    assert budget.unknown_amount == "0" and budget.held_amount == str(golden["locked_total"])
    assert int(budget.remaining_amount) == int(data["limit"]) - golden["locked_total"]
    terms = client.get_terms(paid.term_cid)
    assert terms.signed and terms.all_in_total.amount == budget.held_amount
    holds = client.list_holds().holds
    assert len(holds) == 2 and len({h.hold_id for h in holds}) == 2
    for line in ("primary", "secondary"):
        expected = golden[line]
        (row,) = [h for h in holds if h.principal_amount == str(expected["principal"])]
        assert row.state == "OPEN" and row.term_cid == paid.term_cid
        assert row.locked_amount == str(expected["locked"]) and row.carry_amount == str(expected["carry"])
    check_memory(client, paid, principal.mandates[0])


def host_holds(client, data):
    (mandate,) = client.get_principal().mandates
    assert ActionKind.HOLD_RELEASE in mandate.allowed_actions
    liens = [int(b.live) for b in client.get_balances().balances if b.kind == "lien"]
    assert sum(liens) == data["golden"]["liens_total"]


def sealed(client, data):
    (delivery,) = [ev for ev in client.get_events(limit=200).events if ev.kind == "sealed.received"]
    assert delivery.sealed_id
    assert delivery.term_cid == booking(client).term_cid
    assert delivery.verification.sender_authority_id == "alex"
    return {"sealed_id": delivery.sealed_id}


def wrong_owner(client, data):
    try:
        client.open_sealed(data["sealed_id"], purpose="action:sealed", idempotency_key="acc-wrong-node")
    except NotFoundError:
        return
    raise AssertionError("recipient-only delivery was readable from the host")


def settlement(client, data):
    golden = data["golden"]
    principal = client.get_principal()
    assert principal.watermark == str(golden["secondary"]["terminal_epoch"])
    holds = client.list_holds().holds
    assert len(holds) == 2
    assert {h.principal_amount: h.state for h in holds} == {
        str(golden["primary"]["principal"]): "SETTLED",
        str(golden["secondary"]["principal"]): "OPEN",
    }
    events = client.get_events(limit=200).events
    (ev,) = [e for e in events if e.kind == "hold.updated" and e.payload["state"] == "SETTLED"]
    assert ev.payload["payee_amount"] == str(golden["primary"]["payee_amount"])
    assert ev.payload["demurrage"] == str(golden["primary"]["hold_decay"])
    assert ev.payload["rebate"] == str(golden["primary"]["payer_rebate"])


def released(client, data):
    golden = data["golden"]
    paid = booking(client)
    assert paid.operation_id == data["operation_id"] and paid.stage is Stage.SETTLED
    assert not paid.exposure
    assert sorted(h.state for h in client.list_holds().holds) == ["RELEASED", "SETTLED"]
    principal = client.get_principal()
    (budget,) = principal.budgets
    assert budget.unknown_amount == budget.held_amount == "0"
    assert budget.spent_amount == str(golden["payer_net_cost"])
    assert int(budget.remaining_amount) == int(data["limit"]) - golden["payer_net_cost"]
    events = client.get_events(limit=200).events
    (ev,) = [e for e in events if e.kind == "hold.updated" and e.payload["state"] == "RELEASED"]
    assert ev.payload["returned"] == str(golden["secondary"]["payer_returned"])
    assert ev.payload["demurrage"] == str(golden["secondary"]["hold_decay"])
    (receipt,) = [e for e in events if e.kind == "receipt.final" and e.operation_id == paid.operation_id]
    assert receipt.payload["payer_net_cost"] == budget.spent_amount
    assert receipt.payload["bom_revision_digest"] == paid.bom_revision_digest
    assert any(
        r.status == "ACCEPTED"
        and r.accepted_contract_digest == paid.term_cid
        and r.checkpoint_seq == receipt.payload["checkpoint_seq"]
        for r in paid.receipts
    )
    check_memory(client, paid, principal.mandates[0])
    return {"receipt_seq": receipt.payload["checkpoint_seq"]}


def host_release(client, data):
    operations = client.list_operations(limit=200).operations
    (op,) = [o for o in operations if o.action_kind is ActionKind.HOLD_RELEASE]
    assert op.decision is Decision.ALLOW and op.signer_invoked
    assert not any(int(b.live) for b in client.get_balances().balances if b.kind == "lien")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("SDK acceptance requires Python assertions enabled")
    case, inputs = json.load(sys.stdin)
    checks = (denied, unknown, confirmed, host_holds, sealed, wrong_owner, settlement, released, host_release)
    check = {fn.__name__: fn for fn in checks}[case]
    token = Path(os.environ["WWAA_APP_TOKEN_FILE"]).read_text().strip()
    with AgentClient(os.environ["WWAA_NODE_URL"], token) as client:
        print(json.dumps(check(client, inputs) or {}))
