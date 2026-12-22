"""CLS-T01–16 local cases. Scope reductions are explicit in the test names."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from wwaa_services.agent_node import commerce_close
from wwaa_services.agent_node.close_service import create_service
from wwaa_services.agent_node.commerce_close import (
    FINAL,
    PENDING,
    REVERSED,
    UNUSED,
    Conflict,
    LocalCommerce,
)


@pytest.fixture
def owner(tmp_path):
    return LocalCommerce(tmp_path / "local.db")


def submit(owner, op, action, now=1):
    digest = owner.status(op, now)["intent_digest"]
    return owner.submit(op, action, now, intent_digest=digest)


def test_cls_t01_first_arrival(owner):
    op = owner.prepare("A", 0)
    status = owner.status(op, 1)
    assert status["available"] == 2 and status["disposition"] == PENDING
    assert len(status["history"][0]["receipts"]) == 3
    with pytest.raises(Conflict):
        owner.prepare("B", 2, previous=op, previous_generation=1, confirm_need=True)
    assert submit(owner, op, "CLOSE")["available"] == 10
    successor = owner.prepare("B", 2, previous=op, previous_generation=1, confirm_need=True)
    delayed = submit(owner, op, "EXECUTE", 3)
    assert delayed["disposition"] == UNUSED and "CAPTURE" not in delayed["accounting"]
    assert submit(owner, successor, "EXECUTE", 4)["available"] == 2


def test_cls_t02_lost_reply(owner):
    op = owner.prepare("A", 0)
    submit(owner, op, "EXECUTE", 299)
    recovered = LocalCommerce(owner.path).status(op, 301)
    assert recovered["disposition"] == FINAL and recovered["accounting"]["CAPTURE"] == 8
    assert not recovered["closed"]


def test_cls_t03_commit_interruption_and_race(owner, monkeypatch):
    op = owner.prepare("A", 0)
    original = owner._sign

    def crash(payload, *args):
        if "bodies" in payload:
            raise OSError("before commit")
        return original(payload, *args)

    with monkeypatch.context() as patch:
        patch.setattr(owner, "_sign", crash)
        with pytest.raises(OSError):
            submit(owner, op, "EXECUTE")
    assert LocalCommerce(owner.path).status(op, 1)["accounting"] == {"RESERVE": 8}
    with ThreadPoolExecutor(2) as pool:
        outcomes = list(pool.map(lambda action: submit(owner, op, action), ("EXECUTE", "CLOSE")))
    assert outcomes[0]["disposition"] == outcomes[1]["disposition"]
    assert outcomes[0]["disposition"] in (UNUSED, FINAL)
    assert LocalCommerce(owner.path).status(op, 2)["history"] == outcomes[0]["history"]


def test_cls_t04_read_only_status_and_explicit_execute(owner):
    token = "fixture-" * 6
    path = "/agent/v1/commerce-close/1.0"
    with TestClient(create_service(owner, token)) as client:
        assert client.get(path).status_code == 401
        client.headers.update({"Authorization": f"Bearer {token}"})
        op = client.post(path + "/prepare", json={"target": "A", "previous": None}).json()["operation_id"]
        url = f"{path}/{op}"
        for _ in range(2):
            view = client.get(url + "/status").json()
            assert view["accounting"] == {"RESERVE": 8}
        request = {"intent_digest": view["intent_digest"], "request_id": "deliver"}
        for _ in range(2):
            assert client.post(url + "/EXECUTE", json=request).json()["available"] == 2
        assert client.post(url + "/CLOSE", json={**request, "request_id": "stop"}).json()["disposition"] == FINAL


def test_cls_t05_immutable_key_and_no_automatic_expiry(owner):
    op = owner.prepare("A", 0)
    with pytest.raises(Conflict):
        owner.submit(op, "EXECUTE", 1, intent_digest="other target")
    with pytest.raises(Conflict):
        submit(owner, op, "EXECUTE", 300)
    assert owner.status(op, 800)["available"] == 2
    submit(owner, op, "CLOSE", 801)
    assert submit(owner, op, "EXECUTE", 900)["disposition"] == UNUSED


def test_cls_t06_fixed_owner_set_no_delegated_children(owner):
    op = owner.prepare("A", 0)
    history = submit(owner, op, "CLOSE")["history"]
    for index in range(3):
        broken = deepcopy(history)
        broken[0]["receipts"].pop(index)
        with pytest.raises(Conflict):
            owner.compare_export(op, broken, 3)
    history[0]["receipts"][0]["child_refs"] = ["unsupported"]
    with pytest.raises(Conflict):
        owner.compare_export(op, history, 3)


def test_cls_t07_stale_instructions_reconnect_to_only_writer(owner):
    op = owner.prepare("A", 0)
    stale = owner.status(op, 1)["intent_digest"]
    old_journal = owner.path.read_bytes()
    submit(LocalCommerce(owner.path), op, "CLOSE")
    latest_journal = owner.path.read_bytes()
    owner.path.write_bytes(old_journal)
    with pytest.raises(Conflict, match="Stale writer"):
        owner.submit(op, "EXECUTE", 3, intent_digest=stale)
    owner.path.write_bytes(latest_journal)
    assert owner.submit(op, "EXECUTE", 3, intent_digest=stale)["disposition"] == UNUSED


def test_cls_t08_restart_after_lost_close_reply(owner):
    op = owner.prepare("A", 0)
    record = submit(owner, op, "CLOSE")
    restarted = LocalCommerce(owner.path)
    assert submit(restarted, op, "CLOSE", 20) == record
    assert restarted.status(op, 200)["available"] == 10


def test_cls_t09_capture_and_close_both_orders(owner):
    a = owner.prepare("A", 0)
    submit(owner, a, "CLOSE")
    assert submit(owner, a, "EXECUTE")["disposition"] == UNUSED
    b = owner.prepare("B", 1, previous=a, previous_generation=1, confirm_need=True)
    confirmed = submit(owner, b, "EXECUTE")
    assert submit(owner, b, "CLOSE") == confirmed
    reversed_view = submit(owner, b, "REVERSE")
    assert reversed_view["disposition"] == REVERSED and len(reversed_view["history"]) == 2
    assert submit(owner, b, "EXECUTE") == reversed_view


def test_cls_t10_partial_refund_policies(tmp_path):
    for policy, expected in (("gross", 2), ("net", 8)):
        owner = LocalCommerce(tmp_path / policy, policy=policy)
        op = owner.prepare("A", 0)
        with pytest.raises(Conflict):
            submit(owner, op, "REVERSE")
        submit(owner, op, "EXECUTE")
        for _ in range(2):
            done = submit(owner, op, "REVERSE")
            assert done["available"] == expected
            assert done["accounting"] == {"RESERVE": 8, "RELEASE": -8, "CAPTURE": 8, "REFUND": -6}


def test_cls_t11_single_successor_even_when_free(tmp_path):
    for price in (0, 8):
        owner = LocalCommerce(tmp_path / str(price), budget=100)
        op = owner.prepare("A", 0, units=price)
        submit(owner, op, "CLOSE")

        def claim(target, owner=owner, op=op, price=price):
            try:
                return LocalCommerce(owner.path).prepare(target, 2, previous=op, previous_generation=1, confirm_need=True, units=price)
            except Conflict:
                return None

        with ThreadPoolExecutor(2) as pool:
            assert sum(bool(value) for value in pool.map(claim, ("B", "C"))) == 1


def test_cls_t12_binding_even_on_authenticated_mismatch(owner):
    op = owner.prepare("A", 0)
    export = submit(owner, op, "CLOSE")["history"]
    for key in export[0]["receipts"][0]:
        broken = deepcopy(export)
        receipt = broken[0]["receipts"][0]
        receipt.pop("signature")
        if key != "signature":
            receipt[key] = "modified"
        receipt["signature"] = "placeholder" if key == "signature" else owner._sign(receipt)
        with pytest.raises(Conflict):
            owner.compare_export(op, broken, 2)


def test_cls_t13_export_is_read_only_and_must_be_current(owner):
    op = owner.prepare("A", 0)
    export = submit(owner, op, "CLOSE")["history"]
    assert not owner.compare_export(op, [], 2)
    assert owner.compare_export(op, export, 2)
    owner.prepare("B", 2, previous=op, previous_generation=1, confirm_need=True)
    assert not owner.compare_export(op, export, 3)


@pytest.mark.parametrize("reversed_first", [False, True])
def test_cls_t14_late_unused_fence_preserves_payment_history(owner, reversed_first):
    op = owner.prepare("A", 0)
    before = submit(owner, op, "EXECUTE")
    if reversed_first:
        before = submit(owner, op, "REVERSE", 2)
    disputed = next(
        deepcopy(item) for item in before["history"][0]["receipts"] if item["role"] == "PAYMENT"
    )
    disputed.pop("signature")
    disputed.pop("reservation_id")
    disputed.pop("payment_operation_id")
    disputed.update(disposition=UNUSED, reason="CLOSED_BEFORE_USE", effect_refs=[], close_request_id="close")
    disputed["signature"] = owner._sign(disputed)
    owner.report_conflict(op, disputed, 3)
    owner.report_conflict(op, disputed, 4)
    view = LocalCommerce(owner.path).status(op, 5)
    assert view["history"] == before["history"] and view["recovery"] == "REVIEW"
    assert view["available"] == 2 and view["held_for_review"] == 8
    assert view["review_evidence"] == [disputed]
    with pytest.raises(Conflict):
        owner.prepare("B", 6, previous=op, previous_generation=1, confirm_need=True, units=0)


def test_cls_t14_authenticated_conflict_suspends_choice(owner):
    op = owner.prepare("A", 0)
    closed = submit(owner, op, "CLOSE")
    disputed = deepcopy(closed["history"][0]["receipts"][0])
    disputed.pop("signature")
    disputed.update(disposition=FINAL, reason="ACCEPTED", effect_refs=["contradiction"])
    disputed["signature"] = owner._sign(disputed)
    owner.report_conflict(op, disputed, 3)
    view = owner.status(op, 4)
    assert view["recovery"] == "REVIEW" and view["history"] == closed["history"]
    with pytest.raises(Conflict):
        owner.prepare("B", 4, previous=op, previous_generation=1, confirm_need=True)
    assert view["available"] == 2 and view["held_for_review"] == 8
    assert view["review_evidence"] == [disputed]
    owner.report_conflict(op, disputed, 5)
    restored = LocalCommerce(owner.path).status(op, 6)
    assert restored["available"] == 2 and restored["review_evidence"] == [disputed]
    assert restored["accounting"] == {"RESERVE": 8, "RELEASE": -8}


def test_cls_t15_coverage_breach_only_no_decay_shares(owner):
    op = owner.prepare("A", 0)
    status = owner.status(op, 3601)
    assert status["recovery"] == "COVERAGE_BREACH"
    assert status["accounting"] == {"RESERVE": 8}
    with pytest.raises(Conflict):
        owner.prepare("B", 4000, previous=op, previous_generation=1, confirm_need=True)
    closed = submit(owner, op, "CLOSE", 4001)
    assert closed["history"][0]["decision"]["recovery"] == "COVERAGE_BREACH"
    assert not closed["closed"] and closed["available"] == 2 and closed["held_for_review"] == 8
    assert LocalCommerce(owner.path).status(op, 4002)["recovery"] == "COVERAGE_BREACH"
    with pytest.raises(Conflict):
        owner.prepare("B", 4003, previous=op, previous_generation=1, confirm_need=True, units=0)


def test_cls_t16_unknown_after_every_timer(owner):
    op = owner.prepare("A", 0)
    view = owner.status(op, 99999)
    assert view["next_check"] and view["available"] == 2 and not view["closed"]
    assert all(r["disposition"] == PENDING for r in view["history"][0]["receipts"])


def test_recover_after_commit_before_first_receipt_signature(owner, monkeypatch):
    op = owner.prepare("A", 0)
    digest = owner.status(op, 1)["intent_digest"]
    original = owner._receipt

    def fail_delivery(row, role, decision):
        if decision["version"]:
            raise OSError("commit succeeded, delivery interrupted")
        return original(row, role, decision)

    with monkeypatch.context() as patch:
        patch.setattr(owner, "_receipt", fail_delivery)
        with pytest.raises(OSError, match="delivery interrupted"):
            owner.submit(op, "CLOSE", 1, intent_digest=digest, request_id="withdraw")
    recovered = LocalCommerce(owner.path)
    journal = owner.path.read_bytes()
    status = recovered.status(op, 2)
    assert status["disposition"] == UNUSED and status["available"] == 10
    assert owner.path.read_bytes() == journal
    assert all(r["close_request_id"] == "withdraw" for r in status["history"][0]["receipts"])
    retry = recovered.submit(op, "CLOSE", 3, intent_digest=digest, request_id="withdraw")
    assert retry["history"] == status["history"]
    assert submit(recovered, op, "EXECUTE", 4)["history"] == status["history"]


def test_command_slot_cannot_change_intent_or_authorize_a_different_action(owner):
    op = owner.prepare("A", 0)
    digest = owner.status(op, 1)["intent_digest"]
    captured = owner.submit(op, "EXECUTE", 1, intent_digest=digest, request_id="request-1")
    with pytest.raises(Conflict, match="already bound"):
        owner.submit(op, "REVERSE", 2, intent_digest=digest, request_id="request-1")
    with pytest.raises(Conflict, match="original intent"):
        owner.submit(op, "EXECUTE", 2, intent_digest="other", request_id="request-1")
    remedy = owner.submit(op, "REVERSE", 3, intent_digest=digest, request_id="remedy-1")
    assert remedy["acknowledgement"] == {"request_id": "remedy-1", "version": 2}
    assert all(r["close_request_id"] == "remedy-1" for r in remedy["history"][1]["receipts"])
    reply = LocalCommerce(owner.path).submit(op, "EXECUTE", 4, intent_digest=digest, request_id="request-1")
    assert reply["acknowledgement"] == captured["acknowledgement"]
    assert reply["history"][0] == captured["history"][0]
    assert reply["disposition"] == REVERSED and reply["accounting"] == remedy["accounting"]
    with pytest.raises(Conflict, match="unreversed"):
        owner.submit(op, "REVERSE", 5, intent_digest=digest, request_id="another-remedy")
    assert owner.status(op, 6)["history"] == remedy["history"]


def test_replacement_requires_current_generation_and_fresh_need(owner):
    op = owner.prepare("A", 0)
    submit(owner, op, "CLOSE")
    for generation, need in ((1, False), (2, True), (None, True), (True, True)):
        with pytest.raises(Conflict):
            owner.prepare("B", 2, previous=op, previous_generation=generation, confirm_need=need)
    assert owner.status(op, 2)["available"] == 10
    new = owner.prepare("B", 2, previous=op, previous_generation=1, confirm_need=True)
    view = owner.status(new, 3)
    assert view["instruction"]["predecessor"] == op and view["generation"] == 2


def test_late_close_without_polling_preserves_claim(owner):
    op = owner.prepare("A", 0)
    result = owner.submit(op, "CLOSE", 3600, intent_digest=owner.status(op, 0)["intent_digest"])
    assert result["recovery"] == "COVERAGE_BREACH" and not result["closed"]
    assert result["available"] == 2 and result["held_for_review"] == 8
    assert not owner.compare_export(op, result["history"], 3601)


def test_conflicting_predecessor_stops_existing_successor(owner):
    op = owner.prepare("A", 0)
    old = submit(owner, op, "CLOSE")
    successor = owner.prepare("B", 2, previous=op, previous_generation=1, confirm_need=True)
    receipt = dict(old["history"][0]["receipts"][0])
    receipt.pop("signature")
    receipt.update(disposition=FINAL, reason="ACCEPTED", effect_refs=["unexpected"])
    receipt["signature"] = owner._sign(receipt)
    owner.report_conflict(op, receipt, 3)
    view = owner.status(successor, 4)
    assert view["recovery"] == "REVIEW" and not view["executable"]
    assert view["available"] == 0 and view["accounting"] == {"RESERVE": 8}
    with pytest.raises(Conflict, match="Manual review"):
        submit(owner, successor, "EXECUTE", 4)


def test_execution_time_is_read_after_lock_acquisition(owner, monkeypatch):
    op = owner.prepare("A", 0)
    digest = owner.status(op, 299)["intent_digest"]
    actual = owner.transaction
    clock = [299]

    @contextmanager
    def delayed_writer(**options):
        with actual(**options) as db:
            clock[0] = 300
            yield db

    monkeypatch.setattr(owner, "transaction", delayed_writer)
    monkeypatch.setattr(commerce_close, "time", SimpleNamespace(time=lambda: clock[0]))
    with pytest.raises(Conflict, match="No executable authority"):
        owner.submit(op, "EXECUTE", intent_digest=digest, request_id="delayed")
    view = owner.status(op, 300)
    assert view["disposition"] == PENDING and not view["executable"] and view["available"] == 2


def test_receipt_history_cannot_hide_a_missing_capture(owner):
    op = owner.prepare("A", 0)
    submit(owner, op, "EXECUTE")
    submit(owner, op, "REVERSE")
    with owner.transaction() as db:
        db.execute("DELETE FROM commands WHERE op=? AND version=1", (op,))
        db.execute("DELETE FROM decisions WHERE op=? AND version=1", (op,))
    with pytest.raises(Conflict, match="Decision history"):
        owner.status(op, 3)
    with pytest.raises(Conflict, match="Decision history"):
        owner.prepare("B", 4, previous=op, previous_generation=1, confirm_need=True)
