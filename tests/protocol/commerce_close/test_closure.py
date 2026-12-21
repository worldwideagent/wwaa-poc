"""CLS-T01–16 local cases. Scope reductions are explicit in the test names."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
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
        owner.prepare("B", 2, previous=op)
    assert submit(owner, op, "CLOSE")["available"] == 10
    successor = owner.prepare("B", 2, previous=op)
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
    original = owner._receipt

    def crash(row, role, decision):
        if decision["version"]:
            raise OSError("before commit")
        return original(row, role, decision)

    with monkeypatch.context() as patch:
        patch.setattr(owner, "_receipt", crash)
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
        request = {"intent_digest": view["intent_digest"]}
        for _ in range(2):
            assert client.post(url + "/EXECUTE", json=request).json()["available"] == 2
        assert client.post(url + "/CLOSE", json=request).json()["disposition"] == FINAL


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
    b = owner.prepare("B", 1, previous=a)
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
                return LocalCommerce(owner.path).prepare(target, 2, previous=op, units=price)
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
    owner.prepare("B", 2, previous=op)
    assert not owner.compare_export(op, export, 3)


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
        owner.prepare("B", 4, previous=op)
    assert view["available"] == 10


def test_cls_t15_coverage_breach_only_no_decay_shares(owner):
    op = owner.prepare("A", 0)
    status = owner.status(op, 3601)
    assert status["recovery"] == "COVERAGE_BREACH"
    assert status["accounting"] == {"RESERVE": 8}
    with pytest.raises(Conflict):
        owner.prepare("B", 4000, previous=op)
    closed = submit(owner, op, "CLOSE", 4001)
    assert closed["history"][0]["decision"]["recovery"] == "COVERAGE_BREACH"


def test_cls_t16_unknown_after_every_timer(owner):
    op = owner.prepare("A", 0)
    view = owner.status(op, 99999)
    assert view["next_check"] and view["available"] == 2 and not view["closed"]
    assert all(r["disposition"] == PENDING for r in view["history"][0]["receipts"])
