"""The ledger's stores have no lock of their own; the services use them only under ``_state_lock``.

``SequencerStore``, ``ValidatorVoteStore`` and the journals each share one SQLite connection
between the threads of the server. Without a lock around it, one request could read the row that
another one had asked for. The first test watches this while a ledger works, the others read the
source of the two services.
"""

from __future__ import annotations

import ast
import concurrent.futures
import functools
import secrets
import sys
import threading
from collections.abc import Callable
from typing import Any

import pytest
from wwaa_core.dst import digest, digest_text
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest, SequencerHooksBackend
from wwaa_services.ledger_node.contract import (
    LedgerEvidenceItem,
    LedgerOpRequest,
    PolicyUpdateRequest,
    SequencerBackend,
    ValidatorBackend,
)
from wwaa_services.ledger_node.rights import build_catalogue, build_use

from tests.protocol.ledger_service.conftest import (
    REPO_ROOT,
    SessionCryptoRig,
    register_account_mandate,
    sign_cold_policy_update,
    sign_wwap_envelope,
)
from tests.protocol.ledger_service.test_review1_state_quorum_repro import _single_hold_terms
from tests.protocol.ledger_service.test_ruling19_evidence_repro import (
    _make_obs_statement,
    _sign_obs_block,
    _unsigned_hold_settle_env,
)

_WAIT_TIMEOUT_S = 15.0
_SHARED = ("_store", "_journal", "_vote_store")
_LEDGER_NODE = REPO_ROOT / "protocol" / "wwaa_services" / "ledger_node"
_SERVICES = {
    "sequencer": (_LEDGER_NODE / "sequencer" / "service.py", "SequencerService"),
    "validator": (_LEDGER_NODE / "validator" / "service.py", "ValidatorService"),
}


def _digest(kind: str, body: dict[str, Any]) -> str:
    return digest_text(record_digest(kind, body))


class _Watched:
    """Passes everything on to a store and notes each use by a thread that does not hold the lock."""

    def __init__(self, target: Any, lock: Any, label: str, unlocked: list[str]) -> None:
        self._target, self._lock, self._label, self._unlocked = target, lock, label, unlocked
        self.used: set[str] = set()

    def _note(self, name: str) -> None:
        self.used.add(name)
        if not self._lock._is_owned():
            self._unlocked.append(f"{self._label}.{name} from {sys._getframe(2).f_code.co_name}")

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if name == "connection":
            self._note(name)
        if name == "connection" or not callable(value):
            return value

        def call(*args: Any, **kwargs: Any) -> Any:
            self._note(name)
            return value(*args, **kwargs)

        return call


def _watch(service: Any, label: str, unlocked: list[str]) -> list[_Watched]:
    stores = []
    for name in _SHARED:
        if hasattr(service, name):
            stores.append(_Watched(getattr(service, name), service._state_lock, f"{label}.{name}", unlocked))
            setattr(service, name, stores[-1])
    assert len(stores) == 2
    return stores


def _count_calls(service: Any, *protocols: type[Any]) -> tuple[set[str], set[str]]:
    """Names of all public methods of the protocols, and a set that fills with those that were called."""
    names = {n for p in protocols for n, v in vars(p).items() if n[0] != "_" and callable(v)}
    called: set[str] = set()

    def counted(name: str, method: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            called.add(name)
            return method(*args, **kwargs)

        return call

    for name in names:
        setattr(service, name, counted(name, getattr(service, name)))
    return names, called


def test_the_stand_in_notices_a_use_without_the_lock() -> None:
    class Target:
        connection = object()

        def read_row(self) -> str:
            return "row"

    lock, unlocked = threading.RLock(), []
    store = _Watched(Target(), lock, "store", unlocked)
    with lock:
        assert store.read_row() == "row" and store.connection
        assert unlocked == []
        # The lock belongs to this thread and not to another one.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(store.read_row).result(timeout=_WAIT_TIMEOUT_S)
    assert len(unlocked) == 1 and unlocked[0].startswith("store.read_row")
    assert store.connection and len(unlocked) == 2


def test_a_working_ledger_uses_its_stores_only_under_the_lock(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Every method of the backends and hooks once, several at the same moment, on real blocks."""
    act2 = golden["act2"]
    unlocked: list[str] = []
    stores: list[_Watched] = []
    calls: list[tuple[set[str], set[str]]] = []

    with crypto_rig.new_ledger(
        signing_profile=SigningProfile.TEST_128F,
        demo_hooks=True,
    ) as ledger:
        seq = ledger._sequencer
        assert seq is not None and ledger.hooks_client is not None
        client = ledger.client
        hooks = ledger.hooks_client
        genesis = ledger.genesis

        stores += _watch(seq, "sequencer", unlocked)
        calls.append(_count_calls(seq, SequencerBackend, SequencerHooksBackend))
        for validator_id, validator in ledger._validators.items():
            stores += _watch(validator, validator_id, unlocked)
            calls.append(_count_calls(validator, ValidatorBackend))

        # 1. Publish rights catalogue so get_rights_record and royalty settlement run on real data.
        (module,) = genesis.seeded_procedures_for_account("maya")
        ref = genesis.initial_acceptances[0].royalty_policy_ref
        catalogue = build_catalogue(
            authority_id="maya",
            license_id="lock-lic-1",
            resource_digest=module.procedure_digest,
            bom_revision_digest=module.bom_revision_digest,
            asset_id=genesis.ledger.asset_id,
            exponent=genesis.ledger.exponent,
            fee_split=[dict(row) for row in ref["fee_split"]],
            pool_account_id=ref["pool_account_id"],
            pool_split=[dict(row) for row in ref["pool_split"]],
        )
        policy = catalogue["royalty_policy"]
        policy_id = _digest("royalty_policy", policy)

        def _submit_signed(
            op_id: str,
            payload_type: str,
            body: dict[str, Any],
            *,
            account_id: str = "maya",
            mandate_digest: str | None = None,
        ) -> Any:
            env = sign_wwap_envelope(
                crypto_rig,
                genesis,
                account_id=account_id,
                payload_type=payload_type,
                payload=body,
                operation_id=op_id,
                mandate_digest=mandate_digest,
            )
            res = client.submit_ledger_op(
                LedgerOpRequest(operation_id=op_id, envelope=env, wait_ms=0),
                idempotency_key=f"idem-{op_id}",
            )
            assert res.status == "FINAL", f"{op_id} failed: {res}"
            return res

        _submit_signed("op-lock-grant-1", "rights.grant", catalogue["rights.grant"])
        _submit_signed("op-lock-lic-1", "rights.license", catalogue["rights.license"])
        _submit_signed("op-lock-policy-1", "royalty_policy", policy)

        # 2. Register mandate, open a licensed hold, advance clock +72h, and register use.
        mandate = register_account_mandate(
            crypto_rig,
            ledger,
            max_amount=600_000_000,
            mandate_id="lock-mandate-1",
            operation_id="op-lock-mandate-1",
        )
        dependency = {
            "license_digest": policy["license_digest"],
            "royalty_policy_digest": policy_id,
            "bom_revision_digest": module.bom_revision_digest,
            "fee": str(act2["fee"]),
            "payer_account_id": "sam",
        }
        terms, term_cid = _single_hold_terms(
            genesis,
            hold_id="lock-hold-1",
            amount=act2["principal"],
            max_hold_epochs=act2["time_limit"],
            default_action="settle",
            rights_dependencies=[dependency],
        )
        _submit_signed("op-lock-open-1", "terms", terms, account_id="sam", mandate_digest=mandate)

        clk_72 = hooks.advance_clock(
            ClockAdvanceRequest(hours=act2["terminal_epoch"], reason="lock test settle"),
            idempotency_key="clk-lock-72",
        )
        assert clk_72.new_epoch == str(act2["terminal_epoch"])
        assert len(hooks.get_hooks_log().entries) == 1

        use = build_use(
            catalogue=catalogue,
            actor_authority_id="alex",
            event_id="lock-use-1",
            predicate_digest=terms["completion_predicate_digest"],
            inputs_digest=term_cid,
            result="SATISFIED",
        )
        receipt = use["rights.use_receipt"]
        receipt_id = _digest("rights.use_receipt", receipt)
        _submit_signed("op-lock-att-1", "completion.attestation", use["completion.attestation"])
        _submit_signed("op-lock-ev-1", "rights.utilization_event", use["rights.utilization_event"])
        _submit_signed("op-lock-use-1", "rights.use_receipt", receipt)

        # 3. Submit a real cold-root policy update so submit_policy_update and _update_that_set run.
        maya_status = client.get_account_status("maya")
        new_keyset = validate("keyset", {**maya_status.keyset, "policy_epoch": "2"})
        pol_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": "maya",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "keyset_commitment": _digest("keyset", new_keyset),
                "active_policy_root": digest_text(
                    digest("wwaa-poc/v1/auth.policy_update", b"lock-policy-2")
                ),
                "predecessor_update_digest": maya_status.policy_state["predecessor_update_digest"],
            },
        )
        cold_sig = sign_cold_policy_update(
            crypto_rig,
            genesis,
            account_id="maya",
            record_type="auth.policy_update",
            body=pol_body,
            policy_epoch_for_ctx=1,
            keyset_commitment=maya_status.policy_state["keyset_commitment"],
            approval_code=f"lock-pol-{secrets.token_hex(6)}",
        )
        pol_resp = client.submit_policy_update(
            PolicyUpdateRequest(
                record_type="auth.policy_update",
                body=pol_body,
                signature=cold_sig,
                new_keyset=new_keyset,
                wait_ms=0,
            ),
            idempotency_key="idem-lock-pol-2",
        )
        assert pol_resp.status == "FINAL" and pol_resp.policy_epoch == "2"

        # 4. Settle the hold with co-signed observation evidence to populate royalty_allocations.
        statement = _make_obs_statement(
            subject_ref=term_cid,
            slot="poc:completion",
            observed_at=act2["terminal_epoch"],
        )
        statement["measurements_digest"] = receipt_id
        obs_blocks = [
            _sign_obs_block(
                crypto_rig,
                ledger,
                account_id=party,
                statement=statement,
                operation_id=f"op-lock-obs-{party}",
            )
            for party in ("sam", "alex")
        ]
        cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": statement, "att": obs_blocks},
        )
        settle_resp = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-lock-settle-1",
                envelope=_unsigned_hold_settle_env(
                    hold_id="lock-hold-1",
                    amount=act2["principal"],
                    basis_digest=_digest("obs.cosigned", cosigned),
                ),
                evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
                wait_ms=0,
            ),
            idempotency_key="idem-lock-settle-1",
        )
        assert settle_resp.status == "FINAL"
        assert settle_resp.tx_digest is not None and settle_resp.checkpoint_seq is not None

        # 5. Exercise concurrent writes and all read endpoints across multiple threads at once.
        second_terms, _second_cid = _single_hold_terms(
            genesis,
            hold_id="lock-hold-2",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        second_open_env = sign_wwap_envelope(
            crypto_rig,
            genesis,
            account_id="sam",
            payload_type="terms",
            payload=second_terms,
            operation_id="op-lock-open-2",
            mandate_digest=mandate,
        )

        read_tasks: list[Any] = [
            client.get_healthz,
            functools.partial(client.get_ledger_operation, "op-lock-settle-1", account_id="sam"),
            functools.partial(client.get_ledger_operation, "op-lock-open-1"),
            functools.partial(client.get_account_status, "maya"),
            functools.partial(client.get_account_status, "sam"),
            client.get_latest_checkpoint,
            functools.partial(client.get_checkpoint, "0"),
            functools.partial(client.get_checkpoint, str(settle_resp.checkpoint_seq)),
            functools.partial(client.get_inclusion_proof, str(settle_resp.tx_digest)),
            functools.partial(client.get_ledger_account, "sam"),
            functools.partial(client.get_ledger_account, "commons:reserve"),
            functools.partial(client.get_ledger_hold, "lock-hold-1"),
            functools.partial(client.get_rights_record, policy_id),
            functools.partial(client.get_royalty_allocation, receipt_id),
            functools.partial(client.get_ledger_journal, limit=50, op=LedgerOp.HOLD_SETTLE),
            functools.partial(client.get_ledger_stream, cursor="0", wait_ms=0, limit=50),
            hooks.get_hooks_log,
        ]
        for vclient in ledger.validator_clients.values():
            read_tasks.append(vclient.get_healthz)

        ledger.hold_batcher()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            f_open = pool.submit(
                client.submit_ledger_op,
                LedgerOpRequest(
                    operation_id="op-lock-open-2",
                    envelope=second_open_env,
                    wait_ms=0,
                ),
                idempotency_key="idem-lock-open-2",
            )
            f_clk = pool.submit(
                hooks.advance_clock,
                ClockAdvanceRequest(hours=1, reason="lock batch concurrency"),
                idempotency_key="clk-lock-73",
            )
            read_futs: list[concurrent.futures.Future[Any]] = []
            try:
                ledger.wait_for_batch_queue(2)
                read_futs = [pool.submit(fn) for fn in read_tasks]
            finally:
                ledger.release_batcher()

            assert f_open.result(timeout=_WAIT_TIMEOUT_S).status == "FINAL"
            assert f_clk.result(timeout=_WAIT_TIMEOUT_S).hours_advanced == 1
            for fut in read_futs:
                assert fut.result(timeout=_WAIT_TIMEOUT_S) is not None

        # 6. Probe validator get_healthz while submit_validator_proposal has released _state_lock.
        assert ledger.wait_for_final_delivery(timeout=_WAIT_TIMEOUT_S)
        v1 = ledger._validators["validator-1"]
        real_sign_fn = v1.keystore.sign_fn
        signing_entered = threading.Event()
        allow_sign = threading.Event()
        signing_done = threading.Event()
        paused_once = False

        def _gated_sign(suite_id: str, canonical_ctx_bytes: bytes) -> bytes:
            nonlocal paused_once
            if not paused_once:
                paused_once = True
                signing_entered.set()
                allow_sign.wait(timeout=_WAIT_TIMEOUT_S)
            try:
                return real_sign_fn(suite_id, canonical_ctx_bytes)
            finally:
                signing_done.set()

        v1.keystore.sign_fn = _gated_sign
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f_sign_clk = pool.submit(
                    hooks.advance_clock,
                    ClockAdvanceRequest(hours=1, reason="lock validator signing gap"),
                    idempotency_key="clk-lock-74",
                )
                try:
                    assert signing_entered.wait(timeout=_WAIT_TIMEOUT_S)
                    v1_health = ledger.validator_clients["validator-1"].get_healthz()
                    assert v1_health.status == "ok"
                finally:
                    allow_sign.set()
                assert signing_done.wait(timeout=_WAIT_TIMEOUT_S)
                assert f_sign_clk.result(timeout=_WAIT_TIMEOUT_S).hours_advanced == 1
        finally:
            v1.keystore.sign_fn = real_sign_fn

        # 7. Exercise background validator catch-up delivery worker on a lagging validator.
        ledger.stop_validator("validator-3")
        try:
            clk_gap = hooks.advance_clock(
                ClockAdvanceRequest(hours=1, reason="lock catchup gap"),
                idempotency_key="clk-lock-75",
            )
            assert clk_gap.hours_advanced == 1
        finally:
            ledger.start_validator("validator-3")
        clk_catchup = hooks.advance_clock(
            ClockAdvanceRequest(hours=1, reason="lock catchup trigger"),
            idempotency_key="clk-lock-76",
        )
        assert clk_catchup.hours_advanced == 1
        assert ledger.wait_for_final_delivery(timeout=_WAIT_TIMEOUT_S)

    assert unlocked == []
    for names, called in calls:
        assert names - called == set(), "a method that this test does not use"
    for store in stores:
        assert store.used, f"{store._label} was never used"
        assert not store._label.endswith("_journal") or "connection" in store.used


def _is_self(node: ast.AST, *names: str) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
        and node.attr in names
    )


def _unlocked_uses(source: str, class_name: str) -> set[tuple[str, str]]:
    """Every (method, attribute) of the class that can use a shared store without ``_state_lock``.

    A method may leave the lock to its callers if all of them hold it. What is handed to
    another thread, and what a nested function does, counts as running without the lock.
    """
    [cls] = [n for n in ast.parse(source).body if isinstance(n, ast.ClassDef) and n.name == class_name]
    methods = {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}
    uses: dict[str, set[str]] = {name: set() for name in methods}
    calls: dict[str, set[str]] = {name: set() for name in methods}
    called: set[str] = set()
    handed_on: set[str] = set()

    def walk(node: ast.AST, method: str, held: bool, gaps: list[tuple[int, int]]) -> None:
        if isinstance(node, ast.With):
            for item in node.items:
                walk(item.context_expr, method, held, gaps)
                held = held or _is_self(item.context_expr, "_state_lock")
            for statement in node.body:
                walk(statement, method, held, gaps)
            return
        if isinstance(node, (ast.FunctionDef, ast.Lambda)):
            held = False
        locked = held and not any(start < getattr(node, "lineno", 0) < end for start, end in gaps)
        if _is_self(node, *_SHARED) and not locked:
            uses[method].add(node.attr)  # type: ignore[attr-defined]
        if isinstance(node, ast.Call) and _is_self(node.func, *methods):
            name = node.func.attr  # type: ignore[attr-defined]
            called.add(name)
            if not locked:
                calls[method].add(name)
            children: list[ast.AST] = [*node.args, *node.keywords]
        else:
            if _is_self(node, *methods):
                handed_on.add(node.attr)  # type: ignore[attr-defined]
            children = list(ast.iter_child_nodes(node))
        for child in children:
            walk(child, method, held, gaps)

    for name, function in methods.items():
        # The validator lets go of the lock while it signs.
        lines = {
            what: [n.lineno for n in ast.walk(function) if isinstance(n, ast.Attribute) and n.attr == what
                   and _is_self(n.value, "_state_lock")]
            for what in ("release", "acquire")
        }
        gaps = list(zip(lines["release"], lines["acquire"], strict=True))
        for statement in function.body:
            walk(statement, name, False, gaps)

    # The constructor runs before another thread knows the object.
    open_ways = [n for n in methods if n in handed_on or (n != "__init__" and (n[0] != "_" or n not in called))]
    reached: set[str] = set()
    while open_ways:
        name = open_ways.pop()
        if name not in reached:
            reached.add(name)
            open_ways.extend(calls[name])
    return {(name, attribute) for name in reached for attribute in uses[name]}


@pytest.mark.parametrize("service", list(_SERVICES))
def test_no_line_of_the_service_uses_a_store_without_the_lock(service: str) -> None:
    path, class_name = _SERVICES[service]
    source = path.read_text(encoding="utf-8")
    assert _unlocked_uses(source, class_name) == set()


@pytest.mark.parametrize(
    ("service", "old", "new", "found"),
    [
        (
            "sequencer",
            "SequencerHealthResponse:\n        with self._state_lock:",
            "SequencerHealthResponse:\n        if True:",
            ("get_healthz", "_journal"),
        ),
        (
            "validator",
            "ValidatorHealthResponse:\n        with self._state_lock:",
            "ValidatorHealthResponse:\n        if True:",
            ("get_healthz", "_vote_store"),
        ),
        (
            "sequencer",
            'with self._state_lock, self._guard_storage_read("account status read"):',
            'with self._guard_storage_read("account status read"):',
            ("_update_that_set", "_store"),
        ),
        (
            "validator",
            "self._state_lock.release()\n                try:\n",
            "self._state_lock.release()\n                try:\n                    self._vote_store.head()\n",
            ("submit_validator_proposal", "_vote_store"),
        ),
    ],
    ids=["sequencer-read", "validator-read", "lock-of-a-caller", "while-the-validator-signs"],
)
def test_a_lost_lock_is_noticed(service: str, old: str, new: str, found: tuple[str, str]) -> None:
    path, class_name = _SERVICES[service]
    source = path.read_text(encoding="utf-8")
    assert source.count(old) == 1
    assert found in _unlocked_uses(source.replace(old, new), class_name)
