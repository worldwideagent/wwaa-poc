"""Ledger status tracking, watermark freshness, and hold/clock synchronization.

Reads attested account state, checkpoints, balances, and holds exclusively from
the ledger sequencer (never trusting peer hints or wall-clock time). Honors the
governed ``pause_status_follower`` demo fault so stale-watermark checks return
``INDETERMINATE / STATUS_WATERMARK_STALE``.
"""

from __future__ import annotations

import logging
import secrets
from typing import TYPE_CHECKING, Any

from wwaa_core.canonical import format_index, parse_amount, parse_index
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest_text
from wwaa_core.mandates.models import AccountStateSnapshot, PolicyWatermark
from wwaa_core.spine.model import KeySnapshot
from wwaa_core.types import record_digest
from wwaa_core.wwap import AccountSnapshot, attach_signature, prepare_signed_context
from wwaa_core.wwap.messages import hold_instruction
from wwaa_ledger.checkpoint import FinalizedCheckpoint
from wwaa_ledger.quorum import SigningProfile, verify_quorum

from wwaa_services.ledger_node.contract import (
    AccountStatusResponse,
    LedgerClientError,
    LedgerHoldResponse,
    LedgerOpRequest,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

# Default optimistic claim window after primary settlement (hours) per Ruling 9 / Act 1.
DEFAULT_CLAIM_WINDOW_EPOCHS = 24


class StatusUnavailableError(Exception):
    """Raised when attested ledger status cannot be fetched or verified."""


class StatusTracker:
    """Fetches and caches attested ledger state and synchronizes hold lifecycle."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine
        self._cached_status: dict[str, AccountStatusResponse] = {}
        self._cached_ledger_epoch: int | None = None
        self._cached_checkpoint_seq: int = 0
        self._cached_checkpoint_digest: str = engine.genesis.ledger.genesis_checkpoint_digest
        self._paused_observed_epoch: int | None = None

    @property
    def is_follower_paused(self) -> bool:
        """True when the governed ``pause_status_follower`` demo fault is active."""
        return self._engine.store.get_meta("pause_status_follower", "0") == "1"

    def set_follower_paused(self, active: bool) -> None:
        """Toggle ``pause_status_follower`` and freeze the observed epoch when pausing."""
        if active and not self.is_follower_paused:
            epoch = self.current_ledger_epoch(allow_cached=True)
            self._paused_observed_epoch = epoch
            self._engine.store.set_meta("paused_observed_epoch", str(epoch))
            # Capture current account status into cache before pausing so stale checks use it.
            try:
                self._fetch_and_cache_status(self._engine.account_id)
            except StatusUnavailableError as exc:
                logging.getLogger(__name__).debug("pause cache warm skipped: %s", exc)
        elif not active:
            self._paused_observed_epoch = None
            self._engine.store.set_meta("paused_observed_epoch", "")
        self._engine.store.set_meta("pause_status_follower", "1" if active else "0")

    def current_ledger_epoch(self, *, allow_cached: bool = True) -> int:
        """Return the ledger's logical clock epoch (hours). Never reads wall clock."""
        try:
            health = self._engine.ledger.get_healthz()
            epoch = parse_index(health.current_epoch)
            self._cached_ledger_epoch = epoch
            self._cached_checkpoint_seq = parse_index(health.latest_checkpoint_seq)
            if health.latest_checkpoint_digest:
                self._cached_checkpoint_digest = health.latest_checkpoint_digest
            return epoch
        except Exception as exc:
            if allow_cached and self._cached_ledger_epoch is not None:
                return self._cached_ledger_epoch
            if allow_cached:
                return self._engine.genesis.ledger.initial_epoch
            raise StatusUnavailableError(f"ledger health unavailable: {exc}") from exc

    def current_watermark(self) -> int:
        """Return the node's observed ledger watermark (frozen while follower is paused)."""
        if self.is_follower_paused:
            raw = self._engine.store.get_meta("paused_observed_epoch")
            if raw:
                return int(raw)
            if self._paused_observed_epoch is not None:
                return self._paused_observed_epoch
        return self.current_ledger_epoch(allow_cached=True)

    def _fetch_and_cache_status(self, account_id: str) -> AccountStatusResponse:
        try:
            resp = self._engine.ledger.get_account_status(account_id)
        except Exception as exc:
            raise StatusUnavailableError(f"ledger status for {account_id} unavailable: {exc}") from exc
        self._cached_status[account_id] = resp
        self._cached_checkpoint_seq = parse_index(resp.checkpoint_seq)
        self._cached_checkpoint_digest = resp.checkpoint_digest
        if account_id == self._engine.account_id:
            self._engine.store.set_meta("policy_epoch", str(resp.policy_state["policy_epoch"]))
            if resp.active_writer_fence is not None:
                self._engine.store.set_meta("writer_fence", resp.active_writer_fence)
        return resp

    def get_account_status(
        self,
        account_id: str,
        *,
        respect_pause: bool = True,
    ) -> AccountStatusResponse:
        """Return attested account status from ledger (or frozen cache when paused)."""
        if respect_pause and self.is_follower_paused:
            cached = self._cached_status.get(account_id)
            if cached is not None:
                return cached
        return self._fetch_and_cache_status(account_id)

    def is_watermark_stale(
        self,
        status: AccountStatusResponse,
        *,
        ledger_epoch: int,
    ) -> bool:
        """Return True when ``status`` is older than allowed relative to ``ledger_epoch``."""
        if self.is_follower_paused:
            return True
        observed = parse_index(status.observed_epoch)
        max_age = min(parse_index(status.max_status_age), self._engine.config.max_status_age)
        if ledger_epoch < observed:
            return True
        return (ledger_epoch - observed) > max_age

    def get_gate_context(
        self,
    ) -> tuple[AccountStateSnapshot | None, PolicyWatermark | None, int, str]:
        """Return ``(account_state, watermark, ledger_epoch, execution_domain_digest)`` for the gate."""
        ledger_epoch = self.current_ledger_epoch(allow_cached=True)
        try:
            status = self.get_account_status(self._engine.account_id, respect_pause=True)
        except StatusUnavailableError:
            return None, None, ledger_epoch, self._engine.genesis.ledger.execution_domain_digest

        account_state = status.to_account_state_snapshot()
        if self.is_follower_paused:
            raw_obs = self._engine.store.get_meta("paused_observed_epoch")
            frozen_obs = int(raw_obs) if raw_obs else parse_index(status.observed_epoch)
            # Force watermark staleness when follower is paused so gate returns INDETERMINATE/STALE.
            watermark = PolicyWatermark(
                observed_epoch=frozen_obs,
                max_status_age=0 if ledger_epoch > frozen_obs else -1,
                checkpoint_digest=status.checkpoint_digest,
            )
            if ledger_epoch == frozen_obs:
                # Explicitly mark stale via None watermark when paused at same epoch.
                return account_state, None, ledger_epoch, status.execution_domain_digest
            return account_state, watermark, ledger_epoch, status.execution_domain_digest

        max_age = min(parse_index(status.max_status_age), self._engine.config.max_status_age)
        watermark = PolicyWatermark(
            observed_epoch=parse_index(status.observed_epoch),
            max_status_age=max_age,
            checkpoint_digest=status.checkpoint_digest,
        )
        return account_state, watermark, ledger_epoch, status.execution_domain_digest

    def get_peer_envelope_snapshot(self, sender_account_id: str) -> tuple[AccountSnapshot, int]:
        """Build ``wwaa_core.wwap.AccountSnapshot`` for verifying an inbound peer envelope."""
        ledger_epoch = self.current_ledger_epoch(allow_cached=True)
        if self.is_follower_paused:
            cached = self._cached_status.get(sender_account_id)
            if cached is not None:
                return (
                    AccountSnapshot(
                        policy_state=dict(cached.policy_state),
                        keyset=dict(cached.keyset),
                        keys={k: dict(v) for k, v in cached.keys.items()},
                        stale=True,
                    ),
                    ledger_epoch,
                )
            acct_entry = self._engine.genesis.accounts.get(sender_account_id)
            if acct_entry is not None and acct_entry.policy_state is not None:
                return self._engine.genesis.envelope_snapshot(sender_account_id, stale=True), ledger_epoch
            raise StatusUnavailableError(f"no cached status for {sender_account_id} while paused")

        status = self._fetch_and_cache_status(sender_account_id)
        stale = self.is_watermark_stale(status, ledger_epoch=ledger_epoch)
        snap = AccountSnapshot(
            policy_state=dict(status.policy_state),
            keyset=dict(status.keyset),
            keys={k: dict(v) for k, v in status.keys.items()},
            stale=stale,
        )
        return snap, ledger_epoch

    def get_spine_key_snapshot(self) -> KeySnapshot:
        """Build ``wwaa_core.spine.KeySnapshot`` from attested ledger status."""
        status = self.get_account_status(self._engine.account_id, respect_pause=False)
        keyset = dict(status.keyset)
        keys = {k: dict(v) for k, v in status.keys.items()}
        adj_ids = keyset["adjudicator_key_ids"]
        if not adj_ids:
            raise StatusUnavailableError("account has no enrolled adjudicator key")
        adj_key = keys[adj_ids[0]]
        cold_key = keys[keyset["cold_root_key_id"]]
        return KeySnapshot(
            keyset=keyset,
            adjudicator_key=adj_key,
            cold_root_key=cold_key,
            execution_domain_digest=status.execution_domain_digest,
            node_id=self._engine.node_id,
        )

    def verify_latest_checkpoint(self) -> FinalizedCheckpoint | None:
        """Fetch and verify quorum signatures on the latest finalized checkpoint."""
        try:
            view = self._engine.ledger.get_latest_checkpoint()
        except LedgerClientError:
            return None
        cp = view.to_finalized_checkpoint()
        profile = SigningProfile.parse(cp.signing_profile)
        result = verify_quorum(
            cp.signatures,
            body=cp.body,
            validator_set=dict(self._engine.genesis.validators.validator_set),
            key_records=self._engine.genesis.validator_keys_by_id(),
            signing_profile=profile,
            expected_execution_domain_digest=self._engine.genesis.ledger.execution_domain_digest,
        )
        if not result.finalized:
            raise StatusUnavailableError(f"checkpoint quorum failed: {result.reason}")
        return cp

    def sync_holds_and_clock(self) -> None:
        """Synchronize known holds against the ledger and apply Ruling 9 maturity rules.

        No-op when ``pause_status_follower`` is active.
        """
        if self.is_follower_paused:
            return
        try:
            ledger_epoch = self.current_ledger_epoch(allow_cached=False)
        except StatusUnavailableError:
            return

        holds = self._engine.store.list_known_holds()
        if not holds:
            return

        # 1. Refresh each known hold from the ledger and detect SETTLED/RELEASED transitions.
        by_term: dict[str, list[dict[str, Any]]] = {}
        refreshed: list[dict[str, Any]] = []
        for hold in holds:
            updated = dict(hold)
            try:
                ledger_hold = self._engine.ledger.get_ledger_hold(hold["hold_id"])
            except Exception:
                by_term.setdefault(hold["term_cid"], []).append(updated)
                refreshed.append(updated)
                continue

            new_state = ledger_hold.state
            if new_state != hold["state"] or new_state != hold.get("last_event_state"):
                updated["state"] = new_state
                if new_state == "SETTLED" and updated.get("settled_at_epoch") is None:
                    updated["settled_at_epoch"] = parse_index(ledger_hold.ref_epoch)
                if new_state in {"SETTLED", "RELEASED"} and hold.get("last_event_state") != new_state:
                    self._emit_hold_terminal_event(updated, ledger_hold, ledger_epoch)
                    updated["last_event_state"] = new_state
                self._engine.store.upsert_known_hold(updated)
            by_term.setdefault(updated["term_cid"], []).append(updated)
            refreshed.append(updated)

        # 2. Ruling 9 (*Release*): on payer's node, if a secondary hold's claim window
        #    (+24h after primary settlement, or hold time limit) has elapsed with no claim,
        #    instruct HOLD_RELEASE directly (node-side rule, zero mandate budget spent).
        for _term_cid, term_holds in by_term.items():
            settled_epochs = [
                h["settled_at_epoch"]
                for h in term_holds
                if h["state"] == "SETTLED" and h["settled_at_epoch"] is not None
            ]
            primary_settled_at = min(settled_epochs) if settled_epochs else None
            for hold in term_holds:
                if hold["state"] != "OPEN":
                    continue
                if hold["payer_account_id"] != self._engine.account_id:
                    continue
                limit_epoch = hold["opened_epoch"] + parse_index(hold["max_hold_epochs"])
                claim_window_passed = (
                    primary_settled_at is not None
                    and ledger_epoch >= primary_settled_at + DEFAULT_CLAIM_WINDOW_EPOCHS
                )
                time_limit_reached = ledger_epoch >= limit_epoch
                if claim_window_passed or time_limit_reached:
                    self._instruct_node_hold_release(hold, ledger_epoch)
                    # Re-read the released hold immediately so events and budget settle now.
                    try:
                        ledger_hold = self._engine.ledger.get_ledger_hold(hold["hold_id"])
                        if ledger_hold.state == "RELEASED":
                            hold["state"] = "RELEASED"
                            if hold.get("last_event_state") != "RELEASED":
                                self._emit_hold_terminal_event(hold, ledger_hold, ledger_epoch)
                                hold["last_event_state"] = "RELEASED"
                            self._engine.store.upsert_known_hold(hold)
                    except Exception as exc:
                        logging.getLogger(__name__).debug("hold refresh after release failed: %s", exc)

        # 3. Check if all holds for a PAY_HOLD operation are now terminal -> finalize budget & receipt.final.
        for term_cid, term_holds in by_term.items():
            if not term_holds:
                continue
            if all(h["state"] in {"SETTLED", "RELEASED"} for h in term_holds):
                op_id = term_holds[0].get("operation_id")
                if op_id:
                    self._finalize_operation_after_holds(op_id, term_cid, term_holds, ledger_epoch)

    def _compute_hold_settlement_figures(
        self,
        hold: dict[str, Any],
        ledger_hold: LedgerHoldResponse,
    ) -> dict[str, str]:
        """Derive exact integer settlement/release figures from the hold's opening terms and ref epoch."""
        principal = parse_amount(hold["principal_amount"])
        carry = parse_amount(hold["carry_amount"])
        locked = parse_amount(hold["locked_amount"])
        opened_epoch = int(hold["opened_epoch"])
        terminal_epoch = parse_index(ledger_hold.ref_epoch)
        live_at_term = value_at(Account(locked, opened_epoch), terminal_epoch)
        hold_decay = locked - live_at_term
        if ledger_hold.state == "SETTLED":
            rebate = carry - hold_decay
            return {
                "payee_amount": str(principal),
                "demurrage": str(hold_decay),
                "rebate": str(max(0, rebate)),
            }
        return {
            "demurrage": str(hold_decay),
            "returned": str(live_at_term),
        }

    def _emit_hold_terminal_event(
        self,
        hold: dict[str, Any],
        ledger_hold: LedgerHoldResponse,
        ledger_epoch: int,
    ) -> None:
        figures = self._compute_hold_settlement_figures(hold, ledger_hold)
        payload: dict[str, Any] = {
            "hold_id": hold["hold_id"],
            "state": ledger_hold.state,
            "term_cid": hold["term_cid"],
            "principal_amount": hold["principal_amount"],
            "locked_amount": hold["locked_amount"],
            **figures,
        }
        status = self._cached_status.get(self._engine.account_id)
        policy_epoch = (
            str(status.policy_state["policy_epoch"])
            if status is not None
            else self._engine.store.get_meta("policy_epoch", "1")
        )
        self._engine.emit_event(
            kind="hold.updated",
            operation_id=hold.get("operation_id"),
            term_cid=hold["term_cid"],
            verification={
                "verified": True,
                "sender_authority_id": self._engine.genesis.ledger.issuer,
                "policy_epoch": policy_epoch,
                "checkpoint_seq": str(self._cached_checkpoint_seq),
            },
            payload=payload,
        )

    def _instruct_node_hold_release(self, hold: dict[str, Any], ledger_epoch: int) -> None:
        """Emit a node-side ``vouch.instruction(HOLD_RELEASE)`` without spending mandate budget."""
        try:
            status = self.get_account_status(self._engine.account_id, respect_pause=False)
        except StatusUnavailableError:
            return
        op_id = f"node-release-{hold['hold_id']}"
        unsigned_env = hold_instruction(
            hold_id=hold["hold_id"],
            op="HOLD_RELEASE",
            amount=hold["principal_amount"],
            basis_digest=hold["release_rule_digest"],
            asset_id=hold["asset_id"],
            exponent=int(hold["exponent"]),
        )
        keyset = status.keyset
        delegate_key_id = keyset["delegate_key_ids"][0]
        suite_id = status.keys[delegate_key_id]["suite_id"]
        material = prepare_signed_context(
            suite_id=suite_id,
            execution_domain_digest=status.execution_domain_digest,
            account_id=self._engine.account_id,
            policy_epoch=status.policy_state["policy_epoch"],
            authority_id=f"delegate-{self._engine.config.runtime_id}",
            audience=self._engine.genesis.ledger.issuer,
            operation_id=op_id,
            nonce=secrets.token_bytes(32),
            not_before=ledger_epoch,
            expires_at=ledger_epoch + 24,
            keyset_commitment=status.policy_state["keyset_commitment"],
            payload_type="vouch.instruction",
            payload=unsigned_env["payload"],
            writer_fence=status.active_writer_fence,
        )
        sign_res = self._engine.signer.sign_wwap_envelope(
            account_id=self._engine.account_id,
            m=material.canonical_bytes,
            payload_type="vouch.instruction",
            payload=unsigned_env["payload"],
        )
        if not sign_res.ok or sign_res.signature is None or sign_res.key_id is None:
            self._engine.store.increment_counter("signer_refuse_count")
            return
        self._engine.store.increment_counter("signer_accept_count")
        signed_env = attach_signature(
            unsigned_env,
            material,
            key_id=sign_res.key_id,
            signature=sign_res.signature,
        )
        try:
            self._engine.ledger.submit_ledger_op(
                LedgerOpRequest(
                    operation_id=op_id,
                    envelope=signed_env,
                    await_finality=True,
                ),
                idempotency_key=f"idem-{op_id[:64]}",
            )
        except Exception:
            return

    def _finalize_operation_after_holds(
        self,
        operation_id: str,
        term_cid: str,
        term_holds: list[dict[str, Any]],
        ledger_epoch: int,
    ) -> None:
        op = self._engine.store.get_operation(operation_id)
        if op is None or op["stage"] == "SETTLED":
            return

        total_locked = sum(parse_amount(h["locked_amount"]) for h in term_holds)
        total_returned = 0
        for h in term_holds:
            try:
                lh = self._engine.ledger.get_ledger_hold(h["hold_id"])
            except Exception:
                return
            figs = self._compute_hold_settlement_figures(h, lh)
            if lh.state == "SETTLED":
                total_returned += parse_amount(figs["rebate"])
            else:
                total_returned += parse_amount(figs["returned"])
        payer_net_cost = max(0, total_locked - total_returned)

        # Confirm the budget reservation with the exact integer payer_net_cost.
        res_info = op.get("budget_reservation")
        if res_info and res_info.get("reservation_id"):
            from wwaa_core.broker.budget import BudgetError, confirm

            budget_ledger = self._engine.store.load_budget_ledger(self._engine.account_id)
            try:
                updated_budget = confirm(
                    budget_ledger,
                    str(res_info["reservation_id"]),
                    settled_amount=payer_net_cost,
                )
                self._engine.store.save_budget_ledger(updated_budget)
            except BudgetError:
                pass

        # Refresh latest checkpoint info for the final receipt.
        cp_seq = str(self._cached_checkpoint_seq)
        cp_digest = self._cached_checkpoint_digest
        try:
            latest = self._engine.ledger.get_latest_checkpoint()
            cp_seq = str(latest.body["sequence"])
            cp_digest = latest.body_digest
            self._cached_checkpoint_seq = parse_index(cp_seq)
            self._cached_checkpoint_digest = cp_digest
        except Exception as exc:
            logging.getLogger(__name__).debug("latest checkpoint fetch failed: %s", exc)

        receipt_summary = {
            "receipt_digest": digest_text(
                record_digest(
                    "vouch.receipt",
                    {
                        "schema": "wwaa-poc/vouch.receipt/1",
                        "accepted_contract_digest": term_cid,
                        "allocation_digest": cp_digest,
                        "status": "ACCEPTED",
                        "finality_basis": cp_digest,
                    },
                )
            ),
            "accepted_contract_digest": term_cid,
            "allocation_digest": cp_digest,
            "status": "ACCEPTED",
            "finality_basis": cp_digest,
            "checkpoint_seq": cp_seq,
        }
        receipts = list(op.get("receipts", []))
        if not any(r.get("checkpoint_seq") == cp_seq and r.get("status") == "ACCEPTED" for r in receipts):
            receipts.append(receipt_summary)

        prev_stage = op["stage"]
        op["stage"] = "SETTLED"
        op["exposure"] = []
        op["receipts"] = receipts
        self._engine.store.save_operation(op)
        self._engine.store.append_operation_history(
            operation_id=operation_id,
            from_stage=prev_stage,
            to_stage="SETTLED",
            event_name="SETTLE",
            epoch=ledger_epoch,
        )
        # Promote final receipt record into SPINE STATE through adjudicator socket.
        self._engine.memory.promote_own_state_record(
            object_id=f"receipt-{operation_id[:24]}",
            purpose="protocol:receipt_final",
            payload={
                "operation_id": operation_id,
                "term_cid": term_cid,
                "payer_net_cost": str(payer_net_cost),
                "checkpoint_seq": cp_seq,
                "finality_basis": cp_digest,
            },
            epoch=ledger_epoch,
        )
        status = self._cached_status.get(self._engine.account_id)
        policy_epoch = (
            str(status.policy_state["policy_epoch"])
            if status is not None
            else self._engine.store.get_meta("policy_epoch", "1")
        )
        self._engine.emit_event(
            kind="receipt.final",
            operation_id=operation_id,
            term_cid=term_cid,
            verification={
                "verified": True,
                "sender_authority_id": self._engine.genesis.ledger.issuer,
                "policy_epoch": policy_epoch,
                "checkpoint_seq": cp_seq,
            },
            payload={
                "operation_id": operation_id,
                "term_cid": term_cid,
                "payer_net_cost": str(payer_net_cost),
                "bom_revision_digest": op.get("bom_revision_digest"),
                "checkpoint_seq": cp_seq,
                "finality_basis": cp_digest,
            },
        )


def format_account_balances(
    account_id: str,
    ledger_accounts: list[Any],
    ledger_epoch: int,
) -> list[dict[str, Any]]:
    """Project ledger account rows to Local Agent API ``BalanceEntry`` dicts."""
    out: list[dict[str, Any]] = []
    for row in ledger_accounts:
        out.append(
            {
                "account_ref": row.account_ref,
                "kind": row.kind,
                "asset_id": row.asset_id,
                "exponent": row.exponent,
                "booked": row.booked,
                "ref_epoch": row.ref_epoch,
                "live": row.live,
            }
        )
    if not out:
        out.append(
            {
                "account_ref": f"spendable:{account_id}",
                "kind": "spendable",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "booked": "0",
                "ref_epoch": format_index(ledger_epoch),
                "live": "0",
            }
        )
    return out


__all__ = [
    "DEFAULT_CLAIM_WINDOW_EPOCHS",
    "StatusTracker",
    "StatusUnavailableError",
    "format_account_balances",
]
