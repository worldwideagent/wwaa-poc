"""Ledger status tracking, watermark freshness, and hold/clock synchronization.

Reads attested account state, checkpoints, balances, and holds exclusively from
the ledger sequencer (never trusting peer hints or wall-clock time). Honors the
governed ``pause_status_follower`` demo fault so stale-watermark checks return
``INDETERMINATE / STATUS_WATERMARK_STALE``.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from wwaa_core.canonical import format_index, parse_amount, parse_index
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates.models import AccountStateSnapshot, PolicyWatermark
from wwaa_core.spine.model import KeySnapshot
from wwaa_core.types import record_digest
from wwaa_core.vouch.holds import open_hold, settle
from wwaa_core.wwap import AccountSnapshot
from wwaa_ledger.checkpoint import FinalizedCheckpoint
from wwaa_ledger.quorum import SigningProfile, verify_quorum

from wwaa_services.agent_node.runtime.display import display_amount
from wwaa_services.agent_node.runtime.state_facts import NodeVerifiedStateFact
from wwaa_services.ledger_node.contract import (
    AccountStatusResponse,
    LedgerHoldResponse,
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
        """Fetch account status bound to a quorum-verified, monotonically advancing checkpoint.

        PoC limitation: ``AccountStatusResponse`` does not yet carry a per-account
        Merkle inclusion proof; this method verifies the finalized checkpoint's
        validator quorum signatures against genesis, rejects any sequence
        regression, and refuses any status whose ``checkpoint_digest``,
        ``checkpoint_seq``, ``execution_domain_digest``, or
        ``validator_set_digest`` does not match the verified checkpoint.
        """
        verified_cp = self.verify_latest_checkpoint()
        if verified_cp is None:
            raise StatusUnavailableError("no quorum-verified finalized checkpoint available")
        cp_seq = parse_index(verified_cp.body["sequence"])
        prev_high = int(self._engine.store.get_meta("highest_checkpoint_seq", "0") or "0")
        if cp_seq < prev_high:
            raise StatusUnavailableError(
                f"checkpoint sequence regressed from {prev_high} to {cp_seq}"
            )
        try:
            resp = self._engine.ledger.get_account_status(account_id)
        except Exception as exc:
            raise StatusUnavailableError(f"ledger status for {account_id} unavailable: {exc}") from exc

        if resp.execution_domain_digest != self._engine.genesis.ledger.execution_domain_digest:
            raise StatusUnavailableError("account status execution_domain_digest mismatch")
        if resp.validator_set_digest != verified_cp.body["validator_set_digest"]:
            raise StatusUnavailableError("account status validator_set_digest mismatch")
        if resp.checkpoint_digest != verified_cp.body_digest:
            raise StatusUnavailableError("account status checkpoint_digest does not match verified checkpoint")
        if parse_index(resp.checkpoint_seq) != cp_seq:
            raise StatusUnavailableError("account status checkpoint_seq does not match verified checkpoint")

        if cp_seq > prev_high:
            self._engine.store.set_meta("highest_checkpoint_seq", str(cp_seq))

        self._cached_status[account_id] = resp
        self._cached_checkpoint_seq = cp_seq
        self._cached_checkpoint_digest = verified_cp.body_digest
        if account_id == self._engine.account_id:
            self._engine.store.set_meta("policy_epoch", str(resp.policy_state["policy_epoch"]))
            # The local writer marker comes only from a verified import.
            # Reading a peer's new epoch must never enroll this process.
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

        raw_state = status.to_account_state_snapshot()
        account_state = AccountStateSnapshot(
            policy_state=raw_state.policy_state,
            keyset=raw_state.keyset,
            keys=raw_state.keys,
            delegate_bindings=(raw_state.delegate_bindings if raw_state.active_writer_fence
                               else self._engine.genesis.delegate_keys_by_label(self._engine.account_id)),
            active_writer_fence=raw_state.active_writer_fence,
        )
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
            execution_domain_digest=status.execution_domain_digest,
            active_writer_fence=status.active_writer_fence,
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
        except Exception as exc:
            raise StatusUnavailableError(f"failed to fetch latest checkpoint: {exc}") from exc
        try:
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
        except Exception as exc:
            raise StatusUnavailableError(f"checkpoint quorum verification error: {exc}") from exc
        if not result.finalized:
            raise StatusUnavailableError(f"checkpoint quorum failed: {result.reason}")
        return cp

    def sync_pending_registrations(self) -> None:
        """Read-only re-check of mandates and policy updates left in UNKNOWN/ACCEPTED status.

        Queries ledger status scoped by ``self._engine.account_id`` and promotes
        records to ``FINAL`` or ``REJECTED`` from the ledger's answer. Never invokes
        the isolated signer and never builds or submits a new envelope. No-op while
        ``pause_status_follower`` is active.
        """
        if self.is_follower_paused:
            return

        # 1. Re-check mandates whose ledger registration is still UNKNOWN/ACCEPTED.
        mandates = self._engine.store.list_mandates(active_only=True, registered_only=False)
        for row in mandates:
            if row["ledger_registration_status"] not in {"UNKNOWN", "ACCEPTED"}:
                continue
            op_id = row.get("ledger_registration_op_id")
            if not op_id:
                continue
            try:
                st = self._engine.ledger.get_ledger_operation(
                    str(op_id),
                    account_id=self._engine.account_id,
                )
            except Exception as exc:
                logging.getLogger(__name__).debug(
                    "pending mandate registration status read skipped for %s: %s", op_id, exc
                )
                continue
            if st.status == "FINAL":
                self._engine.store.update_mandate_registration(
                    mandate_digest=row["mandate_digest"],
                    ledger_registered=True,
                    ledger_registration_status="FINAL",
                    ledger_registration_op_id=str(op_id),
                    ledger_registration_reasons=[r.value for r in st.reason_codes],
                )
            elif st.status == "REJECTED":
                self._engine.store.update_mandate_registration(
                    mandate_digest=row["mandate_digest"],
                    ledger_registered=False,
                    ledger_registration_status="REJECTED",
                    ledger_registration_op_id=str(op_id),
                    ledger_registration_reasons=[r.value for r in st.reason_codes],
                )

        # 2. Re-check policy updates left pending in UNKNOWN/ACCEPTED status.
        pending_pols = self._engine.store.list_policy_update_registrations(pending_only=True)
        if pending_pols:
            try:
                acct_status = self.get_account_status(self._engine.account_id, respect_pause=True)
            except StatusUnavailableError as exc:
                logging.getLogger(__name__).debug(
                    "pending policy update status read skipped for %s: %s",
                    self._engine.account_id,
                    exc,
                )
                return
            cur_epoch = parse_index(acct_status.policy_state["policy_epoch"])
            cur_pred = acct_status.policy_state.get("predecessor_update_digest")
            for entry in pending_pols:
                target_epoch = parse_index(str(entry["policy_epoch"]))
                if cur_epoch == target_epoch and cur_pred == entry["update_digest"]:
                    self._engine.store.update_policy_update_registration(
                        update_digest=str(entry["update_digest"]),
                        ledger_registration_status="FINAL",
                        ledger_registration_reasons=(),
                    )
                elif cur_epoch >= target_epoch and cur_pred != entry["update_digest"]:
                    self._engine.store.update_policy_update_registration(
                        update_digest=str(entry["update_digest"]),
                        ledger_registration_status="REJECTED",
                        ledger_registration_reasons=[ReasonCode.POLICY_EPOCH_CAS_CONFLICT.value],
                    )

    def sync_holds_and_clock(self) -> dict[str, LedgerHoldResponse]:
        """Read-only synchronization of pending registrations and known holds against the ledger (Ruling 15).

        Re-checks pending mandate and policy-update registrations, refreshes hold
        states from the ledger, emits ``hold.updated`` events on terminal
        transitions, and finalizes local budget/receipts once all holds for an
        operation are terminal. Never signs or submits ledger operations (a hold
        is released only by a gated ``HOLD_RELEASE`` draft or by the ledger itself
        at its time limit per Ruling 12). No-op while ``pause_status_follower``
        is active. Return only matching ledger responses from this call so
        list_holds can render the same observation without a second round trip.
        """
        if self.is_follower_paused:
            return {}
        try:
            ledger_epoch = self.current_ledger_epoch(allow_cached=False)
        except StatusUnavailableError:
            return {}

        self.sync_pending_registrations()

        holds = self._engine.store.list_known_holds()
        if not holds:
            return {}

        # A delivered terminal event can never transition again. Keep it in
        # the group so that a later release still completes the whole payment.
        by_term: dict[str, list[dict[str, Any]]] = {}
        observed: dict[str, LedgerHoldResponse] = {}
        for hold in holds:
            updated = dict(hold)
            if hold["state"] in {"SETTLED", "RELEASED"} and hold.get("last_event_state") == hold["state"]:
                by_term.setdefault(hold["term_cid"], []).append(updated)
                continue
            try:
                ledger_hold = self._engine.ledger.get_ledger_hold(hold["hold_id"])
            except Exception:
                by_term.setdefault(hold["term_cid"], []).append(updated)
                continue

            if ledger_hold.hold_id != hold["hold_id"] or ledger_hold.term_cid != hold["term_cid"]:
                by_term.setdefault(hold["term_cid"], []).append(updated)
                continue
            observed[hold["hold_id"]] = ledger_hold
            new_state = ledger_hold.state
            if new_state != hold["state"] or new_state != hold.get("last_event_state"):
                updated["state"] = new_state
                if new_state == "SETTLED" and updated.get("settled_at_epoch") is None:
                    updated["settled_at_epoch"] = parse_index(ledger_hold.ref_epoch)
                if (
                    new_state == "OPEN"
                    and hold.get("payee_account_id") == self._engine.account_id
                    and hold.get("last_event_state") is None
                ):
                    self._emit_hold_open_event(updated)
                    updated["last_event_state"] = "OPEN"
                elif new_state in {"SETTLED", "RELEASED"} and hold.get("last_event_state") != new_state:
                    self._emit_hold_terminal_event(updated, ledger_hold, ledger_epoch)
                    updated["last_event_state"] = new_state
                self._engine.store.upsert_known_hold(updated)
            by_term.setdefault(updated["term_cid"], []).append(updated)

        # 2. Check if all holds for a PAY_HOLD operation are now terminal -> finalize budget & receipt.final.
        for term_cid, term_holds in by_term.items():
            if not term_holds:
                continue
            if all(h["state"] in {"SETTLED", "RELEASED"} for h in term_holds):
                op_id = term_holds[0].get("operation_id")
                if op_id:
                    self._finalize_operation_after_holds(op_id, term_cid, term_holds, ledger_epoch, observed)
        return observed

    def _posted_figures(
        self, hold: dict[str, Any], ledger_hold: LedgerHoldResponse,
    ) -> dict[str, str]:
        """Read the gross credits across every final payout of this hold.

        The spendable accounts' separate decay debits are unrelated to this
        purchase. A disposition can follow a partial settlement in a later block.
        """
        cursor = None
        credits: dict[str, int] = {}
        debited = 0
        while True:
            page = self._engine.ledger.get_ledger_journal(after_seq=cursor, limit=200)
            for row in page.entries:
                tx = row.transaction
                if row.checkpoint_seq is None or tx["op"] not in {"HOLD_SETTLE", "HOLD_DISPOSE", "HOLD_RELEASE"}:
                    continue
                outflow = sum(parse_amount(p["amount"]) for p in tx["postings"]
                              if p["account_ref"] == ledger_hold.hold_account and p["direction"] == "DEBIT")
                if not outflow:
                    continue
                debited += outflow
                for p in tx["postings"]:
                    ref = p["account_ref"]
                    if p["direction"] == "CREDIT" and (ref.startswith("spendable:") or ref == "commons:reserve"):
                        credits[ref] = credits.get(ref, 0) + parse_amount(p["amount"])
            if not page.has_more:
                break
            if not page.next_after_seq or page.next_after_seq == cursor:
                raise StatusUnavailableError("incomplete hold history")
            cursor = page.next_after_seq
        if debited != parse_amount(hold["locked_amount"]) or sum(credits.values()) > debited:
            raise StatusUnavailableError("unreconciled hold payments")
        payer_key = "rebate" if ledger_hold.state == "SETTLED" else "returned"
        figures = {
            "payee_amount": str(credits.get("spendable:" + hold["payee_account_id"], 0)),
            payer_key: str(credits.get(ledger_hold.payer_account, 0)),
            "demurrage": str(debited - sum(credits.values())),
        }
        if ledger_hold.bond_lien_released is not None:
            figures["bond_lien_released"] = ledger_hold.bond_lien_released
        return figures

    def _compute_hold_settlement_figures(
        self,
        hold: dict[str, Any],
        ledger_hold: LedgerHoldResponse,
    ) -> dict[str, str]:
        """Derive exact integer settlement/release figures from the hold's opening terms and ref epoch."""
        principal = parse_amount(hold["principal_amount"])
        pinned = self._engine.store.get_pinned_terms(ledger_hold.term_cid)
        if ((pinned and pinned["terms"].get("rights_dependencies"))
                or parse_amount(ledger_hold.principal_amount) != principal):
            return self._posted_figures(hold, ledger_hold)
        carry = parse_amount(hold["carry_amount"])
        locked = parse_amount(hold["locked_amount"])
        opened_epoch = int(hold["opened_epoch"])
        terminal_epoch = parse_index(ledger_hold.ref_epoch)
        live_at_term = value_at(Account(locked, opened_epoch), terminal_epoch)
        hold_decay = locked - live_at_term
        if ledger_hold.state == "SETTLED":
            rebate = carry - hold_decay
            figures = {
                "payee_amount": str(principal),
                "demurrage": str(hold_decay),
                "rebate": str(max(0, rebate)),
            }
            # RELEASED omits this pair. Prefer the ledger's figure; while that
            # field is still null, recompute the same HoldResult.bond_release.
            lien_released = self._bond_lien_released_figure(hold, ledger_hold)
            if lien_released is not None:
                figures["bond_lien_released"] = lien_released
            return figures
        return {
            "demurrage": str(hold_decay),
            "returned": str(live_at_term),
        }

    def _bond_lien_released_figure(
        self,
        hold: dict[str, Any],
        ledger_hold: LedgerHoldResponse,
    ) -> str | None:
        """Lien live at settlement (``HoldResult.bond_release``), SETTLED only."""
        if ledger_hold.state != "SETTLED":
            return None
        if ledger_hold.bond_lien_released is not None:
            return str(ledger_hold.bond_lien_released)
        try:
            opened = open_hold(
                parse_amount(hold["principal_amount"]),
                int(hold["opened_epoch"]),
                parse_index(str(hold["max_hold_epochs"])),
                default="settle",
            )
            result = settle(opened.hold, parse_index(ledger_hold.ref_epoch))
        except (ValueError, ArithmeticError):
            return None
        return str(result.bond_release)

    def _emit_hold_open_event(self, hold: dict[str, Any]) -> None:
        asset_id = str(hold["asset_id"])
        payload: dict[str, Any] = {
            "hold_id": hold["hold_id"],
            "state": "OPEN",
            "term_cid": hold["term_cid"],
            "principal_amount": hold["principal_amount"],
            "principal_amount_display": display_amount(hold["principal_amount"], asset_id),
            "locked_amount": hold["locked_amount"],
            "locked_amount_display": display_amount(hold["locked_amount"], asset_id),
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
                "sender_authority_id": self._engine.genesis.ledger_issuer(),
                "policy_epoch": policy_epoch,
                "checkpoint_seq": str(self._cached_checkpoint_seq),
            },
            payload=payload,
        )

    def _emit_hold_terminal_event(
        self,
        hold: dict[str, Any],
        ledger_hold: LedgerHoldResponse,
        ledger_epoch: int,
    ) -> None:
        figures = self._compute_hold_settlement_figures(hold, ledger_hold)
        asset_id = str(hold["asset_id"])
        payload: dict[str, Any] = {
            "hold_id": hold["hold_id"],
            "state": ledger_hold.state,
            "term_cid": hold["term_cid"],
            "principal_amount": hold["principal_amount"],
            "principal_amount_display": display_amount(hold["principal_amount"], asset_id),
            "locked_amount": hold["locked_amount"],
            "locked_amount_display": display_amount(hold["locked_amount"], asset_id),
        }
        for fig_key, fig_val in figures.items():
            payload[fig_key] = fig_val
            payload[f"{fig_key}_display"] = display_amount(fig_val, asset_id)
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
                "sender_authority_id": self._engine.genesis.ledger_issuer(),
                "policy_epoch": policy_epoch,
                "checkpoint_seq": str(self._cached_checkpoint_seq),
            },
            payload=payload,
        )

    def _finalize_operation_after_holds(
        self,
        operation_id: str,
        term_cid: str,
        term_holds: list[dict[str, Any]],
        ledger_epoch: int,
        observed: dict[str, LedgerHoldResponse],
    ) -> None:
        op = self._engine.store.get_operation(operation_id)
        if op is None or op["stage"] == "SETTLED":
            return

        total_locked = sum(parse_amount(h["locked_amount"]) for h in term_holds)
        total_returned = 0
        total_payee = 0
        for h in term_holds:
            try:
                lh = observed.get(h["hold_id"]) or self._engine.ledger.get_ledger_hold(h["hold_id"])
            except Exception:
                return
            if lh.hold_id != h["hold_id"] or lh.term_cid != term_cid or lh.state != h["state"]:
                return
            figs = self._compute_hold_settlement_figures(h, lh)
            total_payee += parse_amount(figs.get("payee_amount", "0"))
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

        # Refresh latest quorum-verified checkpoint info for the final receipt.
        cp_seq = str(self._cached_checkpoint_seq)
        cp_digest = self._cached_checkpoint_digest
        try:
            latest = self.verify_latest_checkpoint()
            if latest is not None:
                cp_seq = str(latest.body["sequence"])
                cp_digest = latest.body_digest
                self._cached_checkpoint_seq = parse_index(cp_seq)
                self._cached_checkpoint_digest = cp_digest
        except Exception as exc:
            logging.getLogger(__name__).debug("latest checkpoint verification failed: %s", exc)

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
        # Promote final receipt record into SPINE STATE through adjudicator socket (closed list).
        self._engine.memory.promote_own_state_record(
            fact=NodeVerifiedStateFact.FINAL_HOLD_RECEIPT,
            object_id=f"receipt-{operation_id[:24]}",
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
        asset_id = str(term_holds[0]["asset_id"]) if term_holds else FIXTURE_ASSET_ID
        receipt_payload: dict[str, Any] = {
            "operation_id": operation_id,
            "term_cid": term_cid,
            "payer_net_cost": str(payer_net_cost),
            "payer_net_cost_display": display_amount(payer_net_cost, asset_id),
            "bom_revision_digest": op.get("bom_revision_digest"),
            "checkpoint_seq": cp_seq,
            "finality_basis": cp_digest,
        }
        if total_payee > 0:
            receipt_payload["payee_amount"] = str(total_payee)
            receipt_payload["payee_amount_display"] = display_amount(total_payee, asset_id)
        self._engine.emit_event(
            kind="receipt.final",
            operation_id=operation_id,
            term_cid=term_cid,
            verification={
                "verified": True,
                "sender_authority_id": self._engine.genesis.ledger_issuer(),
                "policy_epoch": policy_epoch,
                "checkpoint_seq": cp_seq,
            },
            payload=receipt_payload,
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
                "booked_display": display_amount(row.booked, row.asset_id),
                "ref_epoch": row.ref_epoch,
                "live": row.live,
                "live_display": display_amount(row.live, row.asset_id),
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
                "booked_display": display_amount(0, FIXTURE_ASSET_ID),
                "ref_epoch": format_index(ledger_epoch),
                "live": "0",
                "live_display": display_amount(0, FIXTURE_ASSET_ID),
            }
        )
    return out


__all__ = [
    "DEFAULT_CLAIM_WINDOW_EPOCHS",
    "StatusTracker",
    "StatusUnavailableError",
    "format_account_balances",
]
