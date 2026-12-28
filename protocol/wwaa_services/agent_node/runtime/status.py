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
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates.models import AccountStateSnapshot, PolicyWatermark
from wwaa_core.spine.model import KeySnapshot
from wwaa_core.types import record_digest
from wwaa_core.wwap import AccountSnapshot
from wwaa_ledger.checkpoint import FinalizedCheckpoint
from wwaa_ledger.quorum import SigningProfile, verify_quorum
from wwaa_ledger.txtypes import LedgerOp

from wwaa_services.agent_node.api_contract import CLOSED_HOLD_STATES
from wwaa_services.agent_node.border_contract import ServiceProblemError
from wwaa_services.agent_node.runtime.display import display_amount
from wwaa_services.agent_node.runtime.state_facts import NodeVerifiedStateFact
from wwaa_services.isolated_signer.client import SignerClientError
from wwaa_services.ledger_node.contract import (
    AccountStatusResponse,
    JournalEntryView,
    LedgerHoldResponse,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

# Default optimistic claim window after primary settlement (hours) per Ruling 9 / Act 1.
DEFAULT_CLAIM_WINDOW_EPOCHS = 24
# One poll asks the ledger about this many of the newest unpaid terms, and as many older ones.
PROVIDER_TERMS_PER_POLL = 16

# Every operation that pays something out of a hold.
_PAYOUT_OPS = (
    LedgerOp.HOLD_SETTLE,
    LedgerOp.HOLD_RELEASE,
    LedgerOp.HOLD_DISPOSE,
    LedgerOp.HOLD_REFUND_BREACH,
)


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
        self._warned_of_old_ledger = False
        self._older_terms_asked = 0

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

    def _verified_checkpoint(self) -> tuple[FinalizedCheckpoint, int]:
        """Return the latest checked checkpoint, never one older than this node has accepted.

        The highest number is read before the ledger is asked. Read afterwards, it could come from
        a newer checkpoint that another thread has just accepted, and an honest answer would look old.
        """
        previous_high = int(self._engine.store.get_meta("highest_checkpoint_seq", "0") or "0")
        verified_cp = self.verify_latest_checkpoint()
        if verified_cp is None:
            raise StatusUnavailableError("no quorum-verified finalized checkpoint available")
        checkpoint_seq = parse_index(verified_cp.body["sequence"])
        if checkpoint_seq < previous_high:
            raise StatusUnavailableError(
                f"checkpoint sequence regressed from {previous_high} to {checkpoint_seq}"
            )
        return verified_cp, checkpoint_seq

    def _raise_highest_checkpoint_seq(self, checkpoint_seq: int) -> None:
        """Remember an accepted checkpoint. Two threads can do this at once, so the number never falls."""
        with self._engine.store.write_tx():
            previous_high = int(self._engine.store.get_meta("highest_checkpoint_seq", "0") or "0")
            if checkpoint_seq > previous_high:
                self._engine.store.set_meta("highest_checkpoint_seq", str(checkpoint_seq))

    def _fetch_and_cache_status(self, account_id: str) -> AccountStatusResponse:
        """Fetch account status bound to a quorum-verified, monotonically advancing checkpoint.

        PoC limitation: ``AccountStatusResponse`` does not yet carry a per-account
        Merkle inclusion proof; this method verifies the finalized checkpoint's
        validator quorum signatures against genesis, rejects any sequence
        regression, and refuses any status whose ``checkpoint_digest``,
        ``checkpoint_seq``, ``execution_domain_digest``, or
        ``validator_set_digest`` does not match the verified checkpoint.
        """
        verified_cp, cp_seq = self._verified_checkpoint()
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

        self._raise_highest_checkpoint_seq(cp_seq)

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
            if not self.is_follower_paused:
                self._engine.approvals.catch_up_policy_update(status)
        except (StatusUnavailableError, ServiceProblemError, SignerClientError):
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

    def _covering_checkpoint(self, required_seq: int) -> FinalizedCheckpoint:
        """Require a checked checkpoint at or above the journal rows just read."""
        latest, checkpoint_seq = self._verified_checkpoint()
        if checkpoint_seq < required_seq:
            raise StatusUnavailableError(
                f"verified checkpoint {checkpoint_seq} is older than journal checkpoint {required_seq}"
            )
        self._raise_highest_checkpoint_seq(checkpoint_seq)
        self._cached_checkpoint_seq = checkpoint_seq
        self._cached_checkpoint_digest = latest.body_digest
        return latest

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
            # The ledger has applied the update in force and the one that it follows. The signed record
            # tells the first: for a client.rebind the ledger's own update_digest covers another body.
            applied = {acct_status.policy_state["predecessor_update_digest"]}
            if (update := acct_status.active_update) is not None:
                applied.add(digest_text(record_digest(update["type"], update["payload"])))
            for entry in pending_pols:
                target_epoch = parse_index(str(entry["policy_epoch"]))
                if entry["update_digest"] in applied:
                    self._engine.store.update_policy_update_registration(
                        update_digest=str(entry["update_digest"]),
                        ledger_registration_status="FINAL",
                        ledger_registration_reasons=(),
                    )
                elif cur_epoch == target_epoch:  # Another update set this epoch. Of older ones the status says nothing.
                    self._engine.store.update_policy_update_registration(
                        update_digest=str(entry["update_digest"]),
                        ledger_registration_status="REJECTED",
                        ledger_registration_reasons=[ReasonCode.POLICY_EPOCH_CAS_CONFLICT.value],
                    )

    def _find_provider_holds(self, ledger_epoch: int) -> None:
        """Ask the ledger for holds under this node's own terms that it does not know yet.

        A payment opens them after the acceptance, and only the ledger can name the
        payer. Terms that nobody ever paid are kept too, so one poll asks for a
        few of them and the next poll goes on from there.
        """
        store = self._engine.store
        waiting = [
            pinned["term_cid"]
            for pinned in store.list_pinned_terms()
            if pinned["source_account_id"] == self._engine.account_id
            and any(store.get_known_hold(line["hold_id"]) is None for line in pinned["terms"].get("holds", []))
        ]
        # The newest first: a payment usually follows soon after the offer.
        waiting.reverse()
        newest, older = waiting[:PROVIDER_TERMS_PER_POLL], waiting[PROVIDER_TERMS_PER_POLL:]
        if older:
            start = self._older_terms_asked % len(older)
            self._older_terms_asked = start + PROVIDER_TERMS_PER_POLL
            older = (older + older)[start : start + min(PROVIDER_TERMS_PER_POLL, len(older))]
        for term_cid in newest + older:
            self._engine.border._record_provider_holds_for_terms(term_cid, None, ledger_epoch)

    def sync_holds_and_clock(self) -> dict[str, LedgerHoldResponse]:
        """Synchronize pending registrations and known holds against the ledger (Ruling 15).

        Re-checks pending mandate and policy-update registrations, refreshes hold
        states from the ledger, emits ``hold.updated`` events on terminal
        transitions, and finalizes local budget/receipts once all holds for an
        operation are terminal. Ends operations without signed bytes whose draft
        has expired. Never signs. An interrupted evidence settlement
        is submitted again only when the ledger reports that its operation does
        not exist. An observation with both signatures whose settlement was never
        stored is settled now. No-op while ``pause_status_follower`` is active. Return only
        matching ledger responses from this call so list_holds can render the
        same observation without a second round trip.
        """
        if self.is_follower_paused:
            return {}
        try:
            ledger_epoch = self.current_ledger_epoch(allow_cached=False)
        except StatusUnavailableError:
            return {}

        self._engine.gate_runner.end_unsent_operations(ledger_epoch)
        self.sync_pending_registrations()
        self._engine.border.recover_evidence_settlements()

        self._find_provider_holds(ledger_epoch)
        # After the search: an observation can wait for a hold that was only just found.
        self._engine.border.settle_waiting_observations(ledger_epoch)

        holds = self._engine.store.list_known_holds()
        if not holds:
            return {}

        # A delivered terminal event can never transition again. Keep it in
        # the group so that a later release still completes the whole payment.
        by_term: dict[str, list[dict[str, Any]]] = {}
        observed: dict[str, LedgerHoldResponse] = {}
        covering_seq: int | None = None
        for hold in holds:
            updated = dict(hold)
            if hold["state"] in CLOSED_HOLD_STATES and hold.get("last_event_state") == hold["state"]:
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
                figures: dict[str, str] | None = None
                event_checkpoint_seq: int | None = None
                if new_state in CLOSED_HOLD_STATES and hold.get("last_event_state") != new_state:
                    try:
                        figures, required_seq = self._posted_figures(hold, ledger_hold)
                        if covering_seq is None or covering_seq < required_seq:
                            latest = self._covering_checkpoint(required_seq)
                            covering_seq = parse_index(latest.body["sequence"])
                        event_checkpoint_seq = covering_seq
                    except StatusUnavailableError as exc:
                        # Say nothing rather than a guess. The next poll reads the postings again.
                        logging.getLogger(__name__).debug("hold %s: %s", hold["hold_id"], exc)
                        by_term.setdefault(hold["term_cid"], []).append(dict(hold))
                        continue
                updated = self._record_hold(hold, ledger_hold, figures, event_checkpoint_seq)
            by_term.setdefault(updated["term_cid"], []).append(updated)

        # 2. Check if all holds for a PAY_HOLD operation are now terminal -> finalize budget & receipt.final.
        for term_cid, term_holds in by_term.items():
            if not term_holds:
                continue
            # A closing that is not told yet comes first, also for a row that an earlier version closed.
            if all(h["state"] in CLOSED_HOLD_STATES and h["last_event_state"] == h["state"] for h in term_holds):
                op_id = term_holds[0].get("operation_id")
                if op_id:
                    self._finalize_operation_after_holds(op_id, term_cid, term_holds, ledger_epoch, observed)
        return observed

    def _record_hold(
        self,
        seen: dict[str, Any],
        ledger_hold: LedgerHoldResponse,
        figures: dict[str, str] | None,
        checkpoint_seq: int | None,
    ) -> dict[str, Any]:
        """Save the ledger's answer about a hold together with the event that tells of it.

        One change gets one event, also when the node stops in between. The row is read again here,
        because another poll may have saved a later answer since ``seen`` was read.
        """
        store, new_state = self._engine.store, ledger_hold.state
        with store.write_tx():
            hold = store.get_known_hold(seen["hold_id"]) or dict(seen)
            if hold["state"] in CLOSED_HOLD_STATES and new_state not in CLOSED_HOLD_STATES:
                return hold
            hold["state"] = new_state
            if new_state == "SETTLED" and hold["settled_at_epoch"] is None:
                hold["settled_at_epoch"] = parse_index(ledger_hold.ref_epoch)
            if figures is not None and hold["last_event_state"] != new_state:
                assert checkpoint_seq is not None, "figures come with the checkpoint that covers them"
                self._emit_hold_terminal_event(hold, ledger_hold, figures, checkpoint_seq)
                hold["last_event_state"] = new_state
            elif (
                new_state == "OPEN"
                and hold["payee_account_id"] == self._engine.account_id
                and hold["last_event_state"] is None
            ):
                self._emit_hold_open_event(hold)
                hold["last_event_state"] = new_state
            store.upsert_known_hold(hold)
            return hold

    def _hold_payouts(self, hold_account: str) -> list[JournalEntryView]:
        """Return every final transaction that paid something out of this hold."""
        payouts: list[JournalEntryView] = []
        for op in _PAYOUT_OPS:
            cursor = None
            while True:
                try:
                    page = self._engine.ledger.get_ledger_journal(after_seq=cursor, limit=200, op=op)
                except Exception as exc:
                    raise StatusUnavailableError(f"hold history unavailable: {exc}") from exc
                payouts.extend(
                    row
                    for row in page.entries
                    if row.checkpoint_seq is not None
                    and any(
                        p["account_ref"] == hold_account and p["direction"] == "DEBIT"
                        for p in row.transaction["postings"]
                    )
                )
                if not page.has_more:
                    break
                if not page.next_after_seq or page.next_after_seq == cursor:
                    raise StatusUnavailableError("incomplete hold history")
                cursor = page.next_after_seq
        return payouts

    def _posted_figures(
        self, hold: dict[str, Any], ledger_hold: LedgerHoldResponse,
    ) -> tuple[dict[str, str], int]:
        """Name what a closed hold paid and the highest journal checkpoint, so callers can check coverage.

        A hold can close in several steps: a settlement around a frozen slice, a disposition,
        a default, a refund after a breach. Their credits are added up over all of them. The
        payer's credits include what the seller's lien restored, so ``demurrage`` is what the
        locked money lost and nobody made good. The spendable accounts' own decay does not
        belong to this purchase.

        A payer can also earn a part of the rights fee. That is income and makes the purchase no
        cheaper, but a posting does not say what it is for. So the ledger names the payer's part.

        ``rebate`` is only the carry that a settlement gave back. What the payer got from an
        earlier step of a settled hold is ``returned``, as for every other ending.
        """
        payouts = self._hold_payouts(ledger_hold.hold_account)
        highest_seq = max((parse_index(str(row.checkpoint_seq)) for row in payouts), default=0)
        state = ledger_hold.state
        credits: dict[str, int] = {}
        debited = rebate = returned = 0
        for row in payouts:
            tx, credited = row.transaction, 0
            for p in tx["postings"]:
                ref, amount = p["account_ref"], parse_amount(p["amount"])
                if p["direction"] == "DEBIT" and ref == ledger_hold.hold_account:
                    debited += amount
                elif p["direction"] == "CREDIT" and (ref.startswith("spendable:") or ref == "commons:reserve"):
                    credits[ref] = credits.get(ref, 0) + amount
                    if ref == ledger_hold.payer_account:
                        credited += amount
            if row.payer_amount is None:
                if not self._warned_of_old_ledger:
                    self._warned_of_old_ledger = True
                    logging.getLogger(__name__).warning(
                        "the ledger sends no payer_amount, so it is older than this node: closed holds get "
                        "no figures and no final receipt until ledger and node come from the same revision"
                    )
                raise StatusUnavailableError("the ledger does not name the payer's part")
            given = parse_amount(row.payer_amount)
            if given > credited:
                raise StatusUnavailableError("the payer's part is more than the ledger posted")
            if state == "SETTLED" and tx["op"] == LedgerOp.HOLD_SETTLE.value:
                rebate += given
            else:
                returned += given
        if debited != parse_amount(hold["locked_amount"]) or sum(credits.values()) > debited:
            raise StatusUnavailableError("unreconciled hold payments")
        figures = {"demurrage": str(debited - sum(credits.values()))}
        if state == "SETTLED":
            figures["rebate"] = str(rebate)
        if state != "SETTLED" or returned:
            figures["returned"] = str(returned)
        if state == "RELEASED" and all(row.transaction["op"] == LedgerOp.HOLD_RELEASE.value for row in payouts):
            # The whole hold went back to the payer; there is no payee and no lien figure to name.
            return figures, highest_seq
        figures["payee_amount"] = str(credits.get(f"spendable:{hold['payee_account_id']}", 0))
        if ledger_hold.bond_lien_released is not None:
            figures["bond_lien_released"] = ledger_hold.bond_lien_released
        if state == "COVERAGE_BREACH":
            claims = ledger_hold.open_claims
            figures["breach_open"] = str(sum(parse_amount(claim.amount) for claim in claims))
            figures["breach_secured"] = str(sum(parse_amount(claim.secured_amount) for claim in claims))
        return figures, highest_seq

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
                "verified": False,
                "sender_authority_id": self._engine.genesis.ledger_issuer(),
                "policy_epoch": policy_epoch,
                "checkpoint_seq": None,
            },
            payload=payload,
        )

    def _emit_hold_terminal_event(
        self,
        hold: dict[str, Any],
        ledger_hold: LedgerHoldResponse,
        figures: dict[str, str],
        checkpoint_seq: int,
    ) -> None:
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
                "checkpoint_seq": str(checkpoint_seq),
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
        # An unpaid award is no successful settlement. The payment then keeps its stage and gets no
        # final receipt; what it cost is known all the same, and no money of the payer is locked.
        breached = any(h["state"] == "COVERAGE_BREACH" for h in term_holds)
        if breached and not op["exposure"]:
            return

        total_locked = sum(parse_amount(h["locked_amount"]) for h in term_holds)
        total_returned = 0
        total_payee = 0
        required_seq = 0
        for h in term_holds:
            try:
                lh = observed.get(h["hold_id"]) or self._engine.ledger.get_ledger_hold(h["hold_id"])
            except Exception:
                return
            if lh.hold_id != h["hold_id"] or lh.term_cid != term_cid or lh.state != h["state"]:
                return
            try:
                figs, posted_seq = self._posted_figures(h, lh)
            except StatusUnavailableError:
                return
            required_seq = max(required_seq, posted_seq)
            total_payee += parse_amount(figs.get("payee_amount", "0"))
            total_returned += parse_amount(figs.get("rebate", "0")) + parse_amount(figs.get("returned", "0"))
        payer_net_cost = max(0, total_locked - total_returned)

        # Every local financial change waits for a checked checkpoint that covers all the rows.
        try:
            latest = self._covering_checkpoint(required_seq)
        except StatusUnavailableError as exc:
            logging.getLogger(__name__).debug("no final receipt for %s yet: %s", operation_id, exc)
            return
        cp_seq = str(latest.body["sequence"])
        cp_digest = latest.body_digest

        # Confirm the budget reservation with the exact integer payer_net_cost.
        res_info = op.get("budget_reservation")
        if res_info and res_info.get("reservation_id"):
            from wwaa_core.broker.budget import BudgetError, confirm

            with self._engine.store.write_tx():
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

        store = self._engine.store
        if breached:
            with store.write_tx():
                op = store.get_operation(operation_id) or op
                op["exposure"] = []
                store.save_operation(op)
            return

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
            "checkpoint_seq": cp_seq,
            "finality_basis": cp_digest,
        }
        if total_payee > 0:
            receipt_payload["payee_amount"] = str(total_payee)
            receipt_payload["payee_amount_display"] = display_amount(total_payee, asset_id)
        # Stage, history and event together: a payment gets one final receipt, also when the node
        # stops in between or another poll was faster.
        with store.write_tx():
            op = store.get_operation(operation_id)
            if op is None or op["stage"] == "SETTLED":
                return
            # The spending digest may have been saved after the first read of this row.
            receipt_payload["bom_revision_digest"] = op.get("bom_revision_digest")
            receipts = list(op.get("receipts", []))
            if not any(r.get("checkpoint_seq") == cp_seq and r.get("status") == "ACCEPTED" for r in receipts):
                receipts.append(receipt_summary)
            prev_stage = op["stage"]
            op["stage"] = "SETTLED"
            # The payment may have had no clear answer until now. Its end shows that the ledger let it pass.
            op["decision"] = Decision.ALLOW.value
            op["sub_state"] = None
            op["reason_codes"] = []
            op["exposure"] = []
            op["receipts"] = receipts
            store.save_operation(op)
            store.append_operation_history(
                operation_id=operation_id,
                from_stage=prev_stage,
                to_stage="SETTLED",
                event_name="SETTLE",
                epoch=ledger_epoch,
            )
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
