"""Working copy of accounts while one operation is applied.

Handlers mutate this copy. The journal commits it only after the postings
match the booked deltas. A hold or a lien is never re-anchored here: those
accounts move only when a handler sets them from a vouch result.
"""

from __future__ import annotations

from wwaa_core.demurrage_q64 import Account, sweep
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID

from wwaa_ledger.journal import AccountView, Journal, JournalError
from wwaa_ledger.sql.effects import AccountDraft, PostingDraft
from wwaa_ledger.txtypes import is_decaying, is_exempt

_ISSUER = "issuer"
_TRANCHE = frozenset({"hold", "lien"})


def kind_of(account_ref: str) -> str:
    """Return ``exempt`` or the decaying kind. Refuse anything else."""
    if is_exempt(account_ref):
        return "exempt"
    if not is_decaying(account_ref):
        raise JournalError(f"{account_ref} is not an account reference")
    return account_ref.split(":", 1)[0]


class Books:
    """Accounts touched by the operation that is being built."""

    def __init__(
        self,
        journal: Journal,
        asset_id: str = FIXTURE_ASSET_ID,
        exponent: int = FIXTURE_ASSET_EXPONENT,
    ) -> None:
        self.journal = journal
        self.epoch = journal.clock()
        self.asset_id = asset_id
        self.exponent = exponent
        self._loaded: dict[str, AccountView | None] = {}
        self._dirty: dict[str, AccountDraft] = {}
        self._postings: list[PostingDraft] = []

    def get(self, account_ref: str) -> AccountDraft:
        """The working balance. A missing account reads as booked 0 at this epoch."""
        if account_ref in self._dirty:
            return self._dirty[account_ref]
        if account_ref not in self._loaded:
            self._loaded[account_ref] = self.journal.account(account_ref)
        row = self._loaded[account_ref]
        if row is None:
            return AccountDraft(account_ref, self.asset_id, self.exponent, kind_of(account_ref), 0, self.epoch)
        if row.asset_id != self.asset_id or row.exponent != self.exponent:
            raise JournalError(f"{account_ref} is a different asset")
        return AccountDraft(row.account_ref, row.asset_id, row.exponent, row.kind, row.booked, row.ref_epoch)

    def accounts(self) -> tuple[AccountDraft, ...]:
        """Dirty accounts in reference order."""
        return tuple(self._dirty[key] for key in sorted(self._dirty))

    def postings(self) -> tuple[PostingDraft, ...]:
        """Postings in the order they were emitted. Zero amounts are omitted."""
        return tuple(self._postings)

    def ensure_asset(self, asset_id: str, exponent: int) -> None:
        """Refuse an operation that is not the one fixture asset.

        Multi-asset journals are not implemented. The checker still balances
        per asset, but this package only issues ``knc:fixture:wwaa-poc``.
        """
        if asset_id != self.asset_id or exponent != self.exponent:
            raise JournalError("this journal posts only the fixture asset")

    def mint(self, beneficiary: str, amount: int) -> None:
        """Increase the issuer supply and credit ``beneficiary`` the same amount."""
        if amount <= 0:
            raise JournalError("issue amount must be positive")
        if kind_of(beneficiary) != "spendable":
            raise JournalError("an issue credits a spendable account")
        issuer = self.get(_ISSUER)
        self._set(AccountDraft(_ISSUER, self.asset_id, self.exponent, "exempt", issuer.booked + amount, issuer.ref_epoch))
        self._post(_ISSUER, "DEBIT", amount)
        self.add_live(beneficiary, amount)

    def add_live(self, account_ref: str, delta: int) -> int:
        """Re-anchor a decaying account at the clock and add ``delta`` live units.

        Exempt accounts are not re-anchored. Hold and lien accounts are refused:
        re-anchoring them on a routine path is what leaves a hold one unit short.
        Returns the decay credited to the collector.
        """
        if account_ref == _ISSUER:
            raise JournalError("the issuer is minted, not re-anchored")
        kind = kind_of(account_ref)
        if kind in _TRANCHE:
            raise JournalError("a hold or lien is not re-anchored except by its payout")
        if is_exempt(account_ref):
            self._apply_delta(account_ref, delta, self.get(account_ref).ref_epoch)
            return 0
        current = self.get(account_ref)
        # A missing row has no anchor to decay. ``get`` caches that miss as None.
        if account_ref not in self._dirty and self._loaded.get(account_ref) is None:
            if delta < 0:
                raise JournalError(f"{account_ref} has no balance")
            self._apply_delta(account_ref, delta, self.epoch)
            return 0
        try:
            swept = sweep(Account(current.booked, current.ref_epoch), self.epoch)
        except ValueError as exc:
            raise JournalError(str(exc)) from exc
        new_booked = swept.account.booked + delta
        if new_booked < 0:
            raise JournalError(f"{account_ref} does not have enough balance")
        if swept.decay:
            self._post(account_ref, "DEBIT", swept.decay)
            self._credit_collector(swept.decay)
        if delta > 0:
            self._post(account_ref, "CREDIT", delta)
        elif delta < 0:
            self._post(account_ref, "DEBIT", -delta)
        self._set(AccountDraft(account_ref, self.asset_id, self.exponent, kind, new_booked, self.epoch))
        return swept.decay

    def set_to(self, account_ref: str, booked: int, ref_epoch: int) -> None:
        """Move an account to an absolute booked amount and anchor. Posts the difference."""
        if booked < 0 or ref_epoch < 0:
            raise JournalError("account draft is negative")
        current = self.get(account_ref)
        self._apply_delta(account_ref, booked - current.booked, ref_epoch)

    def post_pair(self, account_ref: str, amount: int) -> None:
        """Post equal debit and credit on one account. Booked and ref do not change.

        ``HOLD_FREEZE_SLICE`` is a posting operation in the frozen registry, but
        ``vouch.holds.freeze_slice`` moves no value (appendix V.6). The pair keeps
        the transaction balanced without re-anchoring the hold.
        """
        if amount <= 0:
            raise JournalError("a freeze pair needs a positive amount")
        kind_of(account_ref)
        self._post(account_ref, "DEBIT", amount)
        self._post(account_ref, "CREDIT", amount)

    def _apply_delta(self, account_ref: str, delta: int, ref_epoch: int) -> None:
        current = self.get(account_ref)
        new_booked = current.booked + delta
        if new_booked < 0:
            raise JournalError(f"{account_ref} does not have enough balance")
        self._set(
            AccountDraft(
                account_ref,
                self.asset_id,
                self.exponent,
                kind_of(account_ref),
                new_booked,
                ref_epoch,
            )
        )
        if delta > 0:
            self._post(account_ref, "CREDIT", delta)
        elif delta < 0:
            self._post(account_ref, "DEBIT", -delta)

    def _credit_collector(self, amount: int) -> None:
        if amount <= 0:
            return
        self._apply_delta("commons:collector", amount, self.get("commons:collector").ref_epoch)

    def _set(self, draft: AccountDraft) -> None:
        self._dirty[draft.account_ref] = draft

    def _post(self, account_ref: str, direction: str, amount: int) -> None:
        if amount <= 0:
            return
        if account_ref in ("commons:collector", "commons:reserve") and direction == "DEBIT":
            raise JournalError("commons accounts are never debited")
        self._postings.append(
            PostingDraft(account_ref, self.asset_id, self.exponent, direction, amount)
        )
