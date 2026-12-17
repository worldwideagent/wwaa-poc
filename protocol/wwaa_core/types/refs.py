"""Account-reference grammar used by wire records.

``wwaa_ledger.txtypes`` is the copy other packages should call. ``wwaa_core``
cannot import ``wwaa_ledger``, so the grammar is repeated there.
``tests/protocol/contracts/test_ledger.py`` fails if the two copies diverge.

A decaying account is ``<kind>:<ident>`` with kind one of ``spendable``,
``hold``, ``lien``, ``bond_free``, ``bond_frozen``. Exempt accounts, which
do not decay, are the four closed names below. ``spendable`` is the only
demurrage base (spec p.158). The exempt set follows reference C3, which
replaced appendix C.2's ``carry_lien`` / ``dispute_reserve`` spellings;
``suspense`` is the unresolved-beneficiary account from appendix L.8.
"""

from __future__ import annotations

DECAYING_KINDS: tuple[str, ...] = ("spendable", "hold", "lien", "bond_free", "bond_frozen")
EXEMPT_ACCOUNTS: tuple[str, ...] = ("commons:collector", "commons:reserve", "issuer", "suspense")

_IDENT = r"[a-z0-9][a-z0-9._:-]{0,127}"
_DECAYING = r"(?:spendable|hold|lien|bond_free|bond_frozen):" + _IDENT
_EXEMPT = r"commons:collector|commons:reserve|issuer|suspense"
ACCOUNT_REF_PATTERN = rf"^(?:{_DECAYING}|{_EXEMPT})$"
