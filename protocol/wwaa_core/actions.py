"""Closed, domain-agnostic action kinds.

The first seven names are the design brief's, kept verbatim. The rest are the
small generic set this package freezes. A later package must not add a kind
for one application's wording: it narrows with a namespaced label
``<namespace>:<label>`` on ``purpose`` or ``data_scope``.

Generic set, and why each name is here (changing it needs a written reason):

- OBSERVE: zero-value co-signed observation.
- TRANSFER: a plain value movement, so an out-of-mandate transfer is typed
  and denied rather than rejected as untyped.
- QUOTE_OFFER: the provider-side counterpart of QUOTE_ACCEPT.
- DELIVER_SEALED: send a sealed box.
- HOLD_RELEASE: release a hold. The release rule is a digest, not a kind.
- ATTEST: completion attestation.
- PUBLISH: publish a discovery offer or a memory revision.
- EXPORT_STATE: export an active-state bundle.
- DELEGATE: attenuate a child mandate.

Reference C3's gap list (OFFER_PUBLISH, QUOTE_ISSUE, SEALED_DELIVER,
COMPLETION_CLAIM, RESULT_SUBMIT, HOLD_INSTRUCT) lost to this set.
"""

from __future__ import annotations

import re
from enum import Enum

# Namespace starts with a letter so a label cannot look like an amount.
LABEL_PATTERN = r"^[a-z][a-z0-9_-]{0,31}:[a-z0-9][a-z0-9_-]{0,63}$"
_LABEL_RE = re.compile(LABEL_PATTERN)


class ActionKind(Enum):
    """Closed action vocabulary. See the module docstring for why each name exists."""

    DISCOVER = "DISCOVER"
    QUOTE_ACCEPT = "QUOTE_ACCEPT"
    PAY_HOLD = "PAY_HOLD"
    CONSULT_EXECUTE = "CONSULT_EXECUTE"
    DISPUTE_SUBMIT = "DISPUTE_SUBMIT"
    AI_TRAINING = "AI_TRAINING"
    REDISTRIBUTE = "REDISTRIBUTE"
    OBSERVE = "OBSERVE"
    TRANSFER = "TRANSFER"
    QUOTE_OFFER = "QUOTE_OFFER"
    DELIVER_SEALED = "DELIVER_SEALED"
    HOLD_RELEASE = "HOLD_RELEASE"
    ATTEST = "ATTEST"
    PUBLISH = "PUBLISH"
    EXPORT_STATE = "EXPORT_STATE"
    DELEGATE = "DELEGATE"


BRIEF_ACTION_KINDS: tuple[ActionKind, ...] = (
    ActionKind.DISCOVER,
    ActionKind.QUOTE_ACCEPT,
    ActionKind.PAY_HOLD,
    ActionKind.CONSULT_EXECUTE,
    ActionKind.DISPUTE_SUBMIT,
    ActionKind.AI_TRAINING,
    ActionKind.REDISTRIBUTE,
)

POC_ACTION_KINDS: tuple[ActionKind, ...] = (
    ActionKind.OBSERVE,
    ActionKind.TRANSFER,
    ActionKind.QUOTE_OFFER,
    ActionKind.DELIVER_SEALED,
    ActionKind.HOLD_RELEASE,
    ActionKind.ATTEST,
    ActionKind.PUBLISH,
    ActionKind.EXPORT_STATE,
    ActionKind.DELEGATE,
)


def is_namespaced_label(value: str) -> bool:
    """True when ``value`` is ``<namespace>:<label>`` in the frozen grammar."""
    return isinstance(value, str) and _LABEL_RE.fullmatch(value) is not None
