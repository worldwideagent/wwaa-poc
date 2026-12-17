"""Pinned terms. The id is the object digest of the terms record (spec p.369).

``pin`` canonicalises the protocol record and the application record. The
application record is hashed as opaque canonical bytes: this function does not
read a field of it and does not branch on anything inside ``body`` (design
brief, boundary rule 6). The frozen ``app_terms`` wrapper still has to be a
valid record, because ``term_cid`` is that record's digest and other packages
recompute it the same way. An ill-typed wrapper is rejected, not stripped.

Appendix B.4's nested holds, ``all_in_total`` and ``critical_extensions`` are
not fields. The flat ``holds`` list on the frozen record is what gets hashed.
Quotes and acceptances bind the returned id; they do not embed the terms.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.wwap._codec import schema
from wwaa_core.wwap.envelope import payload_digest_for


@dataclass(frozen=True, slots=True)
class PinnedTerms:
    """A terms record and the id quotes, acceptances and holds pin.

    ``protocol_view`` is every field except ``app_terms``: the values the
    protocol is allowed to read. Two pins that differ only inside ``app_terms``
    have different ids and equal protocol views.
    """

    term_cid: str
    terms: dict[str, Any]
    protocol_view: dict[str, Any]


def pin(protocol_terms: Mapping[str, Any], app_terms: Mapping[str, Any]) -> PinnedTerms:
    """Canonicalise both parts and return the terms id.

    Any change to either part changes the id, because both are inside the
    hashed record. ``app_terms`` is serialised and parsed back so the bytes
    that enter the record are canonical, without this function naming a field.
    """
    if not isinstance(app_terms, Mapping):
        raise TypeError("app_terms must be a mapping")
    app_bytes = dumps(dict(app_terms))
    embedded = loads_strict(app_bytes, reject_noncanonical=True)
    fields = {key: value for key, value in protocol_terms.items() if key != "app_terms"}
    fields["app_terms"] = embedded
    fields.setdefault("schema", schema("terms"))
    validated = validate("terms", fields)
    cid = digest_text(record_digest("terms", validated))
    view = copy.deepcopy(validated)
    view.pop("app_terms")
    return PinnedTerms(term_cid=cid, terms=validated, protocol_view=view)


def quote_binds(quote: Mapping[str, Any], term_cid: str) -> bool:
    """True when the quote's ``term_cid`` is this id. The quote is not re-read for price."""
    checked = validate("commerce.quote", quote)
    return checked["term_cid"] == term_cid


def acceptance_binds(acceptance: Mapping[str, Any], quote: Mapping[str, Any], term_cid: str) -> bool:
    """True when the quote pins ``term_cid`` and the acceptance pins that quote's digest.

    The acceptance record has no ``term_cid`` field (frozen shape). The binding
    is the quote digest, and the quote carries the terms id (spec p.369).
    """
    if not quote_binds(quote, term_cid):
        return False
    checked = validate("commerce.acceptance", acceptance)
    return checked["quote_digest"] == payload_digest_for("commerce.quote", quote)


