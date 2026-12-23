"""Commerce, observation, dispute, rights and envelope records.

Field names follow the design brief where it disagrees with appendix B.
Appendix B.4's nested payment and deposit holds, ``all_in_total`` and
``critical_extensions`` are not fields: an unknown key fails validation.
Hold opcodes use the ledger spellings. Appendix B.3's CAPTURE, RELEASE and
REFUND survive only as ``HOLD_OP_ALIASES``.

``app_terms`` is hashed with the terms and never interpreted. Protocol code
must not branch on keys inside ``body``.
"""

from __future__ import annotations

import copy
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.dst import (
    AEAD_NONCE_BYTES,
    AEAD_SUITE,
    AEAD_TAG_BYTES,
    FIXTURE_ASSET_EXPONENT,
    FIXTURE_ASSET_ID,
    HASH_SUITE,
    RECORD_TYPES,
    SUITES,
)
from wwaa_core.types.auth import SignatureBlock
from wwaa_core.types.checks import require_order, require_sum
from wwaa_core.types.examples import D, H, ex
from wwaa_core.types.model import (
    Field,
    Record,
    SchemaError,
    amount,
    arr,
    asset,
    boolean,
    const,
    digest,
    enum,
    hexbytes,
    ident,
    index,
    integer,
    item,
    label,
    obj,
    ref,
    schema_field,
    validate,
)

_KEM_CT_BYTES = int(SUITES["frodokem-640-shake-salted"]["ciphertext_bytes"])
_ENVELOPE_PAYLOAD_MAX = 131072
_GRANT_ACTIONS = tuple(kind.value for kind in ActionKind)
_KEM_SUITE = "frodokem-640-shake-salted"
_RESULTS = ("SATISFIED", "PARTIAL", "NOT_SATISFIED", "INDETERMINATE")
_HOLD_OPS = ("HOLD_SETTLE", "HOLD_RELEASE", "HOLD_REFUND_BREACH")

# Appendix B.3 opcodes that lost to the ledger names.
HOLD_OP_ALIASES: dict[str, str] = {
    "CAPTURE": "HOLD_SETTLE",
    "RELEASE": "HOLD_RELEASE",
    "REFUND": "HOLD_REFUND_BREACH",
}

# Catalogue abbreviations for the sealed-box ciphertext fields.
SEALED_BOX_ALIASES: dict[str, str] = {
    "kem_ct": "kem_ciphertext",
    "aead_ct": "aead_ciphertext",
}

_FEE = (ident("fee_id"), ident("payee_account_id"), amount("amount"))
_HOLD_LINE = (
    ident("hold_id"),
    amount("amount"),
    digest("release_rule_digest"),
    index("max_hold_epochs"),
    enum("default_action", ("release", "settle"), optional=True),
    index("claim_window_epochs", optional=True),
    label("settle_slot", optional=True),
)
_RIGHT = (
    digest("license_digest"),
    digest("royalty_policy_digest"),
    digest("bom_revision_digest"),
    amount("fee"),
    ident("payer_account_id"),
)
_QUOTE_LINE = (ident("line_id"), label("label"), amount("amount"))
_AWARD = (ident("payee_account_id"), amount("amount"))
_SPLIT = (
    ident("payee_account_id"),
    integer("basis_points", minimum=0, maximum=10000),
    label("role_label", optional=True),
)
_ALLOCATION_LEG = (
    ident("payee_account_id"),
    amount("amount"),
    integer("basis_points", minimum=0, maximum=10000, optional=True),
    label("role_label", optional=True),
)
_INTERVAL = (index("not_before"), index("expires_at"))


def _opaque(name: str, **kwargs: Any) -> Field:
    return Field(name, "opaque", **kwargs)


def _asset_head(type_id: str, *fields: Field) -> tuple[Field, ...]:
    return (schema_field(type_id), asset("asset_id"), integer("exponent", minimum=0, maximum=18), *fields)


def _money(type_id: str, **fields: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"asset_id": FIXTURE_ASSET_ID, "exponent": FIXTURE_ASSET_EXPONENT}
    body.update(fields)
    return ex(type_id, **body)


class AppTerms(Record):
    """Opaque application terms. Protocol code hashes the object and does not read ``body``.

    Design brief. ``app_schema_cid`` is the digest of the application's schema
    document under the domain tag ``wwaa-poc/v1/app_schema``. The body is
    capped at 8192 canonical bytes.
    """

    type_id = "app_terms"
    origin = "design brief; the byte cap is a PoC bound"
    fields = (
        schema_field(type_id),
        digest("app_schema_cid"),
        _opaque("body"),
    )
    example = ex(type_id, app_schema_cid=D(60), body={"marker": "poc"})


class Terms(Record):
    """Closed protocol terms plus opaque ``app_terms``. The object digest is ``term_cid``.

    Design brief and reference C3. Spec p.369 is why a quote, an acceptance
    and a hold all pin the same ``term_cid``. ``all_in_total`` is not a field
    of this object; computing it is left to the node. Appendix B.4's hold
    nesting lost to the brief's flat ``holds`` list.

    A hold line may name ``default_action`` (``release`` or ``settle``) and
    ``claim_window_epochs``. Omitting ``default_action`` means release.
    Omitting ``claim_window_epochs`` means no claim window. Neither key is
    written back when the sender leaves it out.

    ``settle_slot``, when present, is one of this record's
    ``observation_slots``. A line without one cannot be settled by an
    observation. Two lines may name the same slot. One observation still
    settles only one hold: the ledger tracks which observation it has consumed.
    """

    type_id = "terms"
    origin = "design brief; term_cid rule spec p.369; B.4 shape superseded"
    fields = (
        schema_field(type_id),
        const("hash_suite", HASH_SUITE),
        asset("asset_id"),
        integer("exponent", minimum=0, maximum=18),
        amount("price"),
        arr("fees", obj("_", _FEE), min_items=0),
        arr("holds", obj("_", _HOLD_LINE), min_items=0),
        digest("completion_predicate_digest"),
        digest("dispute_policy_digest"),
        arr("rights_dependencies", obj("_", _RIGHT), min_items=0),
        arr("observation_slots", item("label"), min_items=0),
        digest("bond_ref", null=True),
        ref("app_terms", "app_terms"),
    )
    example = ex(
        type_id,
        hash_suite=HASH_SUITE,
        asset_id=FIXTURE_ASSET_ID,
        exponent=FIXTURE_ASSET_EXPONENT,
        price="500000000",
        fees=[{"fee_id": "fee-1", "payee_account_id": "acct-b", "amount": "1000000"}],
        holds=[
            {
                "hold_id": "hold-1",
                "amount": "400000000",
                "release_rule_digest": D(50),
                "max_hold_epochs": "24",
            }
        ],
        completion_predicate_digest=D(51),
        dispute_policy_digest=D(52),
        rights_dependencies=[
            {
                "license_digest": D(53),
                "royalty_policy_digest": D(54),
                "bom_revision_digest": D(55),
                "fee": "2000000",
                "payer_account_id": "acct-a",
            }
        ],
        observation_slots=["poc:alpha", "poc:beta"],
        bond_ref=D(56),
        app_terms=copy.deepcopy(AppTerms.example),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        declared = set(obj["observation_slots"])
        for line in obj["holds"]:
            slot = line.get("settle_slot")
            if slot is not None and slot not in declared:
                raise SchemaError(
                    "terms.holds.settle_slot",
                    "settle_slot must be one of observation_slots",
                )


def act1_terms_example() -> dict[str, Any]:
    """Terms in the Act 1 shape: one line settles on a declared slot, one releases.

    The release line names ``claim_window_epochs`` and no slot. Amounts here
    are shape data. Two lines may name one slot; consumption is the ledger's.
    """
    body = copy.deepcopy(Terms.example)
    body["observation_slots"] = ["poc:completion"]
    body["holds"] = [
        {
            "hold_id": "hold-primary",
            "amount": "400000000",
            "release_rule_digest": D(50),
            "max_hold_epochs": "24",
            "default_action": "settle",
            "settle_slot": "poc:completion",
        },
        {
            "hold_id": "hold-secondary",
            "amount": "100000000",
            "release_rule_digest": D(50),
            "max_hold_epochs": "48",
            "default_action": "release",
            "claim_window_epochs": "24",
        },
    ]
    return body


class RouteInterest(Record):
    """Discovery request. Catalogue row ``route.interest`` (spec p.101).

    ``max_results`` is this PoC's typing of the catalogue's ``limits``.
    """

    type_id = "route.interest"
    origin = "spec p.101 via appendix B; limits narrowed to max_results"
    fields = (
        schema_field(type_id),
        ident("topic_prefix"),
        label("coarse_scope"),
        index("max_results"),
    )
    example = ex(type_id, topic_prefix="poc", coarse_scope="poc:summary", max_results="20")


class RouteAdvert(Record):
    """Discovery offer. Catalogue row ``route.advert`` (spec p.249).

    ``app_synopsis`` is opaque, same rule as ``app_terms.body``.
    """

    type_id = "route.advert"
    origin = "spec p.249 via appendix B"
    fields = (
        schema_field(type_id),
        index("revision"),
        ident("topic"),
        label("coarse_scope"),
        ident("availability_hint"),
        _opaque("app_synopsis"),
    )
    example = ex(
        type_id,
        revision="3",
        topic="poc-offer",
        coarse_scope="poc:summary",
        availability_hint="open",
        app_synopsis={"marker": "poc"},
    )


class Quote(Record):
    """A priced offer. Line amounts must sum to ``total`` (spec p.496)."""

    type_id = "commerce.quote"
    origin = "spec p.496 via appendix B; asset and exponent added so the amount is typed"
    fields = _asset_head(
        "commerce.quote",
        arr("lines", obj("_", _QUOTE_LINE), min_items=1),
        amount("total"),
        digest("amount_breakdown_digest"),
        digest("term_cid"),
        digest("reservation_ref", null=True),
        index("expires_at"),
    )
    example = _money(
        "commerce.quote",
        lines=[
            {"line_id": "line-1", "label": "poc:base", "amount": "400000000"},
            {"line_id": "line-2", "label": "poc:fee", "amount": "100000000"},
        ],
        total="500000000",
        amount_breakdown_digest=D(61),
        term_cid=D(30),
        reservation_ref=None,
        expires_at="80",
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        require_sum("commerce.quote.total", obj["total"], [line["amount"] for line in obj["lines"]])


class QuoteAcceptance(Record):
    """Acceptance of one quote. The signed context binds it to its authorisation.

    The acceptance is fixed before the gate builds the intent that names it,
    so the acceptance cannot carry the digest of that intent.
    ``signed.context.payload_digest`` is this record's object digest and
    ``signed.context.mandate_digest`` names the mandate.
    ``action_intent_digest``, ``authorization_digest`` and
    ``dispatch_envelope_digest`` are optional and are no longer produced.
    An acceptance that still carries them validates unchanged.
    """

    type_id = "commerce.acceptance"
    origin = "spec p.555 via appendix B; embedded objects simplified to digests"
    fields = _asset_head(
        "commerce.acceptance",
        digest("action_intent_digest", optional=True),
        digest("authorization_digest", optional=True),
        digest("dispatch_envelope_digest", optional=True),
        digest("quote_digest"),
        amount("max_total"),
    )
    example = _money(
        "commerce.acceptance",
        action_intent_digest=D(35),
        authorization_digest=D(37),
        dispatch_envelope_digest=D(62),
        quote_digest=D(63),
        max_total="500000000",
    )


def acceptance_without_authorisation_example() -> dict[str, Any]:
    """Acceptance that omits the three authority digests.

    ``quote_digest`` and ``max_total`` are still required. The signed context
    binds this record to its authorisation.
    """
    return _money(
        "commerce.acceptance",
        quote_digest=D(63),
        max_total="500000000",
    )


class HoldInstruction(Record):
    """Instruction to settle, release, or refund a hold (spec p.275).

    The opcode set is the ledger's. See ``HOLD_OP_ALIASES``.
    """

    type_id = "vouch.instruction"
    origin = "spec p.275; opcodes are the PLAN ledger names"
    fields = _asset_head(
        "vouch.instruction",
        ident("hold_id"),
        enum("op", _HOLD_OPS),
        amount("amount"),
        digest("basis_digest"),
    )
    example = _money(
        "vouch.instruction",
        hold_id="hold-1",
        op="HOLD_RELEASE",
        amount="400000000",
        basis_digest=D(64),
    )


class HoldReceipt(Record):
    """Ledger receipt for a hold movement. Spec p.463 names the four bindings.

    ``accepted_contract`` is stored as a digest. The contract object is a
    separate record.
    """

    type_id = "vouch.receipt"
    origin = "spec p.463; accepted_contract simplified to a digest"
    fields = (
        schema_field(type_id),
        digest("accepted_contract_digest"),
        digest("allocation_digest"),
        enum("status", ("ACCEPTED", "REJECTED", "UNKNOWN")),
        digest("finality_basis"),
    )
    example = ex(
        type_id,
        accepted_contract_digest=D(30),
        allocation_digest=D(65),
        status="ACCEPTED",
        finality_basis=D(66),
    )


class SealedBox(Record):
    """Sealed delivery. Ciphertext lengths are the frozen suite sizes (review U-12).

    This record does not decapsulate or decrypt. ``kem_ciphertext`` is exactly
    the FrodoKEM-640-SHAKE ciphertext length and ``aead_nonce`` is 12 bytes.
    The AEAD ciphertext includes its 16-byte tag, so it is at least that long.
    """

    type_id = "access.release"
    origin = "spec p.279 field roles; wire bytes from review U-12, not a domain resource"
    fields = (
        schema_field(type_id),
        digest("order_ref"),
        ident("sender_authority_id"),
        ident("recipient_authority_id"),
        digest("resource_ref"),
        obj("valid_interval", _INTERVAL),
        digest("revocation_rule_digest"),
        const("kem_suite", _KEM_SUITE),
        hexbytes("kem_ciphertext", nbytes=_KEM_CT_BYTES),
        const("aead_suite", AEAD_SUITE),
        hexbytes("aead_nonce", nbytes=AEAD_NONCE_BYTES),
        hexbytes("aead_ciphertext", min_bytes=AEAD_TAG_BYTES),
    )
    example = ex(
        type_id,
        order_ref=D(67),
        sender_authority_id="acct-a",
        recipient_authority_id="acct-b",
        resource_ref=D(68),
        valid_interval={"not_before": "10", "expires_at": "20"},
        revocation_rule_digest=D(69),
        kem_suite=_KEM_SUITE,
        kem_ciphertext=H(0x71, _KEM_CT_BYTES),
        aead_suite=AEAD_SUITE,
        aead_nonce=H(0x72, AEAD_NONCE_BYTES),
        aead_ciphertext=H(0x73, AEAD_TAG_BYTES),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        window = obj["valid_interval"]
        require_order("access.release.valid_interval", window["not_before"], window["expires_at"])


class ResealRequest(Record):
    """Request to reseal a delivery, signed in a WWAP envelope (purpose WWAP_ENVELOPE, delegate key).

    ``old_sealed_id`` is the delivery id. ``order_ref`` is the sealed box's
    ``order_ref``. ``new_kem_key_id`` is the KEM key the new box is sealed to.
    """

    type_id = "access.reseal_request"
    origin = "amendment 3; reseal bound to the old delivery and the new KEM key"
    fields = (
        schema_field(type_id),
        ident("reseal_id"),
        ident("old_sealed_id"),
        digest("order_ref"),
        digest("new_kem_key_id"),
        ident("sender_authority_id"),
        ident("recipient_authority_id"),
    )
    example = ex(
        type_id,
        reseal_id="reseal-1",
        old_sealed_id="sealed-1",
        order_ref=D(67),
        new_kem_key_id=D(22),
        sender_authority_id="acct-a",
        recipient_authority_id="acct-b",
    )


class RevocationEvent(Record):
    """Revocation of a sealed delivery, signed in a WWAP envelope (purpose WWAP_ENVELOPE, delegate key).

    Binds the same ``old_sealed_id`` and ``new_kem_key_id`` as the reseal
    request. ``reseal_digest`` is that request's object digest.
    """

    type_id = "access.revocation"
    origin = "amendment 3; revocation of the delivery a reseal replaces"
    fields = (
        schema_field(type_id),
        ident("revocation_id"),
        ident("old_sealed_id"),
        digest("order_ref"),
        digest("new_kem_key_id"),
        digest("reseal_digest"),
        index("revoked_at"),
    )
    example = ex(
        type_id,
        revocation_id="revocation-1",
        old_sealed_id="sealed-1",
        order_ref=D(67),
        new_kem_key_id=D(22),
        reseal_digest=D(221),
        revoked_at="80",
    )


class Observation(Record):
    """One observation statement (spec p.497). ``observed_at`` is a logical index.

    ``observation_slot`` uses the same namespaced-label grammar as
    ``terms.observation_slots``. Bond evidence is defined per declared slot.
    ``subject_ref`` is the subject a settlement binds to the hold's term id.
    ``term_cid``, when present, is that same digest and must equal
    ``subject_ref``. Omitting it leaves a statement that predates the field
    valid. The coordinate is the signing key on the signature block,
    ``subject_ref`` and ``observation_slot``.
    """

    type_id = "obs.statement"
    origin = "spec p.497; role, kind and observation_slot are namespaced labels"
    fields = (
        schema_field(type_id),
        digest("subject_ref"),
        label("role"),
        label("kind"),
        index("observed_at"),
        digest("measurements_digest"),
        digest("previous_digest", null=True),
        label("observation_slot"),
        digest("term_cid", optional=True),
    )
    example = ex(
        type_id,
        subject_ref=D(70),
        role="poc:observer",
        kind="poc:mark",
        observed_at="15",
        measurements_digest=D(71),
        previous_digest=None,
        observation_slot="poc:alpha",
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if "term_cid" in obj and obj["term_cid"] != obj["subject_ref"]:
            raise SchemaError("obs.statement.term_cid", "term_cid must equal subject_ref")


class CosignedObservation(Record):
    """An observation co-signed by at least two signature blocks (spec p.497).

    ``sig`` bytes are outside the object digest. The signed contexts remain in it.
    """

    type_id = "obs.cosigned"
    origin = "spec p.497"
    fields = (
        schema_field(type_id),
        ref("statement", "obs.statement"),
        arr("att", ref("_", "signature.block"), min_items=2, max_items=8),
    )
    example = ex(
        type_id,
        statement=copy.deepcopy(Observation.example),
        att=[
            copy.deepcopy(SignatureBlock.example),
            {**copy.deepcopy(SignatureBlock.example), "sig": H(0x34, 32)},
        ],
    )


class CompletionAttestation(Record):
    """Evaluator result against a completion predicate (spec p.377 and p.559)."""

    type_id = "completion.attestation"
    origin = "spec pp.377, 559"
    fields = (
        schema_field(type_id),
        digest("predicate_digest"),
        digest("inputs_digest"),
        digest("procedure_digest", null=True),
        enum("result", _RESULTS),
        ident("authority_id"),
    )
    example = ex(
        type_id,
        predicate_digest=D(51),
        inputs_digest=D(72),
        procedure_digest=None,
        result="SATISFIED",
        authority_id="authority-a",
    )


class DisputeOpen(Record):
    """Open a dispute against a pinned hold. PoC field set for the p.559 case intent.

    ``alleged_rule`` is a namespaced label. The spec's free-text allegation is
    not carried.
    """

    type_id = "dispute.case_intent"
    origin = "spec p.559; field set is a PoC reading, alleged_rule narrowed to a label"
    fields = _asset_head(
        "dispute.case_intent",
        ident("case_id"),
        digest("term_cid"),
        ident("hold_id"),
        amount("held_amount"),
        label("alleged_rule"),
        ident("claimant_authority_id"),
        ident("respondent_authority_id"),
        digest("evidence_digest"),
        index("opened_at"),
    )
    example = _money(
        "dispute.case_intent",
        case_id="case-1",
        term_cid=D(30),
        hold_id="hold-1",
        held_amount="400000000",
        alleged_rule="poc:rule",
        claimant_authority_id="acct-a",
        respondent_authority_id="acct-b",
        evidence_digest=D(73),
        opened_at="30",
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["claimant_authority_id"] == obj["respondent_authority_id"]:
            raise SchemaError("dispute.case_intent", "claimant and respondent must differ")


class DisputeDisposition(Record):
    """Bilateral disposition. Awards, case cost and release sum to the held amount.

    Plan ruling: two distinct authorities, not an adjudicator-only form.
    Appendix B's adjudicator-signed disposition lost. This record does not
    move funds; the ledger op ``HOLD_DISPOSE`` does.

    ``fault_authority_id`` records that both sides accept a breach by the named
    party (HLD-010). The ledger accepts only the payee of the hold there. Without
    the field the disposition says nothing about a fault.

    ``max_fault_cost`` is present exactly when a fault is named. It is the most
    that the fault can cost the named party: what its lien pays and what then
    remains an open claim against it. The owner of that party reads this amount.
    The ledger refuses a disposition that would cost more.
    """

    type_id = "dispute.disposition"
    origin = "spec p.380; bilateral shape from the plan, not appendix B's adjudicator form"
    fields = _asset_head(
        "dispute.disposition",
        ident("case_id"),
        digest("term_cid"),
        ident("hold_id"),
        amount("held_amount"),
        ident("claimant_authority_id"),
        ident("respondent_authority_id"),
        arr("awards", obj("_", _AWARD), min_items=0),
        amount("case_cost"),
        amount("release_amount"),
        digest("basis_digest"),
        ident("fault_authority_id", optional=True),
        amount("max_fault_cost", optional=True),
    )
    example = _money(
        "dispute.disposition",
        case_id="case-1",
        term_cid=D(30),
        hold_id="hold-1",
        held_amount="400000000",
        claimant_authority_id="acct-a",
        respondent_authority_id="acct-b",
        awards=[{"payee_account_id": "acct-a", "amount": "300000000"}],
        case_cost="10000000",
        release_amount="90000000",
        basis_digest=D(74),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["claimant_authority_id"] == obj["respondent_authority_id"]:
            raise SchemaError("dispute.disposition", "claimant and respondent must differ")
        parties = {obj["claimant_authority_id"], obj["respondent_authority_id"]}
        if "fault_authority_id" in obj and obj["fault_authority_id"] not in parties:
            raise SchemaError("dispute.disposition.fault_authority_id", "the named fault is not a party's")
        if ("fault_authority_id" in obj) != ("max_fault_cost" in obj):
            raise SchemaError("dispute.disposition.max_fault_cost", "a fault and its highest cost come together")
        parts = [row["amount"] for row in obj["awards"]]
        parts.extend([obj["case_cost"], obj["release_amount"]])
        require_sum("dispute.disposition.held_amount", obj["held_amount"], parts)


class DisputeEvidence(Record):
    """Evidence a claimant signs in a WWAP envelope (purpose WWAP_ENVELOPE, delegate key).

    The object digest is ``dispute.case_intent.evidence_digest`` and the
    ``evidence_digest`` on a ``DISPUTE_SUBMIT`` draft's ``proposed_params``.
    ``body`` is opaque and capped at 8192 canonical bytes.
    """

    type_id = "dispute.evidence"
    origin = "amendment 3; the exhibit a dispute reply names by digest"
    fields = (
        schema_field(type_id),
        ident("evidence_id"),
        ident("case_id"),
        digest("term_cid"),
        ident("hold_id"),
        ident("submitter_authority_id"),
        digest("exhibit_digest"),
        _opaque("body"),
    )
    example = ex(
        type_id,
        evidence_id="evidence-1",
        case_id="case-1",
        term_cid=D(30),
        hold_id="hold-1",
        submitter_authority_id="acct-a",
        exhibit_digest=D(220),
        body={"marker": "poc"},
    )


class UseReceipt(Record):
    """Admitted use of a licensed result (spec p.566). Quantity is a count, not an amount."""

    type_id = "rights.use_receipt"
    origin = "spec p.566; fields from appendix B's utilization row plus this receipt's name"
    fields = (
        schema_field(type_id),
        digest("utilization_event_digest"),
        digest("usage_policy_digest"),
        digest("result_digest"),
        digest("bom_revision_digest"),
        digest("royalty_policy_digest"),
        index("quantity"),
    )
    example = ex(
        type_id,
        utilization_event_digest=D(75),
        usage_policy_digest=D(76),
        result_digest=D(77),
        bom_revision_digest=D(55),
        royalty_policy_digest=D(54),
        quantity="1",
    )


class RightsGrant(Record):
    """Rights grant for one resource (WWAA v5.3 RGT-004, RGT-007, RGT-012).

    ``allowed_actions`` and ``denied_actions`` are action kinds. A consult-only
    grant names whether a consented quote digest is required and, when one is
    bound, carries that digest.
    """

    type_id = "rights.grant"
    origin = "spec pp.107-110; wire record for the gate's rights grant"
    fields = (
        schema_field(type_id),
        digest("resource_digest"),
        arr("allowed_actions", item("enum", values=_GRANT_ACTIONS), min_items=0, unique=True),
        arr("denied_actions", item("enum", values=_GRANT_ACTIONS), min_items=0, unique=True),
        boolean("consult_only"),
        boolean("requires_consented_quote"),
        digest("consented_quote_digest", null=True),
    )
    example = ex(
        type_id,
        resource_digest=D(78),
        allowed_actions=["CONSULT_EXECUTE"],
        denied_actions=["AI_TRAINING", "REDISTRIBUTE"],
        consult_only=False,
        requires_consented_quote=False,
        consented_quote_digest=None,
    )


class RightsTerms(Record):
    """Rights terms a publisher signs in a WWAP envelope (purpose WWAP_ENVELOPE, delegate key).

    The object digest is the rights-terms reference. ``quote_digest`` names
    ``commerce.quote``. ``license_digest`` names ``rights.license``.
    ``grant_digest`` names ``rights.grant``. ``royalty_policy_digest`` names
    ``royalty_policy``. ``term_cid`` names ``terms``.
    """

    type_id = "rights.terms"
    origin = "amendment 3; quote and terms reference for a rights catalogue entry"
    fields = (
        schema_field(type_id),
        digest("quote_digest"),
        digest("license_digest"),
        digest("grant_digest"),
        digest("royalty_policy_digest"),
        digest("term_cid"),
    )
    example = ex(
        type_id,
        quote_digest=D(61),
        license_digest=D(53),
        grant_digest=D(78),
        royalty_policy_digest=D(54),
        term_cid=D(30),
    )


class RightsLicense(Record):
    """Licence a publisher signs in a WWAP envelope (purpose WWAP_ENVELOPE, delegate key).

    The object digest is the ``license_digest`` other records name.
    ``consult_only`` records a consult-only licence. Training and
    redistribution on that licence are denied with ``GRANT_RESTRICTED``.
    ``grant_digest`` names the ``rights.grant`` that lists the actions.
    """

    type_id = "rights.license"
    origin = "amendment 3; the licence record license_digest names"
    fields = (
        schema_field(type_id),
        ident("license_id"),
        ident("issuer_authority_id"),
        digest("resource_digest"),
        digest("grant_digest"),
        boolean("consult_only"),
    )
    example = ex(
        type_id,
        license_id="license-1",
        issuer_authority_id="acct-a",
        resource_digest=D(78),
        grant_digest=D(78),
        consult_only=True,
    )


class UtilizationEvent(Record):
    """One admitted use, signed in a WWAP envelope (purpose WWAP_ENVELOPE, delegate key).

    The object digest is the ``utilization_event_digest`` on
    ``rights.use_receipt``. ``event_id`` is the idempotency key: a ledger
    admits each ``event_id`` once. This record does not store earlier events.
    """

    type_id = "rights.utilization_event"
    origin = "amendment 3; the event a use receipt names"
    fields = (
        schema_field(type_id),
        ident("event_id"),
        digest("license_digest"),
        digest("grant_digest"),
        digest("resource_digest"),
        ident("actor_authority_id"),
        enum("action_kind", _GRANT_ACTIONS),
        index("quantity"),
        digest("result_digest"),
    )
    example = ex(
        type_id,
        event_id="event-1",
        license_digest=D(53),
        grant_digest=D(78),
        resource_digest=D(78),
        actor_authority_id="acct-a",
        action_kind="CONSULT_EXECUTE",
        quantity="1",
        result_digest=D(77),
    )


class RoyaltyPolicy(Record):
    """Fee split that pins one BOM revision (spec p.416, appendix L.8).

    ``fee_split`` basis points sum to 10000, and so does ``pool_split``.
    ``pool_account_id`` is one of the fee-split payees. ``cascade`` is NONE:
    a new BOM revision needs a new policy. Weights live here, not in the BOM.
    The 7000/2800/200 example is fixture data, not a protocol constant.
    ``asset_id`` and ``exponent`` are optional and come together.
    ``role_label`` on a split row is optional. The example omits all three,
    so its bytes are unchanged. This record is the core counterpart of the
    royalty-policy read.
    """

    type_id = "royalty_policy"
    origin = "spec p.416; cascade NONE from appendix L.8"
    fields = (
        schema_field(type_id),
        digest("bom_revision_digest"),
        digest("license_digest"),
        arr("fee_split", obj("_", _SPLIT), min_items=1),
        ident("pool_account_id"),
        arr("pool_split", obj("_", _SPLIT), min_items=1),
        const("cascade", "NONE"),
        asset("asset_id", optional=True),
        integer("exponent", minimum=0, maximum=18, optional=True),
    )
    example = ex(
        type_id,
        bom_revision_digest=D(55),
        license_digest=D(53),
        fee_split=[
            {"payee_account_id": "payee-pub", "basis_points": 7000},
            {"payee_account_id": "payee-pool", "basis_points": 2800},
            {"payee_account_id": "payee-commons", "basis_points": 200},
        ],
        pool_account_id="payee-pool",
        pool_split=[
            {"payee_account_id": "payee-up", "basis_points": 6000},
            {"payee_account_id": "payee-down", "basis_points": 4000},
        ],
        cascade="NONE",
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if ("asset_id" in obj) != ("exponent" in obj):
            raise SchemaError("royalty_policy", "asset_id and exponent are supplied together")
        _basis("royalty_policy.fee_split", obj["fee_split"])
        payees = [row["payee_account_id"] for row in obj["fee_split"]]
        if obj["pool_account_id"] not in payees:
            raise SchemaError("royalty_policy.pool_account_id", "pool account is not in the fee split")
        _basis("royalty_policy.pool_split", obj["pool_split"])


class RoyaltyAllocation(Record):
    """Payout legs bound to one royalty policy. This record is not signed and does not post.

    The object digest is the allocation id the allocation read returns.
    Leg amounts sum to ``gross_amount``. The journal, not this record, moved
    the units.
    """

    type_id = "royalty.allocation"
    origin = "amendment 3; core counterpart of the allocation read"
    fields = _asset_head(
        "royalty.allocation",
        digest("royalty_policy_digest"),
        digest("bom_revision_digest"),
        digest("use_receipt_digest", null=True),
        digest("utilization_event_digest", null=True),
        digest("term_cid", null=True),
        index("checkpoint_seq", null=True),
        amount("gross_amount"),
        arr("legs", obj("_", _ALLOCATION_LEG), min_items=1, max_items=64),
        const("finalized", True),
    )
    example = _money(
        "royalty.allocation",
        royalty_policy_digest=D(54),
        bom_revision_digest=D(55),
        use_receipt_digest=None,
        utilization_event_digest=None,
        term_cid=D(30),
        checkpoint_seq="4",
        gross_amount="10000000",
        legs=[
            {"payee_account_id": "payee-pub", "amount": "7000000"},
            {"payee_account_id": "payee-pool", "amount": "2800000"},
            {"payee_account_id": "payee-commons", "amount": "200000"},
        ],
        finalized=True,
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        require_sum(
            "royalty.allocation.gross_amount",
            obj["gross_amount"],
            [leg["amount"] for leg in obj["legs"]],
        )


class BondTerms(Record):
    """Bond terms with a quadratic loss schedule. This record does not evaluate it.

    A finding numbered n, counting from one, forfeits min(cap, n squared times
    base). The money package owns that arithmetic. ``duty`` is one statement
    per coordinate (spec p.104, appendix C.6). Appeal is recorded and is not
    a second process. The example amounts are fixture data.
    """

    type_id = "bond.terms"
    origin = "appendix C.6 and the plan; the schedule is data, not code"
    fields = _asset_head(
        "bond.terms",
        const("duty", "ONE_STATEMENT_PER_COORDINATE"),
        const("schedule", "QUADRATIC"),
        amount("base_amount"),
        amount("cap_amount"),
        ident("claimant"),
        index("response_window_epochs"),
        const("appeal", "RECORDED_NO_PROCESS"),
    )
    example = _money(
        "bond.terms",
        duty="ONE_STATEMENT_PER_COORDINATE",
        schedule="QUADRATIC",
        base_amount="100000000",
        cap_amount="400000000",
        claimant="acct-a",
        response_window_epochs="4",
        appeal="RECORDED_NO_PROCESS",
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        from wwaa_core.canonical import parse_amount

        if parse_amount(obj["cap_amount"]) < parse_amount(obj["base_amount"]):
            raise SchemaError("bond.terms.cap_amount", "cap is below the base amount")


class WwapEnvelope(Record):
    """WWAP envelope. ``att`` is outside the object digest (spec p.496).

    The Python validator checks ``payload`` against ``type``. The exported
    JSON Schema types ``payload`` only as an object; Python is the authority.
    The payload is at most 131,072 canonical bytes, which covers a co-signed
    observation carrying two 17,088-byte signatures. An empty ``att`` is an
    unsigned record.
    """

    type_id = "wwap.envelope"
    origin = "appendix B.1, a PoC envelope; payload binding is spec p.555"
    fields = (
        schema_field(type_id),
        const("v", 1),
        enum("type", RECORD_TYPES),
        _opaque("payload", max_bytes=_ENVELOPE_PAYLOAD_MAX),
        arr("att", ref("_", "signature.block"), min_items=0, max_items=8, digest=False),
    )
    example = ex(
        type_id,
        v=1,
        type="route.interest",
        payload=copy.deepcopy(RouteInterest.example),
        att=[],
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        obj["payload"] = validate(obj["type"], obj["payload"])


def _basis(path: str, rows: list[dict[str, Any]]) -> None:
    payees = [row["payee_account_id"] for row in rows]
    if len(payees) != len(set(payees)):
        raise SchemaError(path, "duplicate payee")
    if sum(row["basis_points"] for row in rows) != 10000:
        raise SchemaError(path, "basis points must sum to 10000")
