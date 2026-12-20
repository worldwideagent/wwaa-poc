"""Resolve procedure registrations from pinned public records.

The app selects a procedure and supplies its verdict. It cannot supply a
replacement policy, beneficiaries, authority, fee or result binding.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from wwaa_core.dst import digest_text
from wwaa_core.types import record_digest

from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.ledger_node.rights import build_catalogue, build_use


def record_id(kind: str, record: Mapping[str, Any]) -> str:
    return digest_text(record_digest(kind, dict(record)))


@dataclass(frozen=True)
class Publication:
    catalogue: dict[str, dict[str, Any]]
    fee: str

    @property
    def policy(self) -> dict[str, Any]:
        return self.catalogue["royalty_policy"]

    @property
    def policy_digest(self) -> str:
        return record_id("royalty_policy", self.policy)

    @property
    def authority(self) -> str:
        return str(self.catalogue["rights.license"]["issuer_authority_id"])

    def matches_terms(self, terms: Mapping[str, Any]) -> bool:
        deps = terms["rights_dependencies"]
        return (
            len(deps) == 1
            and deps[0]["license_digest"] == self.policy["license_digest"]
            and deps[0]["royalty_policy_digest"] == self.policy_digest
            and deps[0]["bom_revision_digest"] == self.policy["bom_revision_digest"]
            and deps[0]["fee"] == self.fee
            and terms["completion_predicate_digest"] == self.catalogue["rights.license"]["resource_digest"]
            and terms["asset_id"] == self.policy["asset_id"]
            and terms["exponent"] == self.policy["exponent"]
        )

    def consultation(
        self, terms: Mapping[str, Any], actor: str, verdict: str
    ) -> dict[str, dict[str, Any]]:
        if not self.matches_terms(terms):
            raise ValueError("terms do not pin this publication")
        term_cid = record_id("terms", terms)
        return build_use(
            catalogue=self.catalogue,
            actor_authority_id=actor,
            event_id="use-" + term_cid.removeprefix("s512:")[:56],
            inputs_digest=term_cid,
            predicate_digest=terms["completion_predicate_digest"],
            result=verdict,
        )


def _publications(genesis: Genesis) -> Iterator[Publication]:
    """Resolve the public catalogues from signed genesis acceptances only."""
    for acceptance in genesis.initial_acceptances:
        ref = acceptance.royalty_policy_ref
        if not acceptance.signed:
            continue
        publisher = str(ref["publisher_account_id"])
        for seed in genesis.seeded_procedures_for_account(publisher):
            records = build_catalogue(
                authority_id=publisher,
                license_id=seed.procedure_id,
                resource_digest=seed.procedure_digest,
                bom_revision_digest=seed.bom_revision_digest,
                asset_id=genesis.ledger.asset_id,
                exponent=genesis.ledger.exponent,
                fee_split=[dict(row) for row in ref["fee_split"]],
                pool_account_id=ref["pool_account_id"],
                pool_split=[dict(row) for row in ref["pool_split"]],
            )
            yield Publication(records, str(ref["fee_amount"]))


def lookup_publication(genesis: Genesis, key: str) -> Publication | None:
    """Look up the consented genesis schedule by procedure or policy digest."""
    return next((
        item for item in _publications(genesis)
        if key in {item.catalogue["rights.license"]["resource_digest"], item.policy_digest}
    ), None)


def terms_publication(genesis: Genesis, terms: Mapping[str, Any]) -> Publication | None:
    """A known licence, grant, BOM or policy also requires a matching procedure."""
    references = {terms["completion_predicate_digest"]}
    for item in terms["rights_dependencies"]:
        references.update((item["license_digest"], item["royalty_policy_digest"], item["bom_revision_digest"]))
    for publication in _publications(genesis):
        license_record = publication.catalogue["rights.license"]
        if references.intersection({
            license_record["resource_digest"], license_record["grant_digest"],
            publication.policy["license_digest"], publication.policy["bom_revision_digest"], publication.policy_digest,
        }):
            return publication
    return None
