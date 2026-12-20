"""Project verified module receipts and prepare the two single-hold offers."""

from dataclasses import dataclass

from wwaa_app_sdk import (
    AgentClient,
    AppTermsObject,
    ProtocolTermsInput,
    RoyaltyPolicyResponse,
    TermsDraftRequest,
    TermsHoldLine,
    TermsRightsDependency,
)

from .models import ApprovalCard
from .offer_terms import PRICE, STAY_MAX_HOLD_EPOCHS, STAY_SLOT

MODULE_ID = "maya-turnover-v1"
MODULE_TITLE = "SmartTurnover & Acoustic/HVAC Invariant Verifier v1"
WAIVER_LABEL = "Instant Checkout & Waived 100 KNC Damage Hold"
LISTING_TITLE = "Historic Timber & Brick Two-Flat — 2 nights, 400 KNC"


@dataclass(frozen=True)
class ModuleStatus:
    """Each transition reflects a node read. Only a promoted revision enables checkout."""

    title: str = MODULE_TITLE
    waiver_label: str = WAIVER_LABEL
    publication: str | None = None
    procedure: str | None = None
    source: str | None = None
    bom: str | None = None
    validation: str | None = None
    promoted: str | None = None
    approval: ApprovalCard | None = None
    proposal_status: str | None = None
    verifier_active: bool = False
    verifier_approval: ApprovalCard | None = None


def read_module(client: AgentClient, proposal_id: str | None) -> ModuleStatus:
    """Select the publisher's advert, then match its Episode and evaluator receipt."""
    episodes = client.query_spine(spine_class="EPISODES", limit=100).revisions
    advert = next((
        ep for ep in reversed(episodes)
        if ep.compartment == "MESH" and ep.author_principal == "maya"
        and ep.purpose == "rights:publish" and ep.payload.get("schema") == "wwaa-poc/route.advert/1"
    ), None)
    if advert is None:
        return ModuleStatus()
    synopsis = advert.payload.get("app_synopsis")
    terms = synopsis.get("terms") if isinstance(synopsis, dict) else None
    procedure = terms.get("completion_predicate_digest") if isinstance(terms, dict) else None
    if not isinstance(procedure, str):
        return ModuleStatus()
    source = next((
        ep for ep in reversed(episodes)
        if ep.object_id == MODULE_ID and ep.purpose == "rights:module-procedure"
        and ep.compartment == "PRIVATE" and ep.payload.get("procedure_digest") == procedure
        and ep.payload.get("publication_episode_digest") == advert.revision_digest
    ), None)
    if source is None:
        return ModuleStatus(publication=advert.revision_digest, procedure=procedure)
    bom = source.payload["procedure"]["bom_revision_digest"]
    receipt = next((
        ep for ep in episodes
        if ep.purpose == "rights:procedure-validation" and ep.source_label == "node:verified_local"
        and ep.payload.get("source_revision_digest") == source.revision_digest
        and ep.payload.get("bom_revision_digest") == bom and ep.payload.get("result") == "PASS"
    ), None)
    promoted = next((
        rev for rev in client.query_spine(spine_class="PROCEDURES", object_id=MODULE_ID).revisions
        if receipt and rev.status == "PROMOTED" and rev.payload_digest == source.payload_digest
    ), None)
    approval = None
    status = None
    if proposal_id:
        proposal = client.get_promotion_proposal(proposal_id)
        if proposal.source_revision_digest == source.revision_digest:
            status = proposal.status
            if proposal.approval and proposal.approval.status == "PENDING":
                approval = ApprovalCard(
                    url=proposal.approval.url, digest=proposal.approval.approval_request_digest
                )
    return ModuleStatus(
        publication=advert.revision_digest, procedure=procedure, source=source.revision_digest,
        bom=bom, validation=receipt.revision_digest if receipt else None,
        promoted=promoted.revision_digest if promoted else None, approval=approval, proposal_status=status,
    )


def single_hold_offer(
    *,
    schema: str,
    asset: str,
    exponent: int,
    release_rule: str,
    predicate: str,
    dispute_policy: str,
    policy: RoyaltyPolicyResponse | None,
) -> TermsDraftRequest:
    """The app supplies the fixed scenario inputs. The node computes every amount displayed."""
    rights = []
    body = {
        "title": LISTING_TITLE + (" · Instant checkout" if policy else " · Flexible stay"),
        "region_coarse": "Historic district",
        "description": "Two nights with a single stay hold", "access_code_kind": "static, not person-bound",
    }
    if policy is not None:
        rights.append(TermsRightsDependency(
            license_digest=policy.license_digest, royalty_policy_digest=policy.royalty_policy_digest,
            bom_revision_digest=policy.bom_revision_digest, fee="10000000", payer_account_id="sam",
        ))
        # This is the fixed scenario's summary, bound to the terms that the
        # publisher receives. No raw audio or caller-selected thresholds.
        body.update(
            description=WAIVER_LABEL, waiver_label=WAIVER_LABEL, module_title=MODULE_TITLE,
            telemetry={
                "stay_ref": "booking-2", "observation_slot": STAY_SLOT,
                "acoustic": {"peak_db_x100": 5820, "avg_db_x100": 4100, "measurement_window_minutes": 60},
                "hvac": {
                    "indoor_temp_c_x100": 2050, "pipe_temp_c_x100": 1420,
                    "ventilation_ach_x100": 55, "humidity_pct_x100": 4400,
                },
            },
        )
    return TermsDraftRequest(
        protocol_terms=ProtocolTermsInput(
            asset_id=asset, exponent=exponent, price=PRICE,
            completion_predicate_digest=predicate, dispute_policy_digest=dispute_policy,
            rights_dependencies=rights, observation_slots=[STAY_SLOT],
            holds=[TermsHoldLine(
                hold_id="h3" if policy else "h4", amount="410000000" if policy else PRICE,
                release_rule_digest=release_rule, max_hold_epochs=STAY_MAX_HOLD_EPOCHS,
                default_action="settle", settle_slot=STAY_SLOT,
            )],
        ),
        app_terms=AppTermsObject(app_schema_cid=schema, body=body),
    )
