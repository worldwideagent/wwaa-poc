"""Module publisher application (`turnover_oracle`) for wwaa-poc.

Public surface exported for tests, deployment and SDK wiring:
- Part 1 (predicate): `evaluate_turnover_predicate`, `TelemetrySummary`,
  `AcousticReadings`, `HvacReadings`, `TurnoverInvariants`, `InvariantCheck`,
  `UnsignedPredicateResult`, `MODULE_TITLE`, `MODULE_ADDRESS`, `PREDICATE_VERSION`.
- Part 2 (publisher UI & handler): `create_app`, `AppSettings`,
  `PublisherDataPort`, `InMemoryPublisherPort`, `SdkPublisherDataPort`,
  `ConsultationHandlerLoop`, `publish_module_to_node`, `format_micro_knc`.
"""

from turnover_oracle.app import create_app
from turnover_oracle.config import AppSettings
from turnover_oracle.fixtures import (
    BRIEF_INJECTION_SENTENCE,
    FixtureStateName,
    InMemoryPublisherPort,
)
from turnover_oracle.formatting import (
    format_bp_percent,
    format_knc_display,
    format_micro_knc,
    sanitize_untrusted_text,
)
from turnover_oracle.handler import (
    ConsultationHandlerLoop,
    HandledConsultation,
    PublishOutcome,
    build_module_bom_draft,
    build_module_terms_draft,
    publish_module_to_node,
)
from turnover_oracle.models import (
    AgentEvent,
    BalanceEntry,
    BomContributor,
    BomDraftReceipt,
    BomLimits,
    BomView,
    ConsultationUse,
    DraftSubmissionResult,
    EarningsSummary,
    EventFeedBatch,
    LicenceTerms,
    ModuleSnapshot,
    MoneyAmount,
    OperationStatus,
    PayoutLeg,
    PrincipalState,
    TermsDraftReceipt,
    UnsignedBomDraft,
    UnsignedDraftIntent,
    UnsignedTermsDraft,
)
from turnover_oracle.port import PublisherDataPort, SdkPublisherDataPort
from turnover_oracle.predicate import (
    MODULE_ADDRESS,
    MODULE_TITLE,
    PREDICATE_VERSION,
    AcousticReadings,
    HvacReadings,
    InvariantCheck,
    TelemetrySummary,
    TurnoverInvariants,
    UnsignedPredicateResult,
    evaluate_turnover_predicate,
)

__all__ = [
    "AcousticReadings",
    "AgentEvent",
    "AppSettings",
    "BRIEF_INJECTION_SENTENCE",
    "BalanceEntry",
    "BomContributor",
    "BomDraftReceipt",
    "BomLimits",
    "BomView",
    "ConsultationHandlerLoop",
    "ConsultationUse",
    "DraftSubmissionResult",
    "EarningsSummary",
    "EventFeedBatch",
    "FixtureStateName",
    "HandledConsultation",
    "HvacReadings",
    "InMemoryPublisherPort",
    "InvariantCheck",
    "LicenceTerms",
    "MODULE_ADDRESS",
    "MODULE_TITLE",
    "ModuleSnapshot",
    "MoneyAmount",
    "OperationStatus",
    "PREDICATE_VERSION",
    "PayoutLeg",
    "PrincipalState",
    "PublishOutcome",
    "PublisherDataPort",
    "SdkPublisherDataPort",
    "TelemetrySummary",
    "TermsDraftReceipt",
    "TurnoverInvariants",
    "UnsignedBomDraft",
    "UnsignedDraftIntent",
    "UnsignedPredicateResult",
    "UnsignedTermsDraft",
    "build_module_bom_draft",
    "build_module_terms_draft",
    "create_app",
    "evaluate_turnover_predicate",
    "format_bp_percent",
    "format_knc_display",
    "format_micro_knc",
    "publish_module_to_node",
    "sanitize_untrusted_text",
]
