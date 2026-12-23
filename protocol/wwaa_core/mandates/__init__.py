"""Root and child mandate construction and chain verification."""

from __future__ import annotations

from wwaa_core.mandates._pending_contract import PerActionLimit, normalize_per_action_limits
from wwaa_core.mandates.builder import (
    CHILD_MANDATE_SCHEMA,
    CHILD_MANDATE_TYPE,
    CHILD_SIGN_SUITE,
    DEFAULT_DENIED_RIGHTS_ACTIONS,
    ROOT_MANDATE_SCHEMA,
    ROOT_MANDATE_TYPE,
    ROOT_SIGN_SUITE,
    build_child_mandate,
    build_mandate_signed_context,
    build_root_mandate,
    canonical_mandate_bytes,
    key_id_for_record,
    keyset_commitment,
    keyset_with_new_key,
    make_key_record,
    mandate_digest,
    mandate_type_id,
)
from wwaa_core.mandates.models import (
    AccountStateSnapshot,
    MandateVerificationResult,
    PolicyWatermark,
    SignedMandate,
)
from wwaa_core.mandates.verify import (
    asset_limits_map,
    audience_permits,
    check_attenuation,
    mandate_per_action_limits,
    resolve_delegate_binding,
    verify_mandate_chain,
    verify_signature_block,
)

__all__ = [
    "CHILD_MANDATE_SCHEMA",
    "CHILD_MANDATE_TYPE",
    "CHILD_SIGN_SUITE",
    "DEFAULT_DENIED_RIGHTS_ACTIONS",
    "ROOT_MANDATE_SCHEMA",
    "ROOT_MANDATE_TYPE",
    "ROOT_SIGN_SUITE",
    "AccountStateSnapshot",
    "MandateVerificationResult",
    "PerActionLimit",
    "PolicyWatermark",
    "SignedMandate",
    "asset_limits_map",
    "audience_permits",
    "build_child_mandate",
    "build_mandate_signed_context",
    "build_root_mandate",
    "canonical_mandate_bytes",
    "check_attenuation",
    "key_id_for_record",
    "keyset_commitment",
    "keyset_with_new_key",
    "make_key_record",
    "mandate_digest",
    "mandate_per_action_limits",
    "mandate_type_id",
    "normalize_per_action_limits",
    "resolve_delegate_binding",
    "verify_mandate_chain",
    "verify_signature_block",
]
