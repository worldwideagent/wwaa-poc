"""Independent, standard-library-only verification primitives for wwaa-poc.

Clean-room implementation built directly from the public standards
(RFC 8785, FIPS 202, FIPS 205) and the frozen conventions in RULINGS.md.
Contains verify-only primitives (no key generation, no signing) and zero
third-party dependencies.

Honesty note:
- Follows RFC 8785 (integer-only subset), FIPS 202 (SHAKE256), and FIPS 205
  (SLH-DSA-SHAKE-128s/128f pure external verification).
- Digest framing, Merkle root count binding, and report format follow the
  wwaa-poc design conventions (see PLAN.md and RULINGS.md); WWAA v5.3 spec
  pp. 93-94, 441-443, 485 inspired these choices, while SLH-DSA-128s/128f
  is a PoC selection below the spec's candidate tiers (p. 442).
"""

from .digest import (
    DIGEST_LEN,
    DIGEST_PREFIX,
    DigestError,
    H,
    digest_equal,
    format_digest,
    parse_digest,
    shake256,
    tagged_digest,
    tagged_digest_text,
)
from .jcs import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_DEPTH,
    MAX_SAFE_INT,
    MIN_SAFE_INT,
    JCSError,
    JCSFloatError,
    JCSNonCanonicalError,
    JCSParseError,
    canonicalize,
    canonicalize_str,
    is_canonical,
    loads_strict,
    verify_canonical,
)
from .merkle import (
    LEAF_PREFIX,
    MERKLE_ROOT_TAG,
    NODE_PREFIX,
    MerkleError,
    MerkleProof,
    bind_root,
    inclusion_proof,
    leaf_hash,
    merkle_root,
    merkle_root_from_hashes,
    node_hash,
    tree_root_from_hashes,
    verify_inclusion,
    verify_inclusion_hash,
)
from .report import (
    REPORT_DIGEST_TAG,
    REPORT_SCHEMA_VERSION,
    VALID_VERDICTS,
    CheckResult,
    ReportError,
    VerificationReport,
    render_report,
    report_digest,
    reports_match,
)
from .slhdsa import (
    DEFAULT_CONTEXT,
    MAX_CONTEXT_LEN,
    PARAMETER_SETS,
    SLHDSAParams,
    get_params,
    verify,
    verify_internal,
)

__all__ = [
    # jcs
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_DEPTH",
    "JCSError",
    "JCSFloatError",
    "JCSNonCanonicalError",
    "JCSParseError",
    "MAX_SAFE_INT",
    "MIN_SAFE_INT",
    "canonicalize",
    "canonicalize_str",
    "is_canonical",
    "loads_strict",
    "verify_canonical",
    # digest
    "DIGEST_LEN",
    "DIGEST_PREFIX",
    "DigestError",
    "H",
    "digest_equal",
    "format_digest",
    "parse_digest",
    "shake256",
    "tagged_digest",
    "tagged_digest_text",
    # merkle
    "LEAF_PREFIX",
    "MERKLE_ROOT_TAG",
    "NODE_PREFIX",
    "MerkleError",
    "MerkleProof",
    "bind_root",
    "inclusion_proof",
    "leaf_hash",
    "merkle_root",
    "merkle_root_from_hashes",
    "node_hash",
    "tree_root_from_hashes",
    "verify_inclusion",
    "verify_inclusion_hash",
    # slhdsa
    "DEFAULT_CONTEXT",
    "MAX_CONTEXT_LEN",
    "PARAMETER_SETS",
    "SLHDSAParams",
    "get_params",
    "verify",
    "verify_internal",
    # report
    "CheckResult",
    "REPORT_DIGEST_TAG",
    "REPORT_SCHEMA_VERSION",
    "ReportError",
    "VALID_VERDICTS",
    "VerificationReport",
    "render_report",
    "report_digest",
    "reports_match",
]
