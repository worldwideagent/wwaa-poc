"""SPINE-BOM additions awaiting frozen-contract support."""

EXTRA_FIELDS = frozenset({"term_cid", "mandate_id", "contributors"})
DEPENDENCY_EXTRA_FIELDS = frozenset({"status"})
COMPLETE = "COMPLETE_FOR_DECLARED_CLOSURE"
PARTIAL_LABELS = frozenset({"TRUNCATED", "MISSING_WITNESS"})
UNKNOWN = "UNKNOWN_SOURCE"
