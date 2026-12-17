"""WWAA PoC owner console: the trusted approval surface on its own origin."""

from __future__ import annotations

from wwaa_services.owner_console.app import build_templates, create_app
from wwaa_services.owner_console.audit import (
    CONSOLE_AUDIT_TAG,
    OutcomeAuditLog,
    OutcomeEntry,
    OutcomeLogError,
    verify_outcome_log,
)
from wwaa_services.owner_console.cards import (
    CLOCK_UNAVAILABLE,
    AmountView,
    CardVerificationError,
    KeyFingerprintView,
    PolicyTransitionView,
    PromotionView,
    VerifiedApprovalCard,
    format_exact_amount,
    format_fingerprint,
    sanitize_display_text,
    verify_and_build_card,
)
from wwaa_services.owner_console.config import (
    DEFAULT_DATA_DIR,
    DEFAULT_GENESIS_FILE,
    DEFAULT_LEDGER_URL,
    DEFAULT_PUBLIC_ORIGIN,
    DEFAULT_UI_BIND,
    OwnerConsoleConfig,
    build_arg_parser,
    config_from_cli,
    normalize_origin,
    parse_bind_address,
)
from wwaa_services.owner_console.directory import (
    DirectoryError,
    GenesisDirectory,
    NodeDirectoryEntry,
    OwnerDirectoryEntry,
    load_genesis_directory,
)
from wwaa_services.owner_console.security import (
    APPROVAL_CSP,
    SESSION_COOKIE_NAME,
    ConsoleProblemError,
    SessionSecurityStore,
)
from wwaa_services.owner_console.service import (
    AccountSigningContext,
    ApprovalOutcomeResult,
    InboxItemView,
    OwnerConsoleService,
    build_signed_context,
)

__all__ = [
    "APPROVAL_CSP",
    "CLOCK_UNAVAILABLE",
    "CONSOLE_AUDIT_TAG",
    "DEFAULT_DATA_DIR",
    "DEFAULT_GENESIS_FILE",
    "DEFAULT_LEDGER_URL",
    "DEFAULT_PUBLIC_ORIGIN",
    "DEFAULT_UI_BIND",
    "SESSION_COOKIE_NAME",
    "AccountSigningContext",
    "AmountView",
    "ApprovalOutcomeResult",
    "CardVerificationError",
    "ConsoleProblemError",
    "DirectoryError",
    "GenesisDirectory",
    "InboxItemView",
    "KeyFingerprintView",
    "NodeDirectoryEntry",
    "OutcomeAuditLog",
    "OutcomeEntry",
    "OutcomeLogError",
    "OwnerConsoleConfig",
    "OwnerConsoleService",
    "OwnerDirectoryEntry",
    "PolicyTransitionView",
    "PromotionView",
    "SessionSecurityStore",
    "VerifiedApprovalCard",
    "build_arg_parser",
    "build_signed_context",
    "build_templates",
    "config_from_cli",
    "create_app",
    "format_exact_amount",
    "format_fingerprint",
    "load_genesis_directory",
    "normalize_origin",
    "parse_bind_address",
    "sanitize_display_text",
    "verify_and_build_card",
    "verify_outcome_log",
]
