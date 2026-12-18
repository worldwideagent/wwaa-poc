"""SQLite schema for one agent node's durable state volume.

Append-only evidence tables (``flow_log``, ``events``, ``operation_history``,
``hook_log``) carry SQLite ``BEFORE UPDATE`` and ``BEFORE DELETE`` triggers so
recorded audit evidence cannot be silently rewritten or removed.

No plaintext from any sealed delivery is ever given a column here.
"""

from __future__ import annotations

NODE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS node_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_schemas (
    app_schema_cid TEXT PRIMARY KEY,
    schema_jcs BLOB NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pinned_terms (
    term_cid TEXT PRIMARY KEY,
    terms_jcs BLOB NOT NULL,
    protocol_view_jcs BLOB NOT NULL,
    all_in_total TEXT NOT NULL,
    carry_total TEXT NOT NULL,
    hold_previews_jcs BLOB NOT NULL,
    signed INTEGER NOT NULL,
    source_account_id TEXT,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mandates (
    mandate_digest TEXT PRIMARY KEY,
    mandate_id TEXT NOT NULL,
    parent_digest TEXT,
    body_jcs BLOB NOT NULL,
    signature_jcs BLOB NOT NULL,
    active INTEGER NOT NULL,
    recorded_epoch INTEGER NOT NULL,
    ledger_registered INTEGER NOT NULL DEFAULT 0,
    ledger_registration_status TEXT NOT NULL DEFAULT 'UNREGISTERED',
    ledger_registration_op_id TEXT,
    ledger_registration_reasons_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_request_digest TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    subject_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    card_jcs BLOB NOT NULL,
    canonical_payload_b64 TEXT NOT NULL,
    canonical_payload_digest TEXT NOT NULL,
    signed_record_type TEXT,
    signed_record_jcs BLOB,
    signature_jcs BLOB,
    verified_cold_root_key_id TEXT,
    rejection_note TEXT,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS operations (
    operation_id TEXT PRIMARY KEY,
    original_operation_id TEXT NOT NULL,
    proposal_id TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    decision TEXT NOT NULL,
    sub_state TEXT,
    reason_codes_json TEXT NOT NULL,
    stage TEXT NOT NULL,
    action_intent_digest TEXT,
    term_cid TEXT,
    exposure_json TEXT NOT NULL,
    receipts_json TEXT NOT NULL,
    approval_json TEXT,
    signer_invoked INTEGER NOT NULL,
    reconciled INTEGER NOT NULL,
    bom_revision_digest TEXT,
    budget_reservation_json TEXT,
    dispatched_envelope_jcs BLOB,
    target_kind TEXT,
    target_endpoint TEXT,
    recorded_epoch INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_operations_stage ON operations(stage);
CREATE INDEX IF NOT EXISTS idx_operations_original ON operations(original_operation_id);

CREATE TABLE IF NOT EXISTS operation_history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL,
    from_stage TEXT,
    to_stage TEXT NOT NULL,
    event_name TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL,
    proposal_id TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    decision TEXT NOT NULL,
    sub_state TEXT,
    reason_codes_json TEXT NOT NULL,
    stage TEXT NOT NULL,
    action_intent_digest TEXT,
    term_cid TEXT,
    signer_invoked INTEGER NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    operation_id TEXT,
    episode_id TEXT,
    term_cid TEXT,
    sealed_id TEXT,
    verification_json TEXT NOT NULL,
    deadline TEXT,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);

CREATE TABLE IF NOT EXISTS border_nonces (
    signer_key_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (signer_key_id, nonce)
);

CREATE TABLE IF NOT EXISTS cosign_nonces (
    signer_key_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (signer_key_id, nonce)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    scope TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    body_digest TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    PRIMARY KEY (scope, idem_key)
);

CREATE TABLE IF NOT EXISTS peers (
    account_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    base_url TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS boms (
    bom_revision_digest TEXT PRIMARY KEY,
    bom_jcs BLOB NOT NULL,
    api_view_json TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS promotion_proposals (
    proposal_id TEXT PRIMARY KEY,
    source_revision_digest TEXT NOT NULL,
    target_object_id TEXT NOT NULL,
    target_spine_class TEXT NOT NULL,
    expected_head_digest TEXT,
    bom_revision_digest TEXT,
    status TEXT NOT NULL,
    approval_request_digest TEXT,
    reason_codes_json TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sealed_deliveries (
    sealed_id TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL,
    term_cid TEXT NOT NULL,
    sender_authority_id TEXT NOT NULL,
    recipient_authority_id TEXT NOT NULL,
    episode_digest TEXT NOT NULL,
    envelope_jcs BLOB NOT NULL,
    opened INTEGER NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    obs_key TEXT PRIMARY KEY,
    term_cid TEXT NOT NULL,
    slot TEXT NOT NULL,
    statement_jcs BLOB NOT NULL,
    statement_digest TEXT NOT NULL,
    signatures_json TEXT NOT NULL,
    settled INTEGER NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quotes (
    quote_digest TEXT PRIMARY KEY,
    term_cid TEXT NOT NULL,
    issuer_account_id TEXT NOT NULL,
    quote_jcs BLOB NOT NULL,
    episode_digest TEXT,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS adverts (
    advert_id TEXT PRIMARY KEY,
    term_cid TEXT,
    issuer_account_id TEXT NOT NULL,
    advert_jcs BLOB NOT NULL,
    episode_digest TEXT,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS known_holds (
    hold_id TEXT PRIMARY KEY,
    term_cid TEXT NOT NULL,
    payer_account_id TEXT NOT NULL,
    payee_account_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    exponent INTEGER NOT NULL,
    principal_amount TEXT NOT NULL,
    carry_amount TEXT NOT NULL,
    locked_amount TEXT NOT NULL,
    max_hold_epochs TEXT NOT NULL,
    release_rule_digest TEXT NOT NULL,
    opened_epoch INTEGER NOT NULL,
    settled_at_epoch INTEGER,
    state TEXT NOT NULL,
    operation_id TEXT,
    last_event_state TEXT
);

CREATE TABLE IF NOT EXISTS budget_spent (
    budget_authority_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    spent_amount TEXT NOT NULL,
    confirmed_ids_json TEXT NOT NULL,
    confirmed_term_cids_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (budget_authority_id, asset_id)
);

CREATE TABLE IF NOT EXISTS budget_reservations (
    reservation_id TEXT PRIMARY KEY,
    budget_authority_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    amount TEXT NOT NULL,
    fee_amount TEXT NOT NULL,
    term_cid TEXT,
    active INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS border_notifications (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_id TEXT NOT NULL UNIQUE,
    operation_id TEXT,
    envelope_type TEXT NOT NULL,
    envelope_jcs BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS hook_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    hook_kind TEXT NOT NULL,
    active INTEGER NOT NULL,
    reason TEXT,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS bundles (
    bundle_id TEXT PRIMARY KEY,
    direction TEXT NOT NULL,
    status TEXT NOT NULL,
    approval_request_digest TEXT,
    bundle_b64 TEXT,
    import_report_json TEXT,
    verify2_report_json TEXT,
    reason_codes_json TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inbound_border_ops (
    operation_id TEXT PRIMARY KEY,
    sender_account_id TEXT NOT NULL,
    envelope_type TEXT NOT NULL,
    stage TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_codes_json TEXT NOT NULL,
    episode_digest TEXT,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS consumed_observations (
    statement_digest TEXT PRIMARY KEY,
    hold_id TEXT NOT NULL,
    term_cid TEXT NOT NULL,
    slot TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS royalty_policies (
    royalty_policy_digest TEXT PRIMARY KEY,
    policy_json TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS royalty_allocations (
    allocation_digest TEXT PRIMARY KEY,
    allocation_json TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS seeded_procedures (
    revision_digest TEXT PRIMARY KEY,
    object_id TEXT NOT NULL,
    procedure_id TEXT NOT NULL,
    revision_no TEXT NOT NULL,
    author_principal TEXT NOT NULL,
    content_jcs BLOB NOT NULL,
    bom_revision_digest TEXT NOT NULL,
    recorded_epoch INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS flow_log_no_update BEFORE UPDATE ON flow_log
BEGIN SELECT RAISE(ABORT, 'flow_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS flow_log_no_delete BEFORE DELETE ON flow_log
BEGIN SELECT RAISE(ABORT, 'flow_log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;

CREATE TRIGGER IF NOT EXISTS operation_history_no_update BEFORE UPDATE ON operation_history
BEGIN SELECT RAISE(ABORT, 'operation_history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS operation_history_no_delete BEFORE DELETE ON operation_history
BEGIN SELECT RAISE(ABORT, 'operation_history is append-only'); END;

CREATE TRIGGER IF NOT EXISTS hook_log_no_update BEFORE UPDATE ON hook_log
BEGIN SELECT RAISE(ABORT, 'hook_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS hook_log_no_delete BEFORE DELETE ON hook_log
BEGIN SELECT RAISE(ABORT, 'hook_log is append-only'); END;
"""

ALL_TABLES: tuple[str, ...] = (
    "adverts",
    "app_schemas",
    "approvals",
    "boms",
    "border_nonces",
    "border_notifications",
    "budget_reservations",
    "budget_spent",
    "bundles",
    "consumed_observations",
    "cosign_nonces",
    "events",
    "flow_log",
    "hook_log",
    "idempotency_keys",
    "inbound_border_ops",
    "known_holds",
    "mandates",
    "node_meta",
    "observations",
    "operation_history",
    "operations",
    "peers",
    "pinned_terms",
    "promotion_proposals",
    "quotes",
    "royalty_allocations",
    "royalty_policies",
    "sealed_deliveries",
    "seeded_procedures",
)

__all__ = ["ALL_TABLES", "NODE_SCHEMA_SQL"]
