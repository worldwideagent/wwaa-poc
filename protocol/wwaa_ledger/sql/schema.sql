-- Append-only double-entry journal for one replica.
--
-- The public draft's reference ledger is an ordinary SQL book (p.155) with
-- immutable rows (p.126). This schema is that idea, narrowed to the PoC:
-- accounts store {booked, ref} in integer micro-units, postings are an
-- unsigned amount plus a CREDIT or DEBIT direction, and the issuer row stores
-- the positive supply N. Conservation is sum(booked of every other account)
-- = N. Holds, liens and bonds decay; the four exempt names do not.
--
-- CHECK constraints keep amounts integral and non-negative. Triggers reject
-- UPDATE and DELETE of transactions and postings. Balance (each transaction
-- sums to zero) is enforced in Python and checked again by Journal.verify:
-- a row trigger cannot see the rest of the transaction while it is arriving.
-- CLOCK_ADVANCE, DECISION_RECORD and POLICY_UPDATE legitimately post nothing;
-- a seal that demanded two postings would reject them.

CREATE TABLE ledger_clock (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    epoch INTEGER NOT NULL CHECK (typeof(epoch) = 'integer' AND epoch >= 0)
);

INSERT INTO ledger_clock (singleton, epoch) VALUES (1, 0);

CREATE TABLE accounts (
    account_ref TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    exponent INTEGER NOT NULL CHECK (typeof(exponent) = 'integer' AND exponent >= 0 AND exponent <= 18),
    kind TEXT NOT NULL,
    booked INTEGER NOT NULL CHECK (typeof(booked) = 'integer' AND booked >= 0),
    ref_epoch INTEGER NOT NULL CHECK (typeof(ref_epoch) = 'integer' AND ref_epoch >= 0),
    version INTEGER NOT NULL CHECK (typeof(version) = 'integer' AND version >= 1)
);

CREATE TABLE transactions (
    tx_id TEXT PRIMARY KEY,
    op TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    reversal_of TEXT,
    decision_ref TEXT,
    ledger_epoch INTEGER NOT NULL CHECK (typeof(ledger_epoch) = 'integer' AND ledger_epoch >= 0),
    body_digest TEXT NOT NULL,
    result_json TEXT NOT NULL,
    UNIQUE (principal_id, op, idem_key)
);

CREATE TABLE postings (
    tx_id TEXT NOT NULL REFERENCES transactions (tx_id),
    ordinal INTEGER NOT NULL CHECK (typeof(ordinal) = 'integer' AND ordinal >= 0),
    account_ref TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    exponent INTEGER NOT NULL CHECK (typeof(exponent) = 'integer' AND exponent >= 0 AND exponent <= 18),
    direction TEXT NOT NULL CHECK (direction IN ('CREDIT', 'DEBIT')),
    amount INTEGER NOT NULL CHECK (typeof(amount) = 'integer' AND amount >= 0),
    PRIMARY KEY (tx_id, ordinal)
);

CREATE TABLE holds (
    hold_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    payer_account TEXT NOT NULL,
    payee_account TEXT,
    hold_account TEXT NOT NULL UNIQUE,
    lien_account TEXT NOT NULL UNIQUE,
    bond_account TEXT NOT NULL,
    principal INTEGER NOT NULL CHECK (typeof(principal) = 'integer' AND principal >= 0),
    carry INTEGER NOT NULL CHECK (typeof(carry) = 'integer' AND carry >= 0),
    reference INTEGER NOT NULL CHECK (typeof(reference) = 'integer' AND reference >= 0),
    booked INTEGER NOT NULL CHECK (typeof(booked) = 'integer' AND booked >= 0),
    ref_epoch INTEGER NOT NULL CHECK (typeof(ref_epoch) = 'integer' AND ref_epoch >= 0),
    lien_booked INTEGER NOT NULL CHECK (typeof(lien_booked) = 'integer' AND lien_booked >= 0),
    lien_ref INTEGER NOT NULL CHECK (typeof(lien_ref) = 'integer' AND lien_ref >= 0),
    opened_epoch INTEGER NOT NULL CHECK (typeof(opened_epoch) = 'integer' AND opened_epoch >= 0),
    limit_epoch INTEGER NOT NULL CHECK (typeof(limit_epoch) = 'integer' AND limit_epoch >= opened_epoch),
    funded_epoch INTEGER NOT NULL CHECK (typeof(funded_epoch) = 'integer' AND funded_epoch >= limit_epoch),
    default_action TEXT NOT NULL CHECK (default_action IN ('release', 'settle')),
    frozen_slice INTEGER NOT NULL CHECK (typeof(frozen_slice) = 'integer' AND frozen_slice >= 0),
    slice_id TEXT,
    frozen_account TEXT,
    status TEXT NOT NULL,
    term_cid TEXT NOT NULL,
    dispatch_digest TEXT NOT NULL,
    budget_authority_id TEXT,
    bond_lien_released INTEGER CHECK (
        bond_lien_released IS NULL
        OR (typeof(bond_lien_released) = 'integer' AND bond_lien_released >= 0)
    ),
    -- Canonical JSON list of {account_ref, amount}; '[]' unless coverage was breached.
    open_claims TEXT NOT NULL
);

CREATE TABLE bonds (
    bond_account TEXT PRIMARY KEY,
    frozen_account TEXT NOT NULL UNIQUE,
    terms_digest TEXT NOT NULL,
    loss_unit INTEGER NOT NULL CHECK (typeof(loss_unit) = 'integer' AND loss_unit >= 0),
    cap_amount INTEGER NOT NULL CHECK (typeof(cap_amount) = 'integer' AND cap_amount >= loss_unit),
    response_window INTEGER NOT NULL CHECK (typeof(response_window) = 'integer' AND response_window >= 1),
    claimant_account TEXT NOT NULL,
    free_booked INTEGER NOT NULL CHECK (typeof(free_booked) = 'integer' AND free_booked >= 0),
    free_ref INTEGER NOT NULL CHECK (typeof(free_ref) = 'integer' AND free_ref >= 0),
    frozen_booked INTEGER NOT NULL CHECK (typeof(frozen_booked) = 'integer' AND frozen_booked >= 0),
    frozen_ref INTEGER NOT NULL CHECK (typeof(frozen_ref) = 'integer' AND frozen_ref >= 0),
    slashed_findings INTEGER NOT NULL CHECK (typeof(slashed_findings) = 'integer' AND slashed_findings >= 0),
    freeze_epoch INTEGER,
    freeze_decision TEXT
);

CREATE TABLE budgets (
    authority_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    cap INTEGER NOT NULL CHECK (typeof(cap) = 'integer' AND cap >= 0),
    held INTEGER NOT NULL CHECK (typeof(held) = 'integer' AND held >= 0),
    carry INTEGER NOT NULL CHECK (typeof(carry) = 'integer' AND carry >= 0),
    settled INTEGER NOT NULL CHECK (typeof(settled) = 'integer' AND settled >= 0),
    fees INTEGER NOT NULL CHECK (typeof(fees) = 'integer' AND fees >= 0),
    in_flight INTEGER NOT NULL CHECK (typeof(in_flight) = 'integer' AND in_flight >= 0),
    spent INTEGER NOT NULL CHECK (typeof(spent) = 'integer' AND spent >= 0),
    CHECK (in_flight = held + carry),
    CHECK (spent = settled + fees),
    CHECK (in_flight + spent <= cap)
);

CREATE TABLE policy_state (
    account_id TEXT PRIMARY KEY,
    policy_epoch INTEGER NOT NULL CHECK (typeof(policy_epoch) = 'integer' AND policy_epoch >= 1),
    keyset_commitment TEXT NOT NULL,
    active_policy_root TEXT NOT NULL,
    predecessor_update_digest TEXT,
    checkpoint_digest TEXT NOT NULL,
    update_digest TEXT NOT NULL
);

CREATE TABLE decisions (
    decision_digest TEXT PRIMARY KEY,
    tx_id TEXT NOT NULL,
    ledger_epoch INTEGER NOT NULL CHECK (typeof(ledger_epoch) = 'integer' AND ledger_epoch >= 0)
);

CREATE TABLE sweep_keys (
    accrual_key TEXT PRIMARY KEY,
    tx_id TEXT NOT NULL
);

CREATE INDEX postings_by_account ON postings (account_ref);

CREATE TRIGGER transactions_no_update
BEFORE UPDATE ON transactions
BEGIN
    SELECT RAISE(ABORT, 'transactions are append-only');
END;

CREATE TRIGGER transactions_no_delete
BEFORE DELETE ON transactions
BEGIN
    SELECT RAISE(ABORT, 'transactions are append-only');
END;

CREATE TRIGGER postings_no_update
BEFORE UPDATE ON postings
BEGIN
    SELECT RAISE(ABORT, 'postings are append-only');
END;

CREATE TRIGGER postings_no_delete
BEFORE DELETE ON postings
BEGIN
    SELECT RAISE(ABORT, 'postings are append-only');
END;
