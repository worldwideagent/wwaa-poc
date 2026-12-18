"""Reusable real-crypto test helpers for building cold-root-signed height-zero genesis.

Why this module lives under ``tests/protocol/bootstrap/`` instead of
``protocol/wwaa_services/bootstrap/``:
- By architectural boundary rule, ``wwaa_services.bootstrap`` holds no secret
  key and must never import ``wwaa_core.crypto_pq.secret`` (verified by
  ``test_bootstrap_does_not_import_secret_crypto_module``).
- Other packages' test suites (such as ``tests/protocol/inspector/`` and
  ``tests/protocol/ledger_service/``) still need a height-zero ``Genesis``
  whose ``initial_acceptances`` carry real SLH-DSA-128s cold-root signatures
  so strict ``build_genesis(...)`` and ``load(...)`` succeed without opting
  into ``allow_unsigned_acceptances=True``.

Every function in this module uses real liboqs cryptography
(``wwaa_core.crypto_pq.secret``) — never mocked signatures.
"""

from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from wwaa_core.canonical import dumps, format_hex, loads_strict
from wwaa_core.crypto_pq import (
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.crypto_pq.secret import (
    KeyPair,
    generate_kem_keypair,
    generate_sig_keypair,
)
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import digest_text
from wwaa_core.mandates import make_key_record
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.bootstrap import (
    ActorPublicRecord,
    ColdAcceptanceSignature,
    ColdDevicePublicRecord,
    Genesis,
    PeerDirectory,
    PublicKeyBundle,
    PublicKeyRecord,
    SeedConfig,
    SignerPublicRecord,
    ValidatorPublicRecord,
    build_acceptance_signing_material,
    build_genesis,
    load_peers,
    load_seed,
    read_cold_device_public_record,
    validate_peers,
    validate_seed,
    write_cold_acceptances_record,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SEED_PATH = REPO_ROOT / "deploy" / "seed" / "seed.v1.json"
DEFAULT_PEERS_PATH = REPO_ROOT / "deploy" / "seed" / "peers.v1.json"


@dataclass(frozen=True, slots=True)
class SignerKeyBundle:
    """In-process real liboqs keypairs generated for one runtime signer."""

    holder_id: str
    delegate: KeyPair
    adjudicator: KeyPair
    kem: KeyPair


@dataclass(frozen=True, slots=True)
class SignedTestGenesis:
    """Strict cold-root-signed ``Genesis`` plus the real in-process keypairs that built it."""

    genesis: Genesis
    seed: SeedConfig
    peers: PeerDirectory
    public_bundle: PublicKeyBundle
    cold_keypairs: Mapping[str, KeyPair]
    signer_keypairs: Mapping[str, SignerKeyBundle]
    validator_keypairs: Mapping[str, KeyPair]
    redteam_keypair: KeyPair | None


def _public_key_record(suite_id: str, public_key: bytes) -> PublicKeyRecord:
    rec = make_key_record(suite_id, public_key)
    return PublicKeyRecord(
        key_id=digest_text(record_digest("key", rec)),
        suite_id=suite_id,
        public_key_hex=rec["public_key"],
        key=MappingProxyType(rec),
    )


def _extract_secret_bytes(raw: bytes | KeyPair) -> bytes:
    if isinstance(raw, KeyPair):
        return raw.secret_key
    if isinstance(raw, bytes):
        return raw
    raise TypeError(f"expected KeyPair or raw secret bytes, got {type(raw).__name__}")


def sign_cold_acceptances_in_process(
    seed: SeedConfig | Mapping[str, Any],
    cold_record: ColdDevicePublicRecord,
    cold_secret_keys: Mapping[str, bytes | KeyPair],
    *,
    nonces: Mapping[str, str] | None = None,
) -> ColdDevicePublicRecord:
    """Sign all seed royalty acceptances in-process using real SLH-DSA-128s cold keys.

    Intended for tests (e.g. ``tests/protocol/inspector/``) that already hold
    in-process ``KeyPair`` objects for ``cold_record.owners`` and want a
    ``ColdDevicePublicRecord`` that passes ``build_genesis(...)`` under the
    default strict verification mode (``allow_unsigned_acceptances=False``).
    """
    seed_cfg = validate_seed(seed) if isinstance(seed, Mapping) else seed
    materials = build_acceptance_signing_material(seed_cfg, cold_record, nonces=nonces)

    def _sign_one(item: Any) -> tuple[str, ColdAcceptanceSignature]:
        if item.account_id not in cold_secret_keys:
            raise KeyError(
                f"missing cold-root secret key for accepting account {item.account_id!r}"
            )
        sk = _extract_secret_bytes(cold_secret_keys[item.account_id])
        sig_bytes = pq_sign(SUITE_SLH_DSA_128S, sk, dumps(item.signed_context))
        sig_block = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": item.cold_root_key_id,
                "sig": format_hex(sig_bytes),
                "ctx": item.signed_context,
            },
        )
        return (
            item.acceptance_id,
            ColdAcceptanceSignature(
                acceptance_id=item.acceptance_id,
                account_id=item.account_id,
                acceptance_digest=item.acceptance_digest,
                signature=MappingProxyType(sig_block),
            ),
        )

    if not materials:
        return ColdDevicePublicRecord(
            holder_id=cold_record.holder_id,
            owners=cold_record.owners,
            acceptances=MappingProxyType({}),
        )

    with ThreadPoolExecutor(max_workers=min(4, len(materials))) as pool:
        signed = dict(pool.map(_sign_one, materials))

    return ColdDevicePublicRecord(
        holder_id=cold_record.holder_id,
        owners=cold_record.owners,
        acceptances=MappingProxyType(dict(sorted(signed.items()))),
    )


def write_signed_cold_acceptances_from_keys_dir(
    *,
    seed: SeedConfig | Mapping[str, Any] | Path | str = DEFAULT_SEED_PATH,
    cold_keys_dir: Path | str,
    cold_pub_dir: Path | str,
    nonces: Mapping[str, str] | None = None,
) -> Path:
    """Sign seed royalty acceptances from a ``cold_device`` keys directory and write ``cold_acceptances.json``.

    Intended for tests (e.g. ``tests/protocol/ledger_service/`` and
    ``tests/protocol/bootstrap/``) that start a real ``cold_device`` daemon
    subprocess and need ``<cold_pub_dir>/cold_acceptances.json`` populated
    before calling ``read_public_directories`` + ``build_genesis`` or
    ``python -m wwaa_services.bootstrap`` under the strict default.
    """
    if isinstance(seed, (Path, str)):
        seed_cfg = load_seed(seed)
    elif isinstance(seed, Mapping):
        seed_cfg = validate_seed(seed)
    else:
        seed_cfg = seed

    keys_dir = Path(cold_keys_dir)
    pub_dir = Path(cold_pub_dir)
    cold_pub = read_cold_device_public_record(pub_dir)

    secret_map: dict[str, bytes] = {}
    for acc in seed_cfg.royalty_acceptances:
        for acct_id in acc.accepting_accounts:
            if acct_id not in secret_map:
                key_doc = loads_strict(
                    (keys_dir / f"cold_{acct_id}.key").read_bytes(),
                    reject_noncanonical=True,
                )
                secret_map[acct_id] = bytes.fromhex(key_doc["secret_key"])

    signed_cold = sign_cold_acceptances_in_process(
        seed_cfg,
        cold_pub,
        secret_map,
        nonces=nonces,
    )
    entries = {
        acc_id: {
            "acceptance_id": sig.acceptance_id,
            "account_id": sig.account_id,
            "acceptance_digest": sig.acceptance_digest,
            "signature": dict(sig.signature),
        }
        for acc_id, sig in signed_cold.acceptances.items()
    }
    return write_cold_acceptances_record(pub_dir, entries)


def build_signed_test_genesis(
    *,
    seed: SeedConfig | Mapping[str, Any] | Path | str | None = None,
    peers: PeerDirectory | Mapping[str, Any] | Path | str | None = None,
    signing_profile: SigningProfile | str = SigningProfile.TEST_128F,
    demo_hooks: bool = False,
    include_redteam: bool = False,
) -> SignedTestGenesis:
    """Generate real liboqs keys in-process and build a strict cold-root-signed ``Genesis``.

    Defaults to ``deploy/seed/seed.v1.json``, ``deploy/seed/peers.v1.json``,
    and the fast labelled ``SigningProfile.TEST_128F`` validator profile while
    still producing real SLH-DSA-128s cold-root keys and acceptance signatures
    so ``build_genesis`` and ``load`` succeed under default strict mode.
    """
    if seed is None:
        seed_cfg = load_seed(DEFAULT_SEED_PATH)
    elif isinstance(seed, (Path, str)):
        seed_cfg = load_seed(seed)
    elif isinstance(seed, Mapping):
        seed_cfg = validate_seed(seed)
    else:
        seed_cfg = seed

    if peers is None:
        peers_cfg = load_peers(DEFAULT_PEERS_PATH)
    elif isinstance(peers, (Path, str)):
        peers_cfg = load_peers(peers)
    elif isinstance(peers, Mapping):
        peers_cfg = validate_peers(peers)
    else:
        peers_cfg = peers

    profile = SigningProfile.parse(signing_profile)

    # Generate 128s cold roots in parallel to keep test setup fast.
    keyed_ids = seed_cfg.keyed_account_ids()
    with ThreadPoolExecutor(max_workers=min(4, max(1, len(keyed_ids)))) as pool:
        cold_kps = dict(
            zip(
                keyed_ids,
                pool.map(lambda _aid: generate_sig_keypair(SUITE_SLH_DSA_128S), keyed_ids),
                strict=True,
            )
        )

    cold_owners = MappingProxyType(
        {aid: _public_key_record(SUITE_SLH_DSA_128S, kp.public_key) for aid, kp in sorted(cold_kps.items())}
    )
    unsigned_cold = ColdDevicePublicRecord(holder_id="cold-device", owners=cold_owners)
    signed_cold = sign_cold_acceptances_in_process(seed_cfg, unsigned_cold, cold_kps)

    signer_kps: dict[str, SignerKeyBundle] = {}
    signer_recs: dict[str, SignerPublicRecord] = {}
    for rt in seed_cfg.runtimes:
        d_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        a_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        k_kp = generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE)
        signer_kps[rt.signer_id] = SignerKeyBundle(
            holder_id=rt.signer_id,
            delegate=d_kp,
            adjudicator=a_kp,
            kem=k_kp,
        )
        signer_recs[rt.signer_id] = SignerPublicRecord(
            holder_id=rt.signer_id,
            delegate=_public_key_record(SUITE_SLH_DSA_128F, d_kp.public_key),
            adjudicator=_public_key_record(SUITE_SLH_DSA_128F, a_kp.public_key),
            kem=_public_key_record(SUITE_FRODOKEM_640_SHAKE, k_kp.public_key),
        )

    val_ids = seed_cfg.validators.ids
    with ThreadPoolExecutor(max_workers=min(3, max(1, len(val_ids)))) as pool:
        val_kps = dict(
            zip(
                val_ids,
                pool.map(lambda _vid: generate_sig_keypair(profile.suite_id), val_ids),
                strict=True,
            )
        )
    val_recs = {
        vid: ValidatorPublicRecord(
            validator_id=vid,
            key=_public_key_record(profile.suite_id, kp.public_key),
        )
        for vid, kp in sorted(val_kps.items())
    }

    actors: dict[str, ActorPublicRecord] = {}
    rt_kp: KeyPair | None = None
    if include_redteam and seed_cfg.extra_delegates:
        extra = seed_cfg.extra_delegates[0]
        rt_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        actors[extra.holder_id] = ActorPublicRecord(
            holder_id=extra.holder_id,
            keys=MappingProxyType(
                {extra.key_name: _public_key_record(SUITE_SLH_DSA_128F, rt_kp.public_key)}
            ),
        )

    bundle = PublicKeyBundle(
        signers=MappingProxyType(dict(sorted(signer_recs.items()))),
        cold_device=signed_cold,
        validators=MappingProxyType(val_recs),
        actors=MappingProxyType(actors),
    )
    genesis = build_genesis(
        seed_cfg,
        bundle,
        peers_cfg,
        demo_hooks=demo_hooks,
        signing_profile=profile,
    )
    return SignedTestGenesis(
        genesis=genesis,
        seed=seed_cfg,
        peers=peers_cfg,
        public_bundle=bundle,
        cold_keypairs=MappingProxyType(cold_kps),
        signer_keypairs=MappingProxyType(signer_kps),
        validator_keypairs=MappingProxyType(val_kps),
        redteam_keypair=rt_kp,
    )


__all__ = [
    "DEFAULT_PEERS_PATH",
    "DEFAULT_SEED_PATH",
    "SignedTestGenesis",
    "SignerKeyBundle",
    "build_signed_test_genesis",
    "sign_cold_acceptances_in_process",
    "write_signed_cold_acceptances_from_keys_dir",
]
