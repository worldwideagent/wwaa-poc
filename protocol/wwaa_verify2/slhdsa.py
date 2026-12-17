"""Clean-room FIPS 205 SLH-DSA signature verification (SHAKE-128s and SHAKE-128f).

Verify-only implementation using only the Python 3.12 standard library
(``hashlib.shake_256``, ``hmac``, ``struct``). No key generation and no signing
exist in this module.

Implemented from NIST FIPS 205 (August 13, 2024):
- Table 2: parameter sets SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-128f.
- §4.2 (Table 1): 32-byte big-endian ADRS layout.
- §4.4 (Algorithm 4): base_2b.
- §5 (Algorithms 5, 8): WOTS+ chain and wots_pkFromSig.
- §6 (Algorithm 11): xmss_pkFromSig.
- §7 (Algorithm 13): ht_verify.
- §8 (Algorithm 17): fors_pkFromSig.
- §9.3 (Algorithm 20): slh_verify_internal.
- §10.3 (Algorithm 24): slh_verify (pure external interface with context string
  M' = 0x00 || len(ctx) || ctx || M; no pre-hash HashSLH-DSA).
- §11.1: SHAKE256 instantiations of H_msg, F, H, and T_l.

Honesty note:
- SLH-DSA-SHAKE-128s and -128f are NIST category 1 choices from the PoC brief,
  below the WWAA v5.3 spec's candidate signature tiers (p. 442).
- This is a pure-Python independent verifier for the exit-drill cross-check,
  not a FIPS-validated module and not constant-time (verification handles only
  public inputs).
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

DEFAULT_CONTEXT: bytes = b"wwaa-poc/v1"
MAX_CONTEXT_LEN: int = 255

# FIPS 205 §4.2 Table 1: ADRS type constants (big-endian uint32 at bytes 16..19).
_ADRS_WOTS_HASH: int = 0
_ADRS_WOTS_PK: int = 1
_ADRS_TREE: int = 2
_ADRS_FORS_TREE: int = 3
_ADRS_FORS_ROOTS: int = 4

_ZERO_12: bytes = b"\x00" * 12


@dataclass(frozen=True)
class SLHDSAParams:
    """FIPS 205 Table 2 parameters for a SHAKE-based SLH-DSA parameter set."""

    name: str
    wire_id: str
    n: int
    h: int
    d: int
    h_prime: int
    a: int
    k: int
    lg_w: int
    m: int
    pk_bytes: int
    sig_bytes: int

    @property
    def w(self) -> int:
        return 1 << self.lg_w

    @property
    def len1(self) -> int:
        return (8 * self.n + self.lg_w - 1) // self.lg_w

    @property
    def len2(self) -> int:
        # FIPS 205 §5: floor(log2(len1 * (w - 1)) / lg_w) + 1
        max_csum = self.len1 * (self.w - 1)
        return ((max_csum.bit_length() - 1) // self.lg_w) + 1

    @property
    def wots_len(self) -> int:
        return self.len1 + self.len2


# FIPS 205 Table 2 (August 13, 2024): SHAKE-128s and SHAKE-128f rows.
SLH_DSA_SHAKE_128S = SLHDSAParams(
    name="SLH-DSA-SHAKE-128s",
    wire_id="slh-dsa-shake-128s",
    n=16,
    h=63,
    d=7,
    h_prime=9,
    a=12,
    k=14,
    lg_w=4,
    m=30,
    pk_bytes=32,
    sig_bytes=7856,
)

SLH_DSA_SHAKE_128F = SLHDSAParams(
    name="SLH-DSA-SHAKE-128f",
    wire_id="slh-dsa-shake-128f",
    n=16,
    h=66,
    d=22,
    h_prime=3,
    a=6,
    k=33,
    lg_w=4,
    m=34,
    pk_bytes=32,
    sig_bytes=17088,
)

PARAMETER_SETS: dict[str, SLHDSAParams] = {
    SLH_DSA_SHAKE_128S.name: SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128S.wire_id: SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128F.name: SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_128F.wire_id: SLH_DSA_SHAKE_128F,
}


def get_params(parameter_set: str | SLHDSAParams) -> SLHDSAParams:
    """Resolve a FIPS 205 name or wwaa-poc wire suite id to its parameter table."""
    if isinstance(parameter_set, SLHDSAParams):
        return parameter_set
    if not isinstance(parameter_set, str):
        raise TypeError(f"parameter_set must be str or SLHDSAParams, got {type(parameter_set).__name__}")
    params = PARAMETER_SETS.get(parameter_set)
    if params is None:
        raise ValueError(f"unsupported SLH-DSA parameter set: {parameter_set!r}")
    return params


def _base_2b(data: bytes, b: int, out_len: int) -> list[int]:
    """FIPS 205 Algorithm 4: base_2b(X, b, out_len)."""
    in_idx = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    out: list[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | data[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _set_layer_address(adrs: bytearray, layer: int) -> None:
    struct.pack_into(">I", adrs, 0, layer)


def _set_tree_address(adrs: bytearray, tree: int) -> None:
    # Tree address occupies bytes 4..15 (12 bytes big-endian); h - h' <= 63 fits in uint64.
    struct.pack_into(">IQ", adrs, 4, 0, tree)


def _set_type_and_clear(adrs: bytearray, adrs_type: int) -> None:
    struct.pack_into(">I", adrs, 16, adrs_type)
    adrs[20:32] = _ZERO_12


def _set_key_pair_address(adrs: bytearray, key_pair: int) -> None:
    struct.pack_into(">I", adrs, 20, key_pair)


def _get_key_pair_address(adrs: bytearray) -> int:
    return int(struct.unpack_from(">I", adrs, 20)[0])


def _set_chain_address(adrs: bytearray, chain: int) -> None:
    struct.pack_into(">I", adrs, 24, chain)


def _set_hash_address(adrs: bytearray, hash_addr: int) -> None:
    struct.pack_into(">I", adrs, 28, hash_addr)


def _set_tree_height(adrs: bytearray, height: int) -> None:
    struct.pack_into(">I", adrs, 24, height)


def _set_tree_index(adrs: bytearray, index: int) -> None:
    struct.pack_into(">I", adrs, 28, index)


def _get_tree_index(adrs: bytearray) -> int:
    return int(struct.unpack_from(">I", adrs, 28)[0])


def _tweak_hash(pk_seed: bytes, adrs: bytearray, data: bytes, n: int) -> bytes:
    """FIPS 205 §11.1 SHAKE instantiation of F, H, and T_l: SHAKE256(PK.seed || ADRS || M, 8n)."""
    h = hashlib.shake_256()
    h.update(pk_seed)
    h.update(adrs)
    h.update(data)
    return h.digest(n)


def _h_msg(r_bytes: bytes, pk_seed: bytes, pk_root: bytes, message: bytes, m: int) -> bytes:
    """FIPS 205 §11.1: H_msg(R, PK.seed, PK.root, M) = SHAKE256(R || PK.seed || PK.root || M, 8m)."""
    h = hashlib.shake_256()
    h.update(r_bytes)
    h.update(pk_seed)
    h.update(pk_root)
    h.update(message)
    return h.digest(m)


def _wots_chain(
    x: bytes,
    start: int,
    steps: int,
    pk_seed: bytes,
    adrs: bytearray,
    n: int,
) -> bytes:
    """FIPS 205 Algorithm 5: WOTS+ chaining function."""
    tmp = x
    for j in range(start, start + steps):
        _set_hash_address(adrs, j)
        tmp = _tweak_hash(pk_seed, adrs, tmp, n)
    return tmp


def _wots_pk_from_sig(
    sig: bytes,
    msg_digest: bytes,
    pk_seed: bytes,
    adrs: bytearray,
    params: SLHDSAParams,
) -> bytes:
    """FIPS 205 Algorithm 8: compute candidate WOTS+ public key from signature."""
    n = params.n
    w = params.w
    lg_w = params.lg_w
    len1 = params.len1
    len2 = params.len2

    msg = _base_2b(msg_digest, lg_w, len1)
    csum = 0
    for digit in msg:
        csum += (w - 1) - digit
    shift = (8 - ((len2 * lg_w) % 8)) % 8
    csum <<= shift
    len2_bytes = (len2 * lg_w + 7) // 8
    msg.extend(_base_2b(csum.to_bytes(len2_bytes, "big"), lg_w, len2))

    work_adrs = bytearray(adrs)
    tmp = bytearray()
    for i, digit in enumerate(msg):
        _set_chain_address(work_adrs, i)
        sig_i = sig[i * n : (i + 1) * n]
        tmp.extend(_wots_chain(sig_i, digit, (w - 1) - digit, pk_seed, work_adrs, n))

    wotspk_adrs = bytearray(adrs)
    _set_type_and_clear(wotspk_adrs, _ADRS_WOTS_PK)
    _set_key_pair_address(wotspk_adrs, _get_key_pair_address(adrs))
    return _tweak_hash(pk_seed, wotspk_adrs, bytes(tmp), n)


def _xmss_pk_from_sig(
    idx: int,
    sig_xmss: bytes,
    msg: bytes,
    pk_seed: bytes,
    adrs: bytearray,
    params: SLHDSAParams,
) -> bytes:
    """FIPS 205 Algorithm 11: compute candidate XMSS root from signature."""
    n = params.n
    wots_sig_len = params.wots_len * n

    work_adrs = bytearray(adrs)
    _set_type_and_clear(work_adrs, _ADRS_WOTS_HASH)
    _set_key_pair_address(work_adrs, idx)

    sig_wots = sig_xmss[:wots_sig_len]
    auth = sig_xmss[wots_sig_len:]
    node = _wots_pk_from_sig(sig_wots, msg, pk_seed, work_adrs, params)

    _set_type_and_clear(work_adrs, _ADRS_TREE)
    _set_tree_index(work_adrs, idx)

    for k in range(params.h_prime):
        _set_tree_height(work_adrs, k + 1)
        auth_k = auth[k * n : (k + 1) * n]
        tree_idx = _get_tree_index(work_adrs)
        if ((idx >> k) & 1) == 0:
            _set_tree_index(work_adrs, tree_idx >> 1)
            node = _tweak_hash(pk_seed, work_adrs, node + auth_k, n)
        else:
            _set_tree_index(work_adrs, (tree_idx - 1) >> 1)
            node = _tweak_hash(pk_seed, work_adrs, auth_k + node, n)

    return node


def _ht_verify(
    msg: bytes,
    sig_ht: bytes,
    pk_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    pk_root: bytes,
    params: SLHDSAParams,
) -> bool:
    """FIPS 205 Algorithm 13: hypertree signature verification."""
    adrs = bytearray(32)
    _set_tree_address(adrs, idx_tree)

    xmss_sig_len = (params.h_prime + params.wots_len) * params.n
    node = _xmss_pk_from_sig(idx_leaf, sig_ht[:xmss_sig_len], msg, pk_seed, adrs, params)

    leaf_mask = (1 << params.h_prime) - 1
    for j in range(1, params.d):
        idx_leaf = idx_tree & leaf_mask
        idx_tree >>= params.h_prime
        _set_layer_address(adrs, j)
        _set_tree_address(adrs, idx_tree)
        offset = j * xmss_sig_len
        sig_tmp = sig_ht[offset : offset + xmss_sig_len]
        node = _xmss_pk_from_sig(idx_leaf, sig_tmp, node, pk_seed, adrs, params)

    return hmac.compare_digest(node, pk_root)


def _fors_pk_from_sig(
    sig_fors: bytes,
    md: bytes,
    pk_seed: bytes,
    adrs: bytearray,
    params: SLHDSAParams,
) -> bytes:
    """FIPS 205 Algorithm 17: compute candidate FORS public key from signature."""
    n = params.n
    a = params.a
    k = params.k

    indices = _base_2b(md, a, k)
    work_adrs = bytearray(adrs)
    roots = bytearray()
    tree_stride = (1 + a) * n

    for i in range(k):
        base_off = i * tree_stride
        sk = sig_fors[base_off : base_off + n]
        auth = sig_fors[base_off + n : base_off + tree_stride]

        _set_tree_height(work_adrs, 0)
        _set_tree_index(work_adrs, (i << a) + indices[i])
        node = _tweak_hash(pk_seed, work_adrs, sk, n)

        for j in range(a):
            _set_tree_height(work_adrs, j + 1)
            auth_j = auth[j * n : (j + 1) * n]
            tree_idx = _get_tree_index(work_adrs)
            if ((indices[i] >> j) & 1) == 0:
                _set_tree_index(work_adrs, tree_idx >> 1)
                node = _tweak_hash(pk_seed, work_adrs, node + auth_j, n)
            else:
                _set_tree_index(work_adrs, (tree_idx - 1) >> 1)
                node = _tweak_hash(pk_seed, work_adrs, auth_j + node, n)

        roots.extend(node)

    forspk_adrs = bytearray(adrs)
    _set_type_and_clear(forspk_adrs, _ADRS_FORS_ROOTS)
    _set_key_pair_address(forspk_adrs, _get_key_pair_address(adrs))
    return _tweak_hash(pk_seed, forspk_adrs, bytes(roots), n)


def verify_internal(
    parameter_set: str | SLHDSAParams,
    pk: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """FIPS 205 Algorithm 20: slh_verify_internal(M, SIG, PK).

    Performs exact length checks on ``pk`` and ``signature`` before any parsing.
    Most callers should use ``verify(...)`` (the pure external interface with
    domain separation and context string).
    """
    params = get_params(parameter_set)
    if not isinstance(pk, bytes) or not isinstance(message, bytes) or not isinstance(signature, bytes):
        raise TypeError("pk, message, and signature must be bytes")

    # Exact length checks before any slicing or parsing (FIPS 205 §9.3 & Review-U U-03).
    if len(pk) != params.pk_bytes or len(signature) != params.sig_bytes:
        return False

    n = params.n
    pk_seed = pk[:n]
    pk_root = pk[n : 2 * n]

    r_bytes = signature[:n]
    fors_end = n + params.k * (1 + params.a) * n
    sig_fors = signature[n:fors_end]
    sig_ht = signature[fors_end:]

    digest = _h_msg(r_bytes, pk_seed, pk_root, message, params.m)

    md_len = (params.k * params.a + 7) // 8
    tree_bits = params.h - params.h_prime
    tree_len = (tree_bits + 7) // 8
    leaf_len = (params.h_prime + 7) // 8

    md = digest[:md_len]
    tmp_idx_tree = digest[md_len : md_len + tree_len]
    tmp_idx_leaf = digest[md_len + tree_len : md_len + tree_len + leaf_len]

    idx_tree = int.from_bytes(tmp_idx_tree, "big") & ((1 << tree_bits) - 1)
    idx_leaf = int.from_bytes(tmp_idx_leaf, "big") & ((1 << params.h_prime) - 1)

    adrs = bytearray(32)
    _set_tree_address(adrs, idx_tree)
    _set_type_and_clear(adrs, _ADRS_FORS_TREE)
    _set_key_pair_address(adrs, idx_leaf)

    pk_fors = _fors_pk_from_sig(sig_fors, md, pk_seed, adrs, params)
    return _ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root, params)


def verify(
    parameter_set: str | SLHDSAParams,
    pk: bytes,
    message: bytes,
    signature: bytes,
    ctx: bytes = b"",
) -> bool:
    """FIPS 205 Algorithm 24: pure external SLH-DSA signature verification.

    Frames the message as ``M' = 0x00 || u8(len(ctx)) || ctx || message`` and
    enforces exact public-key (32 B), signature (7,856 or 17,088 B), and
    context (<= 255 B) length checks before any parsing.
    """
    params = get_params(parameter_set)
    if (
        not isinstance(pk, bytes)
        or not isinstance(message, bytes)
        or not isinstance(signature, bytes)
        or not isinstance(ctx, bytes)
    ):
        raise TypeError("pk, message, signature, and ctx must be bytes")

    if len(ctx) > MAX_CONTEXT_LEN:
        return False
    if len(pk) != params.pk_bytes or len(signature) != params.sig_bytes:
        return False

    framed = b"\x00" + bytes([len(ctx)]) + ctx + message
    return verify_internal(params, pk, framed, signature)
