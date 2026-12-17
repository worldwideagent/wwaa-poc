## 0. What the spec says about PQ crypto (Ch. 36, pp. 439–452)
- [spec p.439] `WWAA-CRYPTO-PQ/0.1` is a "proposed negotiated profile". CRY-001..003: name protected objects and suites, fail closed on unsupported suites.
- [spec p.442] Candidate signature tiers:
  - Tier 1: `SLH-DSA-SHAKE-256s` (cold origin/recovery; pk 64, sig 29,792).
  - Tier 2: `SLH-DSA-SHAKE-256s AND ML-DSA-87` (borders, stake actions; sigs 34,419).
  - Tier 3: `ML-DSA-65` (session/operational; pk 1,952, sig 3,309).
- [spec p.442] CRY-008 bans stateful XMSS/LMS in cloneable agents. CRY-009: pin parameter set, context and pure/prehash mode. CRY-011: bound key/signature bytes.
- [spec p.441] Hashes: candidate default "SHAKE256 with 512 output bits". CRY-004: digest binds algorithm, output length, encoding, purpose; Merkle leaves/nodes domain-separated. "Bare SHAKE(key || message) is not the proposed channel protocol"; use KMAC or a qualified MAC.
- [spec p.444] KEM: "an explicitly qualified PQ KEM, such as an admitted ML-KEM parameter set". CRY-015: authenticated key establishment + KDF + confirmation + record protection. CRY-018: a pure-Keccak channel is unqualified; "an existing reviewed AEAD may be selected explicitly".
- [spec p.448, p.646] ChaCha20-Poly1305 appears only as the DEM in the EIP-8184 precedent.
- [spec p.443] Conjunctive check signs one canonical `M` including `suite_id, policy_epoch, purpose, audience, operation_id, nonce, keyset_commitment, payload_digest`.
- [spec p.451] CRY-039 requires known-answer and negative vectors plus pinned library versions.
- [spec p.93] Use a conforming RFC 8785 serializer; `json.dumps(sort_keys=True)` is not JCS.
- [spec p.71] Not a claim of NIST module validation.
- [site https://thehigherintelligenceagency.com/field-guide/what-v5-3-adds/index.html.md] restates the profile as proposed, not deployed.

Brief terms in the spec:

| Term | Status |
|---|---|
| KNC | present [p.25 ff.] |
| OmniRoot | present as "Colored OmniRoot" [p.242] |
| DraftIntent | present [p.366, 382] |
| active-state bundle | present [p.62, 370, 593] |
| adjudicator | present [p.85, 87] |
| Border bond | present [p.591] |
| policy epoch | present [p.440, 443, 447] |
| `D-183` / Decision #183, `VOUCH-HOLD`, `ActivePolicyEpoch`, FrodoKEM, `128s`/`128f`, "isolated signer" | zero hits [brief only] |

## 1. liboqs (https://api.github.com/repos/open-quantum-safe/liboqs/releases)
- Latest is **0.17.0**, released 2026-12-09, tag commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`.
- SLH-DSA identifiers (`src/sig/sig.h` at 0.17.0):
  - Pure: `"SLH_DSA_PURE_SHAKE_128S"`, `"SLH_DSA_PURE_SHAKE_128F"`.
  - Prehash: `"SLH_DSA_<HASH>_PREHASH_SHAKE_128S|F"`, e.g. `"SLH_DSA_SHAKE_256_PREHASH_SHAKE_128S"`, `"SLH_DSA_SHA2_256_PREHASH_SHAKE_128F"`. There are 12 prehash hashes.
- `SPHINCS+-SHAKE-128s-simple` names are gone: "SPHINCS+ was removed in 0.16.0" (0.16.0 release notes).
- Implementation is `pq-code-package/slhdsa-c` @ `47451432bb04faf8217ffe8a961a75b542bf88e8` (docs/algorithms/sig/slh_dsa.md):
  - "CPU extension(s) used: None": portable C with its own `sha3_f1600.c`, no AVX2.
  - "No branching-on-secrets claimed? False"; "Large stack usage? True"; OQS support Tier 3; slhdsa-c README says work in progress, not for production.
  - 0.17.0 fixed an out-of-bounds read in SLH-DSA verify on a short signature (#2587).
- Default build: `OQS_ENABLE_SIG_SLH_DSA` is ON with all variants ON (`.CMake/alg_support.cmake`).
- Signing is hedged: the wrapper draws `addrnd[16]` via `OQS_randombytes`; `sig_with_ctx_support = true`; `alg_version "FIPS205"`.
- KEM identifier is `"FrodoKEM-640-SHAKE"`, ON by default, with an AVX2 path via runtime dispatch (Tier 2).
- **Semantic change in 0.16.0**: the old algorithm was renamed `eFrodoKEM-640-SHAKE` (ephemeral), and `FrodoKEM-640-SHAKE` is now the salted variant (ISO proposal 2023-03-14, `microsoft/PQCrypto-LWEKE@a2f9dec`).
- Deprecations in 0.17.0: Classic McEliece off by default and removed in 0.18; OpenSSL ≥ 3.0 required when `OQS_USE_OPENSSL=ON`. Nothing affects SLH-DSA or Frodo.

## 2. liboqs-python (https://pypi.org/pypi/liboqs-python/json)
- Latest is **0.17.0** (2026-12-12), commit `6cdf588413223ad08a6fd4a0095478863870d55b`, Python ≥ 3.10.
- The wheel is pure Python (`liboqs_python-0.17.0-py3-none-any.whl`, sha256 `1a640bdc77ebd8a8bf164b01e4412a19c1a1edaf8011213a5278444031c131fe`); it does not bundle liboqs.
- Binding is ctypes. `_load_liboqs()` tries `ctypes.util.find_library("oqs")`, then `$OQS_INSTALL_PATH/lib/liboqs.so` (and `lib64`), defaulting to `~/_oqs`.
- **Offline hazard**: if the library is not found at `import oqs`, it waits 5 s, then runs `git clone --depth 1 --branch=0.17.0 https://github.com/open-quantum-safe/liboqs` plus cmake build and install. On failure it raises `SystemExit`.
- Compatibility: same major.minor as liboqs (0.17.x with 0.17.x), otherwise only a warning. Security fixes: 0.16.0.1 (command injection in the auto-installer) and 0.16.0.2 (wrong-length keys now raise `ValueError`).
- Signature API (`oqs/oqs.py`):
  - `oqs.Signature(alg_name, secret_key=None)`
  - `.generate_keypair() -> pk`, `.export_secret_key()`
  - `.sign(msg)`, `.verify(msg, sig, pk) -> bool`
  - `.sign_with_ctx_str(msg, ctx)`, `.verify_with_ctx_str(msg, sig, ctx, pk)`
  - `.details`, `.free()`, context manager
- KEM API: `oqs.KeyEncapsulation(alg, secret_key=None)`, `.generate_keypair()`, `.encap_secret(pk) -> (ct, ss)`, `.decap_secret(ct) -> ss`. `generate_keypair_seed` and `encap_secret_seed` are ML-KEM only.
- Helpers: `oqs.get_enabled_sig_mechanisms()`, `get_enabled_kem_mechanisms()`, `oqs.oqs_version()`, `oqs.sig_supports_context(alg)`.
- Signer from an existing key: `oqs.Signature("SLH_DSA_PURE_SHAKE_128F", secret_key=sk64)`. The object does not hold the public key; per FIPS 205 layout it is `sk[32:64]`.
- Thread safety: only `StatefulSignature` got a lock in 0.17.0. `Signature` and `KeyEncapsulation` have none, and ctypes releases the GIL. [my proposal] Use one object per thread and a single-threaded signer loop.

## 3. Docker recipe [my proposal; flags from CONFIGURE.md at 0.17.0; not built]
```dockerfile
FROM python:3.12-slim-bookworm AS oqs-build        # pin @sha256:<digest>
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs /src \
 && test "$(git -C /src rev-parse HEAD)" = 53cad902c0e2b9104de2497c0cf2c86d1f6a2b83
RUN cmake -GNinja -S /src -B /src/build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/opt/oqs -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_DIST_BUILD=ON -DOQS_USE_OPENSSL=OFF \
    -DOQS_MINIMAL_BUILD="SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_shake_128f;KEM_frodokem_640_shake" \
 && ninja -C /src/build install
FROM python:3.12-slim-bookworm
COPY --from=oqs-build /opt/oqs /opt/oqs
ENV OQS_INSTALL_PATH=/opt/oqs
RUN echo /opt/oqs/lib > /etc/ld.so.conf.d/oqs.conf && ldconfig
RUN pip install --no-cache-dir --require-hashes -r requirements.lock  # liboqs-python==0.17.0, cryptography==51.0.1
RUN python -c "import oqs;assert oqs.oqs_version()=='0.17.0';assert {'SLH_DSA_PURE_SHAKE_128S','SLH_DSA_PURE_SHAKE_128F'}<=set(oqs.get_enabled_sig_mechanisms());assert 'FrodoKEM-640-SHAKE' in oqs.get_enabled_kem_mechanisms()"
```
- The minimal-build token form is confirmed: `OQS_ALGS_ENABLED=STD` passes `SIG_slh_dsa_pure_shake_128s` through the same `filter_algs`.
- `OQS_USE_OPENSSL=OFF` drops libssl-dev; these algorithms need only liboqs's internal SHA-3 and system RNG. Bookworm's OpenSSL 3.0 would also satisfy ON.
- Keep `OQS_DIST_BUILD=ON` (the default, runtime CPU dispatch) so the image is not tied to the build CPU.
- `SOVERSION 10` gives `liboqs.so.10`; the `COPY --from` keeps the symlinks.
- Prefer `OQS_INSTALL_PATH` over `LD_LIBRARY_PATH`. In a slim image without gcc/ld, `find_library` only sees the ldconfig cache [my reading of CPython `ctypes.util`].
- Keep git and cmake out of the runtime image so the auto-installer cannot run. The build-time smoke test makes a missing library fail at build, not at demo time.
- Build time [estimate, unmeasured]: apt 40–90 s plus minimal liboqs 20–60 s on 4 cores. A full default build would be roughly 5–15 min.
- Use the manylinux `cryptography` wheel (`cp311-abi3-manylinux_2_28_x86_64`, sha256 `da039a0be9bf0d9f45d9993dc73335791f254049fb0acedf83b8af86d6dd99d4`).

## 4. Sizes in bytes (liboqs docs at 0.17.0)

| Algorithm | pk | sk | sig / ct | ss |
|---|---|---|---|---|
| SLH-DSA-SHAKE-128s | 32 | 64 | 7,856 | n/a |
| SLH-DSA-SHAKE-128f | 32 | 64 | 17,088 | n/a |
| FrodoKEM-640-SHAKE (salted, ≥ 0.16) | 9,616 | 19,888 | **9,752** | 16 |
| eFrodoKEM-640-SHAKE (= "FrodoKEM" ≤ 0.15) | 9,616 | 19,888 | 9,720 | 16 |

The 16-byte shared secret must be expanded by a KDF to a 32-byte AEAD key.

## 5. Performance
No published slhdsa-c or liboqs 0.17 SLH-DSA timings were found; OQS continuous benchmarking has no `SLH_DSA_*` suite. The proxies are:
- SPHINCS+ r3.1 spec Table 4, reference C on Haswell 3.1 GHz (https://sphincs.org/data/sphincs+-r3.1-specification.pdf), in cycles:
  - 128s-simple: keygen 616,484,336; sign 4,682,570,992; verify 4,764,084.
  - 128f-simple: keygen 9,649,130; sign 239,793,806; verify 12,909,924.
- Same spec, Table 7 (AVX2): 128s 143,900,796 / 1,102,470,520 / 1,189,102; 128f 2,249,444 / 56,933,788 / 3,346,068.
- OQS CI, last SPHINCS+ run 2026-01-27, PQClean AVX2 on Azure (https://open-quantum-safe.github.io/liboqs/dev/bench/data.js): 128s 124,622,440 / 942,749,376 / 1,230,219; 128f 1,928,884 / 45,166,862 / 3,196,705. FrodoKEM-640-SHAKE on 2026-12-11: 1,154,887 / 1,317,817 / 1,281,404 cycles, about 0.5 ms each.

Converted to the i5-8259U at 2.3–3.8 GHz [my estimate]; liboqs 0.17 is scalar, so it should sit between the AVX2 and reference rows:

| Op | 128s | 128f |
|---|---|---|
| keygen | 0.04–0.27 s | 1–4 ms |
| sign | **0.3–2.0 s** (plan for ~1 s) | 15–105 ms |
| verify | 0.4–2 ms | 1–6 ms |

128s signing is about 2.2 M SHAKE calls; 128f is about 106 k.

**Implication**: 60 s of one core is about 30–120 128s signatures. [my proposal] Budget ≤ 10–12 of them, for cold roots and one checkpoint per act, with validators signing in parallel containers. Use 128f for anything per-message or per-block, and measure in the image.

Pure-Python fallback: the PyPI name is **`slh-dsa`** (import `slhdsa`); `https://pypi.org/pypi/slhdsa/json` is 404.
- v0.2.5 (2026-08-17), repo `colinxu2020/slhdsa`, last push 2026-08-18, single maintainer, **LGPL-3.0-or-later**.
- mypyc-compiled cp310–cp314 manylinux wheels plus `py3-none-any`.
- API: `KeyPair.gen(shake_128s)`, `kp.sign_pure(msg, randomize=False, ctx=b'')`, `PublicKey.from_digest(pk, shake_128s).verify_pure(msg, sig, ctx)`, `SecretKey.from_digest(sk, par)`.
- No published speed. [estimate] 128s sign 5–40 s, 128f sign 0.3–1.5 s, verify tens of ms. It is usable as an independent verifier, not as the 128s signer.

Other options: `cryptography` ≥ 48 wheels ship ML-KEM and ML-DSA (the spec's tier-3 and KEM candidates) with no C build, but no SLH-DSA or Frodo. `pqcrypto` 1.0.0 has SLH-DSA wheels but no Frodo.

## 6. KATs
- FIPS 205: `https://raw.githubusercontent.com/usnistgov/ACVP-Server/refs/tags/v1.1.0.42/gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json`. This is the tag liboqs's `tests/test_acvp_vectors.py` uses; latest is v1.1.0.44.
- sigVer is 30.7 MB, so vendor a subset. For `SLH-DSA-SHAKE-128s` and `-128f`:
  - sigVer `external`/`pure`: 14 cases each, with fields `pk, message, context, signature, testPassed, reason`.
  - keyGen: 10 each (`skSeed, skPrf, pkSeed, sk, pk`).
  - sigGen `external`/`pure`: 7 deterministic + 7 hedged each (`additionalRandomness`).
- liboqs-python has no seeded SLH-DSA keygen or deterministic sign.
- Honest KAT [my proposal]: assert `verify_with_ctx_str(message, signature, context, pk) == testPassed` on the 28 sigVer cases. This uses only the public API and includes negative vectors.
- Optional, test-only: ctypes `oqs.native().OQS_randombytes_custom_algorithm(cb)`. `slh_keygen` draws `3n` bytes in one call (feed `skSeed‖skPrf‖pkSeed`); sign draws 16 bytes (feed `additionalRandomness`, or `PK.seed` for deterministic groups). This is source-verified, not run, and the hook is process-global, so never use it in the signer.
- FrodoKEM: `microsoft/PQCrypto-LWEKE` `FrodoKEM/KAT/PQCkemKAT_19888_shake.rsp` (salted); liboqs keeps only output hashes in `tests/KATs/kem/kats.json`. Full replay needs the NIST AES-CTR-DRBG. The honest version is `KeyEncapsulation("FrodoKEM-640-SHAKE", secret_key=sk).decap_secret(ct) == ss` on `.rsp` triples.

## 7. KEM-DEM for the door code
Use **ChaCha20-Poly1305** (`cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305`, 51.0.1). It is the reviewed AEAD that CRY-018 allows [spec p.444]. A SHAKE256 encrypt-then-MAC would be a home-made construction the spec calls unqualified [spec p.441].

[my proposal]
- KDF: `okm = SHAKE256(len-prefixed("WWAA-POC/KEMDEM/v1", suite_id, ss, SHAKE256(ct), recipient_pk_digest, term_cid, booking_id, policy_epoch)).digest(44)`, split into key (32) and nonce (12).
- One encapsulation per plaintext; re-encapsulate on retry so key and nonce are never reused.
- AAD is the JCS header (suite, key ids, `term_cid`, booking, epoch, ct digest).
- The host signs the whole envelope with its 128f key via `sign_with_ctx_str`, since a KEM alone does not authenticate the sender (CRY-015/017).
- The guest uses a per-booking FrodoKEM key; state the lack of forward secrecy in the limitations file.

Nothing I read on the web or in the PDF tried to instruct me.

## CONFLICTS (brief versus spec or upstream)
1. Brief uses SLH-DSA-SHAKE-128s/128f; the spec's tiers are SLH-DSA-SHAKE-256s, 256s AND ML-DSA-87, and ML-DSA-65 [p.442]. Borders and validators would be tier 2 (conjunctive).
2. Brief uses FrodoKEM-640-SHAKE; the spec names only ML-KEM as an example [p.444].
3. The spec's hash default is SHAKE256 with 512-bit output and algorithm/length/purpose binding [p.441]; the brief leaves length unspecified.
4. liboqs identifiers are `SLH_DSA_PURE_SHAKE_128S|F`, not the FIPS or SPHINCS+ names. Keep FIPS names on the wire and map internally.
5. `FrodoKEM-640-SHAKE` changed meaning at liboqs 0.16.0 (ciphertext 9,720 → 9,752).
6. The PyPI package `slhdsa` does not exist; it is `slh-dsa`, LGPL (do not vendor into Apache-2.0 code).
7. liboqs SLH-DSA has no AVX2, so 128s signing at about 1 s constrains the 60 s target.
8. `import oqs` self-installs from GitHub when the library is missing, which contradicts "offline" unless the image is built as above.
9. liboqs and slhdsa-c both say "not for production", and constant-time is not claimed. This belongs in LIMITATIONS.
10. `D-183`, `VOUCH-HOLD/1.1` and `ActivePolicyEpoch` are not in the spec; the spec says "policy epoch".

## UNVERIFIED
- Nothing was built or run: the `OQS_MINIMAL_BUILD` result, the import against a minimal build (stateful symbols look unconditional in `sig_stfl.c`), build times, and the `find_library` behaviour.
- Actual slhdsa-c timings on this CPU, and `slh-dsa` speeds.
- The base-image digest, and whether the cached `python:3.12-slim` is bookworm or trixie.
- The custom-RNG ACVP replay and the FrodoKEM `.rsp` decapsulation check.
- Thread-safety of `oqs.Signature` (no upstream statement).
