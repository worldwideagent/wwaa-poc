# Known-Answer Test (KAT) Vectors

> **Honesty notice:** These files are **known-answer tests (KATs)** used to
> cross-check `wwaa_verify2` (standard-library Python) against the primary
> `liboqs`-backed runtime and to catch implementation regressions. Passing
> these vectors is **not** NIST FIPS 140-3, FIPS 205, or ACVP validation, and
> `wwaa-poc` has no affiliation with or endorsement from NIST.

## Files

- `fips205_sigver.v1.json` (`wwaa-poc.fips205-sigver/1`):
  A 20-case subset (10 `SLH-DSA-SHAKE-128s`, 10 `SLH-DSA-SHAKE-128f`, ~0.6 MB)
  extracted from NIST `usnistgov/ACVP-Server` tag `v1.1.0.42`,
  `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json`
  (US Government work, public domain). Contains only external-interface, pure
  (non-prehash) groups, with both passing and failing cases covering every
  ACVP failure category (modified `R`, `SIG_FORS`, `SIG_HT`, message, and
  oversized/undersized signatures).
- `jcs.v1.json` (`wwaa-poc.jcs-vectors/1`):
  Canonicalization and strict-parse vectors for the integer-only RFC 8785
  profile. Each case records its `origin`: `rfc8785` for exact examples of the RFC,
  `verify2` for our own cases, including those adapted from an RFC example (their
  ids contain `adapted-rfc8785`). The profile has no floats, so the RFC's number
  formatting samples (Appendix B) are not covered, apart from zero.
- `digest.v1.json` (`wwaa-poc.digest-vectors/1`):
  Published FIPS 202 SHAKE256 test vectors (`origin: "fips202"`), domain-separated
  `H(tag, x) = SHAKE256(u8(len(tag)) || tag || x)` vectors (`origin: "verify2"`),
  and negative `s512:` parser cases.
- `merkle.v1.json` (`wwaa-poc.merkle-vectors/1`):
  Count-bound SHAKE256-512 Merkle roots and inclusion proofs for `n = 0..5, 7, 8`
  plus the 3-vs-4 non-duplication check (`origin: "verify2"`).
- `SOURCES.json`:
  Provenance, SHA-256 checksums, and licence notes for all raw and vendored files.

## Verification

Run locally (Python 3.9+ standard library only):

```bash
make vectors-check
```

That check is offline: it compares the vendored files with the hashes in
`SOURCES.json` and checks their format. To compare the vendored FIPS 205 cases
with the upstream file itself, download it from the `url` recorded in
`SOURCES.json` into an empty directory outside the repository (it is about
31 MB and is data only; nothing in it is executed) and pass its path:

```bash
python3 tools/vectors.py check --raw-acvp /path/to/internalProjection.json
```

The upstream file marks itself as a sample (`"isSample": true`); it is the
example output of NIST's ACVP server, not a validation record.
