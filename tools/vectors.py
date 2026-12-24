#!/usr/bin/env python3
"""Host-side vector verification and ACVP subset extraction tool (Python 3.9+ stdlib).

Usage:
    python3 tools/vectors.py check [--vectors-dir protocol/schemas/vectors] [--raw-acvp PATH]
    python3 tools/vectors.py extract --raw-acvp PATH [--vectors-dir protocol/schemas/vectors]

The ``check`` subcommand verifies every vendored vector file under
``protocol/schemas/vectors/`` against ``SOURCES.json`` (SHA-256 digests and
provenance metadata) and validates the frozen schemas and format invariants
offline using only the Python 3.9 standard library.
"""

import argparse
import hashlib
import json
import os
import re
import sys

ACVP_REPOSITORY = "usnistgov/ACVP-Server"
ACVP_TAG = "v1.1.0.42"
ACVP_PATH = "gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json"
ACVP_SHA256 = "a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792"
ACVP_BYTES = 30731848
# The download location is derived, so the recorded URL can never name another repository, tag or file.
ACVP_URL = "https://raw.githubusercontent.com/%s/%s/%s" % (ACVP_REPOSITORY, ACVP_TAG, ACVP_PATH)

FIPS205_FORMAT = "wwaa-poc.fips205-sigver/1"
JCS_FORMAT = "wwaa-poc.jcs-vectors/1"
DIGEST_FORMAT = "wwaa-poc.digest-vectors/1"
MERKLE_FORMAT = "wwaa-poc.merkle-vectors/1"

ALLOWED_PARAMETER_SETS = ("SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f")
ALLOWED_ORIGINS = frozenset(["rfc8785", "fips202", "verify2"])
LOWER_HEX_RE = re.compile(r"^[0-9a-f]*$")
CASE_ID_RE = re.compile(r"^tg[0-9]+-tc[0-9]+$")
S512_RE = re.compile(r"^s512:[0-9a-f]{128}$")

EXPECTED_SIG_BYTES = {
    "SLH-DSA-SHAKE-128s": 7856,
    "SLH-DSA-SHAKE-128f": 17088,
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_even_lower_hex(value):
    return isinstance(value, str) and (len(value) % 2 == 0) and bool(LOWER_HEX_RE.match(value))


def load_json_file(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


def pick_acvp_subset(raw_doc, per_set=10):
    """Deterministically select ``per_set`` external pure cases per SHAKE-128 set."""
    groups = {}
    for tg in raw_doc.get("testGroups", []):
        ps = tg.get("parameterSet")
        if (
            ps in ALLOWED_PARAMETER_SETS
            and tg.get("signatureInterface") == "external"
            and tg.get("preHash") == "pure"
        ):
            groups[ps] = tg

    missing = [ps for ps in ALLOWED_PARAMETER_SETS if ps not in groups]
    if missing:
        raise ValueError("raw ACVP file missing required external/pure groups: %r" % (missing,))

    cases = []
    for ps in ALLOWED_PARAMETER_SETS:
        tg = groups[ps]
        tg_id = tg["tgId"]
        tests = tg["tests"]
        passing = [t for t in tests if t["testPassed"]]
        failing = [t for t in tests if not t["testPassed"]]

        by_reason = {}
        for t in sorted(failing, key=lambda x: (len(x["message"]), x["tcId"])):
            by_reason.setdefault(t.get("reason", ""), []).append(t)

        chosen = list(passing)
        used = {t["tcId"] for t in chosen}

        # Include at least one failing test for every distinct failure reason.
        for reason in sorted(by_reason):
            candidate = by_reason[reason][0]
            if candidate["tcId"] not in used and len(chosen) < per_set:
                chosen.append(candidate)
                used.add(candidate["tcId"])

        # Top up with shortest-message failing tests to reach per_set.
        for candidate in sorted(failing, key=lambda x: (len(x["message"]), x["tcId"])):
            if candidate["tcId"] not in used and len(chosen) < per_set:
                chosen.append(candidate)
                used.add(candidate["tcId"])

        chosen.sort(key=lambda x: x["tcId"])
        for t in chosen:
            cases.append({
                "id": "tg%d-tc%d" % (tg_id, t["tcId"]),
                "parameter_set": ps,
                "pk": t["pk"].lower(),
                "message": t["message"].lower(),
                "context": t.get("context", "").lower(),
                "signature": t["signature"].lower(),
                "expected": bool(t["testPassed"]),
                "reason": str(t.get("reason", "")),
            })

    return {
        "format": FIPS205_FORMAT,
        "source": {
            "repository": ACVP_REPOSITORY,
            "tag": ACVP_TAG,
            "path": ACVP_PATH,
            "sha256": ACVP_SHA256,
        },
        "cases": cases,
    }


def cmd_extract(args):
    raw_path = args.raw_acvp
    if not os.path.isfile(raw_path):
        sys.stderr.write("raw ACVP file not found: %s\n" % raw_path)
        return 2
    actual_sha = sha256_file(raw_path)
    if actual_sha != ACVP_SHA256:
        sys.stderr.write(
            "raw ACVP sha256 mismatch: expected %s, got %s\n" % (ACVP_SHA256, actual_sha)
        )
        return 1

    raw_doc = load_json_file(raw_path)
    subset = pick_acvp_subset(raw_doc, per_set=args.per_set)
    out_dir = args.vectors_dir
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "fips205_sigver.v1.json")
    encoded = (json.dumps(subset, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    with open(out_path, "wb") as fh:
        fh.write(encoded)
    print(
        "wrote %s (%d cases, %d bytes, sha256=%s)"
        % (out_path, len(subset["cases"]), len(encoded), sha256_file(out_path))
    )
    return 0


def _check_fips205(doc, sources, errors, raw_acvp_path=None):
    if doc.get("format") != FIPS205_FORMAT:
        errors.append("fips205_sigver.v1.json: unexpected format %r" % (doc.get("format"),))
    if set(doc.keys()) != {"format", "source", "cases"}:
        errors.append("fips205_sigver.v1.json: unexpected top-level keys %r" % (sorted(doc.keys()),))

    src = doc.get("source")
    expected_src = {
        "repository": ACVP_REPOSITORY,
        "tag": ACVP_TAG,
        "path": ACVP_PATH,
        "sha256": ACVP_SHA256,
    }
    if src != expected_src:
        errors.append("fips205_sigver.v1.json: source mismatch: %r" % (src,))

    # Check source matches SOURCES.json raw_files entry.
    raw_entries = sources.get("raw_files", [])
    matched_raw = [
        e for e in raw_entries
        if e.get("repository") == ACVP_REPOSITORY
        and e.get("tag") == ACVP_TAG
        and e.get("path") == ACVP_PATH
        and e.get("sha256") == ACVP_SHA256
    ]
    if len(matched_raw) != 1:
        errors.append("SOURCES.json: missing matching raw_files provenance entry for ACVP file")
    else:
        entry = matched_raw[0]
        if entry.get("url") != ACVP_URL:
            errors.append(
                "SOURCES.json: raw_files url must be %s, got %r" % (ACVP_URL, entry.get("url"))
            )
        if entry.get("bytes") != ACVP_BYTES or isinstance(entry.get("bytes"), bool):
            errors.append(
                "SOURCES.json: raw_files bytes must be %d, got %r" % (ACVP_BYTES, entry.get("bytes"))
            )
        licence = entry.get("licence")
        if not isinstance(licence, str) or "public domain" not in licence:
            errors.append("SOURCES.json: raw_files licence note must state the public-domain status")

    cases = doc.get("cases")
    if not isinstance(cases, list) or not cases:
        errors.append("fips205_sigver.v1.json: cases must be a non-empty list")
        return

    expected_case_keys = {
        "id",
        "parameter_set",
        "pk",
        "message",
        "context",
        "signature",
        "expected",
        "reason",
    }
    seen_ids = set()
    counts = {ps: 0 for ps in ALLOWED_PARAMETER_SETS}
    pass_counts = {ps: 0 for ps in ALLOWED_PARAMETER_SETS}
    fail_counts = {ps: 0 for ps in ALLOWED_PARAMETER_SETS}

    for i, case in enumerate(cases):
        if not isinstance(case, dict) or set(case.keys()) != expected_case_keys:
            errors.append("fips205_sigver.v1.json: case[%d] has invalid keys" % i)
            continue
        cid = case["id"]
        if not isinstance(cid, str) or not CASE_ID_RE.match(cid):
            errors.append("fips205_sigver.v1.json: case[%d] invalid id %r" % (i, cid))
        elif cid in seen_ids:
            errors.append("fips205_sigver.v1.json: duplicate id %r" % (cid,))
        seen_ids.add(cid)

        ps = case["parameter_set"]
        if ps not in ALLOWED_PARAMETER_SETS:
            errors.append("fips205_sigver.v1.json: case %s invalid parameter_set %r" % (cid, ps))
            continue
        counts[ps] += 1

        if not isinstance(case["expected"], bool):
            errors.append("fips205_sigver.v1.json: case %s expected must be bool" % cid)
        elif case["expected"]:
            pass_counts[ps] += 1
        else:
            fail_counts[ps] += 1

        for field in ("pk", "message", "context", "signature"):
            if not is_even_lower_hex(case[field]):
                errors.append(
                    "fips205_sigver.v1.json: case %s field %s is not even-length lower hex"
                    % (cid, field)
                )
        if len(case["pk"]) != 64:
            errors.append("fips205_sigver.v1.json: case %s pk must be 32 bytes" % cid)
        if len(case["context"]) > 255 * 2:
            errors.append("fips205_sigver.v1.json: case %s context exceeds 255 bytes" % cid)
        if case["expected"] and len(case["signature"]) != EXPECTED_SIG_BYTES[ps] * 2:
            errors.append(
                "fips205_sigver.v1.json: passing case %s has wrong signature length" % cid
            )
        if not isinstance(case["reason"], str) or not case["reason"]:
            errors.append("fips205_sigver.v1.json: case %s missing reason" % cid)

    for ps in ALLOWED_PARAMETER_SETS:
        if not (10 <= counts[ps] <= 12):
            errors.append(
                "fips205_sigver.v1.json: %s count %d outside [10, 12]" % (ps, counts[ps])
            )
        if pass_counts[ps] < 1 or fail_counts[ps] < 1:
            errors.append(
                "fips205_sigver.v1.json: %s must have both passing and failing cases (pass=%d, fail=%d)"
                % (ps, pass_counts[ps], fail_counts[ps])
            )

    if raw_acvp_path is not None:
        raw_sha = sha256_file(raw_acvp_path)
        raw_size = os.path.getsize(raw_acvp_path)
        if raw_size != ACVP_BYTES:
            errors.append("raw ACVP file size mismatch: expected %d bytes, got %d" % (ACVP_BYTES, raw_size))
        if raw_sha != ACVP_SHA256:
            errors.append("raw ACVP file sha256 mismatch: %s" % raw_sha)
        else:
            raw_doc = load_json_file(raw_acvp_path)
            raw_index = {}
            for tg in raw_doc.get("testGroups", []):
                if (
                    tg.get("parameterSet") in ALLOWED_PARAMETER_SETS
                    and tg.get("signatureInterface") == "external"
                    and tg.get("preHash") == "pure"
                ):
                    for t in tg.get("tests", []):
                        key = "tg%d-tc%d" % (tg["tgId"], t["tcId"])
                        raw_index[key] = (tg["parameterSet"], t)
            for case in cases:
                entry = raw_index.get(case["id"])
                if entry is None:
                    errors.append("case %s not found in raw ACVP external/pure groups" % case["id"])
                    continue
                ps, raw_t = entry
                if (
                    case["parameter_set"] != ps
                    or case["pk"] != raw_t["pk"].lower()
                    or case["message"] != raw_t["message"].lower()
                    or case["context"] != raw_t.get("context", "").lower()
                    or case["signature"] != raw_t["signature"].lower()
                    or case["expected"] != bool(raw_t["testPassed"])
                ):
                    errors.append("case %s does not match raw ACVP test data" % case["id"])


def _check_origin(file_label, case_id, origin, errors):
    if origin not in ALLOWED_ORIGINS:
        errors.append(
            "%s: case %s has invalid origin %r (expected one of %r)"
            % (file_label, case_id, origin, sorted(ALLOWED_ORIGINS))
        )


def _check_jcs(doc, errors):
    if doc.get("format") != JCS_FORMAT:
        errors.append("jcs.v1.json: unexpected format %r" % (doc.get("format"),))
    valid = doc.get("valid_cases")
    invalid = doc.get("invalid_cases")
    if not isinstance(valid, list) or not valid:
        errors.append("jcs.v1.json: valid_cases must be a non-empty list")
        return
    if not isinstance(invalid, list) or not invalid:
        errors.append("jcs.v1.json: invalid_cases must be a non-empty list")
        return

    seen = set()
    has_rfc8785 = False
    for c in valid:
        cid = c.get("id")
        if not cid or cid in seen:
            errors.append("jcs.v1.json: duplicate or empty valid case id %r" % (cid,))
        seen.add(cid)
        _check_origin("jcs.v1.json", cid, c.get("origin"), errors)
        if c.get("origin") == "rfc8785":
            has_rfc8785 = True
        if not isinstance(c.get("input_json"), str):
            errors.append("jcs.v1.json: case %s missing input_json" % cid)
        if not is_even_lower_hex(c.get("expected_canonical_hex")):
            errors.append("jcs.v1.json: case %s invalid expected_canonical_hex" % cid)
        else:
            raw = bytes.fromhex(c["expected_canonical_hex"])
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                errors.append("jcs.v1.json: case %s expected_canonical_hex is not valid UTF-8" % cid)
            else:
                if decoded != c.get("expected_canonical_utf8"):
                    errors.append(
                        "jcs.v1.json: case %s expected_canonical_utf8 disagrees with hex" % cid
                    )
    if not has_rfc8785:
        errors.append("jcs.v1.json: must include at least one rfc8785-origin vector")

    for c in invalid:
        cid = c.get("id")
        if not cid or cid in seen:
            errors.append("jcs.v1.json: duplicate or empty invalid case id %r" % (cid,))
        seen.add(cid)
        _check_origin("jcs.v1.json", cid, c.get("origin"), errors)
        if not is_even_lower_hex(c.get("input_hex")):
            errors.append("jcs.v1.json: invalid case %s has bad input_hex" % cid)
        if not isinstance(c.get("require_canonical"), bool):
            errors.append("jcs.v1.json: invalid case %s missing bool require_canonical" % cid)
        if not isinstance(c.get("reason"), str) or not c["reason"]:
            errors.append("jcs.v1.json: invalid case %s missing reason" % cid)


def _check_digest(doc, errors):
    if doc.get("format") != DIGEST_FORMAT:
        errors.append("digest.v1.json: unexpected format %r" % (doc.get("format"),))
    shake_cases = doc.get("shake256_cases")
    tagged_cases = doc.get("tagged_cases")
    invalid_text = doc.get("invalid_text_cases")
    if not isinstance(shake_cases, list) or not shake_cases:
        errors.append("digest.v1.json: shake256_cases must be non-empty")
        return
    if not isinstance(tagged_cases, list) or not tagged_cases:
        errors.append("digest.v1.json: tagged_cases must be non-empty")
        return
    if not isinstance(invalid_text, list) or not invalid_text:
        errors.append("digest.v1.json: invalid_text_cases must be non-empty")
        return

    has_fips202 = False
    for c in shake_cases:
        cid = c.get("id")
        _check_origin("digest.v1.json", cid, c.get("origin"), errors)
        if c.get("origin") == "fips202":
            has_fips202 = True
        if not is_even_lower_hex(c.get("input_hex")):
            errors.append("digest.v1.json: shake256 case %s bad input_hex" % cid)
        if not is_even_lower_hex(c.get("expected_hex")) or len(c["expected_hex"]) != c.get("output_len", -1) * 2:
            errors.append("digest.v1.json: shake256 case %s bad expected_hex/output_len" % cid)
    if not has_fips202:
        errors.append("digest.v1.json: must include at least one fips202-origin vector")

    for c in tagged_cases:
        cid = c.get("id")
        _check_origin("digest.v1.json", cid, c.get("origin"), errors)
        if not isinstance(c.get("tag"), str) or not (2 <= len(c["tag"]) <= 255):
            errors.append("digest.v1.json: tagged case %s invalid tag" % cid)
        if not is_even_lower_hex(c.get("input_hex")):
            errors.append("digest.v1.json: tagged case %s bad input_hex" % cid)
        if not is_even_lower_hex(c.get("expected_hex")) or len(c["expected_hex"]) != 128:
            errors.append("digest.v1.json: tagged case %s expected_hex must be 64 bytes" % cid)
        if c.get("expected_text") != "s512:" + c.get("expected_hex", ""):
            errors.append("digest.v1.json: tagged case %s expected_text mismatch" % cid)

    for c in invalid_text:
        cid = c.get("id")
        _check_origin("digest.v1.json", cid, c.get("origin"), errors)
        if not isinstance(c.get("text"), str) or not isinstance(c.get("reason"), str):
            errors.append("digest.v1.json: invalid_text case %s malformed" % cid)


def _check_merkle(doc, errors):
    if doc.get("format") != MERKLE_FORMAT:
        errors.append("merkle.v1.json: unexpected format %r" % (doc.get("format"),))
    cases = doc.get("cases")
    if not isinstance(cases, list) or not cases:
        errors.append("merkle.v1.json: cases must be non-empty")
        return

    seen_sizes = set()
    for c in cases:
        cid = c.get("id")
        _check_origin("merkle.v1.json", cid, c.get("origin"), errors)
        leaves = c.get("leaves_hex")
        if not isinstance(leaves, list) or any(not is_even_lower_hex(x) for x in leaves):
            errors.append("merkle.v1.json: case %s invalid leaves_hex" % cid)
            continue
        n = len(leaves)
        seen_sizes.add(n)
        if n == 0:
            if c.get("tree_root_hex") is not None:
                errors.append("merkle.v1.json: empty case %s must have tree_root_hex=null" % cid)
        else:
            if not is_even_lower_hex(c.get("tree_root_hex")) or len(c["tree_root_hex"]) != 128:
                errors.append("merkle.v1.json: case %s invalid tree_root_hex" % cid)
        if not isinstance(c.get("bound_root_text"), str) or not S512_RE.match(c["bound_root_text"]):
            errors.append("merkle.v1.json: case %s invalid bound_root_text" % cid)
        proofs = c.get("proofs", [])
        if not isinstance(proofs, list):
            errors.append("merkle.v1.json: case %s proofs must be a list" % cid)
            continue
        for p in proofs:
            if p.get("size") != n or not (0 <= p.get("index", -1) < n):
                errors.append("merkle.v1.json: case %s proof index/size mismatch" % cid)
            path = p.get("path_hex")
            if not isinstance(path, list) or any(not is_even_lower_hex(s) or len(s) != 128 for s in path):
                errors.append("merkle.v1.json: case %s proof path_hex malformed" % cid)

    for required_n in (0, 1, 2, 3, 4, 5, 7, 8):
        if required_n not in seen_sizes:
            errors.append("merkle.v1.json: missing required tree size n=%d" % required_n)


def cmd_check(args):
    vectors_dir = args.vectors_dir
    errors = []

    sources_path = os.path.join(vectors_dir, "SOURCES.json")
    readme_path = os.path.join(vectors_dir, "README.md")
    if not os.path.isfile(sources_path):
        sys.stderr.write("missing %s\n" % sources_path)
        return 1
    if not os.path.isfile(readme_path):
        errors.append("missing README.md in %s" % vectors_dir)

    sources = load_json_file(sources_path)
    vendored = sources.get("vendored_files")
    if not isinstance(vendored, dict):
        errors.append("SOURCES.json: vendored_files must be an object")
        vendored = {}

    required_files = [
        "fips205_sigver.v1.json",
        "jcs.v1.json",
        "digest.v1.json",
        "merkle.v1.json",
    ]
    loaded = {}
    for fname in required_files:
        fpath = os.path.join(vectors_dir, fname)
        if not os.path.isfile(fpath):
            errors.append("missing vector file: %s" % fpath)
            continue
        actual_sha = sha256_file(fpath)
        meta = vendored.get(fname)
        if not isinstance(meta, dict):
            errors.append("SOURCES.json: missing vendored_files entry for %s" % fname)
        elif meta.get("sha256") != actual_sha:
            errors.append(
                "SOURCES.json: sha256 mismatch for %s (recorded %s, actual %s)"
                % (fname, meta.get("sha256"), actual_sha)
            )
        loaded[fname] = load_json_file(fpath)

    if "fips205_sigver.v1.json" in loaded:
        _check_fips205(
            loaded["fips205_sigver.v1.json"],
            sources,
            errors,
            raw_acvp_path=args.raw_acvp,
        )
    if "jcs.v1.json" in loaded:
        _check_jcs(loaded["jcs.v1.json"], errors)
    if "digest.v1.json" in loaded:
        _check_digest(loaded["digest.v1.json"], errors)
    if "merkle.v1.json" in loaded:
        _check_merkle(loaded["merkle.v1.json"], errors)

    if errors:
        for err in errors:
            sys.stderr.write("ERROR: %s\n" % err)
        return 1

    fips_size = os.path.getsize(os.path.join(vectors_dir, "fips205_sigver.v1.json"))
    print(
        "vectors-check ok: %d vector files verified against SOURCES.json "
        "(fips205_sigver.v1.json: %d cases, %d bytes)"
        % (len(required_files), len(loaded["fips205_sigver.v1.json"]["cases"]), fips_size)
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify or extract wwaa-poc KAT vectors.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Verify vendored vectors against SOURCES.json and format invariants.")
    p_check.add_argument("--vectors-dir", default="protocol/schemas/vectors")
    p_check.add_argument("--raw-acvp", default=None, help="Optional path to raw ACVP internalProjection.json for deep check.")
    p_check.set_defaults(func=cmd_check)

    p_extract = sub.add_parser("extract", help="Extract the frozen FIPS 205 sigVer subset from a raw ACVP file.")
    p_extract.add_argument("--raw-acvp", required=True)
    p_extract.add_argument("--vectors-dir", default="protocol/schemas/vectors")
    p_extract.add_argument("--per-set", type=int, default=10)
    p_extract.set_defaults(func=cmd_extract)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
