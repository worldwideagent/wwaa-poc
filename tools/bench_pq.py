#!/usr/bin/env python3
"""Post-quantum cryptography benchmark for wwaa-poc.

Designed to run INSIDE ``wwaa-poc/protocol-base:local`` with ``--network none``
via ``make bench`` (defined in ``mk/P1.mk``). Uses only ``wwaa_core.crypto_pq``
and the Python standard library (never imports ``oqs`` directly).

Measures (median, min, max over ``--runs``, default 5, minimum 5):
- SLH-DSA-SHAKE-128s: keygen, sign, verify
- SLH-DSA-SHAKE-128f: keygen, sign, verify
- SLH-DSA-SHAKE-128s concurrent signing across 3 processes at once
  (per-process sign time, 2-of-3 quorum wall time, and 3-of-3 wall time)
- FrodoKEM-640-SHAKE (salted): keygen, encapsulate, decapsulate
- Sealed delivery box: seal, open_with_shared_secret
- Exact key, signature, ciphertext, and shared-secret byte sizes

Prints a concise human-readable table followed by a JSON document (or JSON only
with ``--json-only``).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import multiprocessing as mp
import os
import platform
import statistics
import sys
import time
from typing import Any


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    _, val = line.split(":", 1)
                    return val.strip()
    except OSError:
        return platform.processor() or platform.machine()
    return platform.processor() or platform.machine()


def _stats_ms(samples_ns: list[int]) -> dict[str, Any]:
    ms = [ns / 1_000_000.0 for ns in samples_ns]
    return {
        "runs": len(ms),
        "median_ms": round(statistics.median(ms), 3),
        "min_ms": round(min(ms), 3),
        "max_ms": round(max(ms), 3),
    }


def _time_runs(runs: int, fn: Any) -> list[int]:
    samples: list[int] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t0)
    return samples


def _parallel_128s_worker(
    worker_id: int,
    secret_key: bytes,
    message: bytes,
    runs: int,
    barrier: Any,
    result_queue: Any,
) -> None:
    """Worker process that signs concurrently with two peers on each round."""
    with contextlib.redirect_stdout(sys.stderr):
        from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
        from wwaa_core.crypto_pq.secret import sign

    # Warm import before synchronizing rounds.
    per_round_ns: list[int] = []
    for round_idx in range(runs):
        round_msg = message + f":{round_idx}".encode("ascii")
        barrier.wait()
        t0 = time.perf_counter_ns()
        sign(SUITE_SLH_DSA_128S, secret_key, round_msg)
        per_round_ns.append(time.perf_counter_ns() - t0)
    result_queue.put((worker_id, per_round_ns))


def _bench_128s_three_processes(runs: int, message: bytes) -> dict[str, Any]:
    """Measure 128s signing with 3 processes signing simultaneously."""
    from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
    from wwaa_core.crypto_pq.secret import generate_sig_keypair

    n_procs = 3
    keys = [generate_sig_keypair(SUITE_SLH_DSA_128S).secret_key for _ in range(n_procs)]
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(n_procs)
    queue: Any = ctx.Queue()

    procs = [
        ctx.Process(
            target=_parallel_128s_worker,
            args=(i, keys[i], message, runs, barrier, queue),
        )
        for i in range(n_procs)
    ]
    for p in procs:
        p.start()

    results_by_worker: dict[int, list[int]] = {}
    for _ in range(n_procs):
        worker_id, samples = queue.get()
        results_by_worker[worker_id] = samples

    for p in procs:
        p.join()
        if p.exitcode != 0:
            raise RuntimeError(f"parallel 128s worker exited with code {p.exitcode}")

    all_individual_ns: list[int] = []
    quorum_2of3_ns: list[int] = []
    all_3of3_ns: list[int] = []

    for r in range(runs):
        round_times = sorted(results_by_worker[w][r] for w in range(n_procs))
        all_individual_ns.extend(round_times)
        quorum_2of3_ns.append(round_times[1])
        all_3of3_ns.append(round_times[2])

    return {
        "processes": n_procs,
        "rounds": runs,
        "per_process_sign": _stats_ms(all_individual_ns),
        "wall_2_of_3_quorum": _stats_ms(quorum_2of3_ns),
        "wall_3_of_3_all": _stats_ms(all_3of3_ns),
    }


def run_benchmark(runs: int) -> dict[str, Any]:
    with contextlib.redirect_stdout(sys.stderr):
        from wwaa_core.crypto_pq import (
            KEM_SUITES,
            SIG_SUITES,
            SUITE_FRODOKEM_640_SHAKE,
            SUITE_SLH_DSA_128F,
            SUITE_SLH_DSA_128S,
        )
        from wwaa_core.crypto_pq.public import kem_encapsulate, liboqs_version, verify
        from wwaa_core.crypto_pq.sealed import open_with_shared_secret, seal
        from wwaa_core.crypto_pq.secret import (
            generate_kem_keypair,
            generate_sig_keypair,
            kem_decapsulate,
            sign,
        )

    msg = b'{"purpose":"bench.checkpoint","seq":"1","digest":"s512:' + b"a" * 128 + b'"}'
    tag = b"wwaa-poc/v1/sealed.kdf"
    binding = b'{"operation_id":"bench-1","policy_epoch":"1"}'
    plaintext = b"0123456789abcdef"

    # Signature suites: 128s and 128f
    sig_timings: dict[str, dict[str, Any]] = {}
    for suite_id in (SUITE_SLH_DSA_128S, SUITE_SLH_DSA_128F):
        keygen_ns = _time_runs(runs, lambda s=suite_id: generate_sig_keypair(s))
        kp = generate_sig_keypair(suite_id)

        last_sig: bytes = b""

        def _do_sign(s: str = suite_id, sk: bytes = kp.secret_key) -> None:
            nonlocal last_sig
            last_sig = sign(s, sk, msg)

        sign_ns = _time_runs(runs, _do_sign)
        assert verify(suite_id, kp.public_key, msg, last_sig) is True

        verify_ns = _time_runs(
            runs,
            lambda s=suite_id, pk=kp.public_key, sig=last_sig: verify(s, pk, msg, sig),
        )
        sig_timings[suite_id] = {
            "keygen": _stats_ms(keygen_ns),
            "sign": _stats_ms(sign_ns),
            "verify": _stats_ms(verify_ns),
        }

    # 128s concurrent 3-process signing (models 3 parallel validators).
    parallel_128s = _bench_128s_three_processes(runs, msg)

    # FrodoKEM-640-SHAKE
    kem_keygen_ns = _time_runs(runs, lambda: generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE))
    kem_kp = generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE)

    last_ct: bytes = b""
    last_ss: bytes = b""

    def _do_encap() -> None:
        nonlocal last_ct, last_ss
        last_ct, last_ss = kem_encapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.public_key)

    kem_encap_ns = _time_runs(runs, _do_encap)
    assert kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.secret_key, last_ct) == last_ss
    kem_decap_ns = _time_runs(
        runs,
        lambda: kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.secret_key, last_ct),
    )

    # Sealed box (FrodoKEM + SHAKE256 KDF + ChaCha20-Poly1305)
    last_box: Any = None

    def _do_seal() -> None:
        nonlocal last_box
        last_box = seal(kem_kp.public_key, plaintext, tag, binding)

    seal_ns = _time_runs(runs, _do_seal)
    box_ss = kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.secret_key, last_box.kem_ciphertext)
    assert open_with_shared_secret(last_box, box_ss, tag, binding) == plaintext
    open_ns = _time_runs(
        runs,
        lambda: open_with_shared_secret(last_box, box_ss, tag, binding),
    )

    sizes = {
        suite_id: {
            "oqs_mechanism": spec.oqs_mechanism,
            "public_key_bytes": spec.public_key_len,
            "secret_key_bytes": spec.secret_key_len,
            "signature_bytes": spec.signature_len,
        }
        for suite_id, spec in SIG_SUITES.items()
    }
    for suite_id, spec in KEM_SUITES.items():
        sizes[suite_id] = {
            "oqs_mechanism": spec.oqs_mechanism,
            "public_key_bytes": spec.public_key_len,
            "secret_key_bytes": spec.secret_key_len,
            "ciphertext_bytes": spec.ciphertext_len,
            "shared_secret_bytes": spec.shared_secret_len,
        }

    return {
        "meta": {
            "liboqs_version": liboqs_version(),
            "python_version": platform.python_version(),
            "machine": platform.machine(),
            "cpu_model": _cpu_model(),
            "cpu_count": os.cpu_count(),
            "runs": runs,
            "slh_dsa_backend": "portable C (no AVX2)",
        },
        "sizes_bytes": sizes,
        "timings_ms": {
            SUITE_SLH_DSA_128S: sig_timings[SUITE_SLH_DSA_128S],
            SUITE_SLH_DSA_128F: sig_timings[SUITE_SLH_DSA_128F],
            "slh-dsa-shake-128s-3proc": parallel_128s,
            SUITE_FRODOKEM_640_SHAKE: {
                "keygen": _stats_ms(kem_keygen_ns),
                "encapsulate": _stats_ms(kem_encap_ns),
                "decapsulate": _stats_ms(kem_decap_ns),
            },
            "sealed-box": {
                "seal": _stats_ms(seal_ns),
                "open_with_shared_secret": _stats_ms(open_ns),
            },
        },
    }


def format_table(report: dict[str, Any]) -> str:
    meta = report["meta"]
    sizes = report["sizes_bytes"]
    t = report["timings_ms"]

    lines = [
        f"wwaa-poc PQ benchmark (liboqs {meta['liboqs_version']}, Python {meta['python_version']}, "
        f"{meta['cpu_count']} CPUs, runs={meta['runs']})",
        f"CPU: {meta['cpu_model']} | SLH-DSA backend: {meta['slh_dsa_backend']}",
        "",
        "Sizes (bytes):",
        f"  {'Suite':<28} {'PK':>7} {'SK':>7} {'Sig/CT':>8} {'SS':>5}",
        f"  {'-' * 28} {'-' * 7} {'-' * 7} {'-' * 8} {'-' * 5}",
    ]
    for suite_id, s in sizes.items():
        sig_or_ct = s.get("signature_bytes", s.get("ciphertext_bytes", "-"))
        ss = s.get("shared_secret_bytes", "-")
        lines.append(
            f"  {suite_id:<28} {s['public_key_bytes']:>7} {s['secret_key_bytes']:>7} "
            f"{str(sig_or_ct):>8} {str(ss):>5}"
        )

    lines.extend(
        [
            "",
            "Timings (ms):",
            f"  {'Operation':<42} {'Median':>9} {'Min':>9} {'Max':>9}",
            f"  {'-' * 42} {'-' * 9} {'-' * 9} {'-' * 9}",
        ]
    )

    rows = [
        ("slh-dsa-shake-128s keygen", t["slh-dsa-shake-128s"]["keygen"]),
        ("slh-dsa-shake-128s sign", t["slh-dsa-shake-128s"]["sign"]),
        ("slh-dsa-shake-128s verify", t["slh-dsa-shake-128s"]["verify"]),
        (
            "slh-dsa-shake-128s sign (3-proc per-proc)",
            t["slh-dsa-shake-128s-3proc"]["per_process_sign"],
        ),
        (
            "slh-dsa-shake-128s sign (3-proc 2-of-3)",
            t["slh-dsa-shake-128s-3proc"]["wall_2_of_3_quorum"],
        ),
        (
            "slh-dsa-shake-128s sign (3-proc 3-of-3)",
            t["slh-dsa-shake-128s-3proc"]["wall_3_of_3_all"],
        ),
        ("slh-dsa-shake-128f keygen", t["slh-dsa-shake-128f"]["keygen"]),
        ("slh-dsa-shake-128f sign", t["slh-dsa-shake-128f"]["sign"]),
        ("slh-dsa-shake-128f verify", t["slh-dsa-shake-128f"]["verify"]),
        ("frodokem-640-shake-salted keygen", t["frodokem-640-shake-salted"]["keygen"]),
        ("frodokem-640-shake-salted encapsulate", t["frodokem-640-shake-salted"]["encapsulate"]),
        ("frodokem-640-shake-salted decapsulate", t["frodokem-640-shake-salted"]["decapsulate"]),
        ("sealed-box seal", t["sealed-box"]["seal"]),
        ("sealed-box open_with_shared_secret", t["sealed-box"]["open_with_shared_secret"]),
    ]
    for label, stats in rows:
        lines.append(
            f"  {label:<42} {stats['median_ms']:>9.3f} {stats['min_ms']:>9.3f} {stats['max_ms']:>9.3f}"
        )

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark wwaa_core.crypto_pq primitives.")
    parser.add_argument(
        "--runs",
        type=int,
        default=5,
        help="Number of timed runs per operation (minimum 5, default 5).",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Print only the JSON report (omit the human-readable table).",
    )
    args = parser.parse_args()
    if args.runs < 5:
        parser.error("--runs must be at least 5")

    try:
        report = run_benchmark(args.runs)
    except ModuleNotFoundError as exc:
        sys.stderr.write(
            f"Cannot import {exc.name!r}. Run this benchmark inside wwaa-poc/protocol-base:local "
            "via `make bench`.\n"
        )
        return 2

    if not args.json_only:
        print(format_table(report))
        print("\nJSON:")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
