"""Build-time and start-up self-test for the post-quantum library. Fails closed (exit 1).

Checks: library version, the three mechanism names, exact key / signature / ciphertext
lengths, a sign-verify round trip with a context string for both SLH-DSA parameter sets,
a tampered-signature rejection, and a FrodoKEM encapsulate / decapsulate round trip.
"""
import os
import sys

EXPECT_SIG = {
    # mechanism: (public key, secret key, signature) lengths, FIPS 205 Table 2
    "SLH_DSA_PURE_SHAKE_128S": (32, 64, 7856),
    "SLH_DSA_PURE_SHAKE_128F": (32, 64, 17088),
}
EXPECT_KEM = {
    # mechanism: (public key, secret key, ciphertext, shared secret) lengths
    "FrodoKEM-640-SHAKE": (9616, 19888, 9752, 16),
}
CTX = b"wwaa-poc/v1"


def fail(msg):
    sys.stderr.write("PQ SELF-TEST FAILED: " + msg + "\n")
    sys.exit(1)


def main():
    try:
        import oqs
    except BaseException as exc:  # liboqs-python raises SystemExit when the library is missing
        fail("cannot import oqs: %r" % (exc,))
    want = os.environ.get("LIBOQS_VERSION")
    got = oqs.oqs_version()
    if want and got != want:
        fail("liboqs version %s, expected %s" % (got, want))
    sigs = set(oqs.get_enabled_sig_mechanisms())
    kems = set(oqs.get_enabled_kem_mechanisms())
    for name, (pk_len, sk_len, sig_len) in EXPECT_SIG.items():
        if name not in sigs:
            fail("signature mechanism not enabled: " + name)
        with oqs.Signature(name) as signer:
            d = signer.details
            if (d["length_public_key"], d["length_secret_key"], d["length_signature"]) != (
                pk_len,
                sk_len,
                sig_len,
            ):
                fail("unexpected lengths for %s: %r" % (name, d))
            pk = signer.generate_keypair()
            msg = b"self-test " + name.encode()
            sig = signer.sign_with_ctx_str(msg, CTX)
        if len(pk) != pk_len or len(sig) != sig_len:
            fail("produced lengths differ for " + name)
        with oqs.Signature(name) as verifier:
            if not verifier.verify_with_ctx_str(msg, sig, CTX, pk):
                fail("valid signature rejected: " + name)
            bad = bytearray(sig)
            bad[len(bad) // 2] ^= 0x01
            if verifier.verify_with_ctx_str(msg, bytes(bad), CTX, pk):
                fail("tampered signature accepted: " + name)
            if verifier.verify_with_ctx_str(msg, sig, b"other-context", pk):
                fail("wrong context accepted: " + name)
    for name, (pk_len, sk_len, ct_len, ss_len) in EXPECT_KEM.items():
        if name not in kems:
            fail("KEM mechanism not enabled: " + name)
        with oqs.KeyEncapsulation(name) as receiver:
            d = receiver.details
            if (
                d["length_public_key"],
                d["length_secret_key"],
                d["length_ciphertext"],
                d["length_shared_secret"],
            ) != (pk_len, sk_len, ct_len, ss_len):
                fail("unexpected lengths for %s: %r" % (name, d))
            pk = receiver.generate_keypair()
            with oqs.KeyEncapsulation(name) as sender:
                ct, ss_sender = sender.encap_secret(pk)
            ss_receiver = receiver.decap_secret(ct)
        if len(ct) != ct_len or ss_sender != ss_receiver:
            fail("KEM round trip failed: " + name)
    print("PQ self-test ok: liboqs %s, %s" % (got, ", ".join(sorted(EXPECT_SIG) + sorted(EXPECT_KEM))))


if __name__ == "__main__":
    main()
