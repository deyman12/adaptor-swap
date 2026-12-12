"""Adaptor signatures: atomic swaps without hash locks.

An adaptor signature is a signature with a secret baked
in. The signer produces a pre-signature against an
adaptor point T = tG; it verifies as almost-a-signature
(s'G = R + eP where e commits to R + T), and completing
it into a real signature requires adding t. The moment
the completed signature appears on one chain, anyone
holding the pre-signature extracts t = s - s' and can
complete the matching signature on the other chain. Two
parties swap across chains with no hash lock, no
timelock script visible on-chain, and the two legs are
unlinkable to outside observers - the PTLC design that
upgrades Lightning's HTLCs.

Schnorr form over secp256k1, synthetic keys throughout.
"""
import hashlib

from adaptor_swap.crypto_shim import N, point_add, point_mul


def _enc(point) -> bytes:
    x, y = point
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")


def _challenge(r_plus_t, pub, message: bytes) -> int:
    digest = hashlib.sha256(
        _enc(r_plus_t) + _enc(pub) + message).digest()
    return int.from_bytes(digest, "big") % N


def pre_sign(secret: int, message: bytes, adaptor_point,
             k: int):
    """Returns (R, s_pre): s_pre = k + e*x with
    e = H(R + T || P || m)."""
    r_point = point_mul(k)
    pub = point_mul(secret)
    e = _challenge(point_add(r_point, adaptor_point), pub,
                   message)
    return r_point, (k + e * secret) % N


def verify_pre_signature(pub, message: bytes, r_point,
                         s_pre: int, adaptor_point) -> bool:
    e = _challenge(point_add(r_point, adaptor_point), pub,
                   message)
    return point_mul(s_pre) == point_add(
        r_point, point_mul(e, pub))


def complete(s_pre: int, adaptor_secret: int) -> int:
    return (s_pre + adaptor_secret) % N


def verify_signature(pub, message: bytes, r_plus_t,
                     s: int) -> bool:
    e = _challenge(r_plus_t, pub, message)
    return point_mul(s) == point_add(
        r_plus_t, point_mul(e, pub))


def extract(s_completed: int, s_pre: int) -> int:
    return (s_completed - s_pre) % N


def adaptor_demo() -> dict:
    # Alice sells on chain A, Bob buys; Bob's secret t is
    # the adaptor. Alice pre-signs her leg, Bob pre-signs
    # his against the same T. Bob completes Alice's leg
    # (claiming her coins) and thereby reveals t, letting
    # Alice complete Bob's leg.
    t = 0xADAA70
    adaptor_point = point_mul(t)
    alice_secret, bob_secret = 0xA11CE, 0xB0B
    alice_pub, bob_pub = point_mul(alice_secret), \
        point_mul(bob_secret)
    r_a, s_pre_a = pre_sign(alice_secret, b"chain A leg",
                            adaptor_point, k=111)
    r_b, s_pre_b = pre_sign(bob_secret, b"chain B leg",
                            adaptor_point, k=222)
    pre_ok = verify_pre_signature(
        alice_pub, b"chain A leg", r_a, s_pre_a,
        adaptor_point) and verify_pre_signature(
        bob_pub, b"chain B leg", r_b, s_pre_b, adaptor_point)
    # pre-signature alone is not a valid signature
    pre_not_valid = not verify_signature(
        alice_pub, b"chain A leg",
        point_add(r_a, adaptor_point), s_pre_a)
    # Bob completes Alice's leg with t
    s_a = complete(s_pre_a, t)
    leg_a_valid = verify_signature(
        alice_pub, b"chain A leg",
        point_add(r_a, adaptor_point), s_a)
    # Alice extracts t from the published signature
    t_extracted = extract(s_a, s_pre_a)
    s_b = complete(s_pre_b, t_extracted)
    leg_b_valid = verify_signature(
        bob_pub, b"chain B leg",
        point_add(r_b, adaptor_point), s_b)
    return {
        "pre_signatures_verify": pre_ok,
        "pre_signature_not_spendable": pre_not_valid,
        "leg_a_completed_valid": leg_a_valid,
        "secret_extracted": t_extracted == t,
        "leg_b_completed_valid": leg_b_valid,
    }
