"""Adaptor Swap CLI.

pre-sign: encrypt a signature to an adaptor point T.
complete: reveal the signature with the adaptor secret.
extract:  recover the adaptor secret from a completed
          signature - the atomicity mechanism.
"""
import argparse
import getpass
import hashlib
import json
import secrets
import sys

from adaptor_swap.adaptor import (complete, extract,
                                  pre_sign,
                                  verify_pre_signature,
                                  verify_signature)
from adaptor_swap.crypto_shim import N, P, point_add, \
    point_mul

def enc_point(point):
    x, y = point
    return (bytes([2 | (y & 1)]) +
            x.to_bytes(32, "big")).hex()


def dec_point(text):
    raw = bytes.fromhex(text)
    x = int.from_bytes(raw[1:], "big")
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if (y & 1) != (raw[0] & 1):
        y = P - y
    return x, y


def main(argv=None):
    parser = argparse.ArgumentParser(prog="adaptor-swap")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pre-sign")
    p.add_argument("message")
    p.add_argument("--adaptor-point", required=True)
    c = sub.add_parser("complete")
    c.add_argument("s_pre")
    e = sub.add_parser("extract")
    e.add_argument("s_completed")
    e.add_argument("s_pre")
    g = sub.add_parser("adaptor-point",
                       help="point for a fresh secret")
    args = parser.parse_args(argv)
    if args.cmd == "adaptor-point":
        secret = secrets.randbelow(N - 1) + 1
        print(json.dumps({
            "adaptor_secret": format(secret, "064x"),
            "adaptor_point": enc_point(point_mul(secret))}))
        return 0
    if args.cmd == "extract":
        secret = extract(int(args.s_completed, 16),
                         int(args.s_pre, 16))
        print(format(secret, "064x"))
        return 0
    if args.cmd == "complete":
        secret = int(getpass.getpass(
            "Adaptor secret (hex, hidden): "), 16)
        print(format(complete(int(args.s_pre, 16), secret),
                     "064x"))
        return 0
    secret = int(getpass.getpass(
        "Signing secret (hex, hidden): "), 16)
    message = hashlib.sha256(args.message.encode()).digest()
    adaptor_point = dec_point(args.adaptor_point)
    r_point, s_pre = pre_sign(
        secret, message, adaptor_point,
        k=secrets.randbelow(N - 1) + 1)
    pub = point_mul(secret)
    assert verify_pre_signature(pub, message, r_point,
                                s_pre, adaptor_point)
    print(json.dumps({
        "pubkey": enc_point(pub),
        "r_point": enc_point(r_point),
        "s_pre": format(s_pre, "064x"),
        "r_plus_t": enc_point(point_add(r_point,
                                        adaptor_point)),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
