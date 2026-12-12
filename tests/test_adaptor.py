import hashlib
import sys
sys.path.insert(0, "src")
from adaptor_swap.adaptor import (complete, extract,
                                  pre_sign,
                                  verify_pre_signature,
                                  verify_signature)
from adaptor_swap.crypto_shim import point_add, point_mul


def test_swap_flow():
    secret, t = 111, 222
    message = hashlib.sha256(b"pay").digest()
    adaptor_point = point_mul(t)
    r_point, s_pre = pre_sign(secret, message,
                              adaptor_point, k=333)
    pub = point_mul(secret)
    assert verify_pre_signature(pub, message, r_point,
                                s_pre, adaptor_point)
    s_done = complete(s_pre, t)
    assert verify_signature(
        pub, message, point_add(r_point, adaptor_point),
        s_done)
    assert extract(s_done, s_pre) == t


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
