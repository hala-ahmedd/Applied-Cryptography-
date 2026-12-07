"""Educational RSA-2048 + RSASSA-PSS/SHA-256. Python standard library only.

NOT production cryptography: Python big-integer operations are not constant time.
"""

import hashlib
import hmac
import math
import secrets


def _is_probable_prime(n):
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    for p in small_primes:
        if n % p == 0:
            return n == p
    s, d = 0, n - 1
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(40):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(n):
            return n


def generate_keypair(bits=2048):
    """Generate a public/private RSA pair; takes longer than normal library code."""
    if bits < 2048 or bits % 2:
        raise ValueError("RSA keys must be at least 2048 bits and have even size.")
    e = 65537
    while True:
        p, q = _random_prime(bits // 2), _random_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if n.bit_length() == bits and math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            public = {"n": format(n, "x"), "e": e}
            private = {**public, "d": format(d, "x")}
            return public, private


def public_from_private(private):
    return {"n": private["n"], "e": private["e"]}


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _mgf1(seed, length):
    output = bytearray()
    for i in range((length + 31) // 32):
        output.extend(hashlib.sha256(seed + i.to_bytes(4, "big")).digest())
    return bytes(output[:length])


def sign(message, private):
    """RFC 8017 RSA-PSS with SHA-256, MGF1-SHA-256 and 32-byte random salt."""
    n = int(private["n"], 16)
    d = int(private["d"], 16)
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    salt = secrets.token_bytes(32)
    if em_len < 66:
        raise ValueError("RSA key is too small for RSA-PSS SHA-256.")
    h = hashlib.sha256(b"\x00" * 8 + hashlib.sha256(message).digest() + salt).digest()
    db = b"\x00" * (em_len - 66) + b"\x01" + salt
    masked = bytearray(_xor(db, _mgf1(h, em_len - 33)))
    extra_bits = 8 * em_len - em_bits
    masked[0] &= 0xFF >> extra_bits
    encoded = bytes(masked) + h + b"\xbc"
    sig = pow(int.from_bytes(encoded, "big"), d, n)
    return sig.to_bytes((n.bit_length() + 7) // 8, "big")


def verify(message, signature, public):
    try:
        n = int(public["n"], 16)
        e = int(public["e"])
        if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
            return False
        k = (n.bit_length() + 7) // 8
        if not isinstance(signature, bytes) or len(signature) != k:
            return False
        s = int.from_bytes(signature, "big")
        if s >= n:
            return False
        em_bits = n.bit_length() - 1
        em_len = (em_bits + 7) // 8
        encoded = pow(s, e, n).to_bytes(em_len, "big")
        if len(encoded) < 66 or encoded[-1] != 0xBC:
            return False
        masked = bytearray(encoded[:em_len - 33])
        h = encoded[em_len - 33:em_len - 1]
        extra_bits = 8 * em_len - em_bits
        if masked[0] & (0xFF << (8 - extra_bits) & 0xFF):
            return False
        db = bytearray(_xor(masked, _mgf1(h, len(masked))))
        db[0] &= 0xFF >> extra_bits
        ps_length = em_len - 66
        if db[:ps_length] != b"\x00" * ps_length or db[ps_length] != 1:
            return False
        salt = bytes(db[-32:])
        expected = hashlib.sha256(b"\x00" * 8 + hashlib.sha256(message).digest() + salt).digest()
        return hmac.compare_digest(expected, h)
    except (ValueError, KeyError, TypeError, OverflowError):
        return False
