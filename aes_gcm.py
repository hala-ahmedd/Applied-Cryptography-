"""Educational pure-Python AES-256-GCM implementation. Not for real banking use.

No third-party cryptographic packages. Uses only Python's secrets module
for OS-backed random nonces and hmac.compare_digest for tag comparison.
"""

import hmac
import secrets


S_BOX = bytes.fromhex("""
63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76
ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0
b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15
04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75
09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84
53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf
d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8
51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2
cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73
60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db
e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79
e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08
ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a
70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e
e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df
8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16
""")


def _xtime(value):
    """Multiply an AES byte by x in GF(2^8)."""
    shifted = value << 1
    return ((shifted ^ 0x11B) if value & 0x80 else shifted) & 0xFF


def _round_keys(key):
    """Turn a 32-byte AES-256 key into 15 round keys of 16 bytes each."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("AES-256 key must contain exactly 32 bytes.")

    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for index in range(8, 60):
        temp = words[index - 1][:]
        if index % 8 == 0:
            temp = [S_BOX[x] for x in (temp[1:] + temp[:1])]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif index % 8 == 4:
            temp = [S_BOX[x] for x in temp]
        words.append([a ^ b for a, b in zip(words[index - 8], temp)])

    return [bytes(sum(words[4 * r:4 * r + 4], [])) for r in range(15)]


def _add_round_key(state, key):
    for index in range(16):
        state[index] ^= key[index]


def _shift_rows(state):
    for row in range(1, 4):
        values = [state[4 * col + row] for col in range(4)]
        values = values[row:] + values[:row]
        for col in range(4):
            state[4 * col + row] = values[col]


def _mix_columns(state):
    for col in range(4):
        i = 4 * col
        a, b, c, d = state[i:i + 4]
        total = a ^ b ^ c ^ d
        state[i] = a ^ total ^ _xtime(a ^ b)
        state[i + 1] = b ^ total ^ _xtime(b ^ c)
        state[i + 2] = c ^ total ^ _xtime(c ^ d)
        state[i + 3] = d ^ total ^ _xtime(d ^ a)


class AES256:
    def __init__(self, key):
        self.keys = _round_keys(key)

    def encrypt_block(self, block):
        if not isinstance(block, bytes) or len(block) != 16:
            raise ValueError("AES processes exactly 16 bytes per block.")
        state = list(block)
        _add_round_key(state, self.keys[0])
        for round_number in range(1, 15):
            state = [S_BOX[value] for value in state]
            _shift_rows(state)
            if round_number != 14:
                _mix_columns(state)
            _add_round_key(state, self.keys[round_number])
        return bytes(state)


def _multiply_gf128(x, y):
    """The finite-field multiplication used by GCM's authentication step."""
    result = 0
    reduction = 0xE1000000000000000000000000000000
    for bit in range(128):
        if (x >> (127 - bit)) & 1:
            result ^= y
        y = (y >> 1) ^ (reduction if y & 1 else 0)
    return result


def _ghash(hash_key, aad, ciphertext):
    """Authenticate AAD, ciphertext and both byte lengths using GHASH."""
    value = 0
    for data in (aad, ciphertext):
        for start in range(0, len(data), 16):
            block = data[start:start + 16].ljust(16, b"\x00")
            value = _multiply_gf128(value ^ int.from_bytes(block, "big"), hash_key)
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    return _multiply_gf128(value ^ int.from_bytes(lengths, "big"), hash_key)


def _counter_crypt(aes, start_counter, data):
    """Encrypt or decrypt without padding: XOR each block with AES(counter)."""
    counter = int.from_bytes(start_counter, "big")
    result = bytearray()
    for start in range(0, len(data), 16):
        low = (counter + 1) & 0xFFFFFFFF
        counter = (counter & ~0xFFFFFFFF) | low
        stream = aes.encrypt_block(counter.to_bytes(16, "big"))
        part = data[start:start + 16]
        result.extend(a ^ b for a, b in zip(part, stream))
    return bytes(result)


def _validate(key, nonce, aad, data):
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")
    if not isinstance(nonce, bytes) or len(nonce) != 12:
        raise ValueError("GCM requires a 12-byte nonce in this implementation.")
    if not isinstance(aad, bytes) or not isinstance(data, bytes):
        raise TypeError("Plaintext, ciphertext and AAD must be bytes.")
    if len(data) > 60000:
        raise ValueError("Encrypted payload exceeds the maximum packet limit.")


def encrypt(key, plaintext, aad=b"", nonce=None):
    """Return (nonce, ciphertext, tag). Never reuse a nonce with the same key."""
    if nonce is None:
        nonce = secrets.token_bytes(12)
    _validate(key, nonce, aad, plaintext)
    aes = AES256(key)
    initial_counter = nonce + b"\x00\x00\x00\x01"
    ciphertext = _counter_crypt(aes, initial_counter, plaintext)
    hash_key = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    authenticator = _ghash(hash_key, aad, ciphertext).to_bytes(16, "big")
    mask = aes.encrypt_block(initial_counter)
    tag = bytes(a ^ b for a, b in zip(mask, authenticator))
    return nonce, ciphertext, tag


def decrypt(key, nonce, ciphertext, tag, aad=b""):
    """Verify the 16-byte authentication tag before releasing any plaintext."""
    _validate(key, nonce, aad, ciphertext)
    if not isinstance(tag, bytes) or len(tag) != 16:
        raise ValueError("GCM authentication tag must be exactly 16 bytes.")
    aes = AES256(key)
    initial_counter = nonce + b"\x00\x00\x00\x01"
    hash_key = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    authenticator = _ghash(hash_key, aad, ciphertext).to_bytes(16, "big")
    mask = aes.encrypt_block(initial_counter)
    expected_tag = bytes(a ^ b for a, b in zip(mask, authenticator))
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Authentication failed: ciphertext, AAD, nonce or tag was changed.")
    return _counter_crypt(aes, initial_counter, ciphertext)
