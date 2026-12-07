"""Run: python test_aes_gcm.py. Requires only Python standard library."""

from aes_gcm import AES256, encrypt, decrypt


def reject_bad_tag(key, nonce, ciphertext, tag, aad):
    try:
        decrypt(key, nonce, ciphertext, tag, aad)
    except ValueError:
        return
    raise AssertionError("A tampered message was incorrectly accepted")


def main():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert AES256(key).encrypt_block(block).hex() == "8ea2b7ca516745bfeafc49904b496089"
    print("Published AES-256 block test vector: PASS")

    zero_key = b"\x00" * 32
    zero_nonce = b"\x00" * 12
    nonce, ciphertext, tag = encrypt(zero_key, b"", nonce=zero_nonce)
    assert ciphertext == b""
    assert tag.hex() == "530f8afbc74536b9a963b4f1c4cb738b"
    assert decrypt(zero_key, nonce, ciphertext, tag) == b""
    print("AES-256-GCM empty-message test vector: PASS")

    nonce, ciphertext, tag = encrypt(zero_key, b"\x00" * 16, nonce=zero_nonce)
    assert ciphertext.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
    assert tag.hex() == "d0d1c8a799996bf0265b98b5d48ab919"
    print("AES-256-GCM full-block test vector: PASS")

    for message in (b"", b"A", b"PAY100", b"TRANSFER", b"PAY:2500.50", b"TRANSFERTRANSFER", "تحويل 250".encode(), b"B" * 4096):
        aad = b"bank-transaction:test-session:1"
        nonce, ciphertext, tag = encrypt(key, message, aad)
        assert len(ciphertext) == len(message)
        assert len(nonce) == 12 and len(tag) == 16
        assert decrypt(key, nonce, ciphertext, tag, aad) == message
    print("Variable-length inputs, UTF-8 and no padding: PASS")

    message = b"TRANSFERTRANSFER"
    n1, c1, t1 = encrypt(key, message)
    n2, c2, t2 = encrypt(key, message)
    assert n1 != n2 and c1 != c2
    print("Repeated message produces different ciphertext: PASS")

    aad = b"transaction-number:7"
    nonce, ciphertext, tag = encrypt(key, message, aad)
    reject_bad_tag(key, nonce, ciphertext, tag[:-1] + bytes([tag[-1] ^ 1]), aad)
    reject_bad_tag(key, nonce, ciphertext, tag, aad + b"changed")
    reject_bad_tag(key, bytes([nonce[0] ^ 1]) + nonce[1:], ciphertext, tag, aad)
    modified = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    reject_bad_tag(key, nonce, modified, tag, aad)
    print("Tampered tag, AAD, nonce and ciphertext: REJECTED")

    try:
        encrypt(b"short key", b"PAY100")
    except ValueError:
        print("Invalid key size: REJECTED")
    else:
        raise AssertionError("Invalid AES-256 key was accepted")

    print("All Step 1 AES-GCM tests passed.")


if __name__ == "__main__":
    main()
