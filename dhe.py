"""Ephemeral finite-field Diffie-Hellman (RFC 3526, 2048-bit MODP group 14)."""

import hashlib
import hmac
import secrets

P = int("""
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF  
""".replace(" ", "").replace("\n", ""), 16)
G = 2
Q = (P - 1) // 2


def generate_pair():
    private = secrets.randbelow(Q - 3) + 2
    return private, format(pow(G, private, P), "x")


def shared_secret(private, peer_public_hex):
    if not isinstance(peer_public_hex, str) or not 1 <= len(peer_public_hex) <= 512:
        raise ValueError("Invalid Diffie-Hellman public value format.")
    try:
        peer = int(peer_public_hex, 16)
    except ValueError as exc:
        raise ValueError("Invalid Diffie-Hellman public value.") from exc
    if not 2 <= peer <= P - 2 or pow(peer, Q, P) != 1:
        raise ValueError("Unsafe Diffie-Hellman public value.")
    result = pow(peer, private, P)
    if result <= 1:
        raise ValueError("Unsafe Diffie-Hellman shared secret.")
    return result.to_bytes(256, "big")


def derive_keys(secret, client_nonce, server_nonce, transcript_hash):
    """HKDF-SHA256: independent 32-byte client->server and server->client keys."""
    salt = hashlib.sha256(b"M3 HKDF salt" + client_nonce + server_nonce).digest()
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    info = b"Milestone3 signed DH AES256 GCM v1" + transcript_hash
    result = b""
    block = b""
    for counter in (1, 2):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        result += block
    return result[:32], result[32:64]
