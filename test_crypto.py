"""RSA, PKI, DHE, HKDF and AES-GCM unit tests (standard library only)."""

import json

import aes_gcm
import dhe
import pki
import rsa_crypto


def run():
    # Run pki_setup.py first. Real 2048-bit identities loaded from disk.
    ca = pki.load_pem(pki.TRUST / "ca_root.pem")
    server = pki.load_pem(pki.CERTS / "server_cert.pem")
    srv_priv = pki.load_json(pki.KEYS / "server_private.json")
    cli_priv = pki.load_json(pki.KEYS / "client_private.json")

    assert pki.verify_server_certificate(server, ca) == rsa_crypto.public_from_private(srv_priv)
    # A certificate's Base64 body is modified, invalidating the certificate.
    forged = server.replace("-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nX", 1)
    try:
        pki.verify_server_certificate(forged, ca)
        raise AssertionError("Tampered certificate accepted!")
    except ValueError:
        pass
    print("PASS: CA trust, server identity and certificate forgery rejection")

    message = b"PAY:2500.50"
    signature = rsa_crypto.sign(message, cli_priv)
    public = rsa_crypto.public_from_private(cli_priv)
    assert rsa_crypto.verify(message, signature, public)
    assert not rsa_crypto.verify(b"PAY:9999", signature, public)
    print("PASS: RSA-PSS signatures and tampering rejection")

    a, A = dhe.generate_pair()
    b, B = dhe.generate_pair()
    shared_a = dhe.shared_secret(a, B)
    shared_b = dhe.shared_secret(b, A)
    assert shared_a == shared_b
    c2s1, s2c1 = dhe.derive_keys(shared_a, b"client_random_123", b"server_random_123", b"T" * 32)
    c2s2, s2c2 = dhe.derive_keys(shared_b, b"client_random_123", b"server_random_123", b"T" * 32)
    assert (c2s1, s2c1) == (c2s2, s2c2) and c2s1 != s2c1
    try:
        dhe.shared_secret(a, "1")
        raise AssertionError("Invalid DH public accepted")
    except ValueError:
        pass
    print("PASS: ephemeral DH, invalid public rejection, HKDF, separate directional keys")

    for value in [b"", b"TRANSFER", b"PAY:2500.50", b"A" * 4096]:
        nonce, cipher, tag = aes_gcm.encrypt(c2s1, value, b"metadata")
        assert aes_gcm.decrypt(c2s2, nonce, cipher, tag, b"metadata") == value
        if value:
            tampered = bytes([cipher[0] ^ 1]) + cipher[1:]
            try:
                aes_gcm.decrypt(c2s2, nonce, tampered, tag, b"metadata")
                raise AssertionError("Tampered GCM ciphertext accepted")
            except ValueError:
                pass
    print("PASS: AES-256-GCM lengths, no padding and tamper rejection")
    print("All cryptographic unit tests passed.")


if __name__ == "__main__":
    run()
