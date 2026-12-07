"""Server-authenticated signed ephemeral DH handshake and key confirmation."""

import hashlib
import re
import secrets

import dhe
import pki
import protocol
import rsa_crypto


def _parse_nonce(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{32}", value) is None:
        raise ValueError("Invalid handshake nonce.")
    return bytes.fromhex(value)


def _signed_handshake(client_hello, server_hello_without_signature):
    return b"M3 signed DH handshake v1:" + pki.canonical({
        "client_hello": client_hello, "server_hello": server_hello_without_signature
    })


def _transcript_hash(signed_data, signature):
    return hashlib.sha256(signed_data + signature).digest()


def client_handshake(sock, trusted_ca_root):
    """Authenticate the server before deriving and accepting session keys."""
    own_private, own_public = dhe.generate_pair()
    client_hello = {"type": "client_hello", "version": 1,
                    "nonce": secrets.token_hex(16), "dh_public": own_public}
    protocol.send_packet(sock, client_hello)

    reply = protocol.receive_packet(sock)
    if reply.get("type") != "server_hello" or reply.get("version") != 1:
        raise ValueError("Unexpected server handshake response.")
    server_nonce = _parse_nonce(reply.get("nonce"))
    if not isinstance(reply.get("certificate"), str):
        raise ValueError("No valid server certificate.")
    public_key = pki.verify_server_certificate(reply["certificate"], trusted_ca_root)
    signature = protocol.b64decode(reply.get("signature"))
    unsigned = {k: v for k, v in reply.items() if k != "signature"}
    signed_data = _signed_handshake(client_hello, unsigned)
    if not rsa_crypto.verify(signed_data, signature, public_key):
        raise ValueError("Server DH signature verification failed (possible MITM).")

    shared = dhe.shared_secret(own_private, reply.get("dh_public"))
    transcript = _transcript_hash(signed_data, signature)
    client_to_server, server_to_client = dhe.derive_keys(
        shared, bytes.fromhex(client_hello["nonce"]), server_nonce, transcript
    )
    session = protocol.SecureSession(client_to_server, server_to_client,
                                     "client_to_server", "server_to_client", transcript)
    session.send(sock, {"type": "finished", "side": "client"})
    response = session.receive(sock)
    if response != {"type": "finished", "side": "server"}:
        raise ValueError("Server session-key confirmation failed.")
    return session


def server_handshake(sock, server_private, server_cert):
    """Create fresh DH keys on EACH connection, signed by the server RSA identity."""
    hello = protocol.receive_packet(sock)
    if hello.get("type") != "client_hello" or hello.get("version") != 1:
        raise ValueError("Unexpected client handshake message.")
    client_nonce = _parse_nonce(hello.get("nonce"))
    own_private, own_public = dhe.generate_pair()
    shared = dhe.shared_secret(own_private, hello.get("dh_public"))
    reply = {"type": "server_hello", "version": 1,
             "nonce": secrets.token_hex(16), "dh_public": own_public,
             "certificate": server_cert}
    signed_data = _signed_handshake(hello, reply)
    signature = rsa_crypto.sign(signed_data, server_private)
    protocol.send_packet(sock, {**reply, "signature": protocol.b64encode(signature)})

    transcript = _transcript_hash(signed_data, signature)
    client_to_server, server_to_client = dhe.derive_keys(
        shared, client_nonce, bytes.fromhex(reply["nonce"]), transcript
    )
    session = protocol.SecureSession(server_to_client, client_to_server,
                                     "server_to_client", "client_to_server", transcript)
    confirmation = session.receive(sock)
    if confirmation != {"type": "finished", "side": "client"}:
        raise ValueError("Client session-key confirmation failed.")
    session.send(sock, {"type": "finished", "side": "server"})
    return session
