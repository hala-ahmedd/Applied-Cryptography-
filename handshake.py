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


def _transcript_hash(signed_data, signature):
    return hashlib.sha256(signed_data + signature).digest()


def _signed_handshake(client_hello, server_hello_without_signature):
    return b"M3 signed DH handshake v1:" + pki.canonical({
        "client_hello": client_hello, "server_hello": server_hello_without_signature
    })


def client_handshake(sock, trusted_ca_root):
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
    c2s, s2c = dhe.derive_keys(shared, bytes.fromhex(client_hello["nonce"]),
                               server_nonce, transcript)
    session = protocol.SecureSession(c2s, s2c, "client_to_server", "server_to_client",
                                     transcript, epoch=0, server_public=public_key)
    session.send(sock, {"type": "finished", "side": "client"})
    if session.receive(sock) != {"type": "finished", "side": "server"}:
        raise ValueError("Server session-key confirmation failed.")
    return session


def server_handshake(sock, server_private, server_cert):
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
    c2s, s2c = dhe.derive_keys(shared, client_nonce, bytes.fromhex(reply["nonce"]), transcript)
    session = protocol.SecureSession(s2c, c2s, "server_to_client", "client_to_server",
                                     transcript, epoch=0,
                                     server_public=rsa_crypto.public_from_private(server_private))
    if session.receive(sock) != {"type": "finished", "side": "client"}:
        raise ValueError("Client session-key confirmation failed.")
    session.send(sock, {"type": "finished", "side": "server"})
    return session


def _rekey_signed_data(request, response):
    return b"M3M4 authenticated rekey v1:" + pki.canonical({
        "request": request, "response": response
    })


def client_rekey(sock, old_session, trusted_ca_root):
    target_epoch = old_session.epoch + 1
    private, public = dhe.generate_pair()
    request = {
        "type": "rekey_request",
        "epoch": target_epoch,
        "nonce": secrets.token_hex(16),
        "dh_public": public,
        "previous_transcript_hash": old_session.transcript_hash.hex(),
    }
    old_session.send(sock, request)
    reply = old_session.receive(sock)
    if reply.get("type") != "rekey_response" or reply.get("epoch") != target_epoch:
        raise ValueError("Invalid rekey response.")
    server_nonce = _parse_nonce(reply.get("nonce"))
    server_public = pki.verify_server_certificate(reply.get("certificate"), trusted_ca_root)
    unsigned = {k: v for k, v in reply.items() if k != "signature"}
    signed_data = _rekey_signed_data(request, unsigned)
    signature = protocol.b64decode(reply.get("signature"))
    if not rsa_crypto.verify(signed_data, signature, server_public):
        raise ValueError("Rekey server signature failed; new keys were not accepted.")
    shared = dhe.shared_secret(private, reply.get("dh_public"))
    transcript = _transcript_hash(signed_data, signature)
    c2s, s2c = dhe.derive_keys(shared, bytes.fromhex(request["nonce"]),
                               server_nonce, transcript)
    new_session = protocol.SecureSession(c2s, s2c, "client_to_server", "server_to_client",
                                         transcript, epoch=target_epoch,
                                         server_public=server_public)
    new_session.send(sock, {"type": "rekey_finished", "epoch": target_epoch})
    if new_session.receive(sock) != {"type": "rekey_ack", "epoch": target_epoch}:
        raise ValueError("Server did not confirm the new session keys.")
    return new_session


def server_rekey(sock, old_session, server_private, server_cert, request=None):
    if request is None:
        request = old_session.receive(sock)
    target_epoch = old_session.epoch + 1
    if request.get("type") != "rekey_request" or request.get("epoch") != target_epoch:
        raise ValueError("Unexpected rekey request.")
    if request.get("previous_transcript_hash") != old_session.transcript_hash.hex():
        raise ValueError("Rekey request does not match the active session.")
    client_nonce = _parse_nonce(request.get("nonce"))
    own_private, own_public = dhe.generate_pair()
    shared = dhe.shared_secret(own_private, request.get("dh_public"))
    response = {
        "type": "rekey_response",
        "epoch": target_epoch,
        "nonce": secrets.token_hex(16),
        "dh_public": own_public,
        "certificate": server_cert,
    }
    signed_data = _rekey_signed_data(request, response)
    signature = rsa_crypto.sign(signed_data, server_private)
    old_session.send(sock, {**response, "signature": protocol.b64encode(signature)})
    transcript = _transcript_hash(signed_data, signature)
    c2s, s2c = dhe.derive_keys(shared, client_nonce, bytes.fromhex(response["nonce"]), transcript)
    new_session = protocol.SecureSession(s2c, c2s, "server_to_client", "client_to_server",
                                         transcript, epoch=target_epoch,
                                         server_public=rsa_crypto.public_from_private(server_private))
    if new_session.receive(sock) != {"type": "rekey_finished", "epoch": target_epoch}:
        raise ValueError("Client did not confirm the new session keys.")
    new_session.send(sock, {"type": "rekey_ack", "epoch": target_epoch})
    return new_session
