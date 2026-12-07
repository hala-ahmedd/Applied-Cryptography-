from datetime import datetime, timezone
import socket
import uuid

import handshake
import pki
import protocol
import rsa_crypto

HOST = "127.0.0.1"
PORT = 5000
MAX_MESSAGE_BYTES = 4096
REKEY_AFTER_TRANSACTIONS = 3


def create_signed_transaction(message, client_private, client_id=pki.CLIENT_NAME):
    if not isinstance(message, str) or not message.strip():
        raise ValueError("Transaction must contain text.")
    if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise ValueError("Transaction must be no more than 4096 UTF-8 bytes.")
    transaction = {
        "type": "transaction",
        "sender_id": client_id,
        "transaction_id": uuid.uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "message": message,
    }
    signature = rsa_crypto.sign(
        b"M3 signed transaction v1:" + pki.canonical(transaction), client_private
    )
    return {"type": "signed_transaction", "transaction": transaction,
            "signature": protocol.b64encode(signature)}


def send_transaction(sock, session, message, client_private, client_id=pki.CLIENT_NAME):
    payload = create_signed_transaction(message, client_private, client_id)
    session.send(sock, payload)
    reply = session.receive(sock)
    if reply.get("type") != "receipt":
        raise ValueError("Server did not send a valid receipt.")
    session.transactions_since_rekey += 1
    return reply


def rotate_if_needed(sock, session, trusted_root):
    if session.transactions_since_rekey >= REKEY_AFTER_TRANSACTIONS:
        old_send = protocol.key_fingerprint(session.send_key)
        old_receive = protocol.key_fingerprint(session.receive_key)
        print(f"Key rotation required after {session.transactions_since_rekey} transactions.")
        new_session = handshake.client_rekey(sock, session, trusted_root)
        new_send = protocol.key_fingerprint(new_session.send_key)
        new_receive = protocol.key_fingerprint(new_session.receive_key)
        print(f"Client send-key fingerprint: {old_send} -> {new_send}")
        print(f"Client receive-key fingerprint: {old_receive} -> {new_receive}")
        print(f"PASS: session keys rotated; connection continues (epoch {new_session.epoch}).")
        return new_session
    return session


def ask_transaction():
    while True:
        try:
            message = input("\nEnter banking transaction (or 'quit'): ").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if message.lower() in ("quit", "exit"):
            return None
        if not message:
            print("Error: transaction cannot be empty. Try again.")
            continue
        if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
            print("Error: transaction exceeds 4096 bytes. Try again.")
            continue
        return message


def run_client(host=HOST, port=PORT):
    trusted_root = pki.load_pem(pki.TRUST / "ca_root.pem")
    private = pki.load_json(pki.KEYS / "client_private.json")
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        print("Connected to Legacy Bank server.")
        session = handshake.client_handshake(sock, trusted_root)
        print("Trusted CA and server RSA signature: VERIFIED")
        print("Fresh DHE session established; AES-256-GCM enabled.")
        print(f"Automatic authenticated key rotation: every {REKEY_AFTER_TRANSACTIONS} transactions.")
        print("Messages require NO padding. Every transaction receives an RSA signature.")
        while True:
            text = ask_transaction()
            if text is None:
                break
            session = rotate_if_needed(sock, session, trusted_root)
            receipt = send_transaction(sock, session, text, private)
            print(f"Server result: {receipt['status']}")
            print(receipt.get("message", ""))


def main():
    try:
        run_client()
    except FileNotFoundError:
        print("PKI files missing. Run: python pki_setup.py")
    except (OSError, ConnectionError, ValueError, KeyError) as exc:
        print("Client stopped safely:", exc)
        print("If authentication failed, the transaction was not accepted as trusted.")


if __name__ == "__main__":
    main()
