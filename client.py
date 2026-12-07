"""Milestone 3 banking client: signed DHE, AES-256-GCM, signed transactions."""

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


def create_signed_transaction(message, client_private, client_id=pki.CLIENT_NAME):
    """Sign ALL transaction fields, not merely the displayed message."""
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
    return reply


def ask_transaction():
    """Input loop: invalid input is corrected by entering a new value."""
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
        print("Messages require NO padding. Each transaction receives an RSA signature.")
        while True:
            text = ask_transaction()
            if text is None:
                break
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
        print("If the error was authentication-related, the transaction was NOT sent as trusted.")


if __name__ == "__main__":
    main()
