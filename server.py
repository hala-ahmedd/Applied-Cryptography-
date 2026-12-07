"""Milestone 3 banking server: authenticated DHE and verified transaction signing."""

from datetime import datetime, timezone
import socket
import select
import threading

import handshake
import pki
import protocol
import rsa_crypto

HOST = "127.0.0.1"
PORT = 5000
MAX_TRANSACTION_BYTES = 4096
IDLE_SESSION_TIMEOUT = 300  # Allow five minutes to type the next transaction.


def validate_transaction(payload, trusted_clients, used_ids):
    """Verify signatory and exact signed transaction before accepting anything."""
    try:
        if payload.get("type") != "signed_transaction":
            return False, "Expected signed transaction."
        txn = payload["transaction"]
        if not isinstance(txn, dict) or txn.get("type") != "transaction":
            return False, "Malformed transaction."
        if set(txn) != {"type", "sender_id", "transaction_id", "timestamp", "message"}:
            return False, "Unexpected transaction fields."
        client_id = txn["sender_id"]
        if not isinstance(client_id, str) or client_id not in trusted_clients:
            return False, "Unauthorized signatory."
        message = txn["message"]
        if not isinstance(message, str) or not message.strip():
            return False, "Empty or invalid transaction message."
        if len(message.encode("utf-8")) > MAX_TRANSACTION_BYTES:
            return False, "Transaction too long."
        txn_id = txn["transaction_id"]
        if not isinstance(txn_id, str) or len(txn_id) != 32 or any(c not in "0123456789abcdef" for c in txn_id):
            return False, "Invalid transaction identifier."
        if txn_id in used_ids:
            return False, "Replay detected: transaction already processed."
        timestamp = datetime.fromisoformat(txn["timestamp"])
        if timestamp.tzinfo is None:
            return False, "Transaction timestamp must include timezone."
        age = abs((datetime.now(timezone.utc) - timestamp).total_seconds())
        if age > 300:
            return False, "Expired or future transaction timestamp."
        signature = protocol.b64decode(payload["signature"])
        signed_bytes = b"M3 signed transaction v1:" + pki.canonical(txn)
        if not rsa_crypto.verify(signed_bytes, signature, trusted_clients[client_id]):
            return False, "RSA signature verification FAILED."
        used_ids.add(txn_id)
        return True, f"Verified signatory {client_id}: {message}"
    except (KeyError, ValueError, TypeError, OverflowError):
        return False, "Malformed or invalid signed transaction."


def handle_connection(sock, server_private, server_certificate, trusted_clients, used_ids):
    sock.settimeout(5)
    session = handshake.server_handshake(sock, server_private, server_certificate)
    print("Signed DH handshake completed; AES-256-GCM active.")
    while True:
        # Wait for a transaction to START without applying the five-second packet
        # deadline while the person is still typing at the client terminal.
        # Once bytes arrive, session.receive() retains the original five-second
        # deadline to receive the complete length-prefixed message.
        readable, _, _ = select.select([sock], [], [], IDLE_SESSION_TIMEOUT)
        if not readable:
            print("Idle session closed after five minutes without a transaction.")
            return
        try:
            payload = session.receive(sock)
        except ConnectionError:
            return
        good, message = validate_transaction(payload, trusted_clients, used_ids)
        if good:
            print("ACCEPTED:", message)
        else:
            print("REJECTED:", message)
        session.send(sock, {"type": "receipt", "status": "ACCEPTED" if good else "REJECTED",
                            "message": message})


def run_server(host=HOST, port=PORT, stop_event=None):
    server_private = pki.load_json(pki.KEYS / "server_private.json")
    server_cert = pki.load_pem(pki.CERTS / "server_cert.pem")
    trusted_clients = pki.load_json(pki.TRUST / "authorized_clients.json")
    used_ids = set()  # In-memory replay protection (not persistent across restarts).
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(5)
        listener.settimeout(0.3)
        print(f"Legacy Bank Milestone 3 server listening at {host}:{listener.getsockname()[1]}")
        while stop_event is None or not stop_event.is_set():
            try:
                sock, addr = listener.accept()
            except socket.timeout:
                continue
            with sock:
                print("Connected:", addr)
                try:
                    handle_connection(sock, server_private, server_cert, trusted_clients, used_ids)
                except (OSError, ValueError, KeyError, ConnectionError) as exc:
                    print("Connection rejected/closed:", exc)
                print("Ready for next client.")


def main():
    try:
        run_server()
    except FileNotFoundError:
        print("PKI files missing. Run: python pki_setup.py")
    except KeyboardInterrupt:
        print("\nServer stopped.")
    except OSError as exc:
        print("Server error:", exc)


if __name__ == "__main__":
    main()
