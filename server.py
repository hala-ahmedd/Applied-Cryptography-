from datetime import datetime, timezone
import select
import socket
import time
import uuid

import handshake
import integrity_log
import pki
import protocol
import rsa_crypto

HOST = "127.0.0.1"
PORT = 5000
MAX_TRANSACTION_BYTES = 4096
IDLE_SESSION_TIMEOUT = 300
REKEY_AFTER_TRANSACTIONS = 3
INTEGRITY_POLL_INTERVAL = 1.0


def validate_transaction(payload, trusted_clients, used_ids):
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


def _log_transaction(log, payload, status, result_message):
    txn = payload.get("transaction", {}) if isinstance(payload, dict) else {}
    if not isinstance(txn, dict):
        txn = {}
    transaction_id = txn.get("transaction_id") or uuid.uuid4().hex
    sender_id = txn.get("sender_id") or "unknown"
    message = txn.get("message")
    if not isinstance(message, str) or not message:
        message = result_message
    log.append(transaction_id, sender_id, status, message)


def handle_connection(sock, server_private, server_certificate, trusted_clients, used_ids, log):
    sock.settimeout(5)
    session = handshake.server_handshake(sock, server_private, server_certificate)
    print("Signed DH handshake completed; AES-256-GCM active.")
    idle_deadline = time.monotonic() + IDLE_SESSION_TIMEOUT
    while True:
        valid, detail = log.verify()
        if not valid:
            print("ALERT: TRANSACTION LOG INTEGRITY FAILURE:", detail)
            raise integrity_log.IntegrityError(detail)
        remaining = idle_deadline - time.monotonic()
        if remaining <= 0:
            print("Idle session closed after five minutes without a transaction.")
            return
        readable, _, _ = select.select(
            [sock], [], [], min(INTEGRITY_POLL_INTERVAL, remaining)
        )
        if not readable:
            continue
        try:
            payload = session.receive(sock)
        except ConnectionError:
            return
        idle_deadline = time.monotonic() + IDLE_SESSION_TIMEOUT
        if payload.get("type") == "rekey_request":
            old_send = protocol.key_fingerprint(session.send_key)
            old_receive = protocol.key_fingerprint(session.receive_key)
            session = handshake.server_rekey(sock, session, server_private, server_certificate, payload)
            new_send = protocol.key_fingerprint(session.send_key)
            new_receive = protocol.key_fingerprint(session.receive_key)
            print(f"Server send-key fingerprint: {old_send} -> {new_send}")
            print(f"Server receive-key fingerprint: {old_receive} -> {new_receive}")
            print(f"PASS: authenticated session-key rotation completed (epoch {session.epoch}).")
            continue
        if session.transactions_since_rekey >= REKEY_AFTER_TRANSACTIONS:
            raise ValueError("Session key rotation is required before another transaction.")
        good, message = validate_transaction(payload, trusted_clients, used_ids)
        status = "ACCEPTED" if good else "REJECTED"
        try:
            _log_transaction(log, payload, status, message)
        except integrity_log.IntegrityError as exc:
            print("ALERT: TRANSACTION LOG INTEGRITY FAILURE:", exc)
            raise
        session.transactions_since_rekey += 1
        if good:
            print("ACCEPTED:", message)
        else:
            print("REJECTED:", message)
        session.send(sock, {"type": "receipt", "status": status, "message": message})


def run_server(host=HOST, port=PORT, stop_event=None):
    server_private = pki.load_json(pki.KEYS / "server_private.json")
    server_public = rsa_crypto.public_from_private(server_private)
    server_cert = pki.load_pem(pki.CERTS / "server_cert.pem")
    trusted_clients = pki.load_json(pki.TRUST / "authorized_clients.json")
    used_ids = set()
    log = integrity_log.IntegrityLog(server_private, server_public)
    valid, detail = log.verify()
    if not valid:
        print("ALERT: TRANSACTION LOG INTEGRITY FAILURE:", detail)
        raise integrity_log.IntegrityError(detail)
    print("PASS:", detail)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(5)
        listener.settimeout(INTEGRITY_POLL_INTERVAL)
        print(f"Legacy Bank Milestone 3+4 server listening at {host}:{listener.getsockname()[1]}")
        while stop_event is None or not stop_event.is_set():
            valid, detail = log.verify()
            if not valid:
                print("ALERT: TRANSACTION LOG INTEGRITY FAILURE:", detail)
                return
            try:
                sock, addr = listener.accept()
            except socket.timeout:
                continue
            with sock:
                print("Connected:", addr)
                try:
                    handle_connection(sock, server_private, server_cert, trusted_clients,
                                      used_ids, log)
                except integrity_log.IntegrityError as exc:
                    print("ALERT: TRANSACTION LOG INTEGRITY FAILURE:", exc)
                    print("Server is stopping to prevent further unlogged transactions.")
                    return
                except (OSError, ValueError, KeyError, ConnectionError) as exc:
                    print("Connection rejected/closed:", exc)
                print("Ready for next client.")


def main():
    try:
        run_server()
    except FileNotFoundError:
        print("PKI files missing. Run: python pki_setup.py")
    except integrity_log.IntegrityError as exc:
        print("ALERT: TRANSACTION LOG INTEGRITY FAILURE:", exc)
        print("Server refused to start.")
    except KeyboardInterrupt:
        print("\nServer stopped.")
    except OSError as exc:
        print("Server error:", exc)


if __name__ == "__main__":
    main()
