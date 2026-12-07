import json
import socket
import threading
import time
from pathlib import Path

import client
import dhe
import handshake
import pki
import protocol
import rsa_crypto
import server


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def connect_ready(port):
    for _ in range(30):
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.settimeout(5)
            return sock
        except ConnectionRefusedError:
            time.sleep(0.1)
    raise AssertionError("Server did not begin listening.")


def test_mitm_handshake_rejected(trusted_root):
    client_side, fake_server_side = socket.socketpair()
    def adversary():
        try:
            protocol.receive_packet(fake_server_side)
            _, fake_dh = dhe.generate_pair()
            fake_response = {
                "type": "server_hello", "version": 1,
                "nonce": "11" * 16, "dh_public": fake_dh,
                "certificate": pki.load_pem(pki.CERTS / "server_cert.pem"),
                "signature": protocol.b64encode(b"\x00" * 256),
            }
            protocol.send_packet(fake_server_side, fake_response)
        finally:
            fake_server_side.close()
    attacker = threading.Thread(target=adversary)
    attacker.start()
    try:
        try:
            handshake.client_handshake(client_side, trusted_root)
            raise AssertionError("Forged server DH signature was accepted.")
        except ValueError as exc:
            assert "signature" in str(exc).lower()
        print("PASS: forged server DH key/signature rejected")
    finally:
        client_side.close()
        attacker.join(timeout=2)


def run():
    root = pki.load_pem(pki.TRUST / "ca_root.pem")
    client_private = pki.load_json(pki.KEYS / "client_private.json")
    test_mitm_handshake_rejected(root)
    port = free_port()
    stop = threading.Event()
    worker = threading.Thread(target=server.run_server,
                              args=("127.0.0.1", port, stop), daemon=True)
    worker.start()
    try:
        with connect_ready(port) as sock:
            session = handshake.client_handshake(sock, root)
            original_send_key = session.send_key
            original_receive_key = session.receive_key
            print("PASS: CA verified + signed DH handshake + key confirmation")
            for msg in ["TRANSFER", "TRANSFERTRANSFER", "PAY:2500.50"]:
                receipt = client.send_transaction(sock, session, msg, client_private)
                assert receipt["status"] == "ACCEPTED", receipt
            session = client.rotate_if_needed(sock, session, root)
            assert session.epoch == 1
            assert session.send_key != original_send_key
            assert session.receive_key != original_receive_key
            print("PASS: authenticated key rotation during the same TCP connection")
            for msg in ["PAY100", "你好 bank", "Hello after rekey"]:
                receipt = client.send_transaction(sock, session, msg, client_private)
                assert receipt["status"] == "ACCEPTED", receipt
            print("PASS: transactions continue successfully after rekey")
            session = client.rotate_if_needed(sock, session, root)
            assert session.epoch == 2

            replay = client.create_signed_transaction("PAY:2500.50", client_private)
            session.send(sock, replay)
            assert session.receive(sock)["status"] == "ACCEPTED"
            session.transactions_since_rekey += 1
            session.send(sock, replay)
            assert session.receive(sock)["status"] == "REJECTED"
            session.transactions_since_rekey += 1
            print("PASS: duplicate signed transaction rejected")

            bad = client.create_signed_transaction("TRANSFER", client_private)
            bad["transaction"]["message"] = "TRANSFER 9999"
            session.send(sock, bad)
            assert session.receive(sock)["status"] == "REJECTED"
            session.transactions_since_rekey += 1
            print("PASS: altered signed transaction rejected")
            session = client.rotate_if_needed(sock, session, root)

            unauthorized = client.create_signed_transaction("TRANSFER", client_private, "unknown-client")
            session.send(sock, unauthorized)
            assert session.receive(sock)["status"] == "REJECTED"
            print("PASS: unauthorized signatory rejected")

        with connect_ready(port) as sock:
            again = handshake.client_handshake(sock, root)
            assert again.send_key != original_send_key
            assert again.receive_key != original_receive_key
            assert again.send_key != again.receive_key
            receipt = client.send_transaction(sock, again, "TRANSFER", client_private)
            assert receipt["status"] == "ACCEPTED"
            print("PASS: independent connections derive different directional session keys")

        with connect_ready(port) as sock:
            guarded = handshake.client_handshake(sock, root)
            for msg in ["TRANSFER", "PAY100", "TRANSFERTRANSFER"]:
                receipt = client.send_transaction(sock, guarded, msg, client_private)
                assert receipt["status"] == "ACCEPTED"
            fourth = client.create_signed_transaction("SHOULD_REQUIRE_REKEY", client_private)
            guarded.send(sock, fourth)
            try:
                guarded.receive(sock)
                raise AssertionError("Server accepted a fourth transaction without rekeying.")
            except (ConnectionError, OSError, ValueError):
                pass
            print("PASS: server enforces key rotation before a fourth transaction")

        with connect_ready(port) as sock:
            again = handshake.client_handshake(sock, root)
            broken = {"type": "secure", "seq": again.send_sequence,
                      "ciphertext": "AA==", "tag": "AAAAAAAAAAAAAAAAAAAAAA=="}
            protocol.send_packet(sock, broken)
            sock.settimeout(3)
            try:
                protocol.receive_packet(sock)
                raise AssertionError("Tampered GCM ciphertext accepted")
            except (ConnectionError, OSError):
                pass
            print("PASS: tampered AES-GCM packet rejected")

        with connect_ready(port) as sock:
            handshake.client_handshake(sock, root)
            log_path = Path(server.__file__).resolve().parent / "logs" / "transactions.jsonl"
            original_log = log_path.read_text(encoding="utf-8")
            lines = original_log.splitlines()
            changed = json.loads(lines[0])
            changed["message"] = "UNAUTHORISED HISTORY CHANGE"
            lines[0] = json.dumps(changed)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            sock.settimeout(4)
            try:
                protocol.receive_packet(sock)
                raise AssertionError("Server did not close after detecting log tampering.")
            except (ConnectionError, OSError, ValueError):
                pass
            worker.join(timeout=3)
            assert not worker.is_alive()
            log_path.write_text(original_log, encoding="utf-8")
            print("PASS: server detected log tampering while connected and stopped with an alert")

        print("All Milestone 3 and 4 integration tests passed.")
    finally:
        stop.set()
        worker.join(timeout=3)


if __name__ == "__main__":
    run()
