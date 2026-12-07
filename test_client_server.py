"""Automated local integration and attack-rejection tests (no external packages)."""

import socket
import threading
import time

import client
import dhe
import rsa_crypto
import handshake
import pki
import protocol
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
    """Adversary sends a valid cert but a forged DH handshake signature."""
    client_side, fake_server_side = socket.socketpair()
    errors = []

    def adversary():
        try:
            hello = protocol.receive_packet(fake_server_side)
            _, fake_dh = dhe.generate_pair()
            fake_response = {
                "type": "server_hello", "version": 1,
                "nonce": "11" * 16, "dh_public": fake_dh,
                "certificate": pki.load_pem(pki.CERTS / "server_cert.pem"),
                "signature": protocol.b64encode(b"\x00" * 256),
            }
            protocol.send_packet(fake_server_side, fake_response)
        except (OSError, ValueError) as exc:
            errors.append(exc)
        finally:
            fake_server_side.close()

    attacker = threading.Thread(target=adversary)
    attacker.start()
    try:
        try:
            handshake.client_handshake(client_side, trusted_root)
            raise AssertionError("MITM server accepted without valid signed DH")
        except ValueError as exc:
            assert "signature" in str(exc).lower(), str(exc)
        print("PASS: forged server DH key / signature rejected before key establishment")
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
            print("PASS: CA verified + signed DH handshake + key confirmation")
            for msg in ["TRANSFER", "TRANSFERTRANSFER", "PAY:2500.50", "PAY100", "你好 bank"]:
                receipt = client.send_transaction(sock, session, msg, client_private)
                assert receipt["status"] == "ACCEPTED", receipt
            print("PASS: five authenticated transactions, multiple lengths and UTF-8 input")

            # Same transaction ID with a valid signature, but sent twice: second must fail.
            payload = client.create_signed_transaction("PAY:2500.50", client_private)
            session.send(sock, payload)
            assert session.receive(sock)["status"] == "ACCEPTED"
            session.send(sock, payload)
            assert session.receive(sock)["status"] == "REJECTED"
            print("PASS: duplicate signed transaction rejected")

            bad = client.create_signed_transaction("TRANSFER", client_private)
            bad["transaction"]["message"] = "TRANSFER 9999"
            session.send(sock, bad)
            assert session.receive(sock)["status"] == "REJECTED"
            print("PASS: altered signed transaction rejected")

            unauthorized = client.create_signed_transaction("TRANSFER", client_private, "unknown-client")
            session.send(sock, unauthorized)
            assert session.receive(sock)["status"] == "REJECTED"
            print("PASS: unauthorized signer rejected")

        with connect_ready(port) as sock:
            again = handshake.client_handshake(sock, root)
            assert again.send_key != session.send_key
            assert again.receive_key != session.receive_key
            receipt = client.send_transaction(sock, again, "TRANSFER", client_private)
            assert receipt["status"] == "ACCEPTED"
            print("PASS: new connection generates different ephemeral session")

        with connect_ready(port) as sock:
            again = handshake.client_handshake(sock, root)
            # Malformed AES-GCM tag: server should close the connection.
            broken = {"type": "secure", "seq": again.send_sequence,
                      "ciphertext": "AA==", "tag": "AAAAAAAAAAAAAAAAAAAAAA=="}
            protocol.send_packet(sock, broken)
            sock.settimeout(3)
            try:
                protocol.receive_packet(sock)
                raise AssertionError("Tampered GCM packet accepted")
            except (ConnectionError, OSError):
                pass
            print("PASS: tampered authenticated ciphertext closes connection")

        print("All Milestone 3 integration tests passed.")
    finally:
        stop.set()
        worker.join(timeout=2)


if __name__ == "__main__":
    run()
