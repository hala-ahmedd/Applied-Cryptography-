"""Regression test: an interactive user can pause >5 s after the handshake."""
import socket
import threading
import time

import client
import handshake
import pki
import server


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run():
    port = free_port()
    stop = threading.Event()
    worker = threading.Thread(
        target=server.run_server,
        args=("127.0.0.1", port, stop), daemon=True,
    )
    worker.start()
    try:
        for attempt in range(50):
            try:
                sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        else:
            raise AssertionError("Server did not start")
        with sock:
            sock.settimeout(5)
            session = handshake.client_handshake(
                sock, pki.load_pem(pki.TRUST / "ca_root.pem")
            )
            print("Handshake completed. Simulating a user typing for 7 seconds...")
            time.sleep(7)
            receipt = client.send_transaction(
                sock,
                session,
                "TRANSFER",
                pki.load_json(pki.KEYS / "client_private.json"),
            )
            assert receipt["status"] == "ACCEPTED", receipt
            print("PASS: transaction accepted after 7 seconds of idle typing")
    finally:
        stop.set()
        worker.join(timeout=3)


if __name__ == "__main__":
    run()
