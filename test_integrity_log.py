import json
import tempfile

import integrity_log
import pki
import rsa_crypto


def run():
    private = pki.load_json(pki.KEYS / "server_private.json")
    public = rsa_crypto.public_from_private(private)
    with tempfile.TemporaryDirectory() as folder:
        log = integrity_log.IntegrityLog(private, public, folder=folder, initialize=True)
        log.append("txn-001", "client-001", "ACCEPTED", "TRANSFER")
        log.append("txn-002", "client-001", "ACCEPTED", "PAY:2500.50")
        valid, message = log.verify()
        assert valid and "2 transaction records" in message
        print("PASS: valid hash chain and signed checkpoint")

        lines = log.log_path.read_text(encoding="utf-8").splitlines()
        changed = json.loads(lines[0])
        changed["message"] = "PAY:999999"
        lines[0] = json.dumps(changed)
        log.log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        valid, message = log.verify()
        assert not valid
        print("PASS: edited historical transaction detected:", message)

    with tempfile.TemporaryDirectory() as folder:
        log = integrity_log.IntegrityLog(private, public, folder=folder, initialize=True)
        log.append("txn-003", "client-001", "ACCEPTED", "TRANSFER")
        checkpoint = json.loads(log.checkpoint_path.read_text(encoding="utf-8"))
        checkpoint["payload"]["head_hash"] = "f" * 64
        log.checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")
        valid, message = log.verify()
        assert not valid
        print("PASS: altered signed checkpoint detected:", message)

    with tempfile.TemporaryDirectory() as folder:
        log = integrity_log.IntegrityLog(private, public, folder=folder, initialize=True)
        log.append("txn-004", "client-001", "ACCEPTED", "TRANSFER")
        log.log_path.unlink()
        try:
            integrity_log.IntegrityLog(private, public, folder=folder, initialize=True)
            raise AssertionError("Deleted transaction log was silently recreated.")
        except integrity_log.IntegrityError:
            print("PASS: deleted transaction history detected; it is not silently recreated")

    with tempfile.TemporaryDirectory() as folder:
        log = integrity_log.IntegrityLog(private, public, folder=folder, initialize=True)
        log.marker_path.write_text("modified marker\n", encoding="utf-8")
        valid, message = log.verify()
        assert not valid and "marker" in message.lower()
        print("PASS: modified initialization marker detected")

    with tempfile.TemporaryDirectory() as folder:
        log = integrity_log.IntegrityLog(private, public, folder=folder, initialize=True)
        log.append("txn-005", "client-001", "ACCEPTED", "TRANSFER")
        log.log_path.unlink()
        log.checkpoint_path.unlink()
        log.marker_path.unlink()
        try:
            integrity_log.IntegrityLog(private, public, folder=folder)
            raise AssertionError("A completely deleted log was silently recreated.")
        except integrity_log.IntegrityError:
            print("PASS: complete log/checkpoint deletion detected; no silent reset")

    print("All transaction integrity-log tests passed.")


if __name__ == "__main__":
    run()
