import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
from datetime import datetime, timezone

import pki
import rsa_crypto

ZERO_HASH = "0" * 64
CHECKPOINT_LABEL = b"Legacy Bank transaction log checkpoint v1:"


class IntegrityError(Exception):
    pass


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


class IntegrityLog:
    def __init__(self, private_key, public_key, folder=None, initialize=False):
        self.folder = Path(folder) if folder else Path(__file__).resolve().parent / "logs"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.log_path = self.folder / "transactions.jsonl"
        if folder is None:
            self.checkpoint_path = pki.TRUST / "transaction_checkpoint.json"
            self.marker_path = pki.TRUST / "transaction_log_initialized"
        else:
            self.checkpoint_path = self.folder / "checkpoint.json"
            self.marker_path = self.folder / "initialized.marker"
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        self.private_key = private_key
        self.public_key = public_key
        state = (self.log_path.exists(), self.checkpoint_path.exists(), self.marker_path.exists())
        if state == (False, False, False):
            if not initialize or self.private_key is None:
                raise IntegrityError("Transaction history is missing; refusing to create a replacement log.")
            self.log_path.touch()
            self._write_checkpoint(0, ZERO_HASH)
            self.marker_path.write_text("Legacy Bank integrity log initialized\n", encoding="utf-8")
        elif state != (True, True, True):
            raise IntegrityError("Transaction log, protected checkpoint, or initialization marker is missing.")

    def _write_checkpoint(self, sequence, head_hash):
        if self.private_key is None:
            raise IntegrityError("Server signing key is required to update the checkpoint.")
        payload = {
            "version": 1,
            "sequence": sequence,
            "head_hash": head_hash,
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        signature = rsa_crypto.sign(CHECKPOINT_LABEL + _json_bytes(payload), self.private_key)
        document = {"payload": payload, "signature": base64.b64encode(signature).decode("ascii")}
        fd, temp_name = tempfile.mkstemp(prefix="checkpoint_", suffix=".tmp", dir=self.checkpoint_path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                json.dump(document, target, sort_keys=True, indent=2)
                target.write("\n")
                target.flush()
                os.fsync(target.fileno())
            os.replace(temp_name, self.checkpoint_path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)

    def verify(self):
        try:
            previous = ZERO_HASH
            sequence = 0
            if not self.log_path.is_file() or not self.checkpoint_path.is_file() or not self.marker_path.is_file():
                return False, "Transaction log, protected checkpoint, or initialization marker is missing."
            marker = self.marker_path.read_text(encoding="utf-8")
            if marker != "Legacy Bank integrity log initialized\n":
                return False, "Transaction-log initialization marker was modified."
            with self.log_path.open("r", encoding="utf-8") as source:
                for line in source:
                    if not line.strip():
                        return False, "Blank line found in transaction log."
                    record = json.loads(line)
                    expected_fields = {"sequence", "timestamp", "transaction_id", "sender_id",
                                       "status", "message", "previous_hash", "record_hash"}
                    if set(record) != expected_fields:
                        return False, "Unexpected transaction-log fields."
                    sequence += 1
                    if record["sequence"] != sequence or record["previous_hash"] != previous:
                        return False, f"Broken hash-chain link at record {sequence}."
                    unsigned = {key: value for key, value in record.items() if key != "record_hash"}
                    calculated = hashlib.sha256(_json_bytes(unsigned)).hexdigest()
                    if calculated != record["record_hash"]:
                        return False, f"Record {sequence} was modified."
                    previous = calculated

            with self.checkpoint_path.open("r", encoding="utf-8") as source:
                checkpoint = json.load(source)
            payload = checkpoint["payload"]
            signature = base64.b64decode(checkpoint["signature"], validate=True)
            if not rsa_crypto.verify(CHECKPOINT_LABEL + _json_bytes(payload), signature, self.public_key):
                return False, "Signed checkpoint signature is invalid."
            if payload.get("version") != 1:
                return False, "Unsupported checkpoint version."
            if payload.get("sequence") != sequence or payload.get("head_hash") != previous:
                return False, "Transaction log does not match the signed checkpoint."
            return True, f"Integrity verified: {sequence} transaction records."
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            return False, "Could not verify transaction log: " + str(exc)

    def append(self, transaction_id, sender_id, status, message):
        valid, detail = self.verify()
        if not valid:
            raise IntegrityError(detail)
        previous = ZERO_HASH
        sequence = 0
        with self.log_path.open("r", encoding="utf-8") as source:
            for line in source:
                record = json.loads(line)
                sequence = record["sequence"]
                previous = record["record_hash"]
        unsigned = {
            "sequence": sequence + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "transaction_id": str(transaction_id)[:128],
            "sender_id": str(sender_id)[:128],
            "status": str(status)[:32],
            "message": str(message)[:4096],
            "previous_hash": previous,
        }
        record = dict(unsigned)
        record["record_hash"] = hashlib.sha256(_json_bytes(unsigned)).hexdigest()
        with self.log_path.open("a", encoding="utf-8") as target:
            target.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
            target.flush()
            os.fsync(target.fileno())
        self._write_checkpoint(record["sequence"], record["record_hash"])
        valid, detail = self.verify()
        if not valid:
            raise IntegrityError(detail)
        return record["record_hash"]
