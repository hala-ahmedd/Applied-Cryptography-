import json

import crypto_audit


def run():
    path, payload = crypto_audit.create_certificate()
    assert payload["result"] == "PASS", payload["findings"]
    valid, _ = crypto_audit.verify_certificate(path)
    assert valid
    print("PASS: algorithm audit and signed certificate verification")

    document = json.loads(path.read_text(encoding="utf-8"))
    document["payload"]["result"] = "FAIL"
    tampered = path.parent / "tampered_audit_certificate.json"
    tampered.write_text(json.dumps(document), encoding="utf-8")
    valid, _ = crypto_audit.verify_certificate(tampered)
    assert not valid
    tampered.unlink()
    print("PASS: altered audit certificate rejected")

    source_file = crypto_audit.ROOT / "client.py"
    original_source = source_file.read_bytes()
    try:
        source_file.write_bytes(original_source + b"\n")
        valid, _ = crypto_audit.verify_certificate(path)
        assert not valid
        print("PASS: certificate rejected after source code changes")
    finally:
        source_file.write_bytes(original_source)

    probe = crypto_audit.ROOT / "audit_probe.py"
    try:
        probe.write_text("import hashlib\nhashlib." + "md" + "5(b'x')\n", encoding="utf-8")
        _, findings = crypto_audit.scan_source()
        assert any("Forbidden" in item for item in findings)
        print("PASS: audit detects a forbidden hash API in a newly added Python file")
    finally:
        if probe.exists():
            probe.unlink()

    try:
        probe.write_text('legacy = "' + "D" + "ES" + '"\n', encoding="utf-8")
        _, findings = crypto_audit.scan_source()
        assert any("Forbidden algorithm label" in item for item in findings)
        print("PASS: audit detects a legacy encryption algorithm label")
    finally:
        if probe.exists():
            probe.unlink()

    try:
        probe.write_text("import " + "Crypto" + "\n", encoding="utf-8")
        _, findings = crypto_audit.scan_source()
        assert any("Non-standard Python dependency" in item for item in findings)
        print("PASS: audit detects a third-party cryptographic package")
    finally:
        if probe.exists():
            probe.unlink()

    print("All algorithm-audit tests passed.")


if __name__ == "__main__":
    run()
