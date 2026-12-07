import ast
import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import re
import sys

import pki
import rsa_crypto

ROOT = Path(__file__).resolve().parent
EXCLUDED_DIRECTORIES = {".git", ".venv", "venv", "__pycache__", "build", "dist"}
APPROVED_ALGORITHMS = [
    "AES-256-GCM",
    "RSA-PSS with SHA-256",
    "Ephemeral Diffie-Hellman",
    "HKDF-SHA-256",
    "SHA-256 hash chain",
    "HMAC-SHA-256",
]
FORBIDDEN_WORDS = re.compile(
    r"\b(DES|3DES|TRIPLE[_ -]?DES|MD5|SHA-?1|ECB|RC4|RC2|BLOWFISH)\b",
    re.IGNORECASE,
)
FORBIDDEN_ATTRIBUTES = {
    "md5", "sha1", "des", "tripledes", "triple_des", "ecb", "mode_ecb",
    "rc4", "rc2", "blowfish",
}
CERTIFICATE_LABEL = b"Legacy Bank No-Outdated-Crypto Audit v1:"


def source_files():
    files = []
    for path in ROOT.rglob("*.py"):
        relative = path.relative_to(ROOT)
        if any(part in EXCLUDED_DIRECTORIES for part in relative.parts):
            continue
        files.append(path)
    return sorted(files)


def _module_from_name(name):
    return name.split(".")[0] if name else ""


def scan_source():
    files = source_files()
    project_modules = {path.stem for path in files}
    findings = []
    hashes = []

    for path in files:
        filename = path.relative_to(ROOT).as_posix()
        raw = path.read_bytes()
        hashes.append({
            "file": filename,
            "sha256": hashlib.sha256(raw).hexdigest(),
        })

        try:
            tree = ast.parse(raw.decode("utf-8"), filename=filename)
        except (SyntaxError, UnicodeDecodeError) as exc:
            findings.append(f"Cannot parse {filename}: {exc}")
            continue

        for node in ast.walk(tree):
            imported = []
            if isinstance(node, ast.Import):
                imported.extend(_module_from_name(item.name) for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.append(_module_from_name(node.module))

            for module in imported:
                if module and module not in sys.stdlib_module_names and module not in project_modules:
                    findings.append(f"Non-standard Python dependency in {filename}: {module}")

            if isinstance(node, ast.Call):
                function = node.func
                dynamic_import = (
                    isinstance(function, ast.Name) and function.id == "__import__"
                ) or (
                    isinstance(function, ast.Attribute) and function.attr == "import_module"
                )
                if dynamic_import and node.args and isinstance(node.args[0], ast.Constant):
                    module = _module_from_name(str(node.args[0].value))
                    if module and module not in sys.stdlib_module_names and module not in project_modules:
                        findings.append(f"Non-standard dynamic dependency in {filename}: {module}")

            if isinstance(node, ast.Attribute) and node.attr.lower() in FORBIDDEN_ATTRIBUTES:
                findings.append(f"Forbidden algorithm/API reference in {filename}: {node.attr}")

            if isinstance(node, ast.Name) and node.id.lower() in FORBIDDEN_ATTRIBUTES:
                findings.append(f"Forbidden algorithm/API name in {filename}: {node.id}")

            if (
                filename != Path(__file__).name
                and isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and FORBIDDEN_WORDS.search(node.value)
            ):
                findings.append(f"Forbidden algorithm label in {filename}")

    return hashes, sorted(set(findings))


def create_certificate():
    ca_private = pki.load_json(pki.KEYS / "ca_private.json")
    hashes, findings = scan_source()
    payload = {
        "certificate_type": "No Outdated Crypto Algorithm Audit",
        "version": 1,
        "project": "Legacy Bank Milestones 3 and 4",
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "result": "PASS" if not findings else "FAIL",
        "approved_algorithms": APPROVED_ALGORITHMS,
        "python_dependency_policy": "Python standard library and project modules only",
        "external_tools": [
            "OpenSSL command-line for X.509 certificate creation and validation"
        ],
        "active_source_files": hashes,
        "findings": findings,
        "scope_note": (
            "Static audit of all project Python files outside excluded build and "
            "cache directories. The scanner's own forbidden-token vocabulary is "
            "excluded from token matching. This is coursework evidence, not formal "
            "regulatory certification."
        ),
    }
    signature = rsa_crypto.sign(CERTIFICATE_LABEL + pki.canonical(payload), ca_private)
    document = {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    output = ROOT / "audit" / "crypto_audit_certificate.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return output, payload


def verify_certificate(path=None):
    public = pki.load_json(pki.TRUST / "ca_public.json")
    source = Path(path) if path else ROOT / "audit" / "crypto_audit_certificate.json"
    document = json.loads(source.read_text(encoding="utf-8"))
    payload = document["payload"]
    signature = base64.b64decode(document["signature"], validate=True)
    signature_valid = rsa_crypto.verify(
        CERTIFICATE_LABEL + pki.canonical(payload), signature, public
    )
    current_hashes, current_findings = scan_source()
    source_unchanged = current_hashes == payload.get("active_source_files")
    audit_clear = not current_findings and not payload.get("findings")
    return signature_valid and source_unchanged and audit_clear, payload


def main():
    output, payload = create_certificate()
    valid, _ = verify_certificate(output)
    print("Algorithm audit result:", payload["result"])
    print("Scanned project Python files:", len(payload["active_source_files"]))
    print("Findings:", len(payload["findings"]))
    print("CA signature and source hashes:", "VERIFIED" if valid else "FAILED")
    print("Audit certificate:", output)
    for finding in payload["findings"]:
        print("FINDING:", finding)
    if not valid or payload["findings"]:
        raise SystemExit(1)
    print("PASS: no forbidden algorithms or third-party Python packages found.")


if __name__ == "__main__":
    main()
