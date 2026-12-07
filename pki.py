"""X.509 PKI verification via OpenSSL command-line (no Python crypto package).

OpenSSL verifies the X.509 chain, server hostname, validity and purpose;
our educational RSA verifier checks the RSA-PSS signature over the DHE transcript.
"""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
CERTS = HERE / "certs"
KEYS = HERE / "keys"
TRUST = HERE / "truststore"
SERVER_NAME = "legacy-bank-server"
CLIENT_NAME = "client-001"
ROOT_NAME = "milestone3-local-ca"


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def load_json(path):
    with open(path, encoding="utf-8") as source:
        return json.load(source)


def load_pem(path):
    return Path(path).read_text(encoding="ascii")


def openssl(*args, input_data=None):
    executable = shutil.which("openssl")
    if not executable:
        raise RuntimeError("OpenSSL executable not found. Install OpenSSL and add it to PATH.")
    result = subprocess.run([executable, *map(str, args)], input=input_data,
                            capture_output=True, check=False)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ValueError("OpenSSL check failed: " + detail[:500])
    return result.stdout


def _read_length(data, index):
    if index >= len(data):
        raise ValueError("Truncated DER length")
    first = data[index]
    index += 1
    if first < 128:
        return first, index
    length_size = first & 0x7f
    if length_size == 0 or length_size > 4 or index + length_size > len(data):
        raise ValueError("Unsupported DER length")
    length = int.from_bytes(data[index:index+length_size], "big")
    if length < 128:
        raise ValueError("Nonminimal DER length")
    return length, index + length_size


def _der_tlv(data, index, tag):
    if index >= len(data) or data[index] != tag:
        raise ValueError("Unexpected DER tag")
    size, start = _read_length(data, index + 1)
    end = start + size
    if end > len(data):
        raise ValueError("Truncated DER value")
    return data[start:end], end


def _decode_rsa_public_der(data):
    sequence, end = _der_tlv(data, 0, 0x30)
    if end != len(data):
        raise ValueError("Trailing bytes in RSA public key")
    n_bytes, next_pos = _der_tlv(sequence, 0, 0x02)
    e_bytes, next_pos = _der_tlv(sequence, next_pos, 0x02)
    if next_pos != len(sequence):
        raise ValueError("Unexpected RSA public-key data")
    n, e = int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")
    if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
        raise ValueError("RSA server public key rejected")
    return {"n": format(n, "x"), "e": e}


def verify_server_certificate(server_certificate_pem, trusted_root_pem):
    """Return verified RSA public key. Root is client-local; NEVER accept network root."""
    if not isinstance(server_certificate_pem, str) or not isinstance(trusted_root_pem, str):
        raise ValueError("Invalid X.509 PEM certificate format")
    if not ("-----BEGIN CERTIFICATE-----" in server_certificate_pem
            and "-----BEGIN CERTIFICATE-----" in trusted_root_pem):
        raise ValueError("Expected X.509 PEM certificates")
    if len(server_certificate_pem) > 20_000 or len(trusted_root_pem) > 20_000:
        raise ValueError("Certificate too large")
    with tempfile.TemporaryDirectory(prefix="m3_x509_") as folder:
        folder = Path(folder)
        cert = folder / "server.pem"
        root = folder / "ca.pem"
        cert.write_text(server_certificate_pem, encoding="ascii")
        root.write_text(trusted_root_pem, encoding="ascii")
        # Validates trusted CA, signatures, expiration, SAN hostname, serverAuth usage.
        openssl("verify", "-no-CApath", "-no-CAstore", "-CAfile", root,
                "-purpose", "sslserver", "-verify_hostname", SERVER_NAME, cert)
        pem_public = openssl("x509", "-in", cert, "-pubkey", "-noout")
        public_der = openssl("rsa", "-pubin", "-RSAPublicKey_out", "-outform", "DER",
                             input_data=pem_public)
        return _decode_rsa_public_der(public_der)
