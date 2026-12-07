"""Generate real X.509 CA and server cert with OpenSSL CLI. Educational only."""
from pathlib import Path
import json
import shutil
import tempfile

import pki


def _read_private_key_as_json(pem):
    """Read PKCS#1 RSA private-key components from OpenSSL's DER output."""
    data = pki.openssl("rsa", "-in", pem, "-traditional", "-outform", "DER")
    seq, end = pki._der_tlv(data, 0, 0x30)
    if end != len(data):
        raise ValueError("RSA private key has invalid DER")
    pos = 0
    values = []
    for _ in range(4):
        raw, pos = pki._der_tlv(seq, pos, 0x02)
        values.append(int.from_bytes(raw, "big"))
    version, n, e, d = values
    if version != 0 or n.bit_length() < 2048:
        raise ValueError("Unexpected RSA private key")
    return {"n": format(n, "x"), "e": e, "d": format(d, "x")}


def _save_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def setup():
    required = [
        pki.KEYS / "ca_private.pem", pki.KEYS / "server_private.pem",
        pki.KEYS / "client_private.pem", pki.KEYS / "ca_private.json",
        pki.KEYS / "server_private.json", pki.KEYS / "client_private.json",
        pki.CERTS / "ca_root.pem", pki.CERTS / "server_cert.pem",
        pki.TRUST / "ca_root.pem", pki.TRUST / "authorized_clients.json",
    ]
    if all(path.exists() for path in required):
        print("X.509 setup already complete; preserving existing identities.")
        return
    if any(path.suffix == ".pem" and path.exists() for path in required):
        raise RuntimeError("Partial X.509 setup: back up and repair missing files before retrying.")
    for folder in [pki.KEYS, pki.CERTS, pki.TRUST]:
        folder.mkdir(parents=True, exist_ok=True)

    # Preserve any original JSON identities before replacing them with new RSA key pairs.
    for folder in [pki.KEYS, pki.CERTS, pki.TRUST]:
        old = [p for p in folder.glob("*.json")]
        if old:
            backup = folder / "legacy_json_backup"
            backup.mkdir(exist_ok=True)
            for item in old:
                shutil.copy2(item, backup / item.name)
    print("Generating three new RSA-2048 key pairs with OpenSSL...")
    for name in ["ca", "server", "client"]:
        pki.openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                    "-out", pki.KEYS / f"{name}_private.pem")
        obj = _read_private_key_as_json(pki.KEYS / f"{name}_private.pem")
        _save_json(pki.KEYS / f"{name}_private.json", obj)
    pki.openssl("req", "-new", "-x509", "-sha256", "-days", "365",
                "-key", pki.KEYS / "ca_private.pem", "-out", pki.CERTS / "ca_root.pem",
                "-subj", f"/CN={pki.ROOT_NAME}",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        request = temp / "server.csr"
        ext = temp / "server_ext.cnf"
        ext.write_text("[v3_server]\n"
                       "basicConstraints=critical,CA:FALSE\n"
                       "keyUsage=critical,digitalSignature\n"
                       "extendedKeyUsage=serverAuth\n"
                       f"subjectAltName=DNS:{pki.SERVER_NAME}\n",
                       encoding="ascii")
        pki.openssl("req", "-new", "-key", pki.KEYS / "server_private.pem",
                    "-out", request, "-subj", f"/CN={pki.SERVER_NAME}")
        pki.openssl("x509", "-req", "-in", request,
                    "-CA", pki.CERTS / "ca_root.pem",
                    "-CAkey", pki.KEYS / "ca_private.pem", "-CAcreateserial",
                    "-out", pki.CERTS / "server_cert.pem", "-days", "365", "-sha256",
                    "-extfile", ext, "-extensions", "v3_server")
    shutil.copyfile(pki.CERTS / "ca_root.pem", pki.TRUST / "ca_root.pem")
    private_client = pki.load_json(pki.KEYS / "client_private.json")
    _save_json(pki.TRUST / "authorized_clients.json",
               {pki.CLIENT_NAME: {"n": private_client["n"], "e": private_client["e"]}})
    # Demonstrate chain validity and matching server key before reporting success.
    public = pki.verify_server_certificate(pki.load_pem(pki.CERTS / "server_cert.pem"),
                                           pki.load_pem(pki.TRUST / "ca_root.pem"))
    private_server = pki.load_json(pki.KEYS / "server_private.json")
    assert public == {"n": private_server["n"], "e": private_server["e"]}
    print("PASS: X.509 root CA, CA-signed server certificate and hostname check")
    print("New RSA identities active. Old JSON identities backed up inside excluded folders.")
    print("Keep the entire keys/ directory and trust files out of public GitHub.")


if __name__ == "__main__":
    setup()
