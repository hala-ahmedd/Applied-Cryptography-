# Legacy Bank — Milestones 3 and 4

## Requirements

- Python 3.10 or later
- OpenSSL command-line available in PATH
- No `pip install` or third-party Python packages

The AES-256-GCM, Diffie-Hellman, HKDF, RSA-PSS, SHA-256 and HMAC operations are implemented in the project using Python's standard library. OpenSSL command-line is used to generate RSA identities and create and validate the required X.509 certificates. It is an external cryptographic tool, not a Python package.

This is educational coursework code, not production banking software. Handwritten cryptography is not independently audited or constant-time.

## First-time setup

Open PowerShell in this folder and run:

```powershell
openssl version
python pki_setup.py
```

This creates local CA, server and client identities, the X.509 certificates, the client truststore and the initial signed transaction-log checkpoint. Keep the generated `keys` folder private. Never upload private keys to GitHub.

## Run every test

```powershell
.\RUN_ALL_TESTS.ps1
```

Or run individually:

```powershell
python test_aes_gcm.py
python test_crypto.py
python test_crypto_audit.py
python test_integrity_log.py
python test_client_server.py
python test_idle_timeout.py
python crypto_audit.py
```

## Run the client and server

Open two PowerShell windows in this folder.

Terminal 1:

```powershell
python server.py
```

Terminal 2:

```powershell
python client.py
```

Enter transactions such as `TRANSFER`, `PAY:2500.50` or `PAY100`. The session automatically performs an authenticated ephemeral-DH rekey after every three transaction attempts without closing the TCP connection.

## Milestone 3

- AES-256-GCM encrypts and authenticates each message without padding.
- Ephemeral finite-field Diffie-Hellman establishes fresh session secrets.
- The server's DH handshake is signed with RSA-PSS and its X.509 certificate is verified against the client's pre-trusted CA root.
- Each client transaction is signed with RSA-PSS and checked against the local client truststore.
- The server rejects replayed, altered and unauthorized transactions.

## Milestone 4

### 4.1 — No outdated cryptography

Run `python crypto_audit.py`. It scans all project Python files outside cache/build directories, checks for prohibited algorithms and non-standard Python dependencies, hashes the source files and creates a CA-signed JSON audit certificate in `audit/`.

### 4.2 — Key rotation

The client and server perform a new authenticated ephemeral-DH exchange after every three transaction attempts. The client and server display short SHA-256 key fingerprints, never the secret keys. The integration test confirms that both directional keys change, the epoch increases, the same TCP connection remains open and later transactions are accepted. The server rejects another transaction if the client skips the required rekey.

### 4.3 — Integrity log

Accepted and rejected transaction attempts are written to `logs/transactions.jsonl`. Each record contains the previous record hash and its own SHA-256 hash. A separately stored checkpoint is signed using the server RSA-PSS key.

Run `python verify_log.py` to verify the chain and signed checkpoint. The server checks the log before starting, while idle (once per second), and before appending each record. If the log, checkpoint or initialization marker is missing or modified, the server refuses to continue and reports an integrity alert. The system does not silently create a replacement history.

## Files

- `client.py`, `server.py` — TCP client and server
- `aes_gcm.py` — handwritten AES-256-GCM
- `dhe.py` — ephemeral Diffie-Hellman and HKDF-SHA-256
- `rsa_crypto.py` — RSA-PSS/SHA-256 signing and verification
- `pki.py`, `pki_setup.py` — X.509 certificate validation and setup
- `handshake.py` — signed handshake and authenticated rekeying
- `protocol.py` — framed TCP and encrypted session messages
- `integrity_log.py`, `verify_log.py` — tamper-evident transaction history
- `crypto_audit.py` — signed algorithm audit certificate
- `test_*.py` — automated unit and integration tests

Manual Appendix A and Appendix B calculations remain in the written report; they are not replaced by code.

## Scope note

The audit certificate is coursework evidence, not a formal NIS2 certification. The log detects modification, deletion and checkpoint mismatch within the protected local evidence files. A fully privileged attacker who can replace the application, private signing keys and all trust anchors can compromise a local-only design; production systems require protected key storage and off-host log retention.
