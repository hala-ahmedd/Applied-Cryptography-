import integrity_log
import pki


def main():
    try:
        server_certificate = pki.load_pem(pki.CERTS / "server_cert.pem")
        ca_root = pki.load_pem(pki.TRUST / "ca_root.pem")
        server_public = pki.verify_server_certificate(server_certificate, ca_root)
        log = integrity_log.IntegrityLog(None, server_public)
        valid, message = log.verify()
    except (OSError, ValueError, integrity_log.IntegrityError) as exc:
        print("ALERT: TRANSACTION LOG TAMPERING OR DAMAGE DETECTED:", exc)
        raise SystemExit(1)
    if valid:
        print("PASS:", message)
    else:
        print("ALERT: TRANSACTION LOG TAMPERING OR DAMAGE DETECTED:", message)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
