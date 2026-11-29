from __future__ import annotations

import socket
import ssl
import subprocess
import threading

from nexrecon.models import Severity
from nexrecon.modules import tls_intel

# --- lógica pura: cert_findings() con certificados sintéticos, sin red ---

def test_cert_findings_none_without_cert():
    assert tls_intel.cert_findings("t.example", None) == []


def test_cert_findings_expired():
    cert = {"subject": "CN=t.example", "issuer": "CN=Some CA", "sans": ["t.example"],
            "not_after": "Jan  1 00:00:00 2020 GMT", "days_left": -30, "self_signed": False}
    findings = tls_intel.cert_findings("t.example", cert)
    assert any(f.severity == Severity.HIGH and "caducado" in f.title.lower() for f in findings)


def test_cert_findings_expiring_soon():
    cert = {"subject": "CN=t.example", "issuer": "CN=Some CA", "sans": ["t.example"],
            "not_after": "irrelevant", "days_left": 5, "self_signed": False}
    findings = tls_intel.cert_findings("t.example", cert)
    assert any(f.severity == Severity.MEDIUM and "próximo a caducar" in f.title.lower() for f in findings)


def test_cert_findings_healthy_no_findings():
    cert = {"subject": "CN=t.example", "issuer": "CN=Some CA", "sans": ["t.example"],
            "not_after": "irrelevant", "days_left": 200, "self_signed": False}
    assert tls_intel.cert_findings("t.example", cert) == []


def test_cert_findings_self_signed():
    cert = {"subject": "CN=t.example", "issuer": "CN=t.example", "sans": ["t.example"],
            "not_after": "irrelevant", "days_left": 200, "self_signed": True}
    findings = tls_intel.cert_findings("t.example", cert)
    assert any("autofirmado" in f.title.lower() for f in findings)


def test_cert_findings_extra_sans_reported():
    cert = {"subject": "CN=t.example", "issuer": "CN=Some CA", "sans": ["t.example", "alt.t.example"],
            "not_after": "irrelevant", "days_left": 200, "self_signed": False}
    findings = tls_intel.cert_findings("t.example", cert)
    assert any("SAN" in f.title and "alt.t.example" in f.detail for f in findings)


def test_fetch_certificate_none_when_unreachable():
    assert tls_intel.fetch_certificate("127.0.0.1", port=1) is None


# --- end-to-end real: servidor TLS local con certificado autofirmado ---

def _make_self_signed_cert(tmp_path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cert),
         "-days", "1", "-nodes", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,DNS:alt.localhost"],
        capture_output=True, check=True, timeout=20,
    )
    return key, cert


def _serve_forever(server_sock, context):
    # fetch_certificate hace DOS handshakes (uno para leer el certificado en
    # crudo con CERT_NONE, otro confiando en él para obtener el dict parseado)
    while True:
        try:
            conn, _ = server_sock.accept()
        except OSError:
            return  # socket cerrado por el test al terminar
        try:
            with context.wrap_socket(conn, server_side=True) as tls_conn:
                tls_conn.recv(1)
        except Exception:
            pass


def test_fetch_certificate_against_real_self_signed_server(tmp_path):
    key, cert = _make_self_signed_cert(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(2)
    port = server_sock.getsockname()[1]

    thread = threading.Thread(target=_serve_forever, args=(server_sock, context), daemon=True)
    thread.start()
    try:
        result = tls_intel.fetch_certificate("localhost", port=port, timeout=5)
    finally:
        server_sock.close()
        thread.join(timeout=5)

    assert result is not None
    assert result["self_signed"] is True
    assert "localhost" in result["sans"]
    assert "alt.localhost" in result["sans"]
    assert result["days_left"] is not None and result["days_left"] >= 0
