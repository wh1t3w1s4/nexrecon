from __future__ import annotations

import socket
import ssl
import subprocess
import threading

from nexrecon.http_client import HttpClient


def _make_self_signed_cert(tmp_path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cert),
         "-days", "1", "-nodes", "-subj", "/CN=localhost"],
        capture_output=True, check=True, timeout=20,
    )
    return key, cert


def _serve_forever(server_sock, context, body):
    while True:
        try:
            conn, _ = server_sock.accept()
        except OSError:
            return
        try:
            with context.wrap_socket(conn, server_side=True) as tls_conn:
                tls_conn.recv(4096)
                tls_conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() +
                    b"\r\nConnection: close\r\n\r\n" + body
                )
        except Exception:
            pass


def test_get_succeeds_against_self_signed_cert_even_with_requests_ca_bundle_env(tmp_path, monkeypatch):
    """Regresión: `HttpClient` debe ignorar certificados autofirmados (es su
    propósito: muchos targets de pentest los usan) incluso cuando el ENTORNO
    define REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE (habitual en redes corporativas
    con CA propia) — `requests` ignora `session.verify=False` si esas env
    vars están puestas y no se pasa `verify=` explícito en cada petición.
    """
    key, cert = _make_self_signed_cert(tmp_path)
    fake_bundle = tmp_path / "unrelated-ca-bundle.crt"
    fake_bundle.write_text("not a real CA bundle")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(fake_bundle))
    monkeypatch.setenv("CURL_CA_BUNDLE", str(fake_bundle))

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(2)
    port = server_sock.getsockname()[1]

    thread = threading.Thread(target=_serve_forever, args=(server_sock, context, b"ok"), daemon=True)
    thread.start()
    try:
        client = HttpClient(timeout=5)
        result = client.get(f"https://localhost:{port}/")
    finally:
        server_sock.close()
        thread.join(timeout=5)

    assert result.ok is True
    assert result.status_code == 200
    assert result.text == "ok"
