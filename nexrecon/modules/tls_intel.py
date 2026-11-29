"""Inspección directa del certificado TLS que sirve el host, en vez de
depender de un tercero. crt.sh (usado para subdominios) responde a "¿qué
certificados ha emitido alguna CA para este nombre, alguna vez?"; esto
responde a "¿qué certificado está sirviendo el host AHORA MISMO?" — por
eso puede detectar caducidad, autofirma o SANs vivos que crt.sh no dice.

Se usa un contexto SSL sin verificación (`verify_mode = CERT_NONE`) a
propósito: queremos leer el certificado tal cual, aunque sea autofirmado
o la cadena sea inválida — eso es justo parte de lo que hay que detectar,
no un motivo para abortar la conexión antes de verlo.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ..models import Finding, Severity

_CERT_DATE_FMT = "%b %d %H:%M:%S %Y %Z"
EXPIRY_WARN_DAYS = 14


def fetch_certificate(hostname: str, port: int = 443, timeout: float = 10.0) -> dict | None:
    """None si no hay TLS en ese puerto o cualquier otra cosa falla —
    mismo patrón resiliente que el resto de la herramienta: nunca rompe
    el escaneo por no poder leer un certificado.

    Dos conexiones a propósito: `getpeercert()` (la versión ya parseada a
    dict, lo que queremos) solo devuelve algo si la cadena de confianza
    validó — con `CERT_NONE` (necesario para leer autofirmados/cadena
    rota) siempre devuelve `{}`, aunque la conexión TLS haya ido bien.
    La 1ª conexión solo obtiene el certificado en crudo (`binary_form`,
    eso sí funciona con CERT_NONE); la 2ª confía explícitamente en ESE
    certificado exacto (`cadata`) y repite el handshake, con lo que
    `getpeercert()` ya sí devuelve el dict parseado.
    """
    try:
        probe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        probe_ctx.check_hostname = False
        probe_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock, \
                probe_ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
        if not der:
            return None

        trust_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust_ctx.check_hostname = False
        trust_ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
        with socket.create_connection((hostname, port), timeout=timeout) as sock, \
                trust_ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            cert = tls_sock.getpeercert()
    except Exception:
        return None
    if not cert:
        return None

    def _dn(field: str) -> str:
        return ", ".join(f"{k}={v}" for pair in cert.get(field, ()) for k, v in pair)

    subject, issuer = _dn("subject"), _dn("issuer")
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]

    days_left = None
    not_after = cert.get("notAfter", "")
    try:
        expiry = datetime.strptime(not_after, _CERT_DATE_FMT).replace(tzinfo=timezone.utc)
        days_left = (expiry - datetime.now(timezone.utc)).days
    except ValueError:
        pass

    return {
        "subject": subject,
        "issuer": issuer,
        "sans": sans,
        "not_after": not_after,
        "days_left": days_left,
        "self_signed": bool(subject) and subject == issuer,
    }


def cert_findings(hostname: str, cert: dict | None) -> list[Finding]:
    """Hallazgos a partir de un certificado ya leído. No vuelve a tocar
    la red — separado de `fetch_certificate` para poder testear la
    lógica con certificados sintéticos."""
    if cert is None:
        return []
    findings: list[Finding] = []

    days_left = cert.get("days_left")
    if days_left is not None:
        if days_left < 0:
            findings.append(Finding(
                "Certificado TLS caducado", Severity.HIGH,
                f"Caducó hace {-days_left} día(s) ({cert.get('not_after')}).", module="tls",
            ))
        elif days_left <= EXPIRY_WARN_DAYS:
            findings.append(Finding(
                "Certificado TLS próximo a caducar", Severity.MEDIUM,
                f"Caduca en {days_left} día(s) ({cert.get('not_after')}).", module="tls",
            ))

    if cert.get("self_signed"):
        findings.append(Finding(
            "Certificado TLS autofirmado", Severity.LOW,
            f"Subject == Issuer ({cert.get('subject') or 'desconocido'}).", module="tls",
        ))

    extra_sans = [s for s in cert.get("sans", []) if s.lower() != hostname.lower()]
    if extra_sans:
        shown = ", ".join(extra_sans[:20])
        more = f" (+{len(extra_sans) - 20} más)" if len(extra_sans) > 20 else ""
        findings.append(Finding(
            "Nombres adicionales en el certificado (SAN)", Severity.INFO,
            f"{shown}{more} — posibles hosts a investigar.", module="tls",
        ))

    return findings
