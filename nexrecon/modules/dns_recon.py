"""Reconocimiento DNS. Usa dnspython en vez de parsear la salida de texto
de `dig` — resolución directa a la librería de resolución, sin pasar por
subprocess ni parsear stdout, y con anotación automática de patrones
conocidos (SPF/DKIM/DMARC, takeovers, proveedores habituales).
"""
from __future__ import annotations

import re

import dns.query
import dns.resolver
import dns.reversename
import dns.zone

from ..config import (
    AXFR_TIMEOUT,
    CAA_PATTERNS,
    CNAME_PATTERNS,
    MX_PATTERNS,
    NS_PATTERNS,
    TXT_PATTERNS,
)
from ..models import DnsRecordSet, Finding, Severity

RECORD_TYPES = ["A", "MX", "NS", "TXT", "SOA", "CNAME", "CAA"]

_PATTERN_MAP = {
    "TXT": TXT_PATTERNS,
    "NS": NS_PATTERNS,
    "MX": MX_PATTERNS,
    "CNAME": CNAME_PATTERNS,
    "CAA": CAA_PATTERNS,
}


def _annotate(record_type: str, value: str) -> str:
    patterns = _PATTERN_MAP.get(record_type)
    if not patterns:
        return ""
    lowered = value.lower()
    for key, note in patterns.items():
        if lowered.startswith(key) or key in lowered:
            return note
    return ""


def _render_value(record_type: str, rdata) -> str:
    """Normaliza el valor del registro.

    `strip('"')` sobre el texto de un CAA deja la comilla inicial huérfana
    (`0 issue "letsencrypt.org`) porque solo actúa en los extremos. Para
    TXT se unen los trozos entrecomillados, que en un registro SPF largo
    son fragmentos del mismo valor.
    """
    if record_type == "TXT" and getattr(rdata, "strings", None):
        return b"".join(rdata.strings).decode("utf-8", "replace")
    return rdata.to_text()


def query_record(domain: str, record_type: str, timeout: float = 5.0) -> DnsRecordSet:
    result = DnsRecordSet(record_type=record_type)
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=timeout)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return result

    for rdata in answers:
        value = _render_value(record_type, rdata).rstrip(".")
        result.values.append(value)
        note = _annotate(record_type, value)
        if note:
            result.annotations[value] = note
    return result

def full_dns_recon(domain: str, skip_a: bool = False) -> dict[str, DnsRecordSet]:
    """Consulta todos los tipos de registro relevantes. `skip_a=True` si el
    caller ya va a resolver A por separado (para no duplicar la consulta).
    """
    types = [t for t in RECORD_TYPES if not (skip_a and t == "A")]
    return {t: query_record(domain, t) for t in types}


def resolve_a(domain: str, timeout: float = 5.0) -> list[str]:
    rs = query_record(domain, "A", timeout=timeout)
    return rs.values


def resolve_cname(hostname: str, timeout: float = 5.0) -> str | None:
    """CNAME directo de `hostname`, o None si no tiene / no se pudo resolver."""
    try:
        answer = dns.resolver.resolve(hostname, "CNAME", lifetime=timeout)
        return str(answer[0].target).rstrip(".").lower()
    except Exception:
        return None


def reverse_dns(ip: str, timeout: float = 5.0) -> str | None:
    """PTR del IP (reverse DNS) — a veces revela el hostname real de
    origen detrás de un CDN/proxy (p. ej. `ec2-...amazonaws.com` aunque
    de cara a fuera solo se vea Cloudflare). None si no tiene PTR o falla
    cualquier otra cosa: mismo patrón resiliente que el resto del módulo.
    """
    try:
        rev_name = dns.reversename.from_address(ip)
        answer = dns.resolver.resolve(rev_name, "PTR", lifetime=timeout)
        return str(answer[0]).rstrip(".")
    except Exception:
        return None


_SPF_ALL_RE = re.compile(r"([~+?-])all\b")


def check_spf(dns_records: dict[str, DnsRecordSet]) -> Finding | None:
    """SPF a partir del TXT ya descargado en `full_dns_recon` — sin
    petición extra. `+all`/`?all` no rechazan nada: cualquiera puede
    falsificar el remitente del dominio. `-all` (fail) es lo correcto;
    `~all` (softfail) es razonable y no se marca."""
    txt_values = dns_records.get("TXT", DnsRecordSet(record_type="TXT")).values
    spf = next((v for v in txt_values if v.lower().startswith("v=spf1")), None)
    if spf is None:
        return Finding(
            "Sin registro SPF", Severity.LOW,
            "Cualquiera puede falsificar el remitente del dominio en el sobre de correo "
            "(envelope sender) sin que el receptor tenga nada que comprobar.",
            module="dns",
        )
    match = _SPF_ALL_RE.search(spf)
    if match and match.group(1) in ("+", "?"):
        matiz = "permite expresamente a cualquiera (+all)" if match.group(1) == "+" \
            else "es neutral (?all), no rechaza nada"
        return Finding(
            f"SPF permisivo: {matiz}", Severity.MEDIUM, f"Registro: {spf}", module="dns",
        )
    return None


def query_dmarc(domain: str, timeout: float = 5.0) -> str | None:
    """DMARC vive en `_dmarc.<dominio>`, no en el TXT del propio dominio
    — a diferencia de SPF, requiere una consulta DNS aparte."""
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=timeout)
    except Exception:
        return None
    for rdata in answers:
        value = b"".join(rdata.strings).decode("utf-8", "replace")
        if value.lower().startswith("v=dmarc1"):
            return value
    return None


_DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p=(\w+)", re.IGNORECASE)


def check_dmarc(dmarc_record: str | None) -> Finding | None:
    """Sin DMARC, SPF/DKIM no tienen política de aplicación: un correo
    que falle ambos simplemente no se rechaza ni se reporta a nadie.
    `p=none` (modo monitorización) tampoco aplica nada, solo observa."""
    if dmarc_record is None:
        return Finding(
            "Sin registro DMARC", Severity.LOW,
            "SPF/DKIM no tienen política de aplicación: un correo que falle ambos no "
            "se rechaza ni se reporta.",
            module="dns",
        )
    match = _DMARC_POLICY_RE.search(dmarc_record)
    if match and match.group(1).lower() == "none":
        return Finding(
            "DMARC en modo monitorización (p=none)", Severity.LOW,
            f"Registro: {dmarc_record}. No rechaza ni pone en cuarentena el correo que "
            "falla SPF/DKIM, solo reporta.",
            module="dns",
        )
    return None


def resolves(hostname: str, timeout: float = 5.0) -> bool:
    """True si el nombre resuelve a algo (A/AAAA), False si NXDOMAIN —
    la señal clave para un CNAME colgante (subdomain takeover): el
    subdominio sigue apuntando a un servicio de terceros que ya no existe.

    Ante cualquier otro error (timeout, sin respuesta de los NS...) se
    asume True: mejor un falso negativo de takeover que afirmar NXDOMAIN
    sin estar seguros.
    """
    for rtype in ("A", "AAAA"):
        try:
            dns.resolver.resolve(hostname, rtype, lifetime=timeout)
            return True
        except dns.resolver.NXDOMAIN:
            return False
        except Exception:
            continue
    return True


def attempt_axfr(domain: str, nameservers: list[str],
                  timeout: float = AXFR_TIMEOUT) -> dict[str, list[str]]:
    """Intenta una transferencia de zona (AXFR) contra cada nameserver
    del dominio. Casi siempre falla —es la configuración correcta, un
    servidor DNS bien administrado la rechaza—, así que cualquier
    excepción se interpreta simplemente como "no vulnerable" y se
    descarta en silencio. Cuando SÍ funciona, filtra la zona completa
    de un golpe (todos los subdominios, IPs internas, registros TXT
    internos...), así que merece la pena probarlo siempre: es barato
    (unos pocos segundos por NS) y la señal, cuando aparece, es inequívoca.

    Se usa `except Exception` deliberadamente de forma amplia: dnspython
    puede lanzar desde errores de conexión hasta `TransferError` (la
    respuesta típica de un servidor que rechaza la transferencia), y no
    nos interesa distinguir el motivo — solo si la zona se filtró o no.
    """
    leaks: dict[str, list[str]] = {}

    for ns in nameservers:
        ns_name = ns.rstrip(".")
        try:
            ns_ip = str(dns.resolver.resolve(ns_name, "A", lifetime=timeout)[0])
        except Exception:
            continue

        try:
            zone = dns.zone.from_xfr(
                dns.query.xfr(ns_ip, domain, timeout=timeout, lifetime=timeout)
            )
        except Exception:
            continue

        records: list[str] = []
        for name, node in zone.nodes.items():
            for rdataset in node.rdatasets:
                for rdata in rdataset:
                    records.append(f"{name}.{domain}. {rdataset.rdtype.name} {rdata.to_text()}")

        if records:
            leaks[ns_name] = records

    return leaks
