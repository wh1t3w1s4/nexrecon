"""Inteligencia sobre IPs: whois del dominio, tu herramienta `ipsort`
propia (geolocalización + detección de hosting/CDN; antes llamada
`ipinfo` — renombrada para no colisionar con el ipinfo.io comercial y su
CLI oficial, también publicada en su propio repo público), Shodan
InternetDB (endpoint gratuito, sin API key ni créditos, dato pasivo por
IP), reverse DNS (PTR) y ASN/organización vía el truco de DNS de Team
Cymru — estos dos últimos sin API key, al estilo de las consultas "IP
info"/"ASN lookup" de viewdns.info pero sin depender de un tercero de pago.

`ipsort` sigue siendo tu herramienta propia — se invoca vía subprocess
porque la lógica de geolocalización ya la tienes resuelta ahí y no aporta
nada reescribirla. Se llama con `--json`: una versión anterior se
parseaba por texto (regex sobre "Hosting / Datacenter" y "CDN /
Proveedor", quitando antes los códigos ANSI — fuente de un bug real ya
corregido una vez, cuando el color se colaba en la captura y "sí"/"no"
nunca coincidía); una reescritura posterior cambió esas etiquetas de
texto, lo que habría roto ese parseo en silencio — motivo de más para
depender de un contrato estructurado (JSON) en vez de etiquetas de texto
que pueden cambiar.
"""
from __future__ import annotations

import json
import subprocess

import dns.resolver

from .. import config
from ..http_client import HttpClient
from ..models import Confidence, Finding, IpIntel, Severity
from . import dns_recon

MODULE_NAME = "ip_intel"
_SEVERITY_MAP = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH,
    "medium": Severity.MEDIUM, "low": Severity.LOW,
}


def run_whois(domain: str, lines: int = 20) -> str:
    try:
        proc = subprocess.run(
            ["whois", domain], capture_output=True, text=True, timeout=15, check=False
        )
        return "\n".join(proc.stdout.splitlines()[:lines])
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return f"(whois no disponible: {exc})"


def run_ipsort_json(ip: str, timeout: int = config.IPSORT_TIMEOUT) -> dict:
    """Invoca `ipsort <ip> --json`. Nunca rompe el escaneo: si algo falla,
    devuelve un dict sin `valid` (tratado como "sin datos" por el resto del
    módulo) pero CON `error` describiendo el motivo — antes se devolvía `{}`
    a secas en los tres casos (binario ausente, timeout, salida inesperada),
    indistinguible en el reporte de "no se pudo determinar nada"; un fallo
    real en labs (el binario tardó más de lo esperado) se veía igual que
    "ipsort ni se intentó", sin forma de saber cuál de los dos pasó.
    """
    try:
        proc = subprocess.run(
            ["ipsort", ip, "--json"], capture_output=True, text=True, timeout=timeout, check=False,
        )
    except FileNotFoundError:
        return {"error": "ipsort no encontrado en PATH (instálalo: github.com/wh1t3w1s4/ipsort)."}
    except subprocess.TimeoutExpired:
        return {"error": f"ipsort tardó más de {timeout}s (GeoIP/rDNS lento) — "
                          "sube NEXRECON_IPSORT_TIMEOUT si pasa a menudo."}
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return {"error": "ipsort devolvió una salida inesperada (¿versión sin --json?)."}
    if isinstance(data, list) and data:
        return data[0]
    return {"error": "ipsort no devolvió ningún resultado para esta IP."}


def summarize_ipsort(data: dict) -> str:
    """Resumen en texto plano del JSON, para el bloque de código del
    reporte (Markdown/HTML) — mismo propósito que mostraba antes la
    salida cruda del script, reconstruido a partir de campos
    estructurados en vez de depender de su formato de impresión.
    """
    if not data.get("valid"):
        return data.get("error") or "(ipsort no disponible)"
    lines = [f"IP: {data.get('ip', '—')} (IPv{data.get('version', '?')})"]
    if data.get("private_label"):
        lines.append(f"Privada: {data['private_label']}")
    if data.get("range_provider"):
        lines.append(f"Proveedor (rango IP): {data['range_provider']}")
    rdns = data.get("reverse_dns")
    if rdns and rdns != "—":
        lines.append(f"DNS inverso: {rdns}")
    geo = data.get("geo") or {}
    if geo:
        lines.append(f"País: {geo.get('country', '—')}")
        lines.append(f"Región/Ciudad: {geo.get('regionName', '—')} / {geo.get('city', '—')}")
        lines.append(f"ISP: {geo.get('isp', '—')}")
        lines.append(f"Organización: {geo.get('org', '—')}")
        lines.append(f"ASN: {geo.get('as', '—')}")
    if data.get("asn_hosting_hit"):
        lines.append(f"Hosting (ASN/org): coincide con '{data['asn_hosting_hit']}'")
    if data.get("is_proxy_or_vpn"):
        lines.append("Proxy/VPN detectado por GeoIP")
    return "\n".join(lines)


def query_asn(ip: str, timeout: float = 5.0) -> dict | None:
    """ASN + organización vía el truco de DNS de Team Cymru (TXT sobre el
    IP con los octetos invertidos) — sin API key ni cuenta, el mismo
    origen de datos que `whois -h whois.cymru.com`. Como viewdns.info con
    su "IP location"/"ASN lookup" pero sin depender de un tercero de pago.
    Solo IPv4 (el truco de Cymru para IPv6 usa un formato de nombre
    distinto, no cubierto aquí).
    """
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        reversed_ip = ".".join(reversed(parts))
        origin = dns.resolver.resolve(f"{reversed_ip}.origin.asn.cymru.com", "TXT", lifetime=timeout)
        fields = [f.strip() for f in b"".join(origin[0].strings).decode("utf-8", "replace").split("|")]
        asn_num = fields[0].split()[0]  # puede haber varios ASN separados por espacio; se usa el primero
        name_answer = dns.resolver.resolve(f"AS{asn_num}.asn.cymru.com", "TXT", lifetime=timeout)
        name_fields = [f.strip() for f in b"".join(name_answer[0].strings).decode("utf-8", "replace").split("|")]
        return {
            "asn": f"AS{asn_num}",
            "country": fields[2] if len(fields) > 2 else "",
            "org": name_fields[-1] if name_fields else "",
        }
    except Exception:
        return None


def query_internetdb(client: HttpClient, ip: str) -> IpIntel:
    intel = IpIntel(ip=ip)
    # bypass_proxy: Shodan InternetDB es un tercero, no el objetivo.
    result = client.get(f"https://internetdb.shodan.io/{ip}", timeout=10, bypass_proxy=True)
    if not result.ok:
        return intel
    try:
        data = json.loads(result.text)
    except ValueError:
        return intel

    if "detail" in data:
        return intel  # IP no indexada por Shodan

    intel.shodan_ports = data.get("ports", [])
    intel.shodan_hostnames = data.get("hostnames", [])
    intel.shodan_cves = data.get("vulns", [])
    intel.shodan_tags = data.get("tags", [])
    return intel


def _is_cdn_name(name: str) -> bool:
    lowered = name.lower()
    return any(kw in lowered for kw in config.CDN_REVERSE_PROXY_NAMES)


def gather_ip_intel(client: HttpClient, ip: str) -> IpIntel:
    """Punto de entrada único por IP: combina `ipsort` (subprocess,
    bloqueante pero rápido) y Shodan InternetDB (HTTP) en un solo
    objeto IpIntel.
    """
    intel = query_internetdb(client, ip)
    ipsort_data = run_ipsort_json(ip)
    intel.ipsort_summary = summarize_ipsort(ipsort_data)
    intel.is_hosting = ipsort_data.get("is_hosting") if ipsort_data.get("valid") else None
    # cdn_provider: antes solo miraba range_provider (coincidencia de rango
    # IP estático) — se perdía el caso real visto en labs, una IP de
    # Cloudflare fuera de esos rangos pero detectada por `asn_hosting_hit`
    # (heurística de palabra clave sobre ISP/org/ASN). Además, `range_provider`
    # también puede ser un proveedor de VPS/IaaS normal (AWS, DigitalOcean,
    # Hetzner...) donde la IP SÍ es el origen real — solo cuenta como CDN si
    # el nombre está en config.CDN_REVERSE_PROXY_NAMES (reverse-proxy/edge de
    # verdad), nunca por estar simplemente "hosteado en la nube".
    candidate = ipsort_data.get("range_provider") or ipsort_data.get("asn_hosting_hit") or ""
    intel.cdn_provider = candidate if candidate and _is_cdn_name(candidate) else None
    intel.ptr = dns_recon.reverse_dns(ip)
    asn_info = query_asn(ip)
    if asn_info:
        intel.asn = asn_info["asn"]
        intel.asn_org = asn_info["org"]
    return intel


def _detect_panel(body: str) -> str | None:
    lowered = body.lower()
    for marker, label in config.PANEL_SIGNATURES.items():
        if marker in lowered:
            return label
    return None


def assess_exposed_ports(client: HttpClient, intel: IpIntel) -> list[Finding]:
    """Shodan InternetDB ya trae `shodan_ports` gratis (sin petición extra,
    ver `query_internetdb`) — esto decide qué hacer con ellos.

    Solo tiene sentido si esta IP es el origen real: con un CDN/proxy
    detectado delante (Cloudflare y similares), cualquier puerto adicional
    pertenece a la infraestructura del CDN, no al target — estaríamos
    "atacando" un simple proxy. Sin CDN detectado, en cambio, cada puerto es
    una mina de oro: es la propia máquina del target, esté marcada como
    hosting/datacenter o no.
    """
    if intel.cdn_provider:
        return []

    findings: list[Finding] = []
    for port in intel.shodan_ports:
        hit = config.SHODAN_ADMIN_PORTS.get(port)
        if not hit:
            continue
        service, severity_key = hit
        findings.append(Finding(
            title=f"Puerto de administración expuesto: {service} ({intel.ip}:{port})",
            severity=_SEVERITY_MAP.get(severity_key, Severity.MEDIUM),
            detail=f"Shodan InternetDB indexa el puerto {port}/tcp como {service} en esta IP, "
                   "sin CDN/proxy detectado delante — parece la máquina real del objetivo. "
                   "Verificar manualmente si exige autenticación y si debería ser público.",
            module=MODULE_NAME, confidence=Confidence.FIRM,
        ))

    # Antes solo se probaban los puertos de config.SHODAN_ALT_HTTP_PORTS (lista
    # fija de "números habituales") — bug real en labs: un Plesk real en el
    # 8880 (puerto HTTP por defecto de Plesk, distinto de su propio 8443) no
    # estaba en esa lista y nunca se llegó a comprobar. Ahora se prueba
    # CUALQUIER puerto que Shodan reporte y no esté ya cubierto arriba por
    # número — y, si responde, se mira el CONTENIDO para distinguir un panel
    # de administración real (firma conocida, config.PANEL_SIGNATURES) de un
    # simple "hay algo web aquí" genérico.
    admin_ports = set(config.SHODAN_ADMIN_PORTS)
    candidate_ports = [p for p in intel.shodan_ports if p not in admin_ports]
    for port in candidate_ports:
        for scheme in ("https", "http"):
            res = client.get(f"{scheme}://{intel.ip}:{port}/", timeout=8)
            if res.ok and res.status_code not in (0, 404):
                panel = _detect_panel(res.text or "")
                if panel:
                    findings.append(Finding(
                        title=f"Panel de administración expuesto: {panel} ({intel.ip}:{port})",
                        severity=Severity.HIGH,
                        detail=f"La respuesta en {scheme}://{intel.ip}:{port}/ contiene la "
                               f"firma de {panel} — es un panel de administración real, no "
                               "solo un servicio web adicional. Verificar credenciales por "
                               "defecto y si debería estar expuesto públicamente.",
                        module=MODULE_NAME, confidence=Confidence.CERTAIN,
                    ))
                else:
                    findings.append(Finding(
                        title=f"Servicio web adicional en {intel.ip}:{port} ({scheme})",
                        severity=Severity.MEDIUM,
                        detail=f"Responde directamente por IP en el puerto {port} (status "
                               f"{res.status_code}), sin pasar por el dominio ni el CDN — puede "
                               "exponer una superficie que el recon normal (por nombre de host) "
                               "nunca llega a ver. Verificar manualmente.",
                        module=MODULE_NAME, confidence=Confidence.FIRM,
                    ))
                break  # ya respondió por este puerto, no hace falta probar el otro esquema
    return findings
