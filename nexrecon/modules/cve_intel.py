"""Priorización de CVEs vía EPSS (FIRST.org) y CISA KEV.

No sustituye a la severidad (VULN_DB/OSV/searchsploit ya la asignan) — es
una capa encima que responde a "¿cuál arreglo primero?": un CVE en el
catálogo KEV (explotación activa YA confirmada) va antes que cualquier
otro, luego EPSS descendente (probabilidad de explotación en 30 días).

Ambas son APIs públicas de terceros (api.first.org, cisa.gov): nunca
reciben la cookie de sesión — el scoping de `HttpClient` a `scope_domain`
ya se encarga, no hay nada que evitar aquí. Totalmente resiliente: un
fallo de red o un JSON inesperado deja `result.cve_intel` parcial o vacío,
nunca rompe el escaneo.
"""
from __future__ import annotations

import json
import re

from .. import config
from ..http_client import HttpClient
from ..models import CveIntel, ScanResult

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def collect_cves(result: ScanResult) -> set[str]:
    """Barre TODA fuente de CVEs del scan: `host.vulns[].cve` (VULN_DB+OSV,
    separados por comas), el texto de los findings (searchsploit/nuclei/osv/
    vuln_db) y `ip_intel.shodan_cves`. Normaliza a mayúsculas, deduplicado.
    """
    cves: set[str] = set()

    for host in result.hosts.values():
        for vuln in host.vulns:
            for part in vuln.cve.split(","):
                candidate = part.strip().upper()
                if _CVE_RE.fullmatch(candidate):
                    cves.add(candidate)
        for finding in host.findings:
            text = f"{finding.title} {finding.detail}"
            cves.update(match.upper() for match in _CVE_RE.findall(text))

    for intel in result.ip_intel:
        for raw in intel.shodan_cves:
            candidate = raw.strip().upper()
            if _CVE_RE.fullmatch(candidate):
                cves.add(candidate)

    return cves


def fetch_epss(client: HttpClient, cves: list[str],
               timeout: int = config.CVE_INTEL_TIMEOUT) -> dict[str, tuple[float, float]]:
    """`cve -> (epss, percentile)`, en bloques de `config.EPSS_CHUNK` (la
    API acepta varios CVE separados por comas en un único `cve=`).
    """
    results: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cves), config.EPSS_CHUNK):
        chunk = cves[i:i + config.EPSS_CHUNK]
        try:
            # bypass_proxy: FIRST.org (EPSS) es un tercero, no el objetivo.
            res = client.request(
                "GET", config.EPSS_API_URL,
                params={"cve": ",".join(chunk)}, timeout=timeout, bypass_proxy=True,
            )
            if not res.ok or res.status_code != 200:
                continue
            data = json.loads(res.text)
            for entry in data.get("data", []):
                cve = str(entry.get("cve", "")).upper()
                if not cve:
                    continue
                results[cve] = (float(entry.get("epss", 0.0)), float(entry.get("percentile", 0.0)))
        except Exception:
            continue  # un bloque fallido no debe tirar el resto
    return results


def fetch_kev(client: HttpClient, timeout: int = config.CVE_INTEL_TIMEOUT) -> dict[str, dict]:
    """`cveID -> entrada completa del catálogo KEV`. Una sola petición: el
    feed entero (unos pocos MB), no hay endpoint de consulta por CVE.
    """
    try:
        # bypass_proxy: CISA KEV es un tercero, no el objetivo.
        res = client.get(config.KEV_FEED_URL, timeout=timeout, bypass_proxy=True)
        if not res.ok or res.status_code != 200:
            return {}
        data = json.loads(res.text)
        return {
            str(vuln["cveID"]).upper(): vuln
            for vuln in data.get("vulnerabilities", [])
            if vuln.get("cveID")
        }
    except Exception:
        return {}


def enrich(client: HttpClient, result: ScanResult) -> None:
    """Rellena `result.cve_intel`. No hace nada (deja el dict vacío) si el
    scan no encontró ningún CVE — evita dos peticiones de red gratis.
    """
    cves = sorted(collect_cves(result))
    if not cves:
        return

    epss_data = fetch_epss(client, cves)
    kev_data = fetch_kev(client)

    for cve in cves:
        epss, percentile = epss_data.get(cve, (None, None))
        kev_entry = kev_data.get(cve)
        result.cve_intel[cve] = CveIntel(
            cve=cve, epss=epss, percentile=percentile,
            kev=kev_entry is not None,
            kev_date_added=kev_entry.get("dateAdded", "") if kev_entry else "",
            kev_ransomware=bool(kev_entry) and
            str(kev_entry.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
        )


def priority_order(result: ScanResult) -> list[tuple[str, CveIntel]]:
    """Orden "arreglar primero": KEV antes que nada, luego KEV+ransomware
    (ya desempatado dentro del propio KEV), luego EPSS descendente. Un CVE
    sin dato de EPSS (`None`) se trata como 0.0 a efectos de orden, nunca
    como "no explotable".
    """
    def sort_key(item: tuple[str, CveIntel]) -> tuple[bool, bool, float]:
        _, intel = item
        return (not intel.kev, not intel.kev_ransomware, -(intel.epss or 0.0))

    return sorted(result.cve_intel.items(), key=sort_key)


def related_severity(result: ScanResult, cve: str) -> str:
    """Severidad del primer `Finding` que menciona este CVE. `CveIntel` no
    lleva severidad propia a propósito (es pura priorización, no impacto);
    la severidad real ya la asignó VULN_DB/OSV/searchsploit/nuclei al crear
    el `Finding`. "?" si no se encuentra ninguno (p. ej. un CVE que solo
    vino de Shodan, sin finding asociado).
    """
    for host in result.hosts.values():
        for finding in host.findings:
            if cve in finding.title or cve in finding.detail:
                return finding.severity.value.upper()
    return "?"


def priority_label(intel: CveIntel) -> str:
    """Etiqueta corta para reportes/consola."""
    if intel.kev:
        label = "🔥 EXPLOTADO ACTIVAMENTE (KEV)"
        return f"{label} — uso en ransomware" if intel.kev_ransomware else label
    if intel.epss is not None and intel.epss >= config.EPSS_HIGH:
        return f"EPSS alto ({intel.epss:.0%})"
    if intel.percentile is not None:
        return f"EPSS percentil {intel.percentile:.0%}"
    return ""
