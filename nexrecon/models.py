"""Modelos de datos centrales de Web-Recon.

Sustituyen al patrón "string1|string2|string3" + IFS read que usábamos
en bash para simular estructuras. Aquí son objetos reales, serializables
a JSON sin esfuerzo (dataclasses.asdict) y con autocompletado en cualquier
editor, lo que elimina de raíz toda la clase de bugs de "me comí un campo
al hacer IFS='|' read".
"""
from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from urllib.parse import urlencode


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

# Orden real de gravedad. El valor del enum ordena alfabéticamente
# (critical, high, info, low, medium), que no sirve para priorizar.
SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class Confidence(str, Enum):
    """Qué tan seguros estamos de que el hallazgo es real, independiente
    de su severidad (severidad = impacto si es real; confianza = cuánto
    nos fiamos de que lo sea). Escala de 3 niveles estilo Burp Suite.
    """
    CERTAIN = "certain"      # confirmado por prueba determinista (p. ej. SSTI doble-confirmado)
    FIRM = "firm"            # señal fuerte pero no probada (reflejo XSS, error SQL nuevo)
    TENTATIVE = "tentative"  # heurística/indicio (candidato SSRF, secreto genérico por entropía)

CONFIDENCE_RANK = {Confidence.CERTAIN: 0, Confidence.FIRM: 1, Confidence.TENTATIVE: 2}


@dataclass
class Evidence:
    """PoC reproducible de un hallazgo de `active_probes`: la petición
    exacta que disparó la señal y un fragmento de la respuesta, listos
    para pegarse como `curl` en un ticket/informe. Nunca lleva valores de
    cookie (igual que el resto del reporte): si el escaneo era
    autenticado, `as_curl()` solo deja un comentario con los NOMBRES.
    """
    method: str
    url: str
    params: dict[str, str] = field(default_factory=dict)
    body_type: str = "query"  # "query" (va en la URL, método GET) | "form" | "json"
    response_status: int = 0
    response_snippet: str = ""
    cookie_names: list[str] = field(default_factory=list)

    def as_curl(self) -> str:
        parts = ["curl", "-sk"]
        if self.method != "GET":
            parts += ["-X", self.method]

        if self.body_type == "query":
            qs = urlencode(self.params)
            url = f"{self.url}?{qs}" if qs else self.url
            parts.append(shlex.quote(url))
        else:
            parts.append(shlex.quote(self.url))
            if self.body_type == "json":
                parts += ["-H", shlex.quote("Content-Type: application/json"),
                          "--data-raw", shlex.quote(json.dumps(self.params))]
            else:
                parts += ["--data-raw", shlex.quote(urlencode(self.params))]

        if self.cookie_names:
            names = ", ".join(self.cookie_names)
            parts.append(f"# sesión autenticada: añade tu cookie ({names}) para reproducirlo igual")
        return " ".join(parts)


@dataclass
class Finding:
    """Un hallazgo individual: una vulnerabilidad, una mala configuración,
    un dato interesante. Todo lo que antes era un `echo "[!] ..."` suelto
    en el bash ahora es un objeto con severidad, lo que permite ordenar,
    filtrar y puntuar sin parsear texto.
    """
    title: str
    severity: Severity
    detail: str = ""
    reference: str = ""
    module: str = ""  # qué módulo lo generó (whatweb, cookies, waf...)
    confidence: Confidence = Confidence.FIRM  # FIRM = no cambia hallazgos existentes
    evidence: Evidence | None = None  # PoC reproducible (de momento, solo active_probes)


@dataclass
class Cookie:
    name: str
    raw: str
    http_only: bool = False
    secure: bool = False
    same_site: str | None = None

    @property
    def is_fully_protected(self) -> bool:
        return self.http_only and self.secure and self.same_site is not None

    @property
    def has_no_protection(self) -> bool:
        return not self.http_only and not self.secure and self.same_site is None


@dataclass
class DnsRecordSet:
    record_type: str
    values: list[str] = field(default_factory=list)
    annotations: dict[str, str] = field(default_factory=dict)  # valor -> nota


@dataclass
class IpIntel:
    ip: str
    ipsort_summary: str = ""
    is_hosting: bool | None = None  # True/False si ipsort lo determina, None si no se pudo parsear
    cdn_provider: str | None = None  # p.ej. "Cloudflare" — la IP real del origen puede diferir
    shodan_ports: list[int] = field(default_factory=list)
    shodan_hostnames: list[str] = field(default_factory=list)
    shodan_cves: list[str] = field(default_factory=list)
    shodan_tags: list[str] = field(default_factory=list)
    ptr: str | None = None       # reverse DNS (PTR) — puede revelar el hosting real detrás de un CDN
    asn: str | None = None       # p.ej. "AS15169", vía DNS de Team Cymru (sin API key)
    asn_org: str | None = None   # organización del ASN, p.ej. "GOOGLE"


@dataclass
class VulnMatch:
    technology: str
    detected_version: str
    fixed_in: str
    cve: str
    description: str
    reference: str
    source: str = "vuln_db"  # "vuln_db" (estático) u "osv" (OSV.dev)
    confidence: Confidence = Confidence.FIRM
    cvss: str = ""  # vector/score si la fuente lo da (p. ej. OSV); "" si no aplica


@dataclass
class CveIntel:
    """Capa de PRIORIZACIÓN sobre un CVE, independiente de su severidad ya
    asignada (VULN_DB/OSV/searchsploit) — responde a "¿cuál arreglo
    primero?", no a "¿cuán grave es?". EPSS = probabilidad de explotación
    en los próximos 30 días (FIRST.org); KEV = ya consta explotación activa
    conocida (catálogo CISA)."""
    cve: str
    epss: float | None = None          # 0..1 probabilidad de explotación en 30 días
    percentile: float | None = None    # 0..1 percentil frente al resto de CVEs
    kev: bool = False                  # en el catálogo CISA KEV (explotado activamente)
    kev_date_added: str = ""
    kev_ransomware: bool = False       # KEV marca uso conocido en campañas de ransomware


@dataclass
class DirectoryHit:
    url: str
    status: int
    words: int
    lines: int
    is_noise_pattern: bool = False


@dataclass
class Endpoint:
    """Punto de entrada HTTP descubierto. Lista única que alimenta tanto el
    reporte como `--active-probes`, venga de donde venga (formulario HTML,
    enlace con query, ruta de fuzzing, bundle JS o `--param` manual).

    `params` es nombre -> valor por defecto. Los campos hidden/password
    (tokens CSRF, etc.) se guardan SIN valor y se listan en `hidden`: el
    reporte no debe filtrar tokens, y un token viejo no sirve para probar.
    """
    url: str  # sin query ni fragmento
    method: str = "GET"
    params: dict[str, str] = field(default_factory=dict)
    source: str = ""  # form | link | fuzz | js | manual | api | openapi
    found_in: str = ""  # página o bundle donde apareció
    hidden: list[str] = field(default_factory=list)
    # "form" (x-www-form-urlencoded, por defecto) | "json" (APIs que esperan
    # un body JSON de verdad, p. ej. detectado vía OpenAPI/Swagger) — solo
    # importa para métodos con body (POST/PUT/PATCH); GET siempre va en la URL.
    body_type: str = "form"

    @property
    def key(self) -> tuple:
        return (self.method, self.url, tuple(sorted(self.params)))


@dataclass
class HostResult:
    """Todo lo que sabemos de un host concreto (el raíz o un
    subdominio). Es la unidad que luego se compara en la fase de
    postura de seguridad, y la unidad que se serializa a JSON/Markdown.
    """
    hostname: str
    protocol: str | None = None
    technologies: dict[str, str] = field(default_factory=dict)  # nombre -> version
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[Cookie] = field(default_factory=list)
    waf: str | None = None
    findings: list[Finding] = field(default_factory=list)
    vulns: list[VulnMatch] = field(default_factory=list)
    score_breakdown: list[tuple[str, int]] = field(default_factory=list)
    directories_clean: list[DirectoryHit] = field(default_factory=list)
    directories_suspicious: list[DirectoryHit] = field(default_factory=list)
    forbidden_bypassed: list[dict] = field(default_factory=list)
    wordpress: dict | None = None
    endpoints: list[Endpoint] = field(default_factory=list)
    tls: dict | None = None  # certificado leído en vivo: subject/issuer/sans/días restantes
    score: int = 60

    def add_finding(self, title: str, severity: Severity, detail: str = "",
                     reference: str = "", module: str = "",
                     confidence: Confidence = Confidence.FIRM) -> None:
        self.findings.append(Finding(title, severity, detail, reference, module, confidence))

    def findings_by_severity(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity == severity]


@dataclass
class ScanResult:
    """Objeto raíz de todo el escaneo. Un único árbol serializable que
    contiene Fase 1, Fase 2, descubrimiento de subdominios y comparación
    de postura — en bash esto estaba repartido en 15 variables sueltas.
    """
    target: str
    mode: str  # "full" o "subdomain"
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str | None = None
    whois_raw: str = ""
    dns_records: dict[str, DnsRecordSet] = field(default_factory=dict)
    ip_addresses: list[str] = field(default_factory=list)
    ip_intel: list[IpIntel] = field(default_factory=list)
    hosts: dict[str, HostResult] = field(default_factory=dict)
    subdomain_sources: dict[str, list[str]] = field(default_factory=dict)
    subdomains_merged: list[str] = field(default_factory=list)
    subdomains_alive: list[str] = field(default_factory=list)
    robots_paths: list[str] = field(default_factory=list)
    axfr_attempted: bool = False
    axfr_results: dict[str, list[str]] = field(default_factory=dict)
    # Recon autenticado (--cookie): SOLO nombres, nunca valores.
    authenticated: bool = False
    cookie_names: list[str] = field(default_factory=list)
    active_probes_used: bool = False
    # Priorización EPSS/KEV (cve_intel.enrich) — cve (mayúsculas) -> CveIntel.
    cve_intel: dict[str, CveIntel] = field(default_factory=dict)

    def get_or_create_host(self, hostname: str) -> HostResult:
        if hostname not in self.hosts:
            self.hosts[hostname] = HostResult(hostname=hostname)
        return self.hosts[hostname]

    def finish(self) -> None:
        self.finished_at = datetime.now(timezone.utc).isoformat()
