"""Descubrimiento de superficie de API.

Dos pasos: (1) comprobar barato si existe un árbol `/api` (unas pocas
peticiones, `config.API_PROBE_PATHS`); si no hay señal, no se gasta el
fuzz. (2) si existe, fuzz con `config.WORDLIST_API` (api-endpoints.txt,
~300 líneas, rápido).

OJO al anclaje: las entradas de api-endpoints.txt YA empiezan por `api/`
(p. ej. `api/v1/users`), así que el fuzz es `{base_url}/FUZZ`, NO
`{base_url}/api/FUZZ` — si no, saldría `.../api/api/v1/users`. Por eso se
reutiliza `fuzzing.run_ffuf` tal cual (ya apunta a `{base_url}/FUZZ`).
"""
from __future__ import annotations

from .. import config
from ..http_client import HttpClient
from ..models import Confidence, Endpoint, Finding, HostResult, Severity
from . import fuzzing

MODULE_NAME = "api_discovery"
_AUTH_DENIED_CODES = (401, 403)


def api_root_exists(client: HttpClient, base_url: str) -> str | None:
    """Primer path de `config.API_PROBE_PATHS` que da señal de vida (no
    `0`/`404`) — protegido, redirigido o accesible cuentan igual, todo
    menos "no existe".
    """
    for path in config.API_PROBE_PATHS:
        status = client.status_only(f"{base_url}/{path}")
        if status not in (0, 404):
            return path
    return None


def _looks_auth_gated(results: list[dict]) -> bool:
    """True si la mayoría de resultados del fuzz son 401/403 — indicio de
    que la API exige autenticación por defecto, útil para detectar las
    rutas que NO la exigen (candidato a control de acceso roto).
    """
    if not results:
        return False
    denied = sum(1 for r in results if r.get("status") in _AUTH_DENIED_CODES)
    return denied > len(results) / 2


def discover(client: HttpClient, host: HostResult, base_url: str,
            cookie_header: str | None = None,
            max_seconds: int = config.API_FUZZ_MAX_SECONDS) -> list[Finding]:
    hit = api_root_exists(client, base_url)
    if hit is None:
        return []

    try:
        run = fuzzing.run_ffuf(base_url, wordlist=config.WORDLIST_API,
                               max_seconds=max_seconds, cookie_header=cookie_header)
    except FileNotFoundError:
        return [Finding(
            title="Descubrimiento de API omitido", severity=Severity.INFO, module=MODULE_NAME,
            detail=f"Se detectó un árbol /{hit} pero api-endpoints.txt o ffuf no están "
                   "disponibles — instala seclists/ffuf para activarlo.",
        )]

    clean, suspicious, _forbidden = fuzzing.classify_results(run.results)

    existing_urls = {d.url for d in host.directories_clean}
    new_clean = [hit_ for hit_ in clean if hit_.url not in existing_urls]
    host.directories_clean.extend(new_clean)

    existing_keys = {ep.key for ep in host.endpoints}
    api_endpoints = []
    for directory_hit in clean:
        if directory_hit.status != 200:
            continue
        endpoint = Endpoint(url=directory_hit.url, method="GET", source="api", found_in=base_url)
        if endpoint.key not in existing_keys:
            existing_keys.add(endpoint.key)
            api_endpoints.append(endpoint)
    host.endpoints.extend(api_endpoints)

    findings: list[Finding] = []
    if clean:
        findings.append(Finding(
            title=f"{len(clean)} ruta(s) de API descubiertas bajo /{hit}",
            severity=Severity.LOW, confidence=Confidence.FIRM, module=MODULE_NAME,
            detail=f"Wordlist: api-endpoints.txt. Ver endpoints en el reporte "
                   f"(origen 'api'). {len(suspicious)} resultado(s) descartados como ruido.",
        ))

    for directory_hit in clean:
        name = directory_hit.url.lower()
        hint = next((h for h in config.API_SENSITIVE_HINTS if h in name), None)
        if hint:
            findings.append(Finding(
                title=f"Ruta de API sensible: {directory_hit.url}",
                severity=Severity.MEDIUM, confidence=Confidence.FIRM, module=MODULE_NAME,
                detail=f"El nombre de la ruta sugiere funcionalidad interesante ('{hint}'). "
                       f"Status: {directory_hit.status}. Revisar manualmente.",
            ))

    # Control de acceso roto: la API en conjunto exige auth (mayoría
    # 401/403) pero esta ruta concreta respondió 200 sin cookie de sesión.
    if not cookie_header and _looks_auth_gated(run.results):
        for directory_hit in clean[:10]:
            if directory_hit.status == 200:
                findings.append(Finding(
                    title=f"Posible control de acceso roto: {directory_hit.url}",
                    severity=Severity.MEDIUM, confidence=Confidence.TENTATIVE, module=MODULE_NAME,
                    detail="La mayoría de rutas de esta API devuelven 401/403 sin sesión, "
                           "pero esta respondió 200 sin enviar ninguna cookie. Verificar "
                           "manualmente si debería requerir autenticación.",
                ))

    return findings
