"""Descubrimiento de parámetros OCULTOS (estilo Arjun): sobre un endpoint
GET sin ninguna query string conocida, prueba lotes de nombres candidatos
de una wordlist (`config.WORDLIST_PARAMS`) y detecta cuáles el servidor
realmente PROCESA, aunque no aparezcan en ningún formulario/enlace/JS.

Hueco real que esto cubre: `active_probes.run` solo prueba endpoints que
YA tienen `params` (`if e.params`) — una página descubierta por crawling
sin query string nunca se sondea, por buena que sea, porque no hay ningún
parámetro conocido con el que empezar. Este módulo rellena ese hueco
MUTANDO el propio `Endpoint` (dataclass, no congelado) en cuanto confirma
un parámetro real: así el mismo endpoint pasa a cumplir `if e.params` y
`active_probes.run`, llamado justo después en `cli.py`, lo sondea de
verdad por SQLi/XSS/SSTI sin ninguna integración especial — pura
composición entre módulos, igual que `oob_provider`/`extract_oob_markers`.

Dos señales, en el mismo orden de fiabilidad que el resto del proyecto
(reflexión directa antes que inferencia de tamaño):

1. **Reflexión directa**: cada candidato de un lote lleva su propio valor
   CANARIO único (no el mismo valor para todos) — si ese valor exacto
   aparece en la respuesta, el parámetro es real y además se refleja, sin
   ambigüedad y sin necesitar una segunda ronda para aislar cuál de los N
   del lote fue. A diferencia de Arjun (que solo compara longitudes de
   lote y SIEMPRE necesita bisección), este atajo evita peticiones extra
   en el caso más común.
2. **Cambio de tamaño del lote completo frente a la línea base, SIN
   ningún canario reflejado**: el parámetro se procesa pero no se
   imprime (activa una rama de código distinta, por ejemplo). Aquí sí
   hace falta aislar cuál fue — se repite ESE lote concreto una petición
   por candidato (nunca más de `PARAM_DISCOVERY_BATCH_SIZE` peticiones
   extra, y solo para los lotes que de verdad mostraron una diferencia).

Alcance explícito: solo endpoints GET sin ningún parámetro conocido — los
que ya tienen `params`, o los POST/JSON con spec real (OpenAPI), tienen
una fuente mejor que adivinar nombres. Nunca por defecto: coste de red
real (hasta `WORDLIST_PARAMS` / `PARAM_DISCOVERY_BATCH_SIZE` peticiones
POR endpoint), gateado tras `--active-probes`, igual que el resto de
`active_probes.py`.
"""
from __future__ import annotations

from .. import config
from ..http_client import HttpClient
from ..models import Confidence, Endpoint, Finding, HostResult, Severity
from .active_probes import MAX_ENDPOINTS, PROBE_TIMEOUT, _similar_length

MODULE_NAME = "param_discovery"
_REFERENCE = "https://github.com/s0md3v/Arjun"


def _read_candidates(path: str, limit: int) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            names: list[str] = []
            for raw_line in fh:
                line = raw_line.strip()
                if line and not line.startswith("#"):
                    names.append(line)
                if len(names) >= limit:
                    break
            return names
    except OSError:
        return []


def _batches(items: list[str], size: int) -> list[list[str]]:
    return [items[i:i + size] for i in range(0, len(items), size)]


def _canary(index: int) -> str:
    # Corto y alfanumérico (sin caracteres que requieran URL-encoding
    # adicional) — mismo espíritu que los marcadores de XSS/open-redirect
    # ya existentes en active_probes.py, solo que aquí uno por CANDIDATO,
    # no uno por intento. Basado en la posición dentro de la lista de
    # candidatos de ESTA llamada, no en un hash del nombre — así dos
    # nombres nunca pueden colisionar en el mismo canario (un hash sí
    # podría, aunque con baja probabilidad, y aquí no hace falta arriesgarlo).
    return f"nxrp{index}"


def discover_for_endpoint(client: HttpClient, ep: Endpoint,
                          candidates: list[str],
                          batch_size: int = config.PARAM_DISCOVERY_BATCH_SIZE) -> list[Finding]:
    """Prueba `candidates` contra `ep` (debe ser GET sin params) y, por
    cada uno que confirme, lo añade a `ep.params` EN SITIO.
    """
    findings: list[Finding] = []
    if ep.method != "GET" or ep.params:
        return findings

    baseline = client.request("GET", ep.url, timeout=PROBE_TIMEOUT)
    if not baseline.ok:
        return findings

    canary_by_name = {name: _canary(i) for i, name in enumerate(candidates)}

    for batch in _batches(candidates, batch_size):
        canaries = {name: canary_by_name[name] for name in batch}
        res = client.request("GET", ep.url, params=canaries, timeout=PROBE_TIMEOUT)
        if not res.ok:
            continue

        reflected = [name for name, canary in canaries.items() if canary in res.text]
        for name in reflected:
            ep.params[name] = canaries[name]
            findings.append(Finding(
                title=f"Parámetro oculto descubierto (reflejado): '{name}'",
                severity=Severity.INFO, confidence=Confidence.FIRM, module=MODULE_NAME,
                reference=_REFERENCE,
                detail=f"'{name}' no aparecía en ningún formulario/enlace/JS, pero al "
                       f"mandarlo con un valor canario a {ep.url}, ese valor exacto se "
                       "refleja en la respuesta — el servidor lo procesa de verdad. "
                       "Añadido a los parámetros del endpoint para que las sondas de "
                       "detección (SQLi/XSS/SSTI...) lo prueben también.",
            ))

        remaining = [name for name in batch if name not in reflected]
        if not remaining:
            continue

        # Si hubo reflexión, la respuesta del LOTE ya no sirve como señal de
        # longitud para el resto — el propio valor reflejado la contamina.
        # Bug real encontrado verificando esto en un servidor local: un
        # candidato reflejado "tapaba" a otro del mismo lote que cambiaba el
        # tamaño sin reflejarse, porque antes se saltaba el lote ENTERO en
        # cuanto encontraba cualquier reflexión. Sin reflexión, el filtro de
        # longitud sobre el lote completo sigue siendo válido y más barato.
        if not reflected and _similar_length(res.text, baseline.text):
            continue  # lote sin efecto observable, siguiente
        # Aislar cuál de `remaining` tiene efecto, una petición por
        # candidato (acotado a len(batch), nunca más).
        for name in remaining:
            single_canary = canary_by_name[name]
            single_res = client.request("GET", ep.url, params={name: single_canary},
                                        timeout=PROBE_TIMEOUT)
            if single_res.ok and not _similar_length(single_res.text, baseline.text):
                ep.params[name] = single_canary
                findings.append(Finding(
                    title=f"Parámetro oculto descubierto (cambia la respuesta): '{name}'",
                    severity=Severity.INFO, confidence=Confidence.TENTATIVE, module=MODULE_NAME,
                    reference=_REFERENCE,
                    detail=f"'{name}' no aparecía en ningún formulario/enlace/JS, pero al "
                           f"mandarlo a {ep.url} el tamaño de la respuesta cambia de forma "
                           "apreciable respecto a la línea base, sin que el valor se refleje "
                           "— se procesa, aunque no se imprima. Añadido a los parámetros del "
                           "endpoint para que las sondas de detección lo prueben también.",
                ))

    return findings


def discover(client: HttpClient, host: HostResult) -> list[Finding]:
    candidates = _read_candidates(config.WORDLIST_PARAMS, config.PARAM_DISCOVERY_MAX_CANDIDATES)
    if not candidates:
        return []

    targets = [e for e in host.endpoints if e.method == "GET" and not e.params][:MAX_ENDPOINTS]
    findings: list[Finding] = []
    for ep in targets:
        findings += discover_for_endpoint(client, ep, candidates)
    return findings
