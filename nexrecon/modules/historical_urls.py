"""URLs históricas vía Wayback Machine (CDX API): endpoints con parámetros
de hace años, a menudo olvidados por la web actual (ni en sitemap, ni
enlazados, ni en ninguna wordlist de fuzzing) pero que a veces siguen
respondiendo. Más valor en bug bounty (superficie real con años de
historia) que en labs/CTFs, que no tienen ninguna.

Solo Wayback por ahora: es la fuente más estándar y estable (la misma que
usan gau/waybackurls). CommonCrawl queda fuera a propósito — exige resolver
primero qué índice de crawl usar (cambia cada mes, hay que consultar
collinfo.json antes de poder buscar nada), demasiada fragilidad para el
valor marginal que añadiría sobre Wayback.

Tercero público, sin API key, nunca recibe la cookie de `--cookie` (igual
que crt.sh/Shodan) y totalmente resiliente: cualquier fallo de red o de
parseo devuelve lista vacía, nunca rompe el escaneo. `--no-archive` lo
desactiva, mismo patrón que `--no-osv`.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from .. import config
from ..http_client import HttpClient
from ..models import Endpoint
from . import endpoint_discovery

MODULE_NAME = "historical_urls"
CDX_API_URL = "https://web.archive.org/cdx/search/cdx"


def query_wayback(client: HttpClient, domain: str,
                  limit: int = config.ARCHIVE_MAX_URLS) -> list[str]:
    """URLs indexadas para `domain` y sus subdominios (`*.domain/*`), en
    bruto, deduplicadas por la propia API (`collapse=urlkey`). Puede
    devolver URLs de cualquier subdominio — eso es justo el punto de
    pedir `*.domain/*` y no solo `domain/*`.
    """
    try:
        res = client.request(
            "GET", CDX_API_URL,
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": str(limit),
            },
            timeout=config.ARCHIVE_TIMEOUT, bypass_proxy=True,
        )
        if not res.ok or res.status_code != 200 or not res.text.strip():
            return []
        rows = json.loads(res.text)
    except Exception:
        return []

    # La primera fila es la cabecera (["original"]) — sin más filas no hay
    # datos reales, aunque la petición en sí haya ido bien.
    if not isinstance(rows, list) or len(rows) < 2:
        return []
    return [row[0] for row in rows[1:] if isinstance(row, list) and row]


def to_endpoints(urls: list[str], domain: str) -> list[Endpoint]:
    """Solo URLs del propio dominio o sus subdominios (la consulta CDX ya
    filtra por `*.domain/*`, pero una API de terceros no es de fiar sin
    comprobarlo aquí también) y CON query string — sin parámetros no
    aportan nada que sitemap.xml/fuzzing no vayan a encontrar ya.
    """
    endpoints: list[Endpoint] = []
    seen: set[tuple] = set()
    for raw in urls:
        parsed = urlparse(raw)
        if not parsed.query:
            continue
        host = (parsed.hostname or "").lower()
        if host != domain.lower() and not host.endswith(f".{domain.lower()}"):
            continue
        ep = endpoint_discovery.endpoint_from_url(raw, source="archive", found_in="wayback")
        if not ep.params or ep.key in seen:
            continue
        seen.add(ep.key)
        endpoints.append(ep)
    return endpoints


def check_alive(client: HttpClient, endpoints: list[Endpoint], max_workers: int = 10) -> list[Endpoint]:
    """Igual que `subdomains.check_alive`: una URL indexada hace años puede
    llevar igual de años muerta. Solo las que SIGUEN respondiendo tienen
    algún valor para el reporte o para `--active-probes`.
    """
    if not endpoints:
        return []
    alive: list[Endpoint] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(client.status_only, ep.url, timeout=8): ep for ep in endpoints}
        for future in as_completed(futures):
            ep = futures[future]
            if future.result() not in (0, 404):
                alive.append(ep)
    return alive


def discover(client: HttpClient, domain: str) -> list[Endpoint]:
    """Punto de entrada único: consulta, filtra/deduplica, topa y verifica
    vida. Devuelve `Endpoint`s de CUALQUIER host bajo `domain` — el caller
    decide a qué `HostResult` corresponde cada uno según su propio hostname.
    """
    urls = query_wayback(client, domain)
    endpoints = to_endpoints(urls, domain)[:config.ARCHIVE_MAX_ENDPOINTS]
    return check_alive(client, endpoints)
