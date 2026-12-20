"""Fuzzing de directorios con ffuf + filtrado de ruido.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .. import config
from ..http_client import HttpClient
from ..models import DirectoryHit
from ..scope import EMPTY_SCOPE, ScopeRules, filter_wordlist_lines


@dataclass
class FuzzRun:
    results: list[dict]
    truncated: bool = False
    retried_with_fewer_threads: bool = False
    rate_limit_hits_first_pass: int = 0
    excluded_words: list[str] | None = None  # palabras quitadas de la wordlist por alcance/logout


def _scoped_wordlist(wordlist: str, cookie_header: str | None,
                     scope_rules: ScopeRules | None) -> tuple[Path | None, list[str]]:
    """Si hace falta, escribe una copia temporal de `wordlist` sin las rutas
    fuera de alcance y devuelve (ruta_temporal, palabras_quitadas); si no
    hace falta, (None, []) y ffuf usa la wordlist original sin tocarla.

    Bug real (lab "CORS vulnerability with basic origin reflection" de
    PortSwigger, con `--cookie`): common.txt contiene `logout` (y `logoff`,
    `signout`...). ffuf no pasa por `HttpClient`, así que la protección de
    logout de `scope.py` no le aplicaba: a 40 hilos pisaba `/logout` con la
    cookie del usuario, el servidor invalidaba la sesión, y todo lo que
    venía DESPUÉS (`/my-account` en el propio fuzzing — línea posterior a
    `logout` en common.txt —, endpoint_discovery, CORS en endpoints...)
    corría ya sin sesión, en silencio. Solo se filtra con `--cookie` (sin
    sesión, pisar `/logout` no tiene efecto y el resultado del fuzzing no
    cambia respecto a antes) o con reglas `path:` explícitas de `--scope`.
    """
    rules = scope_rules or EMPTY_SCOPE
    if not cookie_header and not rules.excluded_paths:
        return None, []
    lines = Path(wordlist).read_text(encoding="utf-8", errors="replace").splitlines()
    kept, dropped = filter_wordlist_lines(lines, rules)
    if not dropped:
        return None, []
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tmp:
        tmp.write("\n".join(kept) + "\n")
    return Path(tmp.name), dropped


def run_ffuf(base_url: str, threads: int = config.FFUF_THREADS_DEFAULT,
             wordlist: str = config.WORDLIST_DEFAULT,
             max_seconds: int = config.FFUF_MAX_SECONDS,
             cookie_header: str | None = None, proxy: str | None = None,
             rate_limit: float | None = None,
             scope_rules: ScopeRules | None = None) -> FuzzRun:
    """`scope_rules`: ver `_scoped_wordlist` — con `--cookie` (o reglas
    `path:` de `--scope`) las rutas excluidas se quitan de la wordlist antes
    de lanzar ffuf, para no cerrar la sesión del usuario a mitad de escaneo.
    """
    if not Path(wordlist).is_file():
        raise FileNotFoundError(f"Wordlist no encontrada: {wordlist}")

    scoped_path, excluded_words = _scoped_wordlist(wordlist, cookie_header, scope_rules)
    effective_wordlist = str(scoped_path) if scoped_path else wordlist

    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            tmp_path = Path(tmp.name)
    except BaseException:
        # Sin esto, un fallo al crear el JSON temporal (disco lleno, Ctrl+C justo
        # aquí) dejaba huérfana la copia filtrada de la wordlist: el `finally`
        # de más abajo que la borra todavía no se había alcanzado.
        if scoped_path:
            scoped_path.unlink(missing_ok=True)
        raise

    # ffuf es un binario externo: no comparte la sesión de Python, la cookie
    # hay que pasársela como cabecera.
    extra_headers = ["-H", f"Cookie: {cookie_header}"] if cookie_header else []
    extra_proxy = ["-x", proxy] if proxy else []
    # max(1, ...): `-rate` de ffuf es un entero y 0 significa "sin límite" —
    # antes `--rate-limit 0.5` se convertía en `-rate 0` y ffuf iba a toda
    # velocidad, justo lo contrario de lo pedido. 1 req/s es el mínimo que
    # ffuf puede expresar.
    extra_rate = ["-rate", str(max(1, int(rate_limit)))] if rate_limit else []

    truncated = False
    data: dict = {}
    try:
        try:
            subprocess.run(
                [
                    "ffuf", "-ic", "-ac", "-s",
                    "-w", effective_wordlist, "-t", str(threads),
                    "-maxtime", str(max_seconds),
                    "-u", f"{base_url}/FUZZ",
                    "-H", f"User-Agent: {HttpClient.random_ua()}",
                    *extra_headers, *extra_proxy, *extra_rate,
                    "-o", str(tmp_path), "-of", "json",
                ],
                capture_output=True, timeout=max_seconds + 30, check=False,
            )
        except FileNotFoundError as exc:
            raise FileNotFoundError("ffuf no está en el PATH") from exc
        except subprocess.TimeoutExpired:
            truncated = True

        if not tmp_path.exists() or tmp_path.stat().st_size == 0:
            return FuzzRun(results=[], truncated=truncated, excluded_words=excluded_words)

        try:
            data = json.loads(tmp_path.read_text())
        except json.JSONDecodeError:
            return FuzzRun(results=[], truncated=truncated, excluded_words=excluded_words)
    finally:
        tmp_path.unlink(missing_ok=True)
        if scoped_path:
            scoped_path.unlink(missing_ok=True)

    return FuzzRun(results=data.get("results", []), truncated=truncated,
                   excluded_words=excluded_words)


def count_rate_limit_hits(results: list[dict]) -> int:
    return sum(1 for r in results if r.get("status") in config.RATE_LIMIT_STATUS_CODES)


def fuzz(base_url: str, wordlist: str = config.WORDLIST_DEFAULT,
         max_seconds: int = config.FFUF_MAX_SECONDS,
         cookie_header: str | None = None, proxy: str | None = None,
         rate_limit: float | None = None,
         scope_rules: ScopeRules | None = None) -> FuzzRun:
    """Punto de entrada: un barrido y, si el servidor limita, uno más
    con menos hilos. No reintenta si ya se agotó el tiempo ni si no
    hubo ninguna señal de rate-limit.

    `wordlist` y `max_seconds` los decide el caller según el modo:
    common.txt (~4700 líneas) y 120s por defecto; big.txt (~20k) y
    300s bajo --deep, donde sí tiene sentido pagar el tiempo extra.

    OJO: el reintento vuelve a mandar la wordlist COMPLETA a 20 hilos —
    si el servidor ya estaba limitando, esto duplica la carga total en
    vez de aliviarla. Es un trade-off aceptado (mejor resultados parciales
    con más presión que resultados vacíos), pero si ves rate-limit en el
    primer pase, considera bajar FFUF_THREADS_DEFAULT en vez de confiar
    en que el reintento lo arregle por sí solo.
    """
    run = run_ffuf(base_url, threads=config.FFUF_THREADS_DEFAULT,
                    wordlist=wordlist, max_seconds=max_seconds,
                    cookie_header=cookie_header, proxy=proxy, rate_limit=rate_limit,
                    scope_rules=scope_rules)
    rate_limit_hits = count_rate_limit_hits(run.results)
    run.rate_limit_hits_first_pass = rate_limit_hits

    if run.truncated:
        return run
    if rate_limit_hits <= config.RATE_LIMIT_THRESHOLD:
        return run

    throttled = run_ffuf(base_url, threads=config.FFUF_THREADS_THROTTLED,
                          wordlist=wordlist, max_seconds=max_seconds,
                          cookie_header=cookie_header, proxy=proxy, rate_limit=rate_limit,
                          scope_rules=scope_rules)
    return FuzzRun(
        results=throttled.results, truncated=throttled.truncated,
        retried_with_fewer_threads=True, rate_limit_hits_first_pass=rate_limit_hits,
        excluded_words=throttled.excluded_words,
    )


def classify_results(results: list[dict]) -> tuple[list[DirectoryHit], list[DirectoryHit], list[str]]:
    """Devuelve (limpios, sospechosos, urls_con_403)."""
    non_redirect = [r for r in results if not (300 <= r.get("status", 0) < 400)]
    pattern_counts = Counter(
        (r.get("status", 0), r.get("words", 0), r.get("lines", 0))
        for r in non_redirect
    )

    clean: list[DirectoryHit] = []
    suspicious: list[DirectoryHit] = []
    forbidden_urls: list[str] = []

    for r in results:
        status, words, lines = r.get("status", 0), r.get("words", 0), r.get("lines", 0)
        hit = DirectoryHit(url=r.get("url", ""), status=status, words=words, lines=lines)

        if status == 403:
            forbidden_urls.append(hit.url)

        if 300 <= status < 400:
            clean.append(hit)
            continue

        if pattern_counts[(status, words, lines)] > config.NOISE_THRESHOLD:
            hit.is_noise_pattern = True
            suspicious.append(hit)
        else:
            clean.append(hit)

    return clean, suspicious, forbidden_urls
