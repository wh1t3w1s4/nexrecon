"""Ficheros/rutas sensibles conocidos, validados por FIRMA DE CONTENIDO
real, nunca solo por código de estado.

Un 200 por sí solo es poca prueba: muchas apps devuelven 200 con una
página "no encontrado" propia para cualquier ruta (el mismo falso
positivo clásico que ya resolvimos para los `.js.map` en
`endpoint_discovery.check_source_map`, validando que el cuerpo sea un
source map real y no el `index.html` de una SPA). Aquí se aplica la misma
idea a un puñado de rutas con pinta de backup/debug/metadata: cada
`SensitiveFileCheck` lleva su propio validador que mira el CONTENIDO
(texto o bytes crudos) antes de generar un `Finding`.

Corre siempre en Fase 2 (unas pocas peticiones GET, solo lectura, sin
payloads de ataque) — no está gateado tras `--active-probes`.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass

from ..http_client import FetchResult, HttpClient
from ..models import Confidence, Finding, Severity
from . import endpoint_discovery

MODULE_NAME = "sensitive_files"


def _is_git_head(res: FetchResult) -> bool:
    text = res.text.strip()
    return text.startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", text))


def _is_dotenv(res: FetchResult) -> bool:
    lines = [ln for ln in res.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return False
    hits = sum(1 for ln in lines if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", ln))
    return hits >= max(1, len(lines) // 2)  # mayoría de líneas con forma CLAVE=valor


def _is_ds_store(res: FetchResult) -> bool:
    return res.content[:4] == b"\x00\x00\x00\x01" and res.content[4:8] == b"Bud1"


def _is_phpinfo(res: FetchResult) -> bool:
    lower = res.text.lower()
    return "phpinfo()" in lower and ("php version" in lower or "<title>phpinfo()" in lower)


def _is_apache_status(res: FetchResult) -> bool:
    return "apache server status" in res.text.lower()


def _is_spring_actuator_env(res: FetchResult) -> bool:
    try:
        data = json.loads(res.text)
    except ValueError:
        return False
    return isinstance(data, dict) and ("propertySources" in data or "activeProfiles" in data)


def _is_svn_entries(res: FetchResult) -> bool:
    lines = res.text.splitlines()
    return len(lines) > 2 and lines[0].strip().isdigit() and lines[2].strip() == "dir"


def _is_web_config(res: FetchResult) -> bool:
    lower = res.text.lower()
    return "<configuration" in lower and ("system.web" in lower or "connectionstrings" in lower)


def _is_zip(res: FetchResult) -> bool:
    return res.content[:4] == b"PK\x03\x04"


def _is_sql_dump(res: FetchResult) -> bool:
    lower = res.text.lower()
    return ("create table" in lower or "insert into" in lower) and len(res.text) > 50


@dataclass(frozen=True)
class SensitiveFileCheck:
    path: str
    title: str
    severity: Severity
    confidence: Confidence
    validator: Callable[[FetchResult], bool]
    detail: str


SENSITIVE_FILE_CHECKS: list[SensitiveFileCheck] = [
    SensitiveFileCheck(
        ".git/HEAD", "Repositorio Git expuesto (.git/HEAD)",
        Severity.CRITICAL, Confidence.CERTAIN, _is_git_head,
        "El contenido es una referencia Git real (no una página de error renombrada). "
        "Permite reconstruir el código fuente completo del repositorio con git-dumper "
        "(https://github.com/arthaud/git-dumper): `git-dumper <url>/.git/ <carpeta_destino>`.",
    ),
    SensitiveFileCheck(
        ".env", "Fichero .env expuesto",
        Severity.CRITICAL, Confidence.CERTAIN, _is_dotenv,
        "La mayoría de líneas tienen forma CLAVE=valor — suele incluir credenciales de "
        "BD, claves de API y secretos de la aplicación. Ver también los hallazgos de "
        "secretos filtrados más abajo, si el contenido coincide con algún patrón conocido.",
    ),
    SensitiveFileCheck(
        ".DS_Store", "Fichero .DS_Store expuesto",
        Severity.LOW, Confidence.CERTAIN, _is_ds_store,
        "Metadata de Finder (macOS) — puede revelar nombres de ficheros/carpetas del "
        "servidor que no aparecen en ningún otro sitio (robots.txt, sitemap, fuzzing...).",
    ),
    SensitiveFileCheck(
        "phpinfo.php", "phpinfo() expuesto",
        Severity.MEDIUM, Confidence.CERTAIN, _is_phpinfo,
        "Expone versión de PHP, extensiones cargadas, rutas del sistema de ficheros y "
        "variables de entorno — información valiosa para afinar otros ataques.",
    ),
    SensitiveFileCheck(
        "server-status", "mod_status de Apache expuesto",
        Severity.MEDIUM, Confidence.CERTAIN, _is_apache_status,
        "Expone peticiones en curso (URLs, IPs de clientes) en tiempo real.",
    ),
    SensitiveFileCheck(
        "actuator/env", "Spring Boot Actuator /env expuesto",
        Severity.HIGH, Confidence.CERTAIN, _is_spring_actuator_env,
        "Expone variables de entorno y propiedades de configuración de la aplicación "
        "— con frecuencia incluye credenciales de BD/servicios.",
    ),
    SensitiveFileCheck(
        ".svn/entries", "Repositorio SVN expuesto (.svn/entries)",
        Severity.HIGH, Confidence.CERTAIN, _is_svn_entries,
        "Metadata de un repositorio Subversion local — puede usarse para reconstruir el "
        "histórico de ficheros con herramientas como svn-extractor.",
    ),
    SensitiveFileCheck(
        "web.config", "web.config (IIS) expuesto",
        Severity.HIGH, Confidence.CERTAIN, _is_web_config,
        "Puede incluir cadenas de conexión a BD y claves de la aplicación "
        "(revisar <connectionStrings>/<appSettings>).",
    ),
    SensitiveFileCheck(
        "backup.zip", "Posible backup comprimido expuesto",
        Severity.HIGH, Confidence.FIRM, _is_zip,
        "Respuesta con cabecera ZIP real (no una página de error renombrada con extensión .zip).",
    ),
    SensitiveFileCheck(
        "www.zip", "Posible backup comprimido expuesto",
        Severity.HIGH, Confidence.FIRM, _is_zip,
        "Respuesta con cabecera ZIP real (no una página de error renombrada con extensión .zip).",
    ),
    SensitiveFileCheck(
        "site.zip", "Posible backup comprimido expuesto",
        Severity.HIGH, Confidence.FIRM, _is_zip,
        "Respuesta con cabecera ZIP real (no una página de error renombrada con extensión .zip).",
    ),
    SensitiveFileCheck(
        "backup.sql", "Posible dump de base de datos expuesto",
        Severity.CRITICAL, Confidence.FIRM, _is_sql_dump,
        "El contenido tiene forma de dump SQL real (CREATE TABLE/INSERT INTO), no una "
        "página de error renombrada con extensión .sql.",
    ),
    SensitiveFileCheck(
        "db.sql", "Posible dump de base de datos expuesto",
        Severity.CRITICAL, Confidence.FIRM, _is_sql_dump,
        "El contenido tiene forma de dump SQL real (CREATE TABLE/INSERT INTO).",
    ),
    SensitiveFileCheck(
        "dump.sql", "Posible dump de base de datos expuesto",
        Severity.CRITICAL, Confidence.FIRM, _is_sql_dump,
        "El contenido tiene forma de dump SQL real (CREATE TABLE/INSERT INTO).",
    ),
]


def scan(client: HttpClient, base_url: str) -> list[Finding]:
    findings: list[Finding] = []
    seen_secrets: set[str] = set()

    for check in SENSITIVE_FILE_CHECKS:
        url = f"{base_url}/{check.path}"
        res = client.get(url, timeout=10)
        if not res.ok or res.status_code != 200:
            continue
        try:
            confirmed = check.validator(res)
        except Exception:
            confirmed = False
        if not confirmed:
            continue

        findings.append(Finding(
            title=check.title, severity=check.severity, confidence=check.confidence,
            detail=f"{url} — {check.detail}", module=MODULE_NAME,
        ))

        if check.path == ".env":
            # Mismos patrones que los secretos en JS (ver `endpoint_discovery`):
            # un .env es, literalmente, el sitio MÁS probable de encontrarlos.
            findings += endpoint_discovery.scan_js_secrets(res.text, url, seen_secrets)

    return findings
