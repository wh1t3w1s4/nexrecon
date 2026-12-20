"""Cruce de tecnologías/versiones detectadas contra VULN_DB.

Usa `packaging.version` para comparar versiones correctamente (2.4.9 <
2.4.10, por ejemplo) en vez del hack de `sort -V` que usábamos en bash,
que puede fallar con formatos de versión no estándar.
"""
from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

from ..config import TECH_ALIASES, VULN_DB
from ..models import HostResult, Severity, VulnMatch

# Punto-release con sufijo de letra, al estilo OpenSSL/Apache ("1.0.1g",
# "2.4.49a"): `packaging.version.Version` no entiende ese formato de por sí
# (`Version("1.0.1g")` lanza InvalidVersion) — bug real encontrado al escribir
# tests para el límite inferior de Apache: el `fixed_in="1.0.1g"` de Heartbleed
# llevaba desde siempre sin poder matchear NUNCA, porque la excepción de abajo
# lo descartaba en silencio para cualquier host. Se convierte la letra en un
# componente numérico extra (a=1, b=2...) para conservar el orden relativo
# entre "1.0.1f" y "1.0.1g" (y frente a la base "1.0.1" sin letra).
_VERSION_WITH_LETTER_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)*)([a-z])$")


def _clean_version(raw: str) -> str | None:
    match = re.match(r"^[0-9]+(?:\.[0-9]+)*[a-z]?", raw.strip())
    return match.group(0) if match else None


def _parse_version(raw: str) -> Version | None:
    try:
        return Version(raw)
    except InvalidVersion:
        pass
    match = _VERSION_WITH_LETTER_RE.match(raw)
    if not match:
        return None
    base, letter = match.groups()
    try:
        return Version(f"{base}.{ord(letter) - ord('a') + 1}")
    except InvalidVersion:
        return None


def check_technologies(host: HostResult, only_techs: set[str] | None = None) -> list[VulnMatch]:
    """`only_techs` (opcional): restringe el cruce a esas tecnologías en vez
    de `host.technologies` entero — pensado para una segunda pasada tras
    `endpoint_discovery` (que puede ampliar `host.technologies` con una
    detección por banner de JS posterior a la primera pasada de whatweb),
    sin volver a generar hallazgos duplicados para lo que ya se comprobó.
    """
    matches: list[VulnMatch] = []

    for tech, detected_raw in host.technologies.items():
        if only_techs is not None and tech not in only_techs:
            continue
        version_str = _clean_version(detected_raw)
        if not version_str:
            continue
        detected = _parse_version(version_str)
        if detected is None:
            continue

        tech_names = {tech.lower(), TECH_ALIASES.get(tech.lower(), tech.lower())}
        for entry in VULN_DB:
            if entry.technology.lower() not in tech_names:
                continue
            if entry.branch_prefix and not version_str.startswith(entry.branch_prefix):
                continue
            fixed = _parse_version(entry.fixed_in)
            if fixed is None:
                continue

            if entry.vulnerable_from:
                lower_bound = _parse_version(entry.vulnerable_from)
                # Por debajo del rango realmente afectado: ver el comentario de
                # `vulnerable_from` en `config.VulnEntry` (CVE-2021-41773/42013 de
                # Apache es el caso real que lo motivó — una versión mucho más
                # vieja que 2.4.49 nunca tuvo el bug, aunque sea "< 2.4.51").
                if lower_bound and detected < lower_bound:
                    continue

            if detected < fixed:
                match = VulnMatch(
                    technology=tech, detected_version=version_str,
                    fixed_in=entry.fixed_in, cve=entry.cve,
                    description=entry.description, reference=entry.reference,
                )
                matches.append(match)
                range_note = (
                    f"{entry.vulnerable_from} <= v < {entry.fixed_in}" if entry.vulnerable_from
                    else f"< {entry.fixed_in}"
                )
                host.add_finding(
                    f"{tech} {version_str} vulnerable ({range_note})",
                    Severity.HIGH,
                    f"{entry.cve} — {entry.description}. Nota: la versión se "
                    "detecta por fingerprinting HTTP (whatweb); si hay un "
                    "WAF/CDN delante del origen real, puede corresponder al "
                    "proxy y no al servidor efectivo — confirma antes de dar "
                    "esto por explotable.",
                    reference=entry.reference,
                    module="vuln_db",
                )

    return matches
