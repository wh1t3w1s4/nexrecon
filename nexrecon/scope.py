"""Alcance del escaneo: qué hosts y rutas SÍ se tocan.

Dos capas, ambas aditivas:

- **Protección por defecto, SIEMPRE activa** (sin `--scope`): un puñado de
  rutas de logout habituales. Un escaneo autenticado (`--cookie`) que pisa
  `/logout` a mitad de fuzzing/discovery se queda sin sesión para el resto
  del escaneo, sin ningún aviso — esto lo evita de raíz, con o sin
  `--scope`.
- **`--scope <fichero>`**: reglas de exclusión adicionales del usuario,
  una por línea, `host:<patrón>` o `path:<patrón>` (comodines estilo
  `fnmatch`, `#` para comentarios):

    host:*.interno.target.com
    path:/api/admin/*

Se aplica en el único punto de entrada común a todo el tráfico de primera
mano hacia el objetivo: `HttpClient.request()` (nunca a las consultas a
terceros — scope es, por definición, un concepto sobre EL OBJETIVO). Los
binarios externos (ffuf/nuclei/wpscan/whatweb) no pasan por ahí: la
exclusión de HOST se hace antes, en `cli.py`, sin llegar a invocarlos para
ese host; la exclusión de RUTA dentro del propio fuzzing de ffuf no está
cubierta — limitación conocida, documentada en el README.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_EXCLUDED_PATHS = (
    "/logout", "/logout/*", "/signout", "/sign-out", "/log-out",
    "/j_spring_security_logout",
)


@dataclass(frozen=True)
class ScopeRules:
    excluded_hosts: tuple[str, ...] = field(default_factory=tuple)
    excluded_paths: tuple[str, ...] = field(default_factory=tuple)

    def host_allowed(self, hostname: str) -> bool:
        hostname = (hostname or "").lower()
        return not any(fnmatch.fnmatch(hostname, pat.lower()) for pat in self.excluded_hosts)

    def path_allowed(self, path: str) -> bool:
        path = path or "/"
        all_excluded = (*DEFAULT_EXCLUDED_PATHS, *self.excluded_paths)
        return not any(fnmatch.fnmatch(path, pat) for pat in all_excluded)

    def url_allowed(self, url: str) -> bool:
        parsed = urlparse(url)
        return self.host_allowed(parsed.hostname or "") and self.path_allowed(parsed.path or "/")


EMPTY_SCOPE = ScopeRules()


def parse_scope_file(path: str) -> ScopeRules:
    """Lanza `OSError`/`ValueError` si el fichero no se puede leer — el
    caller (`cli.argparse_scope`) lo convierte en un error de argparse
    legible, no en un fallo silencioso que deje el escaneo sin alcance.
    """
    hosts: list[str] = []
    paths: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            kind, sep, pattern = line.partition(":")
            if not sep:
                raise ValueError(f"línea inválida (se esperaba 'host:...' o 'path:...'): {raw_line!r}")
            pattern = pattern.strip()
            kind = kind.strip().lower()
            if kind == "host" and pattern:
                hosts.append(pattern)
            elif kind == "path" and pattern:
                paths.append(pattern)
            else:
                raise ValueError(f"línea inválida (prefijo desconocido {kind!r}): {raw_line!r}")
    return ScopeRules(excluded_hosts=tuple(hosts), excluded_paths=tuple(paths))
