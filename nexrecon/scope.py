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
ese host. La exclusión de RUTA dentro del fuzzing de ffuf se aplica
filtrando la propia wordlist antes de lanzarlo (`fuzzing.run_ffuf` con
`scope_rules`, ver `filter_wordlist_lines`) — siempre que haya `--cookie`
(un `/logout` pisado por ffuf invalidaba la sesión en el servidor ANTES de
que endpoint_discovery llegara a usarla) o reglas `path:` de `--scope`.
nuclei/wpscan/whatweb siguen sin cubrir a nivel de ruta.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_EXCLUDED_PATHS = (
    "/logout", "/logout/*", "/signout", "/sign-out", "/log-out",
    "/j_spring_security_logout",
    # Ampliación (solo se añade): variantes con extensión (`logout.php`),
    # `logoff`/`signoff` y las mismas rutas bajo un prefijo (`/api/logout`,
    # `/auth/signout`...). `fnmatch` deja que `*` cruce `/`, así que
    # `*/logout` cubre cualquier profundidad.
    "/logout.*", "/logoff", "/logoff.*", "/log_out", "/sign_out", "/signoff",
    "/signout.*",
    "*/logout", "*/logout/*", "*/logout.*", "*/logoff", "*/signout", "*/sign-out",
    "*/log-out", "*/log_out", "*/sign_out",
    # Segunda ampliación (solo se añade): variantes bajo prefijo que faltaban
    # respecto a las de la raíz (`/Account/LogOff` de ASP.NET MVC, `/auth/signoff`,
    # `/api/signout.json`...). La comparación con estas rutas por defecto es
    # además insensible a mayúsculas — ver `ScopeRules.path_allowed`.
    "*/logoff/*", "*/logoff.*", "*/signoff", "*/signoff/*", "*/signoff.*",
    "*/signout/*", "*/signout.*",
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
        if any(fnmatch.fnmatch(path, pat) for pat in all_excluded):
            return False
        # Ampliación aditiva (lo de arriba se mantiene tal cual): las rutas de
        # logout POR DEFECTO se comparan también sin distinguir mayúsculas y sin
        # barra final. Antes `/Account/LogOff` (plantilla por defecto de ASP.NET
        # MVC), `/Logout` o `/logoff/` pasaban el filtro y cerraban la sesión
        # de `--cookie` igual que `/logout`. Las reglas del usuario (`--scope`)
        # siguen comparándose tal cual las escribió.
        lowered = path.lower()
        candidates = {lowered, lowered.rstrip("/") or "/"}
        return not any(
            fnmatch.fnmatchcase(candidate, pat)
            for candidate in candidates for pat in DEFAULT_EXCLUDED_PATHS
        )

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


def filter_wordlist_lines(lines: list[str], rules: ScopeRules) -> tuple[list[str], list[str]]:
    """Separa las palabras de una wordlist de fuzzing (`{base}/FUZZ`) en
    (permitidas, excluidas) según `rules.path_allowed("/" + palabra)`.

    Los comentarios (`#...`) y las líneas vacías se conservan tal cual
    (ffuf ya los ignora con `-ic`). Pensado para wordlists que anclan en la
    raíz, como common.txt/big.txt/api-endpoints.txt.
    """
    kept: list[str] = []
    dropped: list[str] = []
    for line in lines:
        word = line.strip()
        if not word or word.startswith("#"):
            kept.append(line)
            continue
        path = "/" + word.lstrip("/")
        if rules.path_allowed(path.split("?", 1)[0]):
            kept.append(line)
        else:
            dropped.append(word)
    return kept, dropped
