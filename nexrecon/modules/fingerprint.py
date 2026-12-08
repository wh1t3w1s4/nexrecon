"""Fingerprinting vía whatweb (subprocess). Reimplementar un motor de
fingerprinting con firmas de cientos de tecnologías no tiene sentido;
el valor está en parsear su salida a estructuras tipadas y detectar
bloqueos de Cloudflare automáticamente, igual que hacía el bash pero
sin los greps frágiles sobre texto con color ANSI.
"""
from __future__ import annotations

import re
import subprocess
from urllib.parse import urlparse

PLUGIN_RE = re.compile(r"^\[ (.+) \]$")
VERSION_RE = re.compile(r"Version\s*:\s*([^\s(]+)")


def _whatweb_proxy_flags(proxy: str) -> list[str]:
    """whatweb no acepta un esquema en `--proxy` (solo ADDR:PUERTO) y el
    tipo va en un flag separado (`--proxy-type`, por defecto 'http') — a
    diferencia de ffuf/nuclei/wpscan, que sí toman la URL completa.
    """
    parsed = urlparse(proxy if "//" in proxy else f"//{proxy}")
    authority = parsed.netloc or proxy
    proxy_type = "socks5" if proxy.lower().startswith("socks5") else "http"
    return ["--proxy", authority, "--proxy-type", proxy_type]


def run_whatweb(url: str, cookie_header: str | None = None, proxy: str | None = None) -> str:
    cmd = ["whatweb", "-v", "--color=never"]
    if cookie_header:
        cmd += ["--header", f"Cookie: {cookie_header}"]
    if proxy:
        cmd += _whatweb_proxy_flags(proxy)
    try:
        proc = subprocess.run(
            [*cmd, url],
            capture_output=True, text=True, timeout=30, check=False,
        )
        return proc.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def is_cloudflare_block(whatweb_output: str) -> bool:
    lower = whatweb_output.lower()
    return "cloudflare" in lower and (
        "403 forbidden" in lower or "just a moment" in lower
    )


def extract_technologies(whatweb_output: str) -> dict[str, str]:
    """Devuelve {tecnología: versión}. La versión puede ser cadena vacía.

    Antes solo se guardaban los plugins con versión, así que un host con
    nginx y PHP sin versión se quedaba con el diccionario vacío y sin
    fingerprint en el informe.
    """
    techs: dict[str, str] = {}
    current_plugin = None
    for line in whatweb_output.splitlines():
        plugin_match = PLUGIN_RE.match(line.strip())
        if plugin_match:
            current_plugin = plugin_match.group(1)
            techs.setdefault(current_plugin, "")
            continue
        version_match = VERSION_RE.search(line)
        if version_match and current_plugin:
            techs[current_plugin] = version_match.group(1)
    return techs
