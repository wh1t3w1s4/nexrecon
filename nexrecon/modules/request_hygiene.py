"""Higiene de protocolo HTTP: inyección de cabecera Host, CRLF injection y
métodos HTTP peligrosos (OPTIONS/TRACE). Tres chequeos independientes,
agrupados en un módulo porque los tres son a nivel de protocolo/cabeceras,
no de payloads de aplicación (SQLi/XSS/SSTI, que ya viven en
`active_probes.py` bajo `--active-probes`) — de ahí que, igual que CORS,
corran siempre en Fase 2.

- **Host header injection**: muchas apps generan URLs absolutas (enlaces
  de "restablecer contraseña", redirecciones, canonical) a partir de la
  cabecera Host en vez de una constante de configuración — si el servidor
  confía en ella ciegamente, un atacante controla esas URLs. Se manda un
  Host (o X-Forwarded-Host, igual de común detrás de un proxy) con un
  valor canario y se comprueba si aparece reflejado literalmente en el
  cuerpo o en un `Location` de redirección. Ausencia de reflexión no
  prueba que esté a salvo (podría usarse en un sitio que no se ve en esta
  única petición, p. ej. un correo de verdad) — por eso, como el resto de
  chequeos de este estilo en el proyecto, solo se reporta el caso positivo.
- **CRLF injection / response splitting**: variante clásica de prueba
  (la misma que usan Burp/Nikto) — inyectar `%0d%0a` + una cabecera falsa
  en la RUTA y comprobar si esa cabecera aparece de verdad en la
  respuesta. Va en la ruta, no en un parámetro de query, para no
  solaparse con nada de `--active-probes`.
- **Métodos peligrosos**: `OPTIONS` para ver qué anuncia el servidor en
  `Allow` (informativo, el servidor puede anunciar más de lo que de
  verdad tiene habilitado) y, aparte, una comprobación activa de TRACE
  real (Cross-Site Tracing / XST): si el servidor responde devolviendo la
  petición completa, incluida una cabecera canario inyectada, TRACE está
  realmente habilitado y es explotable (combinado con un XSS, permite
  leer cabeceras HttpOnly que JavaScript no puede leer directamente).
"""
from __future__ import annotations

from ..http_client import HttpClient
from ..models import Confidence, Finding, HostResult, Severity

MODULE_NAME = "request_hygiene"
_HOST_INJECTION_CANARY = "nxr-host-injection.invalid"
_CRLF_HEADER_NAME = "x-nxr-crlf-poc"
_CRLF_PATH_SUFFIX = "/%0d%0aX-Nxr-Crlf-Poc:%20injected"
_TRACE_CANARY = "nxr-trace-poc-canary"
_DANGEROUS_METHODS = frozenset({"PUT", "DELETE", "TRACE", "CONNECT"})


def _headers_lower(headers: dict[str, str] | None) -> dict[str, str]:
    return {k.lower(): v for k, v in (headers or {}).items()}


def check_host_header_injection(client: HttpClient, base_url: str) -> list[Finding]:
    findings: list[Finding] = []
    for header_name in ("Host", "X-Forwarded-Host"):
        res = client.get(base_url, headers={header_name: _HOST_INJECTION_CANARY})
        if not res.ok:
            continue
        location = _headers_lower(res.headers).get("location", "")
        reflected_in = (
            "el cuerpo de la respuesta" if _HOST_INJECTION_CANARY in res.text
            else "la cabecera Location" if _HOST_INJECTION_CANARY in location
            else None
        )
        if reflected_in:
            findings.append(Finding(
                title=f"Host header injection confirmado (cabecera: {header_name})",
                severity=Severity.HIGH, confidence=Confidence.CERTAIN, module=MODULE_NAME,
                reference="https://portswigger.net/web-security/host-header",
                detail=f"Al mandar {header_name}: {_HOST_INJECTION_CANARY}, el valor aparece "
                       f"reflejado literalmente en {reflected_in} — si la app genera enlaces "
                       "absolutos (restablecer contraseña, verificación de cuenta...) a partir "
                       "de esta cabecera, un atacante puede envenenarlos para que apunten a un "
                       "dominio propio (p. ej. en un correo de verdad, fuera del alcance de "
                       "esta única petición). Verificar manualmente el flujo completo.",
            ))
    return findings


def check_crlf_injection(client: HttpClient, base_url: str) -> list[Finding]:
    probe_url = base_url.rstrip("/") + _CRLF_PATH_SUFFIX
    res = client.get(probe_url, allow_redirects=False)
    if not res.ok:
        return []
    if _CRLF_HEADER_NAME in _headers_lower(res.headers):
        return [Finding(
            title="CRLF injection / HTTP response splitting confirmado",
            severity=Severity.CRITICAL, confidence=Confidence.CERTAIN, module=MODULE_NAME,
            reference="https://owasp.org/www-community/vulnerabilities/CRLF_Injection",
            detail=f"La ruta {_CRLF_PATH_SUFFIX} (secuencia %0d%0a + una cabecera falsa) hace "
                   f"que el servidor devuelva de verdad la cabecera inyectada ({_CRLF_HEADER_NAME}) "
                   "en la respuesta — permite inyectar cabeceras arbitrarias (fijar cookies, "
                   "cachear una respuesta envenenada, o en combinación con un proxy/cache "
                   "delante, response splitting completo).",
        )]
    return []


def check_dangerous_methods(client: HttpClient, base_url: str) -> list[Finding]:
    findings: list[Finding] = []

    options_res = client.request("OPTIONS", base_url)
    if options_res.ok:
        allow_raw = _headers_lower(options_res.headers).get("allow", "")
        advertised = {m.strip().upper() for m in allow_raw.split(",") if m.strip()}
        risky = advertised & _DANGEROUS_METHODS
        if risky:
            findings.append(Finding(
                title=f"Métodos HTTP potencialmente peligrosos anunciados: {', '.join(sorted(risky))}",
                severity=Severity.LOW, confidence=Confidence.FIRM, module=MODULE_NAME,
                reference="https://portswigger.net/kb/issues/00300300_tracemethod-is-enabled",
                detail=f"La respuesta a OPTIONS incluye Allow: {allow_raw} — anunciar un método "
                       "no significa que esté realmente habilitado y sin protección; revisar "
                       "manualmente si PUT/DELETE permiten escritura sin autenticación.",
            ))

    trace_res = client.request("TRACE", base_url, headers={"X-Nxr-Trace-Poc": _TRACE_CANARY})
    if trace_res.ok and _TRACE_CANARY in trace_res.text:
        findings.append(Finding(
            title="TRACE habilitado y funcional (Cross-Site Tracing)",
            severity=Severity.MEDIUM, confidence=Confidence.CERTAIN, module=MODULE_NAME,
            reference="https://owasp.org/www-community/attacks/Cross_Site_Tracing",
            detail="El servidor responde a TRACE devolviendo la petición completa, incluida la "
                   "cabecera de prueba inyectada — confirma que TRACE está realmente habilitado, "
                   "no solo anunciado. Combinado con un XSS, permite leer cabeceras HttpOnly que "
                   "JavaScript no puede leer directamente (Cross-Site Tracing).",
        ))

    return findings


def check(client: HttpClient, host: HostResult, base_url: str) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(check_host_header_injection(client, base_url))
    findings.extend(check_crlf_injection(client, base_url))
    findings.extend(check_dangerous_methods(client, base_url))
    return findings
