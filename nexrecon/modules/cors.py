"""Comprobación activa de CORS mal configurado.

No intrusivo: varias peticiones GET con una cabecera `Origin` distinta,
sin payloads — por eso corre siempre en Fase 2, igual que
cabeceras/cookies, y no está gateado tras `--active-probes` (ese flag es
para payloads de ataque, no para esto).

`headers_cookies.analyze` ya detecta el caso más burdo y estático
(`Access-Control-Allow-Origin: *` + `Allow-Credentials: true` en la
respuesta normal, sin header Origin). Este módulo añade cobertura que
aquel no cubre:

- Reflexión de un origen TOTALMENTE arbitrario (`_EVIL_ORIGIN`, sin
  relación con el dominio objetivo) y el caso `Origin: null` — los dos
  chequeos originales.
- **Variantes de bypass** (pedidas explícitamente): un validador que
  compara el Origin contra el dominio objetivo con texto libre en vez de
  un parseo real de URL suele caer en alguno de estos fallos clásicos
  (https://portswigger.net/web-security/cors): coincidencia de SUFIJO sin
  exigir un límite de subdominio ("eviltarget.com" "contiene" "target.com"
  como sufijo de cadena, sin un punto delante), coincidencia de PREFIJO
  (el dominio objetivo seguido del dominio del atacante:
  "target.com.evil.invalid" "empieza por" "target.com"), y una expresión
  regular demasiado permisiva que acepta CUALQUIER subdominio arbitrario
  del objetivo — este último no es solo mala práctica en sí: si CUALQUIERA
  de esos subdominios arbitrarios tiene un subdomain takeover confirmado
  (`takeover.py`), un atacante puede alojar contenido real ahí y leer
  respuestas autenticadas del dominio raíz vía CORS. De ahí
  `correlate_with_takeover`, que cruza este hallazgo con los de `takeover`
  sobre TODO el escaneo una vez que todos los subdominios se han evaluado
  (ver `cli.run_single_target`) — no puede hacerse dentro de `check()`
  mismo, que solo ve un host a la vez.
- Confusión HTTP/HTTPS: si el sitio sirve por HTTPS, ¿acepta también el
  MISMO dominio pero por HTTP? Un atacante en la misma red (MITM, Wi-Fi
  público) que intercepte una petición HTTP en texto plano podría
  aprovecharlo para leer respuestas HTTPS autenticadas.

**`check_endpoints`** (pedido tras un lab real de PortSwigger que esta
herramienta no detectaba): hasta ahora las 6 pruebas de arriba solo se
mandaban contra `base_url` (la raíz) — un CORS mal configurado en un
endpoint AJAX concreto (p. ej. `/accountDetails`, el caso real del lab:
nunca enlazado desde la raíz, descubierto solo vía el JS de la página de
cuenta tras autenticarse con `--cookie`) nunca se habría visto. Repite
las mismas 6 pruebas contra una muestra acotada de `host.endpoints`
(prioridad a los que vienen de JS/API/OpenAPI, los candidatos más
probables a devolver datos sensibles por AJAX), llamado desde `cli.py`
DESPUÉS de que `endpoint_discovery`/`api_discovery`/`sensitive_files`
hayan terminado de poblar `host.endpoints` — `check()` en cambio corre
antes, para no retrasar el resto de Fase 2 esperando al descubrimiento.
"""
from __future__ import annotations

from urllib.parse import urlparse

from ..http_client import HttpClient
from ..models import Confidence, Finding, HostResult, ScanResult, Severity

MODULE_NAME = "cors"
_REFERENCE = "https://portswigger.net/web-security/cors"
_ACAO = "access-control-allow-origin"
_ACAC = "access-control-allow-credentials"
_EVIL_ORIGIN = "https://nxr-evil.invalid"
_ARBITRARY_SUBDOMAIN_TITLE = "CORS: acepta cualquier subdominio arbitrario del dominio objetivo"
# Candidatos de source más probables a ser llamadas AJAX con datos sensibles
# (el caso real del lab: una API interna solo referenciada desde JS) — se
# priorizan, pero no excluyen al resto; _ENDPOINT_PROBE_MAX acota el coste.
_AJAX_LIKE_SOURCES = ("js", "api", "openapi")
_ENDPOINT_PROBE_MAX = 20


def _cors_headers(headers: dict[str, str] | None) -> tuple[str, str]:
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    return lowered.get(_ACAO, ""), lowered.get(_ACAC, "").lower()


def check(client: HttpClient, host: HostResult, base_url: str) -> list[Finding]:
    domain = urlparse(base_url).hostname
    return _run_probes(client, base_url, domain) if domain else []


def _run_probes(client: HttpClient, url: str, domain: str) -> list[Finding]:
    """Las 6 pruebas de CORS contra `url` — puede ser `base_url` (`check()`)
    o un endpoint descubierto cualquiera (`check_endpoints()`).
    """
    findings: list[Finding] = []

    # Probe 1: ¿refleja un origen arbitrario (no solo "*" estático)?
    res = client.get(url, headers={"Origin": _EVIL_ORIGIN})
    if res.ok:
        acao, acac = _cors_headers(res.headers)
        if acao == _EVIL_ORIGIN and acac == "true":
            findings.append(Finding(
                title="CORS: origen arbitrario reflejado con credenciales",
                severity=Severity.CRITICAL, confidence=Confidence.CERTAIN, module=MODULE_NAME,
                reference=_REFERENCE,
                detail=f"Al mandar Origin: {_EVIL_ORIGIN}, la respuesta lo refleja tal cual "
                       f"en {_ACAO} junto con {_ACAC}: true — cualquier origen puede leer "
                       "respuestas autenticadas (robo de datos de sesión entre dominios). "
                       "Verificar manualmente con un origen propio antes de confirmar impacto.",
            ))
        elif acao == _EVIL_ORIGIN:
            findings.append(Finding(
                title="CORS: origen arbitrario reflejado (sin credenciales)",
                severity=Severity.MEDIUM, confidence=Confidence.FIRM, module=MODULE_NAME,
                reference=_REFERENCE,
                detail=f"La respuesta refleja el Origin enviado ({_EVIL_ORIGIN}) en {_ACAO}, "
                       "sin Allow-Credentials — impacto limitado a datos no sensibles "
                       "servidos sin autenticación, pero sigue siendo una mala práctica.",
            ))
        elif acao == "*":
            findings.append(Finding(
                title="CORS: Access-Control-Allow-Origin: * (sin credenciales)",
                severity=Severity.LOW, confidence=Confidence.CERTAIN, module=MODULE_NAME,
                reference=_REFERENCE,
                detail="Permisivo (cualquier origen puede leer la respuesta), pero sin "
                       "Allow-Credentials el impacto es limitado a contenido no autenticado.",
            ))

    # Probe 2: Origin: null (iframes sandboxed, redirecciones data:/file:, ...).
    res_null = client.get(url, headers={"Origin": "null"})
    if res_null.ok:
        acao_null, acac_null = _cors_headers(res_null.headers)
        if acao_null == "null":
            severity = Severity.HIGH if acac_null == "true" else Severity.MEDIUM
            findings.append(Finding(
                title="CORS: origen 'null' aceptado",
                severity=severity, confidence=Confidence.CERTAIN, module=MODULE_NAME,
                reference=_REFERENCE,
                detail="La respuesta acepta Origin: null"
                       + (" junto con Allow-Credentials: true" if acac_null == "true" else "")
                       + " — explotable desde un iframe sandboxed, una redirección "
                         "data:/file: o un documento sin origen. Verificar manualmente.",
            ))

    findings.extend(_probe_bypass_variants(client, url, domain))

    return findings


def _probe_bypass_variants(client: HttpClient, base_url: str, domain: str) -> list[Finding]:
    findings: list[Finding] = []

    # Probe 3: coincidencia de SUFIJO sin límite de subdominio — "eviltarget.com"
    # termina en "target.com" como subcadena, sin que haya un punto delante.
    suffix_origin = f"https://evil{domain}"
    res = client.get(base_url, headers={"Origin": suffix_origin})
    if res.ok:
        acao, acac = _cors_headers(res.headers)
        if acao == suffix_origin:
            findings.append(Finding(
                title="CORS: bypass por coincidencia de sufijo",
                severity=Severity.CRITICAL if acac == "true" else Severity.HIGH,
                confidence=Confidence.CERTAIN, module=MODULE_NAME, reference=_REFERENCE,
                detail=f"Al mandar Origin: {suffix_origin} (el dominio objetivo con un prefijo "
                       "pegado, sin punto delante) la respuesta lo refleja igualmente — el "
                       "validador probablemente usa 'endswith'/'in' sobre el dominio en vez de "
                       "parsear la URL del Origin, así que CUALQUIER dominio que termine en el "
                       "del objetivo (sin ser realmente un subdominio) pasa el filtro."
                       + (" Con Allow-Credentials: true, esto es explotable de inmediato." if acac == "true" else ""),
            ))

    # Probe 4: coincidencia de PREFIJO — "target.com.evil.invalid" empieza por "target.com".
    prefix_origin = f"https://{domain}.nxr-evil.invalid"
    res = client.get(base_url, headers={"Origin": prefix_origin})
    if res.ok:
        acao, acac = _cors_headers(res.headers)
        if acao == prefix_origin:
            findings.append(Finding(
                title="CORS: bypass por coincidencia de prefijo",
                severity=Severity.CRITICAL if acac == "true" else Severity.HIGH,
                confidence=Confidence.CERTAIN, module=MODULE_NAME, reference=_REFERENCE,
                detail=f"Al mandar Origin: {prefix_origin} (el dominio objetivo seguido de un "
                       "dominio cualquiera del atacante) la respuesta lo refleja igualmente — "
                       "el validador probablemente usa 'startswith' sobre el dominio en vez de "
                       "parsear la URL del Origin, así que un atacante que registre CUALQUIER "
                       f"dominio con el prefijo '{domain}' pasa el filtro."
                       + (" Con Allow-Credentials: true, esto es explotable de inmediato." if acac == "true" else ""),
            ))

    # Probe 5: ¿acepta un subdominio ARBITRARIO (ni siquiera tiene que existir)?
    # No requiere un takeover para ser una mala práctica, pero si alguno de los
    # subdominios del objetivo SÍ tiene un takeover confirmado, combinado con
    # esto es explotación directa — ver correlate_with_takeover más abajo.
    arbitrary_origin = f"https://nxr-cors-canary.{domain}"
    res = client.get(base_url, headers={"Origin": arbitrary_origin})
    if res.ok:
        acao, acac = _cors_headers(res.headers)
        if acao == arbitrary_origin:
            findings.append(Finding(
                title=_ARBITRARY_SUBDOMAIN_TITLE,
                severity=Severity.HIGH if acac == "true" else Severity.MEDIUM,
                confidence=Confidence.FIRM, module=MODULE_NAME, reference=_REFERENCE,
                detail=f"Al mandar Origin: {arbitrary_origin} (un subdominio inventado, que no "
                       f"tiene por qué existir) la respuesta lo refleja igualmente — el validador "
                       f"acepta cualquier *.{domain} sin comprobar que ese subdominio sea uno de "
                       "los que realmente sirve contenido propio. Si alguno de los subdominios "
                       "reales tiene un subdomain takeover confirmado, esto se convierte en lectura "
                       "cross-origin completa de respuestas autenticadas del dominio raíz."
                       + (" Con Allow-Credentials: true, el impacto ya es alto incluso sin takeover." if acac == "true" else ""),
            ))

    # Probe 6: confusión HTTP/HTTPS — si el sitio es HTTPS, ¿también acepta el
    # MISMO dominio pero por HTTP (sin TLS)?
    if base_url.lower().startswith("https://"):
        http_origin = f"http://{domain}"
        res = client.get(base_url, headers={"Origin": http_origin})
        if res.ok:
            acao, acac = _cors_headers(res.headers)
            if acao == http_origin:
                findings.append(Finding(
                    title="CORS: acepta el mismo dominio por HTTP sin TLS",
                    severity=Severity.HIGH if acac == "true" else Severity.MEDIUM,
                    confidence=Confidence.CERTAIN, module=MODULE_NAME, reference=_REFERENCE,
                    detail=f"El sitio sirve por HTTPS pero acepta Origin: {http_origin} (mismo "
                           "dominio, sin TLS) — un atacante en la misma red (Wi-Fi público, MITM) "
                           "que intercepte o sirva una página HTTP de ese dominio puede usarla "
                           "para leer respuestas HTTPS autenticadas vía CORS."
                           + (" Con Allow-Credentials: true, el impacto es inmediato." if acac == "true" else ""),
                ))

    return findings


def check_endpoints(client: HttpClient, host: HostResult) -> list[Finding]:
    """Repite las 6 pruebas de `check()` contra una muestra acotada de
    `host.endpoints` GET, para cubrir CORS mal configurado en un endpoint
    AJAX concreto en vez de solo en la raíz (ver docstring del módulo —
    caso real: `/accountDetails`, nunca enlazado desde la raíz). Llamar
    DESPUÉS de que `endpoint_discovery`/`api_discovery`/`sensitive_files`
    hayan terminado de poblar `host.endpoints`.
    """
    candidates = sorted(
        (e for e in host.endpoints if e.method == "GET"),
        key=lambda e: 0 if e.source in _AJAX_LIKE_SOURCES else 1,
    )[:_ENDPOINT_PROBE_MAX]

    findings: list[Finding] = []
    for ep in candidates:
        domain = urlparse(ep.url).hostname
        if not domain:
            continue
        for finding in _run_probes(client, ep.url, domain):
            finding.title = f"{finding.title} — {ep.url}"
            findings.append(finding)
    return findings


def correlate_with_takeover(result: ScanResult) -> None:
    """Cruza, DESPUÉS de evaluar todos los subdominios, el hallazgo de
    "acepta cualquier subdominio arbitrario" (`check()`, arriba) con un
    takeover CONFIRMADO (`takeover.py`, `Confidence.CERTAIN`) en cualquiera
    de ellos — ninguno de los dos módulos puede ver esto por sí solo: `check`
    solo evalúa un host, y `takeover` corre por subdominio sin saber nada de
    CORS. Mismo patrón que `cve_intel.enrich`: un paso de correlación aparte
    después de que `result.hosts` está completo, nunca durante la Fase 2.
    """
    root = result.hosts.get(result.target)
    if root is None:
        return
    if not any(f.module == MODULE_NAME and f.title == _ARBITRARY_SUBDOMAIN_TITLE
               for f in root.findings):
        return

    takeover_hits = [
        (hostname, f) for hostname, host in result.hosts.items()
        for f in host.findings
        if f.module == "takeover" and f.confidence == Confidence.CERTAIN
    ]
    if not takeover_hits:
        return

    hosts_list = ", ".join(hostname for hostname, _ in takeover_hits)
    root.add_finding(
        "CORS + subdomain takeover: lectura cross-origin explotable AHORA",
        Severity.CRITICAL,
        "El dominio raíz acepta cualquier subdominio arbitrario como Origin "
        f"(ver hallazgo de CORS) y {hosts_list} tiene un subdomain takeover "
        "confirmado — un atacante puede alojar contenido real en ese "
        "subdominio y usarlo para leer respuestas autenticadas del dominio "
        "raíz vía CORS, sin necesitar ningún otro paso. Máxima prioridad.",
        reference=_REFERENCE, module=MODULE_NAME, confidence=Confidence.CERTAIN,
    )
