"""Descubrimiento de superficie de API.

Cuatro fuentes independientes, todas aditivas:

1. **OpenAPI/Swagger** (`discover_openapi`): si la app publica su propia
   especificación, es la mejor fuente posible — documenta TODA la
   superficie real, incluidas rutas que ningún fuzzing adivinaría nunca.
2. **GraphQL** (`discover_graphql`): prueba introspección estándar contra
   las rutas habituales; si está habilitada, expone el esquema completo.
3. **Metadatos OAuth/OIDC** (`discover_oauth_metadata`): openid-configuration
   / oauth-authorization-server (RFC 8414) — documentos que anuncian los
   endpoints del flujo OAuth (token, introspección, registro de clientes...).
4. **Fuzzing** (el resto de este módulo, ya existía): gate barato
   (`config.API_PROBE_PATHS`) antes de fuzzear con `config.WORDLIST_API`.

OJO al anclaje del fuzzing: las entradas de api-endpoints.txt YA empiezan
por `api/` (p. ej. `api/v1/users`), así que el fuzz es `{base_url}/FUZZ`,
NO `{base_url}/api/FUZZ` — si no, saldría `.../api/api/v1/users`. Por eso
se reutiliza `fuzzing.run_ffuf` tal cual (ya apunta a `{base_url}/FUZZ`).
"""
from __future__ import annotations

import json
from urllib.parse import quote, urljoin

from .. import config
from ..http_client import HttpClient
from ..models import Confidence, Endpoint, Finding, HostResult, Severity
from . import fuzzing

MODULE_NAME = "api_discovery"
_AUTH_DENIED_CODES = (401, 403)
_GRAPHQL_INTROSPECTION_QUERY = "query NxrIntrospectionProbe { __schema { queryType { name } } }"


def api_root_exists(client: HttpClient, base_url: str) -> str | None:
    """Primer path de `config.API_PROBE_PATHS` que da señal de vida (no
    `0`/`404`) — protegido, redirigido o accesible cuentan igual, todo
    menos "no existe".
    """
    for path in config.API_PROBE_PATHS:
        status = client.status_only(f"{base_url}/{path}")
        if status not in (0, 404):
            return path
    return None


def _parse_openapi_spec(data: dict) -> list[dict]:
    """`data` ya es el JSON parseado de la spec. Devuelve una entrada por
    cada combinación (ruta, método) documentada, con sus parámetros de
    query (vacíos, como el resto de fuentes) y si el body es JSON — eso
    alimenta directamente `Endpoint.body_type` para que `--active-probes`
    pruebe con el content-type correcto (ver brief: "método/body-type
    correcto en active_probes").
    """
    if not isinstance(data, dict) or "paths" not in data:
        return []
    if "swagger" not in data and "openapi" not in data:
        return []  # JSON válido pero no es una spec OpenAPI/Swagger real

    out = []
    for path, methods in data.get("paths", {}).items():
        if not isinstance(methods, dict) or not isinstance(path, str):
            continue
        for method, spec in methods.items():
            if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE") or not isinstance(spec, dict):
                continue
            params = {
                p.get("name"): ""
                for p in (spec.get("parameters") or [])
                if isinstance(p, dict) and p.get("in") == "query" and p.get("name")
            }
            request_body = spec.get("requestBody")
            body_type = "form"
            if isinstance(request_body, dict) and "application/json" in (request_body.get("content") or {}):
                body_type = "json"
            out.append({"path": path, "method": method.upper(), "params": params, "body_type": body_type})
    return out


def discover_openapi(client: HttpClient, host: HostResult, base_url: str) -> list[Finding]:
    """Prueba `config.OPENAPI_PROBE_PATHS` y, con la primera que devuelva
    una spec real (JSON con "paths" y "swagger"/"openapi"), vuelca todas
    sus operaciones como `Endpoint` nuevos. Corre siempre, independiente
    del gate de `api_root_exists` — una spec puede vivir fuera de /api.
    """
    for probe_path in config.OPENAPI_PROBE_PATHS:
        res = client.get(f"{base_url}/{probe_path}", timeout=10)
        if not res.ok or res.status_code != 200:
            continue
        try:
            data = json.loads(res.text)
        except ValueError:
            continue
        entries = _parse_openapi_spec(data)
        if not entries:
            continue

        existing_keys = {ep.key for ep in host.endpoints}
        new_endpoints = []
        for entry in entries:
            url = urljoin(f"{base_url}/", entry["path"].lstrip("/"))
            ep = Endpoint(url=url, method=entry["method"], params=entry["params"],
                          source="openapi", found_in=f"{base_url}/{probe_path}",
                          body_type=entry["body_type"])
            if ep.key not in existing_keys:
                existing_keys.add(ep.key)
                new_endpoints.append(ep)
        host.endpoints.extend(new_endpoints)

        return [Finding(
            title=f"Especificación OpenAPI/Swagger expuesta: /{probe_path}",
            severity=Severity.LOW, confidence=Confidence.CERTAIN, module=MODULE_NAME,
            detail=f"{len(entries)} operación(es) documentadas, {len(new_endpoints)} "
                   "endpoint(s) nuevo(s) añadidos a los descubiertos. Una especificación "
                   "pública documenta TODA la superficie de la API, incluidas rutas que el "
                   "fuzzing nunca habría adivinado — revisar manualmente las más sensibles.",
        )]
    return []


def discover_oauth_metadata(client: HttpClient, host: HostResult, base_url: str) -> list[Finding]:
    """Metadatos de OAuth 2.0 Authorization Server (RFC 8414) / OpenID
    Connect Discovery: documentos JSON bien conocidos que anuncian TODOS
    los endpoints del flujo (autorización, token, introspección,
    revocación, registro dinámico de clientes...). Estas rutas ya pueden
    aparecer como hit de fuzzing normal, pero sin esto nadie leía su
    contenido — cada endpoint que anuncian es una ruta nueva, a menudo más
    interesante que la que lo reveló.
    """
    findings: list[Finding] = []
    for probe_path in config.OAUTH_METADATA_PROBE_PATHS:
        res = client.get(f"{base_url}/{probe_path}", timeout=10)
        if not res.ok or res.status_code != 200:
            continue
        try:
            data = json.loads(res.text)
        except ValueError:
            continue
        if not isinstance(data, dict) or "issuer" not in data:
            continue  # JSON válido pero sin pinta real de metadatos OAuth/OIDC

        existing_keys = {ep.key for ep in host.endpoints}
        new_endpoints = []
        discovered = []
        for meta_key in config.OAUTH_METADATA_ENDPOINT_KEYS:
            url = data.get(meta_key)
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                continue
            discovered.append(f"{meta_key}: {url}")
            ep = Endpoint(url=url, method="GET", source="oauth_metadata",
                          found_in=f"{base_url}/{probe_path}")
            if ep.key not in existing_keys:
                existing_keys.add(ep.key)
                new_endpoints.append(ep)
        host.endpoints.extend(new_endpoints)

        findings.append(Finding(
            title=f"Metadatos OAuth/OIDC expuestos: /{probe_path}",
            severity=Severity.LOW, confidence=Confidence.CERTAIN, module=MODULE_NAME,
            detail=f"{len(discovered)} endpoint(s) anunciados, {len(new_endpoints)} nuevo(s) "
                   f"añadidos a los descubiertos: {'; '.join(discovered) or '—'}. Revisar en "
                   "especial registration_endpoint (registro dinámico de clientes, a veces sin "
                   "autenticación) e introspection_endpoint/revocation_endpoint.",
        ))
        if isinstance(data.get("registration_endpoint"), str):
            findings.append(Finding(
                title="Registro dinámico de clientes OAuth habilitado",
                severity=Severity.MEDIUM, confidence=Confidence.TENTATIVE, module=MODULE_NAME,
                detail=f"registration_endpoint presente en los metadatos "
                       f"({data['registration_endpoint']}) — si no exige autenticación, "
                       "cualquiera puede registrar un client_id/secret propio. Verificar "
                       "manualmente con una petición POST sin credenciales.",
            ))
    return findings


def discover_graphql(client: HttpClient, host: HostResult, base_url: str) -> list[Finding]:
    """Prueba `config.GRAPHQL_PROBE_PATHS` con una query de introspección
    estándar. Si el esquema vuelve completo, además comprueba si el MISMO
    endpoint acepta la query por GET (query string) — eso implica que una
    petición simple, sin preflight CORS, puede ejecutar queries en nombre
    de una víctima con sesión activa (riesgo de CSRF vía GraphQL-over-GET).
    """
    for probe_path in config.GRAPHQL_PROBE_PATHS:
        url = f"{base_url}/{probe_path}"
        res = client.request("POST", url, json_body={"query": _GRAPHQL_INTROSPECTION_QUERY}, timeout=10)
        if not res.ok or res.status_code not in (200, 400):
            continue
        try:
            data = json.loads(res.text)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue

        raw_data = data.get("data")
        schema = raw_data.get("__schema") if isinstance(raw_data, dict) else None
        looks_like_graphql = schema is not None or "errors" in data
        if not looks_like_graphql:
            continue  # 200 con JSON que no tiene pinta de respuesta GraphQL: otra cosa

        ep = Endpoint(url=url, method="POST", params={}, source="api", found_in=url, body_type="json")
        if ep.key not in {e.key for e in host.endpoints}:
            host.endpoints.append(ep)

        if not schema:
            return [Finding(
                title=f"Endpoint GraphQL detectado (introspección deshabilitada): {probe_path}",
                severity=Severity.INFO, confidence=Confidence.FIRM, module=MODULE_NAME,
                detail="Responde con forma de GraphQL (errors/data) pero la query de "
                       "introspección estándar no devolvió el esquema — introspección "
                       "deshabilitada o restringida, buena práctica del lado del servidor.",
            )]

        findings = [Finding(
            title=f"GraphQL con introspección HABILITADA: {probe_path}",
            severity=Severity.MEDIUM, confidence=Confidence.CERTAIN, module=MODULE_NAME,
            detail="La query de introspección estándar (__schema) devolvió el esquema "
                   "completo: todos los tipos, queries y mutations disponibles, incluidos "
                   "los que no usa el frontend. Revisar manualmente con una herramienta "
                   "como GraphQL Voyager o InQL; no se ha llamado a ninguna mutation.",
        )]

        get_url = f"{url}?query={quote(_GRAPHQL_INTROSPECTION_QUERY)}"
        get_res = client.get(get_url, timeout=10)
        if get_res.ok and get_res.status_code == 200:
            try:
                get_data = json.loads(get_res.text)
            except ValueError:
                get_data = None
            get_schema = (
                get_data.get("data", {}).get("__schema")
                if isinstance(get_data, dict) and isinstance(get_data.get("data"), dict) else None
            )
            if get_schema:
                findings.append(Finding(
                    title=f"GraphQL acepta queries vía GET: {probe_path}",
                    severity=Severity.MEDIUM, confidence=Confidence.CERTAIN, module=MODULE_NAME,
                    detail="El mismo endpoint ejecutó la query de introspección enviada por "
                           "GET (query string), no solo por POST. Una petición GET no dispara "
                           "preflight CORS, lo que facilita un CSRF que ejecute queries (no "
                           "mutations, salvo que el servidor también las acepte así) en "
                           "nombre de una víctima con sesión activa.",
                ))
        return findings
    return []


def _looks_auth_gated(results: list[dict]) -> bool:
    """True si la mayoría de resultados del fuzz son 401/403 — indicio de
    que la API exige autenticación por defecto, útil para detectar las
    rutas que NO la exigen (candidato a control de acceso roto).
    """
    if not results:
        return False
    denied = sum(1 for r in results if r.get("status") in _AUTH_DENIED_CODES)
    return denied > len(results) / 2


def discover(client: HttpClient, host: HostResult, base_url: str,
            cookie_header: str | None = None,
            max_seconds: int = config.API_FUZZ_MAX_SECONDS,
            proxy: str | None = None, fuzz_enabled: bool = True,
            rate_limit: float | None = None) -> list[Finding]:
    """`fuzz_enabled=False` (--no-api-fuzz) desactiva SOLO el fuzz con
    api-endpoints.txt (la parte cara) — OpenAPI/GraphQL son unas pocas
    peticiones fijas y siguen corriendo; el flag nunca las menciona.
    """
    findings: list[Finding] = []
    findings += discover_openapi(client, host, base_url)
    findings += discover_graphql(client, host, base_url)
    findings += discover_oauth_metadata(client, host, base_url)

    if not fuzz_enabled:
        return findings

    hit = api_root_exists(client, base_url)
    if hit is None:
        return findings

    try:
        run = fuzzing.run_ffuf(base_url, wordlist=config.WORDLIST_API,
                               max_seconds=max_seconds, cookie_header=cookie_header, proxy=proxy,
                               rate_limit=rate_limit)
    except FileNotFoundError:
        findings.append(Finding(
            title="Descubrimiento de API omitido", severity=Severity.INFO, module=MODULE_NAME,
            detail=f"Se detectó un árbol /{hit} pero api-endpoints.txt o ffuf no están "
                   "disponibles — instala seclists/ffuf para activarlo.",
        ))
        return findings

    clean, suspicious, _forbidden = fuzzing.classify_results(run.results)

    existing_urls = {d.url for d in host.directories_clean}
    new_clean = [hit_ for hit_ in clean if hit_.url not in existing_urls]
    host.directories_clean.extend(new_clean)

    existing_keys = {ep.key for ep in host.endpoints}
    api_endpoints = []
    for directory_hit in clean:
        if directory_hit.status != 200:
            continue
        endpoint = Endpoint(url=directory_hit.url, method="GET", source="api", found_in=base_url)
        if endpoint.key not in existing_keys:
            existing_keys.add(endpoint.key)
            api_endpoints.append(endpoint)
    host.endpoints.extend(api_endpoints)

    if clean:
        findings.append(Finding(
            title=f"{len(clean)} ruta(s) de API descubiertas bajo /{hit}",
            severity=Severity.LOW, confidence=Confidence.FIRM, module=MODULE_NAME,
            detail=f"Wordlist: api-endpoints.txt. Ver endpoints en el reporte "
                   f"(origen 'api'). {len(suspicious)} resultado(s) descartados como ruido.",
        ))

    for directory_hit in clean:
        name = directory_hit.url.lower()
        hint = next((h for h in config.API_SENSITIVE_HINTS if h in name), None)
        if hint:
            findings.append(Finding(
                title=f"Ruta de API sensible: {directory_hit.url}",
                severity=Severity.MEDIUM, confidence=Confidence.FIRM, module=MODULE_NAME,
                detail=f"El nombre de la ruta sugiere funcionalidad interesante ('{hint}'). "
                       f"Status: {directory_hit.status}. Revisar manualmente.",
            ))

    # Control de acceso roto: la API en conjunto exige auth (mayoría
    # 401/403) pero esta ruta concreta respondió 200 sin cookie de sesión.
    if not cookie_header and _looks_auth_gated(run.results):
        for directory_hit in clean[:10]:
            if directory_hit.status == 200:
                findings.append(Finding(
                    title=f"Posible control de acceso roto: {directory_hit.url}",
                    severity=Severity.MEDIUM, confidence=Confidence.TENTATIVE, module=MODULE_NAME,
                    detail="La mayoría de rutas de esta API devuelven 401/403 sin sesión, "
                           "pero esta respondió 200 sin enviar ninguna cookie. Verificar "
                           "manualmente si debería requerir autenticación.",
                ))

    return findings
