"""Descubrimiento de superficie de API y metadatos ".well-known".

Seis fuentes independientes, todas aditivas:

1. **OpenAPI/Swagger** (`discover_openapi`): si la app publica su propia
   especificación, es la mejor fuente posible — documenta TODA la
   superficie real, incluidas rutas que ningún fuzzing adivinaría nunca.
2. **GraphQL** (`discover_graphql`): prueba introspección estándar contra
   las rutas habituales; si está habilitada, expone el esquema completo.
3. **Metadatos OAuth/OIDC** (`discover_oauth_metadata`): openid-configuration
   / oauth-authorization-server (RFC 8414) — documentos que anuncian los
   endpoints del flujo OAuth (token, introspección, registro de clientes...).
4. **security.txt** (`discover_security_txt`, RFC 9116): contacto/política
   de divulgación responsable — puro recon, útil para un pentest
   autorizado/bug bounty, no una vulnerabilidad en sí.
5. **App Links/Universal Links** (`discover_app_associations`):
   `assetlinks.json` (Android) y `apple-app-site-association` (iOS) —
   qué apps móviles puede reclamar el dominio, más un chequeo de higiene
   (`"paths": ["*"]` en iOS, alcance más amplio del necesario).
6. **Fuzzing** (el resto de este módulo, ya existía): gate barato
   (`config.API_PROBE_PATHS`) antes de fuzzear con `config.WORDLIST_API`.

OJO al anclaje del fuzzing: las entradas de api-endpoints.txt YA empiezan
por `api/` (p. ej. `api/v1/users`), así que el fuzz es `{base_url}/FUZZ`,
NO `{base_url}/api/FUZZ` — si no, saldría `.../api/api/v1/users`. Por eso
se reutiliza `fuzzing.run_ffuf` tal cual (ya apunta a `{base_url}/FUZZ`).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlparse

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


def _spec_path_prefix(data: dict, base_url: str) -> str:
    """Prefijo de ruta que la spec declara para TODAS sus operaciones:
    `basePath` (Swagger 2.0) o la ruta de `servers[0].url` (OpenAPI 3) si es
    relativa o apunta al mismo host. Sin prefijo, "" (comportamiento de antes).

    Bug silencioso: una spec con `basePath: /api/v1` y `paths: {"/users": ...}`
    se volcaba como `/users` en vez de `/api/v1/users` — cada Endpoint apuntaba
    a una ruta inexistente y todo lo que lo consume (CORS en endpoints,
    --active-probes) recibía 404 sin ningún aviso, indistinguible de "limpio".
    Un `servers` que apunta a OTRO host se ignora a propósito: esos endpoints
    no son de este objetivo.
    """
    base_path = data.get("basePath")
    if isinstance(base_path, str) and base_path.strip("/"):
        return "/" + base_path.strip("/")
    servers = data.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        server_url = servers[0].get("url")
        if isinstance(server_url, str) and "{" not in server_url:
            parsed = urlparse(server_url)
            same_host = not parsed.netloc or parsed.netloc.lower() == urlparse(base_url).netloc.lower()
            if same_host and parsed.path.strip("/"):
                return "/" + parsed.path.strip("/")
    return ""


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
        prefix = _spec_path_prefix(data, base_url)
        for entry in entries:
            path = f"{prefix}/{entry['path'].lstrip('/')}" if prefix else entry["path"]
            url = urljoin(f"{base_url}/", path.lstrip("/"))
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
            # Solo endpoints del PROPIO host pasan a host.endpoints. Un IdP
            # externo (login.microsoftonline.com, accounts.google.com, un
            # Keycloak de otro dominio...) se sigue listando en el detalle del
            # hallazgo, pero registrarlo como Endpoint lo convertía en objetivo
            # de cors.check_endpoints y de --active-probes — tráfico de prueba
            # contra un tercero fuera del alcance autorizado.
            if urlparse(url).netloc.lower() != urlparse(base_url).netloc.lower():
                continue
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


def _parse_security_txt(text: str) -> dict[str, list[str]]:
    """`Clave: valor` por línea (RFC 9116); `#` inicia comentario, varias
    líneas pueden repetir la misma clave (p. ej. dos `Contact:`), así que
    cada valor se acumula en una lista.
    """
    fields: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key and value:
            fields.setdefault(key, []).append(value)
    return fields


def discover_security_txt(client: HttpClient, host: HostResult, base_url: str) -> list[Finding]:
    """RFC 9116: contacto/política de divulgación responsable. Puro recon
    (saber que existe una vía de contacto formal es útil para un pentest
    autorizado/bug bounty), no una vulnerabilidad — por eso CERTAIN/INFO.
    Validado por contenido: "Contact" es el único campo obligatorio del
    RFC, así que su ausencia descarta un 200 "no encontrado" genérico.
    """
    for probe_path in config.SECURITY_TXT_PROBE_PATHS:
        res = client.get(f"{base_url}/{probe_path}", timeout=10)
        if not res.ok or res.status_code != 200:
            continue
        fields = _parse_security_txt(res.text)
        if "Contact" not in fields:
            continue

        findings = [Finding(
            title=f"security.txt publicado: /{probe_path}",
            severity=Severity.INFO, confidence=Confidence.CERTAIN, module=MODULE_NAME,
            reference="https://www.rfc-editor.org/rfc/rfc9116",
            detail=f"Contact: {', '.join(fields['Contact'])}"
                   + (f" | Policy: {', '.join(fields['Policy'])}" if "Policy" in fields else "")
                   + (f" | Acknowledgments: {', '.join(fields['Acknowledgments'])}"
                      if "Acknowledgments" in fields else ""),
        )]

        expires = fields.get("Expires", [None])[0]
        if expires:
            try:
                expiry = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                if expiry < datetime.now(timezone.utc):
                    findings.append(Finding(
                        title="security.txt caducado", severity=Severity.LOW,
                        confidence=Confidence.TENTATIVE, module=MODULE_NAME,
                        detail=f"Expires: {expires} ya ha pasado — RFC 9116 recomienda tratar "
                               "un security.txt caducado como no fiable; puede ser un indicio "
                               "de que el proceso de seguridad detrás ya no se mantiene.",
                    ))
            except ValueError:
                pass
        return findings
    return []


def discover_app_associations(client: HttpClient, host: HostResult, base_url: str) -> list[Finding]:
    """App Links (Android, `assetlinks.json`) / Universal Links (iOS,
    `apple-app-site-association`): qué apps móviles puede "reclamar" el
    dominio para abrir enlaces dentro de la app en vez del navegador. Puro
    recon (nombres de paquete/App ID reales del mismo propietario), más un
    único chequeo de higiene: `"paths": ["*"]` en iOS permite que CUALQUIER
    ruta del dominio abra la app — alcance más amplio del que casi
    cualquier integración necesita de verdad.
    """
    findings: list[Finding] = []

    res = client.get(f"{base_url}/{config.ASSETLINKS_PROBE_PATH}", timeout=10)
    if res.ok and res.status_code == 200:
        try:
            data = json.loads(res.text)
        except ValueError:
            data = None
        if isinstance(data, list):
            packages = sorted({
                entry["target"]["package_name"]
                for entry in data
                if isinstance(entry, dict) and isinstance(entry.get("target"), dict)
                and isinstance(entry["target"].get("package_name"), str)
            })
            if packages:
                findings.append(Finding(
                    title=f"assetlinks.json publicado: /{config.ASSETLINKS_PROBE_PATH}",
                    severity=Severity.INFO, confidence=Confidence.CERTAIN, module=MODULE_NAME,
                    reference="https://developer.android.com/training/app-links/verify-android-applinks",
                    detail=f"App(s) Android autorizada(s) a reclamar enlaces de este dominio: "
                           f"{', '.join(packages)}.",
                ))

    for probe_path in config.APPLE_APP_SITE_ASSOCIATION_PROBE_PATHS:
        res = client.get(f"{base_url}/{probe_path}", timeout=10)
        if not res.ok or res.status_code != 200:
            continue
        try:
            data = json.loads(res.text)
        except ValueError:
            continue
        applinks = data.get("applinks") if isinstance(data, dict) else None
        details = applinks.get("details") if isinstance(applinks, dict) else None
        if not isinstance(details, list) or not details:
            continue

        app_ids = sorted({
            d.get("appID") or (d.get("appIDs") or [None])[0]
            for d in details if isinstance(d, dict) and (d.get("appID") or d.get("appIDs"))
        } - {None})
        findings.append(Finding(
            title=f"apple-app-site-association publicado: /{probe_path}",
            severity=Severity.INFO, confidence=Confidence.CERTAIN, module=MODULE_NAME,
            reference="https://developer.apple.com/documentation/xcode/supporting-universal-links-in-your-app",
            detail=f"App(s) iOS autorizada(s) a reclamar enlaces de este dominio: "
                   f"{', '.join(app_ids) or '—'}.",
        ))

        wildcard_paths = any(
            "*" in (d.get("paths") or []) for d in details if isinstance(d, dict)
        )
        if wildcard_paths:
            findings.append(Finding(
                title="Universal Links permite cualquier ruta del dominio ('*')",
                severity=Severity.LOW, confidence=Confidence.TENTATIVE, module=MODULE_NAME,
                detail="Al menos una entrada de apple-app-site-association tiene \"paths\": "
                       "[\"*\"] — la app móvil se abre para cualquier URL del dominio, un "
                       "alcance más amplio del que casi cualquier integración necesita; "
                       "revisar si es intencional.",
            ))
        break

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
    findings += discover_security_txt(client, host, base_url)
    findings += discover_app_associations(client, host, base_url)

    if not fuzz_enabled:
        return findings

    hit = api_root_exists(client, base_url)
    if hit is None:
        return findings

    try:
        run = fuzzing.run_ffuf(base_url, wordlist=config.WORDLIST_API,
                               max_seconds=max_seconds, cookie_header=cookie_header, proxy=proxy,
                               rate_limit=rate_limit,
                               scope_rules=getattr(client, "scope_rules", None))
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
