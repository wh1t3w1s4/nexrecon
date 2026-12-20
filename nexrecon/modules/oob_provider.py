"""Integración opcional con un servidor de interacción OOB compatible con
la API v2 de requestrepo (https://github.com/adrgs/requestrepo): crea una
sesión real (token + subdominio único) y permite consultar qué marcadores
recibieron una interacción real (HTTP o DNS) — la pieza que faltaba para
que `active_probes.run_oob` pueda confirmar hallazgos de verdad en vez de
dejar la verificación entera en manos del usuario.

Sirve tanto para la instancia pública (https://requestrepo.com) como para
una autoalojada (con `DOMAIN` propio) — basta con pasar la URL base en
`--oob-server`. Si no se usa ese flag, `--oob-domain` sigue funcionando
exactamente igual que antes (manual, sin este módulo) — esto es aditivo.

No se pudo probar en vivo contra un servidor real de requestrepo desde
este sandbox (sin red de salida hacia terceros no listados); cubierto por
tests con un `HttpClient` falso. El esquema exacto de la respuesta de
`GET /api/v2/requests` tampoco es un contrato estable y documentado, así
que `interactions_mention` busca el marcador como subcadena en CUALQUIER
campo de texto de cada interacción, en vez de asumir un nombre de campo
concreto (host/qname/hostname...) que podría cambiar.
"""
from __future__ import annotations

import json

from .. import config
from ..http_client import HttpClient

MODULE_NAME = "oob_provider"


def create_session(client: HttpClient, server_url: str,
                   admin_token: str | None = None) -> dict | None:
    """`POST /api/v2/sessions`. Devuelve el dict con `token`/`subdomain`/
    `domain`/`url`/`email`, o `None` ante cualquier fallo (servidor caído,
    429/403/503, JSON inesperado) — nunca rompe el escaneo, simplemente no
    hay confirmación automática para esta ejecución. `admin_token` solo
    hace falta en instancias autoalojadas que fijen `ADMIN_TOKEN`.
    """
    body = {"admin_token": admin_token} if admin_token else None
    res = client.request(
        "POST", f"{server_url.rstrip('/')}/api/v2/sessions",
        json_body=body, timeout=config.OOB_SESSION_TIMEOUT, bypass_proxy=True,
    )
    if not res.ok or res.status_code != 201:
        return None
    try:
        data = json.loads(res.text)
    except ValueError:
        return None
    if not isinstance(data, dict) or not data.get("token") or not data.get("domain"):
        return None
    return data


def poll_interactions(client: HttpClient, server_url: str, token: str,
                      wait: int = config.OOB_POLL_WAIT) -> list[dict]:
    """`GET /api/v2/requests?after=now&wait=N&view=summary`, autenticado
    con el token de la sesión — long-poll: el propio servidor espera hasta
    `wait` segundos si todavía no ha llegado nada nuevo, en vez de que el
    cliente tenga que reintentar a lo loco. Devuelve `[]` ante cualquier
    fallo o si la respuesta no tiene la forma esperada.
    """
    wait = min(wait, 60)  # tope documentado del propio servidor
    res = client.request(
        "GET", f"{server_url.rstrip('/')}/api/v2/requests",
        headers={"Authorization": f"Bearer {token}"},
        params={"after": "now", "wait": str(wait), "view": "summary"},
        timeout=wait + 15, bypass_proxy=True,
    )
    if not res.ok or res.status_code != 200:
        return []
    try:
        data = json.loads(res.text)
    except ValueError:
        return []
    requests_list = data.get("requests") if isinstance(data, dict) else None
    return requests_list if isinstance(requests_list, list) else []


def _flatten_text(obj) -> str:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        return " ".join(_flatten_text(v) for v in obj.values())
    if isinstance(obj, list):
        return " ".join(_flatten_text(v) for v in obj)
    return ""


def interactions_mention(marker_id: str, interactions: list[dict]) -> list[dict]:
    """Interacciones cuyo contenido completo menciona `marker_id` (el UUID
    corto del marcador, sin el dominio) en cualquier campo de texto — ver
    el docstring del módulo sobre por qué no se asume un nombre de campo.
    """
    return [i for i in interactions if isinstance(i, dict) and marker_id in _flatten_text(i)]
