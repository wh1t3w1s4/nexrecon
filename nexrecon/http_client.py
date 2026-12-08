"""Cliente HTTP centralizado.

En el bash, cada función hacía su propio `curl -s -k -L -A "$ua" ...`
suelto, repitiendo flags por todas partes. Aquí hay un único punto con
sesión persistente (reutiliza conexiones), rotación de User-Agent por
petición, timeouts consistentes y manejo de errores homogéneo.

Una sesión por hilo: `requests.Session` no está documentada como
thread-safe y este cliente se usa desde varios ThreadPoolExecutor a la vez.
"""
from __future__ import annotations

import ipaddress
import random
import threading
import time
from dataclasses import dataclass

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from . import config
from .auth import AuthContext
from .scope import EMPTY_SCOPE, ScopeRules

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def _cookie_domain(scope: str) -> str:
    """Dominio de cookie para `http.cookiejar` a partir del objetivo.

    Quita el puerto (las cookies no lo incluyen). Con nombres DNS usa punto
    inicial (host + subdominios); con IPs, coincidencia exacta; y los hosts
    sin punto (localhost) los trata cookiejar como `<host>.local`.
    """
    host = scope.rsplit("@", 1)[-1]
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host  # IPv6 sin corchetes: intacto
    host = host.strip("[]").lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if "." not in host:
        host += ".local"
    return f".{host}"


_RETRY = Retry(total=1, backoff_factor=0.5, status_forcelist=[])


@dataclass
class FetchResult:
    ok: bool
    status_code: int = 0
    headers: dict[str, str] | None = None
    set_cookie_raw: list[str] | None = None
    text: str = ""
    final_url: str = ""
    error: str = ""
    content: bytes = b""   # crudo, sin decodificar — firmas binarias (.DS_Store, ZIP...)
    elapsed: float = 0.0   # segundos de ida y vuelta — SQLi ciego basado en tiempo


class HttpClient:
    def __init__(self, timeout: int = config.HTTP_TIMEOUT,
                 auth: AuthContext | None = None, scope_domain: str | None = None,
                 proxy: str | None = None, rate_limit: float | None = None,
                 scope_rules: ScopeRules | None = None):
        """`auth` + `scope_domain`: cookies de sesión (--cookie). Se acotan
        a `scope_domain` y sus subdominios; este mismo cliente consulta
        servicios de terceros (crt.sh, Shodan, ipsort) y no deben recibirlas.

        `proxy` (--proxy, p. ej. "http://127.0.0.1:8080"): para inspeccionar
        con Burp/ZAP el tráfico que esta herramienta manda AL OBJETIVO. Las
        llamadas a APIs de terceros (crt.sh, Shodan, OSV.dev, EPSS/KEV...)
        pasan `bypass_proxy=True` en cada sitio de llamada para no
        enrutarlas también — ese tráfico no es parte de lo que se quiere
        inspeccionar y, en entornos air-gapped, el proxy ni siquiera tendría
        salida hacia esos hosts.

        `rate_limit` (--rate-limit, peticiones/segundo) y `scope_rules`
        (--scope, ver `nexrecon.scope`): igual que `proxy`, solo aplican al
        tráfico hacia el objetivo (`bypass_proxy=False`) — ni terceros se
        limitan de ritmo por una regla pensada para EL objetivo, ni el
        alcance del objetivo tiene sentido aplicado a crt.sh/Shodan/OSV.dev.
        """
        if auth and not scope_domain:
            raise ValueError("auth requiere scope_domain para no enviar la cookie a terceros")
        self.timeout = timeout
        self.auth = auth
        self._scope_domain = scope_domain
        self.proxies = {"http": proxy, "https": proxy} if proxy else None
        self.rate_limit = rate_limit
        self.scope_rules = scope_rules or EMPTY_SCOPE
        self._local = threading.local()
        self._sessions: list[requests.Session] = []
        self._lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._next_allowed = 0.0

    def _throttle(self) -> None:
        if not self.rate_limit:
            return
        min_interval = 1.0 / self.rate_limit
        with self._rate_lock:
            now = time.monotonic()
            wait = self._next_allowed - now
            if wait > 0:
                time.sleep(wait)
                now = time.monotonic()
            self._next_allowed = max(now, self._next_allowed) + min_interval

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is not None:
            return session

        session = requests.Session()
        adapter = HTTPAdapter(max_retries=_RETRY)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.verify = False
        if self.auth:
            for name, value in self.auth.cookies.items():
                session.cookies.set(name, value, domain=_cookie_domain(self._scope_domain), path="/")
        self._local.session = session
        with self._lock:
            self._sessions.append(session)
        return session

    @staticmethod
    def random_ua() -> str:
        return random.choice(config.USER_AGENTS)

    def request(self, method: str, url: str, params: dict[str, str] | None = None,
                data: dict[str, str] | None = None, json_body: dict | list | None = None,
                headers: dict[str, str] | None = None,
                allow_redirects: bool = True, timeout: int | None = None,
                bypass_proxy: bool = False) -> FetchResult:
        """Punto de entrada genérico. `get()`/`post()` son atajos sobre este
        para no romper las llamadas existentes en el resto de módulos.
        `json_body` es para APIs que esperan JSON de verdad (p. ej. OSV.dev),
        no form-data — `.post()` solo cubre ese segundo caso.

        `bypass_proxy=True`: ignora `self.proxies` (--proxy), `self.scope_rules`
        (--scope) y `self.rate_limit` (--rate-limit) para ESTA petición. Lo
        usan los módulos que consultan servicios de terceros (crt.sh, Shodan,
        OSV.dev, EPSS, CISA KEV...) — ese tráfico nunca debe salir por el
        proxy de inspección del objetivo, ni limitarse de ritmo por una regla
        pensada para el objetivo, ni evaluarse contra un alcance que es sobre
        el objetivo, no sobre crt.sh.
        """
        if not bypass_proxy and not self.scope_rules.url_allowed(url):
            return FetchResult(ok=False, error="fuera de alcance (--scope o protección de logout)")
        if not bypass_proxy:
            self._throttle()

        req_headers = {"User-Agent": self.random_ua()}
        if headers:
            req_headers.update(headers)
        try:
            # `verify=False` explícito en CADA petición, no solo al crear la
            # sesión (`session.verify = False` más arriba): si el entorno
            # tiene `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE` definida (habitual
            # en redes corporativas/VPN con CA propia), `requests` ignora
            # `session.verify` y vuelve a activar la verificación en cada
            # llamada salvo que se pase `verify=` explícito aquí — y
            # verificar certificados es justo lo que NO queremos: muchos de
            # los targets (labs, entornos internos) usan certificados
            # autofirmados o de una CA que no está en el almacén del sistema.
            resp = self._session().request(
                method, url, params=params, data=data, json=json_body, headers=req_headers,
                allow_redirects=allow_redirects, timeout=timeout or self.timeout, verify=False,
                proxies=None if bypass_proxy else self.proxies,
            )
            try:
                set_cookie = resp.raw.headers.getlist("Set-Cookie")
            except Exception:
                sc = resp.headers.get("Set-Cookie")
                set_cookie = [sc] if sc else []
            return FetchResult(
                ok=True,
                status_code=resp.status_code,
                headers=dict(resp.headers),
                set_cookie_raw=set_cookie,
                text=resp.text,
                final_url=resp.url,
                content=resp.content,
                elapsed=resp.elapsed.total_seconds(),
            )
        except requests.RequestException as exc:
            return FetchResult(ok=False, error=str(exc))

    def get(self, url: str, headers: dict[str, str] | None = None,
            allow_redirects: bool = True, timeout: int | None = None,
            bypass_proxy: bool = False) -> FetchResult:
        return self.request("GET", url, headers=headers,
                             allow_redirects=allow_redirects, timeout=timeout,
                             bypass_proxy=bypass_proxy)

    def post(self, url: str, data: dict[str, str] | None = None,
             headers: dict[str, str] | None = None,
             allow_redirects: bool = True, timeout: int | None = None,
             bypass_proxy: bool = False) -> FetchResult:
        return self.request("POST", url, data=data, headers=headers,
                             allow_redirects=allow_redirects, timeout=timeout,
                             bypass_proxy=bypass_proxy)

    def status_only(self, url: str, headers: dict[str, str] | None = None,
                     allow_redirects: bool = True, timeout: int | None = None,
                     bypass_proxy: bool = False) -> int:
        result = self.get(url, headers=headers, allow_redirects=allow_redirects,
                           timeout=timeout, bypass_proxy=bypass_proxy)
        return result.status_code if result.ok else 0

    def close(self) -> None:
        with self._lock:
            for session in self._sessions:
                session.close()
            self._sessions.clear()

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
