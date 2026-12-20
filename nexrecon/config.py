"""Configuración centralizada: rutas, umbrales, listas de User-Agents y
la base de datos de vulnerabilidades por versión (equivalente a VULN_DB
en web-recon).
"""
from __future__ import annotations

import os
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Rutas y binarios externos (se siguen usando herramientas especializadas
# vía subprocess: no tiene sentido reimplementar ffuf, subfinder, whatweb,
# wafw00f o wpscan en Python, son motores maduros con años de desarrollo).
# ---------------------------------------------------------------------------
# Wordlist ligera por defecto: suficiente para CTFs típicos (HTB,
# PortSwigger, Hacker101) sin pagar el coste en tiempo de las ~20k
# líneas de big.txt, que queda reservada al modo --deep.
WORDLIST_DEFAULT = os.environ.get(
    "NEXRECON_WORDLIST", "/usr/share/seclists/Discovery/Web-Content/common.txt"
)
WORDLIST_DEEP = os.environ.get(
    "NEXRECON_WORDLIST_DEEP", "/usr/share/dirb/wordlists/big.txt"
)
HTTPX_BIN = os.environ.get("HTTPX_BIN", os.path.expanduser("~/.go/bin/httpx"))
WPSCAN_API_TOKEN = os.environ.get("WPSCAN_API_TOKEN", "")
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY", "")

DEFAULT_OUTPUT_DIR = "resultados"
MAX_IPS_TO_ANALYZE = 4
NOISE_THRESHOLD = 5          # mismo status/words/lines repetido > N veces -> ruido
RATE_LIMIT_THRESHOLD = 10    # nº de códigos de bloqueo antes de bajar hilos de ffuf
# 500/502/504 se incluyen junto a 429/503/508: varios WAFs y servidores
# bajo presión responden con un 500 genérico en vez de un 429/503 "limpio"
# cuando están limitando — si no se detecta esto, el throttle nunca se
# dispara y el escaneo entero puede degradar en ruido silenciosamente.
RATE_LIMIT_STATUS_CODES = frozenset({429, 500, 502, 503, 504, 508})
FFUF_THREADS_DEFAULT = 40    # más conservador y sigiloso que 80; sube con --deep si hace falta
FFUF_THREADS_THROTTLED = 20
FFUF_MAX_SECONDS = int(os.environ.get("NEXRECON_FFUF_MAX_SECONDS", "120"))
FFUF_MAX_SECONDS_DEEP = int(os.environ.get("NEXRECON_FFUF_MAX_SECONDS_DEEP", "300"))
HTTP_TIMEOUT = 10
POSTURE_GAP_ALERT = 30       # diferencia de score que dispara el aviso de "eslabón débil"

# wpscan: pasivo por defecto (segundos, no minutos); modo "mixed" (barrido
# activo de slugs) solo bajo --deep, con más margen de tiempo.
WPSCAN_MODE_DEFAULT = "passive"
WPSCAN_MODE_DEEP = "mixed"
WPSCAN_TIMEOUT_DEFAULT = 90   # pasivo debería terminar en segundos; 180s ocultaba timeouts silenciosos
WPSCAN_TIMEOUT_DEEP = 400

# nuclei: sin modo pasivo propio (cada template manda peticiones activas),
# por eso solo se lanza bajo --nuclei o --deep, nunca por defecto.
NUCLEI_MAX_SECONDS = int(os.environ.get("NEXRECON_NUCLEI_MAX_SECONDS", "300"))

# AXFR: timeout corto, ya que casi siempre falla (es lo esperado) y no
# tiene sentido esperar mucho por un nameserver bien configurado.
AXFR_TIMEOUT = float(os.environ.get("NEXRECON_AXFR_TIMEOUT", "10"))

# OSV.dev: enriquece VULN_DB (17 entradas estáticas) con CVEs en vivo, pero
# OSV empareja por (ecosistema, paquete, versión), no por texto libre — por
# eso solo se consulta para tecnologías con un ecosistema conocido (ver
# OSV_ECOSYSTEM_MAP más abajo). OSV AUMENTA a VULN_DB, no lo sustituye: su
# cobertura es excelente para librerías JS/paquetes de lenguaje, pero pobre
# o dependiente de la distro para nginx/Apache/PHP-core.
OSV_API_URL = "https://api.osv.dev/v1/query"
OSV_ENABLED = os.environ.get("NEXRECON_OSV", "1") != "0"
OSV_TIMEOUT = int(os.environ.get("NEXRECON_OSV_TIMEOUT", "15"))

# tech (en minúsculas, como lo devuelve whatweb) -> (ecosistema OSV, nombre de paquete)
#
# Ampliación a PyPI/Packagist (Python/PHP), verificada contra el código fuente
# real de los plugins de whatweb (github.com/urbanadventurer/whatweb/plugins),
# no adivinada: solo entran tecnologías cuyo plugin SÍ extrae una versión real
# parseable (una vez por regex/firma de contenido, no solo "está presente").
# Deliberadamente NO incluidos, aunque tengan plugin: Django/Laravel/Symfony/
# CodeIgniter (sus plugins solo detectan una cookie de sesión por nombre, sin
# ningún patrón de versión — la entrada nunca llegaría a dispararse, puro
# relleno) y Struts2/Spring-Framework (Struts2 solo da el major "1" o "2" como
# placeholder, no una versión real comparable; Spring-Framework no tiene
# ningún patrón de versión en absoluto). PHP/Python/Java como RUNTIME (no como
# paquete de un ecosistema) se quedan fuera por el mismo motivo que ya excluía
# a nginx/Apache en el comentario de arriba: no tienen un "paquete" en OSV.
OSV_ECOSYSTEM_MAP: dict[str, tuple[str, str]] = {
    "jquery": ("npm", "jquery"),
    "bootstrap": ("npm", "bootstrap"),
    "lodash": ("npm", "lodash"),
    "angularjs": ("npm", "angular"),
    "angular": ("npm", "@angular/core"),
    "react": ("npm", "react"),
    "vue": ("npm", "vue"),
    "moment.js": ("npm", "moment"),
    "handlebars": ("npm", "handlebars"),
    "dompurify": ("npm", "dompurify"),
    "werkzeug": ("PyPI", "werkzeug"),
    "drupal": ("Packagist", "drupal/core"),
    "phpmyadmin": ("Packagist", "phpmyadmin/phpmyadmin"),
}

# Detección de librerías JS por BANNER DE VERSIÓN en el propio contenido del
# bundle, independiente de whatweb (`endpoint_discovery.detect_js_library_banner`):
# cubre el caso de un bundle renombrado/self-hosted que whatweb nunca llegaría
# a fingerprintear, o una versión más nueva que su firma no reconoce todavía.
# Nombre (= clave de OSV_ECOSYSTEM_MAP en minúsculas) -> regex con UN grupo de
# captura (la versión). Cada patrón se verificó contra el bundle minificado
# REAL descargado del paquete de npm correspondiente (no adivinado) antes de
# añadirlo — así se descubrió que React, Lodash y Moment.js NO llevan versión
# en su banner (React ni banner con número; Lodash lo omite; Moment.js no
# tiene banner en absoluto), así que quedan fuera a propósito, y que Vue 3
# (a diferencia de Vue 2.x) tampoco conserva ningún comentario en su bundle
# global — el patrón de abajo solo podrá matchear Vue 2.x por ese motivo,
# documentado aquí para que no parezca un hueco accidental.
JS_LIBRARY_BANNER_PATTERNS: dict[str, str] = {
    "jquery": r"jQuery\s+v(\d+\.\d+\.\d+)",
    "bootstrap": r"Bootstrap\s+v(\d+\.\d+\.\d+)",
    "vue": r"Vue\.js\s+v(\d+\.\d+\.\d+)",
    "handlebars": r"handlebars\s+v(\d+\.\d+\.\d+)",
    "dompurify": r"DOMPurify\s+(\d+\.\d+\.\d+)",
    "angularjs": r"AngularJS\s+v(\d+\.\d+\.\d+)",
}

# EPSS + CISA KEV: capa de PRIORIZACIÓN encima de la severidad (no la
# sustituye). EPSS da la probabilidad de explotación en 30 días; KEV dice
# si YA hay explotación activa conocida. Ambas son APIs públicas de
# terceros — nunca reciben la cookie de auth (el scoping de HttpClient ya
# lo garantiza) y cualquier fallo deja la priorización parcial/vacía, sin
# romper el escaneo.
EPSS_API_URL = "https://api.first.org/data/v1/epss"
KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_INTEL_ENABLED = os.environ.get("NEXRECON_CVE_INTEL", "1") != "0"
CVE_INTEL_TIMEOUT = int(os.environ.get("NEXRECON_CVE_INTEL_TIMEOUT", "20"))
EPSS_CHUNK = 60    # nº de CVEs por petición a EPSS (la API acepta cve= separado por comas)
EPSS_HIGH = 0.5    # umbral para marcar "EPSS alto" en el reporte

# Descubrimiento de superficie de API: gate barato (unas pocas peticiones)
# antes de pagar el fuzz completo de api-endpoints.txt (~300 líneas, rápido
# igualmente). Las entradas de esa wordlist YA empiezan por "api/" — ver
# nexrecon/modules/api_discovery.py para el porqué del anclaje en la raíz.
WORDLIST_API = os.environ.get(
    "NEXRECON_WORDLIST_API", "/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt"
)
API_FUZZ_MAX_SECONDS = int(os.environ.get("NEXRECON_API_FUZZ_MAX_SECONDS", "60"))
API_PROBE_PATHS = ("api", "api/v1", "api/v2", "rest")

# Descubrimiento de parámetros OCULTOS estilo Arjun (`modules/param_discovery.py`,
# bajo --active-probes): wordlist de SecLists con nombres de parámetro
# habituales vistos en Burp/apps reales (burp-parameter-names.txt). Tope
# duro de líneas leídas y tamaño de lote para que el coste en peticiones
# quede acotado, igual que WORDLIST_API con API_FUZZ_MAX_SECONDS.
WORDLIST_PARAMS = os.environ.get(
    "NEXRECON_WORDLIST_PARAMS",
    "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt",
)
PARAM_DISCOVERY_MAX_CANDIDATES = int(os.environ.get("NEXRECON_PARAM_DISCOVERY_MAX_CANDIDATES", "400"))
PARAM_DISCOVERY_BATCH_SIZE = int(os.environ.get("NEXRECON_PARAM_DISCOVERY_BATCH_SIZE", "20"))
# Palabras en una ruta de API que la hacen interesante por sí sola.
API_SENSITIVE_HINTS = (
    "user", "admin", "token", "key", "secret", "internal",
    "debug", "config", "swagger", "openapi", "graphql", "account",
)

# Rutas habituales donde una app publica su especificación OpenAPI/Swagger
# (relativas a la raíz, probadas tal cual — pocas peticiones, siempre
# corre, no depende del gate de API_PROBE_PATHS porque una spec puede
# vivir fuera de cualquier árbol /api).
OPENAPI_PROBE_PATHS = (
    "openapi.json", "swagger.json", "v2/api-docs", "v3/api-docs",
    "api-docs", "swagger/v1/swagger.json", "api/swagger.json",
    "api/openapi.json", ".well-known/openapi.json",
)
# Rutas habituales de un endpoint GraphQL.
GRAPHQL_PROBE_PATHS = ("graphql", "api/graphql", "v1/graphql", "graphiql")

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
]


@dataclass(frozen=True)
class VulnEntry:
    technology: str
    fixed_in: str          # versión en la que se corrigió (vulnerable si detectada < esta)
    branch_prefix: str      # "" si aplica a todas las ramas, p.ej. "3." para Bootstrap 3.x
    cve: str
    description: str
    reference: str
    # "" (por defecto) = vulnerable toda versión < fixed_in, como siempre. Puesto, en
    # cambio, exige además detected >= vulnerable_from: hay CVEs que solo afectan a un
    # rango concreto de versiones recientes (p. ej. una regresión introducida en una
    # versión y corregida poco después), no "todo lo anterior al fix" — sin este límite
    # inferior, una versión mucho más antigua que nunca tuvo el código afectado se
    # marcaba igual de "vulnerable", un falso positivo confirmado contra targets reales
    # con Apache httpd viejo (ver CVE-2021-41773/42013 más abajo).
    vulnerable_from: str = ""


VULN_DB: list[VulnEntry] = [
    VulnEntry("jQuery", "3.5.0", "", "CVE-2020-11022,CVE-2020-11023",
              "XSS al pasar HTML no confiable a métodos como .html()/.append()",
              "https://nvd.nist.gov/vuln/detail/CVE-2020-11022"),
    VulnEntry("jQuery", "1.9.0", "", "CVE-2015-9251",
              "XSS en respuestas Ajax con Content-Type incorrecto",
              "https://nvd.nist.gov/vuln/detail/CVE-2015-9251"),
    VulnEntry("Bootstrap", "3.4.1", "3.", "CVE-2018-14040,CVE-2018-14041,CVE-2018-14042",
              "XSS en plugins tooltip/affix/collapse (rama 3.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2018-14042"),
    VulnEntry("Bootstrap", "4.3.1", "4.", "CVE-2019-8331",
              "XSS en tooltip/popover vía atributo data-template (rama 4.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2019-8331"),
    VulnEntry("nginx", "1.20.1", "", "CVE-2021-23017",
              "Desbordamiento de búfer en el resolver DNS interno",
              "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"),
    VulnEntry("Apache", "2.4.51", "", "CVE-2021-41773,CVE-2021-42013",
              "Path traversal / RCE en mod_cgi (SOLO versiones 2.4.49-2.4.50 — ver "
              "vulnerable_from, no toda versión anterior a 2.4.51)",
              "https://nvd.nist.gov/vuln/detail/CVE-2021-42013", vulnerable_from="2.4.49"),
    VulnEntry("Lodash", "4.17.21", "", "CVE-2020-8203,CVE-2019-10744",
              "Prototype Pollution",
              "https://nvd.nist.gov/vuln/detail/CVE-2020-8203"),
    VulnEntry("OpenSSL", "1.0.1g", "", "CVE-2014-0160",
              "Heartbleed — fuga de memoria del proceso (la extensión heartbeat que "
              "introduce el bug no existe antes de la rama 1.0.1 — ver vulnerable_from)",
              "https://nvd.nist.gov/vuln/detail/CVE-2014-0160", vulnerable_from="1.0.1"),
    VulnEntry("PHP", "7.1.33", "7.1.", "CVE-2019-11043",
              "RCE en php-fpm bajo nginx con rutas concretas (rama 7.1.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2019-11043"),
    VulnEntry("PHP", "7.2.24", "7.2.", "CVE-2019-11043",
              "RCE en php-fpm bajo nginx con rutas concretas (rama 7.2.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2019-11043"),
    VulnEntry("PHP", "7.3.11", "7.3.", "CVE-2019-11043",
              "RCE en php-fpm bajo nginx con rutas concretas (rama 7.3.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2019-11043"),
    VulnEntry("Drupal", "7.58", "", "CVE-2018-7600",
              "Drupalgeddon2 — RCE no autenticado vía renderizado de formularios",
              "https://nvd.nist.gov/vuln/detail/CVE-2018-7600"),
    VulnEntry("Joomla", "3.4.6", "", "CVE-2015-8562",
              "RCE vía deserialización de objetos en el User-Agent/X-Forwarded-For",
              "https://nvd.nist.gov/vuln/detail/CVE-2015-8562"),
    VulnEntry("Joomla", "3.9.4", "", "CVE-2019-10945",
              "Path traversal autenticado en el gestor de medios",
              "https://nvd.nist.gov/vuln/detail/CVE-2019-10945"),
    VulnEntry("Tomcat", "9.0.31", "9.", "CVE-2020-1938",
              "Ghostcat — lectura de ficheros / RCE vía conector AJP (rama 9.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2020-1938"),
    VulnEntry("Tomcat", "8.5.51", "8.", "CVE-2020-1938",
              "Ghostcat — lectura de ficheros / RCE vía conector AJP (rama 8.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2020-1938"),
    VulnEntry("Tomcat", "7.0.100", "7.", "CVE-2020-1938",
              "Ghostcat — lectura de ficheros / RCE vía conector AJP (rama 7.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2020-1938"),
    VulnEntry("OpenSSH", "7.7", "", "CVE-2018-15473",
              "Enumeración de usuarios válidos vía timing en la autenticación",
              "https://nvd.nist.gov/vuln/detail/CVE-2018-15473"),
    VulnEntry("phpMyAdmin", "4.8.2", "", "CVE-2018-12613",
              "LFI vía parámetro target, permite incluir ficheros arbitrarios",
              "https://nvd.nist.gov/vuln/detail/CVE-2018-12613"),

    # CVE-2022-26134 (Confluence, en catálogo CISA KEV): RCE no autenticado
    # vía OGNL injection. whatweb SÍ extrae la versión real del footer
    # ("Powered by ... Confluence X.Y.Z"), verificado contra el plugin real
    # (confluence.rb). El aviso oficial de Atlassian publica un fixed_in
    # DISTINTO por rama (mismo patrón que Tomcat/PHP más arriba, solo que con
    # 7 ramas en vez de 3): cualquier versión por debajo de 7.4.17 (todo lo
    # anterior, sin rama propia publicada) y, dentro de cada rama 7.13.x a
    # 7.18.x, por debajo de su propio fix. HUECO CONOCIDO, documentado aquí a
    # propósito: las ramas 7.5.x-7.12.x no tienen un fixed_in propio en el
    # aviso (estaban fuera de soporte en 2022) — quedan sin cobertura
    # explícita en vez de forzar una comparación que podría ser un falso
    # positivo o negativo sin confirmar, mismo criterio que ya se aplicó al
    # límite de Citrix NetScaler (ver active_probes/cors — no se añadió por
    # el mismo motivo: imprecisión de versión).
    VulnEntry("Confluence", "7.4.17", "", "CVE-2022-26134",
              "OGNL injection no autenticada, RCE (ramas sin fix propio por "
              "debajo de 7.4.17 — ver nota de huecos arriba)",
              "https://nvd.nist.gov/vuln/detail/CVE-2022-26134"),
    VulnEntry("Confluence", "7.13.7", "7.13.", "CVE-2022-26134",
              "OGNL injection no autenticada, RCE (rama 7.13.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2022-26134"),
    VulnEntry("Confluence", "7.14.3", "7.14.", "CVE-2022-26134",
              "OGNL injection no autenticada, RCE (rama 7.14.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2022-26134"),
    VulnEntry("Confluence", "7.15.2", "7.15.", "CVE-2022-26134",
              "OGNL injection no autenticada, RCE (rama 7.15.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2022-26134"),
    VulnEntry("Confluence", "7.16.4", "7.16.", "CVE-2022-26134",
              "OGNL injection no autenticada, RCE (rama 7.16.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2022-26134"),
    VulnEntry("Confluence", "7.17.4", "7.17.", "CVE-2022-26134",
              "OGNL injection no autenticada, RCE (rama 7.17.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2022-26134"),
    VulnEntry("Confluence", "7.18.1", "7.18.", "CVE-2022-26134",
              "OGNL injection no autenticada, RCE (rama 7.18.x)",
              "https://nvd.nist.gov/vuln/detail/CVE-2022-26134"),

    # CVE-2024-23897 (Jenkins core): lectura arbitraria de ficheros vía el
    # parser de argumentos de la CLI (args4j), con PoCs públicos. whatweb
    # extrae la versión real (texto "Jenkins ver. X" o cabecera X-Jenkins),
    # verificado contra el plugin real (jenkins.rb). Jenkins publica DOS
    # trenes de versión en paralelo con numeración incompatible entre sí:
    # "weekly" (dos componentes, ej. "2.441") arreglado en 2.442, y "LTS"
    # (tres componentes, ej. "2.426.3") con sus propias ramas LTS arregladas
    # en un parche concreto DENTRO de esa rama — una LTS parcheada (p. ej.
    # "2.426.3") puede ser numéricamente MENOR que el fix de la rama weekly
    # ("2.442"), así que una única entrada "< 2.442" la marcaría vulnerable
    # por error (falso positivo real, no hipotético). De ahí 3 entradas en
    # vez de una: suelo general (toda rama LTS/weekly claramente anterior a
    # la que recibió el parche) + las dos ramas LTS que SÍ lo recibieron,
    # cada una acotada a su propio rango como Tomcat/PHP más arriba. HUECO
    # CONOCIDO: la rama weekly entre 2.427 y 2.441 (sin ser también una rama
    # LTS) queda sin cobertura explícita — mismo criterio de preferir un
    # falso negativo acotado y documentado antes que forzar una comparación
    # que colisione con una rama LTS ya parcheada.
    VulnEntry("Jenkins", "2.426.0", "", "CVE-2024-23897",
              "Lectura arbitraria de ficheros vía la CLI (args4j) — ramas "
              "claramente anteriores al parche, sin distinguir weekly/LTS",
              "https://www.jenkins.io/security/advisory/2024-01-24/"),
    VulnEntry("Jenkins", "2.426.3", "2.426.", "CVE-2024-23897",
              "Lectura arbitraria de ficheros vía la CLI (args4j) — rama LTS 2.426.x",
              "https://www.jenkins.io/security/advisory/2024-01-24/"),
    VulnEntry("Jenkins", "2.440.1", "2.440.", "CVE-2024-23897",
              "Lectura arbitraria de ficheros vía la CLI (args4j) — rama LTS 2.440.x",
              "https://www.jenkins.io/security/advisory/2024-01-24/"),
]

# Alias de nombre de tecnología (en minúsculas): nombre que REALMENTE emite
# whatweb -> nombre usado en VULN_DB. Bug silencioso encontrado verificando la
# tabla contra el código fuente real de los plugins de whatweb: el plugin de
# Tomcat se renombró a "Apache-Tomcat" hace años (ver la cabecera de
# plugins/apache-tomcat.rb), así que las 3 entradas de Ghostcat ("Tomcat")
# nunca podían emparejar con nada detectado por whatweb. Se AÑADE el alias; el
# nombre original sigue funcionando igual (p. ej. si otra fuente pone "Tomcat").
TECH_ALIASES: dict[str, str] = {
    "apache-tomcat": "tomcat",
}

# Limitación conocida del modelo: "vulnerable si la versión detectada es
# menor que una versión con fix" (+ `vulnerable_from` opcional para acotar
# el rango inferior, ver `VulnEntry`) sigue sin cubrir un caso distinto:
# una versión EXACTA comprometida sin relación con un "fix" posterior,
# como el backdoor de vsftpd 2.3.4 (una build concreta troyanizada, no
# un bug corregido en una versión posterior). Ese caso requeriría un tipo
# de entrada distinto (match exacto, no un rango); no está cubierto todavía.


# Anotaciones de registros DNS (equivalente a interpretar_registro en bash)
TXT_PATTERNS = {
    "v=spf1": "SPF — define qué servidores pueden enviar correo en nombre del dominio",
    "v=dkim1": "DKIM — firma criptográfica de autenticidad de correo",
    "v=dmarc1": "DMARC — política de qué hacer si el correo falla SPF/DKIM",
    "google-site-verification=": "Verificación de propiedad: Google Search Console",
    "ms=": "Verificación de propiedad: Microsoft 365",
    "facebook-domain-verification=": "Verificación de propiedad: Facebook Business",
}
NS_PATTERNS = {
    "cloudflare.com": "Cloudflare (probable proxy/CDN delante del origen real)",
    "awsdns": "AWS Route 53",
    "domaincontrol.com": "GoDaddy",
}
MX_PATTERNS = {
    "google.com": "Google Workspace (correo corporativo)",
    "googlemail.com": "Google Workspace (correo corporativo)",
    "outlook.com": "Microsoft 365",
    "protection.outlook.com": "Microsoft 365",
    "zoho.com": "Zoho Mail",
}
CNAME_PATTERNS = {
    "herokuapp.com": "Apunta a Heroku — revisar posible subdomain takeover si el recurso no existe",
    "github.io": "Apunta a GitHub Pages — revisar posible subdomain takeover si el recurso no existe",
    "s3.amazonaws.com": "Apunta a AWS S3 — revisar posible subdomain takeover si el bucket no existe",
    "s3-website": "Apunta a AWS S3 — revisar posible subdomain takeover si el bucket no existe",
    "cloudfront.net": "AWS CloudFront (CDN)",
    "azurewebsites.net": "Azure App Service — revisar posible subdomain takeover si el recurso no existe",
}
CAA_PATTERNS = {
    "letsencrypt.org": "Autoriza a Let's Encrypt a emitir certificados",
    "digicert.com": "Autoriza a DigiCert a emitir certificados",
    "sectigo.com": "Autoriza a Sectigo/Comodo a emitir certificados",
    "comodoca.com": "Autoriza a Sectigo/Comodo a emitir certificados",
}

@dataclass(frozen=True)
class TakeoverSignature:
    service: str
    cname_contains: tuple[str, ...]      # subcadenas del CNAME destino
    body_fingerprints: tuple[str, ...]   # cadenas en el cuerpo HTTP que confirman recurso no reclamado
    vulnerable: bool                     # algunos servicios ya no son explotables; se reporta igual, matizado


# Basado en can-i-take-over-xyz (https://github.com/EdOverflow/can-i-take-over-xyz).
TAKEOVER_SIGNATURES: list[TakeoverSignature] = [
    TakeoverSignature("GitHub Pages", ("github.io",),
                      ("There isn't a GitHub Pages site here",), True),
    TakeoverSignature("AWS S3", ("s3.amazonaws.com", "s3-website", "amazonaws.com"),
                      ("NoSuchBucket", "The specified bucket does not exist"), True),
    TakeoverSignature("Heroku", ("herokuapp.com", "herokudns.com"),
                      ("No such app", "herokucdn.com/error-pages/no-such-app.html"), True),
    TakeoverSignature("Azure", ("azurewebsites.net", "cloudapp.net", "trafficmanager.net", "blob.core.windows.net"),
                      ("404 Web Site not found",), True),
    TakeoverSignature("Fastly", ("fastly.net",), ("Fastly error: unknown domain",), True),
    TakeoverSignature("Shopify", ("myshopify.com",), ("Sorry, this shop is currently unavailable",), False),
    TakeoverSignature("Zendesk", ("zendesk.com",), ("Help Center Closed",), False),
]

BYPASS_403_PATH_SUFFIXES = ["/", "/.", "%20", "%09", "..;/"]
BYPASS_403_HEADERS = [
    "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-For",
    "X-Forwarded-Host", "X-Custom-IP-Authorization", "Referer",
]

# Puertos de Shodan InternetDB (`IpIntel.shodan_ports`, ya se consulta siempre)
# que apuntan a un servicio de administración, no a la web pública. Solo tiene
# sentido mirarlos si la IP es el origen real (ver `ip_intel.assess_exposed_ports`
# — se omite entera si hay un CDN/proxy detectado delante: cualquier puerto ahí
# es del CDN, no del target). Puerto -> (nombre del servicio, severidad).
SHODAN_ADMIN_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "medium"),
    23: ("Telnet", "high"),
    445: ("SMB", "high"),
    1433: ("MSSQL", "medium"),
    2375: ("Docker API (sin TLS)", "critical"),
    2379: ("etcd", "critical"),
    3306: ("MySQL", "medium"),
    5432: ("PostgreSQL", "medium"),
    5900: ("VNC", "high"),
    5984: ("CouchDB", "high"),
    6379: ("Redis", "high"),
    9200: ("Elasticsearch", "high"),
    9300: ("Elasticsearch (transporte)", "high"),
    11211: ("Memcached", "high"),
    27017: ("MongoDB", "critical"),
}
# Puertos alternativos donde suele colgar un panel/servicio web administrativo
# por separado del sitio principal — se comprueba con una petición GET simple.
# Ya NO es el único criterio: `assess_exposed_ports` prueba TODOS los puertos
# de Shodan que no estén en SHODAN_ADMIN_PORTS, esta tupla queda solo para
# referencia/documentación de los más habituales.
SHODAN_ALT_HTTP_PORTS = (8080, 8443, 8000, 8008, 8081, 8888, 9090, 10000)

# Firmas de contenido para distinguir un panel de administración REAL de un
# simple "hay algo web en este puerto" (bug real reportado en labs: un Plesk
# en el 8880 solo salía como "servicio web adicional" genérico, no como panel
# — 8880 ni siquiera estaba en SHODAN_ALT_HTTP_PORTS). Clave: subcadena en
# minúsculas buscada en el cuerpo de la respuesta; valor: nombre a mostrar.
# No exhaustivo — se amplía según lo que aparezca en targets reales.
PANEL_SIGNATURES: dict[str, str] = {
    "plesk": "Plesk",
    "cpanel": "cPanel/WHM",
    "webmin": "Webmin",
    "phpmyadmin": "phpMyAdmin",
    "pgadmin": "pgAdmin",
    "grafana": "Grafana",
    "jenkins": "Jenkins",
    "portainer": "Portainer",
    "kibana": "Kibana",
    "proxmox virtual environment": "Proxmox VE",
    "vmware esxi": "VMware ESXi",
    "synology dsm": "Synology DSM",
    "rabbitmq management": "RabbitMQ Management",
    "zabbix": "Zabbix",
    "nagios": "Nagios",
    "roundcube": "Roundcube Webmail",
    "adminer": "Adminer",
    "rancher": "Rancher",
}

# URLs históricas (Wayback Machine, modules/historical_urls.py): API pública
# de terceros sin clave, nunca recibe la cookie de --cookie (igual que
# crt.sh/Shodan). Más valor en bug bounty (superficie real con historia) que
# en labs/CTFs (sin historial). `--no-archive` para desactivarlo.
ARCHIVE_ENABLED = os.environ.get("NEXRECON_ARCHIVE", "1") != "0"
ARCHIVE_TIMEOUT = int(os.environ.get("NEXRECON_ARCHIVE_TIMEOUT", "20"))
ARCHIVE_MAX_URLS = int(os.environ.get("NEXRECON_ARCHIVE_MAX_URLS", "2000"))  # filas crudas del CDX
ARCHIVE_MAX_ENDPOINTS = 40  # tope tras filtrar/deduplicar, antes del chequeo de vida

# `ipsort` (subprocess, modules/ip_intel.py): timeout configurable porque el
# GeoIP/rDNS que hace por debajo depende de red de terceros (ip-api.com) y
# puede tardar más de lo esperado bajo carga/rate-limit.
IPSORT_TIMEOUT = int(os.environ.get("NEXRECON_IPSORT_TIMEOUT", "15"))

# Nombres/palabras clave que SÍ representan un CDN o reverse-proxy real
# delante del target (atacar sus puertos es atacar al CDN, no al objetivo).
# Deliberadamente MÁS ESTRECHO que la lista completa de proveedores que
# `ipsort` reconoce en rango IP/ASN (que incluye AWS/GCP/Azure/DigitalOcean/
# OVH/Hetzner/Linode/Vultr/Alibaba/Scaleway/Contabo...) — esos son proveedores
# de VPS/IaaS: si la IP del target cae ahí, en la inmensa mayoría de los casos
# ES la máquina real (solo que alquilada), así que SÍ tiene sentido mirar sus
# puertos — justo lo que `assess_exposed_ports` existe para encontrar. Solo
# estos, los de borde/reverse-proxy, implican que la IP no es el origen.
CDN_REVERSE_PROXY_NAMES = (
    "cloudflare", "akamai", "fastly", "imperva", "incapsula", "sucuri",
    "stackpath", "cloudfront", "front door", "edgecast", "limelight",
    "keycdn", "bunny", "ddos-guard", "arvancloud",
)

# Metadatos OAuth 2.0 Authorization Server (RFC 8414) / OpenID Connect
# Discovery — documentos JSON bien conocidos que anuncian TODOS los
# endpoints del flujo. Ya aparecen como hit de fuzzing normal; esto además
# lee su contenido. openid-configuration es el más común (OIDC), pero
# oauth-authorization-server (RFC 8414 puro, sin OIDC) también se ve.
OAUTH_METADATA_PROBE_PATHS = (
    ".well-known/openid-configuration",
    ".well-known/oauth-authorization-server",
)
OAUTH_METADATA_ENDPOINT_KEYS = (
    "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
    "jwks_uri", "introspection_endpoint", "revocation_endpoint",
    "registration_endpoint", "device_authorization_endpoint",
    "end_session_endpoint", "pushed_authorization_request_endpoint",
)

# security.txt (RFC 9116): contacto/política de divulgación responsable.
# La ruta correcta según el RFC es .well-known/; security.txt en la raíz
# es la ubicación LEGACY (pre-RFC, todavía muy usada) — se prueban ambas,
# la de .well-known primero. "Contact" es el único campo obligatorio del
# RFC; sin él, es más probable que sea un 200 "no encontrado" que un
# security.txt real.
SECURITY_TXT_PROBE_PATHS = (".well-known/security.txt", "security.txt")

# App Links / Universal Links: qué apps móviles puede "reclamar" el
# dominio. apple-app-site-association se sirve históricamente SIN
# extensión .json y a menudo sin Content-Type application/json — por eso
# se parsea con json.loads() igual que el resto de metadatos de este
# fichero, ignorando el Content-Type real de la respuesta.
ASSETLINKS_PROBE_PATH = ".well-known/assetlinks.json"
APPLE_APP_SITE_ASSOCIATION_PROBE_PATHS = (
    ".well-known/apple-app-site-association", "apple-app-site-association",
)

# Servidor OOB opcional (`--oob-server`, modules/oob_provider.py), API v2
# de requestrepo (https://github.com/adrgs/requestrepo) — crea una sesión
# real y permite confirmar de verdad los hallazgos de `active_probes.run_oob`
# en vez de dejarlo todo en manos del usuario (eso sigue disponible tal
# cual con --oob-domain, sin este servidor). Tiempos en segundos.
OOB_SESSION_TIMEOUT = int(os.environ.get("NEXRECON_OOB_SESSION_TIMEOUT", "15"))
OOB_POLL_WAIT = int(os.environ.get("NEXRECON_OOB_POLL_WAIT", "20"))  # long-poll, tope del servidor: 60
