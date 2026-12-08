<img src="assets/banner.svg" alt="Nexrecon" width="100%">

# Nexrecon

Herramienta de reconocimiento web en Python para pentesting y labs autorizados
(PortSwigger, HTB, CTFs). Cubre desde el reconocimiento pasivo (DNS, WHOIS,
ASN/PTR, subdominios, certificados TLS) hasta el activo (fingerprinting,
fuzzing, descubrimiento de endpoints y secretos filtrados, sondas de
detección de SQLi/XSS/SSTI/IDOR/SSRF), cruzando los hallazgos contra bases
de vulnerabilidades y priorizándolos por explotabilidad real (EPSS/CISA KEV).

Nace como una reescritura de [Web-Recon](https://github.com/wh1t3w1s4/Web-Recon), pero ya la ha superado con creces.

## Instalación

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -e .   # para tener el comando `nexrecon` disponible en el PATH
```

Dependencias externas: `ffuf`, `subfinder`,
`whatweb`, `wafw00f`, `wpscan`, `whois` y
[`ipsort`](https://github.com/wh1t3w1s4/ipsort) deben
estar en el PATH.

## Uso

```bash
nexrecon ejemplo.com
# o, sin instalar el paquete:
python3 -m nexrecon.cli ejemplo.com
```

| Opción | Descripción |
|---|---|
| `-o, --output <ruta>` | Carpeta base de resultados (por defecto `resultados/`) |
| `-n, --no-export` | No exportar a disco |
| `-s, --subdomain` | Modo subdominio: omite WHOIS/DNS extra/descubrimiento |
| `-d, --deep` | Modo intensivo: wordlist grande, wpscan en modo mixed y nuclei automático |
| `--nuclei` | Ejecuta nuclei sobre el dominio raíz (ruidoso). Implícito con `-d/--deep` |
| `--cookie "A=1; B=2"` | Recon autenticado: envía esas cookies solo al dominio objetivo y sus subdominios (también a ffuf, whatweb, nuclei y wpscan). Los valores nunca se guardan en los reportes, solo los nombres |
| `--active-probes` | Sondas de DETECCIÓN activa (SQLi/XSS/SSTI/IDOR/SSRF/open redirect/LFI) sobre los endpoints descubiertos. Nunca por defecto; eje independiente de `-d/--deep`. Solo sobre el dominio raíz, nunca por subdominio. Ningún hallazgo se marca como explotado, solo como señal a verificar manualmente |
| `--param "URL?PARAM="` | Modo manual de `--active-probes`: apunta solo a esa URL/parámetro en vez de usar los endpoints descubiertos automáticamente. Implica `--active-probes` |
| `--no-osv` | Desactiva la consulta a OSV.dev (API pública externa). Útil en redes air-gapped/offline |
| `--no-cve-intel` | Desactiva la priorización por EPSS/CISA KEV (APIs públicas externas) |
| `--no-api-fuzz` | Desactiva el fuzz de superficie de API (api-endpoints.txt) |
| `--proxy http://127.0.0.1:8080` | Enruta el tráfico hacia el objetivo (HttpClient, ffuf, nuclei, wpscan, whatweb) por este proxy (Burp/ZAP) para inspeccionarlo. Las consultas a terceros (crt.sh, Shodan, OSV.dev, EPSS/KEV...) nunca pasan por aquí |
| `--no-archive` | Desactiva la búsqueda de URLs históricas en Wayback Machine |
| `--rate-limit N` | Máximo de peticiones/segundo hacia el objetivo (HttpClient, ffuf `-rate`, nuclei `-rate-limit`). Sin límite por defecto |
| `--scope fichero.txt` | Líneas `host:<patrón>` / `path:<patrón>` (comodines) a EXCLUIR del escaneo. Las rutas de logout habituales se excluyen siempre, con o sin este flag |
| `--cookie2 "A=1; B=2"` | Segunda sesión (requiere `--cookie`): bajo `--active-probes`, repite cada petición de la sesión A con la sesión B y confirma IDOR si B ve lo mismo que A — control de acceso roto con dos identidades reales, no una suposición de ID vecino |
| `--oob-domain xxxx.oast.fun` | Dominio propio de un receptor OOB (interactsh/requestrepo/Burp Collaborator). Bajo `--active-probes`, manda payloads de SSRF/SQLi/XSS ciego con un subdominio único por intento — revisa tú mismo el panel del receptor |

## Qué incluye ya

- Fase 1: WHOIS, DNS (A/MX/NS/TXT/SOA/CNAME/CAA con interpretación), IP +
  Shodan InternetDB, reverse DNS (PTR) y ASN/organización vía DNS de Team
  Cymru (sin API key), SPF/DMARC (registro ausente, permisivo o solo en
  modo monitorización).
- Fase 2: protocolo, whatweb + VULN_DB, cabeceras/cookies con `Finding` tipados,
  WAF, WordPress/wpscan, fuzzing con filtrado de ruido vía `Counter`, bypass
  de 403 en paralelo, robots.txt, subdominios (subfinder + crt.sh + scraping
  de Shodan vía BeautifulSoup), comparación de postura de seguridad con
  tabla `rich` y detección de eslabón débil.
- `searchsploit` (base offline de exploit-db) sobre CVEs confirmados por
  `VULN_DB` y por tecnología detectada.
- Enriquecimiento de vulnerabilidades vía OSV.dev (`--no-osv` para desactivarlo)
  para tecnologías con ecosistema conocido (npm: jQuery, Bootstrap, Lodash,
  React, Vue...); aumenta a `VULN_DB`, no lo sustituye.
- Descubrimiento de endpoints: formularios HTML, enlaces con query, JS
  propio del host (nunca de terceros), páginas listadas en sitemap.xml
  (+ `Sitemap:` de robots.txt), detección de `.js.map` expuestos y
  escaneo de secretos filtrados en los bundles JS (claves AWS/GitHub/Slack/
  Discord/SendGrid/NPM/Shopify/Square, Stripe, JWTs, cadenas de conexión a
  BD y credenciales embebidas en URLs, bloques de clave privada, genéricos
  por entropía), con los valores siempre enmascarados en el reporte.
- Verificación activa de subdomain takeover: confirma (no solo anota) los
  CNAME colgantes sobre proveedores conocidos (GitHub Pages, S3, Heroku,
  Azure, Fastly, Shopify, Zendesk...).
- Comprobación de CORS (origen reflejado, `Origin: null`) sin payloads,
  siempre activa.
- Recon autenticado (`--cookie`): sesión acotada al dominio objetivo,
  nunca se guardan los valores en los reportes.
- `--proxy`: enruta el tráfico hacia el objetivo por Burp/ZAP u otro proxy
  de inspección, sin desviar por él las consultas a terceros (crt.sh,
  Shodan, OSV.dev, EPSS/CISA KEV).
- `--active-probes`: sondas de detección (no explotación) de SQLi (error-based,
  boolean-blind y time-based), XSS reflejado, SSTI (varios motores de
  plantillas), IDOR, open redirect, LFI y candidatos a SSRF sobre los
  endpoints descubiertos, respetando el método y el tipo de body real de
  cada uno (form/JSON). Cada hallazgo lleva una PoC reproducible (petición
  exacta + fragmento de respuesta) como comando `curl` listo para copiar
  en el reporte, sin incluir nunca el valor de la cookie de sesión.
- `--cookie2`: IDOR de doble sesión bajo `--active-probes` — repite la
  misma petición (mismo ID, sin adivinar un vecino) con una segunda sesión
  real; si ve lo mismo que la primera, es control de acceso roto
  confirmado (CERTAIN/FIRM), no una suposición.
- `--oob-domain`: confirmación fuera de banda bajo `--active-probes` —
  manda un marcador único (subdominio propio) por intento en candidatos
  de SSRF, un payload de SQLi ciego vía `xp_dirtree` (MSSQL) y un payload
  de XSS ciego/almacenado (`<script src>`). Nexrecon nunca consulta tu
  receptor OOB por su cuenta: cada hallazgo queda en INFO con su marcador,
  para que lo confirmes tú mismo en tu panel (interactsh/requestrepo/Burp
  Collaborator).
- `--rate-limit`/`--scope`: control de ritmo (peticiones/segundo hacia el
  objetivo, propagado también a ffuf/nuclei) y alcance (fichero de
  exclusión por host/ruta, con comodines). Las rutas de logout habituales
  se excluyen siempre, con o sin `--scope`, para que un escaneo
  autenticado no se quede sin sesión a mitad de camino.
- URLs históricas vía Wayback Machine (`--no-archive` para desactivarlo):
  endpoints con parámetros de hace años, olvidados por la navegación y el
  fuzzing normales pero que a veces siguen respondiendo — se verifica cuál
  sigue vivo antes de añadirlo al reporte.
- Puertos de Shodan InternetDB más allá de "cuáles están abiertos": puertos
  de administración expuestos por número (Redis, MongoDB, Elasticsearch,
  Docker API...) y, en cualquier otro puerto, una comprobación real de
  contenido (no solo "responde o no") que distingue un panel de
  administración conocido (Plesk, cPanel, Webmin, phpMyAdmin, Grafana,
  Jenkins, Portainer, Kibana...) de un servicio web genérico — solo cuando
  la IP es el origen real (se omite entera si hay un CDN/reverse-proxy
  delante, nunca por estar simplemente alojada en un proveedor cloud/VPS).
- Modelo de confianza (`Confidence`: certain/firm/tentative) independiente
  de la severidad en cada hallazgo, que modula el score de postura.
- Priorización de CVEs vía EPSS (FIRST.org) y CISA KEV (`--no-cve-intel`
  para desactivarlo): orden "arreglar primero" — explotación activa
  confirmada (KEV) antes que nada, luego probabilidad de explotación
  (EPSS) descendente, independiente de la severidad.
- Descubrimiento de superficie de API: especificación OpenAPI/Swagger si la
  app la publica (documenta toda la superficie real, método y tipo de body
  incluidos), GraphQL (introspección estándar — si está habilitada, además
  comprueba si el endpoint acepta queries vía GET, riesgo de CSRF),
  metadatos OAuth 2.0/OIDC (`.well-known/openid-configuration` y
  `.well-known/oauth-authorization-server` — vuelca cada endpoint que
  anuncian: autorización, token, introspección, revocación, registro de
  clientes...) y (`--no-api-fuzz` para desactivar solo esta parte) gate
  barato antes de fuzzear con `api-endpoints.txt`; detecta rutas sensibles
  por nombre y candidatos a control de acceso roto.
- Ficheros/rutas sensibles conocidos (`.git/HEAD` con recomendación de
  `git-dumper`, `.env`, `.DS_Store`, `phpinfo.php`, `server-status`,
  `actuator/env`, `.svn/entries`, `web.config`, backups `.zip`/`.sql`),
  validados siempre por firma de CONTENIDO real, nunca solo por código de
  estado — evita los falsos positivos de apps que devuelven 200 para
  cualquier ruta.
- Certificado TLS leído en vivo (no vía crt.sh): caducidad, autofirma y
  nombres adicionales (SAN) — sobre el dominio raíz y cada subdominio.
- Integración opcional con `nuclei` (`--nuclei`/`-d`).
- Export a Markdown, JSON y HTML autocontenido (sin red, funciona offline)
  con filtro de severidad, búsqueda y tema claro/oscuro automático.
- Feedback en vivo (spinners `rich.status()`) en cada paso largo del host
  raíz: whatweb, cabeceras, WAF, wpscan, fuzzing, bypass de 403, sondas
  activas — para que nunca parezca "colgado" durante varios minutos sin
  explicación.
- Tests (`python3 -m pytest tests`) y CI con ruff (`.github/workflows/ci.yml`).

## Pendiente / próximos pasos

- Modo batch (varios targets en un fichero).
- Logging estructurado a fichero, separado del output en pantalla.
- Iterar `--active-probes` y el descubrimiento de endpoints con uso real
  en labs (pentest-tools, PortSwigger): el primer filtro no es perfecto.
