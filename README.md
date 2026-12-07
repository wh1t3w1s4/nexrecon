<img src="assets/banner.svg" alt="Nexrecon" width="100%">

# Nexrecon

Herramienta de reconocimiento web en Python para pentesting y bug bounty. Cubre desde el reconocimiento pasivo (DNS, WHOIS, ASN/PTR, certificados TLS) hasta el activo (fingerprinting, fuzzing, endpoints y secretos filtrados, subdominios, sondas de detección de SQLi/XSS/SSTI/IDOR/SSRF), cruzando los hallazgos contra bases de vulnerabilidades y priorizándolos por explotabilidad real (EPSS/CISA KEV).

## Instalación

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -e .   # para tener el comando `nexrecon` disponible en el PATH
```

Dependencias externas: `ffuf`, `subfinder`,
`whatweb`, `wafw00f`, `wpscan`, `whois`, `ipinfo` deben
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
- `--active-probes`: sondas de detección (no explotación) de SQLi, XSS
  reflejado, SSTI (varios motores de plantillas), IDOR, open redirect, LFI
  y candidatos a SSRF sobre los endpoints descubiertos.
- Modelo de confianza (`Confidence`: certain/firm/tentative) independiente
  de la severidad en cada hallazgo, que modula el score de postura.
- Priorización de CVEs vía EPSS (FIRST.org) y CISA KEV (`--no-cve-intel`
  para desactivarlo): orden "arreglar primero" — explotación activa
  confirmada (KEV) antes que nada, luego probabilidad de explotación
  (EPSS) descendente, independiente de la severidad.
- Descubrimiento de superficie de API (`--no-api-fuzz` para desactivarlo):
  gate barato antes de fuzzear con `api-endpoints.txt`; detecta rutas
  sensibles por nombre y candidatos a control de acceso roto.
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
