import json

from nexrecon.http_client import FetchResult
from nexrecon.models import DirectoryHit, HostResult
from nexrecon.modules import endpoint_discovery as ed

BASE = "https://t.example"

HTML = """
<html><body>
<form action="/search" method="get"><input name="q" value="x"><input type="submit" name="go"></form>
<form action="/login" method="POST">
  <input name="user"><input type="password" name="pw" value="hunter2">
  <input type="hidden" name="csrf" value="TOKENVALUE123"></form>
<form action="/logout"><button>salir</button></form>
<a href="/item?id=5&token=abc">i</a> <a href="https://other.com/x?a=1">ext</a> <a href="/plain">p</a>
<script src="/static/app.js"></script>
<script src="https://cdn.third.com/lib.js"></script>
</body></html>
"""


def test_parse_html_forms_links_scripts():
    eps, scripts = ed.parse_html(HTML, BASE + "/")
    by = {(e.method, e.url): e for e in eps}
    assert by[("GET", BASE + "/search")].params == {"q": "x"}
    login = by[("POST", BASE + "/login")]
    assert set(login.params) == {"user", "pw", "csrf"}
    assert login.hidden == ["pw", "csrf"]
    assert "hunter2" not in json.dumps([e.params for e in eps])      # password/hidden sin valor
    assert "TOKENVALUE123" not in json.dumps([e.params for e in eps])
    assert not any(e.url.endswith("/logout") for e in eps)            # formulario sin campos
    item = by[("GET", BASE + "/item")]
    assert item.params == {"id": "5", "token": ""}                    # token sin valor
    assert scripts == [BASE + "/static/app.js", "https://cdn.third.com/lib.js"]


def test_hidden_field_keeps_value_only_if_it_looks_like_a_url():
    # Caso real: stock-check de PortSwigger, un hidden con una URL (candidato
    # SSRF, no un secreto) frente a un hidden con un token (sí se borra).
    html = (
        '<form action="/stock" method="POST">'
        '<input type="hidden" name="stockApi" value="http://localhost/stock?productId=1">'
        '<input type="hidden" name="csrf" value="TOKEN123">'
        '<input type="submit"></form>'
    )
    eps, _ = ed.parse_html(html, BASE + "/")
    stock = next(e for e in eps if e.url.endswith("/stock"))
    assert stock.params["stockApi"] == "http://localhost/stock?productId=1"
    assert stock.params["csrf"] == ""
    assert set(stock.hidden) == {"stockApi", "csrf"}


JS = """
fetch("/api/users?page=1"); axios.post('/api/login', d); axios("/api/ping");
x.open("DELETE","/api/item/"+id); e.get("/api/orders/${id}/lines");
const r=[{path:"/dashboard"},{path:"/"}]; var s="/static/logo.png"; var t="https://cdn.third.com/api/x";
var u="https://t.example/api/abs"; var w="/api/a b"; var z="//t.example/api/proto-rel";
"""


def test_extract_js_endpoints():
    eps = ed.extract_js_endpoints(JS, BASE + "/app.js", BASE)
    got = {(e.method, e.url.replace(BASE, "")) for e in eps}
    assert ("GET", "/api/users") in got
    assert ("POST", "/api/login") in got
    assert ("GET", "/api/ping") in got
    assert ("DELETE", "/api/item/") in got
    assert ("GET", "/api/orders/{}/lines") in got
    assert ("GET", "/dashboard") in got
    assert ("GET", "/api/abs") in got and ("GET", "/api/proto-rel") in got
    flat = " ".join(e.url for e in eps)
    assert "logo.png" not in flat and "third.com" not in flat and "a b" not in flat
    assert not any(e.url == BASE + "/" for e in eps)
    assert next(e for e in eps if e.url.endswith("/api/users")).params == {"page": "1"}


class FakeClient:
    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def get(self, url, **_):
        self.requested.append(url)
        body = self.routes.get(url)
        if body is None:
            return FetchResult(ok=True, status_code=404, headers={}, text="", final_url=url)
        return FetchResult(ok=True, status_code=200, headers={"Content-Type": "text/html" if body.startswith("<") else "application/javascript"},
                           text=body, final_url=url)


def test_discover_same_host_js_only_and_sourcemap():
    smap = json.dumps({"version": 3, "sources": ["src/a.js", "node_modules/x.js"], "sourcesContent": ["a", "b"], "mappings": "AAAA"})
    client = FakeClient({
        BASE: HTML,
        BASE + "/static/app.js": "fetch('/api/me');\n//# sourceMappingURL=app.js.map",
        BASE + "/static/app.js.map": smap,
    })
    host = HostResult(hostname="t.example")
    findings = ed.discover(client, host, BASE)
    assert not any("third.com" in u for u in client.requested)        # nunca JS de terceros
    assert any(e.source == "js" and e.url.endswith("/api/me") for e in host.endpoints)
    assert len(findings) == 1 and findings[0].severity.value == "high"
    assert "sourcesContent" in findings[0].detail


def test_spa_fallback_is_not_a_sourcemap():
    client = FakeClient({
        BASE: HTML,
        BASE + "/static/app.js": "fetch('/api/me');",
        BASE + "/static/app.js.map": "<html>spa fallback</html>",
    })
    host = HostResult(hostname="t.example")
    assert ed.discover(client, host, BASE) == []


def test_endpoint_from_url_manual():
    ep = ed.endpoint_from_url("https://t.example/search?q=&secret_key=zz#frag")
    assert ep.url == "https://t.example/search" and ep.params == {"q": "", "secret_key": ""}


# ------------------------------------------------------------ secretos JS

def test_aws_key_detected_high_firm_and_masked_in_detail():
    js = 'var cfg = {key: "AKIAABCDEFGHIJKLMNOP"};'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert len(findings) == 1
    f = findings[0]
    assert f.severity.value == "high"
    assert f.confidence.value == "firm"
    assert "AKIAABCDEFGHIJKLMNOP" not in f.detail
    assert "AKIA" in f.detail  # el valor enmascarado sí conserva el prefijo


def test_generic_placeholder_not_flagged():
    js = 'const apiKey = "YOUR_API_KEY_HERE";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert findings == []


def test_generic_low_entropy_text_not_flagged():
    js = 'const secret = "helloworldhelloworld";'  # 20+ car. pero baja entropía
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert findings == []


def test_generic_high_entropy_secret_is_tentative():
    js = 'const token = "qX7!zR9m$2vLpK8wN3tY";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert len(findings) == 1
    assert findings[0].confidence.value == "tentative"


def test_same_secret_in_two_scripts_counts_once():
    js = 'var cfg = {key: "AKIAABCDEFGHIJKLMNOP"};'
    seen: set[str] = set()
    first = ed.scan_js_secrets(js, "https://t.example/a.js", seen)
    second = ed.scan_js_secrets(js, "https://t.example/b.js", seen)
    assert len(first) == 1
    assert len(second) == 0


def test_slack_token_is_certain():
    # Construido en runtime, no como literal, para que no parezca un token
    # real de Slack a los escáneres de secretos de GitHub al hacer push.
    fake_token = "xoxb-" + "1" * 12 + "-" + "a" * 15
    js = f'const t = "{fake_token}";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert len(findings) == 1 and findings[0].confidence.value == "certain"


def test_private_key_block_detected():
    js = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----"
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("Private Key" in f.title for f in findings)
    assert findings[0].severity.value == "critical"


def test_discover_scans_js_for_secrets_end_to_end():
    client = FakeClient({
        BASE: '<script src="/app.js"></script>',
        BASE + "/app.js": 'fetch("/api/me"); var k = "AKIAABCDEFGHIJKLMNOP";',
    })
    host = HostResult(hostname="t.example")
    findings = ed.discover(client, host, BASE)
    assert any("AWS" in f.title for f in findings)


def test_db_connection_string_with_credentials_is_certain_critical():
    js = 'const uri = "mongodb+srv://admin:S3cr3tPass@cluster0.mongodb.net/prod";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert len(findings) == 1
    assert findings[0].severity.value == "critical" and findings[0].confidence.value == "certain"
    assert "S3cr3tPass" not in findings[0].detail


def test_basic_auth_in_url_detected():
    js = 'fetch("https://svc_user:svc_pw_123@internal-api.t.example/status");'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("Basic Auth" in f.title for f in findings)


def test_slack_webhook_url_detected():
    fake_webhook = "https://hooks.slack.com/services/" + "T" + "1" * 8 + "/" + "B" + "2" * 8 + "/" + "a" * 24
    js = f'const hook = "{fake_webhook}";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("Slack Webhook" in f.title and f.confidence.value == "certain" for f in findings)


def test_discord_webhook_url_detected():
    js = 'const hook = "https://discord.com/api/webhooks/123456789012345678/abcDEF-ghiJKL_mno";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("Discord Webhook" in f.title for f in findings)


def test_sendgrid_key_detected():
    fake_key = "SG." + "a" * 22 + "." + "b" * 43
    js = f'const k = "{fake_key}";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("SendGrid" in f.title for f in findings)


def test_npm_token_detected():
    fake_token = "npm_" + "a1B2c3" * 6
    js = f'const t = "{fake_token}";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("NPM" in f.title for f in findings)


def test_shopify_token_detected():
    fake_token = "shpat_" + "ab12cd34" * 4
    js = f'const t = "{fake_token}";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("Shopify" in f.title for f in findings)


def test_hardcoded_bearer_header_detected():
    js = 'headers["Authorization"] = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpart";'
    findings = ed.scan_js_secrets(js, "https://t.example/app.js", set())
    assert any("Bearer" in f.title for f in findings)


# -------------------------------------------------------------- sitemap.xml

URLSET_XML = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://t.example/</loc></url>
  <url><loc>https://t.example/productos</loc></url>
  <url><loc>https://t.example/admin/panel</loc></url>
  <url><loc>https://other.com/no-mismo-host</loc></url>
</urlset>"""

SITEMAP_INDEX_XML = """<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://t.example/sitemap-productos.xml</loc></sitemap>
</sitemapindex>"""


def test_discover_sitemap_urls_from_default_path():
    client = FakeClient({BASE + "/sitemap.xml": URLSET_XML})
    urls, sensitive = ed.discover_sitemap_urls(client, BASE)
    assert BASE + "/productos" in urls
    assert BASE + "/admin/panel" in urls
    assert not any("other.com" in u for u in urls)  # nunca de otro host
    assert sensitive == [BASE + "/admin/panel"]


def test_discover_sitemap_urls_follows_robots_directive_and_index():
    client = FakeClient({
        BASE + "/robots.txt": f"User-agent: *\nSitemap: {BASE}/sitemap-index.xml\n",
        BASE + "/sitemap-index.xml": SITEMAP_INDEX_XML,
        BASE + "/sitemap-productos.xml": URLSET_XML,
    })
    urls, _ = ed.discover_sitemap_urls(client, BASE)
    assert BASE + "/productos" in urls


def test_discover_sitemap_urls_empty_when_nothing_found():
    client = FakeClient({})
    urls, sensitive = ed.discover_sitemap_urls(client, BASE)
    assert urls == [] and sensitive == []


def test_discover_sitemap_urls_tolerates_malformed_xml():
    # ni un XML válido (unclosed tag + '&' sin escapar): fuerza ET.ParseError,
    # no solo "sin coincidencias" — ambos deben acabar en lista vacía, no en excepción.
    client = FakeClient({BASE + "/sitemap.xml": "<urlset><url<<>&broken"})
    urls, sensitive = ed.discover_sitemap_urls(client, BASE)
    assert urls == [] and sensitive == []


def test_discover_feeds_sitemap_pages_into_page_scan():
    client = FakeClient({
        BASE: HTML,
        BASE + "/sitemap.xml": """<?xml version="1.0"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{0}/secret-page</loc></url>
</urlset>""".format(BASE),
        BASE + "/secret-page": '<form action="/hidden-form"><input name="x"></form>',
    })
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    assert any(ep.url == BASE + "/hidden-form" for ep in host.endpoints)


# -------------------------- detección de librerías JS por banner (ítem 16)

JQUERY_BANNER = "/*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors | jquery.org/license */\n!function(){}();"
BOOTSTRAP_BANNER = "/*!\n  * Bootstrap v5.1.3 (https://getbootstrap.com/)\n  * Copyright 2011-2021\n  */\n!function(){}();"
VUE2_BANNER = "/*!\n * Vue.js v2.6.14\n * (c) 2014-2021 Evan You\n * Released under the MIT License.\n */\n!function(){}();"
HANDLEBARS_BANNER = "/**!\n\n @license\n handlebars v4.7.7\n\nCopyright (C) 2011-2019\n*/\n!function(){}();"
DOMPURIFY_BANNER = "/*! @license DOMPurify 2.3.3 | (c) Cure53 | github.com/cure53/DOMPurify */\n!function(){}();"
ANGULARJS_BANNER = "/*\n AngularJS v1.8.3\n (c) 2010-2020 Google LLC. http://angularjs.org\n License: MIT\n*/\n!function(){}();"


def test_detect_jquery_version_from_real_banner():
    assert ed.detect_js_library_banner(JQUERY_BANNER) == {"jQuery": "3.6.0"}


def test_detect_bootstrap_version_from_real_banner():
    assert ed.detect_js_library_banner(BOOTSTRAP_BANNER) == {"Bootstrap": "5.1.3"}


def test_detect_vue2_version_from_real_banner():
    assert ed.detect_js_library_banner(VUE2_BANNER) == {"Vue": "2.6.14"}


def test_detect_handlebars_version_from_real_banner():
    assert ed.detect_js_library_banner(HANDLEBARS_BANNER) == {"Handlebars": "4.7.7"}


def test_detect_dompurify_version_from_real_banner():
    assert ed.detect_js_library_banner(DOMPURIFY_BANNER) == {"DOMPurify": "2.3.3"}


def test_detect_angularjs_version_from_real_banner():
    assert ed.detect_js_library_banner(ANGULARJS_BANNER) == {"AngularJS": "1.8.3"}


def test_detect_multiple_libraries_in_the_same_bundle():
    combined = JQUERY_BANNER + "\n" + BOOTSTRAP_BANNER
    assert ed.detect_js_library_banner(combined) == {"jQuery": "3.6.0", "Bootstrap": "5.1.3"}


def test_detect_no_match_on_plain_js():
    assert ed.detect_js_library_banner("function foo() { return 1; }") == {}


def test_detect_vue3_global_bundle_has_no_banner_and_is_not_matched():
    # Documentado a propósito: Vue 3 no conserva ningún comentario en su
    # bundle global — este patrón solo cubre Vue 2.x.
    vue3_like = "var Vue=function(e){\"use strict\";function t(e,t){}}();"
    assert ed.detect_js_library_banner(vue3_like) == {}


def test_discover_merges_js_banner_version_into_host_technologies():
    client = FakeClient({
        BASE: HTML,
        BASE + "/static/app.js": JQUERY_BANNER,
    })
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    assert host.technologies["jQuery"] == "3.6.0"


def test_discover_never_overwrites_a_version_whatweb_already_set():
    client = FakeClient({
        BASE: HTML,
        BASE + "/static/app.js": JQUERY_BANNER,  # banner dice 3.6.0
    })
    host = HostResult(hostname="t.example")
    host.technologies["jQuery"] = "1.9.0"  # whatweb ya detectó otra versión
    ed.discover(client, host, BASE)
    assert host.technologies["jQuery"] == "1.9.0"  # no se pisa


# ------------------------------------- extract_plain_links / rastreo de 2º nivel

def test_extract_plain_links_finds_navigation_links_without_query_string():
    links = ed.extract_plain_links(HTML, BASE + "/", BASE)
    assert links == [BASE + "/plain"]


def test_extract_plain_links_excludes_query_string_links():
    html = f'<a href="{BASE}/item?id=5">i</a>'
    assert ed.extract_plain_links(html, BASE + "/", BASE) == []


def test_extract_plain_links_excludes_other_hosts():
    html = '<a href="https://other.com/page">ext</a>'
    assert ed.extract_plain_links(html, BASE + "/", BASE) == []


def test_extract_plain_links_excludes_static_assets():
    html = f'<a href="{BASE}/logo.png">logo</a>'
    assert ed.extract_plain_links(html, BASE + "/", BASE) == []


def test_extract_plain_links_strips_fragment():
    html = f'<a href="{BASE}/page#section">s</a>'
    assert ed.extract_plain_links(html, BASE + "/", BASE) == [BASE + "/page"]


def test_extract_plain_links_dedups_repeated_hrefs():
    html = f'<a href="{BASE}/page">a</a> <a href="{BASE}/page">b</a>'
    assert ed.extract_plain_links(html, BASE + "/", BASE) == [BASE + "/page", BASE + "/page"]


def test_discover_follows_a_plain_navigation_link_to_find_its_js(monkeypatch):
    # Reproduce el lab real: la raíz solo tiene un enlace simple "Mi cuenta"
    # (sin query string, nunca se habría registrado como Endpoint ni
    # rastreado) que lleva a una página con el JS que llama a la API real.
    monkeypatch.setattr(ed, "MAX_SECOND_LEVEL_PAGES", 10)
    root_html = f'<html><body><a href="{BASE}/my-account">Mi cuenta</a></body></html>'
    account_html = f'<html><script src="{BASE}/static/account.js"></script></html>'
    account_js = "fetch('/accountDetails', {credentials: 'include'});"

    client = FakeClient({
        BASE: root_html,
        BASE + "/my-account": account_html,
        BASE + "/static/account.js": account_js,
    })
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)

    assert any(ep.url == BASE + "/accountDetails" for ep in host.endpoints)
    assert BASE + "/my-account" in client.requested
    assert BASE + "/static/account.js" in client.requested


def test_discover_does_not_revisit_a_plain_link_back_to_an_already_visited_page():
    # El enlace de vuelta a la raíz no debe generar una segunda petición.
    root_html = f'<html><body><a href="{BASE}/">inicio</a></body></html>'
    client = FakeClient({BASE: root_html})
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    assert client.requested.count(BASE) == 1


def test_discover_caps_the_number_of_second_level_pages(monkeypatch):
    monkeypatch.setattr(ed, "MAX_SECOND_LEVEL_PAGES", 2)
    links = "".join(f'<a href="{BASE}/page{i}">p{i}</a>' for i in range(5))
    root_html = f"<html><body>{links}</body></html>"
    routes = {BASE: root_html}
    for i in range(5):
        routes[f"{BASE}/page{i}"] = "<html>contenido</html>"
    client = FakeClient(routes)
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    second_level_requested = sum(1 for i in range(5) if f"{BASE}/page{i}" in client.requested)
    assert second_level_requested == 2


# -------------------- registro de la propia página como Endpoint sin params
# Hueco real confirmado probando un lab propio: una página sin query string
# (la raíz, o un enlace de nav como "Mi perfil") se visitaba por su
# CONTENIDO (formularios/JS) pero nunca se registraba ELLA MISMA como
# `Endpoint` — así que ni `param_discovery` (parámetros ocultos) ni un IDOR
# con ID en la propia ruta tenían nada que sondear, aunque la página se
# hubiera rastreado perfectamente.

def test_discover_registers_the_root_page_itself_as_a_get_endpoint():
    client = FakeClient({BASE: "<html><body>sin enlaces ni forms</body></html>"})
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    assert any(e.url == BASE + "/" and e.method == "GET" and e.params == {} and e.source == "page"
               for e in host.endpoints) or any(
        e.url == BASE and e.method == "GET" and e.params == {} and e.source == "page"
        for e in host.endpoints
    )


def test_discover_registers_a_plain_nav_link_page_as_a_get_endpoint():
    root_html = f'<html><body><a href="{BASE}/profile">Mi perfil</a></body></html>'
    client = FakeClient({BASE: root_html, BASE + "/profile": "<html>perfil, sin query visible</html>"})
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    assert any(
        e.url == BASE + "/profile" and e.method == "GET" and e.params == {} and e.source == "page"
        for e in host.endpoints
    )


def test_discover_does_not_register_a_static_second_level_page_as_endpoint():
    root_html = f'<html><body><a href="{BASE}/report.pdf">PDF</a></body></html>'
    client = FakeClient({BASE: root_html, BASE + "/report.pdf": "<html>no debería ni visitarse</html>"})
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    assert not any(e.url == BASE + "/report.pdf" for e in host.endpoints)


def test_discover_registers_a_page_found_first_via_fuzzing_and_also_linked_from_nav():
    # Bug real encontrado probando el lab del usuario: si "/profile" llega
    # PRIMERO como hit de fuzzing (host.directories_clean, visitado en la
    # primera pasada sin registrarse) y DESPUÉS como este mismo enlace de
    # nav, el "ya visitado" de `crawl()` descartaba la segunda vuelta sin
    # haberla registrado nunca en la primera.
    root_html = f'<html><body><a href="{BASE}/profile">Mi perfil</a></body></html>'
    client = FakeClient({BASE: root_html, BASE + "/profile": "<html>perfil, sin query visible</html>"})
    host = HostResult(hostname="t.example")
    host.directories_clean = [DirectoryHit(url=BASE + "/profile", status=200, words=8, lines=1)]
    ed.discover(client, host, BASE)
    assert any(
        e.url == BASE + "/profile" and e.method == "GET" and e.params == {} and e.source == "page"
        for e in host.endpoints
    )
    assert client.requested.count(BASE + "/profile") == 1  # una sola petición, no dos


def test_discover_page_endpoint_registration_never_overwrites_a_richer_one():
    # Si el mismo GET sin params ya llegó por otra vía (p. ej. JS con fetch
    # sin query), la versión "page" no debe pisarla — `add()` ya dedup por
    # `ep.key`, esto solo confirma que sigue siendo cierto para esta fuente.
    root_html = (
        f'<html><body><a href="{BASE}/api/profile">perfil</a>'
        f'<script>fetch("/api/profile")</script></body></html>'
    )
    client = FakeClient({BASE: root_html, BASE + "/api/profile": "<html>perfil</html>"})
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    matching = [e for e in host.endpoints if e.url == BASE + "/api/profile"]
    assert len(matching) == 1
    assert matching[0].source == "js"  # la fuente más informativa (JS) gana, llegó primero


# --------------------------- enlaces CON query como 2º nivel / JS inline

def test_extract_query_links_returns_full_url_one_per_shape():
    html = (
        f'<a href="{BASE}/product?productId=1">a</a>'
        f'<a href="{BASE}/product?productId=2">b</a>'
        f'<a href="{BASE}/my-account?id=wiener#top">c</a>'
        f'<a href="{BASE}/plain">d</a>'
        '<a href="https://other.com/x?a=1">ext</a>'
        f'<a href="{BASE}/file.pdf?v=1">pdf</a>'
    )
    links = ed.extract_query_links(html, BASE + "/", BASE)
    assert links == [BASE + "/product?productId=1", BASE + "/my-account?id=wiener"]


def test_parse_html_still_records_query_links_as_endpoints_and_not_plain_ones():
    # Comportamiento previo intacto: el nuevo rastreo no cambia qué se registra.
    html = f'<a href="{BASE}/my-account?id=wiener">c</a><a href="{BASE}/plain">p</a>'
    eps, _ = ed.parse_html(html, BASE + "/")
    assert [(e.url, e.source) for e in eps] == [(BASE + "/my-account", "link")]


def test_discover_follows_a_query_string_nav_link_to_find_its_inline_js():
    # Variante del lab real: "Mi cuenta" lleva el id del usuario en el enlace
    # y la llamada AJAX está escrita inline en la propia página.
    root_html = f'<html><body><a href="{BASE}/my-account?id=wiener">Mi cuenta</a></body></html>'
    account_html = (
        "<html><body><p>API key: <span id='apikey'></span></p><script>\n"
        "fetch('/accountDetails', {credentials: 'include'})\n"
        "  .then(r => r.json()).then(j => apikey.innerText = j.apikey);\n"
        "</script></body></html>"
    )
    client = FakeClient({BASE: root_html, BASE + "/my-account?id=wiener": account_html})
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)

    assert BASE + "/my-account?id=wiener" in client.requested
    eps = {(e.url, e.source) for e in host.endpoints}
    assert (BASE + "/accountDetails", "js") in eps
    assert (BASE + "/my-account", "link") in eps   # el Endpoint de siempre sigue ahí


def test_discover_visits_only_one_page_per_query_link_shape():
    links = "".join(f'<a href="{BASE}/product?productId={i}">p{i}</a>' for i in range(8))
    routes = {BASE: f"<html><body>{links}</body></html>"}
    for i in range(8):
        routes[f"{BASE}/product?productId={i}"] = "<html>producto</html>"
    client = FakeClient(routes)
    ed.discover(client, HostResult(hostname="t.example"), BASE)
    assert sum(1 for u in client.requested if "/product?" in u) == 1


def test_discover_caps_the_number_of_query_link_pages(monkeypatch):
    monkeypatch.setattr(ed, "MAX_SECOND_LEVEL_QUERY_PAGES", 2)
    links = "".join(f'<a href="{BASE}/page{i}?x=1">p{i}</a>' for i in range(5))
    routes = {BASE: f"<html><body>{links}</body></html>"}
    for i in range(5):
        routes[f"{BASE}/page{i}?x=1"] = "<html>contenido</html>"
    client = FakeClient(routes)
    ed.discover(client, HostResult(hostname="t.example"), BASE)
    assert sum(1 for i in range(5) if f"{BASE}/page{i}?x=1" in client.requested) == 2


def test_extract_inline_scripts_skips_external_and_data_blocks():
    html = (
        '<script src="/static/app.js"></script>'
        '<script type="application/ld+json">{"url": "/api/ld"}</script>'
        "<script>fetch('/api/inline')</script>"
        "<script type=\"module\">fetch('/api/module')</script>"
    )
    blocks = ed.extract_inline_scripts(html)
    assert len(blocks) == 2
    assert "/api/inline" in blocks[0] and "/api/module" in blocks[1]


def test_discover_extracts_endpoints_from_inline_js_of_root_page():
    root_html = "<html><script>fetch('/api/me', {credentials: 'include'})</script></html>"
    client = FakeClient({BASE: root_html})
    host = HostResult(hostname="t.example")
    ed.discover(client, host, BASE)
    assert any(e.url == BASE + "/api/me" and e.source == "js" for e in host.endpoints)
