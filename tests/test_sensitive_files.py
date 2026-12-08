from __future__ import annotations

from nexrecon.http_client import FetchResult
from nexrecon.modules import sensitive_files as sf

BASE = "https://t.example"


class FakeClient:
    """`responses`: url -> FetchResult. Cualquier URL no listada es un 404
    genérico — así cada test solo necesita declarar el fichero que le
    interesa, igual que el resto de módulos de descubrimiento.
    """
    def __init__(self, responses: dict[str, FetchResult]):
        self._responses = responses
        self.urls_requested: list[str] = []

    def get(self, url, **_):
        self.urls_requested.append(url)
        return self._responses.get(url, FetchResult(ok=True, status_code=404, text=""))


def test_git_head_confirmed_by_content_signature():
    client = FakeClient({f"{BASE}/.git/HEAD": FetchResult(ok=True, status_code=200, text="ref: refs/heads/main\n")})
    findings = sf.scan(client, BASE)
    assert any("Git" in f.title for f in findings)
    git_finding = next(f for f in findings if "Git" in f.title)
    assert git_finding.severity.value == "critical"
    assert "git-dumper" in git_finding.detail


def test_git_head_not_flagged_on_custom_404_page_returning_200():
    # El típico falso positivo: la app devuelve 200 con una página "no
    # encontrado" propia para CUALQUIER ruta, en vez de un 404 real.
    client = FakeClient({f"{BASE}/.git/HEAD": FetchResult(ok=True, status_code=200, text="<html>Not Found</html>")})
    findings = sf.scan(client, BASE)
    assert not any("Git" in f.title for f in findings)


def test_dotenv_confirmed_and_cross_feeds_into_secret_patterns():
    env_content = (
        "DB_PASSWORD=supersecretpassword123\n"
        "AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n"
    )
    client = FakeClient({f"{BASE}/.env": FetchResult(ok=True, status_code=200, text=env_content)})
    findings = sf.scan(client, BASE)
    assert any(".env" in f.title for f in findings)
    # cruce con los patrones de endpoint_discovery.scan_js_secrets: la AWS key
    # tiene patrón propio y debe salir como un hallazgo de secreto aparte.
    assert any("AWS" in f.title for f in findings)


def test_dotenv_not_flagged_when_content_is_not_key_value_lines():
    client = FakeClient({f"{BASE}/.env": FetchResult(ok=True, status_code=200, text="<html>nothing here</html>")})
    findings = sf.scan(client, BASE)
    assert not any(".env" in f.title for f in findings)


def test_ds_store_confirmed_by_magic_bytes():
    content = b"\x00\x00\x00\x01Bud1" + b"\x00" * 20
    result = FetchResult(ok=True, status_code=200, text="", content=content)
    client = FakeClient({f"{BASE}/.DS_Store": result})
    findings = sf.scan(client, BASE)
    assert any("DS_Store" in f.title for f in findings)


def test_ds_store_not_flagged_without_magic_bytes():
    result = FetchResult(ok=True, status_code=200, text="", content=b"not a real ds_store file")
    client = FakeClient({f"{BASE}/.DS_Store": result})
    findings = sf.scan(client, BASE)
    assert not any("DS_Store" in f.title for f in findings)


def test_phpinfo_confirmed_by_content():
    html = "<html><title>phpinfo()</title><body>PHP Version 8.1.2</body></html>"
    client = FakeClient({f"{BASE}/phpinfo.php": FetchResult(ok=True, status_code=200, text=html)})
    findings = sf.scan(client, BASE)
    assert any("phpinfo" in f.title for f in findings)


def test_apache_server_status_confirmed_by_content():
    html = "<html><body><h1>Apache Server Status for t.example</h1></body></html>"
    client = FakeClient({f"{BASE}/server-status": FetchResult(ok=True, status_code=200, text=html)})
    findings = sf.scan(client, BASE)
    assert any("mod_status" in f.title for f in findings)


def test_spring_actuator_env_confirmed_by_json_shape():
    body = '{"activeProfiles": ["prod"], "propertySources": []}'
    client = FakeClient({f"{BASE}/actuator/env": FetchResult(ok=True, status_code=200, text=body)})
    findings = sf.scan(client, BASE)
    assert any("Actuator" in f.title for f in findings)


def test_spring_actuator_env_not_flagged_on_unrelated_json():
    client = FakeClient({f"{BASE}/actuator/env": FetchResult(ok=True, status_code=200, text='{"ok": true}')})
    findings = sf.scan(client, BASE)
    assert not any("Actuator" in f.title for f in findings)


def test_svn_entries_confirmed_by_old_format_signature():
    body = "10\n\ndir\n123\nhttps://t.example/repo\n"
    client = FakeClient({f"{BASE}/.svn/entries": FetchResult(ok=True, status_code=200, text=body)})
    findings = sf.scan(client, BASE)
    assert any("SVN" in f.title for f in findings)


def test_web_config_confirmed_by_connection_strings():
    body = "<configuration><connectionStrings><add name=\"db\" connectionString=\"...\"/></connectionStrings></configuration>"
    client = FakeClient({f"{BASE}/web.config": FetchResult(ok=True, status_code=200, text=body)})
    findings = sf.scan(client, BASE)
    assert any("web.config" in f.title for f in findings)


def test_backup_zip_confirmed_by_magic_bytes():
    content = b"PK\x03\x04" + b"\x00" * 20
    client = FakeClient({f"{BASE}/backup.zip": FetchResult(ok=True, status_code=200, text="", content=content)})
    findings = sf.scan(client, BASE)
    assert any("backup" in f.title.lower() for f in findings)


def test_backup_zip_not_flagged_without_zip_magic_bytes():
    client = FakeClient({f"{BASE}/backup.zip": FetchResult(ok=True, status_code=200, text="", content=b"not a zip")})
    findings = sf.scan(client, BASE)
    assert not any("backup" in f.title.lower() for f in findings)


def test_sql_dump_confirmed_by_content():
    body = "-- MySQL dump\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n"
    client = FakeClient({f"{BASE}/backup.sql": FetchResult(ok=True, status_code=200, text=body)})
    findings = sf.scan(client, BASE)
    assert any("dump" in f.title.lower() for f in findings)


def test_sql_dump_not_flagged_on_unrelated_text():
    client = FakeClient({f"{BASE}/backup.sql": FetchResult(ok=True, status_code=200, text="hola mundo")})
    findings = sf.scan(client, BASE)
    assert not any("dump" in f.title.lower() for f in findings)


def test_non_200_status_never_flagged_even_with_matching_content():
    client = FakeClient({f"{BASE}/.git/HEAD": FetchResult(ok=True, status_code=403, text="ref: refs/heads/main\n")})
    findings = sf.scan(client, BASE)
    assert findings == []


def test_scan_requests_every_known_check():
    client = FakeClient({})
    sf.scan(client, BASE)
    expected = {f"{BASE}/{check.path}" for check in sf.SENSITIVE_FILE_CHECKS}
    assert expected.issubset(set(client.urls_requested))
