"""Regresiones del barrido de estabilidad previo a 0.6.0: cada test fija un
hueco silencioso concreto (algo que se capturaba bien en un sitio pero nunca
llegaba a usarse/protegerse en otro)."""
from __future__ import annotations

import tempfile
from unittest import mock

from nexrecon import cli
from nexrecon.models import Endpoint, Finding, HostResult, Severity
from nexrecon.modules import api_discovery, endpoint_discovery, fuzzing, vuln_db
from nexrecon.report import html_report
from nexrecon.scope import EMPTY_SCOPE, ScopeRules


def test_default_logout_paths_are_case_and_trailing_slash_insensitive():
    for path in ("/Account/LogOff", "/Logout", "/logoff/", "/api/SignOut", "/auth/signoff"):
        assert not EMPTY_SCOPE.path_allowed(path), path
    for path in ("/logout-help", "/catalog", "/"):
        assert EMPTY_SCOPE.path_allowed(path), path


def test_user_scope_rules_keep_their_exact_matching():
    rules = ScopeRules(excluded_paths=("/Admin/*",))
    assert not rules.path_allowed("/Admin/x")
    assert rules.path_allowed("/admin/x")


def test_tomcat_entries_match_whatweb_plugin_name():
    host = HostResult(hostname="t")
    host.technologies = {"Apache-Tomcat": "9.0.30"}
    assert [m.cve for m in vuln_db.check_technologies(host)] == ["CVE-2020-1938"]


def test_round_robin_scripts_reaches_second_level_page():
    root = [f"/s{i}.js" for i in range(20)]
    ordered = endpoint_discovery._round_robin_scripts([root, ["/account.js", "/s0.js"]])
    assert "/account.js" in ordered[: endpoint_discovery.MAX_SCRIPTS]
    assert len(ordered) == len(set(ordered)) == 21


def test_discover_keeps_preexisting_endpoints():
    from nexrecon.http_client import FetchResult

    class _Client:
        def get(self, url, **_kw):
            return FetchResult(ok=True, status_code=404)

    host = HostResult(hostname="t.com", protocol="https")
    pre = Endpoint(url="https://t.com/old", method="GET", params={"id": "1"}, source="archive")
    host.endpoints = [pre]
    endpoint_discovery.discover(_Client(), host, "https://t.com")
    assert pre in host.endpoints


def test_openapi_base_path_and_servers_prefix():
    base = "https://t.com"
    assert api_discovery._spec_path_prefix({"basePath": "/api/v1/"}, base) == "/api/v1"
    assert api_discovery._spec_path_prefix({"servers": [{"url": "/api"}]}, base) == "/api"
    assert api_discovery._spec_path_prefix({"servers": [{"url": "https://t.com/v2"}]}, base) == "/v2"
    assert api_discovery._spec_path_prefix({"servers": [{"url": "https://other.com/v2"}]}, base) == ""
    assert api_discovery._spec_path_prefix({"basePath": "/"}, base) == ""


class _JsonClient:
    def __init__(self, routes):
        self.routes = routes

    def get(self, url, **_kw):
        from nexrecon.http_client import FetchResult
        body = self.routes.get(url)
        if body is None:
            return FetchResult(ok=True, status_code=404)
        return FetchResult(ok=True, status_code=200, text=body)


def test_oauth_metadata_keeps_third_party_endpoints_out_of_host_endpoints():
    import json
    base = "https://t.com"
    meta = {"issuer": base, "token_endpoint": f"{base}/token",
            "authorization_endpoint": "https://idp.other.com/authorize"}
    client = _JsonClient({f"{base}/.well-known/openid-configuration": json.dumps(meta)})
    host = HostResult(hostname="t.com")
    findings = api_discovery.discover_oauth_metadata(client, host, base)
    assert [e.url for e in host.endpoints] == [f"{base}/token"]
    assert "idp.other.com" in findings[0].detail  # se sigue informando, solo no se sondea


def test_ffuf_rate_below_one_never_becomes_unlimited():
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as wl:
        wl.write("a\n")
    with mock.patch("subprocess.run") as run:
        fuzzing.run_ffuf("http://x", wordlist=wl.name, rate_limit=0.5)
    args = run.call_args[0][0]
    assert args[args.index("-rate") + 1] == "1"


def test_html_reference_link_only_for_http_schemes():
    finding = Finding("t", Severity.LOW, reference="javascript:alert(1)")
    assert "href=" not in html_report._finding_item("h", finding)
    finding.reference = "https://nvd.nist.gov/x"
    assert "href=" in html_report._finding_item("h", finding)


def test_targets_file_is_deduplicated_in_order(tmp_path):
    path = tmp_path / "t.txt"
    path.write_text("a.com\nb.com\na.com\n# c\n", encoding="utf-8")
    assert cli.read_targets_file(str(path)) == ["a.com", "b.com"]
