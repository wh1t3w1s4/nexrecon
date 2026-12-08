from __future__ import annotations

from nexrecon.models import Evidence


def test_as_curl_get_query_puts_params_in_url():
    ev = Evidence(method="GET", url="https://t.example/search", params={"q": "x' OR 1=1"})
    curl = ev.as_curl()
    assert curl.startswith("curl -sk ")
    assert "https://t.example/search?q=x%27+OR+1%3D1" in curl
    assert "-X" not in curl  # GET es el default de curl, no hace falta -X


def test_as_curl_form_post_uses_data_raw():
    ev = Evidence(method="POST", url="https://t.example/login", params={"user": "admin"},
                  body_type="form")
    curl = ev.as_curl()
    assert "-X POST" in curl
    assert "--data-raw" in curl
    assert "user=admin" in curl


def test_as_curl_json_post_sets_content_type_and_json_body():
    ev = Evidence(method="POST", url="https://t.example/api/login",
                  params={"user": "admin"}, body_type="json")
    curl = ev.as_curl()
    assert "-X POST" in curl
    assert "Content-Type: application/json" in curl
    assert '"user": "admin"' in curl


def test_as_curl_never_includes_cookie_values_only_names():
    ev = Evidence(method="GET", url="https://t.example/x", params={}, cookie_names=["SESSION"])
    curl = ev.as_curl()
    assert "SESSION" in curl
    assert "secretvalue" not in curl  # nunca hay valor que mostrar, pero por si acaso
