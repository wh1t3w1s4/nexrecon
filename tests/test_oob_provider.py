from __future__ import annotations

import json

from nexrecon.http_client import FetchResult
from nexrecon.modules import oob_provider

SERVER = "https://requestrepo.com"


class FakeClient:
    def __init__(self, response: FetchResult | None = None):
        self.response = response or FetchResult(ok=False)
        self.calls: list[dict] = []

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        return self.response


def test_create_session_parses_successful_response():
    data = {"token": "abc123", "subdomain": "xyz", "domain": "xyz.requestrepo.com",
            "url": "https://xyz.requestrepo.com/", "email": "a@xyz.requestrepo.com"}
    client = FakeClient(FetchResult(ok=True, status_code=201, text=json.dumps(data)))
    result = oob_provider.create_session(client, SERVER)
    assert result == data
    assert client.calls[0]["method"] == "POST"
    assert client.calls[0]["url"] == f"{SERVER}/api/v2/sessions"
    assert client.calls[0]["bypass_proxy"] is True


def test_create_session_strips_trailing_slash_from_server_url():
    data = {"token": "t", "domain": "d.requestrepo.com"}
    client = FakeClient(FetchResult(ok=True, status_code=201, text=json.dumps(data)))
    oob_provider.create_session(client, "https://requestrepo.com/")
    assert client.calls[0]["url"] == "https://requestrepo.com/api/v2/sessions"


def test_create_session_none_on_non_201_status():
    client = FakeClient(FetchResult(ok=True, status_code=429, text="{}"))
    assert oob_provider.create_session(client, SERVER) is None


def test_create_session_none_on_connection_failure():
    client = FakeClient(FetchResult(ok=False, error="connection refused"))
    assert oob_provider.create_session(client, SERVER) is None


def test_create_session_none_on_non_json_body():
    client = FakeClient(FetchResult(ok=True, status_code=201, text="not json"))
    assert oob_provider.create_session(client, SERVER) is None


def test_create_session_none_when_missing_required_fields():
    client = FakeClient(FetchResult(ok=True, status_code=201, text=json.dumps({"token": "abc"})))
    assert oob_provider.create_session(client, SERVER) is None


def test_create_session_passes_admin_token_when_given():
    data = {"token": "t", "domain": "d.requestrepo.com"}
    client = FakeClient(FetchResult(ok=True, status_code=201, text=json.dumps(data)))
    oob_provider.create_session(client, SERVER, admin_token="secret")
    assert client.calls[0]["json_body"] == {"admin_token": "secret"}


def test_poll_interactions_returns_list_on_success():
    body = {"requests": [{"type": "dns", "name": "abc.d.requestrepo.com"}], "cursor": "x"}
    client = FakeClient(FetchResult(ok=True, status_code=200, text=json.dumps(body)))
    result = oob_provider.poll_interactions(client, SERVER, "tok", wait=10)
    assert result == body["requests"]
    call = client.calls[0]
    assert call["headers"] == {"Authorization": "Bearer tok"}
    assert call["params"]["wait"] == "10"
    assert call["params"]["after"] == "now"


def test_poll_interactions_caps_wait_at_60():
    client = FakeClient(FetchResult(ok=True, status_code=200, text='{"requests": []}'))
    oob_provider.poll_interactions(client, SERVER, "tok", wait=500)
    assert client.calls[0]["params"]["wait"] == "60"


def test_poll_interactions_empty_on_failure():
    client = FakeClient(FetchResult(ok=False, error="timeout"))
    assert oob_provider.poll_interactions(client, SERVER, "tok") == []


def test_poll_interactions_empty_on_non_200():
    client = FakeClient(FetchResult(ok=True, status_code=401, text="{}"))
    assert oob_provider.poll_interactions(client, SERVER, "tok") == []


def test_poll_interactions_empty_on_malformed_body():
    client = FakeClient(FetchResult(ok=True, status_code=200, text='{"requests": "not-a-list"}'))
    assert oob_provider.poll_interactions(client, SERVER, "tok") == []


def test_interactions_mention_matches_marker_in_nested_field():
    interactions = [
        {"type": "http", "headers": {"Host": "abcdef123456.d.requestrepo.com"}},
        {"type": "dns", "name": "other999999.d.requestrepo.com"},
    ]
    hits = oob_provider.interactions_mention("abcdef123456", interactions)
    assert len(hits) == 1
    assert hits[0]["type"] == "http"


def test_interactions_mention_no_match_returns_empty():
    interactions = [{"type": "dns", "name": "unrelated.d.requestrepo.com"}]
    assert oob_provider.interactions_mention("abcdef123456", interactions) == []


def test_interactions_mention_ignores_non_dict_entries():
    assert oob_provider.interactions_mention("abcdef123456", ["not a dict"]) == []
