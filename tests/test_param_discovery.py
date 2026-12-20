from __future__ import annotations

from nexrecon.http_client import FetchResult
from nexrecon.models import Confidence, Endpoint, HostResult, Severity
from nexrecon.modules import param_discovery

URL = "https://t.example/page"


class FakeClient:
    """`handler(params) -> FetchResult` decide la respuesta según los
    parámetros exactos de cada petición GET — así cada test describe el
    comportamiento del servidor, no una tabla de URLs fijas.
    """

    def __init__(self, handler):
        self._handler = handler
        self.calls: list[dict] = []

    def request(self, method, url, params=None, timeout=None, **_):
        params = params or {}
        self.calls.append(params)
        return self._handler(params)


def _endpoint(url=URL, method="GET", params=None) -> Endpoint:
    return Endpoint(url=url, method=method, params=params or {})


# -------------------------------------------------------------- _read_candidates

def test_read_candidates_skips_blank_lines_and_comments(tmp_path):
    wordlist = tmp_path / "params.txt"
    wordlist.write_text("debug\n\n# comentario\nadmin\n  \nid\n")
    assert param_discovery._read_candidates(str(wordlist), 100) == ["debug", "admin", "id"]


def test_read_candidates_respects_the_limit(tmp_path):
    wordlist = tmp_path / "params.txt"
    wordlist.write_text("\n".join(f"p{i}" for i in range(50)))
    assert len(param_discovery._read_candidates(str(wordlist), 10)) == 10


def test_read_candidates_missing_file_returns_empty():
    assert param_discovery._read_candidates("/no/existe/params.txt", 100) == []


# -------------------------------------------------------------- _batches

def test_batches_splits_evenly_and_keeps_remainder():
    assert param_discovery._batches(list(range(5)), 2) == [[0, 1], [2, 3], [4]]


def test_batches_empty_input():
    assert param_discovery._batches([], 5) == []


# -------------------------------------------------------------- discover_for_endpoint

def test_skips_endpoints_that_already_have_params():
    ep = _endpoint(params={"q": "1"})
    client = FakeClient(lambda params: FetchResult(ok=True, status_code=200, text="base"))
    findings = param_discovery.discover_for_endpoint(client, ep, ["debug"])
    assert findings == []
    assert client.calls == []


def test_skips_non_get_endpoints():
    ep = _endpoint(method="POST")
    client = FakeClient(lambda params: FetchResult(ok=True, status_code=200, text="base"))
    findings = param_discovery.discover_for_endpoint(client, ep, ["debug"])
    assert findings == []
    assert client.calls == []


def test_baseline_connection_failure_returns_no_findings():
    client = FakeClient(lambda params: FetchResult(ok=False, error="caído"))
    ep = _endpoint()
    assert param_discovery.discover_for_endpoint(client, ep, ["debug"]) == []


def test_reflected_canary_confirms_the_param_and_mutates_the_endpoint():
    def handler(params):
        if not params:
            return FetchResult(ok=True, status_code=200, text="base normal")
        # refleja el valor de "debug" si viene, el resto no afecta nada
        if "debug" in params:
            return FetchResult(ok=True, status_code=200, text=f"base normal {params['debug']}")
        return FetchResult(ok=True, status_code=200, text="base normal")

    client = FakeClient(handler)
    ep = _endpoint()
    findings = param_discovery.discover_for_endpoint(client, ep, ["admin", "debug", "id"])

    hits = [f for f in findings if "reflejado" in f.title]
    assert len(hits) == 1
    assert "'debug'" in hits[0].title
    assert hits[0].severity == Severity.INFO
    assert hits[0].confidence == Confidence.FIRM
    assert "debug" in ep.params  # mutado en sitio


def test_reflection_of_the_whole_batch_skips_bisection():
    # Si TODOS los candidatos del lote quedaron reflejados, no queda nada
    # que aislar (1 baseline + 1 lote = 2 llamadas).
    def handler(params):
        if not params:
            return FetchResult(ok=True, status_code=200, text="base")
        return FetchResult(ok=True, status_code=200, text=" ".join(params.values()))

    client = FakeClient(handler)
    ep = _endpoint()
    param_discovery.discover_for_endpoint(client, ep, ["admin", "debug"], batch_size=20)
    assert len(client.calls) == 2
    assert set(ep.params) == {"admin", "debug"}


def test_reflected_param_does_not_mask_a_non_reflected_one_in_the_same_batch():
    # Bug real encontrado verificando esto contra un servidor local: un
    # candidato reflejado "tapaba" a otro del mismo lote que cambiaba el
    # tamaño de la respuesta sin reflejarse, porque antes se saltaba el
    # lote ENTERO en cuanto aparecía cualquier reflexión.
    def handler(params):
        if "debug" in params:
            return FetchResult(ok=True, status_code=200, text=f"base {params['debug']}")
        if "verbose_errors" in params:
            return FetchResult(ok=True, status_code=200, text="ERROR " * 100)
        return FetchResult(ok=True, status_code=200, text="base")

    client = FakeClient(handler)
    ep = _endpoint()
    findings = param_discovery.discover_for_endpoint(
        client, ep, ["debug", "verbose_errors", "admin"], batch_size=20,
    )
    assert "debug" in ep.params
    assert "verbose_errors" in ep.params
    assert "admin" not in ep.params
    titles = {f.title for f in findings}
    assert any("reflejado" in t and "debug" in t for t in titles)
    assert any("cambia la respuesta" in t and "verbose_errors" in t for t in titles)


def test_length_change_without_reflection_is_tentative_and_isolated():
    def handler(params):
        if "secret_flag" in params:
            return FetchResult(ok=True, status_code=200, text="X" * 500)  # mucho más largo
        return FetchResult(ok=True, status_code=200, text="X" * 100)

    client = FakeClient(handler)
    ep = _endpoint()
    findings = param_discovery.discover_for_endpoint(
        client, ep, ["admin", "secret_flag", "id"], batch_size=3,
    )
    hits = [f for f in findings if "cambia la respuesta" in f.title]
    assert len(hits) == 1
    assert "'secret_flag'" in hits[0].title
    assert hits[0].confidence == Confidence.TENTATIVE
    assert "secret_flag" in ep.params


def test_no_effect_produces_no_findings_and_no_bisection():
    client = FakeClient(lambda params: FetchResult(ok=True, status_code=200, text="siempre igual"))
    ep = _endpoint()
    findings = param_discovery.discover_for_endpoint(client, ep, ["admin", "debug", "id"], batch_size=3)
    assert findings == []
    assert ep.params == {}
    assert len(client.calls) == 2  # baseline + 1 lote, sin bisección


def test_bisection_is_bounded_to_the_batch_size():
    def handler(params):
        if "x" in params:
            return FetchResult(ok=True, status_code=200, text="X" * 999)
        return FetchResult(ok=True, status_code=200, text="X" * 100)

    client = FakeClient(handler)
    ep = _endpoint()
    candidates = [f"p{i}" for i in range(10)] + ["x"]
    param_discovery.discover_for_endpoint(client, ep, candidates, batch_size=11)
    # 1 baseline + 1 lote (11) + bisección del mismo lote (11) = 13 como máximo
    assert len(client.calls) <= 13


def test_batch_request_failure_is_skipped_without_crashing():
    def handler(params):
        if not params:
            return FetchResult(ok=True, status_code=200, text="base")
        return FetchResult(ok=False, error="timeout")

    client = FakeClient(handler)
    ep = _endpoint()
    assert param_discovery.discover_for_endpoint(client, ep, ["debug"]) == []


# -------------------------------------------------------------- discover (orquestador)

def test_discover_targets_only_get_endpoints_without_params(monkeypatch, tmp_path):
    wordlist = tmp_path / "params.txt"
    wordlist.write_text("debug\n")
    monkeypatch.setattr(param_discovery.config, "WORDLIST_PARAMS", str(wordlist))

    host = HostResult(hostname="t.example")
    target = _endpoint("https://t.example/a")
    skip_has_params = _endpoint("https://t.example/b", params={"q": "1"})
    skip_post = _endpoint("https://t.example/c", method="POST")
    host.endpoints = [target, skip_has_params, skip_post]

    calls_per_url: dict[str, int] = {}

    def handler(params):
        return FetchResult(ok=True, status_code=200, text="base")

    client = FakeClient(handler)
    param_discovery.discover(client, host)
    # Solo se tocó el endpoint elegible: 1 baseline + 1 lote = 2 llamadas.
    assert len(client.calls) == 2


def test_discover_returns_empty_when_wordlist_missing(monkeypatch):
    monkeypatch.setattr(param_discovery.config, "WORDLIST_PARAMS", "/no/existe.txt")
    host = HostResult(hostname="t.example")
    host.endpoints = [_endpoint()]
    client = FakeClient(lambda params: FetchResult(ok=True, status_code=200, text="base"))
    assert param_discovery.discover(client, host) == []
    assert client.calls == []
