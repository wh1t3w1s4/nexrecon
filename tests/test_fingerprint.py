from __future__ import annotations

from nexrecon.modules import fingerprint


class FakeProc:
    def __init__(self, stdout=""):
        self.stdout = stdout


def test_proxy_flag_passed_to_whatweb_as_host_port(monkeypatch):
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return FakeProc()

    monkeypatch.setattr(fingerprint.subprocess, "run", fake_run)
    fingerprint.run_whatweb("http://t.example", proxy="http://127.0.0.1:8080")
    assert "--proxy" in captured["args"]
    assert captured["args"][captured["args"].index("--proxy") + 1] == "127.0.0.1:8080"
    assert "--proxy-type" in captured["args"]
    assert captured["args"][captured["args"].index("--proxy-type") + 1] == "http"


def test_socks5_proxy_sets_proxy_type(monkeypatch):
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return FakeProc()

    monkeypatch.setattr(fingerprint.subprocess, "run", fake_run)
    fingerprint.run_whatweb("http://t.example", proxy="socks5://127.0.0.1:9050")
    assert captured["args"][captured["args"].index("--proxy-type") + 1] == "socks5"


def test_no_proxy_flag_when_not_configured(monkeypatch):
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return FakeProc()

    monkeypatch.setattr(fingerprint.subprocess, "run", fake_run)
    fingerprint.run_whatweb("http://t.example")
    assert "--proxy" not in captured["args"]
