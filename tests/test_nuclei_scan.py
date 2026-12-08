from __future__ import annotations

from nexrecon.modules import nuclei_scan


class FakeProc:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.returncode = returncode


def test_proxy_flag_passed_to_nuclei(monkeypatch):
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return FakeProc()

    monkeypatch.setattr(nuclei_scan.subprocess, "run", fake_run)
    nuclei_scan.run_nuclei("http://t.example", proxy="http://127.0.0.1:8080")
    assert "-proxy" in captured["args"]
    assert captured["args"][captured["args"].index("-proxy") + 1] == "http://127.0.0.1:8080"


def test_no_proxy_flag_when_not_configured(monkeypatch):
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return FakeProc()

    monkeypatch.setattr(nuclei_scan.subprocess, "run", fake_run)
    nuclei_scan.run_nuclei("http://t.example")
    assert "-proxy" not in captured["args"]


def test_rate_limit_flag_passed_to_nuclei(monkeypatch):
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return FakeProc()

    monkeypatch.setattr(nuclei_scan.subprocess, "run", fake_run)
    nuclei_scan.run_nuclei("http://t.example", rate_limit=50)
    assert "-rate-limit" in captured["args"]
    assert captured["args"][captured["args"].index("-rate-limit") + 1] == "50"
