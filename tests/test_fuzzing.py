from __future__ import annotations

import json

from nexrecon.modules import fuzzing


def _patch_run(monkeypatch, tmp_path, captured):
    def fake_run(args, **kwargs):
        captured["args"] = args
        out_path = args[args.index("-o") + 1]
        with open(out_path, "w") as fh:
            json.dump({"results": []}, fh)

        class Proc:
            returncode = 0
        return Proc()

    monkeypatch.setattr(fuzzing.subprocess, "run", fake_run)


def test_proxy_flag_passed_to_ffuf(monkeypatch, tmp_path):
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    captured: dict = {}
    _patch_run(monkeypatch, tmp_path, captured)

    fuzzing.run_ffuf("http://t.example", wordlist=str(wordlist), proxy="http://127.0.0.1:8080")
    assert "-x" in captured["args"]
    assert captured["args"][captured["args"].index("-x") + 1] == "http://127.0.0.1:8080"


def test_no_proxy_flag_when_not_configured(monkeypatch, tmp_path):
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    captured: dict = {}
    _patch_run(monkeypatch, tmp_path, captured)

    fuzzing.run_ffuf("http://t.example", wordlist=str(wordlist))
    assert "-x" not in captured["args"]


def test_rate_limit_flag_passed_to_ffuf(monkeypatch, tmp_path):
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    captured: dict = {}
    _patch_run(monkeypatch, tmp_path, captured)

    fuzzing.run_ffuf("http://t.example", wordlist=str(wordlist), rate_limit=50)
    assert "-rate" in captured["args"]
    assert captured["args"][captured["args"].index("-rate") + 1] == "50"


def test_no_rate_limit_flag_when_not_configured(monkeypatch, tmp_path):
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    captured: dict = {}
    _patch_run(monkeypatch, tmp_path, captured)

    fuzzing.run_ffuf("http://t.example", wordlist=str(wordlist))
    assert "-rate" not in captured["args"]
