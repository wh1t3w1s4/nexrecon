from __future__ import annotations

import json
import os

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


# ------------------------------- wordlist filtrada (logout / --scope) con ffuf

def _patch_run_capturing_wordlist(monkeypatch, captured):
    """Igual que `_patch_run`, pero lee la wordlist que ffuf habría recibido
    MIENTRAS existe (la copia filtrada es temporal y se borra al terminar)."""
    def fake_run(args, **kwargs):
        captured["args"] = args
        wl_path = args[args.index("-w") + 1]
        with open(wl_path) as fh:
            captured["words"] = [ln.strip() for ln in fh if ln.strip()]
        captured["wordlist_path"] = wl_path
        out_path = args[args.index("-o") + 1]
        with open(out_path, "w") as fh:
            json.dump({"results": []}, fh)

        class Proc:
            returncode = 0
        return Proc()

    monkeypatch.setattr(fuzzing.subprocess, "run", fake_run)


def test_logout_words_removed_from_wordlist_when_authenticated(monkeypatch, tmp_path):
    # Bug real: common.txt trae `logout` antes que `my-account`; con --cookie,
    # ffuf cerraba la sesión del usuario a mitad de fuzzing.
    wordlist = tmp_path / "common.txt"
    wordlist.write_text("admin\nlogin\nlogoff\nlogout\nlogout.php\nmy-account\nsignout\n")
    captured: dict = {}
    _patch_run_capturing_wordlist(monkeypatch, captured)

    run = fuzzing.run_ffuf("http://t.example", wordlist=str(wordlist), cookie_header="session=abc")

    assert captured["words"] == ["admin", "login", "my-account"]
    assert sorted(run.excluded_words) == ["logoff", "logout", "logout.php", "signout"]
    assert captured["wordlist_path"] != str(wordlist)
    assert not os.path.exists(captured["wordlist_path"])   # la copia temporal se limpia
    assert wordlist.read_text().count("logout") == 2        # la original no se toca


def test_wordlist_untouched_without_cookie_or_scope(monkeypatch, tmp_path):
    # Sin sesión no hay nada que proteger: comportamiento idéntico a antes.
    wordlist = tmp_path / "common.txt"
    wordlist.write_text("admin\nlogout\n")
    captured: dict = {}
    _patch_run_capturing_wordlist(monkeypatch, captured)

    run = fuzzing.run_ffuf("http://t.example", wordlist=str(wordlist))

    assert captured["wordlist_path"] == str(wordlist)
    assert captured["words"] == ["admin", "logout"]
    assert not run.excluded_words


def test_scope_path_rules_filter_wordlist_even_without_cookie(monkeypatch, tmp_path):
    from nexrecon.scope import ScopeRules
    wordlist = tmp_path / "common.txt"
    wordlist.write_text("admin\nbackup\nadmin/panel\n")
    captured: dict = {}
    _patch_run_capturing_wordlist(monkeypatch, captured)

    rules = ScopeRules(excluded_paths=("/admin*",))
    run = fuzzing.run_ffuf("http://t.example", wordlist=str(wordlist), scope_rules=rules)

    assert captured["words"] == ["backup"]
    assert sorted(run.excluded_words) == ["admin", "admin/panel"]


def test_fuzz_threads_scope_rules_into_both_passes(monkeypatch):
    calls = []

    def fake_run_ffuf(base_url, **kwargs):
        calls.append(kwargs.get("scope_rules"))
        return fuzzing.FuzzRun(results=[{"status": 429}] * 50)

    monkeypatch.setattr(fuzzing, "run_ffuf", fake_run_ffuf)
    sentinel = object()
    fuzzing.fuzz("http://t.example", cookie_header="s=1", scope_rules=sentinel)
    assert calls == [sentinel, sentinel]
