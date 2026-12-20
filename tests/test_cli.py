from __future__ import annotations

import argparse

import pytest

from nexrecon import cli


def test_argparse_proxy_accepts_http_url():
    assert cli.argparse_proxy("http://127.0.0.1:8080") == "http://127.0.0.1:8080"


def test_argparse_proxy_accepts_socks5_url():
    assert cli.argparse_proxy("socks5://127.0.0.1:9050") == "socks5://127.0.0.1:9050"


def test_argparse_proxy_rejects_missing_scheme():
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_proxy("127.0.0.1:8080")


def test_argparse_proxy_rejects_unsupported_scheme():
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_proxy("ftp://127.0.0.1:8080")


def test_argparse_rate_limit_accepts_positive_number():
    assert cli.argparse_rate_limit("5") == 5.0


def test_argparse_rate_limit_rejects_zero_or_negative():
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_rate_limit("0")
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_rate_limit("-1")


def test_argparse_rate_limit_rejects_garbage():
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_rate_limit("fast")


def test_argparse_scope_parses_valid_file(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("host:*.internal.target.com\npath:/api/admin/*\n")
    rules = cli.argparse_scope(str(scope_file))
    assert rules.excluded_hosts == ("*.internal.target.com",)
    assert rules.excluded_paths == ("/api/admin/*",)


def test_argparse_scope_rejects_missing_file(tmp_path):
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_scope(str(tmp_path / "nope.txt"))


def test_argparse_oob_server_accepts_https_url():
    assert cli.argparse_oob_server("https://requestrepo.com") == "https://requestrepo.com"


def test_argparse_oob_server_strips_trailing_slash():
    assert cli.argparse_oob_server("https://requestrepo.com/") == "https://requestrepo.com"


def test_argparse_oob_server_rejects_missing_scheme():
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_oob_server("requestrepo.com")


def test_read_targets_file_skips_blank_lines_and_comments(tmp_path):
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("# comentario\n\nexample.com\n  \nother.example.com\n# otro\n")
    assert cli.read_targets_file(str(targets_file)) == ["example.com", "other.example.com"]


def test_read_targets_file_missing_file_returns_empty(tmp_path):
    assert cli.read_targets_file(str(tmp_path / "nope.txt")) == []


def test_argparse_scope_rejects_malformed_line(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("garbage line\n")
    with pytest.raises(argparse.ArgumentTypeError):
        cli.argparse_scope(str(scope_file))
