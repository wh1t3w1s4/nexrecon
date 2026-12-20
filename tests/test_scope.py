from __future__ import annotations

import pytest

from nexrecon.scope import EMPTY_SCOPE, ScopeRules, parse_scope_file


def test_default_logout_paths_always_excluded_even_with_empty_scope():
    assert EMPTY_SCOPE.path_allowed("/logout") is False
    assert EMPTY_SCOPE.path_allowed("/signout") is False
    assert EMPTY_SCOPE.path_allowed("/account") is True


def test_host_allowed_matches_wildcard_patterns():
    rules = ScopeRules(excluded_hosts=("*.internal.target.com",))
    assert rules.host_allowed("admin.internal.target.com") is False
    assert rules.host_allowed("api.target.com") is True


def test_host_allowed_is_case_insensitive():
    rules = ScopeRules(excluded_hosts=("*.Internal.Target.com",))
    assert rules.host_allowed("ADMIN.internal.target.com") is False


def test_path_allowed_matches_custom_patterns_in_addition_to_defaults():
    rules = ScopeRules(excluded_paths=("/api/admin/*",))
    assert rules.path_allowed("/api/admin/users") is False
    assert rules.path_allowed("/logout") is False  # el default sigue aplicando
    assert rules.path_allowed("/api/public") is True


def test_url_allowed_combines_host_and_path():
    rules = ScopeRules(excluded_hosts=("*.internal.target.com",))
    assert rules.url_allowed("https://admin.internal.target.com/x") is False
    assert rules.url_allowed("https://target.com/logout") is False
    assert rules.url_allowed("https://target.com/account") is True


def test_parse_scope_file_reads_host_and_path_rules(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "# comentario\n"
        "host:*.internal.target.com\n"
        "\n"
        "path:/api/admin/*\n"
    )
    rules = parse_scope_file(str(scope_file))
    assert rules.excluded_hosts == ("*.internal.target.com",)
    assert rules.excluded_paths == ("/api/admin/*",)


def test_parse_scope_file_rejects_unknown_prefix(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("nope:something\n")
    with pytest.raises(ValueError):
        parse_scope_file(str(scope_file))


def test_parse_scope_file_rejects_missing_colon(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("just some text\n")
    with pytest.raises(ValueError):
        parse_scope_file(str(scope_file))


def test_parse_scope_file_missing_file_raises_oserror(tmp_path):
    with pytest.raises(OSError):
        parse_scope_file(str(tmp_path / "does-not-exist.txt"))


def test_default_logout_protection_covers_extension_logoff_and_prefixed_variants():
    for path in ("/logout.php", "/logoff", "/log_out", "/signoff", "/api/logout",
                 "/auth/signout", "/user/logout/now", "/account/logoff"):
        assert EMPTY_SCOPE.path_allowed(path) is False, path
    for path in ("/my-account", "/login", "/logs", "/catalog", "/blog/out"):
        assert EMPTY_SCOPE.path_allowed(path) is True, path


def test_filter_wordlist_lines_keeps_comments_and_splits_excluded():
    from nexrecon.scope import filter_wordlist_lines
    kept, dropped = filter_wordlist_lines(
        ["# cabecera", "", "admin", "logout", "/signout", "my-account"], EMPTY_SCOPE,
    )
    assert kept == ["# cabecera", "", "admin", "my-account"]
    assert dropped == ["logout", "/signout"]
