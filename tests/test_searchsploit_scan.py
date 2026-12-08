import stat

import pytest

from nexrecon.modules import searchsploit_scan as ss


@pytest.fixture(autouse=True)
def _reset_cache(monkeypatch):
    # El resolver cachea el resultado en variables de módulo; sin resetear
    # esto, el primer test que corra decide el resultado de todos los demás.
    monkeypatch.setattr(ss, "_resolved", False)
    monkeypatch.setattr(ss, "_resolved_path", None)
    yield


def test_env_var_override_wins(monkeypatch, tmp_path):
    fake = tmp_path / "searchsploit"
    fake.write_text("#!/bin/sh\necho hi\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("NEXRECON_SEARCHSPLOIT_PATH", str(fake))
    assert ss._resolve_path() == str(fake)
    assert ss.searchsploit_available() is True


def test_falls_back_to_common_install_path_when_which_fails(monkeypatch, tmp_path):
    # Reproduce el caso real: instalación oficial de exploitdb que deja
    # `searchsploit` como alias de shell, invisible para shutil.which.
    fake = tmp_path / "searchsploit"
    fake.write_text("#!/bin/sh\necho hi\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.delenv("NEXRECON_SEARCHSPLOIT_PATH", raising=False)
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    monkeypatch.setattr(ss, "_COMMON_PATHS", (str(fake),))
    assert ss._resolve_path() == str(fake)


def test_not_available_when_nothing_resolves(monkeypatch):
    monkeypatch.delenv("NEXRECON_SEARCHSPLOIT_PATH", raising=False)
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    monkeypatch.setattr(ss, "_COMMON_PATHS", ())
    assert ss.searchsploit_available() is False


def test_gather_exploits_mentions_env_var_when_not_found(monkeypatch):
    from nexrecon.models import HostResult
    monkeypatch.delenv("NEXRECON_SEARCHSPLOIT_PATH", raising=False)
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    monkeypatch.setattr(ss, "_COMMON_PATHS", ())
    host = HostResult(hostname="t.example")
    findings = ss.gather_exploits_for_host(host)
    assert len(findings) == 1
    assert "NEXRECON_SEARCHSPLOIT_PATH" in findings[0].detail


def test_resolves_alias_from_zshrc(monkeypatch, tmp_path):
    fake = tmp_path / "searchsploit"
    fake.write_text("#!/bin/sh\necho hi\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    zshrc = tmp_path / ".zshrc"
    zshrc.write_text(f'alias ls="ls --color"\nalias searchsploit="{fake}"\n')
    monkeypatch.delenv("NEXRECON_SEARCHSPLOIT_PATH", raising=False)
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    monkeypatch.setattr(ss, "_COMMON_PATHS", ())
    monkeypatch.setattr(ss, "_SHELL_RC_FILES", (str(zshrc),))
    assert ss._resolve_path() == str(fake)


def test_resolves_alias_from_bashrc_with_extra_args(monkeypatch, tmp_path):
    fake = tmp_path / "searchsploit"
    fake.write_text("#!/bin/sh\necho hi\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    bashrc = tmp_path / ".bashrc"
    bashrc.write_text(f"alias searchsploit='{fake} --color'\n")
    monkeypatch.delenv("NEXRECON_SEARCHSPLOIT_PATH", raising=False)
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    monkeypatch.setattr(ss, "_COMMON_PATHS", ())
    monkeypatch.setattr(ss, "_SHELL_RC_FILES", (str(bashrc),))
    assert ss._resolve_path() == str(fake)


def test_ignores_alias_pointing_to_nothing_real(monkeypatch, tmp_path):
    rc = tmp_path / ".zshrc"
    rc.write_text("alias searchsploit='/does/not/exist'\n")
    monkeypatch.delenv("NEXRECON_SEARCHSPLOIT_PATH", raising=False)
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    monkeypatch.setattr(ss, "_COMMON_PATHS", ())
    monkeypatch.setattr(ss, "_SHELL_RC_FILES", (str(rc),))
    assert ss._resolve_path() is None


def test_missing_rc_files_dont_crash(monkeypatch):
    monkeypatch.delenv("NEXRECON_SEARCHSPLOIT_PATH", raising=False)
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    monkeypatch.setattr(ss, "_COMMON_PATHS", ())
    monkeypatch.setattr(ss, "_SHELL_RC_FILES", ("~/.this_file_does_not_exist_nexrecon_test",))
    assert ss._resolve_path() is None


def test_confirmed_finding_is_firm_and_unconfirmed_is_tentative(monkeypatch):
    from nexrecon.models import Confidence, HostResult, VulnMatch
    from nexrecon.modules import searchsploit_scan as ss

    monkeypatch.setattr(ss, "searchsploit_available", lambda: True)

    def fake_search_by_cve(cve, timeout=30):
        return [{"EDB-ID": "111", "Title": "Confirmado por CVE", "Type": "webapps"}]

    def fake_search_by_term(term, timeout=30):
        return [{"EDB-ID": "222", "Title": "jQuery 1.0 - Sin confirmar por texto", "Type": "webapps"}]

    monkeypatch.setattr(ss, "search_by_cve", fake_search_by_cve)
    monkeypatch.setattr(ss, "search_by_term", fake_search_by_term)

    host = HostResult(hostname="t.example")
    host.vulns = [VulnMatch(technology="jQuery", detected_version="1.0", fixed_in="3.5.0",
                            cve="CVE-2020-11022", description="d", reference="r")]
    host.technologies = {"jQuery": "1.0"}

    findings = ss.gather_exploits_for_host(host)
    confirmed = next(f for f in findings if f.title.startswith(ss.TAG_CONFIRMED))
    unconfirmed = next(f for f in findings if f.title.startswith(ss.TAG_UNCONFIRMED))

    assert confirmed.confidence == Confidence.FIRM
    assert unconfirmed.confidence == Confidence.TENTATIVE
    assert confirmed.confidence != unconfirmed.confidence


# ---------------------------------------- filtro de ruido (nivel 2)

def test_matches_tech_and_version_requires_whole_word_tech_name():
    assert ss._matches_tech_and_version("Apache 2.4.49 - Path Traversal", "Apache", "2.4.49")
    assert not ss._matches_tech_and_version("Apache Tomcat 7.x - RCE", "Apache", "2.4.25")


def test_matches_tech_and_version_requires_major_minor_substring():
    # Mismo producto en el nombre, pero una rama de versión totalmente
    # distinta a la detectada: no debería contar como coincidencia.
    assert not ss._matches_tech_and_version("Apache mod_ssl 2.8.7 - Buffer Overflow", "Apache", "2.4.25")


def test_matches_tech_and_version_accepts_range_style_titles():
    assert ss._matches_tech_and_version("Apache < 2.4.51 - Path Traversal & RCE", "Apache", "2.4.25")


def test_unrelated_apache_products_filtered_out_of_unconfirmed_findings(monkeypatch):
    from nexrecon.models import HostResult

    monkeypatch.setattr(ss, "searchsploit_available", lambda: True)
    monkeypatch.setattr(ss, "search_by_cve", lambda cve, timeout=30: [])

    def fake_search_by_term(term, timeout=30):
        return [
            {"EDB-ID": "100", "Title": "Apache 2.4.49 - Path Traversal", "Type": "webapps"},
            {"EDB-ID": "200", "Title": "Apache Tomcat 7.x - Remote Code Execution", "Type": "remote"},
            {"EDB-ID": "300", "Title": "Apache mod_ssl 2.8.7 - Buffer Overflow", "Type": "remote"},
        ]
    monkeypatch.setattr(ss, "search_by_term", fake_search_by_term)

    host = HostResult(hostname="t.example")
    host.technologies = {"Apache": "2.4.25"}
    findings = ss.gather_exploits_for_host(host)

    titles = [f.title for f in findings]
    assert any("2.4.49" in t for t in titles)
    assert not any("Tomcat" in t for t in titles)
    assert not any("mod_ssl" in t for t in titles)
