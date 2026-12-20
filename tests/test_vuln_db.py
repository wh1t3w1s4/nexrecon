from __future__ import annotations

from nexrecon.config import VulnEntry
from nexrecon.models import HostResult
from nexrecon.modules import vuln_db


def _host(tech: str, version: str) -> HostResult:
    host = HostResult(hostname="t.example")
    host.technologies = {tech: version}
    return host


# ------------------------------------------------- vulnerable_from (rango)

def test_vulnerable_from_excludes_versions_below_the_real_range(monkeypatch):
    # Regresión real: Apache 2.4.25 (muy anterior a 2.4.49) salía marcado
    # como vulnerable a CVE-2021-41773/42013, que SOLO afecta 2.4.49-2.4.50.
    entry = VulnEntry("Apache", "2.4.51", "", "CVE-2021-41773,CVE-2021-42013",
                      "Path traversal / RCE en mod_cgi", "https://nvd.nist.gov/x",
                      vulnerable_from="2.4.49")
    monkeypatch.setattr(vuln_db, "VULN_DB", [entry])
    host = _host("Apache", "2.4.25")
    matches = vuln_db.check_technologies(host)
    assert matches == []
    assert not any("vulnerable" in f.title for f in host.findings)


def test_vulnerable_from_includes_versions_inside_the_real_range(monkeypatch):
    entry = VulnEntry("Apache", "2.4.51", "", "CVE-2021-41773,CVE-2021-42013",
                      "Path traversal / RCE en mod_cgi", "https://nvd.nist.gov/x",
                      vulnerable_from="2.4.49")
    monkeypatch.setattr(vuln_db, "VULN_DB", [entry])

    for version in ("2.4.49", "2.4.50"):
        host = _host("Apache", version)
        matches = vuln_db.check_technologies(host)
        assert len(matches) == 1
        assert matches[0].cve == "CVE-2021-41773,CVE-2021-42013"


def test_vulnerable_from_still_excludes_versions_at_or_above_fixed_in(monkeypatch):
    entry = VulnEntry("Apache", "2.4.51", "", "CVE-2021-41773,CVE-2021-42013",
                      "Path traversal / RCE en mod_cgi", "https://nvd.nist.gov/x",
                      vulnerable_from="2.4.49")
    monkeypatch.setattr(vuln_db, "VULN_DB", [entry])
    host = _host("Apache", "2.4.51")
    assert vuln_db.check_technologies(host) == []


def test_no_vulnerable_from_keeps_old_behavior_matching_anything_below_fixed(monkeypatch):
    entry = VulnEntry("Lodash", "4.17.21", "", "CVE-2020-8203", "Prototype Pollution",
                      "https://nvd.nist.gov/x")
    monkeypatch.setattr(vuln_db, "VULN_DB", [entry])
    host = _host("Lodash", "1.0.0")  # muy antigua, sin límite inferior configurado
    matches = vuln_db.check_technologies(host)
    assert len(matches) == 1


def test_finding_title_shows_the_real_range_when_vulnerable_from_is_set(monkeypatch):
    entry = VulnEntry("Apache", "2.4.51", "", "CVE-2021-41773,CVE-2021-42013",
                      "Path traversal / RCE en mod_cgi", "https://nvd.nist.gov/x",
                      vulnerable_from="2.4.49")
    monkeypatch.setattr(vuln_db, "VULN_DB", [entry])
    host = _host("Apache", "2.4.49")
    vuln_db.check_technologies(host)
    assert "2.4.49 <= v < 2.4.51" in host.findings[0].title


# ------------------------------------------------- entradas reales de config

def test_real_apache_entry_does_not_flag_old_version():
    host = _host("Apache", "2.4.25")
    assert vuln_db.check_technologies(host) == []


def test_real_apache_entry_flags_versions_in_the_vulnerable_window():
    host = _host("Apache", "2.4.49")
    matches = vuln_db.check_technologies(host)
    assert len(matches) == 1 and "CVE-2021-41773" in matches[0].cve


def test_real_openssl_entry_does_not_flag_pre_heartbeat_versions():
    # OpenSSL 0.9.8 es anterior a la extensión heartbeat (añadida en 1.0.1):
    # nunca pudo tener el bug de Heartbleed.
    host = _host("OpenSSL", "0.9.8")
    assert vuln_db.check_technologies(host) == []


def test_real_openssl_entry_flags_heartbleed_window():
    host = _host("OpenSSL", "1.0.1f")
    matches = vuln_db.check_technologies(host)
    assert len(matches) == 1 and "CVE-2014-0160" in matches[0].cve


def test_real_php_entries_do_not_flag_php_56():
    # CVE-2019-11043 solo afecta a las ramas 7.1/7.2/7.3 — PHP 5.6 nunca
    # tuvo este bug, aunque sea numéricamente "menor" que cualquier 7.x.
    host = _host("PHP", "5.6.40")
    assert vuln_db.check_technologies(host) == []


def test_real_php_entries_flag_each_affected_branch():
    for version in ("7.1.10", "7.2.5", "7.3.5"):
        host = _host("PHP", version)
        matches = vuln_db.check_technologies(host)
        assert len(matches) == 1 and matches[0].cve == "CVE-2019-11043"


def test_real_php_entries_do_not_flag_patched_branches():
    for version in ("7.1.33", "7.2.24", "7.3.11"):
        host = _host("PHP", version)
        assert vuln_db.check_technologies(host) == []


def test_real_confluence_entries_flag_each_affected_branch():
    # CVE-2022-26134: por debajo de cada fixed_in de rama (7.4.17, 7.13.7..7.18.1).
    for version in ("7.3.0", "7.4.16", "7.13.6", "7.14.2", "7.15.1",
                    "7.16.3", "7.17.3", "7.18.0"):
        host = _host("Confluence", version)
        matches = vuln_db.check_technologies(host)
        assert len(matches) == 1 and matches[0].cve == "CVE-2022-26134", version


def test_real_confluence_entries_do_not_flag_fixed_versions():
    for version in ("7.4.17", "7.13.7", "7.14.3", "7.15.2",
                    "7.16.4", "7.17.4", "7.18.1", "7.19.0"):
        host = _host("Confluence", version)
        assert vuln_db.check_technologies(host) == [], version


def test_real_confluence_entry_has_a_documented_coverage_gap():
    # Hueco conocido y documentado: las ramas 7.5.x-7.12.x no tienen un
    # fixed_in propio en el aviso de Atlassian (quedaron fuera de soporte
    # antes de 2022) — se deja sin cobertura en vez de forzar un match.
    for version in ("7.5.0", "7.8.3", "7.12.5"):
        host = _host("Confluence", version)
        assert vuln_db.check_technologies(host) == [], version


def test_real_jenkins_entries_flag_old_weekly_and_lts_branches():
    # CVE-2024-23897: ramas claramente anteriores al parche, sean weekly
    # (dos componentes) o LTS (tres componentes).
    for version in ("2.222.1", "2.414.3", "2.420", "2.426.1", "2.426.2"):
        host = _host("Jenkins", version)
        matches = vuln_db.check_technologies(host)
        assert len(matches) == 1 and matches[0].cve == "CVE-2024-23897", version


def test_real_jenkins_entries_do_not_flag_patched_lts_branches():
    # Bug real que esto evita: una LTS parcheada (2.426.3) es numéricamente
    # MENOR que el fix de la rama weekly (2.442) — una única entrada
    # "< 2.442" la habría marcado vulnerable por error.
    for version in ("2.426.3", "2.426.5", "2.440.1", "2.452.1"):
        host = _host("Jenkins", version)
        assert vuln_db.check_technologies(host) == [], version


def test_real_jenkins_entry_has_a_documented_coverage_gap():
    # Hueco conocido: la rama weekly 2.427-2.441 (sin ser también una rama
    # LTS) no tiene cobertura explícita, para no colisionar con 2.440.x LTS.
    host = _host("Jenkins", "2.435")
    assert vuln_db.check_technologies(host) == []


# -------------------------------------------- letras de punto-release

def test_parse_version_handles_openssl_style_letter_suffix():
    a = vuln_db._parse_version("1.0.1f")
    g = vuln_db._parse_version("1.0.1g")
    base = vuln_db._parse_version("1.0.1")
    assert base < a < g


def test_parse_version_returns_none_for_garbage():
    assert vuln_db._parse_version("not-a-version") is None


def test_clean_version_keeps_trailing_letter_when_directly_adjacent():
    assert vuln_db._clean_version("1.0.1g (stable)") == "1.0.1g"
    assert vuln_db._clean_version("2.4.49") == "2.4.49"


# -------------------------------------------------------------- only_techs

def test_only_techs_restricts_the_check_to_the_given_names():
    host = HostResult(hostname="t.example")
    host.technologies = {"Apache": "2.4.49", "jQuery": "3.4.0"}
    # Ambas tienen una entrada real vulnerable en VULN_DB, pero solo se pide jQuery.
    matches = vuln_db.check_technologies(host, only_techs={"jQuery"})
    assert len(matches) == 1 and matches[0].technology == "jQuery"


def test_only_techs_none_checks_everything_as_before():
    host = HostResult(hostname="t.example")
    host.technologies = {"jQuery": "3.4.0"}
    assert len(vuln_db.check_technologies(host)) == 1
    assert len(vuln_db.check_technologies(host, only_techs=None)) == 1
