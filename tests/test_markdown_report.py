"""Cobertura mínima del bloque de WordPress en el reporte Markdown: las
combinaciones error/timeout+raw/timeout-sin-raw que motivaron el fix de
`waf_wordpress.run_wpscan` (ver tests/test_waf_wordpress.py)."""
from __future__ import annotations

from nexrecon.models import CveIntel, HostResult, ScanResult, VulnMatch
from nexrecon.report.markdown_report import _cve_priority_section, _host_section


def _host(wordpress):
    host = HostResult(hostname="t.example")
    host.wordpress = wordpress
    return host


def test_error_wins_even_with_nonempty_raw():
    md = _host_section(_host({
        "error": "Scan Aborted: redirige a http://otro.example",
        "raw": "Scan Aborted: redirige a http://otro.example",
        "timed_out": False,
    }), {})
    assert "wpscan no completó" in md
    assert "Scan Aborted" in md
    assert "```" not in md  # no se muestra como si fuera salida real


def test_timeout_with_partial_raw_shows_content_with_caveat():
    md = _host_section(_host({
        "error": "", "timed_out": True,
        "raw": "[+] WordPress version 6.0 identified",
    }), {})
    assert "salida parcial" in md
    assert "WordPress version 6.0 identified" in md
    assert "```" in md


def test_timeout_without_raw_shows_no_results_message():
    md = _host_section(_host({"error": "", "timed_out": True, "raw": ""}), {})
    assert "se agotó por tiempo" in md
    assert "```" not in md


def test_clean_run_no_findings():
    md = _host_section(_host({"error": "", "timed_out": False, "raw": ""}), {})
    assert "sin hallazgos relevantes" in md


def test_clean_run_with_content():
    md = _host_section(_host({"error": "", "timed_out": False, "raw": "[+] Finished"}), {})
    assert "```" in md and "Finished" in md
    assert "salida parcial" not in md


# ------------------------------------------------------- priorización CVE

def test_vuln_line_shows_priority_label_when_kev():
    host = HostResult(hostname="t.example")
    host.vulns.append(VulnMatch(technology="jQuery", detected_version="1.0", fixed_in="3.5.0",
                                cve="CVE-2021-44228", description="d", reference="r"))
    cve_intel = {"CVE-2021-44228": CveIntel(cve="CVE-2021-44228", kev=True)}
    md = _host_section(host, cve_intel)
    assert "🔥 EXPLOTADO ACTIVAMENTE (KEV)" in md


def test_vuln_line_no_priority_tag_without_intel():
    host = HostResult(hostname="t.example")
    host.vulns.append(VulnMatch(technology="jQuery", detected_version="1.0", fixed_in="3.5.0",
                                cve="CVE-2021-44228", description="d", reference="r"))
    md = _host_section(host, {})
    assert "KEV" not in md


def test_cve_priority_section_empty_when_no_intel():
    result = ScanResult(target="t.example", mode="full")
    assert _cve_priority_section(result) == []


def test_cve_priority_section_renders_table():
    result = ScanResult(target="t.example", mode="full")
    result.cve_intel = {"CVE-2021-44228": CveIntel(cve="CVE-2021-44228", epss=0.9, kev=True,
                                                     kev_ransomware=True)}
    lines = _cve_priority_section(result)
    text = "\n".join(lines)
    assert "Priorización de CVEs" in text
    assert "CVE-2021-44228" in text
    assert "ransomware" in text
