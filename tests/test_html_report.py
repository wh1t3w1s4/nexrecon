from __future__ import annotations

from nexrecon.models import Confidence, CveIntel, HostResult, ScanResult, Severity
from nexrecon.report.html_report import to_html, write_html


def _basic_result():
    result = ScanResult(target="t.example", mode="full")
    host = HostResult(hostname="t.example")
    host.score = 42
    host.add_finding("Algo sospechoso", Severity.HIGH, detail="detalle normal",
                     module="x", confidence=Confidence.FIRM)
    result.hosts[host.hostname] = host
    return result, host


def test_to_html_contains_host_badge_and_score():
    result, host = _basic_result()
    html = to_html(result)
    assert "<!doctype html>" in html.lower()
    assert "t.example" in html
    assert "42/100" in html
    assert "Algo sospechoso" in html
    assert 'class="badge sev-high"' in html


def test_to_html_escapes_xss_in_finding_title_and_detail():
    result, host = _basic_result()
    host.add_finding(
        "XSS <script>alert(1)</script>", Severity.HIGH,
        detail="<img src=x onerror=alert(2)>", module="active_probes",
    )
    html = to_html(result)
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(2)>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(2)&gt;" in html


def test_to_html_escapes_xss_in_technology_and_waf_and_reference():
    result, host = _basic_result()
    host.technologies["<b>evil</b>"] = "1.0"
    host.waf = "<script>x</script>"
    host.add_finding("t", Severity.LOW, reference='"><script>y</script>', module="m")
    html = to_html(result)
    assert "<b>evil</b>" not in html
    assert "<script>x</script>" not in html
    assert "<script>y</script>" not in html


def test_write_html_redacts_secret_value(tmp_path):
    result, host = _basic_result()
    out = tmp_path / "reporte_final.html"
    write_html(result, out, secrets=["supersecretvalue"])
    content = out.read_text(encoding="utf-8")
    assert "supersecretvalue" not in content


def test_write_html_without_secrets_still_works(tmp_path):
    result, _ = _basic_result()
    out = tmp_path / "reporte_final.html"
    write_html(result, out)
    assert out.exists() and out.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_kev_cve_renders_in_fix_first_table():
    result, host = _basic_result()
    result.cve_intel = {"CVE-2021-44228": CveIntel(cve="CVE-2021-44228", epss=0.9, kev=True)}
    host.add_finding("vuln CVE-2021-44228", Severity.CRITICAL, module="osv")
    html = to_html(result)
    assert "Arreglar primero" in html
    assert "🔥" in html
    assert "CVE-2021-44228" in html


def test_no_findings_renders_without_crashing():
    result = ScanResult(target="t.example", mode="full")
    html = to_html(result)
    assert "Sin hallazgos registrados." in html


def test_authenticated_and_active_probes_badges():
    result, _ = _basic_result()
    result.authenticated = True
    result.active_probes_used = True
    html = to_html(result)
    assert "autenticado" in html
    assert "--active-probes" in html


def test_confidence_badges_present_for_all_levels():
    result, host = _basic_result()
    host.add_finding("certain one", Severity.HIGH, module="m", confidence=Confidence.CERTAIN)
    host.add_finding("tentative one", Severity.LOW, module="m", confidence=Confidence.TENTATIVE)
    html = to_html(result)
    assert 'class="badge conf-certain"' in html
    assert 'class="badge conf-tentative"' in html
