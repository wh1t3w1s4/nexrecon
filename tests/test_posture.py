from __future__ import annotations

from nexrecon import config
from nexrecon.models import Confidence, Cookie, HostResult, ScanResult, Severity
from nexrecon.modules import posture


def _host(hostname="t.example", headers=None, waf=None) -> HostResult:
    host = HostResult(hostname=hostname)
    host.headers = headers or {}
    host.waf = waf
    return host


# -------------------------------------------------------------- compute_score

def test_base_score_with_nothing_else_is_60():
    host = _host()
    assert posture.compute_score(host) == 60
    assert host.score_breakdown == [("base neutral", 60)]


def test_security_headers_add_bonus_up_to_the_cap():
    host = _host(headers={
        "strict-transport-security": "max-age=1",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
    }, waf="Cloudflare")
    # 8 + 10 + 7 + 12 = 37, por encima de _MAX_BONUS (30) -> se topa.
    score = posture.compute_score(host)
    assert score == 90
    assert ("techo de bonificación", 30 - 37) in host.score_breakdown


def test_frame_ancestors_in_csp_counts_as_anti_clickjacking():
    host = _host(headers={"content-security-policy": "frame-ancestors 'none'"})
    posture.compute_score(host)
    assert any(label == "anti-clickjacking" for label, _ in host.score_breakdown)


def test_fully_protected_cookie_adds_bonus():
    host = _host()
    host.cookies.append(Cookie(name="session", raw="session=1", http_only=True,
                               secure=True, same_site="Lax"))
    assert posture.compute_score(host) == 64


def test_unprotected_cookie_is_penalized():
    host = _host()
    host.cookies.append(Cookie(name="session", raw="session=1"))
    assert posture.compute_score(host) == 48


def test_findings_apply_severity_penalty():
    host = _host()
    host.add_finding("algo crítico", Severity.CRITICAL, module="x")
    assert posture.compute_score(host) == 35  # 60 - 25


def test_info_findings_do_not_affect_score():
    host = _host()
    host.add_finding("solo informativo", Severity.INFO, module="x")
    assert posture.compute_score(host) == 60


def test_tentative_confidence_halves_the_penalty():
    host = _host()
    host.add_finding("heurística sin confirmar", Severity.HIGH, module="x",
                     confidence=Confidence.TENTATIVE)
    # HIGH = -14, TENTATIVE la suaviza a la mitad -> -7
    assert posture.compute_score(host) == 53


def test_certain_and_firm_weigh_the_same():
    host_certain = _host()
    host_certain.add_finding("x", Severity.HIGH, module="x", confidence=Confidence.CERTAIN)
    host_firm = _host()
    host_firm.add_finding("x", Severity.HIGH, module="x", confidence=Confidence.FIRM)
    assert posture.compute_score(host_certain) == posture.compute_score(host_firm)


def test_waf_dampens_medium_low_findings_from_headers_module_only():
    host_with_waf = _host(waf="Cloudflare")
    host_with_waf.add_finding("HSTS ausente", Severity.MEDIUM, module="headers")
    score_with_waf = posture.compute_score(host_with_waf)

    host_without_waf = _host()
    host_without_waf.add_finding("HSTS ausente", Severity.MEDIUM, module="headers")
    score_without_waf = posture.compute_score(host_without_waf)

    # Con WAF, la penalización de MEDIUM/headers se parte a la mitad (-3 en
    # vez de -6) — además de la bonificación de 12 puntos por tener WAF.
    assert score_with_waf > score_without_waf


def test_waf_damping_does_not_apply_to_other_modules():
    host_with_waf = _host(waf="Cloudflare")
    host_with_waf.add_finding("CORS mal configurado", Severity.MEDIUM, module="cors")
    score = posture.compute_score(host_with_waf)
    # bonus WAF (+12, dentro del techo de 30) - penalización MEDIUM entera (-6)
    assert score == 60 + 12 - 6


def test_penalty_floor_caps_at_max_penalty():
    host = _host()
    for _ in range(10):
        host.add_finding("crítico repetido", Severity.CRITICAL, module="x")
    score = posture.compute_score(host)
    assert score == max(0, 60 + config.POSTURE_GAP_ALERT * 0 + posture._MAX_PENALTY)
    assert any(label == "techo de penalización" for label, _ in host.score_breakdown)


def test_score_never_goes_below_the_penalty_floor():
    # El techo de penalización (_MAX_PENALTY=-55) se aplica sobre base 60,
    # así que el mínimo real alcanzable por esta vía es 5, no 0 — el
    # max(0, ...) de compute_score es una red de seguridad que esta
    # combinación de constantes no llega a necesitar.
    host = _host()
    for _ in range(50):
        host.add_finding("crítico repetido", Severity.CRITICAL, module="x")
    score = posture.compute_score(host)
    assert score == 60 + posture._MAX_PENALTY
    assert score >= 0


def test_score_never_exceeds_100():
    host = _host(headers={
        "strict-transport-security": "x", "content-security-policy": "x",
        "x-frame-options": "x",
    }, waf="Cloudflare")
    for _ in range(20):
        host.cookies.append(Cookie(name="s", raw="s=1", http_only=True,
                                   secure=True, same_site="Lax"))
    assert posture.compute_score(host) == 100


# -------------------------------------------------------------- top_findings / high_severity_findings

def _result_with(hosts: dict[str, HostResult]) -> ScanResult:
    result = ScanResult(target="t.example", mode="full")
    result.hosts = hosts
    return result


def test_top_findings_excludes_info_and_sorts_by_severity():
    root = _host("t.example")
    root.add_finding("bajo", Severity.LOW, module="x")
    root.add_finding("solo info", Severity.INFO, module="x")
    sub = _host("sub.t.example")
    sub.add_finding("crítico", Severity.CRITICAL, module="x")
    result = _result_with({"t.example": root, "sub.t.example": sub})

    rows = posture.top_findings(result, limit=5)
    assert [f.title for _, f in rows] == ["crítico", "bajo"]


def test_top_findings_respects_limit():
    root = _host("t.example")
    for i in range(10):
        root.add_finding(f"hallazgo {i}", Severity.LOW, module="x")
    result = _result_with({"t.example": root})
    assert len(posture.top_findings(result, limit=3)) == 3


def test_high_severity_findings_only_high_and_critical():
    root = _host("t.example")
    root.add_finding("medio", Severity.MEDIUM, module="x")
    root.add_finding("alto", Severity.HIGH, module="x")
    root.add_finding("crítico", Severity.CRITICAL, module="x")
    result = _result_with({"t.example": root})

    titles = {f.title for _, f in posture.high_severity_findings(result)}
    assert titles == {"alto", "crítico"}


# -------------------------------------------------------------- cookie_summary

def test_cookie_summary_no_cookies():
    assert posture.cookie_summary(_host()) == "sin cookies"


def test_cookie_summary_counts_protected_cookies():
    host = _host()
    host.cookies.append(Cookie(name="a", raw="a=1", http_only=True, secure=True, same_site="Lax"))
    host.cookies.append(Cookie(name="b", raw="b=1"))
    assert posture.cookie_summary(host) == "1/2 seguras"


# -------------------------------------------------------------- build_comparison_table

def test_build_comparison_table_root_first_then_subs():
    root = _host("t.example")
    posture.compute_score(root)
    sub = _host("sub.t.example")
    posture.compute_score(sub)
    rows = posture.build_comparison_table(root, [sub])
    assert [r["host"] for r in rows] == ["t.example", "sub.t.example"]
    assert rows[0]["hsts"] == "NO"
    assert rows[0]["exploits"] == "0/0"


def test_build_comparison_table_reflects_headers_cookies_waf_vulns():
    root = _host("t.example", headers={
        "strict-transport-security": "x", "content-security-policy": "frame-ancestors 'none'",
    }, waf="ModSecurity")
    root.cookies.append(Cookie(name="s", raw="s=1", http_only=True, secure=True, same_site="Lax"))
    from nexrecon.models import VulnMatch
    root.vulns.append(VulnMatch(technology="X", detected_version="1", fixed_in="2",
                                cve="CVE-1", description="d", reference="r"))
    rows = posture.build_comparison_table(root, [])
    row = rows[0]
    assert row["hsts"] == "SI"
    assert row["xfo"] == "SI"  # vía frame-ancestors en CSP
    assert row["waf"] == "SI"
    assert row["cookies"] == "1/1 seguras"
    assert row["vulns"] == 1


# -------------------------------------------------------------- weakest_links

def test_weakest_links_flags_hosts_below_the_gap_threshold():
    root = _host("t.example")
    root.score = 90
    weak_sub = _host("weak.t.example")
    weak_sub.score = 90 - config.POSTURE_GAP_ALERT
    ok_sub = _host("ok.t.example")
    ok_sub.score = 90 - config.POSTURE_GAP_ALERT + 1

    alerts = posture.weakest_links(root, [weak_sub, ok_sub])
    assert len(alerts) == 1
    assert alerts[0]["hostname"] == "weak.t.example"
    assert alerts[0]["gap"] == config.POSTURE_GAP_ALERT


def test_weakest_links_sorted_by_largest_gap_first():
    root = _host("t.example")
    root.score = 90
    small_gap = _host("small.t.example")
    small_gap.score = 90 - config.POSTURE_GAP_ALERT
    big_gap = _host("big.t.example")
    big_gap.score = 0

    alerts = posture.weakest_links(root, [small_gap, big_gap])
    assert [a["hostname"] for a in alerts] == ["big.t.example", "small.t.example"]


def test_weakest_links_empty_when_no_subdomains():
    root = _host("t.example")
    root.score = 90
    assert posture.weakest_links(root, []) == []
