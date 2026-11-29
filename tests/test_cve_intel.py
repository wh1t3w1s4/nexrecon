from __future__ import annotations

import json

from nexrecon.http_client import FetchResult
from nexrecon.models import CveIntel, HostResult, IpIntel, ScanResult, Severity, VulnMatch
from nexrecon.modules import cve_intel


def _result_with(host_vulns=None, finding_texts=None, shodan_cves=None):
    result = ScanResult(target="t.example", mode="full")
    host = HostResult(hostname="t.example")
    for vuln_cve in host_vulns or []:
        host.vulns.append(VulnMatch(technology="X", detected_version="1", fixed_in="2",
                                    cve=vuln_cve, description="d", reference="r"))
    for title, detail in finding_texts or []:
        host.add_finding(title, Severity.HIGH, detail=detail, module="x")
    result.hosts[host.hostname] = host
    if shodan_cves:
        result.ip_intel.append(IpIntel(ip="1.2.3.4", shodan_cves=shodan_cves))
    return result


# --------------------------------------------------------------- collect_cves

def test_collect_cves_dedups_across_vulns_findings_and_shodan():
    result = _result_with(
        host_vulns=["CVE-2020-11022,CVE-2020-11023"],
        finding_texts=[("Exploit público: X", "vía cve-2020-11022 y CVE-2021-44228")],
        shodan_cves=["CVE-2020-11022", "not-a-cve"],
    )
    cves = cve_intel.collect_cves(result)
    assert cves == {"CVE-2020-11022", "CVE-2020-11023", "CVE-2021-44228"}


def test_collect_cves_empty_scan():
    result = ScanResult(target="t.example", mode="full")
    assert cve_intel.collect_cves(result) == set()


# ----------------------------------------------------------------- fetch_epss

class FakeClient:
    def __init__(self, epss_response=None, kev_response=None, epss_ok=True, kev_ok=True):
        self._epss_response = epss_response
        self._kev_response = kev_response
        self._epss_ok = epss_ok
        self._kev_ok = kev_ok
        self.epss_calls: list[dict] = []
        self.kev_calls: list[str] = []

    def request(self, method, url, params=None, timeout=None, **_):
        self.epss_calls.append({"method": method, "url": url, "params": params})
        if not self._epss_ok:
            return FetchResult(ok=False, error="boom")
        return FetchResult(ok=True, status_code=200, headers={}, text=self._epss_response or "{}")

    def get(self, url, timeout=None, **_):
        self.kev_calls.append(url)
        if not self._kev_ok:
            return FetchResult(ok=False, error="boom")
        return FetchResult(ok=True, status_code=200, headers={}, text=self._kev_response or "{}")


def test_fetch_epss_parses_scores():
    body = json.dumps({"data": [
        {"cve": "CVE-2020-11022", "epss": "0.04392810", "percentile": "0.88845"},
    ]})
    client = FakeClient(epss_response=body)
    data = cve_intel.fetch_epss(client, ["CVE-2020-11022"])
    assert data["CVE-2020-11022"] == (0.0439281, 0.88845)


def test_fetch_epss_chunks_requests(monkeypatch):
    monkeypatch.setattr(cve_intel.config, "EPSS_CHUNK", 2)
    client = FakeClient(epss_response='{"data": []}')
    cve_intel.fetch_epss(client, ["CVE-1", "CVE-2", "CVE-3"])
    assert len(client.epss_calls) == 2  # [CVE-1,CVE-2], [CVE-3]
    assert client.epss_calls[0]["params"]["cve"] == "CVE-1,CVE-2"
    assert client.epss_calls[1]["params"]["cve"] == "CVE-3"


def test_fetch_epss_network_failure_returns_empty():
    client = FakeClient(epss_ok=False)
    assert cve_intel.fetch_epss(client, ["CVE-2020-11022"]) == {}


def test_fetch_epss_bad_json_returns_empty():
    client = FakeClient(epss_response="no es json")
    assert cve_intel.fetch_epss(client, ["CVE-2020-11022"]) == {}


# ------------------------------------------------------------------ fetch_kev

def test_fetch_kev_builds_cve_map():
    body = json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2020-11022", "dateAdded": "2022-01-01", "knownRansomwareCampaignUse": "Unknown"},
    ]})
    client = FakeClient(kev_response=body)
    data = cve_intel.fetch_kev(client)
    assert set(data) == {"CVE-2021-44228", "CVE-2020-11022"}
    assert data["CVE-2021-44228"]["dateAdded"] == "2021-12-10"


def test_fetch_kev_network_failure_returns_empty():
    client = FakeClient(kev_ok=False)
    assert cve_intel.fetch_kev(client) == {}


# ---------------------------------------------------------------------- enrich

def test_enrich_tolerates_network_failure_no_raise():
    result = _result_with(host_vulns=["CVE-2020-11022"])
    client = FakeClient(epss_ok=False, kev_ok=False)
    cve_intel.enrich(client, result)  # no debe lanzar
    assert result.cve_intel["CVE-2020-11022"].epss is None
    assert result.cve_intel["CVE-2020-11022"].kev is False


def test_enrich_skips_network_calls_when_no_cves():
    result = ScanResult(target="t.example", mode="full")
    client = FakeClient()
    cve_intel.enrich(client, result)
    assert result.cve_intel == {}
    assert client.epss_calls == [] and client.kev_calls == []


def test_enrich_populates_kev_and_epss():
    result = _result_with(host_vulns=["CVE-2021-44228"])
    epss_body = json.dumps({"data": [{"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99"}]})
    kev_body = json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"},
    ]})
    client = FakeClient(epss_response=epss_body, kev_response=kev_body)
    cve_intel.enrich(client, result)
    intel = result.cve_intel["CVE-2021-44228"]
    assert intel.kev is True and intel.kev_ransomware is True
    assert intel.epss == 0.97


# ----------------------------------------------------------------- priority

def test_priority_order_puts_kev_above_higher_epss_non_kev():
    result = ScanResult(target="t.example", mode="full")
    result.cve_intel = {
        "CVE-LOW-KEV": CveIntel(cve="CVE-LOW-KEV", epss=0.1, kev=True),
        "CVE-HIGH-NOKEV": CveIntel(cve="CVE-HIGH-NOKEV", epss=0.9, kev=False),
    }
    order = [cve for cve, _ in cve_intel.priority_order(result)]
    assert order == ["CVE-LOW-KEV", "CVE-HIGH-NOKEV"]


def test_priority_order_epss_desc_within_same_kev_tier():
    result = ScanResult(target="t.example", mode="full")
    result.cve_intel = {
        "A": CveIntel(cve="A", epss=0.2),
        "B": CveIntel(cve="B", epss=0.8),
    }
    order = [cve for cve, _ in cve_intel.priority_order(result)]
    assert order == ["B", "A"]


def test_priority_label_kev_ransomware():
    label = cve_intel.priority_label(CveIntel(cve="X", kev=True, kev_ransomware=True))
    assert "KEV" in label and "ransomware" in label


def test_priority_label_epss_high():
    label = cve_intel.priority_label(CveIntel(cve="X", epss=0.7, percentile=0.95))
    assert "EPSS alto" in label


def test_priority_label_no_data():
    assert cve_intel.priority_label(CveIntel(cve="X")) == ""


def test_related_severity_found_and_not_found():
    result = _result_with(finding_texts=[("algo", "relacionado con CVE-2020-11022")])
    assert cve_intel.related_severity(result, "CVE-2020-11022") == "HIGH"
    assert cve_intel.related_severity(result, "CVE-9999-99999") == "?"
