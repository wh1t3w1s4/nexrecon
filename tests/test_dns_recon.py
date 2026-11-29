from __future__ import annotations

from nexrecon.models import DnsRecordSet, Severity
from nexrecon.modules import dns_recon


class FakeAnswer:
    def __init__(self, text):
        self.strings = [text.encode()]

    def __str__(self):
        return self._ptr_value

    @classmethod
    def ptr(cls, value):
        obj = cls("")
        obj._ptr_value = value
        return obj


def test_reverse_dns_returns_hostname(monkeypatch):
    monkeypatch.setattr(dns_recon.dns.resolver, "resolve", lambda *a, **k: [FakeAnswer.ptr("host.example.com.")])
    assert dns_recon.reverse_dns("1.2.3.4") == "host.example.com"


def test_reverse_dns_none_on_failure(monkeypatch):
    def boom(*a, **k):
        raise Exception("NXDOMAIN")
    monkeypatch.setattr(dns_recon.dns.resolver, "resolve", boom)
    assert dns_recon.reverse_dns("1.2.3.4") is None


def test_check_spf_missing():
    finding = dns_recon.check_spf({"TXT": DnsRecordSet(record_type="TXT", values=[])})
    assert finding is not None and finding.severity == Severity.LOW
    assert "Sin registro SPF" in finding.title


def test_check_spf_permissive_plus_all():
    records = {"TXT": DnsRecordSet(record_type="TXT", values=["v=spf1 include:_spf.google.com +all"])}
    finding = dns_recon.check_spf(records)
    assert finding is not None and finding.severity == Severity.MEDIUM
    assert "+all" in finding.title


def test_check_spf_softfail_is_fine():
    records = {"TXT": DnsRecordSet(record_type="TXT", values=["v=spf1 include:_spf.google.com ~all"])}
    assert dns_recon.check_spf(records) is None


def test_check_spf_strict_fail_is_fine():
    records = {"TXT": DnsRecordSet(record_type="TXT", values=["v=spf1 include:_spf.google.com -all"])}
    assert dns_recon.check_spf(records) is None


def test_query_dmarc_finds_record(monkeypatch):
    monkeypatch.setattr(
        dns_recon.dns.resolver, "resolve",
        lambda *a, **k: [FakeAnswer("v=DMARC1; p=reject; rua=mailto:x@example.com")],
    )
    assert dns_recon.query_dmarc("example.com").lower().startswith("v=dmarc1")


def test_query_dmarc_none_on_failure(monkeypatch):
    def boom(*a, **k):
        raise Exception("NXDOMAIN")
    monkeypatch.setattr(dns_recon.dns.resolver, "resolve", boom)
    assert dns_recon.query_dmarc("example.com") is None


def test_check_dmarc_missing():
    finding = dns_recon.check_dmarc(None)
    assert finding is not None and finding.severity == Severity.LOW
    assert "Sin registro DMARC" in finding.title


def test_check_dmarc_monitor_only():
    finding = dns_recon.check_dmarc("v=DMARC1; p=none; rua=mailto:x@example.com")
    assert finding is not None and "p=none" in finding.title


def test_check_dmarc_reject_is_fine():
    assert dns_recon.check_dmarc("v=DMARC1; p=reject;") is None
