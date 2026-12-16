from fastapi.testclient import TestClient

from app.dns_inspector import analyze_dns, shannon_entropy
from app.main import ANALYSES, app


client = TestClient(app)


def packet(domain="google.com", **changes):
    row = {
        "number": 1,
        "timestamp": 100.0,
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "src_port": 53000,
        "dst_port": 53,
        "transport": "UDP",
        "application": "DNS",
        "host": domain,
    }
    row.update(changes)
    return row


def test_shannon_entropy_distinguishes_normal_and_dga_like_labels():
    assert shannon_entropy("google") < shannon_entropy("facebook")
    assert shannon_entropy("google") < 2.5
    assert shannon_entropy("qx91zbv82nmq7") > 3.0
    assert shannon_entropy("") == 0


def test_dga_and_suspicious_tld_detectors():
    result = analyze_dns([packet("q9x7v2b8m1z0k5p3.xyz"), packet("safe.example.top"), packet("mybox.duckdns.org")])
    records = {row["domain"]: row for row in result["domains"]}
    assert records["q9x7v2b8m1z0k5p3.xyz"]["is_dga_candidate"] is True
    assert records["q9x7v2b8m1z0k5p3.xyz"]["threat_level"] == "High Risk"
    assert records["safe.example.top"]["is_suspicious_tld"] is True
    assert records["mybox.duckdns.org"]["threat_level"] == "Suspicious"
    assert result["dga_candidates_count"] == 1
    assert result["suspicious_tld_count"] == 2


def test_dns_aggregation_and_event_fields():
    result = analyze_dns([
        packet("Google.COM.", number=1),
        packet("google.com", number=2, src_ip="192.168.1.11", query_type="AAAA"),
        packet("not-dns.example", application="HTTP", dst_port=80),
    ])
    assert result["total_dns_queries"] == 2
    assert result["unique_domains_count"] == 1
    assert result["domains"][0]["query_count"] == 2
    assert result["domains"][0]["client_ips"] == ["192.168.1.10", "192.168.1.11"]
    assert result["queries"][1]["query_type"] == "AAAA"


def test_dns_api_real_empty_and_unknown_analysis():
    ANALYSES["dns-fixture"] = {"packets": [packet("safe.example.com")], "flows": []}
    ANALYSES["dns-empty"] = {"packets": [], "flows": []}
    try:
        real = client.get("/api/analyses/dns-fixture/dns")
        assert real.status_code == 200
        assert real.json()["total_dns_queries"] == 1
        assert real.json()["domains"][0]["domain"] == "safe.example.com"
        empty = client.get("/api/analyses/dns-empty/dns")
        assert empty.status_code == 200
        assert empty.json() == {"total_dns_queries": 0, "unique_domains_count": 0, "dga_candidates_count": 0, "suspicious_tld_count": 0, "domains": [], "queries": []}
        assert client.get("/api/analyses/unknown/dns").status_code == 404
    finally:
        ANALYSES.pop("dns-fixture", None)
        ANALYSES.pop("dns-empty", None)


def test_security_and_report_include_dns_counts(monkeypatch):
    from app import main

    ANALYSES["dns-threat-fixture"] = {"packets": [packet("q9x7v2b8m1z0k5p3.xyz")], "flows": [], "summary": {"filename": "fixture.pcap", "total_bytes": 60, "duration_seconds": 0, "total_packets": 1, "protocols": {} }}
    basic_security = {
        "overall_risk_score": 0, "risk_level": "Low", "risk_summary": "Fixture",
        "total_anomalies_detected": 0, "anomalous_flows": [], "threat_indicators": [],
        "ml_model_info": {}, "geo_distribution": [],
    }
    monkeypatch.setattr(main, "analyze_security", lambda flows: dict(basic_security))
    try:
        security = client.get("/api/analyses/dns-threat-fixture/security").json()
        assert security["dns_threats"]["dga_candidates_count"] == 1
        report = client.get("/api/analyses/dns-threat-fixture/report")
        assert report.status_code == 200
        assert report.json()["dns_summary"]["total_dns_queries"] == 1
        assert report.json()["threat_summary"]["dga_candidates"] == 1
    finally:
        ANALYSES.pop("dns-threat-fixture", None)
