from fastapi.testclient import TestClient

from app.ai_copilot import answer_question, build_telemetry_context, generate_summary
from app.main import ANALYSES, app


client = TestClient(app)


def sample_analysis():
    packets = [
        {"number": 1, "timestamp": 100.0, "length": 90, "src_ip": "192.168.1.10", "dst_ip": "8.8.8.8", "src_port": 53000, "dst_port": 53, "transport": "UDP", "application": "DNS", "host": "www.google.com"},
        {"number": 2, "timestamp": 101.0, "length": 120, "src_ip": "192.168.1.10", "dst_ip": "142.250.185.206", "src_port": 51000, "dst_port": 80, "transport": "TCP", "application": "HTTP", "host": "example.com"},
    ]
    flow = {"src_ip": "192.168.1.10", "dst_ip": "142.250.185.206", "src_port": 51000, "dst_port": 80, "transport": "TCP", "application": "HTTP", "packets": 1, "bytes": 120, "duration_seconds": 0}
    return {
        "summary": {"filename": "fixture.pcap", "duration_seconds": 1, "total_packets": 2, "total_bytes": 210, "protocols": {"DNS": 1, "HTTP": 1}},
        "packets": packets,
        "flows": [flow],
        "charts": {"sources": [{"name": "192.168.1.10", "ip": "192.168.1.10", "value": 2, "category": "Private Network"}], "destinations": [{"name": "8.8.8.8", "ip": "8.8.8.8", "value": 1, "organization": "Google Public DNS", "country_code": "US", "category": "Public / Internet"}]},
    }


def test_context_builder_uses_stored_analysis_telemetry():
    context = build_telemetry_context(sample_analysis())
    assert context["file"] == {"filename": "fixture.pcap", "duration_seconds": 1, "packet_count": 2, "flow_count": 1, "total_bytes": 210}
    assert context["protocols"]["cleartext_packet_count"] == 1
    assert context["dns"] == {"total_dns_queries": 1, "unique_domains_count": 1, "dga_candidates_count": 0, "suspicious_tld_count": 0}
    assert context["security"]["risk_level"] in {"Low", "Medium", "High"}
    assert any(row.get("organization") == "Google Public DNS" for row in context["top_talkers"][1]["items"])


def test_offline_report_has_all_required_sections_and_takeaways():
    result = generate_summary(sample_analysis(), "offline")
    report = result["summary_markdown"]
    for heading in ("# Executive Incident Summary", "## Threat Landscape & Risk Level", "## Protocol & Data Integrity Analysis", "## External Entity & GeoIP Observations", "## DNS & Domain Intelligence", "## Recommended Security Actions & Firewall Rules"):
        assert heading in report
    assert result["provider_used"] == "offline_heuristic"
    assert 3 <= len(result["key_takeaways"]) <= 4
    assert "credentials" in report.lower()


def test_offline_chat_answers_common_security_questions():
    analysis = sample_analysis()
    cleartext = answer_question(analysis, "Are there cleartext passwords?", "offline")["answer"]
    dns = answer_question(analysis, "Summarize DNS activity", "offline")
    assert "cannot confirm" in cleartext.lower()
    assert "www.google.com" in dns["answer"] or "1 queries" in dns["answer"]
    assert dns["provider_used"] == "offline_heuristic"


def test_ai_summary_and_chat_endpoints_and_missing_analysis(monkeypatch):
    for key in ("GEMINI_API_KEY", "GROQ_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    ANALYSES["ai-fixture"] = sample_analysis()
    try:
        summary = client.post("/api/analyses/ai-fixture/ai/summary", json={"provider": "offline"})
        assert summary.status_code == 200
        assert summary.json()["provider_used"] == "offline_heuristic"
        assert "Executive Incident Summary" in summary.json()["summary_markdown"]
        assert client.post("/api/analyses/ai-fixture/ai/summary").status_code == 200
        chat = client.post("/api/analyses/ai-fixture/ai/chat", json={"question": "What is the highest risk flow?", "provider": "offline"})
        assert chat.status_code == 200
        assert chat.json()["provider_used"] == "offline_heuristic"
        assert "192.168.1.10:51000" in chat.json()["answer"]
        threats = client.post("/api/analyses/ai-fixture/ai/chat", json={"question": "Summarize key threats", "provider": "offline"})
        assert "Key findings" in threats.json()["answer"]
        assert client.post("/api/analyses/missing/ai/summary", json={}).status_code == 404
        assert client.post("/api/analyses/ai-fixture/ai/chat", json={"question": " "}).status_code == 422
    finally:
        ANALYSES.pop("ai-fixture", None)


def test_provider_failure_returns_offline_report(monkeypatch):
    from app import ai_copilot

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr(ai_copilot, "_provider_request", lambda *args, **kwargs: (_ for _ in ()).throw(TimeoutError()))
    result = generate_summary(sample_analysis(), "openai")
    assert result["provider_used"] == "offline_heuristic"
    assert "Cloud analysis was unavailable" in result["summary_markdown"]
