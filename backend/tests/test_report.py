from fastapi.testclient import TestClient

from app.main import ANALYSES, app

client = TestClient(app)


def test_report_returns_audit_fields_for_empty_capture():
    ANALYSES["report-empty"] = {"summary": {"filename": "empty.pcap", "total_bytes": 0, "duration_seconds": 0, "total_packets": 0, "protocols": {}}, "flows": [], "packets": [], "charts": {}}
    try:
        response = client.get("/api/analyses/report-empty/report")
        assert response.status_code == 200
        body = response.json()
        assert body["report_id"] and body["generated_at"]
        assert body["capture_metadata"]["packet_count"] == 0
        assert body["executive_summary"]["score"] == 0
        assert body["top_protocols"] == [] and body["actionable_recommendations"]
    finally:
        ANALYSES.pop("report-empty", None)


def test_report_and_geo_routes_for_single_packet_shape():
    packet = {"number": 1, "timestamp": 1.0, "length": 60, "transport": "UDP", "application": "DNS", "src_ip": "192.168.1.2", "dst_ip": "8.8.8.8", "src_port": 53000, "dst_port": 53}
    ANALYSES["report-single"] = {"summary": {"filename": "one.pcap", "total_bytes": 60, "duration_seconds": 0, "total_packets": 1, "protocols": {"DNS": 1}}, "flows": [{"src_ip": "192.168.1.2", "dst_ip": "8.8.8.8", "src_port": 53000, "dst_port": 53, "transport": "UDP", "application": "DNS", "packets": 1, "bytes": 60, "duration_seconds": 0}], "packets": [packet], "charts": {}}
    try:
        report = client.get("/api/analyses/report-single/report").json()
        assert report["top_protocols"][0]["percentage"] == 100
        assert report["top_endpoints"][0]["organization"] in {"Local Network", "Google LLC"}
        assert client.get("/api/analyses/report-single/packets").json()["items"][0]["dst_geo"]["organization"] == "Google Public DNS"
        assert client.get("/api/analyses/report-single/flows").json()["items"][0]["dst_geo"]["organization"] == "Google Public DNS"
        summary = client.get("/api/analyses/report-single/summary").json()
        assert summary["geo_distribution"][0]["organization"] == "Google Public DNS"
    finally:
        ANALYSES.pop("report-single", None)


def test_report_unknown_and_corrupted_ids_return_404():
    assert client.get("/api/analyses/not-here/report").status_code == 404
