import pytest
from fastapi.testclient import TestClient

from app.main import ANALYSES, app
from app.ml import analyze_security, extract_features

client = TestClient(app)


def flow(src="10.0.0.1", dst="10.0.0.2", sport=1234, dport=443, app="TLS", packets=2, size=200, duration=1):
    return {"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport, "transport": "TCP",
            "application": app, "packets": packets, "bytes": size, "duration_seconds": duration}


def test_feature_extraction_and_edge_inputs():
    assert extract_features([]) == []
    row = extract_features([flow(duration=0)])[0]
    assert row["bytes_per_packet"] == 100 and row["packets_per_second"] == 2000
    assert row["is_unencrypted"] == 0
    assert extract_features([flow(app="HTTP")])[0]["is_unencrypted"] == 1


def test_isolation_forest_and_normalized_scores():
    pytest.importorskip("sklearn")
    pytest.importorskip("numpy")
    result = analyze_security([flow(dport=port, size=100 + port) for port in (80, 443, 53, 8080, 9000)])
    assert result["ml_model_info"]["model_type"] == "IsolationForest"
    assert all(0 <= row["anomaly_score"] <= 100 for row in result["anomalous_flows"])


def test_heuristic_port_scan_and_cleartext():
    rows = [flow(dport=port, app="HTTP" if port == 80 else "TLS") for port in (80, 22, 23, 25, 53)]
    result = analyze_security(rows)
    assert any("Port Scanning" in item["title"] for item in result["threat_indicators"])
    assert any("Cleartext HTTP" in item["title"] for item in result["threat_indicators"])


def test_security_endpoint_and_unknown_id():
    ANALYSES["security-test"] = {"flows": [flow(app="HTTP", duration=0)]}
    try:
        response = client.get("/api/analyses/security-test/security")
        assert response.status_code == 200
        assert response.json()["ml_model_info"]["flow_count_evaluated"] == 1
        assert client.get("/api/analyses/missing/security").status_code == 404
    finally:
        ANALYSES.pop("security-test", None)


def test_single_packet_zero_duration_flow_does_not_fail():
    result = analyze_security([flow(packets=1, size=60, duration=0)])
    assert result["overall_risk_score"] in range(101)
    assert result["ml_model_info"]["flow_count_evaluated"] == 1
