"""Capture-local flow anomaly detection and explicitly heuristic alerts."""
from collections import defaultdict
from statistics import median

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
except ImportError:  # Keep API bootable if optional wheels are unavailable on a local Python build.
    np = None
    IsolationForest = None

CLEARTEXT = {"HTTP", "FTP", "TELNET", "SMTP", "POP3", "IMAP", "FTP-DATA"}
RISKY_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 445: "SMB", 3389: "RDP", 4444: "common backdoor"}
FEATURE_NAMES = ("packet_count", "total_bytes", "duration_seconds", "bytes_per_packet", "packets_per_second", "is_unencrypted")


def extract_features(flows):
    rows = []
    for flow in flows or []:
        packets = max(0, int(flow.get("packets", flow.get("packet_count", 0)) or 0))
        size = max(0, int(flow.get("bytes", flow.get("total_bytes", 0)) or 0))
        duration = max(0.0, float(flow.get("duration_seconds", 0) or 0))
        app = str(flow.get("application", "")).upper()
        transport = str(flow.get("transport", "")).upper()
        clear = app in CLEARTEXT or (transport in {"HTTP", "FTP", "TELNET"})
        rows.append({"packet_count": packets, "total_bytes": size, "duration_seconds": duration,
                     "bytes_per_packet": size / packets if packets else 0.0,
                     "packets_per_second": packets / max(duration, 0.001), "is_unencrypted": int(clear)})
    return rows


def analyze_security(flows):
    flows = list(flows or [])
    features = extract_features(flows)
    n = len(flows)
    scores = [0.0] * n
    anomalous = set()
    model_type = "Heuristic fallback (insufficient flows)"
    note = "Fewer than 4 flows; statistical outlier detection is not reliable, so baseline heuristic scoring was used."
    if n >= 4 and np is not None and IsolationForest is not None:
        matrix = np.asarray([[row[name] for name in FEATURE_NAMES] for row in features], dtype=float)
        model = IsolationForest(n_estimators=100, contamination="auto", random_state=42)
        predictions = model.fit_predict(matrix)
        raw = -model.decision_function(matrix)
        lo, hi = float(raw.min()), float(raw.max())
        scores = [0.0] * n if hi - lo < 1e-12 else ((raw - lo) / (hi - lo) * 100).tolist()
        anomalous = {i for i, p in enumerate(predictions) if p == -1}
        model_type = "IsolationForest"
        note = "IsolationForest fitted to this capture's flow metrics. Scores are normalized within this capture."
    else:
        if n >= 4:
            note = "ML dependencies are unavailable; heuristic baseline scoring was used. Install backend/requirements.txt to enable IsolationForest."
            model_type = "Heuristic fallback (ML dependencies unavailable)"
        sizes = [f["total_bytes"] for f in features if f["total_bytes"] > 0]
        base = median(sizes) if sizes else 0
        for i, f in enumerate(features):
            if (base > 0 and f["total_bytes"] > base * 5) or f["is_unencrypted"]:
                anomalous.add(i)
                scores[i] = min(100, max(50, f["total_bytes"] / base * 10 if base > 0 and f["total_bytes"] > base * 5 else 55))

    alerts = []
    sources = defaultdict(set)
    for f in flows:
        sources[str(f.get("src_ip", ""))].add((str(f.get("dst_ip", "")), int(f.get("dst_port", 0) or 0)))
    for source, targets in sources.items():
        ports = {p for _, p in targets if p}
        if len(ports) >= 5:
            alerts.append({"title": "Port Scanning Pattern", "severity": "High", "description": f"Source {source} contacted {len(ports)} distinct destination ports (heuristic indicator).", "affected_endpoints": [source] + [f"{ip}:{port}" for ip, port in targets]})
    byte_values = [int(f["bytes"] or 0) for f in flows]
    positive_byte_values = [value for value in byte_values if value > 0]
    med = median(positive_byte_values) if positive_byte_values else 0
    for i, f in enumerate(flows):
        app = str(f.get("application", "")).upper()
        if app in CLEARTEXT:
            alerts.append({"title": f"Cleartext {app} Detected", "severity": "Medium", "description": f"Layer-7 {app} traffic is unencrypted (heuristic protocol classification).", "affected_endpoints": [f"{f.get('src_ip')}:{f.get('src_port')}", f"{f.get('dst_ip')}:{f.get('dst_port')}"]})
        if med > 0 and byte_values[i] > med * 5:
            alerts.append({"title": "High-Volume Outlier", "severity": "Medium", "description": f"Flow transferred {byte_values[i]} bytes, more than five times the capture flow median ({med:g} bytes); heuristic indicator.", "affected_endpoints": [f"{f.get('src_ip')}:{f.get('src_port')}", f"{f.get('dst_ip')}:{f.get('dst_port')}"]})
        port = int(f.get("dst_port", 0) or 0)
        if port in RISKY_PORTS:
            alerts.append({"title": f"High-Risk Port {port} ({RISKY_PORTS[port]})", "severity": "Medium", "description": f"Traffic targets legacy or commonly abused port {port}; port presence alone does not confirm a threat.", "affected_endpoints": [f"{f.get('dst_ip')}:{port}"]})
    anomalous_rows = []
    for i in sorted(anomalous, key=lambda j: scores[j], reverse=True):
        f = flows[i]
        reason = "IsolationForest identified this flow as an outlier." if model_type == "IsolationForest" else "Heuristic baseline flagged unusually high volume or cleartext application traffic."
        anomalous_rows.append({**f, "anomaly_score": round(float(scores[i]), 2), "reason": reason,
                               "five_tuple": {k: f.get(k) for k in ("src_ip", "src_port", "dst_ip", "dst_port", "transport")}})
    risk = min(100, len(anomalous_rows) * 15 + sum(25 if a["severity"] == "High" else 10 for a in alerts))
    if alerts or anomalous_rows:
        risk = max(26, risk)
    if any(a["title"] == "Port Scanning Pattern" for a in alerts) or len(anomalous_rows) >= 5 or sum(a["title"] == "High-Volume Outlier" for a in alerts) >= 3:
        risk = max(66, risk)
    risk_level = "Low" if risk <= 25 else "Medium" if risk <= 65 else "High"
    if risk == 0:
        summary = "No flow outliers or configured heuristic threat indicators were detected."
    else:
        summary = f"{risk_level} risk ({risk}/100): {len(anomalous_rows)} anomalous flow(s) and {len(alerts)} heuristic threat indicator(s) were detected. {note}"
    return {"overall_risk_score": risk, "risk_level": risk_level, "risk_summary": summary,
            "total_anomalies_detected": len(anomalous_rows), "anomalous_flows": anomalous_rows,
            "threat_indicators": alerts, "ml_model_info": {"model_type": model_type, "feature_count": len(FEATURE_NAMES), "flow_count_evaluated": n, "features": list(FEATURE_NAMES), "note": note}}
