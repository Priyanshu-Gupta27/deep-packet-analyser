from collections import Counter, defaultdict
from pathlib import Path
import json
import logging
import os
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from starlette.datastructures import Headers
from pydantic import BaseModel, Field
from fastapi.staticfiles import StaticFiles
from app.ml import analyze_security
from app.geoip import enrich_ip
from app.dns_inspector import analyze_dns
from app.ai_copilot import generate_summary, answer_question

app = FastAPI(title="Deep Packet Analyzer API", version="1.0.0")
logger = logging.getLogger(__name__)
MAX_UPLOAD = int(os.getenv("MAX_UPLOAD_SIZE", os.getenv("MAX_UPLOAD_BYTES", str(200 * 1024 * 1024))))
MAX_ANALYSES = int(os.getenv("MAX_ANALYSES", "8"))
ANALYZER_TIMEOUT = float(os.getenv("ANALYZER_TIMEOUT", "180"))
ANALYSES: dict[str, dict] = {}
ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "frontend"


class CopilotSummaryRequest(BaseModel):
    provider: str = "auto"


class CopilotChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    provider: str = "auto"


@app.get("/api/health")
def health():
    return {"status": "ok"}


def _binary() -> str:
    explicit = os.getenv("ANALYZER_PATH") or os.getenv("DPI_ANALYZER")
    candidates = [Path(explicit)] if explicit else []
    candidates += [ROOT / "build" / "dpi_web_analyzer", ROOT / "build" / "Release" / "dpi_web_analyzer.exe", ROOT / "build" / "dpi_web_analyzer.exe"]
    for path in candidates:
        if path and path.is_file():
            return str(path)
    raise HTTPException(503, "Analyzer binary is missing. Build target dpi_web_analyzer with CMake.")


@app.post("/api/analyses", status_code=201)
async def upload_capture(file: UploadFile = File(...)):
    name = (file.filename or "capture.pcap").replace("\\", "/").split("/")[-1]
    if Path(name).suffix.lower() != ".pcap":
        raise HTTPException(400, "This analyzer currently supports .pcap files only. PCAPNG support is not available yet.")
    content = await file.read(MAX_UPLOAD + 1)
    if not content or len(content) > MAX_UPLOAD:
        raise HTTPException(413 if len(content) > MAX_UPLOAD else 400, f"The file is empty or exceeds the {MAX_UPLOAD // (1024 * 1024)} MB upload limit.")
    if len(content) < 24 or content[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise HTTPException(400, "The uploaded file could not be parsed as a valid PCAP capture.")
    temp_path = None
    try:
        fd, temp_path = tempfile.mkstemp(suffix=".pcap", prefix="dpi-upload-")
        os.close(fd)
        Path(temp_path).write_bytes(content)
        proc = subprocess.run([_binary(), temp_path], capture_output=True, text=True, timeout=ANALYZER_TIMEOUT, shell=False)
        if proc.returncode:
            raise HTTPException(422, "The uploaded file could not be parsed as a valid PCAP capture.")
        packets = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    except subprocess.TimeoutExpired:
        raise HTTPException(408, "Analysis took too long. Try a smaller capture.")
    except (OSError, json.JSONDecodeError):
        raise HTTPException(422, "The uploaded file could not be parsed as a valid PCAP capture.")
    finally:
        if temp_path:
            Path(temp_path).unlink(missing_ok=True)
        await file.close()
    required = {"number", "timestamp", "length", "transport", "application", "src_ip", "dst_ip", "src_port", "dst_port", "src_mac", "dst_mac", "ttl", "tcp_flags", "host", "payload_length"}
    if any(not isinstance(p, dict) or not required.issubset(p) or
           not isinstance(p["number"], int) or not isinstance(p["timestamp"], (int, float)) or
           not isinstance(p["length"], int) or not isinstance(p["src_port"], int) or
           not isinstance(p["dst_port"], int) or not isinstance(p["transport"], str) or
           not isinstance(p["application"], str) or not isinstance(p["src_ip"], str) or
           not isinstance(p["dst_ip"], str) for p in packets):
        raise HTTPException(422, "The analyzer returned incomplete packet data. Please retry with a valid PCAP capture.")
    if not packets:
        raise HTTPException(422, "The uploaded file could not be parsed as a valid PCAP capture.")
    result = _summarize(name, packets)
    analysis_id = str(uuid.uuid4())
    ANALYSES[analysis_id] = result
    while len(ANALYSES) > MAX_ANALYSES:
        ANALYSES.pop(next(iter(ANALYSES)))
    return {"analysis_id": analysis_id, "summary": result["summary"]}


@app.post("/api/analyses/demo", status_code=201)
async def demo_analysis():
    possible_paths = [
        Path(__file__).resolve().parent.parent.parent / "test_dpi.pcap",
        Path.cwd() / "test_dpi.pcap",
        Path.cwd().parent / "test_dpi.pcap",
    ]
    try:
        fixture = next((path for path in possible_paths if path.is_file()), None)
        if fixture is None:
            raise HTTPException(404, "The bundled sample capture test_dpi.pcap is missing from this installation.")
        with fixture.open("rb") as capture:
            result = await upload_capture(UploadFile(filename="test_dpi.pcap", file=capture, headers=Headers()))
        return {**result, "id": result["analysis_id"], "filename": "test_dpi.pcap"}
    except HTTPException as exc:
        logger.error("Demo capture analysis failed: %s", exc.detail)
        raise
    except Exception as exc:
        logger.exception("Unexpected error while analyzing bundled demo capture")
        raise HTTPException(500, "The sample capture could not be analyzed. Please try again later.") from exc


def _summarize(name, packets):
    first = min(p["timestamp"] for p in packets)
    last = max(p["timestamp"] for p in packets)
    apps, transports, srcs, dsts, ports = Counter(), Counter(), Counter(), Counter(), Counter()
    flow_map = {}
    for p in packets:
        apps[p["application"]] += 1
        transports[p["transport"]] += 1
        srcs[p["src_ip"]] += 1
        dsts[p["dst_ip"]] += 1
        if p["src_port"]: ports[str(p["src_port"])] += 1
        if p["dst_port"]: ports[str(p["dst_port"])] += 1
        key = (p["src_ip"], p["dst_ip"], p["src_port"], p["dst_port"], p["transport"])
        flow = flow_map.setdefault(key, {"src_ip": key[0], "dst_ip": key[1], "src_port": key[2], "dst_port": key[3], "transport": key[4], "packets": 0, "bytes": 0, "application": p["application"], "_first_timestamp": p["timestamp"], "_last_timestamp": p["timestamp"]})
        flow["packets"] += 1; flow["bytes"] += p["length"]
        flow["_first_timestamp"] = min(flow["_first_timestamp"], p["timestamp"])
        flow["_last_timestamp"] = max(flow["_last_timestamp"], p["timestamp"])
    for flow in flow_map.values():
        flow["duration_seconds"] = max(0.0, flow.pop("_last_timestamp") - flow.pop("_first_timestamp"))
    summary = {"filename": name, "total_packets": len(packets), "total_bytes": sum(p["length"] for p in packets), "duration_seconds": max(0, last-first), "unique_sources": len(set(srcs)-{""}), "unique_destinations": len(set(dsts)-{""}), "tcp_packets": transports["TCP"], "udp_packets": transports["UDP"], "protocols": dict(apps)}
    timeline = defaultdict(lambda: {"packets": 0, "bytes": 0})
    for p in packets:
        t = int(p["timestamp"] - first); timeline[t]["packets"] += 1; timeline[t]["bytes"] += p["length"]
    source_rows = [_enrich_endpoint(k, v) for k, v in srcs.most_common(8)]
    destination_rows = [_enrich_endpoint(k, v) for k, v in dsts.most_common(8)]
    return {"summary": summary, "packets": packets, "flows": sorted(flow_map.values(), key=lambda x:x["packets"], reverse=True), "charts": {"protocols": [{"name":k,"value":v} for k,v in apps.most_common()], "sources": source_rows, "destinations": destination_rows, "ports": [{"name":k,"value":v} for k,v in ports.most_common(8)], "timeline": [{"second":k,"packets":v["packets"],"bytes":v["bytes"]} for k,v in sorted(timeline.items())]}}


def _enrich_endpoint(ip, value=None):
    return {"name": ip or "(unavailable)", "value": value or 0, **enrich_ip(ip)}


def _enrich_packet(packet):
    return {**packet, "src_geo": enrich_ip(packet.get("src_ip")), "dst_geo": enrich_ip(packet.get("dst_ip"))}


def _enrich_flow(flow):
    return {**flow, "src_geo": enrich_ip(flow.get("src_ip")), "dst_geo": enrich_ip(flow.get("dst_ip"))}


def _get(analysis_id):
    if analysis_id not in ANALYSES: raise HTTPException(404, "Analysis not found or expired.")
    return ANALYSES[analysis_id]


@app.get("/api/analyses/{analysis_id}/summary")
def enriched_summary(analysis_id: str):
    item = _get(analysis_id)
    observed = {}
    for packet in item.get("packets", []):
        for ip in (packet.get("src_ip"), packet.get("dst_ip")):
            geo = enrich_ip(ip)
            if geo["category"] == "Public / Internet":
                observed[geo["ip"]] = geo
    return {"summary": item["summary"], "charts": item["charts"], "geo_distribution": list(observed.values())}


@app.get("/api/analyses/{analysis_id}/flows")
def enriched_flows(analysis_id: str):
    return {"items": [_enrich_flow(flow) for flow in _get(analysis_id).get("flows", [])]}


@app.get("/api/analyses/{analysis_id}/security")
def security_analysis(analysis_id: str):
    item = _get(analysis_id)
    try:
        result = analyze_security(item.get("flows", []))
        public_ips = {}
        for flow in item.get("flows", []):
            for endpoint in (flow.get("src_ip"), flow.get("dst_ip")):
                geo = enrich_ip(endpoint)
                if not geo["is_private"] and geo["category"] == "Public / Internet":
                    public_ips[geo["ip"]] = geo
        result["geo_distribution"] = list(public_ips.values())
        dns = analyze_dns(item.get("packets", []))
        result["dns_threats"] = {key: dns[key] for key in ("total_dns_queries", "unique_domains_count", "dga_candidates_count", "suspicious_tld_count")}
        return result
    except (ValueError, TypeError, FloatingPointError):
        raise HTTPException(500, "Security analysis could not be computed for this capture.")


@app.get("/api/analyses/{analysis_id}/dns")
def dns_analysis(analysis_id: str):
    item = _get(analysis_id)
    try:
        return analyze_dns(item.get("packets", []))
    except (ValueError, TypeError, FloatingPointError):
        raise HTTPException(500, "DNS analysis could not be computed for this capture.")


@app.get("/api/analyses/{analysis_id}/packets")
def packets(analysis_id: str, page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200), search: str = "", protocol: str = "", src_ip: str = "", dst_ip: str = "", port: str = "", sort_by: str = "number", order: str = "asc"):
    rows = _get(analysis_id)["packets"]
    protocol_key = protocol.casefold()
    rows = [p for p in rows if
            (not search or search.casefold() in json.dumps(p).casefold()) and
            (not protocol_key or protocol_key in {p["application"].casefold(), p["transport"].casefold()}) and
            (not src_ip or src_ip.casefold() in p["src_ip"].casefold()) and
            (not dst_ip or dst_ip.casefold() in p["dst_ip"].casefold()) and
            (not port or port in (str(p["src_port"]), str(p["dst_port"]))) ]
    if sort_by not in {"number", "timestamp", "src_ip", "dst_ip", "transport", "application", "length", "src_port", "dst_port"}:
        raise HTTPException(400, "Unsupported sort field.")
    rows.sort(key=lambda p: p.get(sort_by, 0), reverse=order.lower() == "desc")
    start = (page-1)*page_size
    return {"items": [_enrich_packet(row) for row in rows[start:start+page_size]], "total": len(rows), "page": page, "page_size": page_size}


@app.get("/api/analyses/{analysis_id}/report")
def audit_report(analysis_id: str):
    item = _get(analysis_id)
    security = security_analysis(analysis_id)
    dns = analyze_dns(item.get("packets", []))
    summary = item["summary"]
    protocols = [{"name": name, "packets": count, "percentage": round(count * 100 / max(summary["total_packets"], 1), 2)} for name, count in sorted(summary.get("protocols", {}).items(), key=lambda row: row[1], reverse=True)]
    endpoint_counts = Counter()
    for packet in item.get("packets", []):
        endpoint_counts[packet.get("src_ip", "")] += 1
        endpoint_counts[packet.get("dst_ip", "")] += 1
    endpoints = [_enrich_endpoint(ip, count) for ip, count in endpoint_counts.most_common(10)]
    titles = [alert["title"] for alert in security["threat_indicators"]]
    recs = []
    if security["total_anomalies_detected"]:
        recs.append("Review anomalous flows and validate the endpoints against approved business activity.")
    if any(title.startswith("Cleartext") for title in titles):
        recs.append("Replace cleartext application protocols with encrypted alternatives and restrict legacy services at network boundaries.")
    if any("Port Scanning" in title for title in titles):
        recs.append("Investigate the scanning source and apply rate limits or an ingress ACL scoped to required destination ports.")
    if any("High-Risk Port" in title for title in titles):
        recs.append("Confirm exposed legacy services are required; disable them or restrict access to trusted management networks.")
    if not recs:
        recs.append("Maintain current segmentation and monitoring; review this capture alongside endpoint and firewall telemetry.")
    return {"report_id": str(uuid.uuid4()), "generated_at": datetime.now(timezone.utc).isoformat(),
            "capture_metadata": {"file_name": summary["filename"], "size_bytes": summary["total_bytes"], "duration_seconds": summary["duration_seconds"], "packet_count": summary["total_packets"], "flow_count": len(item.get("flows", []))},
            "executive_summary": {"risk_level": security["risk_level"], "score": security["overall_risk_score"], "explanation": security["risk_summary"]},
            "threat_summary": {"anomalies": security["total_anomalies_detected"], "cleartext_risks": sum(t["title"].startswith("Cleartext") for t in security["threat_indicators"]), "port_scans": sum("Port Scanning" in t["title"] for t in security["threat_indicators"]), "dns_queries": dns["total_dns_queries"], "unique_dns_domains": dns["unique_domains_count"], "dga_candidates": dns["dga_candidates_count"], "suspicious_dns_tlds": dns["suspicious_tld_count"], "indicators": security["threat_indicators"]},
            "dns_summary": {key: dns[key] for key in ("total_dns_queries", "unique_domains_count", "dga_candidates_count", "suspicious_tld_count")},
            "top_protocols": protocols[:10], "top_endpoints": endpoints, "actionable_recommendations": recs}


@app.post("/api/analyses/{analysis_id}/ai/summary")
def copilot_summary(analysis_id: str, request: CopilotSummaryRequest | None = None):
    item = _get(analysis_id)
    provider = request.provider if request else "auto"
    if provider not in {"auto", "offline", "gemini", "groq", "openai"}:
        raise HTTPException(422, "Unsupported AI provider.")
    try:
        return generate_summary(item, provider)
    except (ValueError, TypeError, KeyError, FloatingPointError):
        raise HTTPException(500, "AI incident summary could not be generated from this capture.")


@app.post("/api/analyses/{analysis_id}/ai/chat")
def copilot_chat(analysis_id: str, request: CopilotChatRequest):
    item = _get(analysis_id)
    if not request.question.strip():
        raise HTTPException(422, "Question must contain non-whitespace text.")
    if request.provider not in {"auto", "offline", "gemini", "groq", "openai"}:
        raise HTTPException(422, "Unsupported AI provider.")
    try:
        return answer_question(item, request.question, request.provider)
    except (ValueError, TypeError, KeyError, FloatingPointError):
        raise HTTPException(500, "AI Copilot could not answer from this capture.")


# Keep the one-segment analysis route after all named subresources.
@app.get("/api/analyses/{analysis_id}")
def analysis(analysis_id: str):
    item = _get(analysis_id)
    return {k:v for k,v in item.items() if k != "packets"}


@app.get("/")
def home(): return FileResponse(WEB / "index.html")


@app.get("/analysis/{analysis_id}")
def analysis_page(analysis_id: str):
    _get(analysis_id)
    return FileResponse(WEB / "index.html")

# Naya Code (Safe Tarika):
import os # agar upar import nahi hai to

if os.path.exists(WEB):
    app.mount("/static", StaticFiles(directory=WEB), name="static")
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Deep Packet Analyzer API")

# Ye line sabse zaroori hai Vercel se connect karne ke liye
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Sabhi frontend origins allow karega
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return {"status": "online", "message": "DPA Backend is running"}