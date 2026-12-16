"""Structured telemetry copilot with optional cloud providers and offline fallback."""

from datetime import datetime, timezone
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from app.dns_inspector import analyze_dns
from app.geoip import enrich_ip
from app.ml import analyze_security


PROVIDERS = {
    "gemini": ("GEMINI_API_KEY", "gemini-2.0-flash"),
    "groq": ("GROQ_API_KEY", "llama-3.3-70b-versatile"),
    "openai": ("OPENAI_API_KEY", "gpt-4o-mini"),
}
SYSTEM_PROMPT = (
    "You are a careful SOC analyst. Analyze only the supplied structured capture telemetry. "
    "Do not claim payload contents, credentials, compromise, or attribution that the telemetry does not show. "
    "Separate observations from hypotheses, explain uncertainty, use concise Markdown, and give practical defensive actions."
)


def build_telemetry_context(analysis: dict) -> dict:
    """Build a bounded, JSON-safe context from analyzed records (never raw PCAP bytes)."""
    summary = analysis.get("summary") or {}
    packets = analysis.get("packets") or []
    flows = analysis.get("flows") or []
    protocols = summary.get("protocols") or {}
    total_packets = int(summary.get("total_packets") or len(packets) or 0)
    cleartext_packets = sum(int(count or 0) for name, count in protocols.items() if str(name).casefold() in {"http", "ftp", "telnet", "smtp", "pop3", "imap"})
    security = analyze_security(flows)
    dns = analyze_dns(packets)

    endpoints = {}
    for packet in packets:
        for ip in (packet.get("src_ip"), packet.get("dst_ip")):
            if ip and ip not in endpoints:
                endpoints[ip] = enrich_ip(ip)
    top_entities = sorted(endpoints.values(), key=lambda row: (row.get("category") != "Public / Internet", row.get("ip", "")))[:16]
    top_talkers = []
    for role in ("sources", "destinations"):
        rows = (analysis.get("charts") or {}).get(role) or []
        top_talkers.append({"role": role, "items": [{"ip": row.get("ip") or row.get("name"), "packets": row.get("value", 0), "organization": row.get("organization"), "country_code": row.get("country_code"), "category": row.get("category")} for row in rows[:6] if isinstance(row, dict)]})

    context = {
        "file": {"filename": summary.get("filename", "capture"), "duration_seconds": summary.get("duration_seconds", 0), "packet_count": total_packets, "flow_count": len(flows), "total_bytes": summary.get("total_bytes", 0)},
        "protocols": {"distribution": protocols, "cleartext_packet_count": cleartext_packets, "cleartext_ratio_percent": round(cleartext_packets * 100 / max(total_packets, 1), 2)},
        "top_talkers": top_talkers,
        "external_entities": top_entities,
        "security": {"risk_score": security.get("overall_risk_score", 0), "risk_level": security.get("risk_level", "Low"), "risk_summary": security.get("risk_summary", ""), "anomaly_count": security.get("total_anomalies_detected", 0), "anomalies": security.get("anomalous_flows", [])[:10], "threat_indicators": security.get("threat_indicators", [])},
        "dns": {key: dns[key] for key in ("total_dns_queries", "unique_domains_count", "dga_candidates_count", "suspicious_tld_count")},
        "dns_findings": [{"domain": row["domain"], "threat_level": row["threat_level"], "query_count": row["query_count"], "entropy_score": row["entropy_score"], "reasons": row["threat_reasons"]} for row in dns["domains"][:20] if row["threat_level"] != "Safe"],
    }
    return context


def _takeaways(context: dict) -> list[str]:
    security, dns, file_info = context["security"], context["dns"], context["file"]
    findings = [f"Capture contains {file_info['packet_count']} packets across {file_info['flow_count']} flows.", f"Risk assessment is {security['risk_level']} ({security['risk_score']}/100) with {security['anomaly_count']} anomalous flows."]
    if dns["dga_candidates_count"] or dns["suspicious_tld_count"]:
        findings.append(f"DNS review found {dns['dga_candidates_count']} DGA candidates and {dns['suspicious_tld_count']} suspicious-TLD domains.")
    else:
        findings.append(f"DNS review found {dns['total_dns_queries']} queries across {dns['unique_domains_count']} domains and no configured DGA/TLD signals.")
    if context["protocols"]["cleartext_packet_count"]:
        findings.append(f"{context['protocols']['cleartext_packet_count']} packets use protocols commonly sent in cleartext; payload credentials cannot be confirmed from these metadata.")
    else:
        findings.append("No packets were classified under the configured cleartext protocol labels.")
    return findings[:4]


def offline_summary(context: dict, note: str = "") -> str:
    """Produce a deterministic narrative from capture facts and heuristic findings."""
    file_info, protocols, security, dns = context["file"], context["protocols"], context["security"], context["dns"]
    outliers = security["anomalies"]
    indicators = security["threat_indicators"]
    findings = "\n".join(f"- **{row.get('title', 'Finding')}:** {row.get('description', 'No description available.') }" for row in indicators) or "- No rule-based flow threat indicators were recorded."
    dns_findings = "\n".join(f"- **{row['domain']} ({row['threat_level']}):** {', '.join(row['reasons'])}" for row in context["dns_findings"]) or "- No DGA or selected suspicious-domain signals were found in extracted DNS queries."
    outlier_text = "\n".join(f"- `{row.get('src_ip')}:{row.get('src_port')} → {row.get('dst_ip')}:{row.get('dst_port')}` scored {row.get('anomaly_score', 0)}/100: {row.get('reason', 'capture-relative outlier')}" for row in outliers[:5]) or "- No flow outliers were returned by the capture-local detector."
    entities = context["external_entities"]
    external_text = "\n".join(f"- `{row.get('ip')}` — {row.get('organization') or row.get('country_name') or row.get('category') or 'unclassified'}" for row in entities if row.get("category") == "Public / Internet") or "- No public endpoints were identified in the extracted packet addresses."
    distribution = ", ".join(f"{name}: {count}" for name, count in sorted(protocols["distribution"].items(), key=lambda row: (-row[1], row[0]))[:8]) or "No protocol labels were recorded."
    score = security["risk_score"]
    cleartext = protocols["cleartext_packet_count"]
    risk_context = security["risk_summary"] or "No additional risk explanation was returned."
    note_line = f"\n\n> Cloud analysis was unavailable; this report was generated by the deterministic offline analyst. {note}" if note else "\n\n> Generated by the deterministic offline analyst from structured capture telemetry."
    return f"""# Executive Incident Summary

Capture `{file_info['filename']}` contains {file_info['packet_count']} packets in {file_info['flow_count']} directional flows ({file_info['total_bytes']} bytes over {file_info['duration_seconds']} seconds). This is a metadata-based triage summary; it does not inspect or infer application payload contents.

## Threat Landscape & Risk Level

**{security['risk_level']} risk — {score}/100.** {risk_context}

Recorded heuristic indicators:
{findings}

Capture-relative flow outliers:
{outlier_text}

## Protocol & Data Integrity Analysis

Observed protocol packet distribution: {distribution}. The analyzer classified {cleartext} packets under its known cleartext protocol labels ({protocols['cleartext_ratio_percent']}% of packets). Packet metadata cannot establish whether credentials or other sensitive values were present; encrypted transport and application configuration should be validated separately.

## External Entity & GeoIP Observations

The offline address catalog provides approximate labels for selected public networks, not authoritative geolocation, ownership, or reputation. Observed public entities:
{external_text}

## DNS & Domain Intelligence

The capture contains {dns['total_dns_queries']} extracted DNS queries across {dns['unique_domains_count']} unique domains; {dns['dga_candidates_count']} DGA candidates and {dns['suspicious_tld_count']} domains with selected suspicious TLDs were flagged.

{dns_findings}

## Recommended Security Actions & Firewall Rules

1. Validate the flagged flow and endpoint activity against approved services and expected capture context before taking action.
2. Restrict inbound access to required service ports and management networks; apply source-scoped rate limits if scanning indicators are present.
3. Prefer TLS-protected application protocols and verify that credentials are not sent over cleartext channels.
4. Review flagged DNS names with endpoint and resolver telemetry. Block a domain only after independent validation; tune egress DNS policy to approved resolvers where appropriate.
5. Preserve the original capture and correlate these findings with endpoint, firewall, and authentication logs before incident escalation.{note_line}"""


def offline_chat(context: dict, question: str) -> tuple[str, list[str]]:
    q = question.casefold()
    security, dns = context["security"], context["dns"]
    refs = []
    if any(token in q for token in ("cleartext", "password", "credential", "leak", "http")):
        count = context["protocols"]["cleartext_packet_count"]
        refs.append(f"Cleartext-labeled packet count: {count}")
        if count:
            answer = f"The capture includes **{count} packets** classified under the analyzer's cleartext protocol labels. This indicates possible exposure risk, but the available records do not contain a verified password or payload inspection result, so I cannot confirm that credentials were captured. Check application configuration and use TLS-protected alternatives."
        else:
            answer = "No packets were classified under the analyzer's configured cleartext labels (HTTP, FTP, Telnet, SMTP, POP3, or IMAP). That does not prove every application exchange was encrypted; this analyzer does not inspect all payloads or validate TLS configuration."
    elif any(token in q for token in ("dns", "domain", "dga", "query", "queries")):
        refs.append(f"DNS totals: {dns['total_dns_queries']} queries, {dns['unique_domains_count']} unique domains")
        refs.extend(row["domain"] + ": " + ", ".join(row["reasons"]) for row in context["dns_findings"][:5])
        flags = "; ".join(f"`{row['domain']}` ({row['threat_level']}: {', '.join(row['reasons'])})" for row in context["dns_findings"]) or "no extracted domain matched the configured DGA, TLD, or dynamic-DNS rules"
        answer = f"DNS inspection extracted **{dns['total_dns_queries']} queries** across **{dns['unique_domains_count']} domains**, with **{dns['dga_candidates_count']} DGA candidates** and **{dns['suspicious_tld_count']} suspicious-TLD domains**. Findings: {flags}. The checks are local heuristics, not reputation verdicts."
    elif any(token in q for token in ("highest risk", "risky flow", "anomal", "outlier", "flow")):
        flows = security["anomalies"]
        if flows:
            row = max(flows, key=lambda item: float(item.get("anomaly_score") or 0))
            refs.append(f"Top anomaly score: {row.get('anomaly_score', 0)}/100")
            refs.append(f"Five tuple: {row.get('src_ip')}:{row.get('src_port')} to {row.get('dst_ip')}:{row.get('dst_port')} ({row.get('transport')})")
            answer = f"The highest-scoring flagged flow is `{row.get('src_ip')}:{row.get('src_port')} → {row.get('dst_ip')}:{row.get('dst_port')}/{row.get('transport')}`, with anomaly score **{row.get('anomaly_score', 0)}/100**. Reason: {row.get('reason', 'capture-relative outlier')}. The score is relative to this capture and does not by itself indicate malicious activity."
        else:
            refs.append(f"Total anomalies: {security['anomaly_count']}")
            answer = "No anomalous flows were returned for this capture, so there is no flagged flow to rank. This does not establish that all traffic is benign."
    elif any(token in q for token in ("firewall", "rule", "block", "mitigat", "recommend", "action")):
        refs.extend([f"Capture risk: {security['risk_level']} ({security['risk_score']}/100)", f"Heuristic indicators: {len(security['threat_indicators'])}"])
        answer = "Recommended controls:\n\n1. Allow only required destination ports and restrict administrative services to trusted management sources.\n2. If a scan indicator exists, rate-limit or deny the observed source only after confirming it is not an approved scanner.\n3. Permit DNS through approved resolvers and investigate flagged domain queries before adding domain blocks.\n4. Prefer encrypted application protocols and log relevant firewall decisions.\n\nThese are general defensive suggestions; this capture does not provide enough context to generate safe, environment-specific firewall commands."
    elif any(token in q for token in ("threat", "summarize", "summary", "risk")):
        refs.append(f"Risk assessment: {security['risk_level']} ({security['risk_score']}/100)")
        refs.extend(str(item.get("title", "Threat indicator")) + ": " + str(item.get("description", "")) for item in security["threat_indicators"][:5])
        refs.extend(f"Anomalous flow {item.get('src_ip')}:{item.get('src_port')} to {item.get('dst_ip')}:{item.get('dst_port')} ({item.get('anomaly_score', 0)}/100)" for item in security["anomalies"][:3])
        listed = "\n".join(f"- **{item.get('title', 'Threat indicator')}:** {item.get('description', '')}" for item in security["threat_indicators"][:5]) or "- No configured heuristic threat indicators were found."
        answer = f"**{security['risk_level']} risk ({security['risk_score']}/100).** {security['risk_summary']}\n\nKey findings:\n{listed}\n\nDNS inspection recorded {dns['total_dns_queries']} queries and {dns['dga_candidates_count']} DGA candidates. Treat these as triage signals and validate against expected network activity."
    else:
        refs.extend([f"Risk: {security['risk_level']} ({security['risk_score']}/100)", f"Packets / flows: {context['file']['packet_count']} / {context['file']['flow_count']}", f"DNS queries: {dns['total_dns_queries']}"])
        answer = f"This capture has a **{security['risk_level']} risk score ({security['risk_score']}/100)**, {security['anomaly_count']} flagged flow anomalies, and {len(security['threat_indicators'])} heuristic threat indicators. It contains {context['file']['packet_count']} packets across {context['file']['flow_count']} flows and {dns['total_dns_queries']} extracted DNS queries. Ask about DNS, cleartext exposure, flagged flows, or recommended controls for a focused review."
    return answer, refs


def _provider_request(provider: str, context: dict, question: str | None = None) -> str:
    env_name, model = PROVIDERS[provider]
    key = os.getenv(env_name)
    if not key:
        raise RuntimeError("Provider key is not configured")
    user_prompt = "Structured capture telemetry (JSON):\n" + json.dumps(context, ensure_ascii=True, separators=(",", ":"))
    if question:
        user_prompt += "\n\nAnalyst question: " + question
    else:
        user_prompt += "\n\nWrite the requested multi-section executive incident report, including risk, protocol integrity, external entities, DNS intelligence, and prioritized defensive actions."
    if provider == "gemini":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={urllib.parse.quote(key)}"
        body = {"systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]}, "contents": [{"role": "user", "parts": [{"text": user_prompt}]}], "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1400}}
        request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    else:
        url = "https://api.groq.com/openai/v1/chat/completions" if provider == "groq" else "https://api.openai.com/v1/chat/completions"
        body = {"model": model, "temperature": 0.2, "max_tokens": 1400, "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_prompt}]}
        request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"}, method="POST")
    with urllib.request.urlopen(request, timeout=18) as response:
        payload = json.loads(response.read(2_000_000).decode("utf-8"))
    if provider == "gemini":
        return payload["candidates"][0]["content"]["parts"][0]["text"].strip()
    return payload["choices"][0]["message"]["content"].strip()


def _select_provider(requested: str) -> str | None:
    if requested == "offline":
        return None
    if requested in PROVIDERS:
        return requested if os.getenv(PROVIDERS[requested][0]) else None
    return next((name for name, (env, _) in PROVIDERS.items() if os.getenv(env)), None)


def generate_summary(analysis: dict, provider: str = "auto") -> dict:
    context = build_telemetry_context(analysis)
    chosen = _select_provider(provider)
    note = ""
    used = "offline_heuristic"
    if chosen:
        try:
            report = _provider_request(chosen, context)
            if report:
                used = chosen
            else:
                raise ValueError("Empty provider response")
        except Exception as exc:  # Network/provider faults must never disable the offline path.
            note = f"Provider request failed ({type(exc).__name__}); no external model response was used."
            report = offline_summary(context, note)
    else:
        report = offline_summary(context)
    return {"summary_markdown": report, "provider_used": used, "generated_at": datetime.now(timezone.utc).isoformat(), "key_takeaways": _takeaways(context)}


def answer_question(analysis: dict, question: str, provider: str = "auto") -> dict:
    context = build_telemetry_context(analysis)
    chosen = _select_provider(provider)
    used = "offline_heuristic"
    if chosen:
        try:
            answer = _provider_request(chosen, context, question)
            if not answer:
                raise ValueError("Empty provider response")
            used = chosen
            refs = [f"Analysis telemetry supplied to {chosen}"]
        except Exception:
            answer, refs = offline_chat(context, question)
    else:
        answer, refs = offline_chat(context, question)
    return {"answer": answer, "provider_used": used, "context_points_referenced": refs}
