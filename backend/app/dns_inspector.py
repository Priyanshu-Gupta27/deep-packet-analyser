"""Capture-local DNS query extraction and domain threat heuristics."""

from collections import defaultdict
import math
import re


SUSPICIOUS_TLDS = {"xyz", "top", "ru", "cc", "buzz", "tk", "work", "click", "cn"}
DYNAMIC_DNS_SUFFIXES = ("duckdns.org", "no-ip.com", "no-ip.org", "ddns.net", "dyndns.org")
_DOMAIN_RE = re.compile(r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$")
_MULTI_LABEL_SUFFIXES = {"co.uk", "org.uk", "com.au", "net.au", "co.nz", "co.jp", "com.br"}


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy (bits per character) for a string."""
    if not value:
        return 0.0
    counts = defaultdict(int)
    for char in value.lower():
        counts[char] += 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _domain(value) -> str:
    candidate = str(value or "").strip().lower().rstrip(".")
    if "://" in candidate:
        candidate = candidate.split("://", 1)[1]
    candidate = candidate.split("/", 1)[0].split(":", 1)[0].strip()
    return candidate if len(candidate) <= 253 and _DOMAIN_RE.fullmatch(candidate) else ""


def _core_domain(domain: str) -> str:
    labels = domain.rstrip(".").split(".")
    if len(labels) < 2:
        return labels[0] if labels else ""
    suffix = ".".join(labels[-2:])
    return labels[-3] if suffix in _MULTI_LABEL_SUFFIXES and len(labels) >= 3 else labels[-2]


def extract_dns_queries(packets) -> list[dict]:
    """Extract DNS query events from the existing parsed packet records."""
    events = []
    for packet in packets or []:
        if not isinstance(packet, dict):
            continue
        src_port, dst_port = packet.get("src_port"), packet.get("dst_port")
        app = str(packet.get("application") or "").casefold()
        host = packet.get("domain_name") or packet.get("query_name") or packet.get("dns_query") or packet.get("host")
        # Do not treat an arbitrary HTTP Host/SNI on port 53 as DNS unless the
        # packet metadata identifies DNS, while accepting port-only records.
        if app != "dns" and src_port != 53 and dst_port != 53 and not any(packet.get(k) for k in ("domain_name", "query_name", "dns_query")):
            continue
        domain = _domain(host)
        if not domain:
            continue
        response_direction = src_port == 53 and dst_port != 53
        query_type = packet.get("query_type") or packet.get("qtype") or "A"
        query_type = str(query_type).upper()
        if query_type not in {"A", "AAAA", "CNAME", "PTR", "TXT", "MX", "NS", "SOA", "SRV", "HTTPS"}:
            query_type = "A"
        events.append({
            "domain": domain,
            "query_type": query_type,
            "client_ip": packet.get("dst_ip", "") if response_direction else packet.get("src_ip", ""),
            "server_ip": packet.get("src_ip", "") if response_direction else packet.get("dst_ip", ""),
            "timestamp": packet.get("timestamp"),
        })
    return events


def analyze_dns(packets) -> dict:
    """Aggregate extracted DNS events and score domains with transparent rules."""
    queries = extract_dns_queries(packets)
    grouped = defaultdict(list)
    for event in queries:
        grouped[event["domain"]].append(event)

    domains = []
    for domain, events in grouped.items():
        core = _core_domain(domain)
        entropy = shannon_entropy(core)
        dga = len(core) > 12 and entropy > 3.8
        tld = domain.rsplit(".", 1)[-1]
        suspicious_tld = tld in SUSPICIOUS_TLDS
        dynamic_dns = any(domain == suffix or domain.endswith("." + suffix) for suffix in DYNAMIC_DNS_SUFFIXES)
        reasons = []
        if dga:
            reasons.append(f"High entropy core domain ({entropy:.2f} bits/character) with {len(core)} characters")
        if suspicious_tld:
            reasons.append(f"Domain uses suspicious TLD .{tld}")
        if dynamic_dns:
            reasons.append("Domain uses a known dynamic DNS provider")
        level = "High Risk" if dga else "Suspicious" if reasons else "Safe"
        domains.append({
            "domain": domain,
            "query_count": len(events),
            "client_ips": sorted({str(event["client_ip"]) for event in events if event["client_ip"]}),
            "server_ips": sorted({str(event["server_ip"]) for event in events if event["server_ip"]}),
            "entropy_score": round(entropy, 2),
            "is_dga_candidate": dga,
            "is_suspicious_tld": suspicious_tld,
            "threat_level": level,
            "threat_reasons": reasons,
        })
    domains.sort(key=lambda row: (row["threat_level"] != "High Risk", row["threat_level"] != "Suspicious", -row["query_count"], row["domain"]))
    return {
        "total_dns_queries": len(queries),
        "unique_domains_count": len(domains),
        "dga_candidates_count": sum(row["is_dga_candidate"] for row in domains),
        "suspicious_tld_count": sum(row["is_suspicious_tld"] for row in domains),
        "domains": domains,
        "queries": queries,
    }
