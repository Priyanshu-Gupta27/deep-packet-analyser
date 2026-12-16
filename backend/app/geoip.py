"""Offline IPv4 tagging for local ranges and selected well-known networks."""
from ipaddress import IPv4Address, IPv4Network, ip_address

KNOWN_NETWORKS = [
    ("8.8.8.8/32", "Google Public DNS"), ("8.8.4.4/32", "Google Public DNS"), ("142.250.0.0/15", "Google LLC"),
    ("157.240.0.0/16", "Meta / Facebook"), ("104.244.42.0/24", "Twitter / X"), ("52.94.0.0/16", "Amazon AWS"),
    ("172.217.0.0/16", "Google LLC"), ("216.239.32.0/19", "Google LLC"),
    ("1.1.1.0/24", "Cloudflare"), ("1.0.0.0/24", "Cloudflare"), ("104.16.0.0/13", "Cloudflare"),
    ("199.16.156.0/22", "Twitter / X"),
    ("3.0.0.0/8", "Amazon AWS"), ("18.0.0.0/8", "Amazon AWS"), ("52.0.0.0/8", "Amazon AWS"),
    ("23.0.0.0/8", "Akamai CDN"), ("151.101.0.0/16", "Fastly CDN"),
]
_KNOWN = [(IPv4Network(network), org) for network, org in KNOWN_NETWORKS]
_LOCAL = [IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]


def enrich_ip(value):
    try:
        address = ip_address(str(value))
        if not isinstance(address, IPv4Address):
            raise ValueError("IPv4 address required")
    except ValueError:
        return {"ip": str(value or ""), "is_private": False, "category": "Unknown", "country_code": "", "country_name": "Unknown", "flag_emoji": "❔", "organization": "Unknown"}
    if address.is_loopback:
        return {"ip": str(address), "is_private": address.is_private, "category": "Loopback", "country_code": "LAN", "country_name": "Local host", "flag_emoji": "\U0001F512", "organization": "Loopback"}
    if address.is_multicast:
        return {"ip": str(address), "is_private": address.is_private, "category": "Multicast", "country_code": "GLOBAL", "country_name": "Multicast", "flag_emoji": "\U0001F310", "organization": "Multicast network"}
    if address.is_private or address.is_link_local or address.is_unspecified:
        return {"ip": str(address), "is_private": address.is_private, "category": "Private Network", "country_code": "LAN", "country_name": "Local Area Network", "flag_emoji": "\U0001F512", "organization": "Local Network"}
    if not address.is_global:
        return {"ip": str(address), "is_private": address.is_private, "category": "Private Network", "country_code": "GLOBAL", "country_name": "Special-use address", "flag_emoji": "\U0001F512", "organization": "Special-use network"}
    org = next((name for network, name in _KNOWN if address in network), "Public WAN")
    us = org != "Public WAN"
    return {"ip": str(address), "is_private": address.is_private, "category": "Public / Internet", "country_code": "US" if us else "GLOBAL", "country_name": "United States" if us else "Global / Internet", "flag_emoji": "\U0001F1FA\U0001F1F8" if us else "\U0001F310", "organization": org}
