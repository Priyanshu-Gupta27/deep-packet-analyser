from app.geoip import enrich_ip


def test_rfc1918_and_special_ipv4_classification():
    for address in ("10.1.2.3", "172.16.0.1", "192.168.1.1"):
        result = enrich_ip(address)
        assert result["is_private"] is True
        assert result["category"] == "Private Network"
        assert result["organization"] == "Local Network"
    assert enrich_ip("127.0.0.1")["category"] == "Loopback"
    assert enrich_ip("169.254.1.2")["is_private"] is True
    assert enrich_ip("224.0.0.1")["category"] == "Multicast"


def test_known_public_and_graceful_fallback():
    dns = enrich_ip("8.8.8.8")
    assert dns["organization"] == "Google Public DNS"
    assert dns["country_code"] == "US" and dns["flag_emoji"] == "🇺🇸"
    google = enrich_ip("142.250.10.1")
    assert google["organization"] == "Google LLC" and google["category"] == "Public / Internet"
    assert enrich_ip("157.240.1.1")["organization"] == "Meta / Facebook"
    assert enrich_ip("104.244.42.1")["organization"] == "Twitter / X"
    assert enrich_ip("52.94.1.1")["organization"] == "Amazon AWS"
    assert enrich_ip("1.1.1.1")["organization"] == "Cloudflare"
    result = enrich_ip("9.9.9.9")
    assert result["category"] == "Public / Internet"
    assert result["organization"] == "Public WAN"
    assert enrich_ip("bad-ip")["category"] == "Unknown"
