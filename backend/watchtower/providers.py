"""Who runs a network: known CDN, cloud, data-centre and ISP providers,
and organisation-name normalisation.

A bank host sitting behind Akamai is normal: the IP belongs to the CDN, not
to a suspicious third party. Labelling it "operated by Akamai" would flood
the dashboard with noise. So known providers get a neutral "hosted on" label;
only unknown organisations are flagged as third-party machines to review.
"""
from __future__ import annotations

import re

# (match token in normalised org name, display name, category)
KNOWN_NETWORKS: list[tuple[str, str, str]] = [
    ("akamai", "Akamai", "cdn"),
    ("cloudflare", "Cloudflare", "cdn"),
    ("fastly", "Fastly", "cdn"),
    ("incapsula", "Imperva", "cdn"),
    ("imperva", "Imperva", "cdn"),
    ("edgecast", "Edgio", "cdn"),
    ("cdnetworks", "CDNetworks", "cdn"),
    ("amazon", "AWS", "cloud"),
    ("aws", "AWS", "cloud"),
    ("microsoft", "Microsoft Azure", "cloud"),
    ("google", "Google Cloud", "cloud"),
    ("oracle", "Oracle Cloud", "cloud"),
    ("alibaba", "Alibaba Cloud", "cloud"),
    ("digitalocean", "DigitalOcean", "cloud"),
    ("sify", "Sify", "datacentre"),
    ("ctrls", "CtrlS", "datacentre"),
    ("netmagic", "NTT Netmagic", "datacentre"),
    ("yotta", "Yotta", "datacentre"),
    ("tata communications", "Tata Communications", "isp"),
    ("bharti airtel", "Airtel", "isp"),
    ("reliance jio", "Jio", "isp"),
]

_SUFFIXES = {"limited", "ltd", "pvt", "private", "inc", "incorporated", "llc", "llp", "co", "corp",
             "corporation", "company", "plc", "gmbh", "sa", "the"}


def normalise_org(name: str | None) -> str:
    """'EXAMPLE BANK LIMITED' and 'Example Bank Ltd.' -> 'example bank'."""
    if not name:
        return ""
    words = re.sub(r"[^a-z0-9 ]+", " ", name.lower()).split()
    return " ".join(w for w in words if w not in _SUFFIXES)


def classify_network(org: str | None) -> tuple[str, str] | None:
    """Returns (display name, category) for a known provider, else None."""
    n = normalise_org(org)
    if not n:
        return None
    for token, display, category in KNOWN_NETWORKS:
        if token in n:
            return display, category
    return None
