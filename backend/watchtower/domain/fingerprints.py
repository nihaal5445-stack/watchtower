"""Fingerprint rules: which product (and version) is running, and what the
host is for. Pure functions over observed facts; no I/O.

Confidence
  high    the product states its own name AND version (e.g. X-Jenkins: 2.426.2)
  medium  product identified, version from a weaker source or absent
  low     only inferred from a port or a hostname word
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

CONF_RANK = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class SoftwareHit:
    product: str
    version: str | None
    confidence: str
    source: str           # 'header', 'title', 'path', 'cpe', 'port', 'cpe via ip'
    detail: str
    distro: str | None = None   # e.g. 'ubuntu': a distro build may carry backported fixes


@dataclass(frozen=True)
class HeaderRule:
    product: str
    header: str
    pattern: str          # regex; group 1 = version if present


@dataclass(frozen=True)
class TextRule:
    product: str
    where: str            # 'title' | 'path' | 'body'
    pattern: str


HEADER_RULES = [
    HeaderRule("jenkins", "x-jenkins", r"^\s*([\d.]+)"),
    HeaderRule("cleo", "server", r"Cleo (?:VLTrader|Harmony|LexiCom)/([\d.]+)"),
    HeaderRule("nginx", "server", r"nginx/([\d.]+)"),
    HeaderRule("nginx", "server", r"^nginx$"),
    HeaderRule("apache_httpd", "server", r"Apache/([\d.]+)"),
    HeaderRule("microsoft_iis", "server", r"Microsoft-IIS/([\d.]+)"),
    HeaderRule("grafana", "x-grafana-version", r"([\d.]+)"),
]

TEXT_RULES = [
    TextRule("ivanti_connect_secure", "path", r"^/dana-na/"),
    TextRule("ivanti_connect_secure", "title", r"Ivanti Connect Secure|Pulse Connect Secure"),
    TextRule("paloalto_globalprotect", "path", r"^/global-protect/"),
    TextRule("fortinet_sslvpn", "path", r"^/remote/login"),
    TextRule("citrix_netscaler", "path", r"^/(vpn/index\.html|logon/LogonPoint/)"),
    TextRule("moveit_transfer", "title", r"MOVEit Transfer"),
    TextRule("goanywhere_mft", "path", r"^/goanywhere/"),
    TextRule("jenkins", "title", r"Dashboard \[Jenkins\]|Sign in \[Jenkins\]"),
    TextRule("grafana", "title", r"^Grafana"),
    TextRule("kibana", "title", r"^Kibana"),
    TextRule("swagger_ui", "title", r"Swagger UI"),
]

# CPE vendor:product -> normalised product
CPE_PRODUCTS = {
    ("jenkins", "jenkins"): "jenkins",
    ("cleo", "vltrader"): "cleo", ("cleo", "harmony"): "cleo", ("cleo", "lexicom"): "cleo",
    ("ivanti", "connect_secure"): "ivanti_connect_secure",
    ("grafana", "grafana"): "grafana",
    ("elastic", "elasticsearch"): "elasticsearch",
    ("nginx", "nginx"): "nginx", ("f5", "nginx"): "nginx",
    ("apache", "http_server"): "apache_httpd",
    ("progress", "moveit_transfer"): "moveit_transfer",
    ("microsoft", "windows"): "windows",
}

# Ports that indicate a service class even without a product
PORT_SERVICES = {
    3389: "rdp", 5900: "vnc", 23: "telnet", 22: "ssh",
    9200: "elasticsearch", 27017: "mongodb", 6379: "redis", 3306: "mysql", 5432: "postgresql", 1433: "mssql",
    11211: "memcached", 2375: "docker_api", 6443: "kubernetes_api",
}
REMOTE_ADMIN_PORTS = {3389, 5900, 23}
DATABASE_PORTS = {9200, 27017, 6379, 3306, 5432, 1433, 11211}

ADMIN_PRODUCTS = {"grafana", "kibana", "jenkins"}
FILE_TRANSFER = {"cleo", "moveit_transfer", "goanywhere_mft"}
REMOTE_ACCESS = {"ivanti_connect_secure", "paloalto_globalprotect", "fortinet_sslvpn", "citrix_netscaler"}


def parse_cpe(cpe: str) -> tuple[str, str | None] | None:
    """'cpe:/a:jenkins:jenkins:2.426.2' or 'cpe:2.3:a:jenkins:jenkins:2.426.2:...' -> ('jenkins', '2.426.2')."""
    parts = cpe.split(":")
    if parts[:2] == ["cpe", "2.3"]:
        parts = ["cpe", "/" + parts[2]] + parts[3:]
    if len(parts) < 4:
        return None
    vendor, product = parts[2], parts[3]
    version = parts[4] if len(parts) > 4 and parts[4] not in ("", "*", "-") else None
    name = CPE_PRODUCTS.get((vendor, product))
    return (name, version) if name else None


def from_headers(headers: dict[str, str]) -> list[SoftwareHit]:
    h = {k.lower(): v for k, v in headers.items()}
    hits = []
    for r in HEADER_RULES:
        value = h.get(r.header)
        if value is None:
            continue
        m = re.search(r.pattern, value)
        if m:
            version = m.group(1) if m.groups() else None
            d = re.search(r"\((Ubuntu|Debian|Red Hat|CentOS|Rocky|AlmaLinux|Amazon Linux)", value, re.I)
            hits.append(SoftwareHit(r.product, version, "high" if version else "medium", "header",
                                    f"{r.header}: {value}", d.group(1).lower() if d else None))
    return hits


def from_text(title: str | None, path: str | None) -> list[SoftwareHit]:
    hits = []
    for r in TEXT_RULES:
        value = title if r.where == "title" else path
        if value and re.search(r.pattern, value):
            hits.append(SoftwareHit(r.product, None, "medium", r.where, f"{r.where}: {value}"))
    return hits


def from_scan(cpes: list[str], ports: list[int], via_ip: bool = False) -> list[SoftwareHit]:
    hits = []
    for c in cpes:
        parsed = parse_cpe(c)
        if parsed:
            hits.append(SoftwareHit(parsed[0], parsed[1], "medium" if not via_ip else "low",
                                    "cpe via ip" if via_ip else "cpe", c))
    for p in ports:
        if p in PORT_SERVICES:
            hits.append(SoftwareHit(PORT_SERVICES[p], None, "low", "port", f"port {p} open"))
    return hits


def merge(hits: list[SoftwareHit]) -> dict[str, SoftwareHit]:
    """One entry per product: highest confidence wins; a version from any source is kept."""
    best: dict[str, SoftwareHit] = {}
    for h in hits:
        cur = best.get(h.product)
        if cur is None or CONF_RANK[h.confidence] > CONF_RANK[cur.confidence]:
            if cur and cur.version and not h.version:
                h = SoftwareHit(h.product, cur.version, h.confidence, h.source, h.detail, h.distro or cur.distro)
            best[h.product] = h
        elif cur.version is None and h.version:
            best[h.product] = SoftwareHit(cur.product, h.version, cur.confidence, cur.source,
                                          cur.detail + f"; version from {h.source}", cur.distro or h.distro)
    return best


# ---- environment and function -------------------------------------------

NON_PROD_TOKENS = {"uat", "dev", "test", "tst", "qa", "sit", "stage", "staging", "stg", "preprod",
                   "pre", "sandbox", "sbx", "perf", "pilot", "poc", "demo-env", "beta"}

FUNCTION_TOKENS: list[tuple[set[str], str]] = [
    ({"netbanking", "ibank", "ib", "login", "onlinebanking", "retail-login"}, "login portal"),
    ({"sso", "idp", "auth", "adfs", "okta"}, "identity portal"),
    ({"loan", "loans", "lending"}, "loan application"),
    ({"api", "apis", "gateway", "apigw"}, "api gateway"),
    ({"mail", "smtp", "mx", "webmail", "owa", "autodiscover"}, "mail"),
    ({"vpn", "remote", "ra", "citrix"}, "remote access"),
    ({"mft", "sftp", "ftp", "filetransfer"}, "file transfer"),
    ({"status"}, "status page"),
    ({"static", "cdn", "assets", "img", "media"}, "static content"),
    ({"www", "careers", "offers", "promo", "about"}, "marketing site"),
]


def tokens(host: str) -> set[str]:
    labels = host.lower().split(".")
    out = set(labels)
    for lab in labels:
        out |= set(re.split(r"[-_\d]+", lab))
    return {t for t in out if t}


def environment(host: str) -> str:
    return "non_production" if tokens(host) & NON_PROD_TOKENS else "production"


@dataclass
class FunctionGuess:
    label: str
    why: str


def function_of(host: str, products: set[str], redirect_to_seed: bool, is_apex: bool,
                resolves: bool = True) -> FunctionGuess:
    if not resolves:
        return FunctionGuess("unknown", "name does not resolve: nothing to observe")
    if redirect_to_seed:
        return FunctionGuess("redirect", "redirects to the current domain")
    if products & ADMIN_PRODUCTS - {"jenkins"}:
        return FunctionGuess("admin dashboard", f"runs {sorted(products & ADMIN_PRODUCTS)[0]}")
    if products & FILE_TRANSFER:
        return FunctionGuess("file transfer", f"runs {sorted(products & FILE_TRANSFER)[0]}")
    if products & REMOTE_ACCESS:
        return FunctionGuess("remote access", f"runs {sorted(products & REMOTE_ACCESS)[0]}")
    if "jenkins" in products:
        return FunctionGuess("build server", "runs jenkins")
    t = tokens(host)
    for words, label in FUNCTION_TOKENS:
        if t & words:
            return FunctionGuess(label, f"hostname word '{sorted(t & words)[0]}'")
    if "swagger_ui" in products:
        return FunctionGuess("api gateway", "serves Swagger API docs")
    if t & NON_PROD_TOKENS:
        return FunctionGuess("test environment", f"hostname word '{sorted(t & NON_PROD_TOKENS)[0]}'")
    if is_apex:
        return FunctionGuess("marketing site", "root domain")
    return FunctionGuess("unknown", "no rule matched; an AI suggestion may be shown separately")


@dataclass
class Exposure:
    kind: str
    why: str
    evidence: list[str] = field(default_factory=list)


def exposures(*, env: str, products: set[str], ports: list[int], legacy_serving: bool,
              resolves: bool) -> list[Exposure]:
    out = []
    if env == "non_production" and resolves:
        out.append(Exposure("non_production_exposed", "test/staging system reachable from the internet"))
    if "swagger_ui" in products:
        out.append(Exposure("exposed_api_docs", "Swagger API documentation is public"))
    if products & {"grafana", "kibana"}:
        out.append(Exposure("exposed_admin_panel", f"{sorted(products & {'grafana', 'kibana'})[0]} login reachable"))
    if set(ports) & REMOTE_ADMIN_PORTS:
        out.append(Exposure("exposed_remote_admin", f"port {sorted(set(ports) & REMOTE_ADMIN_PORTS)[0]} open"))
    if set(ports) & DATABASE_PORTS:
        out.append(Exposure("exposed_database", f"port {sorted(set(ports) & DATABASE_PORTS)[0]} open"))
    if legacy_serving:
        out.append(Exposure("legacy_still_serving", "old-domain host serves content instead of redirecting"))
    return out
