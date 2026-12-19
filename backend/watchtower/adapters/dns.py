"""DNS resolution. Ordinary lookups through a public resolver, which is how
every browser finds a site; it reads DNS records and sends nothing to the
target's web servers."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from ..ports import Observation


class SystemResolver:
    """Uses dnspython when installed (needed for CNAME/TXT/MX); stdlib fallback for A/AAAA."""

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 5.0) -> None:
        self.timeout = timeout
        try:
            import dns.resolver  # type: ignore

            self._r = dns.resolver.Resolver()
            if nameservers:
                self._r.nameservers = nameservers
            self._r.lifetime = timeout
        except ImportError:
            self._r = None

    def resolve(self, name: str) -> Iterable[Observation]:
        now = datetime.now(timezone.utc)
        if self._r is None:
            return self._stdlib(name, now)
        import dns.exception
        import dns.resolver

        out: list[Observation] = []
        try:
            ans = self._r.resolve(name, "CNAME")
            out.append(Observation("dns", name, "dns_cname", {"target": str(ans[0].target).rstrip(".").lower()}, now))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
            pass
        try:
            ips = sorted(r.address for r in self._r.resolve(name, "A"))
            out.append(Observation("dns", name, "dns_a", {"ips": ips}, now))
        except dns.resolver.NXDOMAIN:
            out.append(Observation("dns", name, "dns_nxdomain", {}, now))
        except (dns.resolver.NoAnswer, dns.exception.Timeout, dns.resolver.NoNameservers):
            if not out:
                out.append(Observation("dns", name, "dns_no_answer", {}, now))
        return out

    def records(self, name: str) -> Iterable[Observation]:
        """TXT and MX for a domain: vendor clues (SPF includes, verification tokens, mail providers)."""
        now = datetime.now(timezone.utc)
        if self._r is None:
            return []
        import dns.exception
        import dns.resolver

        out: list[Observation] = []
        try:
            txt = [b"".join(r.strings).decode("utf-8", "replace") for r in self._r.resolve(name, "TXT")]
            out.append(Observation("dns", name, "dns_txt", {"values": txt}, now))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
            pass
        try:
            raw = [str(r.exchange).rstrip(".").lower() for r in self._r.resolve(name, "MX")]
            mx = sorted(h for h in raw if h)
            # RFC 7505 "null MX" (a single '.') means: this domain accepts no email.
            out.append(Observation("dns", name, "dns_mx", {"hosts": mx, "null_mx": bool(raw) and not mx}, now))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
            pass
        return out

    @staticmethod
    def _stdlib(name: str, now: datetime) -> list[Observation]:
        import socket

        try:
            infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
            ips = sorted({i[4][0] for i in infos if ":" not in i[4][0]})
            return [Observation("dns", name, "dns_a", {"ips": ips}, now)]
        except socket.gaierror:
            return [Observation("dns", name, "dns_nxdomain", {}, now)]
