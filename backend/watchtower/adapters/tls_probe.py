"""Scope-gated TLS probe (ACTIVE): what a browser would see when it connects.

Three short connections per host, each a normal TLS ClientHello and nothing more:
  1. an ordinary handshake (Python ssl) for the protocol version, cipher and certificate;
  2. a TLS 1.3 ClientHello offering ONLY the hybrid post-quantum group X25519MLKEM768;
  3. a TLS 1.3 ClientHello offering ONLY P-384 (CERT-In's interim curve).
For 2 and 3 we read which group the server's ServerHello picks and hang up: no keys
are derived, no application data is sent. OpenSSL 3.0 cannot speak ML-KEM, so these
two hellos are built by hand. The key shares are well-formed (an ML-KEM-768
encapsulation key with every coefficient below q, a real P-384 point) so a server
that supports the group answers normally instead of rejecting a malformed share.

Runs only for hosts inside an approved scope; the pipeline checks that first and
this adapter refuses on its own as a second guard.
"""
from __future__ import annotations

import os
import secrets
import socket
import ssl
import struct
from datetime import datetime, timezone
from typing import Callable, Iterable

from ..net import SourceUnavailable
from ..ports import Observation

X25519MLKEM768 = 0x11EC
SECP384R1 = 0x0018
GROUP_NAMES = {X25519MLKEM768: "X25519MLKEM768", SECP384R1: "secp384r1", 0x001D: "x25519", 0x0017: "secp256r1"}
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
TIMEOUT = 6.0


# ---- hand-built ClientHello ------------------------------------------------------
def mlkem768_encaps_key() -> bytes:
    """A valid-format ML-KEM-768 encapsulation key: 768 coefficients < 3329, 12 bits each, then rho."""
    coeffs = [secrets.randbelow(3329) for _ in range(768)]
    out = bytearray()
    for i in range(0, 768, 2):
        a, b = coeffs[i], coeffs[i + 1]
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out) + os.urandom(32)          # 1152 + 32 = 1184 bytes


def key_share_for(group: int) -> bytes:
    if group == X25519MLKEM768:                 # ML-KEM part first, then X25519 (draft-ietf-tls-ecdhe-mlkem)
        from cryptography.hazmat.primitives.asymmetric import x25519
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        x = x25519.X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return mlkem768_encaps_key() + x
    if group == SECP384R1:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        k = ec.generate_private_key(ec.SECP384R1())
        return k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    raise ValueError(f"no key share builder for group {group:#x}")


def _ext(t: int, body: bytes) -> bytes:
    return struct.pack("!HH", t, len(body)) + body


def _v16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def client_hello(host: str, group: int) -> bytes:
    name = host.encode("idna")
    exts = b"".join([
        _ext(0x0000, _v16(b"\x00" + _v16(name))),                                   # server_name
        _ext(0x000A, _v16(struct.pack("!H", group))),                               # supported_groups
        _ext(0x000D, _v16(struct.pack("!7H", 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501))),
        _ext(0x002B, b"\x02\x03\x04"),                                               # supported_versions: 1.3
        _ext(0x002D, b"\x01\x01"),                                                   # psk_key_exchange_modes
        _ext(0x0033, _v16(struct.pack("!H", group) + _v16(key_share_for(group)))),   # key_share
    ])
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + _v16(struct.pack("!3H", 0x1301, 0x1302, 0x1303)) + b"\x01\x00" + _v16(exts))
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + _v16(hs)


def parse_server_reply(data: bytes) -> dict:
    """What the first record says: the group the ServerHello picked, a HelloRetryRequest, or an alert."""
    if len(data) < 5:
        return {"result": "no_reply"}
    ctype = data[0]
    if ctype == 21:
        return {"result": "alert", "alert": data[6] if len(data) > 6 else None}
    if ctype != 22 or len(data) < 9 or data[5] != 2:
        return {"result": "unexpected"}
    p = 9                                       # handshake header ends at 5 + 4
    version = data[p:p + 2]
    random = data[p + 2:p + 34]
    p += 34
    sid_len = data[p]
    p += 1 + sid_len + 2 + 1                    # session id, cipher suite, compression
    if p + 2 > len(data):
        return {"result": "tls12", "version": version.hex()}
    ext_total = struct.unpack("!H", data[p:p + 2])[0]
    p += 2
    end = min(p + ext_total, len(data))
    group, selected_version = None, None
    while p + 4 <= end:
        t, ln = struct.unpack("!HH", data[p:p + 4])
        val = data[p + 4:p + 4 + ln]
        if t == 0x0033 and len(val) >= 2:
            group = struct.unpack("!H", val[:2])[0]
        if t == 0x002B and len(val) == 2:
            selected_version = struct.unpack("!H", val)[0]
        p += 4 + ln
    if selected_version != 0x0304:
        return {"result": "tls12", "version": version.hex()}
    if random == HRR_RANDOM:
        return {"result": "hello_retry", "group": group}
    return {"result": "server_hello", "group": group}


def _recv_record(sock: socket.socket) -> bytes:
    buf = b""
    while len(buf) < 5:
        chunk = sock.recv(5 - len(buf))
        if not chunk:
            return buf
        buf += chunk
    need = struct.unpack("!H", buf[3:5])[0]
    while len(buf) < 5 + need:
        chunk = sock.recv(5 + need - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def offer_group(host: str, group: int, port: int = 443, ip: str | None = None) -> dict:
    with socket.create_connection((ip or host, port), timeout=TIMEOUT) as s:
        s.sendall(client_hello(host, group))
        reply = parse_server_reply(_recv_record(s))
    reply["accepted"] = reply.get("result") == "server_hello" and reply.get("group") == group
    return reply


# ---- ordinary handshake ------------------------------------------------------------
def describe_cert(der: bytes) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    c = x509.load_der_x509_certificate(der)
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        key = f"RSA {k.key_size}"
    elif isinstance(k, ec.EllipticCurvePublicKey):
        key = {"secp256r1": "ECDSA P-256", "secp384r1": "ECDSA P-384", "secp521r1": "ECDSA P-521"}.get(
            k.curve.name, f"ECDSA {k.curve.name}")
    elif isinstance(k, ed25519.Ed25519PublicKey):
        key = "Ed25519"
    else:
        key = type(k).__name__
    sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else "none"
    return {"cert_key": key, "cert_sig_hash": sig,
            "cert_not_after": c.not_valid_after_utc.isoformat(timespec="seconds")}


def ordinary_handshake(host: str, port: int = 443, ip: str | None = None) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False                  # we are describing the server, not trusting it
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip or host, port), timeout=TIMEOUT) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            out = {"version": s.version(), "cipher": s.cipher()[0]}
            der = s.getpeercert(binary_form=True)
    if der:
        out.update(describe_cert(der))
    return out


class TlsProbe:
    def __init__(self, allowed: Callable[[str], bool]) -> None:
        self.allowed = allowed

    def inspect(self, host: str) -> Iterable[Observation]:
        if not self.allowed(host):
            raise PermissionError(f"{host} is outside the approved active-check scope")
        now = datetime.now(timezone.utc)
        try:
            info = ordinary_handshake(host)
        except (OSError, ssl.SSLError) as e:
            raise SourceUnavailable(f"tls {host}: {e}") from e
        info["pq_hybrid"] = None
        info["p384"] = None
        if info["version"] == "TLSv1.3":
            for key, group in (("pq_hybrid", X25519MLKEM768), ("p384", SECP384R1)):
                try:
                    info[key] = offer_group(host, group)["accepted"]
                except OSError:
                    info[key] = None            # unknown, not "no"
        return [Observation("tls-probe", host, "tls_handshake", info, now)]
