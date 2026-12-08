"""Raw TLS 1.3 ClientHello probes, independent of the local OpenSSL version.

Two questions are answered without completing a handshake:

1. Key exchange: does the server accept a given (hybrid) group?
   The ClientHello offers exactly one group with a well-formed key share.
     ServerHello whose key_share uses that group -> accepted
     HelloRetryRequest asking for another group  -> not accepted
     handshake_failure / illegal_parameter alert -> not accepted

2. Certificate type: which signature schemes can the server's certificate
   produce? In TLS 1.3 the server picks its certificate before ServerHello,
   so offering only ML-DSA schemes (or only classical ones) and seeing whether
   the server answers or aborts reveals the certificate family even though the
   certificate itself is encrypted.

Key shares are structurally valid so that servers perform the normal checks:
ML-KEM encapsulation keys are 12-bit packed polynomials with every
coefficient < q = 3329 plus a 32-byte seed (FIPS 203 input check), and EC
points are real points generated with `cryptography`.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# IANA TLS Supported Groups
GROUPS: dict[str, int] = {
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "SecP384r1MLKEM1024": 0x11ED,
    "X25519Kyber768Draft00": 0x6399,
    "x25519": 0x001D,
    "secp256r1": 0x0017,
    "secp384r1": 0x0018,
}
GROUP_NAMES = {v: k for k, v in GROUPS.items()}
HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")

# TLS SignatureScheme codepoints
SIGALGS_CLASSICAL = [
    0x0403, 0x0503, 0x0603,          # ecdsa_secp256r1/384r1/521r1
    0x0804, 0x0805, 0x0806,          # rsa_pss_rsae_sha256/384/512
    0x0401, 0x0501, 0x0601,          # rsa_pkcs1_sha256/384/512
    0x0807, 0x0808,                  # ed25519, ed448
]
SIGALGS_MLDSA = [0x0904, 0x0905, 0x0906]  # mldsa44, mldsa65, mldsa87 (draft-ietf-tls-mldsa)

# SHA-256("HelloRetryRequest"), RFC 8446 section 4.1.3
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

ALERTS = {
    40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 109: "missing_extension", 112: "unrecognized_name",
}


@dataclass
class ProbeResult:
    status: str                 # accepted | hrr | alert | tls12 | error
    selected_group: str | None = None
    detail: str = ""

    @property
    def accepted(self) -> bool:
        return self.status == "accepted"


# ---------------------------------------------------------------------------
# key shares
# ---------------------------------------------------------------------------
def mlkem_encapsulation_key(k: int) -> bytes:
    """A FIPS 203-valid encapsulation key: ByteEncode12 of k*256 coefficients < 3329, then rho."""
    out = bytearray()
    for _ in range(k * 128):
        a, b = secrets.randbelow(3329), secrets.randbelow(3329)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + secrets.token_bytes(32)


def _x25519() -> bytes:
    return x25519.X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _ec_point(curve: ec.EllipticCurve) -> bytes:
    return ec.generate_private_key(curve).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def key_share(group: str) -> bytes:
    if group == "X25519MLKEM768":          # ML-KEM first, then X25519 (draft-ietf-tls-ecdhe-mlkem)
        return mlkem_encapsulation_key(3) + _x25519()
    if group == "SecP256r1MLKEM768":       # ECDH first, then ML-KEM
        return _ec_point(ec.SECP256R1()) + mlkem_encapsulation_key(3)
    if group == "SecP384r1MLKEM1024":
        return _ec_point(ec.SECP384R1()) + mlkem_encapsulation_key(4)
    if group == "X25519Kyber768Draft00":
        return _x25519() + mlkem_encapsulation_key(3)
    if group == "x25519":
        return _x25519()
    if group == "secp256r1":
        return _ec_point(ec.SECP256R1())
    if group == "secp384r1":
        return _ec_point(ec.SECP384R1())
    raise ValueError(f"unsupported group {group}")


# ---------------------------------------------------------------------------
# ClientHello
# ---------------------------------------------------------------------------
def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _u16_list(values: list[int]) -> bytes:
    data = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(data)) + data


def client_hello(server_name: str | None, group: str, sigalgs: list[int]) -> bytes:
    gid = GROUPS[group]
    share = key_share(group)
    exts = b""
    if server_name:
        name = server_name.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)           # server_name
    exts += _ext(0x000A, _u16_list([gid]))                                     # supported_groups
    exts += _ext(0x000D, _u16_list(sigalgs))                                   # signature_algorithms
    exts += _ext(0x002B, b"\x02\x03\x04")                                      # supported_versions: TLS 1.3
    exts += _ext(0x002D, b"\x01\x01")                                          # psk_key_exchange_modes
    ks = struct.pack("!HH", gid, len(share)) + share
    exts += _ext(0x0033, struct.pack("!H", len(ks)) + ks)                      # key_share
    alpn = b"\x08http/1.1"
    exts += _ext(0x0010, struct.pack("!H", len(alpn)) + alpn)                  # ALPN

    body = (
        b"\x03\x03" + secrets.token_bytes(32)                                  # legacy_version, random
        + b"\x20" + secrets.token_bytes(32)                                    # legacy_session_id
        + _u16_list([0x1301, 0x1302, 0x1303])                                  # TLS 1.3 cipher suites
        + b"\x01\x00"                                                          # compression: null
        + struct.pack("!H", len(exts)) + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


# ---------------------------------------------------------------------------
# response parsing
# ---------------------------------------------------------------------------
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _read_first_message(sock: socket.socket) -> tuple[str, bytes]:
    """Return ("alert", payload) or ("handshake", first handshake message)."""
    hs = b""
    while True:
        ctype, _ver, length = struct.unpack("!BHH", _recv_exact(sock, 5))
        payload = _recv_exact(sock, length)
        if ctype == 0x15:
            return "alert", payload
        if ctype != 0x16:
            raise ConnectionError(f"unexpected record type {ctype}")
        hs += payload
        if len(hs) >= 4:
            msg_len = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + msg_len:
                return "handshake", hs[: 4 + msg_len]


def parse_server_hello(msg: bytes) -> ProbeResult:
    if msg[0] != 0x02:
        return ProbeResult("error", detail=f"unexpected handshake type {msg[0]}")
    body = msg[4:]
    random = body[2:34]
    sid_len = body[34]
    pos = 35 + sid_len + 2 + 1                       # session id, cipher suite, compression
    if pos + 2 > len(body):                          # no extensions -> TLS 1.2 or older
        return ProbeResult("tls12", detail="server answered without TLS 1.3 extensions")
    ext_total = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    end = pos + ext_total
    group = None
    tls13 = False
    while pos + 4 <= end:
        etype, elen = struct.unpack("!HH", body[pos:pos + 4])
        edata = body[pos + 4:pos + 4 + elen]
        if etype == 0x002B and edata == b"\x03\x04":
            tls13 = True
        elif etype == 0x0033 and len(edata) >= 2:
            group = struct.unpack("!H", edata[:2])[0]
        pos += 4 + elen
    if not tls13:
        return ProbeResult("tls12", detail="server negotiated TLS 1.2 or older")
    name = GROUP_NAMES.get(group, f"0x{group:04x}") if group is not None else None
    if random == HRR_RANDOM:
        return ProbeResult("hrr", selected_group=name, detail=f"HelloRetryRequest for {name}")
    return ProbeResult("accepted", selected_group=name)


def probe(host: str, port: int, group: str, *, sigalgs: list[int] | None = None, timeout: float = 5.0) -> ProbeResult:
    try:
        ipaddress.ip_address(host)
        sni = None                                   # SNI must not carry an IP address
    except ValueError:
        sni = host
    hello = client_hello(sni, group, sigalgs if sigalgs is not None else SIGALGS_CLASSICAL + SIGALGS_MLDSA)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            kind, payload = _read_first_message(sock)
    except (OSError, ConnectionError) as exc:
        return ProbeResult("error", detail=str(exc) or type(exc).__name__)
    if kind == "alert":
        desc = payload[1] if len(payload) > 1 else -1
        return ProbeResult("alert", detail=f"alert {ALERTS.get(desc, desc)}")
    return parse_server_hello(payload)


def probe_groups(host: str, port: int, groups: tuple[str, ...] = (*HYBRID_GROUPS, "x25519", "secp256r1"), timeout: float = 5.0) -> dict[str, ProbeResult]:
    return {g: probe(host, port, g, timeout=timeout) for g in groups}


def probe_certificate_family(host: str, port: int, group: str, timeout: float = 5.0) -> dict[str, bool]:
    """Which signature families can the server's certificate satisfy? Uses a group known to be accepted."""
    return {
        "ML-DSA": probe(host, port, group, sigalgs=SIGALGS_MLDSA, timeout=timeout).accepted,
        "classical": probe(host, port, group, sigalgs=SIGALGS_CLASSICAL, timeout=timeout).accepted,
    }
