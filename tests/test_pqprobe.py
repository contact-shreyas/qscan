import socket
import ssl
import struct
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from qscan.scanners import pqprobe
from qscan.scanners.tls import findings_from_result, parse_target, probe_endpoint
from qscan.models import Risk

from .conftest import make_cert


def test_mlkem_encapsulation_key_is_fips203_valid():
    for k, size in ((3, 1184), (4, 1568)):
        ek = pqprobe.mlkem_encapsulation_key(k)
        assert len(ek) == size
        packed = ek[:-32]
        for i in range(0, len(packed), 3):          # ByteDecode12: every coefficient < q
            b0, b1, b2 = packed[i:i + 3]
            assert (b0 | ((b1 & 0x0F) << 8)) < 3329
            assert ((b1 >> 4) | (b2 << 4)) < 3329


@pytest.mark.parametrize("group, size", [("X25519MLKEM768", 1216), ("SecP256r1MLKEM768", 1249),
                                         ("SecP384r1MLKEM1024", 1665), ("x25519", 32), ("secp256r1", 65)])
def test_key_share_sizes(group, size):
    assert len(pqprobe.key_share(group)) == size


def test_client_hello_structure():
    hello = pqprobe.client_hello("example.com", "X25519MLKEM768", pqprobe.SIGALGS_MLDSA)
    assert hello[0] == 0x16 and hello[5] == 0x01                  # handshake record, ClientHello
    assert struct.unpack("!H", hello[3:5])[0] == len(hello) - 5
    assert b"example.com" in hello
    assert struct.pack("!HH", 0x11EC, 1216) in hello               # key_share entry
    assert b"\x09\x05" in hello                                    # mldsa65 signature scheme


def _server_hello(random: bytes, group: int, tls13: bool = True) -> bytes:
    exts = b""
    if tls13:
        exts += struct.pack("!HH", 0x002B, 2) + b"\x03\x04"
        exts += struct.pack("!HH", 0x0033, 2) + struct.pack("!H", group)
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def test_parse_server_hello_variants():
    ok = pqprobe.parse_server_hello(_server_hello(b"\x11" * 32, 0x11EC))
    assert ok.accepted and ok.selected_group == "X25519MLKEM768"
    hrr = pqprobe.parse_server_hello(_server_hello(pqprobe.HRR_RANDOM, 0x001D))
    assert hrr.status == "hrr" and hrr.selected_group == "x25519"
    old = pqprobe.parse_server_hello(_server_hello(b"\x22" * 32, 0, tls13=False))
    assert old.status == "tls12"


@pytest.mark.parametrize("target, expected", [
    ("example.com", ("example.com", 443)), ("example.com:8443", ("example.com", 8443)),
    ("https://example.com:9443/path", ("example.com", 9443)), ("[::1]:8443", ("::1", 8443)),
])
def test_parse_target(target, expected):
    assert parse_target(target) == expected


@pytest.mark.parametrize("bad", ["10.0.0.0/24", "*.example.com"])
def test_parse_target_rejects_ranges(bad):
    with pytest.raises(ValueError):
        parse_target(bad)


@pytest.fixture()
def classical_tls_server(tmp_path):
    """Local TLS 1.2/1.3 server with an ECDSA cert, using whatever OpenSSL Python ships."""
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "c.pem").write_bytes(make_cert(key, "localhost").public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.settimeout(1)
                    s.recv(1)
            except (OSError, ssl.SSLError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    stop.set()
    srv.close()


def test_probe_against_local_classical_server(classical_tls_server):
    port = classical_tls_server
    assert pqprobe.probe("127.0.0.1", port, "x25519").accepted
    hybrid = pqprobe.probe("127.0.0.1", port, "X25519MLKEM768")
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        assert not hybrid.accepted                 # this OpenSSL cannot do ML-KEM: must be refused
    fam = pqprobe.probe_certificate_family("127.0.0.1", port, "x25519")
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        assert fam == {"ML-DSA": False, "classical": True}


def test_tls_findings_for_local_server(classical_tls_server):
    res = probe_endpoint(f"127.0.0.1:{classical_tls_server}", timeout=3)
    assert res.versions["TLS-1.3"] and res.versions["TLS-1.2"]
    found = {f.usage: f for f in findings_from_result(res)}
    assert found["server certificate"].algorithm == "ECDSA-P-256"
    assert found["server certificate"].risk is Risk.QUANTUM_VULNERABLE
    assert "not trusted" in found["server certificate"].detail
    assert found["protocol versions"].risk is Risk.SAFE
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        assert found["TLS key exchange"].risk is Risk.QUANTUM_VULNERABLE


@pytest.mark.network
def test_live_hybrid_support():
    """Cloudflare has served X25519MLKEM768 by default since 2024."""
    assert pqprobe.probe("cloudflare.com", 443, "X25519MLKEM768", timeout=8).accepted
