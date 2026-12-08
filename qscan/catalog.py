"""Algorithm catalog: classifies an algorithm name into a quantum-risk class.

References
  * FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), August 2024
  * NIST IR 8547 (initial public draft, Nov 2024): transition of quantum-vulnerable
    public-key algorithms - deprecated after 2030, disallowed after 2035
  * NIST PQC security categories 1-5 (used for nistQuantumSecurityLevel; 0 = quantum-vulnerable)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Risk

REC_KEX = (
    "Key exchange is the most urgent item ('harvest now, decrypt later'). Enable the hybrid "
    "X25519MLKEM768 TLS group now (OpenSSL 3.5+, BoringSSL, Go 1.24+), then move to ML-KEM (FIPS 203)."
)
REC_SIG = (
    "Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Start with internal PKI and code signing, "
    "keep algorithms configurable. NIST IR 8547 (draft) deprecates RSA/ECC after 2030 and disallows them after 2035."
)
REC_PKE = "RSA encryption / key transport is quantum-vulnerable. Replace with ML-KEM (FIPS 203) based key establishment."
REC_HASH_BROKEN = "Collision attacks are practical today. Replace with SHA-256, SHA-384 or SHA3-256 immediately."
REC_CIPHER_BROKEN = "Broken or deprecated cipher. Replace with AES-256-GCM or ChaCha20-Poly1305 immediately."
REC_ECB = "ECB mode leaks plaintext patterns. Use an authenticated mode such as AES-256-GCM."
REC_AES128 = "Acceptable today. Grover's algorithm halves the effective key length, so prefer AES-256 for long-lived data."
REC_TLS_OLD = "Disable TLS 1.0/1.1 (and SSL). Require TLS 1.2 at minimum, preferably TLS 1.3 only."
REC_RSA_SMALL = "RSA keys below 2048 bits are breakable today. Replace immediately; plan for ML-DSA / ML-KEM."
REC_DRAFT_KYBER = "Pre-standard Kyber draft group. Move to the standardised X25519MLKEM768 (codepoint 0x11EC)."
REC_KEY_EXPOSED = "A private key is committed to source. Treat it as compromised: rotate it and move secrets to a vault."
REC_SAFE = "No action needed: quantum-resistant under current NIST guidance."
REC_UNKNOWN = "Could not classify automatically. Review manually."


@dataclass(frozen=True)
class AlgInfo:
    name: str
    primitive: str               # CycloneDX 1.6 primitive enum
    risk: Risk
    recommendation: str
    quantum_level: int           # 0 = quantum-vulnerable, 1-5 = NIST PQC category
    classical_level: int | None = None
    oid: str | None = None
    parameter: str | None = None
    curve: str | None = None


RSA_CLASSICAL_BITS = {1024: 80, 2048: 112, 3072: 128, 4096: 152, 7680: 192, 8192: 200, 15360: 256}
CURVE_BITS = {"P-256": 128, "P-384": 192, "P-521": 256, "secp256k1": 128, "P-224": 112, "Curve25519": 128, "Curve448": 224}

OIDS = {
    "RSA": "1.2.840.113549.1.1.1",
    "ECDSA": "1.2.840.10045.2.1",
    "Ed25519": "1.3.101.112",
    "Ed448": "1.3.101.113",
    "X25519": "1.3.101.110",
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
    "SHA-1": "1.3.14.3.2.26",
    "MD5": "1.2.840.113549.2.5",
    "SHA-256": "2.16.840.1.101.3.4.2.1",
    "SHA-384": "2.16.840.1.101.3.4.2.2",
    "SHA-512": "2.16.840.1.101.3.4.2.3",
}

_KEX_USAGE = re.compile(r"key exchange|key agreement|encryption|key transport", re.I)


def classify(name: str, usage: str = "") -> AlgInfo:
    """Classify a canonical algorithm name. `usage` refines the recommendation for RSA/EC keys."""
    n = name.strip()
    u = n.upper().replace("_", "-")
    kex = bool(_KEX_USAGE.search(usage))

    # ---- protocols -------------------------------------------------------------
    if re.fullmatch(r"(SSL.*|TLS-1\.[01])", u):
        return AlgInfo(n, "other", Risk.BROKEN, REC_TLS_OLD, 0)
    if u in ("TLS-1.2", "TLS-1.3"):
        return AlgInfo(n, "other", Risk.SAFE, "Protocol version is fine; key exchange and certificates are assessed separately.", 0)

    # ---- hybrid / pure PQC key establishment -------------------------------------
    if u in ("X25519MLKEM768", "SECP256R1MLKEM768"):
        return AlgInfo(n, "kem", Risk.SAFE, REC_SAFE, 3, 128, parameter="768")
    if u == "SECP384R1MLKEM1024":
        return AlgInfo(n, "kem", Risk.SAFE, REC_SAFE, 5, 192, parameter="1024")
    if "KYBER" in u:
        return AlgInfo(n, "kem", Risk.WEAKENED, REC_DRAFT_KYBER, 3, 128)
    m = re.fullmatch(r"ML-?KEM(?:-?(512|768|1024))?", u)
    if m:
        p = m.group(1)
        level = {"512": 1, "768": 3, "1024": 5}.get(p or "", 3)
        return AlgInfo(n, "kem", Risk.SAFE, REC_SAFE, level, oid=OIDS.get(f"ML-KEM-{p}"), parameter=p)

    # ---- PQC signatures -------------------------------------------------------------
    m = re.fullmatch(r"ML-?DSA(?:-?(44|65|87))?", u)
    if m:
        p = m.group(1)
        level = {"44": 2, "65": 3, "87": 5}.get(p or "", 3)
        return AlgInfo(n, "signature", Risk.SAFE, REC_SAFE, level, oid=OIDS.get(f"ML-DSA-{p}"), parameter=p)
    if u.startswith("SLH-DSA") or u.startswith("SPHINCS"):
        level = 5 if "256" in u else 3 if "192" in u else 1
        return AlgInfo(n, "signature", Risk.SAFE, REC_SAFE, level)

    # ---- broken hashes / ciphers / modes (checked before RSA/ECDSA so that
    #      e.g. SHA1withRSA is reported as broken, not just quantum-vulnerable) --------
    if re.search(r"\bMD5|MD5WITH|^MD[245]$", u):
        return AlgInfo(n, "hash", Risk.BROKEN, REC_HASH_BROKEN, 0, oid=OIDS["MD5"])
    if re.search(r"SHA-?1(?!\d)|SHA1WITH|WITH-?SHA1(?!\d)", u):
        return AlgInfo(n, "hash", Risk.BROKEN, REC_HASH_BROKEN, 0, oid=OIDS["SHA-1"])
    if re.search(r"\bRC4|ARC4|ARCFOUR", u):
        return AlgInfo(n, "stream-cipher", Risk.BROKEN, REC_CIPHER_BROKEN, 0)
    if re.search(r"3DES|DESEDE|TRIPLEDES|DES-EDE|^DES(-|$)|DES-CBC", u):
        return AlgInfo(n, "block-cipher", Risk.BROKEN, REC_CIPHER_BROKEN, 0)
    if u.endswith("-ECB") or u == "ECB":
        return AlgInfo(n, "block-cipher", Risk.BROKEN, REC_ECB, 0)

    # ---- quantum-vulnerable public key ------------------------------------------------
    m = re.match(r"RSA(?:-(\d+))?", u)
    if m or "WITHRSA" in u or u.startswith("RSASSA") or u.startswith("RSA-PSS") or u.startswith("RSA-OAEP"):
        bits = int(m.group(1)) if m and m.group(1) else None
        if bits and bits < 2048:
            return AlgInfo(n, "pke" if kex else "signature", Risk.BROKEN, REC_RSA_SMALL, 0, RSA_CLASSICAL_BITS.get(bits), OIDS["RSA"], str(bits))
        prim = "pke" if (kex or "OAEP" in u) else "signature"
        return AlgInfo(n, prim, Risk.QUANTUM_VULNERABLE, REC_PKE if prim == "pke" else REC_SIG, 0,
                       RSA_CLASSICAL_BITS.get(bits or 0), OIDS["RSA"], str(bits) if bits else None)

    m = re.match(r"(ECDSA|ECDH|ECDHE|ECC|EC)(?:-(P-\d+|SECP\d+[RK]1|PRIME256V1|BRAINPOOL\w+|X25519|X448))?$", u)
    if m or "WITHECDSA" in u or u.startswith("ECDSA"):
        curve = _norm_curve(m.group(2)) if m and m.group(2) else None
        is_kex = kex or (m is not None and m.group(1) in ("ECDH", "ECDHE"))
        return AlgInfo(n, "key-agree" if is_kex else "signature", Risk.QUANTUM_VULNERABLE, REC_KEX if is_kex else REC_SIG,
                       0, CURVE_BITS.get(curve or "", None), OIDS["ECDSA"], curve=curve)
    if u in ("X25519", "X448", "SECP256R1", "SECP384R1", "SECP521R1", "PRIME256V1"):
        return AlgInfo(n, "key-agree", Risk.QUANTUM_VULNERABLE, REC_KEX, 0, 128 if u in ("X25519", "SECP256R1", "PRIME256V1") else 192,
                       OIDS.get(n), curve=_norm_curve(u) if u.startswith(("SECP", "PRIME")) else n)
    if u in ("ED25519", "ED448", "EDDSA"):
        return AlgInfo(n, "signature", Risk.QUANTUM_VULNERABLE, REC_SIG, 0, 128 if u != "ED448" else 224, OIDS.get(n))
    if re.fullmatch(r"(DH|DHE|FFDHE\d*|DIFFIEHELLMAN|XDH)", u):
        return AlgInfo(n, "key-agree", Risk.QUANTUM_VULNERABLE, REC_KEX, 0)
    if re.fullmatch(r"DSA(-\d+)?|.*WITHDSA", u):
        return AlgInfo(n, "signature", Risk.QUANTUM_VULNERABLE, REC_SIG, 0)

    # ---- symmetric / hashes ----------------------------------------------------------
    if re.match(r"AES-?128", u):
        return AlgInfo(n, "ae" if "GCM" in u or "CCM" in u else "block-cipher", Risk.WEAKENED, REC_AES128, 1, 128)
    if re.match(r"AES-?192", u):
        return AlgInfo(n, "block-cipher", Risk.SAFE, REC_SAFE, 3, 192)
    if re.match(r"AES-?256", u):
        return AlgInfo(n, "ae" if "GCM" in u or "CCM" in u else "block-cipher", Risk.SAFE, REC_SAFE, 5, 256)
    if u.startswith("CHACHA20"):
        return AlgInfo(n, "ae", Risk.SAFE, REC_SAFE, 5, 256)
    if re.fullmatch(r"SHA-?(224|256|384|512)(/\d+)?|SHA3-\d+|SHAKE\d+", u):
        return AlgInfo(n, "hash", Risk.SAFE, REC_SAFE, 2 if "256" in u or "224" in u else 4, oid=OIDS.get(n))

    return AlgInfo(n, "unknown", Risk.UNKNOWN, REC_UNKNOWN, 0)


def _norm_curve(c: str) -> str:
    c = c.upper()
    return {"SECP256R1": "P-256", "PRIME256V1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521",
            "SECP224R1": "P-224", "SECP256K1": "secp256k1", "X25519": "Curve25519", "X448": "Curve448"}.get(c, c)


def curve_name(c: str) -> str:
    return _norm_curve(c)
