"""Source-code detection rules for cryptographic API usage.

Each rule is a regex over a single line. `algorithm` is either a fixed name or
a function of the match. Rules are intentionally explicit (no ML, no AST) so
every finding can be traced to one readable pattern.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from .catalog import curve_name
from .models import Risk

PY = (".py",)
JS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
JAVA = (".java", ".kt", ".scala")
GO = (".go",)
SHELL = (".sh", ".bash", ".ps1", ".mk", "Makefile", "Dockerfile")
CONFIG = (".conf", ".cnf", ".cfg", ".ini", ".yml", ".yaml", ".toml", ".properties", ".xml", ".json", ".env")
CODE = PY + JS + JAVA + GO + SHELL + (".c", ".h", ".cpp", ".cc", ".rs", ".cs", ".rb", ".php", ".swift")
ANY_TEXT = CODE + CONFIG + (".pem", ".key", ".txt", ".md")

Alg = str | Callable[[re.Match], str]


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern
    algorithm: Alg
    usage: str
    files: tuple[str, ...]
    risk_override: Risk | None = None
    recommendation_override: str | None = None

    def algorithm_for(self, m: re.Match) -> str:
        return self.algorithm(m) if callable(self.algorithm) else self.algorithm


def r(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


def _rsa_bits(group: int = 1):
    return lambda m: f"RSA-{m.group(group)}" if m.group(group) else "RSA"


def _norm_hash(name: str) -> str:
    h = name.upper().replace("-", "")
    return {"MD5": "MD5", "SHA1": "SHA-1", "SHA": "SHA-1"}.get(h, h)


def _upper_hash(m: re.Match) -> str:
    return _norm_hash(next(g for g in m.groups() if g))


_JS_KEYPAIR = {"rsa": "RSA", "rsa-pss": "RSA-PSS", "ec": "ECDSA", "dsa": "DSA", "dh": "DH",
               "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448"}
_JAVA_KPG = {"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA", "DH": "DH", "DIFFIEHELLMAN": "DH", "ED25519": "Ed25519",
             "X25519": "X25519", "XDH": "X25519", "EDDSA": "Ed25519", "ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA"}


def _js_cipher(m: re.Match) -> str:
    c = m.group(1).lower()
    if c.startswith(("des-ede", "des3")) or c == "des-ede3-cbc":
        return "3DES"
    if c.startswith("des"):
        return "DES"
    if c.startswith("rc4"):
        return "RC4"
    if c.endswith("-ecb"):
        return f"{c.split('-')[0].upper()}-{c.split('-')[1]}-ECB"
    return c.upper()


def _java_cipher(m: re.Match) -> str:
    t = m.group(1)
    parts = t.split("/")
    algo = parts[0].upper()
    if algo in ("DES", "DESEDE", "TRIPLEDES"):
        return "3DES" if algo != "DES" else "DES"
    if algo in ("RC4", "ARCFOUR"):
        return "RC4"
    if algo == "RSA":
        return "RSA-OAEP" if "OAEP" in t.upper() else "RSA"
    if algo == "AES" and (len(parts) == 1 or parts[1].upper() == "ECB"):
        return "AES-ECB"  # bare "AES" defaults to AES/ECB/PKCS5Padding in the JCA
    return algo


RULES: list[Rule] = [
    # ---------------- Python ----------------------------------------------------------------
    Rule("py-rsa-keygen", r(r"rsa\.generate_private_key\((?:[^)]*?key_size\s*=\s*(\d+))?"), _rsa_bits(), "key generation", PY),
    Rule("py-pycryptodome-rsa", r(r"\bRSA\.generate\(\s*(\d+)?"), _rsa_bits(), "key generation", PY),
    Rule("py-ec-keygen", r(r"ec\.generate_private_key\(\s*ec\.(SECP\d+[RK]1)"), lambda m: f"ECDSA-{curve_name(m.group(1))}", "key generation", PY),
    Rule("py-ecdh", r(r"\.exchange\(\s*ec\.ECDH\(\)"), "ECDH", "key agreement", PY),
    Rule("py-dh", r(r"\bdh\.generate_parameters\("), "DH", "key agreement", PY),
    Rule("py-dsa", r(r"\bdsa\.generate_private_key\("), "DSA", "key generation", PY),
    Rule("py-ed25519", r(r"Ed25519PrivateKey\.generate\("), "Ed25519", "signature", PY),
    Rule("py-x25519", r(r"X25519PrivateKey\.generate\("), "X25519", "key agreement", PY),
    Rule("py-rsa-padding", r(r"padding\.(PKCS1v15|OAEP)\("), lambda m: "RSA-OAEP" if m.group(1) == "OAEP" else "RSA", "encryption / signature", PY),
    Rule("py-hash-weak", r(r"hashlib\.(md5|sha1)\(|hashes\.(MD5|SHA1)\(\)|\b(MD5|SHA1?)\.new\("), _upper_hash, "hash", PY),
    Rule("py-3des", r(r"algorithms\.TripleDES\(|\bDES3\.new\("), "3DES", "encryption", PY),
    Rule("py-des", r(r"\bDES\.new\("), "DES", "encryption", PY),
    Rule("py-rc4", r(r"algorithms\.ARC4\(|\bARC4\.new\("), "RC4", "encryption", PY),
    Rule("py-ecb", r(r"modes\.ECB\(|AES\.MODE_ECB"), "AES-ECB", "encryption", PY),
    Rule("py-aes128-key", r(r"(?:AESGCM|AES)\.generate_key\(\s*(?:bit_length\s*=\s*)?128"), "AES-128-GCM", "encryption", PY),
    Rule("py-mlkem", r(r"\bmlkem\.|MLKEM(512|768|1024)|ML_KEM_(512|768|1024)", re.I),
         lambda m: f"ML-KEM-{m.group(1) or m.group(2) or '768'}", "key encapsulation (PQC)", PY),
    Rule("py-mldsa", r(r"\bmldsa\.|MLDSA(44|65|87)|ML_DSA_(44|65|87)", re.I),
         lambda m: f"ML-DSA-{m.group(1) or m.group(2) or '65'}", "signature (PQC)", PY),
    Rule("py-oqs", r(r"oqs\.(KeyEncapsulation|Signature)\(\s*['\"]([\w-]+)['\"]"), lambda m: m.group(2), "PQC via liboqs", PY),

    # ---------------- JavaScript / TypeScript -------------------------------------------------
    Rule("js-keypair", r(r"generateKeyPair(?:Sync)?\(\s*['\"](rsa-pss|rsa|ec|dsa|dh|ed25519|ed448|x25519|x448)['\"]"),
         lambda m: _JS_KEYPAIR[m.group(1)], "key generation", JS),
    Rule("js-hash-weak", r(r"createHash\(\s*['\"](md5|sha1)['\"]", re.I), _upper_hash, "hash", JS),
    Rule("js-cipher", r(r"createCipheriv\(\s*['\"]([\w-]+)['\"]", re.I), _js_cipher, "encryption", JS),
    Rule("js-ecdh", r(r"createECDH\("), "ECDH", "key agreement", JS),
    Rule("js-dh", r(r"createDiffieHellman(?:Group)?\("), "DH", "key agreement", JS),
    Rule("js-forge-rsa", r(r"forge\.pki\.rsa\.generateKeyPair\(\s*(?:\{\s*bits\s*:\s*)?(\d+)?"), _rsa_bits(), "key generation", JS),
    Rule("js-webcrypto", r(r"name\s*:\s*['\"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['\"]"),
         lambda m: {"RSASSA-PKCS1-v1_5": "RSA"}.get(m.group(1), m.group(1)), "WebCrypto", JS),

    # ---------------- Java / Kotlin ---------------------------------------------------------------
    Rule("java-kpg", r(r"KeyPairGenerator\.getInstance\(\s*\"([\w-]+)\"", re.I), lambda m: _JAVA_KPG.get(m.group(1).upper(), m.group(1)), "key generation", JAVA),
    Rule("java-digest", r(r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1|SHA)\"", re.I), _upper_hash, "hash", JAVA),
    Rule("java-cipher", r(r"Cipher\.getInstance\(\s*\"([^\"]+)\""), _java_cipher, "encryption", JAVA),
    Rule("java-signature", r(r"Signature\.getInstance\(\s*\"(\w+?with(?:RSA|ECDSA|DSA)(?:/PSS)?|Ed25519|ML-DSA[-\w]*)\"", re.I), lambda m: m.group(1), "signature", JAVA),
    Rule("java-keyagreement", r(r"KeyAgreement\.getInstance\(\s*\"(ECDH|DH|X25519|XDH)\"", re.I), lambda m: "DH" if m.group(1).upper() == "DH" else m.group(1), "key agreement", JAVA),

    # ---------------- Go ------------------------------------------------------------------------------
    Rule("go-rsa", r(r"rsa\.GenerateKey\([^,]+,\s*(\d+)?"), _rsa_bits(), "key generation", GO),
    Rule("go-ecdsa", r(r"ecdsa\.GenerateKey\(\s*elliptic\.(P224|P256|P384|P521)\("), lambda m: f"ECDSA-P-{m.group(1)[1:]}", "key generation", GO),
    Rule("go-ecdh", r(r"ecdh\.(P256|P384|P521|X25519)\(\)"), lambda m: "X25519" if m.group(1) == "X25519" else f"ECDH-P-{m.group(1)[1:]}", "key agreement", GO),
    Rule("go-ed25519", r(r"ed25519\.GenerateKey\("), "Ed25519", "signature", GO),
    Rule("go-md5", r(r"\bmd5\.(New|Sum)\("), "MD5", "hash", GO),
    Rule("go-sha1", r(r"\bsha1\.(New|Sum)\("), "SHA-1", "hash", GO),
    Rule("go-des", r(r"\bdes\.(NewCipher|NewTripleDESCipher)\("), lambda m: "3DES" if "Triple" in m.group(1) else "DES", "encryption", GO),
    Rule("go-rc4", r(r"\brc4\.NewCipher\("), "RC4", "encryption", GO),
    Rule("go-mlkem", r(r"mlkem\.(?:GenerateKey|NewDecapsulationKey)(768|1024)\("), lambda m: f"ML-KEM-{m.group(1)}", "key encapsulation (PQC)", GO),
    Rule("go-tls-min", r(r"MinVersion\s*:\s*tls\.VersionTLS1([01])\b"), lambda m: f"TLS-1.{m.group(1)}", "TLS configuration", GO),
    Rule("go-tls-hybrid", r(r"tls\.X25519MLKEM768"), "X25519MLKEM768", "TLS key exchange", GO),

    # ---------------- OpenSSL CLI usage (scripts, Dockerfiles, Python subprocess calls) ------------------
    Rule("openssl-ec-curve", r(r"ec_paramgen_curve:(P-\d+|prime256v1|secp\d+r1)"), lambda m: f"ECDSA-{curve_name(m.group(1))}", "key generation (openssl)", CODE),
    Rule("openssl-rsa-bits", r(r"rsa_keygen_bits:(\d+)"), _rsa_bits(), "key generation (openssl)", CODE),
    Rule("openssl-pqc-alg", r(r"(ML-DSA-(?:44|65|87)|ML-KEM-(?:512|768|1024)|SLH-DSA-[\w-]+)"), lambda m: m.group(1), "PQC algorithm (openssl)", SHELL + PY + CONFIG),

    # ---------------- Server configuration ----------------------------------------------------------------
    Rule("conf-legacy-tls", r(r"(?:ssl_protocols|SSLProtocol)[^;\n]*?\bTLSv1(?:\.(1))?(?![.\d])"), lambda m: "TLS-1.1" if m.group(1) else "TLS-1.0", "TLS configuration", CONFIG),
    Rule("conf-weak-ciphers", r(r"(?:ssl_ciphers|SSLCipherSuite)[^;\n]*?\b(RC4|3DES|DES-CBC3|MD5)\b"), lambda m: {"DES-CBC3": "3DES"}.get(m.group(1), m.group(1)), "TLS configuration", CONFIG),
    Rule("conf-hybrid-group", r(r"(?:ssl_ecdh_curve|Groups|groups|curves)[^;\n]*?\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b"), lambda m: m.group(1), "TLS key exchange", CONFIG + CODE),

    # ---------------- Secrets ----------------------------------------------------------------------------------
    Rule("private-key-in-repo", r(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
         lambda m: {"RSA ": "RSA", "EC ": "ECDSA", "DSA ": "DSA"}.get(m.group(1) or "", "private key"),
         "hardcoded private key", ANY_TEXT, risk_override=Risk.BROKEN),
]
