# QScan: crypto discovery and post-quantum readiness scanner

[![CI](https://github.com/contact-shreyas/qscan/actions/workflows/ci.yml/badge.svg)](https://github.com/contact-shreyas/qscan/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![CycloneDX](https://img.shields.io/badge/CBOM-CycloneDX%201.6-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

QScan finds the cryptography an organisation actually uses and reports which parts a quantum
computer would break. It covers three sources:

| Source | What it finds |
|---|---|
| **TLS endpoints** | Protocol versions, **hybrid post-quantum key exchange (`X25519MLKEM768`)**, cipher, server certificate |
| **X.509 certificates** (PEM/DER, bundles) | Key and signature algorithms (RSA, ECDSA, EdDSA, **ML-DSA**, **SLH-DSA**), expiry, self-signed / CA |
| **Source code and configs** (Python, JS/TS, Java/Kotlin, Go, shell, nginx/Apache) | RSA/ECC/DH APIs, MD5/SHA-1, 3DES/RC4/ECB, legacy TLS settings, committed private keys, and PQC adoption (ML-KEM, ML-DSA) |

Every finding is classified (**Broken now / Quantum-vulnerable / Weakened / PQC-safe**), comes with a
migration recommendation (FIPS 203/204/205), and is exported as a
**CycloneDX 1.6 CBOM (Cryptography Bill of Materials)**, alongside an HTML report and JSON.

## Example: before vs. after a PQC migration

Both scans are real runs against the companion lab [**HybridPKI**](https://github.com/contact-shreyas/hybridpki),
a private CA serving one classical and one post-quantum mTLS endpoint. The full output is in [`examples/hybridpki-lab`](examples/hybridpki-lab).

| | Before: `lab:8444` | After: `lab:8443` |
|---|---|---|
| Certificate chain | ECDSA P-256 (root, issuing CA, leaf) | **ML-DSA-65** (root, issuing CA, leaf) |
| TLS key exchange | X25519 (classical ECDH) | **X25519MLKEM768** (hybrid ML-KEM) |
| Quantum-vulnerable assets | 5 | **0** |
| **Readiness score** | **29 / 100** | **100 / 100** |

```text
$ qscan scan --tls lab:8443 --ca-file /certs/pqc/root.pem --certs /certs/pqc/ --cbom after.cbom.json --html after.html
┃ Risk     ┃ Location                ┃ Algorithm       ┃ Usage               ┃ Detail
│ PQC-safe │ /certs/pqc/root.pem     │ ML-DSA-65       │ certificate         │ HybridPKI Lab Post-Quantum (ML-DSA-65) Root CA: ... self-signed, CA certificate
│ PQC-safe │ lab:8443                │ X25519MLKEM768  │ TLS key exchange    │ hybrid PQC groups accepted: X25519MLKEM768; classical also accepted: x25519
│ PQC-safe │ lab:8443                │ ML-DSA-65       │ server certificate  │ lab-pqc: key ML-DSA-65, signed with ML-DSA-65, expires 2027-03-08
...
Readiness score: 100/100   Broken now: 0   Quantum-vulnerable: 0   Weakened: 0   Review: 0   PQC-safe: 7
PQC-ready: every detected asset is quantum-resistant.
```

### Public sites (scanned 2026-12-08, [`examples/public-sites`](examples/public-sites))

| Endpoint | Hybrid PQC key exchange | Certificate | Legacy TLS 1.0/1.1 |
|---|---|---|---|
| cloudflare.com | ✅ X25519MLKEM768 | ECDSA P-256 (quantum-vulnerable) | still enabled |
| www.google.com | ✅ X25519MLKEM768 | ECDSA P-256 (quantum-vulnerable) | still enabled |
| github.com | ❌ X25519 only | ECDSA P-256 (quantum-vulnerable) | disabled |

This matches where the industry stands: many sites already protect traffic against
"harvest now, decrypt later" with hybrid key exchange, but no public WebPKI certificate is post-quantum yet.
(Cloudflare's TLS 1.0 support was cross-checked with `openssl s_client -tls1`.)

## Quick start

```bash
pip install git+https://github.com/contact-shreyas/qscan
qscan tls cloudflare.com github.com:443
qscan certs /etc/ssl/certs/my-service.pem
qscan code ./my-repo --cbom cbom.json --html report.html
qscan scan --tls api.internal:8443 --certs ./pki --code ./src --fail-on quantum-vulnerable   # one combined report
```

Or with Docker. The image uses Python on Debian trixie (**OpenSSL 3.5**), so it can also complete
handshakes with ML-DSA-only servers:

```bash
docker build -t qscan .
docker run --rm qscan tls cloudflare.com
docker run --rm -v "$PWD:/scan" qscan code . --html report.html
```

## Dashboard

```bash
pip install "qscan[web] @ git+https://github.com/contact-shreyas/qscan"
qscan serve                      # http://localhost:8900
```

`qscan serve` starts a local web dashboard. It runs scans in the background, keeps every result (in `~/.qscan/scans`)
so you can track migration progress, and exports a CBOM, HTML report or JSON per scan. It binds to localhost by
default because it reads local paths and connects out on your behalf.

| View | What it shows |
|---|---|
| **Overview** | Readiness score and verdict, risk distribution, PQC adoption (hybrid key exchange, ML-DSA certificates, PQC in code), top actions grouped by recommendation |
| **TLS endpoints** | Per endpoint: hybrid ML-KEM support, certificate, enabled protocol versions (legacy flagged), cipher |
| **Certificates** | Subject, where it was found, key and signature algorithm, expiry, self-signed/CA/expired flags |
| **Code** | File:line, algorithm, matched code, filterable |
| **Inventory** | Every distinct algorithm with occurrences, sources and the recommendation: a starting point for a crypto-agility plan |
| **History** | Readiness score per scan over time |

![QScan dashboard overview](docs/img/overview.png)

<details><summary>More screenshots</summary>

![TLS endpoints](docs/img/endpoints.png)
![Algorithm inventory](docs/img/inventory.png)
![Scan history](docs/img/history.png)

</details>

With Docker: `docker run --rm -p 127.0.0.1:8900:8900 qscan serve --host 0.0.0.0`.

### Use it as a CI gate

`--fail-on {broken,quantum-vulnerable,weakened}` exits with code 2 when a finding at or above that severity exists:

```yaml
- run: pip install git+https://github.com/contact-shreyas/qscan
- run: qscan code . --fail-on broken --cbom cbom.json
```

## How it works

```
qscan/
├── scanners/tls.py      ssl handshake + version probes + pqprobe → findings
├── scanners/pqprobe.py  hand-built TLS 1.3 ClientHello probes (no OpenSSL dependency)
├── scanners/certs.py    X.509 parsing by OID (RSA, EC, EdDSA, ML-DSA, SLH-DSA)
├── scanners/code.py     file walker + rules.py (48 explicit regex rules)
├── catalog.py           algorithm → risk class, NIST quantum level, OID, recommendation
├── cbom.py              CycloneDX 1.6 CBOM builder
├── report.py / cli.py   HTML report, Rich console table, Typer CLI
└── web/                 `qscan serve`: FastAPI + dependency-free HTML/JS dashboard, scan history on disk
```

### Detecting hybrid post-quantum key exchange without OpenSSL 3.5

Most installed Python/OpenSSL builds (OpenSSL 3.0 on Windows and Ubuntu 24.04) cannot negotiate ML-KEM, so
QScan builds the TLS 1.3 ClientHello itself ([`pqprobe.py`](qscan/scanners/pqprobe.py)):

1. **Offer exactly one group**, e.g. `X25519MLKEM768` (codepoint `0x11EC`), with a correctly formed 1216-byte key share.
   - A `ServerHello` whose `key_share` uses that group means the group is **supported**.
   - A `HelloRetryRequest` or `handshake_failure` alert means it is **not supported**.
2. **The key share must pass the server's checks.** FIPS 203 requires servers to reject ML-KEM encapsulation keys whose
   coefficients are not reduced mod q, so random bytes are not enough. QScan packs random polynomials with every
   coefficient < 3329 (`ByteEncode12`) plus a 32-byte seed; EC shares are real curve points.
3. **Certificate type without decrypting.** In TLS 1.3 the certificate is encrypted, but the server chooses it *before*
   ServerHello. Offering only ML-DSA signature schemes (`0x0904–0x0906`) or only classical ones, and seeing which
   probe the server answers, reveals an ML-DSA-only server. If a server answers both probes (as Cloudflare does), the result
   is treated as inconclusive and the certificate from the real handshake is used instead.

### Risk model

| Class | Examples | Why |
|---|---|---|
| **Broken now** | MD5, SHA-1 signatures, 3DES, RC4, ECB, RSA < 2048, TLS 1.0/1.1, committed private keys | Insecure without any quantum computer |
| **Quantum-vulnerable** | RSA, ECDSA, ECDH/X25519, EdDSA, DH, DSA | Broken by Shor's algorithm. NIST IR 8547 (draft) deprecates them after 2030 and disallows them after 2035 |
| **Weakened** | AES-128, pre-standard Kyber draft groups | Grover's algorithm halves symmetric strength; drafts should move to the final standard |
| **PQC-safe** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), X25519MLKEM768, AES-256, SHA-256+ | Quantum-resistant under current guidance |

Key exchange findings carry the most urgent recommendation, because recorded traffic can be decrypted later
("harvest now, decrypt later"). Signatures only need to be secure at the time they are verified.

**Readiness score** = average over classified findings, counting PQC-safe as 1, weakened as 0.5 and everything else as 0.

### CBOM output

Algorithms, certificates, TLS endpoints and private keys become CycloneDX `cryptographic-asset` components.
Certificates reference their signature and public-key algorithm components, TLS endpoints list their algorithms in
`cryptoRefArray`, and every component records where it was found in `evidence.occurrences` (file and line).
The tests validate the output against the official CycloneDX 1.6 JSON schema.

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/algorithm/x25519mlkem768",
  "name": "X25519MLKEM768",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "kem", "nistQuantumSecurityLevel": 3, "classicalSecurityLevel": 128, "parameterSetIdentifier": "768" }
  },
  "properties": [{ "name": "qscan:risk", "value": "pqc-safe" }],
  "evidence": { "occurrences": [{ "location": "lab:8443" }] }
}
```

## Tests

```bash
pip install -e ".[dev]"
pytest                    # 73 tests; add -m "not network" to skip the live Cloudflare check
```

The tests cover:
- the classification table
- certificate parsing, including a real ML-DSA-65 chain and an RSA-1024/SHA-1 certificate
- every code rule, against [fixtures](tests/fixtures/vulnerable)
- ClientHello encoding and ServerHello/HRR parsing
- FIPS 203 validity of the generated ML-KEM key
- a local TLS server end to end
- CBOM schema validation
- CLI exit codes

## Limitations

- The code scanner uses line-based regex rules: fast and explainable, but no data-flow analysis. A key size set in a variable reads as plain `RSA`.
- TLS 1.0/1.1 detection depends on the local OpenSSL still offering them. If it can't, the result is reported as "not testable", never as "disabled".
- It only scans the endpoints you name; there is no network discovery.

## License

MIT
