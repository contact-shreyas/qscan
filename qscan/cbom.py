"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) export.

Mapping
  * every distinct algorithm      -> component, cryptoProperties.assetType = "algorithm"
  * every certificate             -> component, assetType = "certificate", referencing its
                                     signature and public-key algorithm components
  * every TLS endpoint            -> component, assetType = "protocol" (protocolProperties)
  * hardcoded private keys        -> component, assetType = "related-crypto-material"
Where each asset was found is recorded in evidence.occurrences; qscan's risk class and
recommendation travel as component properties (qscan:*).
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .catalog import classify
from .models import Finding, Risk


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9.@:+-]+", "-", text.lower()).strip("-")


def readiness_score(findings: list[Finding]) -> int | None:
    """100 = everything PQC-safe. SAFE counts 1, WEAKENED 0.5, everything else 0. UNKNOWN is excluded."""
    scored = [f for f in findings if f.risk is not Risk.UNKNOWN]
    if not scored:
        return None
    points = sum(1.0 if f.risk is Risk.SAFE else 0.5 if f.risk is Risk.WEAKENED else 0.0 for f in scored)
    return round(100 * points / len(scored))


class _Builder:
    def __init__(self):
        self.components: dict[str, dict] = {}

    def _occurrence(self, comp: dict, f: Finding) -> None:
        occ = {"location": f.location}
        if f.line:
            occ["line"] = f.line
        if f.evidence:
            occ["additionalContext"] = f.evidence
        occs = comp.setdefault("evidence", {}).setdefault("occurrences", [])
        if occ not in occs:
            occs.append(occ)

    def algorithm(self, name: str, usage: str = "", risk: Risk | None = None, rec: str | None = None) -> str:
        info = classify(name, usage)
        ref = f"crypto/algorithm/{_slug(name)}"
        if ref not in self.components:
            props: dict = {"primitive": info.primitive, "nistQuantumSecurityLevel": info.quantum_level}
            if info.classical_level:
                props["classicalSecurityLevel"] = info.classical_level
            if info.parameter:
                props["parameterSetIdentifier"] = info.parameter
            if info.curve:
                props["curve"] = info.curve
            crypto: dict = {"assetType": "algorithm", "algorithmProperties": props}
            if info.oid:
                crypto["oid"] = info.oid
            self.components[ref] = {
                "type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": crypto,
                "properties": [
                    {"name": "qscan:risk", "value": (risk or info.risk).value},
                    {"name": "qscan:recommendation", "value": rec or info.recommendation},
                ],
            }
        else:
            comp = self.components[ref]
            current = Risk(comp["properties"][0]["value"])
            if risk and risk.severity > current.severity:   # keep the worst classification seen
                comp["properties"][0]["value"] = risk.value
                comp["properties"][1]["value"] = rec or info.recommendation
        return ref

    def add(self, f: Finding) -> None:
        if f.asset_type == "certificate" and "signature_algorithm" in f.extra:
            sig_ref = self.algorithm(f.extra["signature_algorithm"], "signature")
            pk_ref = self.algorithm(f.extra["public_key_algorithm"], "signature")
            ref = f"crypto/certificate/{f.extra['sha256'][:24]}"
            comp = self.components.setdefault(ref, {
                "type": "cryptographic-asset", "bom-ref": ref, "name": f.detail.split(":")[0],
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": f.extra["subject"],
                        "issuerName": f.extra["issuer"],
                        "notValidBefore": f.extra["not_before"],
                        "notValidAfter": f.extra["not_after"],
                        "signatureAlgorithmRef": sig_ref,
                        "subjectPublicKeyRef": pk_ref,
                        "certificateFormat": "X.509",
                    },
                },
                "properties": [
                    {"name": "qscan:risk", "value": f.risk.value},
                    {"name": "qscan:recommendation", "value": f.recommendation},
                    {"name": "qscan:sha256", "value": f.extra["sha256"]},
                ],
            })
            self._occurrence(comp, f)
        elif f.asset_type == "protocol" and f.source == "tls":
            ref = f"crypto/protocol/tls@{_slug(f.location)}"
            versions = [v for v, ok in f.extra.get("versions", {}).items() if ok]
            comp = self.components.setdefault(ref, {
                "type": "cryptographic-asset", "bom-ref": ref, "name": f"TLS @ {f.location}",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "tls", "version": (f.extra.get("negotiated") or "").replace("TLSv", "") or None},
                },
                "properties": [
                    {"name": "qscan:risk", "value": f.risk.value},
                    {"name": "qscan:enabled-versions", "value": ", ".join(versions)},
                ],
            })
            if comp["cryptoProperties"]["protocolProperties"]["version"] is None:
                del comp["cryptoProperties"]["protocolProperties"]["version"]
            if f.extra.get("cipher"):
                comp["cryptoProperties"]["protocolProperties"]["cipherSuites"] = [{"name": f.extra["cipher"]}]
            self._occurrence(comp, f)
        elif f.asset_type == "related-crypto-material":
            ref = f"crypto/material/{_slug(f.location)}-{f.line}"
            comp = self.components.setdefault(ref, {
                "type": "cryptographic-asset", "bom-ref": ref, "name": f"private key ({f.algorithm})",
                "cryptoProperties": {"assetType": "related-crypto-material",
                                     "relatedCryptoMaterialProperties": {"type": "private-key"}},
                "properties": [{"name": "qscan:risk", "value": f.risk.value},
                               {"name": "qscan:recommendation", "value": f.recommendation}],
            })
            self._occurrence(comp, f)
        else:
            ref = self.algorithm(f.algorithm, f.usage, f.risk, f.recommendation)
            self._occurrence(self.components[ref], f)
            if f.source == "tls":   # link algorithm to its endpoint's protocol component
                proto = self.components.get(f"crypto/protocol/tls@{_slug(f.location)}")
                if proto is not None:
                    arr = proto["cryptoProperties"]["protocolProperties"].setdefault("cryptoRefArray", [])
                    if ref not in arr:
                        arr.append(ref)


def build_cbom(findings: list[Finding]) -> dict:
    b = _Builder()
    # protocols first so that algorithm components can be linked to them
    for f in sorted(findings, key=lambda f: 0 if f.asset_type == "protocol" else 1):
        b.add(f)
    score = readiness_score(findings)
    counts = {r.value: sum(1 for f in findings if f.risk is r) for r in Risk}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "tools": {"components": [{"type": "application", "name": "qscan", "version": __version__,
                                      "externalReferences": [{"type": "vcs", "url": "https://github.com/contact-shreyas/qscan"}]}]},
            "properties": [
                {"name": "qscan:readiness-score", "value": "n/a" if score is None else str(score)},
                *({"name": f"qscan:count:{k}", "value": str(v)} for k, v in counts.items()),
            ],
        },
        "components": list(b.components.values()),
    }
