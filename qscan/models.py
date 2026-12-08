from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Risk(str, Enum):
    BROKEN = "broken"                          # insecure today, no quantum computer needed
    QUANTUM_VULNERABLE = "quantum-vulnerable"  # broken by Shor's algorithm on a large quantum computer
    WEAKENED = "weakened"                      # security margin reduced (Grover) or pre-standard PQC
    UNKNOWN = "unknown"                        # could not be classified, needs manual review
    SAFE = "pqc-safe"                          # quantum-resistant per current NIST guidance

    @property
    def severity(self) -> int:
        return {"broken": 4, "quantum-vulnerable": 3, "weakened": 2, "unknown": 1, "pqc-safe": 0}[self.value]

    @property
    def label(self) -> str:
        return {
            "broken": "Broken now",
            "quantum-vulnerable": "Quantum-vulnerable",
            "weakened": "Weakened",
            "unknown": "Review",
            "pqc-safe": "PQC-safe",
        }[self.value]


def worst(*risks: Risk) -> Risk:
    return max(risks, key=lambda r: r.severity)


@dataclass
class Finding:
    source: str            # "tls" | "certificate" | "code"
    location: str          # host:port, file path
    asset_type: str        # "algorithm" | "certificate" | "protocol" | "related-crypto-material"
    algorithm: str         # canonical algorithm name, e.g. "RSA-2048", "ML-DSA-65", "X25519MLKEM768"
    usage: str             # what it is used for, e.g. "key exchange", "certificate signature"
    risk: Risk
    recommendation: str
    detail: str = ""
    line: int | None = None
    evidence: str | None = None
    extra: dict = field(default_factory=dict)

    @property
    def where(self) -> str:
        return f"{self.location}:{self.line}" if self.line else self.location

    def to_dict(self) -> dict:
        d = asdict(self)
        d["risk"] = self.risk.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(**{**d, "risk": Risk(d["risk"])})
