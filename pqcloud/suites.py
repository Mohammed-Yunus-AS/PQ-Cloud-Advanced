"""Cipher suites. A suite fixes the KEM, the signature scheme and the AEAD."""
from __future__ import annotations

from dataclasses import dataclass

from .errors import FormatError
from .primitives import AEAD_AES, AEAD_CHACHA


@dataclass(frozen=True)
class Suite:
    name: str
    pq: bool          # True -> X25519+ML-KEM-768 and Ed25519+ML-DSA-65
    aead: str

    @property
    def kem(self) -> str:
        return "X25519+ML-KEM-768" if self.pq else "X25519"

    @property
    def sig(self) -> str:
        return "Ed25519+ML-DSA-65" if self.pq else "Ed25519"


SUITES: dict[str, Suite] = {
    s.name: s
    for s in (
        Suite("ECC-AESGCM", False, AEAD_AES),
        Suite("ECC-CHACHA", False, AEAD_CHACHA),
        Suite("PQH-AESGCM", True, AEAD_AES),
        Suite("PQH-CHACHA", True, AEAD_CHACHA),
    )
}


def get_suite(name: str) -> Suite:
    try:
        return SUITES[name]
    except KeyError:
        raise FormatError(f"unknown suite {name!r}") from None
