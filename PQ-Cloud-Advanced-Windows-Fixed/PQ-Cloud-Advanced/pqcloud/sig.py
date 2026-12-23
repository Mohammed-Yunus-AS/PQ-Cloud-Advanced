"""Hybrid signatures: Ed25519 (+ ML-DSA-65). In a PQ suite BOTH signatures must verify."""
from __future__ import annotations

import struct

from . import primitives as P
from .errors import AuthenticationError, PQCloudError
from .keys import Identity, PublicIdentity
from .suites import Suite


def sign(me: Identity, suite: Suite, msg: bytes) -> bytes:
    ed = P.ed25519_sign(me.ed25519_sk, msg)
    pq = b""
    if suite.pq:
        if me.mldsa_sk is None:
            raise PQCloudError("identity has no ML-DSA secret key")
        pq = P.mldsa_sign(me.mldsa_sk, msg)
    return struct.pack(">H", len(ed)) + ed + struct.pack(">H", len(pq)) + pq


def verify(pub: PublicIdentity, suite: Suite, msg: bytes, blob: bytes) -> None:
    """Raises AuthenticationError unless every required component signature is valid."""
    try:
        (le,) = struct.unpack_from(">H", blob, 0)
        ed = blob[2:2 + le]
        (lp,) = struct.unpack_from(">H", blob, 2 + le)
        pq = blob[4 + le:4 + le + lp]
        if len(ed) != le or len(pq) != lp or 4 + le + lp != len(blob):
            raise ValueError
    except Exception:
        raise AuthenticationError("malformed signature block") from None
    if len(ed) != P.ED25519_SIGNATURE_BYTES or not P.ed25519_verify(pub.ed25519, msg, ed):
        raise AuthenticationError("Ed25519 signature invalid")
    if suite.pq:
        if (pub.mldsa is None or len(pq) != P.MLDSA65_SIGNATURE_BYTES
                or not P.mldsa_verify(pub.mldsa, msg, pq)):
            raise AuthenticationError("ML-DSA signature invalid or missing")
    elif pq:
        raise AuthenticationError("unexpected PQ signature in classical suite")
