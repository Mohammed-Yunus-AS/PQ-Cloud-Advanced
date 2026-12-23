"""Hybrid key encapsulation: X25519 (+ ML-KEM-768).

The two shared secrets are concatenated and fed to HKDF-SHA256 together with
both ciphertexts, both recipient public keys, the suite name and a caller context
(the content-header hash). The construction is intended to provide hybrid resilience and is bound to this
file, this recipient and this suite. The full combiner/protocol has not undergone
formal security analysis; see docs/threat-model.md before making security claims.
"""
from __future__ import annotations

from . import primitives as P
from .errors import FormatError, PQCloudError
from .keys import Identity, PublicIdentity
from .suites import Suite


def _kek(suite: Suite, ss_x: bytes, ss_pq: bytes, ct_x: bytes, ct_pq: bytes,
         rcpt_x: bytes, rcpt_pq: bytes, context: bytes) -> bytes:
    info = b"pqcloud/v1/kek|" + suite.name.encode() + b"|" + context + ct_x + ct_pq + rcpt_x + rcpt_pq
    return P.hkdf_sha256(ss_x + ss_pq, info, length=P.KEY_LEN)


def encapsulate(suite: Suite, rcpt: PublicIdentity, context: bytes) -> tuple[bytes, bytes, bytes]:
    """Returns (ct_x, ct_pq, kek). ct_pq is b'' for classical suites."""
    eph_pk, eph_sk = P.x25519_keygen()
    ss_x = P.x25519_dh(eph_sk, rcpt.x25519)
    ct_pq = ss_pq = b""
    if suite.pq:
        if rcpt.mlkem is None:
            raise PQCloudError(f"recipient {rcpt.name!r} has no ML-KEM key; cannot use {suite.name}")
        ct_pq, ss_pq = P.mlkem_encap(rcpt.mlkem)
    kek = _kek(suite, ss_x, ss_pq, eph_pk, ct_pq, rcpt.x25519, rcpt.mlkem or b"", context)
    return eph_pk, ct_pq, kek


def decapsulate(suite: Suite, me: Identity, ct_x: bytes, ct_pq: bytes, context: bytes) -> bytes:
    if len(ct_x) != 32:
        raise FormatError("bad X25519 ephemeral key length")
    try:
        ss_x = P.x25519_dh(me.x25519_sk, ct_x)
    except ValueError:
        raise FormatError("invalid X25519 ephemeral key") from None
    ss_pq = b""
    if suite.pq:
        if me.mlkem_sk is None:
            raise PQCloudError("identity has no ML-KEM secret key")
        ss_pq = P.mlkem_decap(me.mlkem_sk, ct_pq)   # implicit rejection: wrong ct -> random ss
    return _kek(suite, ss_x, ss_pq, ct_x, ct_pq, me.public.x25519, me.public.mlkem or b"", context)
