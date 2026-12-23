"""Thin, uniform wrappers around the primitives PQ-Cloud uses.

Classical primitives come from the `cryptography` package (OpenSSL backend).
Post-quantum primitives (ML-KEM / ML-DSA, NIST FIPS 203 / 204) come from liboqs
through `liboqs-python` and are imported lazily so classical suites work without it.
"""
from __future__ import annotations

import hashlib
from functools import lru_cache

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import PQUnavailableError

NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
KEM_ALG = "ML-KEM-768"   # FIPS 203, security category 3
SIG_ALG = "ML-DSA-65"    # FIPS 204, security category 3

# FIPS 203/204 artifact sizes for the exact parameter sets used by this project.
MLKEM768_PUBLIC_KEY_BYTES = 1184
MLKEM768_SECRET_KEY_BYTES = 2400
MLKEM768_CIPHERTEXT_BYTES = 1088
MLDSA65_PUBLIC_KEY_BYTES = 1952
MLDSA65_SECRET_KEY_BYTES = 4032
MLDSA65_SIGNATURE_BYTES = 3309
ED25519_SIGNATURE_BYTES = 64

AEAD_AES = "AES-256-GCM"
AEAD_CHACHA = "ChaCha20-Poly1305"

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
_RAW_PRIV = dict(
    encoding=serialization.Encoding.Raw,
    format=serialization.PrivateFormat.Raw,
    encryption_algorithm=serialization.NoEncryption(),
)


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def hkdf_sha256(ikm: bytes, info: bytes, salt: bytes | None = None, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def make_aead(name: str, key: bytes):
    if name == AEAD_AES:
        return AESGCM(key)
    if name == AEAD_CHACHA:
        return ChaCha20Poly1305(key)
    raise ValueError(f"unknown AEAD {name!r}")


# ---------------------------------------------------------------- X25519 / Ed25519
def x25519_keygen() -> tuple[bytes, bytes]:
    sk = x25519.X25519PrivateKey.generate()
    return sk.public_key().public_bytes(**_RAW), sk.private_bytes(**_RAW_PRIV)


def x25519_dh(sk: bytes, peer_pk: bytes) -> bytes:
    """Raises ValueError if the result is the all-zero point (low-order input)."""
    return x25519.X25519PrivateKey.from_private_bytes(sk).exchange(
        x25519.X25519PublicKey.from_public_bytes(peer_pk)
    )


def ed25519_keygen() -> tuple[bytes, bytes]:
    sk = ed25519.Ed25519PrivateKey.generate()
    return sk.public_key().public_bytes(**_RAW), sk.private_bytes(**_RAW_PRIV)


def ed25519_sign(sk: bytes, msg: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(sk).sign(msg)


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- ML-KEM / ML-DSA (liboqs)
@lru_cache(maxsize=1)
def _oqs():
    try:
        import oqs  # noqa: WPS433
    except Exception as exc:  # ImportError, or liboqs shared library missing
        raise PQUnavailableError(
            "liboqs-python / liboqs is required for post-quantum suites. "
            "Run scripts/install_liboqs.sh, or use an ECC-* suite."
        ) from exc
    return oqs


def pq_available() -> bool:
    try:
        _oqs()
        return True
    except PQUnavailableError:
        return False


def mlkem_keygen() -> tuple[bytes, bytes]:
    oqs = _oqs()
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        pk = kem.generate_keypair()
        return pk, kem.export_secret_key()


def mlkem_encap(pk: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret)."""
    oqs = _oqs()
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        return kem.encap_secret(pk)


def mlkem_decap(sk: bytes, ct: bytes) -> bytes:
    oqs = _oqs()
    with oqs.KeyEncapsulation(KEM_ALG, secret_key=sk) as kem:
        return kem.decap_secret(ct)


def mldsa_keygen() -> tuple[bytes, bytes]:
    oqs = _oqs()
    with oqs.Signature(SIG_ALG) as sig:
        pk = sig.generate_keypair()
        return pk, sig.export_secret_key()


def mldsa_sign(sk: bytes, msg: bytes) -> bytes:
    oqs = _oqs()
    with oqs.Signature(SIG_ALG, secret_key=sk) as sig:
        return sig.sign(msg)


def mldsa_verify(pk: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    oqs = _oqs()
    try:
        with oqs.Signature(SIG_ALG) as sig:
            return bool(sig.verify(msg, sig_bytes, pk))
    except Exception:
        return False
