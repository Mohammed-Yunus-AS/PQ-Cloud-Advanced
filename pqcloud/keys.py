"""Identities: a long-term key bundle (X25519, Ed25519, ML-KEM-768, ML-DSA-65).

The private bundle is stored encrypted with scrypt -> AES-256-GCM.
The public bundle is a small JSON document; its SHA-256 is the identity fingerprint.
"""
from __future__ import annotations

import base64
import json
import os
import re
import tempfile
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import primitives as P
from .errors import FormatError, PQCloudError

DEFAULT_SCRYPT_N = 2 ** 15


def b64e(b: bytes | None) -> str | None:
    return None if b is None else base64.b64encode(b).decode()


def b64d(s: str | None) -> bytes | None:
    if s is None:
        return None
    if not isinstance(s, str):
        raise ValueError("base64 value must be text")
    return base64.b64decode(s, validate=True)


@dataclass(frozen=True)
class PublicIdentity:
    name: str
    x25519: bytes
    ed25519: bytes
    mlkem: bytes | None = None
    mldsa: bytes | None = None

    @property
    def has_pq(self) -> bool:
        return self.mlkem is not None and self.mldsa is not None

    @property
    def fingerprint(self) -> str:
        return P.sha256(
            b"pqcloud-id-v1", self.x25519, self.ed25519, self.mlkem or b"", self.mldsa or b""
        ).hex()

    def to_dict(self) -> dict:
        return {"v": 1, "name": self.name, "x25519": b64e(self.x25519), "ed25519": b64e(self.ed25519),
                "mlkem": b64e(self.mlkem), "mldsa": b64e(self.mldsa)}

    @classmethod
    def from_dict(cls, d: dict) -> "PublicIdentity":
        try:
            if not isinstance(d, dict) or type(d.get("v", 1)) is not int or d.get("v", 1) != 1:
                raise FormatError("unsupported public identity version")
            name = d["name"]
            x25519_pk = b64d(d["x25519"])
            ed25519_pk = b64d(d["ed25519"])
            mlkem_pk = b64d(d.get("mlkem"))
            mldsa_pk = b64d(d.get("mldsa"))
            if not isinstance(name, str) or not 1 <= len(name) <= 128:
                raise FormatError("invalid identity name")
            if x25519_pk is None or len(x25519_pk) != 32 or ed25519_pk is None or len(ed25519_pk) != 32:
                raise FormatError("invalid X25519/Ed25519 public-key length")
            if (mlkem_pk is None) != (mldsa_pk is None):
                raise FormatError("post-quantum public keys must be present as a pair")
            if mlkem_pk is not None and (len(mlkem_pk) != P.MLKEM768_PUBLIC_KEY_BYTES or len(mldsa_pk) != P.MLDSA65_PUBLIC_KEY_BYTES):
                raise FormatError("invalid ML-KEM-768/ML-DSA-65 public-key length")
            return cls(name, x25519_pk, ed25519_pk, mlkem_pk, mldsa_pk)
        except FormatError:
            raise
        except KeyError as exc:
            raise FormatError(f"bad public identity: missing {exc}") from None
        except Exception:
            raise FormatError("malformed public identity") from None

    def save(self, path: str) -> None:
        target = os.path.abspath(path)
        parent = os.path.dirname(target) or "."
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(target) + ".", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.to_dict(), f, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, target)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise

    @classmethod
    def load(cls, path: str) -> "PublicIdentity":
        with open(path) as f:
            return cls.from_dict(json.load(f))


@dataclass
class Identity:
    public: PublicIdentity
    x25519_sk: bytes = field(repr=False)
    ed25519_sk: bytes = field(repr=False)
    mlkem_sk: bytes | None = field(default=None, repr=False)
    mldsa_sk: bytes | None = field(default=None, repr=False)

    @property
    def fingerprint(self) -> str:
        return self.public.fingerprint

    @property
    def name(self) -> str:
        return self.public.name


def generate_identity(name: str, pq: bool = True) -> Identity:
    xpk, xsk = P.x25519_keygen()
    epk, esk = P.ed25519_keygen()
    kpk = ksk = dpk = dsk = None
    if pq:
        kpk, ksk = P.mlkem_keygen()
        dpk, dsk = P.mldsa_keygen()
    return Identity(PublicIdentity(name, xpk, epk, kpk, dpk), xsk, esk, ksk, dsk)


# ---------------------------------------------------------------- passphrase-protected storage
def _kdf(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode())


def save_private(identity: Identity, path: str, passphrase: str, scrypt_n: int = DEFAULT_SCRYPT_N) -> None:
    if not isinstance(passphrase, str) or len(passphrase) < 10:
        raise ValueError("passphrase must be at least 10 characters")
    if len(identity.x25519_sk) != 32 or len(identity.ed25519_sk) != 32:
        raise ValueError("invalid X25519/Ed25519 private-key length")
    has_pq_public = identity.public.has_pq
    has_pq_private = identity.mlkem_sk is not None and identity.mldsa_sk is not None
    if has_pq_public != has_pq_private or (identity.mlkem_sk is None) != (identity.mldsa_sk is None):
        raise ValueError("post-quantum public and private keys must be present as a pair")
    if has_pq_private and (len(identity.mlkem_sk) != P.MLKEM768_SECRET_KEY_BYTES
                           or len(identity.mldsa_sk) != P.MLDSA65_SECRET_KEY_BYTES):
        raise ValueError("invalid ML-KEM-768/ML-DSA-65 private-key length")
    if scrypt_n < 2**10 or scrypt_n > 2**17 or scrypt_n & (scrypt_n - 1):
        raise ValueError("scrypt_n must be a power of two between 2^10 and 2^17")
    secret = json.dumps({
        "x25519": b64e(identity.x25519_sk), "ed25519": b64e(identity.ed25519_sk),
        "mlkem": b64e(identity.mlkem_sk), "mldsa": b64e(identity.mldsa_sk),
        "public": identity.public.to_dict(),
    }, separators=(",", ":")).encode()
    salt, nonce = os.urandom(16), os.urandom(12)
    aad = b"pqcloud-identity-v1" + identity.fingerprint.encode()
    ct = AESGCM(_kdf(passphrase, salt, scrypt_n, 8, 1)).encrypt(nonce, secret, aad)
    doc = {"v": 1, "kdf": "scrypt", "n": scrypt_n, "r": 8, "p": 1, "fingerprint": identity.fingerprint,
           "salt": b64e(salt), "nonce": b64e(nonce), "ct": b64e(ct)}
    target = os.path.abspath(path)
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(target) + ".", suffix=".tmp", dir=parent)
    try:
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def load_private(path: str, passphrase: str) -> Identity:
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except Exception:
        raise FormatError("malformed identity file") from None
    if not isinstance(doc, dict) or type(doc.get("v")) is not int or doc.get("v") != 1 or doc.get("kdf") != "scrypt":
        raise FormatError("unsupported identity file")
    try:
        n, r, p = int(doc["n"]), int(doc["r"]), int(doc["p"])
        if (n < 2**10 or n > 2**18 or n & (n - 1) or not 1 <= r <= 16 or not 1 <= p <= 8
                or n * r > 2**20):
            raise FormatError("scrypt parameters outside safe limits")
        salt, nonce, ciphertext = b64d(doc["salt"]), b64d(doc["nonce"]), b64d(doc["ct"])
        fp = doc["fingerprint"]
        if not isinstance(fp, str) or not re.fullmatch(r"[0-9a-f]{64}", fp):
            raise FormatError("invalid identity fingerprint")
        if salt is None or len(salt) != 16 or nonce is None or len(nonce) != 12 or ciphertext is None or len(ciphertext) < 16:
            raise FormatError("invalid identity encryption dimensions")
    except FormatError:
        raise
    except Exception:
        raise FormatError("malformed identity encryption parameters") from None
    aad = b"pqcloud-identity-v1" + fp.encode()
    try:
        key = _kdf(passphrase, salt, n, r, p)
        secret = json.loads(AESGCM(key).decrypt(nonce, ciphertext, aad))
        pub = PublicIdentity.from_dict(secret["public"])
        identity = Identity(pub, b64d(secret["x25519"]), b64d(secret["ed25519"]),
                            b64d(secret.get("mlkem")), b64d(secret.get("mldsa")))
        if identity.fingerprint != fp:
            raise FormatError("identity fingerprint does not match decrypted public keys")
        if len(identity.x25519_sk) != 32 or len(identity.ed25519_sk) != 32:
            raise FormatError("invalid private-key length")
        if (identity.public.has_pq != (identity.mlkem_sk is not None and identity.mldsa_sk is not None)
                or (identity.mlkem_sk is None) != (identity.mldsa_sk is None)):
            raise FormatError("post-quantum public/private key presence does not match")
        if identity.mlkem_sk is not None and len(identity.mlkem_sk) != P.MLKEM768_SECRET_KEY_BYTES:
            raise FormatError("invalid ML-KEM-768 private-key length")
        if identity.mldsa_sk is not None and len(identity.mldsa_sk) != P.MLDSA65_SECRET_KEY_BYTES:
            raise FormatError("invalid ML-DSA-65 private-key length")
        return identity
    except FormatError:
        raise
    except Exception:
        raise PQCloudError("wrong passphrase or corrupted identity file") from None

