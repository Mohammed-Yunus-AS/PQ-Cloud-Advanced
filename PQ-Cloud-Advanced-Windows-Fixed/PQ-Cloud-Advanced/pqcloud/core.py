"""PQC1 container: encrypt / decrypt / share / revoke.

On-disk layout of the data object (immutable once written):

    "PQC1" | u32 header_len | content_header(JSON) | chunk_0 ... chunk_{n-1} | trailer | u32 trailer_len
    trailer = merkle_root(32) | u64 n_chunks | u64 pt_len | u32 sig_len | hybrid_signature

The per-recipient wrapped file keys live in a SEPARATE small "key block" (JSON), so sharing and
revocation rewrite a few hundred bytes instead of re-encrypting the file. The sender signature
covers the content-header hash and the Merkle root of all ciphertext chunks - not the key block.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import time
from dataclasses import dataclass, field
from typing import BinaryIO

from . import kem, merkle, sig, stream
from . import primitives as P
from .errors import (AuthenticationError, FormatError, IntegrityError, NotRecipientError,
                     PolicyError, PQCloudError)
from .keys import Identity, PublicIdentity
from .suites import Suite, get_suite

MAGIC = b"PQC1"
MAX_HEADER = 1 << 16
MAX_TRAILER = 1 << 20
MAX_RECIPIENTS = 10_000
MAX_KEYBLOCK_BYTES = 32 * 1024 * 1024
SIG_DOMAIN = b"PQC1-SIG-v1"


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _b(x: bytes) -> str:
    return base64.b64encode(x).decode()


def _ub(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


@dataclass(frozen=True)
class Policy:
    """Receiver-side policy. require_pq=True defeats suite-downgrade attacks."""
    require_pq: bool = False
    allowed_suites: frozenset | None = None

    def check(self, suite: Suite) -> None:
        if self.require_pq and not suite.pq:
            raise PolicyError(f"policy requires a post-quantum suite, got {suite.name}")
        if self.allowed_suites is not None and suite.name not in self.allowed_suites:
            raise PolicyError(f"suite {suite.name} not allowed by policy")


@dataclass
class Header:
    suite: str
    file_id: bytes
    chunk_size: int
    nonce_prefix: bytes
    sender: str
    created: int

    def to_bytes(self) -> bytes:
        return _canon({"v": 1, "suite": self.suite, "file_id": _b(self.file_id),
                       "chunk_size": self.chunk_size, "nonce_prefix": _b(self.nonce_prefix),
                       "sender": self.sender, "created": self.created})

    @classmethod
    def parse(cls, raw: bytes) -> "Header":
        try:
            d = json.loads(raw)
            required = {"v", "suite", "file_id", "chunk_size", "nonce_prefix", "sender", "created"}
            if not isinstance(d, dict) or set(d) != required:
                raise FormatError("malformed header fields")
            if type(d["v"]) is not int or d["v"] != 1:
                raise FormatError("unsupported container version")
            # The writer emits canonical JSON. Reject duplicate keys, alternate
            # encodings, and type coercions such as true -> 1 in security fields.
            if _canon(d) != raw:
                raise FormatError("non-canonical header encoding")
            suite = d["suite"]
            if not isinstance(suite, str):
                raise FormatError("invalid cipher suite")
            get_suite(suite)
            sender = d["sender"]
            if not isinstance(sender, str) or len(sender) != 64 or any(c not in "0123456789abcdef" for c in sender):
                raise FormatError("invalid sender fingerprint")
            if type(d["chunk_size"]) is not int or type(d["created"]) is not int:
                raise FormatError("invalid integer header field")
            if not isinstance(d["file_id"], str) or not isinstance(d["nonce_prefix"], str):
                raise FormatError("invalid encoded header field")
            h = cls(suite, _ub(d["file_id"]), d["chunk_size"], _ub(d["nonce_prefix"]),
                    sender, d["created"])
        except FormatError:
            raise
        except Exception:
            raise FormatError("malformed header") from None
        if (not 1 <= h.chunk_size <= stream.MAX_CHUNK or len(h.nonce_prefix) != 7
                or len(h.file_id) != 16 or h.created < 0):
            raise FormatError("header field out of range")
        return h


def header_hash(header_bytes: bytes) -> bytes:
    return P.sha256(MAGIC, struct.pack(">I", len(header_bytes)), header_bytes)


def sig_message(hh: bytes, root: bytes, n: int, pt_len: int) -> bytes:
    return SIG_DOMAIN + hh + root + struct.pack(">QQ", n, pt_len)


def derive_stream_key(file_key: bytes, file_id: bytes, suite: Suite) -> bytes:
    return P.hkdf_sha256(file_key, b"pqcloud/v1/stream|" + suite.name.encode(), salt=file_id)


# ------------------------------------------------------------------ key block
def _wrap(suite: Suite, rcpt: PublicIdentity, file_key: bytes, hh: bytes) -> dict:
    ct_x, ct_pq, kek = kem.encapsulate(suite, rcpt, hh)
    nonce = os.urandom(P.NONCE_LEN)
    wrapped = P.make_aead(suite.aead, kek).encrypt(nonce, file_key, hh + rcpt.fingerprint.encode())
    return {"fp": rcpt.fingerprint, "name": rcpt.name, "ct_x": _b(ct_x), "ct_pq": _b(ct_pq),
            "nonce": _b(nonce), "wrapped": _b(wrapped)}


def _unwrap(suite: Suite, me: Identity, entry: dict, hh: bytes) -> bytes:
    try:
        kek = kem.decapsulate(suite, me, _ub(entry["ct_x"]), _ub(entry["ct_pq"]), hh)
        return P.make_aead(suite.aead, kek).decrypt(_ub(entry["nonce"]), _ub(entry["wrapped"]),
                                                    hh + me.fingerprint.encode())
    except PQCloudError:
        raise
    except Exception:
        raise IntegrityError("could not unwrap file key (key block tampered or wrong identity)") from None


def _entry_for(keyblock: dict, fp: str) -> dict:
    for e in keyblock.get("recipients", []):
        if e.get("fp") == fp:
            return e
    raise NotRecipientError("no wrapped key for this identity (not shared, or access revoked)")


def _validate_keyblock_shape(keyblock: dict) -> Suite:
    """Validate and bound the key block before any recipient-controlled decoding."""
    if not isinstance(keyblock, dict) or type(keyblock.get("v")) is not int or keyblock.get("v") != 1:
        raise IntegrityError("malformed key block")
    suite_name = keyblock.get("suite")
    if not isinstance(suite_name, str):
        raise IntegrityError("key block has no cipher suite")
    st = get_suite(suite_name)
    hh = keyblock.get("header_hash")
    if not isinstance(hh, str) or len(hh) != 64 or any(c not in "0123456789abcdef" for c in hh):
        raise IntegrityError("invalid key-block header hash")
    file_id_text = keyblock.get("file_id", "")
    if not isinstance(file_id_text, str) or len(file_id_text) != 24:
        raise IntegrityError("invalid key-block file identifier")
    try:
        file_id = _ub(file_id_text)
    except Exception:
        raise IntegrityError("invalid key-block file identifier") from None
    if len(file_id) != 16 or _b(file_id) != file_id_text:
        raise IntegrityError("invalid key-block file identifier")
    recipients = keyblock.get("recipients")
    if not isinstance(recipients, list) or len(recipients) > MAX_RECIPIENTS:
        raise IntegrityError("invalid recipient list")
    seen: set[str] = set()
    ct_pq_size = 4 * ((P.MLKEM768_CIPHERTEXT_BYTES + 2) // 3) if st.pq else 0
    expected_lengths = {"ct_x": (44, 32), "ct_pq": (ct_pq_size, P.MLKEM768_CIPHERTEXT_BYTES if st.pq else 0),
                        "nonce": (16, P.NONCE_LEN), "wrapped": (64, 32 + P.TAG_LEN)}
    for entry in recipients:
        if not isinstance(entry, dict):
            raise IntegrityError("malformed recipient entry")
        fp = entry.get("fp")
        if not isinstance(fp, str) or len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
            raise IntegrityError("invalid recipient fingerprint")
        if fp in seen:
            raise IntegrityError("duplicate recipient fingerprint")
        seen.add(fp)
        name = entry.get("name")
        if not isinstance(name, str) or not 1 <= len(name) <= 128:
            raise IntegrityError("invalid recipient name")
        decoded = {}
        for field_name, (encoded_len, raw_len) in expected_lengths.items():
            text = entry.get(field_name)
            if not isinstance(text, str) or len(text) != encoded_len:
                raise IntegrityError(f"invalid {field_name} length")
            try:
                raw = _ub(text)
            except Exception:
                raise IntegrityError(f"malformed {field_name}") from None
            if len(raw) != raw_len or _b(raw) != text:
                raise IntegrityError(f"invalid {field_name} encoding")
            decoded[field_name] = raw
    return st


def load_keyblock_file(path: str) -> dict:
    """Load a local recipient key block with a pre-read size limit and shape checks."""
    try:
        size = os.path.getsize(path)
        if size > MAX_KEYBLOCK_BYTES:
            raise FormatError("key block exceeds the maximum supported size")
        with open(path, "rb") as f:
            raw = f.read(MAX_KEYBLOCK_BYTES + 1)
        if len(raw) > MAX_KEYBLOCK_BYTES:
            raise FormatError("key block exceeds the maximum supported size")
        value = json.loads(raw)
        _validate_keyblock_shape(value)
        return value
    except FormatError:
        raise
    except Exception:
        raise FormatError("malformed key block file") from None


def _check_keyblock(keyblock: dict, hdr: Header, hh: bytes) -> None:
    _validate_keyblock_shape(keyblock)
    if keyblock.get("header_hash") != hh.hex() or keyblock.get("file_id") != _b(hdr.file_id):
        raise IntegrityError("key block does not belong to this data object")
    if keyblock.get("suite") != hdr.suite:
        raise IntegrityError("key block suite does not match signed data header")


def add_recipients(keyblock: dict, holder: Identity, new: list[PublicIdentity]) -> dict:
    """Give additional identities access by re-wrapping the file key. Ciphertext is untouched."""
    suite = _validate_keyblock_shape(keyblock)
    hh = bytes.fromhex(keyblock["header_hash"])
    file_key = _unwrap(suite, holder, _entry_for(keyblock, holder.fingerprint), hh)
    have = {e["fp"] for e in keyblock["recipients"]}
    out = dict(keyblock, recipients=list(keyblock["recipients"]))
    for r in new:
        if r.fingerprint not in have:
            if len(out["recipients"]) >= MAX_RECIPIENTS:
                raise PQCloudError(f"recipient count exceeds maximum ({MAX_RECIPIENTS})")
            out["recipients"].append(_wrap(suite, r, file_key, hh))
            have.add(r.fingerprint)
    return out


def remove_recipients(keyblock: dict, fingerprints: set[str]) -> dict:
    """Soft revocation: drop wrapped keys. (A revoked party that already holds the file key can
    still decrypt ciphertext it saved earlier - use Vault.rotate() for hard revocation.)"""
    _validate_keyblock_shape(keyblock)
    return dict(keyblock, recipients=[e for e in keyblock["recipients"] if e["fp"] not in fingerprints])


# ------------------------------------------------------------------ encrypt
@dataclass
class EncryptResult:
    keyblock: dict
    root: bytes
    # Kept as an empty compatibility field. Large-file encryption no longer
    # retains every leaf hash in RAM; pass leaf_sink= to stream them to disk.
    leaves: list = field(default_factory=list, repr=False)
    n_chunks: int = 0
    pt_len: int = 0
    ct_len: int = 0
    suite: str = ""
    file_id: bytes = b""


def encrypt_stream(fin: BinaryIO, fout: BinaryIO, sender: Identity, recipients: list[PublicIdentity],
                   suite: str = "PQH-AESGCM", chunk_size: int = stream.DEFAULT_CHUNK,
                   leaf_sink: BinaryIO | None = None) -> EncryptResult:
    st = get_suite(suite)
    if not recipients:
        raise PQCloudError("at least one recipient is required")
    if len(recipients) > MAX_RECIPIENTS:
        raise PQCloudError(f"recipient count exceeds maximum ({MAX_RECIPIENTS})")
    if not 1 <= chunk_size <= stream.MAX_CHUNK:
        raise PQCloudError("chunk_size out of range")
    if st.pq and not sender.public.has_pq:
        raise PQCloudError("sender identity has no post-quantum keys")
    if st.pq and any(not r.has_pq for r in recipients):
        bad = next(r.name for r in recipients if not r.has_pq)
        raise PQCloudError(f"recipient {bad!r} has no post-quantum keys; cannot use {st.name}")
    fps = [r.fingerprint for r in recipients]
    if len(fps) != len(set(fps)):
        raise PQCloudError("duplicate recipient identity")
    file_key, file_id, prefix = os.urandom(32), os.urandom(16), os.urandom(7)
    hdr = Header(st.name, file_id, chunk_size, prefix, sender.fingerprint, int(time.time()))
    hb = hdr.to_bytes()
    hh = header_hash(hb)
    head = MAGIC + struct.pack(">I", len(hb)) + hb
    fout.write(head)
    aead = P.make_aead(st.aead, derive_stream_key(file_key, file_id, st))
    root, n, pt_len = stream.encrypt(fin, fout, aead, prefix, chunk_size, hh, leaf_sink=leaf_sink)
    signature = sig.sign(sender, st, sig_message(hh, root, n, pt_len))
    trailer = root + struct.pack(">QQI", n, pt_len, len(signature)) + signature
    fout.write(trailer + struct.pack(">I", len(trailer)))
    keyblock = {"v": 1, "suite": st.name, "file_id": _b(file_id), "header_hash": hh.hex(),
                "recipients": [_wrap(st, r, file_key, hh) for r in recipients]}
    ct_len = len(head) + pt_len + n * P.TAG_LEN + len(trailer) + 4
    return EncryptResult(keyblock, root, [], n, pt_len, ct_len, st.name, file_id)


# ------------------------------------------------------------------ parse / decrypt
@dataclass
class Parsed:
    header: Header
    hh: bytes
    data_start: int
    data_len: int
    root: bytes
    n_chunks: int
    pt_len: int
    signature: bytes


def parse(fin: BinaryIO) -> Parsed:
    """Parse and structurally validate a PQC1 data object without keys.

    The stream must be seekable. All integer and length checks are performed
    before callers attempt allocation or cryptographic processing.
    """
    try:
        fin.seek(0)
        if stream.read_exact(fin, 4) != MAGIC:
            raise FormatError("not a PQC1 container")
        raw_hl = stream.read_exact(fin, 4)
        if len(raw_hl) != 4:
            raise FormatError("truncated header length")
        (hl,) = struct.unpack(">I", raw_hl)
        if not 0 < hl <= MAX_HEADER:
            raise FormatError("bad header length")
        hb = stream.read_exact(fin, hl)
        if len(hb) != hl:
            raise FormatError("truncated header")
        hdr = Header.parse(hb)
        data_start = 8 + hl
        fin.seek(0, 2)
        total = fin.tell()
        if total < data_start + 4:
            raise FormatError("truncated container")
        fin.seek(total - 4)
        raw_tl = stream.read_exact(fin, 4)
        if len(raw_tl) != 4:
            raise FormatError("truncated trailer length")
        (tl,) = struct.unpack(">I", raw_tl)
        if not 52 <= tl <= MAX_TRAILER:
            raise FormatError("bad trailer length")
        tstart = total - 4 - tl
        if tstart < data_start:
            raise FormatError("trailer overlaps header")
        fin.seek(tstart)
        trailer = stream.read_exact(fin, tl)
        if len(trailer) != tl:
            raise FormatError("truncated trailer")
        root = trailer[:32]
        n, pt_len, sl = struct.unpack(">QQI", trailer[32:52])
        signature = trailer[52:]
        if not 1 <= n <= stream.MAX_CHUNKS:
            raise FormatError("invalid chunk count")
        if sl > MAX_TRAILER - 52 or len(signature) != sl:
            raise FormatError("bad signature length")
        data_len = tstart - data_start
        full = hdr.chunk_size + P.TAG_LEN
        expected_chunks = (data_len + full - 1) // full if data_len else 0
        if data_len < n * P.TAG_LEN or pt_len != data_len - n * P.TAG_LEN:
            raise FormatError("plaintext length does not match ciphertext region")
        if expected_chunks != n:
            raise FormatError("chunk count does not match ciphertext length")
        return Parsed(hdr, header_hash(hb), data_start, data_len, root, n, pt_len, signature)
    except FormatError:
        raise
    except (OSError, ValueError, TypeError, struct.error):
        raise FormatError("malformed PQC1 container") from None


def decrypt_stream(fin: BinaryIO, fout: BinaryIO, me: Identity, sender_pub: PublicIdentity,
                   keyblock: dict, policy: Policy = Policy()) -> dict:
    """Verify-then-decrypt. Writes plaintext to fout; on ANY exception the caller must discard it."""
    p = parse(fin)
    st = get_suite(p.header.suite)
    policy.check(st)
    if p.header.sender != sender_pub.fingerprint:
        raise AuthenticationError("data object was not created by the expected sender")
    sig.verify(sender_pub, st, sig_message(p.hh, p.root, p.n_chunks, p.pt_len), p.signature)
    _check_keyblock(keyblock, p.header, p.hh)
    file_key = _unwrap(st, me, _entry_for(keyblock, me.fingerprint), p.hh)
    aead = P.make_aead(st.aead, derive_stream_key(file_key, p.header.file_id, st))
    fin.seek(p.data_start)
    computed_root, n, pt_len = stream.decrypt(
        fin, fout, aead, p.header.nonce_prefix, p.header.chunk_size, p.hh, p.data_len
    )
    if n != p.n_chunks or pt_len != p.pt_len or computed_root != p.root:
        raise IntegrityError("ciphertext does not match the signed Merkle root")
    return {"suite": st.name, "chunks": n, "plaintext_bytes": pt_len,
            "chunk_size": p.header.chunk_size, "file_id": _b(p.header.file_id)}


# ------------------------------------------------------------------ path helpers

def _atomic_temp_path(dst: str) -> tuple[int, str]:
    target = os.path.abspath(dst)
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = __import__("tempfile").mkstemp(prefix="." + os.path.basename(target) + ".", suffix=".part", dir=parent)
    return fd, tmp


def encrypt_file(src: str, dst: str, sender: Identity, recipients: list[PublicIdentity], **kw) -> EncryptResult:
    """Encrypt to a same-directory temporary file and atomically publish on success."""
    fd, tmp = _atomic_temp_path(dst)
    try:
        with open(src, "rb") as fi, os.fdopen(fd, "wb") as fo:
            result = encrypt_stream(fi, fo, sender, recipients, **kw)
            fo.flush()
            os.fsync(fo.fileno())
        os.replace(tmp, dst)
        return result
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
        raise


def decrypt_file(src: str, dst: str, me: Identity, sender_pub: PublicIdentity, keyblock: dict,
                 policy: Policy = Policy()) -> dict:
    """Verify and decrypt into a private temporary file; publish only after all checks pass."""
    fd, tmp = _atomic_temp_path(dst)
    try:
        with open(src, "rb") as fi, os.fdopen(fd, "wb") as fo:
            info = decrypt_stream(fi, fo, me, sender_pub, keyblock, policy)
            fo.flush()
            os.fsync(fo.fileno())
        os.replace(tmp, dst)
        return info
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
        raise
