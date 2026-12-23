"""Vault: client-side-encrypted object store on top of any Storage backend.

Object layout handed to the storage backend:
    objects/<id>/data.pqc    encrypted container (see core.py)
    objects/<id>/keys.json   per-recipient wrapped file keys (rewritten on share/revoke)
    objects/<id>/tree.bin    preorder Merkle node index for bounded proof range reads
    objects/<id>/meta.json   advisory metadata (never trusted for security decisions)
    directory/<fp>.json      public identities

No plaintext is uploaded by Vault, but the caller's endpoint and any managed web
application may process plaintext. The web application's trust model is documented
in docs/threat-model.md.
"""
from __future__ import annotations

import json
import os
import random
import secrets
import tempfile
from dataclasses import dataclass, field

from . import core, merkle
from .errors import AuthenticationError, FormatError, IntegrityError, PQCloudError
from .keys import Identity, PublicIdentity
from .primitives import TAG_LEN
from .storage import Storage
from .stream import DEFAULT_CHUNK


class RangeReader:
    """Read-only seekable file object backed by ranged GETs (used to parse header/trailer cheaply)."""

    def __init__(self, storage: Storage, key: str):
        self.s, self.k, self.pos = storage, key, 0
        self.total = storage.size(key)
        self.requests = 1  # storage.size() is normally a HEAD/stat request
        self.bytes = 0

    def seek(self, off, whence=0):
        if whence == 0:
            pos = off
        elif whence == 1:
            pos = self.pos + off
        elif whence == 2:
            pos = self.total + off
        else:
            raise ValueError("invalid seek whence")
        if pos < 0:
            raise ValueError("negative seek position")
        self.pos = pos
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        if n < 0:
            n = self.total - self.pos
        n = max(0, min(n, self.total - self.pos))
        data = self.s.get_range(self.k, self.pos, n) if n else b""
        self.requests += 1
        self.bytes += len(data)
        self.pos += len(data)
        return data


@dataclass
class AuditReport:
    ok: bool
    signature_ok: bool
    n_chunks: int
    sampled: list = field(default_factory=list)
    failed: list = field(default_factory=list)
    bytes_fetched: int = 0
    requests: int = 0
    detail: str = ""


class Vault:
    def __init__(self, storage: Storage):
        self.s = storage

    # ---- directory ------------------------------------------------------------
    def register(self, pub: PublicIdentity) -> None:
        self.s.put(f"directory/{pub.fingerprint}.json", json.dumps(pub.to_dict()).encode())

    def lookup(self, fp: str) -> PublicIdentity:
        if not (isinstance(fp, str) and len(fp) == 64 and all(c in "0123456789abcdef" for c in fp)):
            raise FormatError("bad fingerprint")
        key = f"directory/{fp}.json"
        try:
            if self.s.size(key) > 64 * 1024:
                raise FormatError("public identity record exceeds size limit")
            raw = self.s.get(key)
            if len(raw) > 64 * 1024:
                raise FormatError("public identity record exceeds size limit")
        except FileNotFoundError:
            raise PQCloudError(f"unknown identity {fp[:12]}") from None
        try:
            pub = PublicIdentity.from_dict(json.loads(raw))
        except PQCloudError:
            raise
        except Exception:
            raise FormatError("malformed public identity record") from None
        if pub.fingerprint != fp:          # directory entries are self-certifying
            raise AuthenticationError("directory entry does not match its fingerprint")
        return pub

    # ---- objects --------------------------------------------------------------
    def _key(self, oid: str, name: str) -> str:
        if not (len(oid) == 32 and all(c in "0123456789abcdef" for c in oid)):
            raise FormatError("bad object id")
        return f"objects/{oid}/{name}"

    def meta(self, oid: str) -> dict:
        key = self._key(oid, "meta.json")
        try:
            if self.s.size(key) > 1024 * 1024:
                raise FormatError("object metadata exceeds size limit")
            raw = self.s.get(key)
            if len(raw) > 1024 * 1024:
                raise FormatError("object metadata exceeds size limit")
            value = json.loads(raw)
        except FileNotFoundError:
            raise PQCloudError("object metadata not found") from None
        except Exception:
            raise FormatError("malformed object metadata") from None
        if not isinstance(value, dict) or value.get("id") != oid:
            raise FormatError("object metadata does not match object id")
        return value

    def upload(self, src: str, owner: Identity, recipients: list[PublicIdentity], suite: str = "PQH-AESGCM",
               chunk_size: int | None = None, label: str = "") -> str:
        """Upload a file path through the streaming client-side encryption pipeline."""
        with open(src, "rb") as fi:
            return self.upload_stream(fi, owner, recipients, suite=suite, chunk_size=chunk_size, label=label)

    def upload_stream(self, src, owner: Identity, recipients: list[PublicIdentity], suite: str = "PQH-AESGCM",
                      chunk_size: int | None = None, label: str = "") -> str:
        """Encrypt a binary input stream and store only ciphertext/key material.

        A temporary ciphertext file is used because the Storage interface uploads
        files efficiently. Plaintext is not copied to an additional application-
        created file; note that a web framework may itself spool multipart request
        bodies to temporary storage before this method is called.
        """
        chunk_size = DEFAULT_CHUNK if chunk_size is None else int(chunk_size)
        oid = secrets.token_hex(16)
        rcpts = list(recipients)
        if owner.fingerprint not in {r.fingerprint for r in rcpts}:
            rcpts.insert(0, owner.public)
        if not rcpts:
            rcpts = [owner.public]
        try:
            with tempfile.TemporaryDirectory(prefix="pqcloud-encrypt-") as td:
                data_path = os.path.join(td, "data.pqc")
                leaves_path = os.path.join(td, "leaves.bin")
                tree_path = os.path.join(td, "tree.bin")
                with open(data_path, "wb") as encrypted, open(leaves_path, "wb") as leaves:
                    res = core.encrypt_stream(src, encrypted, owner, rcpts, suite=suite,
                                              chunk_size=chunk_size, leaf_sink=leaves)
                    encrypted.flush()
                    leaves.flush()
                    os.fsync(encrypted.fileno())
                    os.fsync(leaves.fileno())
                with open(leaves_path, "rb") as leaves, open(tree_path, "w+b") as tree:
                    indexed_root = merkle.build_index(leaves, tree, res.n_chunks)
                    tree.flush()
                    os.fsync(tree.fileno())
                if indexed_root != res.root:
                    raise IntegrityError("internal Merkle root mismatch while building audit index")
                self.s.put_file(self._key(oid, "data.pqc"), data_path)
                self.s.put_file(self._key(oid, "tree.bin"), tree_path)
                self.s.put(self._key(oid, "keys.json"), json.dumps(res.keyblock, separators=(",", ":")).encode())
                ctlen = os.path.getsize(data_path)
                meta = {
                    "schema_version": 2,
                    "id": oid,
                    "label": label,
                    "suite": res.suite,
                    "sender": owner.fingerprint,
                    "plaintext_bytes": res.pt_len,
                    "ciphertext_bytes": ctlen,
                    "chunks": res.n_chunks,
                    "chunk_size": chunk_size,
                    "root": res.root.hex(),
                    "audit_index": "preorder-merkle-v1",
                }
                self.s.put(self._key(oid, "meta.json"), json.dumps(meta, separators=(",", ":")).encode())
            self.register(owner.public)
            for r in rcpts:
                self.register(r)
            return oid
        except BaseException:
            # Avoid leaving half-created object prefixes if a backend upload fails.
            try:
                self.s.delete(f"objects/{oid}/")
            except Exception:
                pass
            raise

    def _read_keyblock(self, oid: str) -> dict:
        key = self._key(oid, "keys.json")
        try:
            size = self.s.size(key)
            if size > core.MAX_KEYBLOCK_BYTES:
                raise FormatError("object key block exceeds the maximum supported size")
            raw = self.s.get(key)
            if len(raw) > core.MAX_KEYBLOCK_BYTES:
                raise FormatError("object key block exceeds the maximum supported size")
            if len(raw) != size:
                raise FormatError("object key block size changed during read")
            kb = json.loads(raw)
            core._validate_keyblock_shape(kb)
            return kb
        except (FileNotFoundError, KeyError):
            raise PQCloudError("object key block not found") from None
        except (FormatError, PQCloudError):
            raise
        except Exception:
            raise FormatError("malformed object key block or storage response") from None

    def download(self, oid: str, me: Identity, dst: str, policy: core.Policy = core.Policy()) -> dict:
        keyblock = self._read_keyblock(oid)
        with tempfile.TemporaryDirectory() as td:
            tmp = os.path.join(td, "data.pqc")
            self.s.get_file(self._key(oid, "data.pqc"), tmp)
            with open(tmp, "rb") as f:
                sender_fp = core.parse(f).header.sender          # trust the signed header, not meta.json
            return core.decrypt_file(tmp, dst, me, self.lookup(sender_fp), keyblock, policy)

    def download_to_stream(self, oid: str, me: Identity, fout, policy: core.Policy = core.Policy()) -> dict:
        """Decrypt an object into a caller-managed binary stream.

        The caller must keep the output private until this method returns, since
        the final Merkle-root comparison occurs after streaming all chunks.
        """
        keyblock = self._read_keyblock(oid)
        with tempfile.TemporaryDirectory(prefix="pqcloud-download-") as td:
            tmp = os.path.join(td, "data.pqc")
            self.s.get_file(self._key(oid, "data.pqc"), tmp)
            with open(tmp, "rb") as fin:
                parsed = core.parse(fin)
                sender_pub = self.lookup(parsed.header.sender)
                return core.decrypt_stream(fin, fout, me, sender_pub, keyblock, policy)

    def _verify_object_keyblock_binding(self, oid: str, keyblock: dict) -> None:
        """Bind mutable key-block operations to the authenticated data header.

        Only header/trailer byte ranges are fetched; the ciphertext body is not
        downloaded for a share/revoke operation.
        """
        rr = RangeReader(self.s, self._key(oid, "data.pqc"))
        parsed = core.parse(rr)
        suite = core.get_suite(parsed.header.suite)
        core.sig.verify(self.lookup(parsed.header.sender), suite,
                        core.sig_message(parsed.hh, parsed.root, parsed.n_chunks, parsed.pt_len), parsed.signature)
        core._check_keyblock(keyblock, parsed.header, parsed.hh)

    def share(self, oid: str, holder: Identity, new: list[PublicIdentity]) -> None:
        kb = self._read_keyblock(oid)
        self._verify_object_keyblock_binding(oid, kb)
        updated = core.add_recipients(kb, holder, new)
        self.s.put(self._key(oid, "keys.json"), json.dumps(updated, separators=(",", ":")).encode())
        for r in new:
            self.register(r)

    def revoke(self, oid: str, fingerprints: set[str]) -> None:
        """Soft revoke: delete the wrapped keys (O(#recipients) bytes rewritten)."""
        kb = self._read_keyblock(oid)
        self._verify_object_keyblock_binding(oid, kb)
        updated = core.remove_recipients(kb, set(fingerprints))
        self.s.put(self._key(oid, "keys.json"), json.dumps(updated, separators=(",", ":")).encode())

    def rotate(self, oid: str, owner: Identity, keep: list[PublicIdentity], suite: str | None = None) -> str:
        """Hard revoke: re-encrypt under a fresh file key for `keep` only; delete the old object."""
        meta = self.meta(oid)
        with tempfile.TemporaryDirectory(prefix="pqcloud-rotate-") as td:
            plain = os.path.join(td, "plain")
            verified = self.download(oid, owner, plain)
            # Cryptographic configuration comes from the authenticated container,
            # not mutable advisory metadata supplied by the untrusted backend.
            new = self.upload(plain, owner, keep, suite=suite or verified["suite"],
                              chunk_size=verified["chunk_size"], label=meta.get("label", ""))
        self.delete(oid)
        return new

    def delete(self, oid: str) -> None:
        self._key(oid, "meta.json")  # validate object ID before constructing a storage prefix
        self.s.delete(f"objects/{oid}/")

    def list_objects(self) -> list[str]:
        # Only expose completed objects: meta.json is written after all required
        # object components, and an interrupted upload is not a valid object.
        out = set()
        for key in self.s.list("objects/"):
            parts = key.split("/")
            if (len(parts) == 3 and parts[0] == "objects" and parts[2] == "meta.json"
                    and len(parts[1]) == 32 and all(c in "0123456789abcdef" for c in parts[1])):
                out.add(parts[1])
        return sorted(out)

    # ---- integrity auditing (needs NO decryption key) ---------------------------
    def audit(self, oid: str, k: int = 16, rng: random.Random | None = None) -> AuditReport:
        """Verify the signed ciphertext root and sample chunks using indexed proofs.

        The audit retrieves the header/trailer by range, then only the selected
        ciphertext chunks and the sibling Merkle nodes needed for their proofs.
        Sibling-node requests are coalesced into short contiguous ranges. Memory
        and transferred Merkle metadata therefore scale with the sampled proof
        paths, not with the total number of chunks.

        For a uniformly sampled set of k distinct chunks, corruption affecting a
        fraction f of chunks is detected with probability 1-C(N-m,k)/C(N,k),
        where m is the number of corrupted chunks (approximately 1-(1-f)^k).
        This is a probabilistic integrity audit, not a proof of retrievability.
        """
        if not isinstance(k, int) or k < 1:
            raise ValueError("k must be a positive integer")
        rng = rng or random.SystemRandom()
        data_key = self._key(oid, "data.pqc")
        tree_key = self._key(oid, "tree.bin")
        try:
            rr = RangeReader(self.s, data_key)
        except Exception as exc:
            return AuditReport(False, False, 0, detail=f"data object unavailable: {exc}")
        try:
            p = core.parse(rr)
            st = core.get_suite(p.header.suite)
            core.sig.verify(self.lookup(p.header.sender), st,
                            core.sig_message(p.hh, p.root, p.n_chunks, p.pt_len), p.signature)
        except PQCloudError as exc:
            return AuditReport(False, False, 0, detail=f"signature/format check failed: {exc}",
                               bytes_fetched=rr.bytes, requests=rr.requests)
        expected_tree_size = merkle.expected_node_count(p.n_chunks) * merkle.HASH_SIZE
        try:
            actual_tree_size = self.s.size(tree_key)
        except Exception as exc:
            return AuditReport(False, True, p.n_chunks, detail=f"Merkle audit index unavailable: {exc}",
                               bytes_fetched=rr.bytes, requests=rr.requests + 1)
        if actual_tree_size != expected_tree_size:
            return AuditReport(False, True, p.n_chunks, detail="Merkle audit index has an invalid size",
                               bytes_fetched=rr.bytes, requests=rr.requests + 1)

        idxs = sorted(rng.sample(range(p.n_chunks), min(k, p.n_chunks)))
        full = p.header.chunk_size + TAG_LEN
        chunks: dict[int, bytes] = {}
        fetched, reqs = rr.bytes, rr.requests + 1  # + one object-size/HEAD request
        for i in idxs:
            off = p.data_start + i * full
            length = min(full, p.data_len - i * full)
            chunk = self.s.get_range(data_key, off, length)
            chunks[i] = chunk
            fetched += len(chunk)
            reqs += 1

        # Collect the Merkle-node indices for all paths and fetch the shared
        # nodes once, merging consecutive node positions into bounded range GETs.
        required = {0}
        paths: dict[int, list[int]] = {}
        for i in idxs:
            path = merkle.proof_node_indices(p.n_chunks, i)
            paths[i] = path
            required.update(path)
        ordered = sorted(required)
        node_values: dict[int, bytes] = {}
        pos = 0
        try:
            while pos < len(ordered):
                end = pos + 1
                while (end < len(ordered) and ordered[end] == ordered[end - 1] + 1
                       and end - pos < 256):
                    end += 1
                first, last = ordered[pos], ordered[end - 1]
                raw = self.s.get_range(tree_key, first * merkle.HASH_SIZE,
                                       (last - first + 1) * merkle.HASH_SIZE)
                fetched += len(raw)
                reqs += 1
                expected_len = (last - first + 1) * merkle.HASH_SIZE
                if len(raw) != expected_len:
                    raise IntegrityError("truncated Merkle audit index range")
                for j in range(first, last + 1):
                    off = (j - first) * merkle.HASH_SIZE
                    node_values[j] = raw[off:off + merkle.HASH_SIZE]
                pos = end
        except Exception as exc:
            return AuditReport(False, True, p.n_chunks, idxs, list(idxs), fetched, reqs,
                               f"failed to retrieve Merkle proof nodes: {exc}")

        if node_values.get(0) != p.root:
            return AuditReport(False, True, p.n_chunks, idxs, list(idxs), fetched, reqs,
                               "Merkle audit index root does not match signed root")
        failed = []
        for i in idxs:
            proof = [node_values[j] for j in paths[i]]
            if not chunks[i] or not merkle.verify_inclusion(
                    merkle.leaf_hash(chunks[i]), i, p.n_chunks, proof, p.root):
                failed.append(i)
        return AuditReport(not failed, True, p.n_chunks, idxs, failed, fetched, reqs,
                           "all sampled chunks verified" if not failed else f"{len(failed)} sampled chunk(s) failed")

