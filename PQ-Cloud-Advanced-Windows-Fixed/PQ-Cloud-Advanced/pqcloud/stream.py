"""Chunked authenticated streaming encryption.

Nonce for chunk i = 7-byte random prefix || 4-byte big-endian counter ||
1-byte final-chunk flag. Every chunk is an independent AEAD message bound to
SHA-256(header) as associated data. Hashes are folded into an incremental
Merkle accumulator; callers may optionally pass a binary ``leaf_sink`` to
persist the 32-byte leaf hashes without retaining them in RAM.

Memory used by this module is O(chunk_size + log(number_of_chunks)). A caller
must discard a destination stream after any decryption exception because the
final whole-object Merkle check is only known after all chunks have been read.
"""
from __future__ import annotations

from typing import BinaryIO

from . import merkle
from .errors import FormatError, IntegrityError
from .primitives import TAG_LEN

DEFAULT_CHUNK = 64 * 1024
MAX_CHUNK = 64 * 1024 * 1024
MAX_CHUNKS = 2**32 - 1


def chunk_nonce(prefix: bytes, index: int, last: bool) -> bytes:
    if len(prefix) != 7:
        raise FormatError("nonce prefix must be 7 bytes")
    if index < 0 or index >= MAX_CHUNKS:
        raise FormatError("too many chunks for a single stream")
    return prefix + index.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def read_exact(f: BinaryIO, n: int) -> bytes:
    """Read up to n bytes, looping over short reads; returns fewer only at EOF."""
    if n <= 0:
        return b""
    buf = bytearray()
    while len(buf) < n:
        part = f.read(n - len(buf))
        if not part:
            break
        buf.extend(part)
    return bytes(buf)


def _record_leaf(acc: merkle.MerkleAccumulator, sink: BinaryIO | None, ciphertext: bytes) -> None:
    leaf = merkle.leaf_hash(ciphertext)
    acc.add(leaf)
    if sink is not None:
        sink.write(leaf)


def encrypt(fin: BinaryIO, fout: BinaryIO, aead, prefix: bytes, chunk_size: int, aad: bytes,
            leaf_sink: BinaryIO | None = None) -> tuple[bytes, int, int]:
    """Encrypt a stream, always emitting one authenticated chunk for empty input.

    Returns ``(merkle_root, chunk_count, plaintext_length)``. When a persistent
    audit index is needed, the caller passes ``leaf_sink`` and the leaf hashes
    are written sequentially there.
    """
    if not 1 <= chunk_size <= MAX_CHUNK:
        raise FormatError("chunk size out of range")
    acc = merkle.MerkleAccumulator()
    index = pt_len = 0
    cur = read_exact(fin, chunk_size)
    while True:
        nxt = read_exact(fin, chunk_size) if len(cur) == chunk_size else b""
        last = not nxt
        ct = aead.encrypt(chunk_nonce(prefix, index, last), cur, aad)
        fout.write(ct)
        _record_leaf(acc, leaf_sink, ct)
        pt_len += len(cur)
        index += 1
        if index > MAX_CHUNKS:
            raise FormatError("too many chunks for a single stream")
        if last:
            return acc.root(), index, pt_len
        cur = nxt


def decrypt(fin: BinaryIO, fout: BinaryIO, aead, prefix: bytes, chunk_size: int, aad: bytes, data_len: int,
            leaf_sink: BinaryIO | None = None) -> tuple[bytes, int, int]:
    """Decrypt an exact ciphertext region and return (root, chunks, plaintext length).

    Chunk boundaries and the final flag are derived from the authenticated
    format's physical ciphertext length. The caller must discard ``fout`` on
    any exception, including a late Merkle-root mismatch in its caller.
    """
    from cryptography.exceptions import InvalidTag

    if not 1 <= chunk_size <= MAX_CHUNK:
        raise FormatError("chunk size out of range")
    if data_len < TAG_LEN:
        raise IntegrityError("ciphertext region too short")
    full = chunk_size + TAG_LEN
    acc = merkle.MerkleAccumulator()
    remaining = data_len
    index = pt_len = 0
    while remaining > 0:
        last = remaining <= full
        size = remaining if last else full
        ct = read_exact(fin, size)
        if len(ct) != size:
            raise IntegrityError("unexpected end of file")
        try:
            pt = aead.decrypt(chunk_nonce(prefix, index, last), ct, aad)
        except InvalidTag:
            raise IntegrityError(f"authentication failed at chunk {index}") from None
        fout.write(pt)
        _record_leaf(acc, leaf_sink, ct)
        pt_len += len(pt)
        remaining -= size
        index += 1
        if index > MAX_CHUNKS:
            raise FormatError("too many chunks for a single stream")
    return acc.root(), index, pt_len
