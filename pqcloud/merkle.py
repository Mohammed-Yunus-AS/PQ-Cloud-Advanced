"""RFC 6962-style Merkle tree utilities for ciphertext integrity.

Leaves are ``SHA256(0x00 || chunk)`` and internal nodes are
``SHA256(0x01 || left || right)``.  The tree uses the largest-power-of-two
split used by Certificate Transparency, so odd-sized trees are deterministic.

The project uses two paths:
* ``MerkleAccumulator`` calculates a root online in O(log n) RAM.
* ``build_index`` constructs a preorder on-disk index that allows proofs to be
  retrieved by random-access reads without loading every leaf into memory.

The index contains ``2*n-1`` 32-byte hashes. The root is node 0. For a subtree
with ``m`` leaves, its left child begins at ``node+1`` and its right child at
``node + 2*split(m)``. This representation is intentionally simple and auditable.
"""
from __future__ import annotations

import hashlib
from typing import BinaryIO, Callable

HASH_SIZE = 32


def _h(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def leaf_hash(chunk: bytes) -> bytes:
    return _h(b"\x00", chunk)


def node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != HASH_SIZE or len(right) != HASH_SIZE:
        raise ValueError("Merkle child hashes must be SHA-256 digests")
    return _h(b"\x01", left, right)


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n must be >= 2)."""
    if n < 2:
        raise ValueError("split requires at least two leaves")
    return 1 << ((n - 1).bit_length() - 1)


class MerkleAccumulator:
    """Incremental Merkle root calculator using O(log n) retained hashes."""

    def __init__(self) -> None:
        self._peaks: dict[int, bytes] = {}
        self.count = 0

    def add(self, leaf: bytes) -> None:
        if len(leaf) != HASH_SIZE:
            raise ValueError("leaf must be a SHA-256 digest")
        node = leaf
        level = 0
        while level in self._peaks:
            node = node_hash(self._peaks.pop(level), node)
            level += 1
        self._peaks[level] = node
        self.count += 1

    def root(self) -> bytes:
        if not self.count:
            return hashlib.sha256(b"").digest()
        # Fold from the smallest/rightmost mountain to the largest/leftmost.
        acc: bytes | None = None
        for level in sorted(self._peaks):
            peak = self._peaks[level]
            acc = peak if acc is None else node_hash(peak, acc)
        assert acc is not None
        return acc


def root(leaves: list[bytes]) -> bytes:
    """Compatibility/reference implementation; use MerkleAccumulator at scale."""
    acc = MerkleAccumulator()
    for leaf in leaves:
        acc.add(leaf)
    return acc.root()


def prove(leaves: list[bytes], index: int) -> list[bytes]:
    """Return an inclusion proof for a leaf in a small in-memory tree."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(index)
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return prove(leaves[:k], index) + [root(leaves[k:])]
    return prove(leaves[k:], index - k) + [root(leaves[:k])]


def expected_node_count(n: int) -> int:
    if n < 1:
        raise ValueError("Merkle tree must contain at least one leaf")
    return 2 * n - 1


def build_index(leaves_file: BinaryIO, index_file: BinaryIO, n_leaves: int) -> bytes:
    """Build a preorder node index from a file of contiguous 32-byte leaf hashes.

    The leaf input is read in leaf order. The output is preallocated and filled
    by seeking to each node position, so the routine keeps only O(log n) hashes
    in memory rather than a Python list containing all leaves.
    """
    if n_leaves < 1:
        raise ValueError("Merkle tree must contain at least one leaf")
    leaves_file.seek(0, 2)
    leaf_bytes = leaves_file.tell()
    if leaf_bytes != n_leaves * HASH_SIZE:
        raise ValueError("leaf-hash file length does not match the leaf count")
    total_nodes = expected_node_count(n_leaves)
    index_file.seek(0)
    index_file.truncate(total_nodes * HASH_SIZE)

    def build(node_pos: int, start: int, count: int) -> bytes:
        if count == 1:
            leaves_file.seek(start * HASH_SIZE)
            leaf = leaves_file.read(HASH_SIZE)
            if len(leaf) != HASH_SIZE:
                raise ValueError("truncated leaf-hash file")
            digest = leaf
        else:
            left_count = _split(count)
            left_pos = node_pos + 1
            right_pos = node_pos + 2 * left_count
            left = build(left_pos, start, left_count)
            right = build(right_pos, start + left_count, count - left_count)
            digest = node_hash(left, right)
        index_file.seek(node_pos * HASH_SIZE)
        index_file.write(digest)
        return digest

    return build(0, 0, n_leaves)


def proof_node_indices(n_leaves: int, index: int) -> list[int]:
    """Return preorder node indices of the sibling hashes for a target leaf."""
    if n_leaves < 1 or not 0 <= index < n_leaves:
        raise IndexError(index)

    def walk(node_pos: int, count: int, target: int) -> list[int]:
        if count == 1:
            return []
        left_count = _split(count)
        left_pos = node_pos + 1
        right_pos = node_pos + 2 * left_count
        if target < left_count:
            return walk(left_pos, left_count, target) + [right_pos]
        return walk(right_pos, count - left_count, target - left_count) + [left_pos]

    return walk(0, n_leaves, index)


def prove_from_index(n_leaves: int, index: int, read_node: Callable[[int], bytes]) -> list[bytes]:
    """Fetch an inclusion proof from a random-access node reader."""
    return [read_node(pos) for pos in proof_node_indices(n_leaves, index)]


def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[bytes], expected_root: bytes) -> bool:
    """Verify an inclusion path for this tree shape.

    Proof nodes are ordered from the leaf toward the root. The position and
    size are checked so extra nodes and incomplete paths do not get accepted.
    """
    if size < 1 or index < 0 or index >= size or len(leaf) != HASH_SIZE:
        return False
    try:
        expected_len = len(proof_node_indices(size, index))
    except (IndexError, ValueError):
        return False
    if len(proof) != expected_len or any(len(p) != HASH_SIZE for p in proof):
        return False
    r = leaf
    fn, sn = index, size - 1
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root
