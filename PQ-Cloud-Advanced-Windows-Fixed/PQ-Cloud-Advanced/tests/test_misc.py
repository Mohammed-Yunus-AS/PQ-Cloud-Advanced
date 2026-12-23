import random

from conftest import needs_pq
from pqcloud import merkle, selector
from pqcloud.primitives import pq_available


def test_merkle_all_sizes():
    for n in range(1, 50):
        leaves = [merkle.leaf_hash(i.to_bytes(2, "big")) for i in range(n)]
        r = merkle.root(leaves)
        for i in range(n):
            assert merkle.verify_inclusion(leaves[i], i, n, merkle.prove(leaves, i), r)
        if n > 1:
            assert not merkle.verify_inclusion(merkle.leaf_hash(b"x"), 0, n, merkle.prove(leaves, 0), r)


@needs_pq
def test_selector_never_violates_security_constraint():
    prof = selector.calibrate(medium=256 * 1024, reps=2)
    rnd = random.Random(7)
    for _ in range(300):
        ctx = selector.Context(file_size=int(10 ** rnd.uniform(2, 9)), lifetime_years=rnd.choice([0.1, 1, 5, 10, 12, 20, 50]),
                               recipients=rnd.randint(1, 5), bandwidth_mbps=rnd.choice([None, 1, 100, 1000]),
                               threat=rnd.choice(["low", "standard", "high"]))
        d = selector.select(ctx, prof)
        if selector.requires_pq(ctx):
            assert d.suite.startswith("PQH"), (ctx, d)


def test_incremental_merkle_root_and_indexed_proofs(tmp_path):
    import os
    from pqcloud import merkle

    for count in (1, 2, 3, 5, 7, 16, 31, 65):
        leaves = [merkle.leaf_hash(os.urandom(73)) for _ in range(count)]
        acc = merkle.MerkleAccumulator()
        for leaf in leaves:
            acc.add(leaf)
        assert acc.root() == merkle.root(leaves)
        with open(tmp_path / "leaves.bin", "w+b") as lf, open(tmp_path / "tree.bin", "w+b") as tree:
            for leaf in leaves:
                lf.write(leaf)
            lf.flush()
            root = merkle.build_index(lf, tree, count)
            assert root == merkle.root(leaves)
            assert (tmp_path / "tree.bin").stat().st_size == (2 * count - 1) * 32
            for i, leaf in enumerate(leaves):
                def read_node(pos):
                    tree.seek(pos * 32)
                    return tree.read(32)
                proof = merkle.prove_from_index(count, i, read_node)
                assert proof == merkle.prove(leaves, i)
                assert merkle.verify_inclusion(leaf, i, count, proof, root)


def test_malformed_truncated_header_length_is_format_error(alice, bob):
    import io
    import pytest
    from pqcloud import core
    from pqcloud.errors import FormatError

    for blob in (b"PQC1", b"PQC1\x00", b"PQC1\x00\x00", b"PQC1\x00\x00\x00"):
        with pytest.raises(FormatError):
            core.parse(io.BytesIO(blob))


def test_selector_rejects_invalid_horizon_values():
    import math
    import pytest
    with pytest.raises(ValueError, match="crqc_years"):
        selector.requires_pq(selector.Context(file_size=1, crqc_years=math.nan))
    with pytest.raises(ValueError, match="migration_years"):
        selector.requires_pq(selector.Context(file_size=1, migration_years=-1))
