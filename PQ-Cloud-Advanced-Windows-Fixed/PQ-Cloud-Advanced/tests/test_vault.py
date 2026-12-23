import os
import random

import pytest

from conftest import SUITES
from pqcloud import storage, vault
from pqcloud.errors import NotRecipientError, PQCloudError

SUITE = SUITES[-2]  # strongest available AES suite


@pytest.fixture(params=["local", "s3"])
def v(request, tmp_path):
    if request.param == "local":
        yield vault.Vault(storage.LocalStorage(str(tmp_path / "store")))
        return
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "x")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "x")
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="pqcloud-test")
        yield vault.Vault(storage.S3Storage("pqcloud-test", client=c))


def put(tmp_path, n=300_000):
    p = tmp_path / "f.bin"
    p.write_bytes(os.urandom(n))
    return p


def test_upload_download(v, alice, bob, tmp_path):
    src = put(tmp_path)
    oid = v.upload(str(src), alice, [bob.public], SUITE, chunk_size=4096)
    v.download(oid, bob, str(tmp_path / "o1"))
    v.download(oid, alice, str(tmp_path / "o2"))
    assert (tmp_path / "o1").read_bytes() == src.read_bytes() == (tmp_path / "o2").read_bytes()


def test_share_and_soft_revoke(v, alice, bob, carol, tmp_path):
    src = put(tmp_path)
    oid = v.upload(str(src), alice, [bob.public], SUITE, chunk_size=4096)
    with pytest.raises(NotRecipientError):
        v.download(oid, carol, str(tmp_path / "x"))
    v.share(oid, alice, [carol.public])
    v.download(oid, carol, str(tmp_path / "c"))
    v.revoke(oid, {carol.fingerprint})
    with pytest.raises(NotRecipientError):
        v.download(oid, carol, str(tmp_path / "c2"))


def test_hard_revoke_rotates_key_and_deletes_old(v, alice, bob, carol, tmp_path):
    src = put(tmp_path)
    oid = v.upload(str(src), alice, [bob.public, carol.public], SUITE, chunk_size=4096)
    new = v.rotate(oid, alice, [bob.public])
    assert new != oid and oid not in v.list_objects()
    v.download(new, bob, str(tmp_path / "b"))
    assert (tmp_path / "b").read_bytes() == src.read_bytes()
    with pytest.raises(NotRecipientError):
        v.download(new, carol, str(tmp_path / "c"))


def test_audit_clean_and_corrupted(v, alice, bob, tmp_path):
    src = put(tmp_path, 200_000)
    oid = v.upload(str(src), alice, [bob.public], SUITE, chunk_size=4096)
    assert v.audit(oid, k=8).ok
    key = f"objects/{oid}/data.pqc"
    blob = bytearray(v.s.get(key))
    blob[len(blob) // 2] ^= 1
    v.s.put(key, bytes(blob))
    r = v.audit(oid, k=10_000, rng=random.Random(0))     # k >= n -> every chunk sampled
    assert not r.ok and len(r.failed) == 1
    with pytest.raises(PQCloudError):
        v.download(oid, bob, str(tmp_path / "bad"))


def test_audit_detects_signature_tamper(v, alice, bob, tmp_path):
    oid = v.upload(str(put(tmp_path, 50_000)), alice, [bob.public], SUITE, chunk_size=4096)
    key = f"objects/{oid}/data.pqc"
    blob = bytearray(v.s.get(key))
    blob[-50] ^= 1
    v.s.put(key, bytes(blob))
    r = v.audit(oid, k=4)
    assert not r.ok and not r.signature_ok


def test_rejects_bad_ids_and_paths(v):
    with pytest.raises(PQCloudError):
        v.meta("../../etc/passwd")
    with pytest.raises(PQCloudError):
        v.lookup("../x")


def test_upload_uses_indexed_tree_without_persisting_leaf_list(v, alice, bob, tmp_path):
    src = put(tmp_path, 37_000)
    oid = v.upload(str(src), alice, [bob.public], SUITE, chunk_size=1024)
    prefix = f"objects/{oid}/"
    keys = v.s.list(prefix)
    assert f"{prefix}tree.bin" in keys
    assert f"{prefix}leaves.bin" not in keys
    meta = v.meta(oid)
    assert meta["audit_index"] == "preorder-merkle-v1"
    assert v.audit(oid, k=4).ok
