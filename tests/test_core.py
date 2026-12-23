import io
import os

import pytest

from conftest import SUITES
from pqcloud import core, keys
from pqcloud.errors import AuthenticationError, NotRecipientError, PolicyError, PQCloudError


def enc(data, sender, rcpts, suite=None, chunk=1024):
    suite = suite or SUITES[-2]  # strongest available AES suite; works without liboqs
    out = io.BytesIO()
    r = core.encrypt_stream(io.BytesIO(data), out, sender, rcpts, suite, chunk)
    return out.getvalue(), r


def dec(blob, me, sender_pub, kb, policy=core.Policy()):
    out = io.BytesIO()
    core.decrypt_stream(io.BytesIO(blob), out, me, sender_pub, kb, policy)
    return out.getvalue()


@pytest.mark.parametrize("suite", SUITES)
@pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025, 4096, 10_000])
def test_roundtrip(alice, bob, suite, size):
    data = os.urandom(size)
    blob, r = enc(data, alice, [bob.public], suite)
    assert r.ct_len == len(blob)
    assert dec(blob, bob, alice.public, r.keyblock) == data


def test_multi_recipient_and_non_recipient(alice, bob, carol):
    data = os.urandom(5000)
    blob, r = enc(data, alice, [alice.public, bob.public])
    assert dec(blob, alice, alice.public, r.keyblock) == data
    assert dec(blob, bob, alice.public, r.keyblock) == data
    with pytest.raises(NotRecipientError):
        dec(blob, carol, alice.public, r.keyblock)


def test_share_then_revoke(alice, bob, carol):
    data = os.urandom(5000)
    blob, r = enc(data, alice, [alice.public, bob.public])
    kb2 = core.add_recipients(r.keyblock, bob, [carol.public])      # bob (a holder) shares with carol
    assert dec(blob, carol, alice.public, kb2) == data
    kb3 = core.remove_recipients(kb2, {carol.fingerprint})
    with pytest.raises(NotRecipientError):
        dec(blob, carol, alice.public, kb3)
    assert dec(blob, bob, alice.public, kb3) == data                # others unaffected


def test_wrong_sender_rejected(alice, bob, carol):
    blob, r = enc(b"x" * 3000, alice, [bob.public])
    with pytest.raises(AuthenticationError):
        dec(blob, bob, carol.public, r.keyblock)


def test_forged_sender_rejected(alice, bob, carol):
    """Carol encrypts to Bob but claims Alice's fingerprint is irrelevant: signature must not verify as Alice."""
    blob, r = enc(b"x" * 3000, carol, [bob.public])
    with pytest.raises(AuthenticationError):
        dec(blob, bob, alice.public, r.keyblock)


@pytest.mark.skipif("PQH-AESGCM" not in SUITES, reason="needs liboqs")
def test_downgrade_policy(alice, bob):
    blob, r = enc(b"x" * 3000, alice, [bob.public], "ECC-AESGCM")
    assert dec(blob, bob, alice.public, r.keyblock)                  # default policy accepts
    with pytest.raises(PolicyError):
        dec(blob, bob, alice.public, r.keyblock, core.Policy(require_pq=True))


def test_decrypt_file_leaves_no_partial_output(alice, bob, tmp_path):
    src, enc_p, out = tmp_path / "a", tmp_path / "a.pqc", tmp_path / "a.out"
    src.write_bytes(os.urandom(5000))
    r = core.encrypt_file(str(src), str(enc_p), alice, [bob.public], suite=SUITES[0], chunk_size=1024)
    blob = bytearray(enc_p.read_bytes())
    blob[300] ^= 1
    enc_p.write_bytes(bytes(blob))
    with pytest.raises(PQCloudError):
        core.decrypt_file(str(enc_p), str(out), bob, alice.public, r.keyblock)
    assert not out.exists() and not (tmp_path / "a.out.part").exists()


def test_identity_file_roundtrip(alice, tmp_path):
    p = str(tmp_path / "id")
    keys.save_private(alice, p, "correct horse", scrypt_n=2 ** 10)
    assert keys.load_private(p, "correct horse").fingerprint == alice.fingerprint
    # POSIX exposes Unix permission bits through st_mode. Windows uses ACLs,
    # and its st_mode & 0o777 value does not reliably represent those ACLs.
    if os.name == "posix":
        assert oct(os.stat(p).st_mode & 0o777) == "0o600"
    with pytest.raises(PQCloudError):
        keys.load_private(p, "wrong")


def test_keyblock_suite_mismatch_rejected(alice, bob):
    from copy import deepcopy
    from pqcloud.errors import IntegrityError
    blob, result = enc(b"suite binding" * 100, alice, [bob.public], suite=SUITES[-2])
    bad = deepcopy(result.keyblock)
    bad["suite"] = "ECC-CHACHA" if bad["suite"] != "ECC-CHACHA" else "ECC-AESGCM"
    with pytest.raises(IntegrityError):
        dec(blob, bob, alice.public, bad)


def test_private_identity_save_rejects_weak_passphrase(alice, tmp_path):
    with pytest.raises(ValueError, match="at least 10 characters"):
        keys.save_private(alice, str(tmp_path / "weak.id"), "short", scrypt_n=2 ** 10)


def test_keyblock_rejects_oversized_recipient_field_before_decoding(alice, bob):
    from copy import deepcopy
    from pqcloud.errors import IntegrityError
    blob, result = enc(b"bounded parsing" * 100, alice, [bob.public], suite=SUITES[-2])
    bad = deepcopy(result.keyblock)
    bad["recipients"][0]["ct_x"] = "A" * 100_000
    with pytest.raises(IntegrityError):
        core._validate_keyblock_shape(bad)
