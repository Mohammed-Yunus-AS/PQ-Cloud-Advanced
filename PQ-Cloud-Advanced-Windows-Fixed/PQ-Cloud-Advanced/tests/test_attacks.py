"""Active-adversary tests: every modification of the stored data object, key block or policy must be
rejected, and no plaintext may be released."""
import io
import json
import os
import struct

import pytest

from conftest import SUITES
from pqcloud import core
from pqcloud.errors import PQCloudError

CHUNK = 1024


def make(alice, bob, suite, size=5 * CHUNK + 100):
    data = os.urandom(size)
    out = io.BytesIO()
    r = core.encrypt_stream(io.BytesIO(data), out, alice, [bob.public], suite, CHUNK)
    blob = out.getvalue()
    p = core.parse(io.BytesIO(blob))
    full = CHUNK + 16
    chunks = [blob[p.data_start + i * full: p.data_start + min((i + 1) * full, p.data_len)] for i in range(p.n_chunks)]
    head = blob[:p.data_start]
    trailer = blob[p.data_start + p.data_len:]
    return data, blob, r.keyblock, head, chunks, trailer


def must_reject(blob, bob, alice, kb):
    out = io.BytesIO()
    with pytest.raises(PQCloudError):
        core.decrypt_stream(io.BytesIO(blob), out, bob, alice.public, kb)


@pytest.fixture(params=SUITES)
def fx(request, alice, bob):
    return (request.param,) + make(alice, bob, request.param)


def test_baseline_ok(fx, alice, bob):
    suite, data, blob, kb, *_ = fx
    out = io.BytesIO()
    core.decrypt_stream(io.BytesIO(blob), out, bob, alice.public, kb)
    assert out.getvalue() == data


def test_bit_flip_every_region(fx, alice, bob):
    _, _, blob, kb, head, chunks, trailer = fx
    positions = [0, 5, len(head) - 3,                                    # magic, header
                 len(head) + 3, len(head) + CHUNK + 20,                  # chunk bodies / tag
                 len(blob) - len(trailer) - 5,                           # last chunk tag
                 len(blob) - len(trailer) + 3,                           # merkle root
                 len(blob) - len(trailer) + 40,                          # n_chunks
                 len(blob) - len(trailer) + 60,                          # signature block
                 len(blob) - 100, len(blob) - 2]                         # signature tail, trailer length
    for pos in positions:
        bad = bytearray(blob)
        bad[pos] ^= 0x01
        must_reject(bytes(bad), bob, alice, kb)


def test_truncate_last_chunk(fx, alice, bob):
    _, _, _, kb, head, chunks, trailer = fx
    must_reject(head + b"".join(chunks[:-1]) + trailer, bob, alice, kb)


def test_truncate_to_prefix_at_chunk_boundary(fx, alice, bob):
    _, _, _, kb, head, chunks, trailer = fx
    for k in range(1, len(chunks)):
        must_reject(head + b"".join(chunks[:k]) + trailer, bob, alice, kb)


def test_drop_middle_chunk(fx, alice, bob):
    _, _, _, kb, head, chunks, trailer = fx
    must_reject(head + b"".join(chunks[:2] + chunks[3:]) + trailer, bob, alice, kb)


def test_reorder_chunks(fx, alice, bob):
    _, _, _, kb, head, chunks, trailer = fx
    c = list(chunks)
    c[1], c[2] = c[2], c[1]
    must_reject(head + b"".join(c) + trailer, bob, alice, kb)


def test_duplicate_chunk(fx, alice, bob):
    _, _, _, kb, head, chunks, trailer = fx
    must_reject(head + b"".join(chunks[:2] + [chunks[1]] + chunks[2:]) + trailer, bob, alice, kb)


def test_append_data_before_trailer(fx, alice, bob):
    _, _, _, kb, head, chunks, trailer = fx
    must_reject(head + b"".join(chunks) + os.urandom(CHUNK + 16) + trailer, bob, alice, kb)


def test_cross_file_chunk_splice(fx, alice, bob):
    suite, _, _, kb, head, chunks, trailer = fx
    *_, chunks2, _t = make(alice, bob, suite)
    c = list(chunks)
    c[2] = chunks2[2]
    must_reject(head + b"".join(c) + trailer, bob, alice, kb)


def test_trailer_swap_from_other_file(fx, alice, bob):
    suite, _, _, kb, head, chunks, trailer = fx
    *_, trailer2 = make(alice, bob, suite)
    must_reject(head + b"".join(chunks) + trailer2, bob, alice, kb)


def test_header_rewrite_suite_downgrade(fx, alice, bob):
    suite, _, blob, kb, head, chunks, trailer = fx
    other = "ECC-AESGCM" if suite != "ECC-AESGCM" else "ECC-CHACHA"
    hb = head[8:].replace(suite.encode(), other.encode())
    newhead = b"PQC1" + struct.pack(">I", len(hb)) + hb
    must_reject(newhead + b"".join(chunks) + trailer, bob, alice, kb)


def test_keyblock_from_other_file(fx, alice, bob):
    suite, _, blob, kb, *_ = fx
    _, _, kb2, *_ = make(alice, bob, suite)
    must_reject(blob, bob, alice, kb2)


def test_keyblock_entry_tampered(fx, alice, bob):
    _, _, blob, kb, *_ = fx
    bad = json.loads(json.dumps(kb))
    w = bytearray(__import__("base64").b64decode(bad["recipients"][0]["wrapped"]))
    w[0] ^= 1
    bad["recipients"][0]["wrapped"] = __import__("base64").b64encode(bytes(w)).decode()
    must_reject(blob, bob, alice, bad)


def test_empty_and_garbage_inputs(alice, bob):
    for blob in (b"", b"PQC1", os.urandom(64), b"PQC1" + b"\xff" * 40):
        must_reject(blob, bob, alice, {"v": 1, "recipients": []})
