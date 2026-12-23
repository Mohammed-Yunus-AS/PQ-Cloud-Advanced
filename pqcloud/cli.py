"""Command-line client. All cryptography runs locally; only ciphertext ever leaves the machine.

    python -m pqcloud keygen alice
    python -m pqcloud encrypt report.pdf -o report.pqc --from alice.id --to bob.pub --lifetime-years 20
    python -m pqcloud decrypt report.pqc -o report.pdf --as bob.id --sender alice.pub --require-pq
Passphrases are read from $PQCLOUD_PASSPHRASE or prompted (never accepted on the command line).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import tempfile

from . import core, keys, selector
from .errors import PQCloudError
from .primitives import pq_available
from .stream import DEFAULT_CHUNK
from .suites import SUITES


def _pass(prompt="Key passphrase: "):
    return os.environ.get("PQCLOUD_PASSPHRASE") or getpass.getpass(prompt)


def _load_id(path):
    return keys.load_private(path, _pass())


def _vault(a):
    from . import storage, vault
    if a.s3_bucket:
        st = storage.S3Storage(a.s3_bucket, endpoint_url=a.s3_endpoint)
    else:
        st = storage.LocalStorage(a.store)
    return vault.Vault(st)


def cmd_keygen(a):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", a.name) or a.name in {".", ".."}:
        raise PQCloudError("identity name must be 1-64 letters, digits, dot, underscore, or hyphen")
    if a.out and not os.path.isdir(a.out):
        os.makedirs(a.out, exist_ok=True)
    pw = _pass("New key passphrase: ")
    if len(pw) < 10:
        raise PQCloudError("passphrase must be at least 10 characters")
    pq = pq_available() and not a.classical
    if not pq and not a.classical:
        print("warning: liboqs unavailable; generating a classical-only identity. Install liboqs for PQ-hybrid suites.", file=sys.stderr)
    ident = keys.generate_identity(a.name, pq=pq)
    base = os.path.join(a.out or ".", a.name)
    keys.save_private(ident, base + ".id", pw)
    ident.public.save(base + ".pub")
    print(f"wrote {base}.id (encrypted) and {base}.pub\nfingerprint {ident.fingerprint}")


def _write_json_atomic(path: str, value) -> None:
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
            json.dump(value, f, separators=(",", ":"))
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


def cmd_encrypt(a):
    me = _load_id(a.sender)
    rcpts = [keys.PublicIdentity.load(p) for p in a.to] + [me.public]
    size = os.path.getsize(a.input)
    suite, chunk = a.suite, a.chunk
    if suite == "auto":
        d = selector.select(selector.Context(size, a.lifetime_years, len(rcpts), a.bandwidth_mbps), selector.calibrate())
        suite, chunk = d.suite, chunk or d.chunk_size
        print("selector:", "; ".join(d.rationale))
    res = core.encrypt_file(a.input, a.output, me, rcpts, suite=suite, chunk_size=chunk or DEFAULT_CHUNK)
    _write_json_atomic(a.output + ".keys", res.keyblock)
    print(f"{a.output}: {res.pt_len} B plaintext -> {res.ct_len} B ({res.n_chunks} chunks, {suite}); key block {a.output}.keys")


def cmd_decrypt(a):
    me = _load_id(a.recipient)
    kb = core.load_keyblock_file(a.keys or a.input + ".keys")
    info = core.decrypt_file(a.input, a.output, me, keys.PublicIdentity.load(a.sender_pub), kb,
                             core.Policy(require_pq=a.require_pq))
    print(f"verified and decrypted: {info}")


def cmd_share(a):
    me = _load_id(a.holder)
    kp = a.keys
    current = core.load_keyblock_file(kp)
    kb = core.add_recipients(current, me, [keys.PublicIdentity.load(p) for p in a.to])
    _write_json_atomic(kp, kb)
    print(f"{kp}: now {len(kb['recipients'])} recipient(s); ciphertext untouched")


def cmd_revoke(a):
    current = core.load_keyblock_file(a.keys)
    kb = core.remove_recipients(current, set(a.fp))
    _write_json_atomic(a.keys, kb)
    print(f"{a.keys}: {len(kb['recipients'])} recipient(s) left (soft revoke; see docs for hard revoke)")


def cmd_info(a):
    with open(a.input, "rb") as f:
        p = core.parse(f)
    s = SUITES[p.header.suite]
    print(json.dumps({"suite": s.name, "kem": s.kem, "signature": s.sig, "aead": s.aead,
                      "chunk_size": p.header.chunk_size, "chunks": p.n_chunks, "plaintext_bytes": p.pt_len,
                      "sender": p.header.sender, "merkle_root": p.root.hex(), "signature_bytes": len(p.signature)}, indent=2))


def cmd_select(a):
    d = selector.select(selector.Context(a.size, a.lifetime_years, a.recipients, a.bandwidth_mbps, a.threat), selector.calibrate())
    print(json.dumps({"suite": d.suite, "chunk_size": d.chunk_size, "predicted_ms": round(d.est_seconds * 1000, 3),
                      "requires_pq": d.requires_pq, "rationale": d.rationale}, indent=2))


def cmd_vault(a):
    v = _vault(a)
    if a.vcmd == "upload":
        me = _load_id(a.sender)
        oid = v.upload(a.input, me, [keys.PublicIdentity.load(p) for p in a.to], suite=a.suite)
        print("object id", oid)
    elif a.vcmd == "download":
        info = v.download(a.object_id, _load_id(a.recipient), a.output, core.Policy(require_pq=a.require_pq))
        print("verified and decrypted:", info)
    elif a.vcmd == "audit":
        r = v.audit(a.object_id, k=a.samples)
        print(json.dumps(vars(r), indent=2))
        return 0 if r.ok else 2
    elif a.vcmd == "list":
        print("\n".join(v.list_objects()))


def build_parser():
    p = argparse.ArgumentParser(prog="pqcloud", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("keygen"); s.add_argument("name"); s.add_argument("--out"); s.add_argument("--classical", action="store_true"); s.set_defaults(f=cmd_keygen)
    s = sp.add_parser("encrypt"); s.add_argument("input"); s.add_argument("-o", "--output", required=True)
    s.add_argument("--from", dest="sender", required=True); s.add_argument("--to", nargs="+", default=[])
    s.add_argument("--suite", default="auto", choices=["auto"] + list(SUITES)); s.add_argument("--chunk", type=int)
    s.add_argument("--lifetime-years", type=float, default=1.0); s.add_argument("--bandwidth-mbps", type=float); s.set_defaults(f=cmd_encrypt)
    s = sp.add_parser("decrypt"); s.add_argument("input"); s.add_argument("-o", "--output", required=True)
    s.add_argument("--as", dest="recipient", required=True); s.add_argument("--sender", dest="sender_pub", required=True)
    s.add_argument("--keys"); s.add_argument("--require-pq", action="store_true"); s.set_defaults(f=cmd_decrypt)
    s = sp.add_parser("share"); s.add_argument("keys"); s.add_argument("--as", dest="holder", required=True); s.add_argument("--with", dest="to", nargs="+", required=True); s.set_defaults(f=cmd_share)
    s = sp.add_parser("revoke"); s.add_argument("keys"); s.add_argument("--fp", nargs="+", required=True); s.set_defaults(f=cmd_revoke)
    s = sp.add_parser("info"); s.add_argument("input"); s.set_defaults(f=cmd_info)
    s = sp.add_parser("select"); s.add_argument("--size", type=int, required=True); s.add_argument("--lifetime-years", type=float, default=1.0)
    s.add_argument("--recipients", type=int, default=1); s.add_argument("--bandwidth-mbps", type=float)
    s.add_argument("--threat", default="standard", choices=["low", "standard", "high"]); s.set_defaults(f=cmd_select)
    s = sp.add_parser("vault"); s.add_argument("--store", default="./vault-data"); s.add_argument("--s3-bucket"); s.add_argument("--s3-endpoint")
    vs = s.add_subparsers(dest="vcmd", required=True); s.set_defaults(f=cmd_vault)
    x = vs.add_parser("upload"); x.add_argument("input"); x.add_argument("--from", dest="sender", required=True); x.add_argument("--to", nargs="*", default=[]); x.add_argument("--suite", default="PQH-AESGCM", choices=list(SUITES))
    x = vs.add_parser("download"); x.add_argument("object_id"); x.add_argument("-o", "--output", required=True); x.add_argument("--as", dest="recipient", required=True); x.add_argument("--require-pq", action="store_true")
    x = vs.add_parser("audit"); x.add_argument("object_id"); x.add_argument("-k", "--samples", type=int, default=16)
    vs.add_parser("list")
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        return a.f(a) or 0
    except PQCloudError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
