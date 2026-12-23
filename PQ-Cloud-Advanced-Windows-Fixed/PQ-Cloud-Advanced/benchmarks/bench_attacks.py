"""E8: active-attack matrix. Outcome per (attack, scheme): REJECTED / UNDETECTED / n/a."""
import io, os, random
from common import *
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcloud import core, keys, stream
from pqcloud.primitives import pq_available
from baselines import UGBaseline, NaiveChunk, rsa_keygen

CS = 1024
rnd = random.Random(5)
DATA = os.urandom(8 * CS + 100)
EVIL = bytearray(DATA); EVIL[3 * CS + 7] ^= 0xFF; EVIL = bytes(EVIL)
a, b = keys.generate_identity("a", pq=pq_available()), keys.generate_identity("b", pq=pq_available())
SUITE = "PQH-AESGCM" if pq_available() else "ECC-AESGCM"
ug = UGBaseline(rsa_keygen(2048), rsa_keygen(2048))
nv = NaiveChunk(rsa_keygen(2048), CS)


def verdict(fn, original=DATA):
    try:
        out = fn()
    except Exception:
        return "REJECTED"
    return "undetected" if out != original else "no effect"


# ---------------- UG-style whole-file scheme (single AEAD message + signature of plaintext)
def ug_attacks():
    p = ug.encrypt_bytes(DATA); R = {}
    def mod(**kw): return dict(p, **kw)
    ct = bytearray(p["ct"]); ct[100] ^= 1
    R["A1 bit flip in ciphertext"] = verdict(lambda: ug.decrypt_bytes(mod(ct=bytes(ct))))
    R["A2 truncate tail"] = verdict(lambda: ug.decrypt_bytes(mod(ct=p["ct"][:-CS])))
    for k in ("A3 drop middle chunk", "A4 reorder chunks", "A5 duplicate chunk", "A6 splice chunk from other file", "A9 suite downgrade in header"):
        R[k] = "n/a"
    sig = bytearray(p["sig"]); sig[5] ^= 1
    R["A7 tamper signature / trailer"] = verdict(lambda: ug.decrypt_bytes(mod(sig=bytes(sig))))
    key = ug.r.decrypt(p["wrapped"], __import__("baselines").OAEP)
    forged = AESGCM(key).encrypt(p["nonce"], EVIL, p["wrapped"])
    R["A8 malicious recipient forges content"] = verdict(lambda: ug.decrypt_bytes(mod(ct=forged)))
    q = ug.encrypt_bytes(os.urandom(500))
    R["A10 swap in key block of another file"] = verdict(lambda: ug.decrypt_bytes(mod(wrapped=q["wrapped"])))
    return R


# ---------------- naive chunked AES-GCM (counter nonce, no final flag, no signature)
def naive_attacks():
    p = nv.encrypt_bytes(DATA); ch = p["chunks"]; R = {}
    def run(chunks): return lambda: nv.decrypt_bytes(dict(p, chunks=chunks))
    c = [bytearray(x) for x in ch]; c[2][5] ^= 1
    R["A1 bit flip in ciphertext"] = verdict(run([bytes(x) for x in c]))
    R["A2 truncate tail"] = verdict(run(ch[:-1]))
    R["A3 drop middle chunk"] = verdict(run(ch[:3] + ch[4:]))
    r = list(ch); r[1], r[2] = r[2], r[1]
    R["A4 reorder chunks"] = verdict(run(r))
    R["A5 duplicate chunk"] = verdict(run(ch[:2] + [ch[1]] + ch[2:]))
    other = nv.encrypt_bytes(os.urandom(len(DATA)))["chunks"]
    R["A6 splice chunk from other file"] = verdict(run(ch[:2] + [other[2]] + ch[3:]))
    R["A7 tamper signature / trailer"] = "n/a (none exists)"
    evil = nv.encrypt_bytes(EVIL, key=p["key"])["chunks"]
    R["A8 malicious recipient forges content"] = verdict(run(evil))
    R["A9 suite downgrade in header"] = "n/a"
    q = nv.encrypt_bytes(os.urandom(500))
    R["A10 swap in key block of another file"] = verdict(lambda: nv.decrypt_bytes(dict(p, wrapped=q["wrapped"])))
    return R


# ---------------- PQ-Cloud
def pqc_attacks():
    R = {}
    def mk(data=DATA, suite=SUITE):
        out = io.BytesIO(); r = core.encrypt_stream(io.BytesIO(data), out, a, [b.public], suite, CS)
        blob = out.getvalue(); p = core.parse(io.BytesIO(blob)); full = CS + 16
        ch = [blob[p.data_start + i * full: p.data_start + min((i + 1) * full, p.data_len)] for i in range(p.n_chunks)]
        return blob[:p.data_start], ch, blob[p.data_start + p.data_len:], r.keyblock, p
    head, ch, tr, kb, p = mk()
    def run(h=head, c=ch, t=tr, k=kb):
        def f():
            o = io.BytesIO(); core.decrypt_stream(io.BytesIO(h + b"".join(c) + t), o, b, a.public, k); return o.getvalue()
        return f
    c = [bytearray(x) for x in ch]; c[2][5] ^= 1
    R["A1 bit flip in ciphertext"] = verdict(run(c=[bytes(x) for x in c]))
    R["A2 truncate tail"] = verdict(run(c=ch[:-1]))
    R["A3 drop middle chunk"] = verdict(run(c=ch[:3] + ch[4:]))
    r = list(ch); r[1], r[2] = r[2], r[1]
    R["A4 reorder chunks"] = verdict(run(c=r))
    R["A5 duplicate chunk"] = verdict(run(c=ch[:2] + [ch[1]] + ch[2:]))
    R["A6 splice chunk from other file"] = verdict(run(c=ch[:2] + [mk()[1][2]] + ch[3:]))
    t = bytearray(tr); t[-60] ^= 1
    R["A7 tamper signature / trailer"] = verdict(run(t=bytes(t)))
    st = core.get_suite(SUITE)
    fk = core._unwrap(st, b, core._entry_for(kb, b.fingerprint), p.hh)
    aead = AESGCM(core.derive_stream_key(fk, p.header.file_id, st))
    o = io.BytesIO(); stream.encrypt(io.BytesIO(EVIL), o, aead, p.header.nonce_prefix, CS, p.hh)
    ev = o.getvalue(); full = CS + 16
    evc = [ev[i:i + full] for i in range(0, len(ev), full)]
    R["A8 malicious recipient forges content"] = verdict(run(c=evc))
    other = "ECC-AESGCM" if SUITE != "ECC-AESGCM" else "ECC-CHACHA"
    hb = head[8:].replace(SUITE.encode(), other.encode())
    R["A9 suite downgrade in header"] = verdict(run(h=b"PQC1" + len(hb).to_bytes(4, "big") + hb))
    R["A10 swap in key block of another file"] = verdict(run(k=mk()[3]))
    return R


res = {"env": env_info(), "n_per_attack": 1, "suite": SUITE,
       "matrix": {"UG-style (RSA+AES-GCM, whole file)": ug_attacks(), "Naive chunked AES-GCM": naive_attacks(), f"PQ-Cloud ({SUITE})": pqc_attacks()}}
names = list(res["matrix"])
print(f"{'attack':42s}" + "".join(f"{n[:28]:30s}" for n in names))
for k in res["matrix"][names[0]]:
    print(f"{k:42s}" + "".join(f"{res['matrix'][n][k]:30s}" for n in names))
save("attacks", res)
