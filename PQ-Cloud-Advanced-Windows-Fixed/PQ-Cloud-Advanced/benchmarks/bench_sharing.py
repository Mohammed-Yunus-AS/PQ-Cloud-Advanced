"""E5: cost of adding recipients, and of revoking access: key re-wrap vs full re-encryption."""
import io, os, sys, tempfile
from common import *
from pqcloud import core, keys
from pqcloud.primitives import pq_available

quick = "--quick" in sys.argv
pq = pq_available()
owner = keys.generate_identity("o", pq=pq)
pool = [keys.generate_identity(f"u{i}", pq=pq) for i in range(64 if not quick else 16)]
res = {"env": env_info(), "scaling": [], "revocation": []}
for suite in (["ECC-AESGCM"] + (["PQH-AESGCM"] if pq else [])):
    for R in [1, 2, 4, 8, 16, 32, 64]:
        if R > len(pool): break
        data = os.urandom(10_000)
        rc = [p.public for p in pool[:R]]
        def go(): return core.encrypt_stream(io.BytesIO(data), io.BytesIO(), owner, rc, suite, 65536)
        t = stats(timeit(go, 15 if not quick else 5))["median"]
        kb = len(__import__("json").dumps(go().keyblock))
        res["scaling"].append({"suite": suite, "recipients": R, "enc_s": t, "keyblock_bytes": kb})
        print(f"{suite:11s} R={R:3d}  encrypt(10 KB) {t*1000:8.2f} ms   key block {kb:,} B")
with tempfile.TemporaryDirectory() as td:
    for mb in ([10, 100] if not quick else [10]):
        src = make_file(os.path.join(td, "s"), mb * MB)
        suite = "PQH-AESGCM" if pq else "ECC-AESGCM"
        ct = os.path.join(td, "ct")
        r = core.encrypt_file(src, ct, owner, [pool[0].public, pool[1].public], suite=suite, chunk_size=256 * 1024)
        kb = r.keyblock
        t_share = stats(timeit(lambda: core.add_recipients(kb, pool[0], [pool[2].public]), 20))["median"]
        t_rev = stats(timeit(lambda: core.remove_recipients(kb, {pool[1].fingerprint}), 200))["median"]
        def reenc():
            core.decrypt_file(ct, os.path.join(td, "p"), pool[0], owner.public, kb)
            core.encrypt_file(os.path.join(td, "p"), os.path.join(td, "ct2"), owner, [pool[0].public], suite=suite, chunk_size=256 * 1024)
        t_re = stats(timeit(reenc, 3))["median"]
        res["revocation"].append({"size_mb": mb, "share_s": t_share, "soft_revoke_s": t_rev, "hard_revoke_s": t_re})
        print(f"{mb:4d} MB file: share {t_share*1000:.2f} ms | soft revoke {t_rev*1000:.3f} ms | hard revoke (re-encrypt) {t_re*1000:.0f} ms")
save("sharing", res)
