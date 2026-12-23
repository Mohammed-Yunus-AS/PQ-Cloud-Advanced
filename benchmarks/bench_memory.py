"""E3: peak resident memory (each trial in a fresh subprocess so ru_maxrss is clean)."""
import json, os, subprocess, sys, tempfile
from common import *

if len(sys.argv) > 1 and sys.argv[1] == "--child":
    import resource
    scheme, op, src, ct, out = sys.argv[2:7]
    from pqcloud import core, keys
    from pqcloud.primitives import pq_available
    from baselines import UGBaseline, rsa_keygen
    base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if scheme == "UG":
        ug = UGBaseline(rsa_keygen(2048), rsa_keygen(2048))
        base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        ug.encrypt_file(src, ct)
        if op == "dec":
            resource.setrlimit(resource.RLIMIT_AS, (resource.RLIM_INFINITY,) * 2)
            ug.decrypt_file(ct, out)
    else:
        pq = pq_available()
        suite = "PQH-AESGCM" if pq else "ECC-AESGCM"
        a, b = keys.generate_identity("a", pq=pq), keys.generate_identity("b", pq=pq)
        base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        r = core.encrypt_file(src, ct, a, [b.public], suite=suite, chunk_size=64 * 1024)
        if op == "dec":
            core.decrypt_file(ct, out, b, a.public, r.keyblock)
    print(json.dumps({"base_kb": base, "peak_kb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      "suite": (suite if scheme != "UG" else "RSA-2048+AES-GCM")}))
    sys.exit(0)

quick = "--quick" in sys.argv
sizes = [32, 128, 512] if not quick else [16, 64]
res = {"env": env_info(), "results": []}
with tempfile.TemporaryDirectory() as td:
    for mb in sizes:
        src = make_file(os.path.join(td, "src"), mb * MB)
        for scheme in ("UG", "PQ-Cloud"):
            for op in ("enc", "enc+dec"):
                ct, out = os.path.join(td, "ct"), os.path.join(td, "out")
                p = subprocess.run([sys.executable, __file__, "--child", scheme, "enc" if op == "enc" else "dec", src, ct, out],
                                   capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=ROOT))
                line = [l for l in p.stdout.splitlines() if l.startswith("{")]
                if not line:
                    print("FAILED", scheme, mb, p.stderr[-300:]); continue
                m = json.loads(line[-1])
                res["results"].append({"scheme": scheme, "suite": m.get("suite", "unknown"), "size_mb": mb, "op": op,
                                       "peak_mb": m["peak_kb"] / 1024, "baseline_mb": m["base_kb"] / 1024})
                print(f"{mb:>4} MB  {scheme:9s} {op:8s} peak RSS {m['peak_kb']/1024:8.1f} MB   (process baseline {m['base_kb']/1024:.1f} MB)")
                for f in (ct, out):
                    if os.path.exists(f): os.remove(f)
        os.remove(src)
save("memory", res)
