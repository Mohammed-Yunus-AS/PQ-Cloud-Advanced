"""Turns results/*.json into figures (results/figures/*.png) and results/tables.md."""
import json, os
from common import *
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

FIG = os.path.join(RESULTS, "figures"); os.makedirs(FIG, exist_ok=True)
plt.rcParams.update({"font.size": 9, "figure.dpi": 160, "axes.grid": True, "grid.alpha": .3})
T = []


def fmt_size(b):
    return f"{b/MB:g} MB" if b >= MB else f"{b/1000:g} KB"


# ---- Table 1 / Fig 1: end-to-end
e2e = load("e2e")["results"]
schemes = list(dict.fromkeys(r["scheme"] for r in e2e)); sizes = sorted({r["size"] for r in e2e})
T.append("### Table E2 - end-to-end encryption time, median ms (decryption in parentheses)\n")
T.append("| Scheme | " + " | ".join(fmt_size(s) for s in sizes) + " |\n|---|" + "---|" * len(sizes))
for sc in schemes:
    row = []
    for s in sizes:
        r = next(x for x in e2e if x["scheme"] == sc and x["size"] == s)
        row.append(f"{r['enc']['median']*1000:.2f} ({r['dec']['median']*1000:.2f})")
    T.append(f"| {sc} | " + " | ".join(row) + " |")
T.append("\n### Table E2b - ciphertext overhead in bytes (container + key block)\n")
T.append("| Scheme | " + " | ".join(fmt_size(s) for s in sizes) + " |\n|---|" + "---|" * len(sizes))
for sc in schemes:
    T.append(f"| {sc} | " + " | ".join(f"{next(x for x in e2e if x['scheme']==sc and x['size']==s)['overhead_bytes']:,}" for s in sizes) + " |")
fig, ax = plt.subplots(1, 2, figsize=(7.2, 2.9))
for sc in schemes:
    ys = [next(x for x in e2e if x["scheme"] == sc and x["size"] == s) for s in sizes]
    ax[0].plot(sizes, [y["enc"]["median"] * 1000 for y in ys], marker="o", ms=3, label=sc)
    ax[1].plot(sizes[2:], [s / MB / y["enc"]["median"] for s, y in zip(sizes[2:], ys[2:])], marker="o", ms=3, label=sc)
ax[0].set(xscale="log", yscale="log", xlabel="file size (bytes)", ylabel="encryption time (ms)"); ax[1].set(xscale="log", xlabel="file size (bytes)", ylabel="throughput (MB/s)")
ax[0].legend(fontsize=6); fig.tight_layout(); fig.savefig(f"{FIG}/fig_e2e.png"); plt.close(fig)

# ---- primitives table
pr = load("primitives")
T.append("\n### Table E1 - primitive cost (median, microseconds) and sizes (bytes)\n\n| Operation | median (us) | p95 (us) |\n|---|---|---|")
for k, v in pr["ops"].items():
    T.append(f"| {k} | {v['median']:.1f} | {v['p95']:.1f} |")
T.append("\n| Primitive | public key | secret key | ciphertext / share | signature |\n|---|---|---|---|---|")
for k, v in pr["sizes"].items():
    T.append(f"| {k} | {v.get('pk','-')} | {v.get('sk') or '-'} | {v.get('ct/share','-')} | {v.get('sig','-')} |")

# ---- memory
mem = load("memory")["results"]
cloud_suite = next((r.get("suite", "unknown") for r in mem if r["scheme"] == "PQ-Cloud"), "unknown")
cloud_label = "PQ-Cloud (PQH-AESGCM)" if cloud_suite == "PQH-AESGCM" else f"PQ-Cloud ({cloud_suite}; classical fallback if liboqs is unavailable)"
T.append(f"\n### Table E3 - peak resident memory during encryption (MB); project suite: {cloud_suite}\n\n| File size | UG baseline | {cloud_label} |\n|---|---|---|")
msz = sorted({r["size_mb"] for r in mem})
for s in msz:
    g = lambda sc: next(r["peak_mb"] for r in mem if r["scheme"] == sc and r["size_mb"] == s and r["op"] == "enc")
    T.append(f"| {s} MB | {g('UG'):.0f} | {g('PQ-Cloud'):.0f} |")
fig, ax = plt.subplots(figsize=(3.4, 2.6))
for sc in ("UG", "PQ-Cloud"):
    ax.plot(msz, [next(r["peak_mb"] for r in mem if r["scheme"] == sc and r["size_mb"] == s and r["op"] == "enc") for s in msz], marker="o", label="UG baseline" if sc == "UG" else cloud_label)
ax.set(xlabel="file size (MB)", ylabel="peak RSS (MB)"); ax.legend(); fig.tight_layout(); fig.savefig(f"{FIG}/fig_memory.png"); plt.close(fig)

# ---- chunk
chunk_data = load("chunk")
ch = chunk_data["results"]
chunk_suite = chunk_data.get("suite", "unknown")
big = max(r["size"] for r in ch)
T.append(f"\n### Table E4 - chunk-size sweep, {chunk_suite} ({fmt_size(big)} file): encryption MB/s, decryption MB/s, overhead\n\n| Chunk | enc MB/s | dec MB/s | overhead bytes |\n|---|---|---|---|---|")
for r in [x for x in ch if x["size"] == big]:
    T.append(f"| {r['chunk']>>10} KiB | {r['enc_mbps']:.0f} | {r['dec_mbps']:.0f} | {r['overhead_bytes']:,} |")
fig, ax = plt.subplots(figsize=(3.4, 2.6))
rr = [x for x in ch if x["size"] == big]
ax.plot([r["chunk"] >> 10 for r in rr], [r["enc_mbps"] for r in rr], marker="o", label="encrypt"); ax.plot([r["chunk"] >> 10 for r in rr], [r["dec_mbps"] for r in rr], marker="s", label="decrypt")
ax.set(xscale="log", xlabel="chunk size (KiB)", ylabel="throughput (MB/s)"); ax.legend(); fig.tight_layout(); fig.savefig(f"{FIG}/fig_chunk.png"); plt.close(fig)

# ---- sharing
sh = load("sharing")
T.append("\n### Table E5 - access-management cost\n\n| File size | add recipient | soft revoke | hard revoke (re-encrypt) |\n|---|---|---|---|")
for r in sh["revocation"]:
    T.append(f"| {r['size_mb']} MB | {r['share_s']*1000:.2f} ms | {r['soft_revoke_s']*1e6:.1f} us | {r['hard_revoke_s']*1000:.0f} ms |")
T.append("\n| Suite | recipients | encrypt 10 KB (ms) | key block (bytes) |\n|---|---|---|---|")
for r in sh["scaling"]:
    T.append(f"| {r['suite']} | {r['recipients']} | {r['enc_s']*1000:.2f} | {r['keyblock_bytes']:,} |")

# ---- audit
au = load("audit")
T.append(f"\n### Table E6a - audit cost (object {au['audit_cost'][0]['object_bytes']/MB:.1f} MB, {au['detection'][0]['n_chunks']} chunks)\n\n| samples k | time (ms) | bytes fetched | share of ciphertext size* |\n|---|---|---|---|")
for r in au["audit_cost"]:
    T.append(f"| {r['k']} | {r['seconds']*1000:.1f} | {r['bytes']:,} | {100*r['bytes']/r['object_bytes']:.1f}% |")
T.append("\n*Audit bytes include sampled ciphertext chunks, Merkle proof-node ranges, and header/trailer metadata. The percentage is relative to the `data.pqc` ciphertext size only and can exceed 100% for small sample counts. This is a transparent bandwidth accounting measure, not a promise that the audit transfers less data than a full download for every `k`.\n\n### Table E6b - detection probability (empirical vs hypergeometric theory)\n\n| corrupted chunks | k | trials | empirical | theory |\n|---|---|---|---|---|")
for r in au["detection"]:
    T.append(f"| {r['corrupt_chunks']} ({100*r['corrupt_chunks']/r['n_chunks']:.1f}%) | {r['k']} | {r['trials']} | {r['empirical']:.3f} | {r['theory']:.3f} |")
fig, ax = plt.subplots(figsize=(3.4, 2.6))
for frac in sorted({r["corrupt_frac"] for r in au["detection"]}):
    rr = [r for r in au["detection"] if r["corrupt_frac"] == frac]
    l, = ax.plot([r["k"] for r in rr], [r["theory"] for r in rr], "-", lw=1)
    ax.plot([r["k"] for r in rr], [r["empirical"] for r in rr], "o", color=l.get_color(), ms=4, label=f"{frac:.1%} corrupted")
ax.set(xlabel="chunks sampled k", ylabel="P(detect)", ylim=(0, 1.02)); ax.legend(fontsize=6); fig.tight_layout(); fig.savefig(f"{FIG}/fig_audit.png"); plt.close(fig)

# ---- selector (requires native liboqs; optional in a classical-only run)
selector_path = os.path.join(RESULTS, "selector.json")
if os.path.exists(selector_path):
    se = load("selector")
    T.append(f"\n### Table E7a - cost-model accuracy on held-out sizes: MAPE {se['model_mape_pct']:.1f}%, p90 {se['model_p90_err_pct']:.1f}% (n={len(se['model_validation'])})\n")
    T.append("| file size | mean abs. error (%) |\n|---|---|")
    import collections
    by = collections.defaultdict(list)
    for r in se["model_validation"]:
        by[r["size"]].append(r["abs_pct_err"])
    for size, values in sorted(by.items()):
        T.append(f"| {fmt_size(size)} | {sum(values)/len(values):.1f} |")
    T.append("\n### Table E7b - policy comparison on the simulated workload\n\n| Policy | requests violating the security requirement | predicted total time (h) | suite overhead (MB) |\n|---|---|---|---|")
    for name, values in se["workload"].items():
        T.append(f"| {name} | {values['violations']} ({values['violation_pct']:.1f}%) | {values['total_hours']:.3f} | {values['overhead_MB']:.1f} |")
    T.append("\n| Object size | requests | time saving vs always-PQ | overhead-bytes saving | PQ chosen |\n|---|---|---|---|---|")
    for b in se["buckets"]:
        T.append(f"| {b['bucket']} | {b['n']} | {b['time_saving_pct']:.1f}% | {b['overhead_saving_pct']:.1f}% | {b['pq_share_pct']:.0f}% |")
    T.append("\nMeasured crypto-only totals over %d sampled requests: " % se["measured"]["requests"] + ", ".join(f"{k} {v:.3f} s" for k, v in se["measured"]["total_s"].items()))
else:
    T.append("\n### Table E7 - adaptive PQ selector benchmark\n\nSkipped in this run because the native `liboqs` dependency was unavailable. Run `benchmarks/bench_selector.py` in a PQ-enabled environment before evaluating selector accuracy or citing its performance.")

# ---- attacks
at = load("attacks")["matrix"]; names = list(at); atk = sorted(at[names[0]])
T.append("\n### Table E8 - active-attack matrix\n\n| Attack | " + " | ".join(names) + " |\n|---|" + "---|" * len(names))
for a in atk:
    T.append(f"| {a} | " + " | ".join(at[n][a] for n in names) + " |")

cvs = sorted(100 * r[k]["stdev"] / r[k]["mean"] for r in e2e for k in ("enc", "dec") if r["size"] >= 1_000_000 and r[k]["n"] >= 5)
if cvs:
    T.append(f"\n### Measurement noise (this machine)\n\nCoefficient of variation of repeated end-to-end timings (size >= 1 MB, n >= 5): median {cvs[len(cvs)//2]:.1f}%, p90 {cvs[min(len(cvs)-1, int(.9*len(cvs)))]:.1f}%, max {cvs[-1]:.1f}%. Differences between schemes smaller than this should be treated as noise.")
else:
    T.append("\n### Measurement noise\n\nNot reported: this run did not contain enough repetitions (n >= 5) for a stable variability summary. Use the full benchmark run before citing timing comparisons.")
envs = load("e2e")["env"]
T.append("\n### Environment\n\n```\n" + json.dumps(envs, indent=1) + "\n```")
with open(os.path.join(RESULTS, "tables.md"), "w") as f:
    f.write("\n".join(T) + "\n")
print("wrote results/tables.md and", len(os.listdir(FIG)), "figures")
