import json
import os
import matplotlib.pyplot as plt

INPUT = "results/audit_full_20261209.json"
OUT = "results/research_graphs"

os.makedirs(OUT, exist_ok=True)

with open(INPUT, "r") as f:
    data = json.load(f)

# Graph 1: Audit latency
audit = data["audit_cost"]
k = [x["k"] for x in audit]
latency = [x["seconds"] * 1000 for x in audit]

plt.figure()
plt.plot(k, latency, marker="o")
plt.xlabel("Number of sampled chunks")
plt.ylabel("Median audit latency (ms)")
plt.title("Audit Latency vs Sample Count")
plt.grid(True)
plt.tight_layout()
plt.savefig(os.path.join(OUT, "01_audit_latency.png"), dpi=300)
plt.close()

# Graph 2: Data retrieval percentage
retrieval = [
    100 * x["bytes"] / x["object_bytes"]
    for x in audit
]

plt.figure()
plt.plot(k, retrieval, marker="o")
plt.xlabel("Number of sampled chunks")
plt.ylabel("Data fetched (% of encrypted object size)")
plt.title("Audit Data Retrieval vs Sample Count")
plt.grid(True)
plt.tight_layout()
plt.savefig(os.path.join(OUT, "02_data_retrieval.png"), dpi=300)
plt.close()

# Graph 3: Empirical vs theoretical detection probability
detection = data["detection"]

plt.figure()
for frac in sorted(set(x["corrupt_frac"] for x in detection)):
    group = sorted(
        [x for x in detection if x["corrupt_frac"] == frac],
        key=lambda x: x["k"]
    )
    samples = [x["k"] for x in group]
    empirical = [x["empirical"] for x in group]
    theoretical = [x["theory"] for x in group]

    plt.plot(samples, empirical, marker="o",
             label=f"Empirical ({frac:.1%} corruption)")
    plt.plot(samples, theoretical, marker="x", linestyle="--",
             label=f"Theoretical ({frac:.1%} corruption)")

plt.xlabel("Number of sampled chunks")
plt.ylabel("Tamper detection probability")
plt.title("Empirical vs Theoretical Tamper Detection")
plt.ylim(0, 1.05)
plt.legend()
plt.grid(True)
plt.tight_layout()
plt.savefig(os.path.join(OUT, "03_detection_probability.png"), dpi=300)
plt.close()

print("SUCCESS: All three research graphs generated.")
print("Output folder:", OUT)
for name in sorted(os.listdir(OUT)):
    print(name)
