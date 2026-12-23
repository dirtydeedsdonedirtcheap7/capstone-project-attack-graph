import os
import json
import numpy as np
import matplotlib.pyplot as plt

os.makedirs("figures", exist_ok=True)
plt.rcParams["font.family"] = "sans-serif"
plt.rcParams["font.sans-serif"] = ["Arial", "DejaVu Sans"]

# ---------------------------------------------------------
# FIGURE 4.2: Comparative Rank Shift & Skill Sensitivity
# ---------------------------------------------------------
with open("artifacts/week7_beta_ttc_benchmark.json", encoding="utf-8") as f:
    benchmark = json.load(f)

dynamic_paths = benchmark["ranked_paths_dynamic"]
static_paths = sorted(dynamic_paths, key=lambda path: path["cvss_sum"], reverse=True)
static_rank_by_id = {path["path_id"]: rank for rank, path in enumerate(static_paths, start=1)}
paths = [path["path_id"] for path in dynamic_paths]
static_ranks = [static_rank_by_id[path["path_id"]] for path in dynamic_paths]
dynamic_ranks = [path["rank"] for path in dynamic_paths]
actionable = [path["actionable_gt"] for path in dynamic_paths]

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2), dpi=300)

# Panel A: Slopegraph / Rank Shift Comparison
y_pos = np.arange(len(paths))
ax1.hlines(y=y_pos, xmin=np.minimum(static_ranks, dynamic_ranks), xmax=np.maximum(static_ranks, dynamic_ranks), color="#cbd5e1", linewidth=2, zorder=1)
ax1.scatter(static_ranks, y_pos, color="#64748b", s=70, label="Static CVSS Rank ($S_{CVSS}$)", zorder=3)
for is_actionable, color, label in [
    (True, "#1d4ed8", "Beta-TTC rank (actionable)"),
    (False, "#b91c1c", "Beta-TTC rank (not actionable)"),
]:
    selected = [i for i, value in enumerate(actionable) if value is is_actionable]
    ax1.scatter(
        [dynamic_ranks[i] for i in selected],
        [y_pos[i] for i in selected],
        color=color,
        s=80,
        label=label,
        zorder=4,
    )

for i, (s_r, d_r) in enumerate(zip(static_ranks, dynamic_ranks)):
    shift = s_r - d_r
    color = "#15803d" if shift > 0 else "#b91c1c"
    prefix = "+" if shift > 0 else ""
    label_txt = f"{prefix}{shift:.1f}" if shift % 1 != 0 else f"{prefix}{int(shift)}"
    ax1.annotate(label_txt, ((s_r + d_r)/2, y_pos[i] - 0.28), ha="center", fontsize=8, fontweight="bold", color=color)

ax1.set_yticks(y_pos)
ax1.set_yticklabels(
    [f"{path} [{'A' if is_actionable else 'N'}]" for path, is_actionable in zip(paths, actionable)],
    fontsize=9,
    fontweight="bold",
)
ax1.invert_yaxis()
ax1.set_xlim(0.2, 12.8)
ax1.set_xticks(range(1, 13))
ax1.set_xlabel("Priority Rank (1 = Highest Remediation Priority)", fontsize=9.5, fontweight="bold")
ax1.set_title("(a) Benchmark Rank Shift: Static CVSS vs. Dynamic $\\beta$-TTC", fontsize=10.5, fontweight="bold", pad=10)
ax1.grid(axis="x", linestyle="--", alpha=0.4)
ax1.legend(loc="lower left", fontsize=7.5, frameon=True)

# Panel B: Compromise Window Sensitivity Across Attacker Skill Profiles
path_by_id = {path["path_id"]: path for path in dynamic_paths}
sensitivity_ids = ["P01", "P07", "P05"]
sens_paths = [f"{path_id} (benchmark)" for path_id in sensitivity_ids]
novice_days = [path_by_id[path_id]["novice_days"] for path_id in sensitivity_ids]
mod_days = [path_by_id[path_id]["moderate_days"] for path_id in sensitivity_ids]
apt_days = [path_by_id[path_id]["apt_days"] for path_id in sensitivity_ids]

x = np.arange(len(sens_paths))
w = 0.25
b1 = ax2.bar(x - w, novice_days, width=w, label="Novice: Beta(2,5)", color="#93c5fd", edgecolor="#1e3a8a")
b2 = ax2.bar(x, mod_days, width=w, label="Moderate: Beta(2,2)", color="#2563eb", edgecolor="#1e3a8a")
b3 = ax2.bar(x + w, apt_days, width=w, label="Expert / APT: Beta(5,2)", color="#1e3a8a", edgecolor="#0f172a")

ax2.set_yscale("log")
ax2.set_ylim(5, 3000)
ax2.set_xticks(x)
ax2.set_xticklabels(sens_paths, fontsize=9, fontweight="bold")
ax2.set_ylabel("Expected $\\beta$-TTC in Days (Log Scale)", fontsize=9.5, fontweight="bold")
ax2.set_title("(b) Compromise Window Scaling Across Adversary Skill", fontsize=10.5, fontweight="bold", pad=10)
ax2.grid(axis="y", linestyle="--", alpha=0.4)
ax2.legend(loc="upper left", fontsize=8.5, frameon=True)

for bars in [b1, b2, b3]:
    for bar in bars:
        h = bar.get_height()
        ax2.annotate(f"{h:.1f}d", (bar.get_x() + bar.get_width()/2, h * 1.12), ha="center", fontsize=7.5, fontweight="bold")

plt.tight_layout()
plt.savefig("figures/Figure_4_2_Rank_and_Sensitivity.png", dpi=300)
plt.close()

# ---------------------------------------------------------
# FIGURE 4.3: Athena Scan Volume & Query Cost Scaling
# ---------------------------------------------------------
formats = ["Raw CloudTrail\nJSON", "Gzipped\nJSON", "OCSF Parquet\n(Full Scan)", "OCSF Parquet\n(25% Projected)"]
scan_tb = [1.9531, 0.2289, 0.1526, 0.0381]
cost_usd = [9.7656, 1.1444, 0.7629, 0.1907]

fig, ax1 = plt.subplots(figsize=(8.5, 4.8), dpi=300)
x = np.arange(len(formats))
bars = ax1.bar(x, cost_usd, width=0.5, color=["#94a3b8", "#60a5fa", "#2563eb", "#15803d"], edgecolor="#1e293b")

ax1.set_ylabel("Modeled 1,000-Query Athena Cost (USD @ $5/TB)", fontsize=10, fontweight="bold", color="#1e293b")
ax1.set_xticks(x)
ax1.set_xticklabels(formats, fontsize=9.5, fontweight="bold")
ax1.set_ylim(0, 11.5)
ax1.grid(axis="y", linestyle="--", alpha=0.4)

for bar, tb, cost in zip(bars, scan_tb, cost_usd):
    ax1.annotate(f"${cost:.4f}\n({tb:.4f} TB)", (bar.get_x() + bar.get_width()/2, cost + 0.3),
                 ha="center", va="bottom", fontsize=8.5, fontweight="bold", color="#0f172a")

ax1.annotate("-98.0% Cost Reduction\nvs. Raw JSON ($9.77 -> $0.19)",
             xy=(3, 0.4), xytext=(1.85, 5.2),
             arrowprops=dict(arrowstyle="->", color="#15803d", lw=1.8),
             fontsize=9, fontweight="bold", color="#15803d",
             bbox=dict(boxstyle="round,pad=0.35", facecolor="#f0fdf4", edgecolor="#15803d"))

plt.title("Modeled Amazon Athena Scan Volume & Cost Across 1,000 Investigative Queries", fontsize=11, fontweight="bold", pad=12)
plt.tight_layout()
plt.savefig("figures/Figure_4_3_Athena_Cost_Scaling.png", dpi=300)
plt.close()
print("[+] Generated Figures 4.2 and 4.3 at 300 DPI in figures/")