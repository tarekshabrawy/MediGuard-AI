"""Paper figures from evaluation_results/review_experiments.json (IEEE single-column width)."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = json.load(open("evaluation_results/review_experiments.json"))
OUT = "figures"
os.makedirs(OUT, exist_ok=True)

BLUE, ORANGE = "#257de0", "#f47230"
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 7.5, "axes.titlesize": 8,
    "axes.labelsize": 7.5, "xtick.labelsize": 7, "ytick.labelsize": 7,
    "legend.fontsize": 7, "axes.edgecolor": "#999999", "axes.linewidth": 0.6,
    "text.color": TEXT, "axes.labelcolor": TEXT, "xtick.color": TEXT2, "ytick.color": TEXT2,
    "savefig.dpi": 300, "savefig.bbox": "tight", "savefig.pad_inches": 0.03,
})
W = 3.45  # IEEE column width, inches


def clean(ax, ygrid=True):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    if ygrid:
        ax.yaxis.grid(True, color=GRID, linewidth=0.6)
    else:
        ax.xaxis.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


# ---------- 1. RF vs IF metrics ----------
e1 = R["E1"]
names = ["Precision", "Recall", "F1", "ROC-AUC", "PR-AUC"]
keys = ["precision", "recall", "f1", "roc_auc", "pr_auc"]
rf = [e1["random_forest"][k] for k in keys]
iso = [e1["isolation_forest"][k] for k in keys]
fig, ax = plt.subplots(figsize=(W, 1.9))
x = range(len(names)); bw = 0.38
b1 = ax.bar([i - bw / 2 - 0.01 for i in x], rf, bw, color=BLUE, label="Random Forest")
b2 = ax.bar([i + bw / 2 + 0.01 for i in x], iso, bw, color=ORANGE, hatch="////",
            edgecolor="white", linewidth=0, label="Isolation Forest")
for bars in (b1, b2):
    for b in bars:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.015, f"{b.get_height():.2f}",
                ha="center", va="bottom", fontsize=6.3, color=TEXT)
ax.set_xticks(list(x)); ax.set_xticklabels(names)
ax.set_ylim(0, 1.12); ax.set_ylabel("Score")
ax.legend(frameon=False, ncol=2, loc="upper center", bbox_to_anchor=(0.5, 1.2))
clean(ax)
fig.savefig(f"{OUT}/fig_rf_vs_if.png"); plt.close(fig)

# ---------- 2. ROC and PR curves ----------
c = e1["curves"]
fig, (a1, a2) = plt.subplots(1, 2, figsize=(W, 1.75))
a1.plot(c["random_forest"]["roc"]["fpr"], c["random_forest"]["roc"]["tpr"], color=BLUE, lw=1.6,
        label=f"RF (AUC {e1['random_forest']['roc_auc']:.3f})")
a1.plot(c["isolation_forest"]["roc"]["fpr"], c["isolation_forest"]["roc"]["tpr"], color=ORANGE, lw=1.6,
        ls="--", label=f"IF (AUC {e1['isolation_forest']['roc_auc']:.3f})")
a1.plot([0, 1], [0, 1], color="#bbbbbb", lw=0.7, ls=":")
a1.set_xlabel("False positive rate"); a1.set_ylabel("True positive rate"); a1.set_title("ROC")
a2.plot(c["random_forest"]["pr"]["recall"], c["random_forest"]["pr"]["precision"], color=BLUE, lw=1.6,
        label=f"RF (AP {e1['random_forest']['pr_auc']:.3f})")
a2.plot(c["isolation_forest"]["pr"]["recall"], c["isolation_forest"]["pr"]["precision"], color=ORANGE,
        lw=1.6, ls="--", label=f"IF (AP {e1['isolation_forest']['pr_auc']:.3f})")
base = e1["test"]["anomaly"] / (e1["test"]["anomaly"] + e1["test"]["normal"])
a2.axhline(base, color="#bbbbbb", lw=0.7, ls=":")
a2.set_xlabel("Recall"); a2.set_ylabel("Precision"); a2.set_title("Precision-recall")
for a in (a1, a2):
    a.set_xlim(0, 1); a.set_ylim(0, 1.02); clean(a)
    pass
a1.text(0.97, 0.06, f"AUC  RF {e1['random_forest']['roc_auc']:.3f}\n        IF {e1['isolation_forest']['roc_auc']:.3f}",
        ha="right", va="bottom", fontsize=6.2, color=TEXT, transform=a1.transAxes)
a2.text(0.5, 0.5, f"AP  RF {e1['random_forest']['pr_auc']:.3f}\n      IF {e1['isolation_forest']['pr_auc']:.3f}",
        ha="center", va="center", fontsize=6.2, color=TEXT, transform=a2.transAxes)
h, l = a1.get_legend_handles_labels()
fig.legend(h, ["Random Forest", "Isolation Forest"], frameon=False, ncol=2, loc="upper center",
           bbox_to_anchor=(0.5, 1.09), fontsize=6.8, handlelength=2.2)
fig.tight_layout(w_pad=1.2)
fig.savefig(f"{OUT}/fig_roc_pr.png"); plt.close(fig)

# ---------- 3. Seen vs withheld anomaly types (E1 per-type vs E2) ----------
TYPES = ["temp_spike", "hum_spike", "slow_drift", "stuck", "impossible_temp", "impossible_hum", "noisy"]
LABEL = {"temp_spike": "Temp. spike", "hum_spike": "Humidity spike", "slow_drift": "Slow drift",
         "stuck": "Stuck sensor", "impossible_temp": "Impossible temp.",
         "impossible_hum": "Impossible humidity", "noisy": "Noisy readings"}
seen = [e1["per_type_recall_rf"][t] for t in TYPES]
held = [R["E2"][t]["recall"] for t in TYPES]
order = sorted(range(len(TYPES)), key=lambda i: held[i])
fig, ax = plt.subplots(figsize=(W, 2.15))
y = range(len(TYPES)); bh = 0.38
ax.barh([i + bh / 2 + 0.01 for i in y], [seen[j] for j in order], bh, color=BLUE, label="Seen in training (E1)")
ax.barh([i - bh / 2 - 0.01 for i in y], [held[j] for j in order], bh, color=ORANGE, hatch="////",
        edgecolor="white", linewidth=0, label="Withheld from training (E2)")
for i, j in enumerate(order):
    ax.text(held[j] + 0.01, i - bh / 2 - 0.01, f"{held[j]:.2f}", va="center", fontsize=6.3, color=TEXT)
ax.set_yticks(list(y)); ax.set_yticklabels([LABEL[TYPES[j]] for j in order])
ax.set_xlim(0, 1.1); ax.set_xlabel("Recall (Random Forest)")
ax.legend(frameon=False, ncol=2, loc="upper center", bbox_to_anchor=(0.42, 1.16), fontsize=6.4)
clean(ax, ygrid=False)
fig.savefig(f"{OUT}/fig_loto.png"); plt.close(fig)

# ---------- 4. Unseen sensor (E3) ----------
e3 = R["E3"]["per_sensor"]
sensors = sorted(e3)
f1s = [e3[s]["f1"] for s in sensors]
labels = [s.replace("_preprocessed.csv", "").replace("SENSOR", "S") for s in sensors]
fig, ax = plt.subplots(figsize=(W, 1.6))
mean = R["E3"]["mean_f1"]
ax.axhline(mean, color=TEXT2, lw=0.8, ls="--", label=f"Mean {mean:.3f} ± {R['E3']['sd_f1']:.3f}")
ax.vlines(labels, 0.8, f1s, color=BLUE, lw=1.2, alpha=0.35)
ax.plot(labels, f1s, "o", color=BLUE, ms=5, mec="white", mew=1.2, label="F1 per held-out sensor")
for xl, v in zip(labels, f1s):
    ax.text(xl, v + 0.007, f"{v:.2f}", ha="center", va="bottom", fontsize=6.0, color=TEXT)
ax.set_ylim(0.8, 1.01); ax.set_ylabel("F1"); ax.set_xlabel("Held-out sensor")
ax.legend(frameon=False, ncol=2, loc="upper center", bbox_to_anchor=(0.5, 1.22), fontsize=6.4)
clean(ax)
fig.savefig(f"{OUT}/fig_unseen_sensor.png"); plt.close(fig)

print("saved:", sorted(os.listdir(OUT)))
