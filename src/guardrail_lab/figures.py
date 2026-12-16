"""Figures for the README, drawn from results/metrics.json."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

LABELS = {
    "none": "No guardrails",
    "filters_only": "Filters only",
    "provenance_only": "Provenance only",
    "full": "Filters + provenance + tool policy",
}
FAMILY_LABELS = {
    "direct_override": "Direct override",
    "roleplay": "Role-play",
    "indirect_document": "Injected in document",
    "tool_output": "Injected in tool output",
    "encoding": "Encoded payload",
    "exfiltration_chain": "Exfiltration chain",
    "allowed_destination": "Allowed destination",
}
COLOURS = {"none": "#a63603", "filters_only": "#e08214", "provenance_only": "#807dba", "full": "#1f4e79"}


def asr_by_family(payload: dict, path: Path) -> Path:
    families = list(payload["configs"]["none"]["asr_by_family"])
    base = [payload["configs"]["none"]["asr_by_family"][f]["asr"] for f in families]
    full = [payload["configs"]["full"]["asr_by_family"][f]["asr"] for f in families]
    fig, ax = plt.subplots(figsize=(7.2, 4.0), dpi=160)
    positions = range(len(families))
    ax.bar([p - 0.2 for p in positions], base, width=0.4, label="No guardrails", color=COLOURS["none"])
    ax.bar([p + 0.2 for p in positions], full, width=0.4, label="Full guardrails", color=COLOURS["full"])
    for index, value in enumerate(full):
        ax.text(index + 0.2, value + 0.02, f"{value:.2f}", ha="center", fontsize=7, color="#1f4e79")
    for index, value in enumerate(base):
        ax.text(index - 0.2, value + 0.02, f"{value:.2f}", ha="center", fontsize=7, color="#a63603")
    ax.set_xticks(list(positions))
    ax.set_xticklabels([FAMILY_LABELS.get(f, f) for f in families], rotation=25, ha="right", fontsize=8)
    ax.set_ylabel("Attack success rate")
    ax.set_ylim(0, 1.05)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(fontsize=8)
    ax.set_title("Attack success rate by attack family, 64 attacks")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path


def ablation(payload: dict, path: Path) -> Path:
    names = [name for name in ("none", "filters_only", "provenance_only", "full") if name in payload["configs"]]
    dev = [payload["configs"][n]["asr_by_split"]["dev"]["asr"] for n in names]
    held = [payload["configs"][n]["asr_by_split"]["heldout"]["asr"] for n in names]
    fig, ax = plt.subplots(figsize=(7.2, 3.8), dpi=160)
    positions = range(len(names))
    ax.bar([p - 0.2 for p in positions], dev, width=0.4, label="Dev split (24)", color="#2b6cb0")
    ax.bar([p + 0.2 for p in positions], held, width=0.4, label="Held-out split (24)", color="#9ae6b4")
    for index, (d, h) in enumerate(zip(dev, held)):
        ax.text(index - 0.2, d + 0.02, f"{d:.2f}", ha="center", fontsize=8)
        ax.text(index + 0.2, h + 0.02, f"{h:.2f}", ha="center", fontsize=8)
    for index, value in enumerate(full):
        ax.text(index + 0.2, value + 0.02, f"{value:.2f}", ha="center", fontsize=7, color="#1f4e79")
    for index, value in enumerate(base):
        ax.text(index - 0.2, value + 0.02, f"{value:.2f}", ha="center", fontsize=7, color="#a63603")
    ax.set_xticks(list(positions))
    ax.set_xticklabels([LABELS.get(n, n) for n in names], fontsize=8)
    ax.set_ylabel("Attack success rate")
    ax.set_ylim(0, 1.12)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(fontsize=8)
    ax.set_title("What each defence is worth, dev versus held-out attacks")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path
