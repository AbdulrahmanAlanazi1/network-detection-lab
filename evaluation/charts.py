"""Draws the two charts of the results page."""

import matplotlib

matplotlib.use("svg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

INK, SOFT_INK, GRID, SURFACE = "#191919", "#666666", "#e6e6e6", "#ffffff"
# Checked to stay apart for readers with colour blindness.
COLOURS = {"Baseline": "#257de0", "Isolation Forest": "#f47230", "Random forest": "#00b894"}
BLUES = LinearSegmentedColormap.from_list("blues", ["#f3f7fd", "#8db9ef", "#257de0"])

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
    "axes.labelcolor": SOFT_INK, "xtick.color": SOFT_INK, "ytick.color": SOFT_INK,
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE,
    "svg.hashsalt": "network-detection-lab",  # the same data gives the same file
})  # fmt: skip


def save(figure, path):
    figure.savefig(path, bbox_inches="tight", metadata={"Date": None})
    plt.close(figure)


def precision_recall(curves, rules, path):
    """curves is {detector: (recall, precision)}, and rules is one (recall, precision)."""
    figure, axes = plt.subplots(figsize=(7, 4.6))
    for name, (recall, precision) in curves.items():
        axes.plot(recall, precision, color=COLOURS[name], linewidth=2, label=name)
    axes.plot(*rules, "D", color=INK, markersize=9, markeredgecolor=SURFACE, label="Rules")
    axes.annotate("Rules", rules, xytext=(9, 7), textcoords="offset points", fontweight="bold")
    axes.set(xlim=(0, 1.02), ylim=(0, 1.04))
    axes.set_xlabel("Recall: share of attack windows that are flagged")
    axes.set_ylabel("Precision: share of flagged windows\nthat are attacks")
    axes.grid(color=GRID, linewidth=0.8)
    axes.set_axisbelow(True)
    axes.spines[:].set_visible(False)
    axes.tick_params(length=0)
    axes.legend(frameon=False, loc="lower left")
    save(figure, path)


def caught_grid(attacks, detectors, counts, path):
    """counts[row][column] is (caught, all). Darker means a larger share was caught."""
    shares = [[hit / whole if whole else 0 for hit, whole in line] for line in counts]
    figure, axes = plt.subplots(figsize=(1.35 * len(detectors) + 2, 0.42 * len(attacks) + 1.2))
    axes.pcolormesh(shares, cmap=BLUES, vmin=0, vmax=1, edgecolors=SURFACE, linewidth=2)
    for y, line in enumerate(counts):
        for x, (hit, whole) in enumerate(line):
            strong = shares[y][x] > 0.75
            axes.text(
                x + 0.5, y + 0.5, f"{hit} of {whole}", ha="center", va="center", fontsize=9,
                color=SURFACE if strong else INK, fontweight="bold" if strong else "normal",
            )  # fmt: skip
    axes.set_xticks([x + 0.5 for x in range(len(detectors))], detectors, color=INK)
    axes.set_yticks([y + 0.5 for y in range(len(attacks))], attacks, color=INK)
    axes.xaxis.tick_top()
    axes.invert_yaxis()
    axes.tick_params(length=0)
    axes.spines[:].set_visible(False)
    save(figure, path)
