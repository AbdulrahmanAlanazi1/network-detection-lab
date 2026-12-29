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


def precision_recall(curves, rules, folder):
    """One panel for each model, drawn once for light pages and once for dark ones.

    curves is {detector: (recall, precision)}, and rules is one (recall, precision).
    """
    for name, ink, soft in (
        ("precision-recall.svg", "#1f2328", "#59636e"),
        ("precision-recall-dark.svg", "#e6edf3", "#9da7b3"),
    ):
        # The text stays text, so the page's own font is used and it stays sharp.
        with plt.rc_context({"svg.fonttype": "none", "font.size": 10.5}):
            draw_panels(curves, rules, folder / name, ink, soft)
        text = (folder / name).read_text()
        fonts = "'Segoe UI', Helvetica, Arial, 'DejaVu Sans'"
        (folder / name).write_text(text.replace("'DejaVu Sans'", fonts))


def draw_panels(curves, rules, path, ink, soft):
    figure, panels = plt.subplots(1, len(curves), figsize=(9, 3.5), sharey=True)
    figure.subplots_adjust(left=0.085, right=0.975, top=0.89, bottom=0.19, wspace=0.2)
    for axes, name in zip(panels, curves, strict=True):
        axes.plot(*curves[name], color=ink, linewidth=1.6, drawstyle="steps-post")
        axes.plot(*rules, "o", color=ink, markersize=7)
        pointer = {"arrowstyle": "-", "color": soft, "shrinkB": 5}
        axes.annotate("Rules", rules, xytext=(0.1, 0.3), color=ink, arrowprops=pointer)
        axes.set_title(name, loc="left", color=ink, fontsize=12, fontweight="bold")
        axes.set(xlim=(0, 1.02), ylim=(0, 1.04))
        axes.set_xticks([0, 0.5, 1], ["0%", "50%", "100%"])
        axes.set_yticks([0, 0.5, 1], ["0%", "50%", "100%"])
        axes.tick_params(colors=soft, length=3)
        axes.spines[["top", "right"]].set_visible(False)
        axes.spines[["left", "bottom"]].set_color(soft)
        axes.set_xlabel("Recall", color=soft)
    panels[0].set_ylabel("Precision", color=soft)
    figure.savefig(path, transparent=True, metadata={"Date": None})
    plt.close(figure)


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
