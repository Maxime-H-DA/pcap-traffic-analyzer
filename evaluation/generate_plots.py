import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def main():
    parser = argparse.ArgumentParser(description="Plot sampling errors from evaluation summary.")
    parser.add_argument("--summary", default="evaluation/results/summary.csv")
    parser.add_argument("--output-dir", default="plots")
    args = parser.parse_args()

    with open(args.summary, newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    if not rows:
        parser.error("Summary CSV is empty.")

    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    groups = {}
    for row in rows:
        groups.setdefault(row["metric"].split(".")[0], []).append(row)

    for group, values in groups.items():
        figure, axis = plt.subplots()
        for metric in sorted({row["metric"] for row in values}):
            points = sorted(
                (row for row in values if row["metric"] == metric),
                key=lambda row: float(row["sample_fraction"]),
            )
            axis.errorbar(
                [float(row["sample_fraction"]) for row in points],
                [float(row["mean_error_pct"]) for row in points],
                yerr=[float(row["std_error_pct"]) for row in points],
                marker="o", label=metric.split(".")[-1],
            )
        axis.axhline(0, color="black", linewidth=0.8)
        axis.set(xlabel="Fraction of stored observations sampled", ylabel="Mean error (%)")
        axis.set_title(group.replace("_", " ").title())
        axis.grid(True, alpha=0.3)
        axis.legend()
        figure.tight_layout()
        figure.savefig(output / f"{group}.png", dpi=150)
        plt.close(figure)


if __name__ == "__main__":
    main()
