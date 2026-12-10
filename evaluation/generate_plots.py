import argparse
import csv
import json
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def plot_sampling_errors(rows, output):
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


def plot_mean_absolute_error(rows, output):
    metrics = sorted({row["metric"] for row in rows})
    if not metrics:
        return

    figure, axis = plt.subplots()
    for metric in metrics:
        points = sorted(
            (row for row in rows if row["metric"] == metric),
            key=lambda row: float(row["sample_fraction"]),
        )
        axis.plot(
            [float(row["sample_fraction"]) for row in points],
            [float(row["mean_absolute_error_pct"]) for row in points],
            marker="o", label=metric,
        )
    axis.set(
        xlabel="Fraction of stored observations sampled",
        ylabel="Mean absolute error (%)",
        title="Sampling error magnitude",
    )
    axis.grid(True, alpha=0.3)
    axis.legend(fontsize=8, ncol=2)
    figure.tight_layout()
    figure.savefig(output / "sampling_mae.png", dpi=150)
    plt.close(figure)


def plot_protocol_composition(data, output):
    counts = data.get("protocol_mix", {}).get("packet_counts", {})
    byte_rows = data.get("protocol_mix", {}).get("traffic_by_bytes", [])
    bytes_by_protocol = {row["protocol"]: row["bytes"] for row in byte_rows}
    protocols = sorted(counts)
    total_packets = sum(counts.values())
    total_bytes = sum(bytes_by_protocol.values())
    if not protocols or not total_packets or not total_bytes:
        return

    packet_shares = [counts[name] / total_packets * 100 for name in protocols]
    byte_shares = [bytes_by_protocol.get(name, 0) / total_bytes * 100 for name in protocols]
    positions = range(len(protocols))
    width = 0.38

    figure, axis = plt.subplots()
    axis.bar([position - width / 2 for position in positions], packet_shares, width, label="Packets")
    axis.bar([position + width / 2 for position in positions], byte_shares, width, label="Bytes")
    axis.set_xticks(list(positions))
    axis.set_xticklabels(protocols)
    axis.set(ylabel="Share (%)", title="Protocol composition")
    axis.legend()
    axis.grid(True, axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(output / "protocol_composition.png", dpi=150)
    plt.close(figure)


def plot_packet_size_distribution(data, output):
    distribution = data.get("packet_size", {}).get("distribution", {})
    sizes = [
        float(size)
        for size, count in distribution.items()
        for _ in range(int(count))
    ]
    if not sizes:
        return

    figure, axis = plt.subplots()
    axis.hist(sizes, bins="auto")
    axis.set(
        xlabel="Payload size (bytes)",
        ylabel="Packet count",
        title=f"Packet payload-size distribution (n={len(sizes)})",
    )
    axis.grid(True, axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(output / "packet_size_distribution.png", dpi=150)
    plt.close(figure)


def plot_inter_arrival_distribution(data, output):
    values = data.get("inter_arrival_seconds", {}).get("samples", [])
    if not values:
        return

    figure, axis = plt.subplots()
    axis.hist(values, bins="auto")
    axis.set(
        xlabel="Inter-arrival time (seconds)",
        ylabel="Observation count",
        title=f"Packet inter-arrival-time distribution (n={len(values)})",
    )
    axis.grid(True, axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(output / "inter_arrival_distribution.png", dpi=150)
    plt.close(figure)


def plot_rtt_samples(data, output):
    values = data.get("rtt_handshake_ms", {}).get("samples", [])
    if not values:
        return

    jitter = [((index % 5) - 2) * 0.035 for index in range(len(values))]
    figure, axis = plt.subplots()
    axis.scatter(values, jitter, alpha=0.8)
    axis.axvline(statistics.median(values), color="black", linestyle="--", label="Median")
    axis.set(
        xlabel="Handshake RTT (ms)",
        title=f"Handshake RTT observations (n={len(values)})",
        yticks=[],
    )
    axis.grid(True, axis="x", alpha=0.3)
    axis.legend()
    figure.tight_layout()
    figure.savefig(output / "rtt_samples.png", dpi=150)
    plt.close(figure)


def plot_tcp_flags(data, output):
    flags = data.get("tcp_flags", {}).get("per_flag", [])
    if not flags:
        return

    figure, axis = plt.subplots()
    axis.bar([row["flag"] for row in flags], [row["packets"] for row in flags])
    axis.set(
        xlabel="TCP flag",
        ylabel="Packets containing flag",
        title="TCP flag counts (flags may overlap)",
    )
    axis.grid(True, axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(output / "tcp_flags.png", dpi=150)
    plt.close(figure)


def plot_traffic_asymmetry(data, output):
    flows = data.get("traffic_asymmetry", [])
    if not flows:
        return

    top_flows = sorted(
        flows, key=lambda flow: float(flow["asymmetry_index"]), reverse=True
    )[:15]
    ranked_flows = list(reversed(list(enumerate(top_flows, start=1))))
    labels = [f'{flow["protocol"]} #{rank}' for rank, flow in ranked_flows]
    values = [float(flow["asymmetry_index"]) for _, flow in ranked_flows]

    figure, axis = plt.subplots()
    axis.barh(labels, values)
    axis.set(
        xlabel="Asymmetry index",
        title=f"Most asymmetric flows (top {len(top_flows)} of {len(flows)})",
    )
    axis.grid(True, axis="x", alpha=0.3)
    figure.tight_layout()
    figure.savefig(output / "traffic_asymmetry.png", dpi=150)
    plt.close(figure)


def plot_metric_summaries(data, output):
    plot_protocol_composition(data, output)
    plot_packet_size_distribution(data, output)
    plot_inter_arrival_distribution(data, output)
    plot_rtt_samples(data, output)
    plot_tcp_flags(data, output)
    plot_traffic_asymmetry(data, output)


def main():
    parser = argparse.ArgumentParser(description="Generate evaluation and traffic-summary plots.")
    parser.add_argument("--summary", default="evaluation/results/summary.csv")
    parser.add_argument("--metrics", default="Analyzer/metrics.json")
    parser.add_argument("--output-dir", default="plots")
    args = parser.parse_args()

    try:
        with open(args.summary, newline="", encoding="utf-8") as file:
            rows = list(csv.DictReader(file))
    except OSError as error:
        parser.error(str(error))
    if not rows:
        parser.error("Summary CSV is empty.")

    try:
        data = json.loads(Path(args.metrics).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        parser.error(str(error))

    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    plot_sampling_errors(rows, output)
    plot_mean_absolute_error(rows, output)
    plot_metric_summaries(data, output)


if __name__ == "__main__":
    main()
