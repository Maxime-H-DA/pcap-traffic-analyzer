import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


METRICS = {
    "protocol.TCP.packet_share_pct": "TCP packets",
    "throughput.capture_average_bps": "Throughput",
    "packet_size.mean_payload_bytes": "Payload size",
    "inter_arrival_seconds.mean": "Inter-arrival time",
    "flow_duration_seconds.mean": "Flow duration",
    "rtt_handshake_ms.mean": "Handshake RTT",
    "retransmissions.percentage": "Retransmissions",
}


def main():
    parser = argparse.ArgumentParser(description="Plot representative degradation errors.")
    parser.add_argument("--summary", default="evaluation/results/summary.csv")
    parser.add_argument("--output-dir", default="plots")
    args = parser.parse_args()
    data = pd.read_csv(args.summary)
    if data.empty:
        parser.error("Summary CSV is empty.")

    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    for mode, rows in data.groupby("mode"):
        figure, axis = plt.subplots(figsize=(9, 5))
        for metric, label in METRICS.items():
            points = rows[rows.metric == metric].sort_values("parameter")
            if not points.empty:
                axis.errorbar(
                    points.parameter, points.mean_signed_error_pct,
                    yerr=points.std_signed_error_pct, marker="o", label=label,
                )
        axis.axhline(0, color="black", linewidth=0.8)
        axis.set(title=f"{mode.title()} errors",
                 xlabel="Parameter", ylabel="Signed error (%)")
        axis.grid(True, alpha=0.3)
        axis.legend()
        figure.tight_layout()
        figure.savefig(output / f"errors_{mode}.png", dpi=160)
        plt.close(figure)


if __name__ == "__main__":
    main()
