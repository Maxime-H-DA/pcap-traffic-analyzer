"""Generate degraded captures, parse them, and compare their metrics to baseline."""

import argparse
import subprocess
import sys
from pathlib import Path

import pandas as pd

from degradation.degrade_trace import (
    keep_nth,
    keep_random,
    read_pcap,
    truncate,
    write_pcap,
)
from evaluation.metrics import calculate_metrics, flatten_metrics, write_metrics

DEFAULT_NTH = (2, 5, 10, 20, 50, 100)
DEFAULT_RATES = (0.5, 0.2, 0.1, 0.05, 0.01)
DEFAULT_SEEDS = (1, 2, 3, 4, 5)
DEFAULT_SNAPLENS = (64, 96, 128, 256, 512)


def _tag(value):
    return str(value).replace(".", "p")


def _parse_capture(pcap, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    packets = output_dir / f"{pcap.stem}_packets.csv"
    command = [
        sys.executable, str(Path("parser") / "cli.py"), str(pcap),
        "--output", str(packets),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            f"Parser failed for {pcap} (exit {result.returncode}):\n{result.stderr.strip()}"
        )
    return packets


def _generate_variants(source, output_dir):
    header, endian, records = read_pcap(source)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = source.stem
    variants = []
    for n in DEFAULT_NTH:
        path = output_dir / f"{stem}_nth{n}.pcap"
        write_pcap(path, header, endian, keep_nth(records, n))
        variants.append(("systematic", n, None, path))
    for rate in DEFAULT_RATES:
        for seed in DEFAULT_SEEDS:
            path = output_dir / f"{stem}_rand{_tag(rate)}_s{seed}.pcap"
            write_pcap(path, header, endian, keep_random(records, rate, seed))
            variants.append(("random", rate, seed, path))
    for snaplen in DEFAULT_SNAPLENS:
        path = output_dir / f"{stem}_snap{snaplen}.pcap"
        write_pcap(path, header, endian, truncate(records, snaplen), snaplen=snaplen)
        variants.append(("truncation", snaplen, None, path))
    return variants


def _error_rows(baseline, degraded, mode, parameter, seed):
    base_values, test_values = flatten_metrics(baseline), flatten_metrics(degraded)
    rows = []
    for metric in sorted(base_values.keys() | test_values.keys()):
        base, value = base_values.get(metric), test_values.get(metric)
        error = value - base if base is not None and value is not None else None
        signed = error / abs(base) * 100 if error is not None and base else None
        rows.append({
            "mode": mode,
            "parameter": parameter,
            "seed": "" if seed is None else seed,
            "metric": metric,
            "baseline": "" if base is None else base,
            "degraded": "" if value is None else value,
            "signed_error_pct": "" if signed is None else signed,
            "absolute_error_pct": "" if signed is None else abs(signed),
        })
    return rows


def _write_csv(path, rows, columns):
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows, columns=columns).to_csv(path, index=False)


def _summarize(rows):
    data = pd.DataFrame(rows)
    data["signed_error_pct"] = pd.to_numeric(data.signed_error_pct, errors="coerce")
    data["absolute_error_pct"] = pd.to_numeric(data.absolute_error_pct, errors="coerce")
    data = data.dropna(subset=["signed_error_pct"])
    grouped = data.groupby(["mode", "parameter", "metric"]).agg(
        seed_count=("signed_error_pct", "count"),
        mean_signed_error_pct=("signed_error_pct", "mean"),
        std_signed_error_pct=("signed_error_pct", lambda values: values.std(ddof=0)),
        mean_absolute_error_pct=("absolute_error_pct", "mean"),
    )
    return grouped.reset_index().to_dict("records")


def run(args):
    source = Path(args.input).resolve()
    output_dir = Path(args.output_dir).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"Input capture not found: {source}")
    output_dir.mkdir(parents=True, exist_ok=True)
    baseline_packets = _parse_capture(source, output_dir / "parsed")
    baseline_metrics = calculate_metrics(baseline_packets)
    write_metrics(baseline_metrics, output_dir / "baseline_metrics.json")
    variants = _generate_variants(source, output_dir / "degraded_pcaps")

    rows = []
    for mode, parameter, seed, pcap in variants:
        packet_csv = _parse_capture(pcap, output_dir / "parsed")
        metrics = calculate_metrics(packet_csv)
        rows.extend(_error_rows(baseline_metrics, metrics, mode, parameter, seed))
        packet_count = sum(metrics["protocol_mix"]["packet_counts"].values())
        print(f"{pcap.name}: {packet_count} packets analyzed")

    columns = (
        "mode", "parameter", "seed", "metric", "baseline", "degraded",
        "signed_error_pct", "absolute_error_pct",
    )
    _write_csv(output_dir / "errors.csv", rows, columns)
    summary = _summarize(rows)
    _write_csv(
        output_dir / "summary.csv",
        summary,
        (
            "mode", "parameter", "metric", "seed_count",
            "mean_signed_error_pct", "std_signed_error_pct",
            "mean_absolute_error_pct",
        ),
    )
    print(f"Detailed errors: {output_dir / 'errors.csv'}")
    print(f"Seed aggregates: {output_dir / 'summary.csv'}")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Baseline classic pcap file")
    parser.add_argument("--output-dir", default="evaluation/results")
    return parser.parse_args(argv)


def main(argv=None):
    try:
        run(parse_args(argv))
    except (OSError, ValueError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
