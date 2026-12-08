import argparse
import csv
import json
import random
import statistics
from pathlib import Path

from evaluation.metrics import metrics_from_json


RATES = (1.0, 0.5, 0.2, 0.1, 0.05)
SEEDS = (1, 2, 3, 4, 5)


def main():
    parser = argparse.ArgumentParser(description="Estimate sampling error from Analyzer metrics JSON.")
    parser.add_argument("--metrics", default="Analyzer/metrics.json")
    parser.add_argument("--output", default="evaluation/results/summary.csv")
    args = parser.parse_args()

    try:
        data = json.loads(Path(args.metrics).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        parser.error(str(error))
    rows = []

    for metric, (values, calculate) in metrics_from_json(data).items():
        baseline = calculate(values)
        for rate in RATES:
            errors = []
            size = max(1, round(len(values) * rate))
            for seed in SEEDS:
                sample = random.Random(seed).sample(values, size)
                estimate = calculate(sample)
                error = (estimate - baseline) / abs(baseline) * 100 if baseline else 0
                errors.append(error)
            rows.append({
                "metric": metric,
                "sample_fraction": rate,
                "observations": size,
                "mean_error_pct": statistics.mean(errors),
                "std_error_pct": statistics.pstdev(errors),
                "mean_absolute_error_pct": statistics.mean(map(abs, errors)),
            })

    if not rows:
        parser.error("JSON contains no raw observations to sample.")
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"Results written to {output}")


if __name__ == "__main__":
    main()
