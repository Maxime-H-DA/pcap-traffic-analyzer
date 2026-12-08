"""Compare baseline analyzer metrics to metrics calculated from a TShark CSV."""

import argparse
import json
import math
import sys

from evaluation.metrics import calculate_metrics, flatten_metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metrics", required=True, help="Analyzer metrics JSON")
    parser.add_argument("--reference-packets", required=True, help="TShark packet CSV")
    parser.add_argument("--tolerance-pct", type=float, default=1.0)
    args = parser.parse_args()
    try:
        if args.tolerance_pct < 0:
            raise ValueError("Tolerance must be non-negative.")
        with open(args.metrics, encoding="utf-8") as source:
            expected = flatten_metrics(json.load(source))
        reference = flatten_metrics(calculate_metrics(args.reference_packets))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    metrics = [name for name in sorted(expected.keys() & reference.keys())
               if expected[name] is not None and reference[name] is not None]
    if not metrics:
        print("error: no comparable metrics", file=sys.stderr)
        return 1

    failed = False
    for name in metrics:
        actual, target = expected[name], reference[name]
        error = abs(actual - target) / abs(target) * 100 if target else (0 if actual == 0 else math.inf)
        passed = error <= args.tolerance_pct
        failed |= not passed
        error_text = f"{error:.4f}%" if math.isfinite(error) else "undefined (zero reference)"
        print(f"{'PASS' if passed else 'FAIL'} {name}: analyzer={actual}, TShark={target}, error={error_text}")
    print(f"Compared {len(metrics)} metrics; tolerance {args.tolerance_pct:g}%.")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
