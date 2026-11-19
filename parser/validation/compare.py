import argparse
import sys
from itertools import zip_longest

from pcap_parser.csv_io import PACKET_COLUMNS, read_packets_csv

EXAMPLES = 10


def compare_packets(ours, reference, tolerance=1e-6):
    report = {"ours": 0, "reference": 0, "differences": {}, "examples": []}
    for index, (mine, theirs) in enumerate(zip_longest(ours, reference)):
        report["ours"] += mine is not None
        report["reference"] += theirs is not None
        if mine is None or theirs is None:
            continue
        for column in PACKET_COLUMNS:
            if not same(column, mine[column], theirs[column], tolerance):
                report["differences"][column] = report["differences"].get(column, 0) + 1
                if len(report["examples"]) < EXAMPLES:
                    report["examples"].append((index + 1, column, mine[column], theirs[column]))
    return report


def same(column, mine, theirs, tolerance):
    if column == "timestamp":
        return abs(mine - theirs) <= tolerance
    return mine == theirs


def identical(report):
    return report["ours"] == report["reference"] and not report["differences"]


def format_report(report):
    lines = [f"packets: {report['ours']} ours, {report['reference']} reference"]
    if identical(report):
        lines.append("identical")
        return "\n".join(lines)
    for column, count in report["differences"].items():
        lines.append(f"{column}: {count} rows differ")
    for row, column, mine, theirs in report["examples"]:
        lines.append(f"row {row} {column}: ours={mine} reference={theirs}")
    return "\n".join(lines)


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Compare two packet CSV files row by row.")
    parser.add_argument("ours", help="packet CSV written by the parser")
    parser.add_argument("reference", help="packet CSV exported with tshark")
    return parser.parse_args(argv)


def main(argv=None):
    arguments = parse_arguments(argv)
    try:
        report = compare_packets(read_packets_csv(arguments.ours), read_packets_csv(arguments.reference))
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(format_report(report))
    return 0 if identical(report) else 1


if __name__ == "__main__":
    sys.exit(main())
