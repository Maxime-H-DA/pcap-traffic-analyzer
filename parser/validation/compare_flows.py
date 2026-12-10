import argparse
import re
import subprocess
import sys

from pcap_parser.flows import finish_flows, track_flow
from pcap_parser.reader import read_packets
from validation.tshark_export import find_tool

LINE = re.compile(
    r"(\S+):(\d+)\s+<->\s+(\S+):(\d+)"
    r"\s+(\d+) ([\d.,]+) (\w+)"
    r"\s+(\d+) ([\d.,]+) (\w+)"
    r"\s+\d+ [\d.,]+ \w+"
    r"\s+([\d.,]+)\s+([\d.,]+)"
)
UNITS = {"bytes": 1, "kB": 1000, "MB": 1000**2, "GB": 1000**3}
TRANSPORTS = ("TCP", "UDP")
TIME_TOLERANCE = 1e-4
EXAMPLES = 10


def tshark_conversations(pcap, tshark):
    command = [tshark, "-n", "-r", str(pcap), "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE"]
    command += ["-q", "-z", "conv,tcp", "-z", "conv,udp"]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    if result.returncode != 0:
        raise RuntimeError(f"tshark failed: {result.stderr.strip()}")
    return parse_conversations(result.stdout)


def parse_conversations(text):
    conversations = {}
    protocol = None
    for line in text.splitlines():
        if line.endswith(" Conversations"):
            protocol = line.split()[0]
            continue
        match = LINE.match(line)
        if match and protocol in TRANSPORTS:
            add_reference(conversations, protocol, match.groups())
    return conversations


def add_reference(conversations, protocol, fields):
    a = (fields[0], int(fields[1]))
    b = (fields[2], int(fields[3]))
    first = decimal(fields[10])
    conversation = conversation_for(conversations, protocol, a, b)
    conversation["first"] = min(conversation["first"], first)
    conversation["last"] = max(conversation["last"], first + decimal(fields[11]))
    add_direction(conversation, (b, a), int(fields[4]), fields[5], fields[6])
    add_direction(conversation, (a, b), int(fields[7]), fields[8], fields[9])


def add_direction(conversation, direction, packets, size, unit):
    if packets == 0:
        return
    totals = conversation["directions"].setdefault(direction, [0, 0, 0])
    totals[0] += packets
    totals[1] += decimal(size) * UNITS[unit]
    totals[2] += 0 if unit == "bytes" else UNITS[unit]


def decimal(text):
    return float(text.replace(",", "."))


def conversation_for(conversations, protocol, a, b):
    key = (protocol, *sorted((a, b)))
    return conversations.setdefault(key, {"first": float("inf"), "last": float("-inf"), "directions": {}})


def our_conversations(pcap):
    flows = {}
    start = None
    for row in read_packets(pcap):
        if start is None:
            start = row["timestamp"]
        track_flow(flows, row)
    conversations = {}
    for flow in finish_flows(flows):
        if flow["protocol"] in TRANSPORTS and flow["src_port"] is not None:
            add_flow(conversations, flow, start)
    return conversations


def add_flow(conversations, flow, start):
    source = (flow["src_ip"], flow["src_port"])
    destination = (flow["dst_ip"], flow["dst_port"])
    conversation = conversation_for(conversations, flow["protocol"], source, destination)
    conversation["first"] = min(conversation["first"], flow["first_seen"] - start)
    conversation["last"] = max(conversation["last"], flow["last_seen"] - start)
    conversation["directions"][(source, destination)] = [flow["packets"], flow["bytes"], 0]


def compare_conversations(ours, reference, tolerance=TIME_TOLERANCE):
    report = {
        "ours": len(ours),
        "reference": len(reference),
        "missing": sorted(reference.keys() - ours.keys()),
        "extra": sorted(ours.keys() - reference.keys()),
        "differences": [],
    }
    for key in sorted(ours.keys() & reference.keys()):
        report["differences"] += differences(key, ours[key], reference[key], tolerance)
    return report


def differences(key, mine, theirs, tolerance):
    found = []
    for field in ("first", "last"):
        if abs(mine[field] - theirs[field]) > tolerance:
            found.append((key, field, mine[field], theirs[field]))
    for direction in sorted(mine["directions"].keys() | theirs["directions"].keys()):
        packets, size, _ = mine["directions"].get(direction, [0, 0, 0])
        expected_packets, expected_size, margin = theirs["directions"].get(direction, [0, 0, 0])
        label = f"{endpoint(direction[0])} -> {endpoint(direction[1])}"
        if packets != expected_packets:
            found.append((key, f"packets {label}", packets, expected_packets))
        if abs(size - expected_size) > margin:
            found.append((key, f"bytes {label}", size, expected_size))
    return found


def identical(report):
    return not (report["missing"] or report["extra"] or report["differences"])


def endpoint(address):
    return f"{address[0]}:{address[1]}"


def describe(key):
    return f"{key[0]} {endpoint(key[1])} <-> {endpoint(key[2])}"


def format_report(report):
    lines = [f"conversations: {report['ours']} ours, {report['reference']} reference"]
    if identical(report):
        lines.append("identical")
        return "\n".join(lines)
    lines += [f"missing in ours: {describe(key)}" for key in report["missing"][:EXAMPLES]]
    lines += [f"only in ours: {describe(key)}" for key in report["extra"][:EXAMPLES]]
    lines.append(f"{len(report['differences'])} differences")
    for key, field, mine, theirs in report["differences"][:EXAMPLES]:
        lines.append(f"{describe(key)} {field}: ours={mine} reference={theirs}")
    return "\n".join(lines)


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Compare the flows of a pcap with the tshark conversations.")
    parser.add_argument("pcap", help="input .pcap or .pcapng file")
    parser.add_argument("--tshark", help="path to the tshark executable")
    return parser.parse_args(argv)


def main(argv=None):
    arguments = parse_arguments(argv)
    try:
        tshark = find_tool("tshark", arguments.tshark)
        reference = tshark_conversations(arguments.pcap, tshark)
        ours = our_conversations(arguments.pcap)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    report = compare_conversations(ours, reference)
    print(format_report(report))
    return 0 if identical(report) else 1


if __name__ == "__main__":
    sys.exit(main())
