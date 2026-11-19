import argparse
import csv
import shutil
import subprocess
import sys
from pathlib import Path

from pcap_parser.csv_io import write_packets
from pcap_parser.reader import PROTOCOLS, tcp_flags

FIELDS = (
    "frame.time_epoch",
    "frame.protocols",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "ip.proto",
    "ipv6.nxt",
    "ipv6.fraghdr.nxt",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.len",
    "udp.length",
    "tcp.flags",
    "tcp.seq_raw",
    "tcp.ack_raw",
)
IPV6_EXTENSIONS = {0, 43, 44, 51, 60, 135}
LAYER_PROTOCOLS = {"tcp": "TCP", "udp": "UDP", "icmpv6": "ICMP"}
WINDOWS_FOLDER = Path("C:/Program Files/Wireshark")


def find_tool(name, given=None):
    if given:
        return given
    found = shutil.which(name)
    if found:
        return found
    default = WINDOWS_FOLDER / f"{name}.exe"
    if default.exists():
        return str(default)
    raise FileNotFoundError(f"{name} not found: install Wireshark with TShark or pass its path")


def tshark_command(tshark, pcap):
    command = [tshark, "-r", str(pcap), "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE"]
    command += ["-T", "fields", "-E", "header=y", "-E", "separator=,"]
    command += ["-E", "occurrence=f", "-E", "quote=n"]
    for field in FIELDS:
        command += ["-e", field]
    return command


def tshark_packets(pcap, tshark):
    with subprocess.Popen(
        tshark_command(tshark, pcap),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    ) as process:
        yield from (normalise(line) for line in csv.DictReader(process.stdout))
        error = process.stderr.read().strip()
    if process.returncode != 0:
        raise RuntimeError(f"tshark failed: {error}")


def normalise(line):
    protocol = protocol_name(line)
    transport = protocol.lower() if protocol in ("TCP", "UDP") else None
    row = {
        "timestamp": float(line["frame.time_epoch"]),
        "src_ip": line["ip.src"] or line["ipv6.src"] or None,
        "dst_ip": line["ip.dst"] or line["ipv6.dst"] or None,
        "src_port": number(line[f"{transport}.srcport"]) if transport else None,
        "dst_port": number(line[f"{transport}.dstport"]) if transport else None,
        "protocol": protocol,
        "length": int(line["frame.len"]),
        "payload_len": payload_length(protocol, line),
        "tcp_flags": None,
        "seq": None,
        "ack": None,
    }
    if protocol == "TCP" and line["tcp.flags"]:
        row["tcp_flags"] = tcp_flags(int(line["tcp.flags"], 16))
        row["seq"] = number(line["tcp.seq_raw"])
        row["ack"] = number(line["tcp.ack_raw"])
    return row


def protocol_name(line):
    value = line["ip.proto"] or line["ipv6.nxt"]
    if not value:
        return "OTHER"
    if int(value) not in IPV6_EXTENSIONS:
        return PROTOCOLS.get(int(value), "OTHER")
    if line["ipv6.fraghdr.nxt"]:
        return PROTOCOLS.get(int(line["ipv6.fraghdr.nxt"]), "OTHER")
    return protocol_after_extensions(line["frame.protocols"])


def protocol_after_extensions(layers):
    names = layers.split(":")
    for name in names[names.index("ipv6") + 1:]:
        if not name.startswith("ipv6.") and name != "ah":
            return LAYER_PROTOCOLS.get(name, "OTHER")
    return "OTHER"


def payload_length(protocol, line):
    if protocol == "TCP":
        return number(line["tcp.len"])
    if protocol == "UDP":
        length = number(line["udp.length"])
        return None if length is None else length - 8
    return 0


def number(value):
    return int(value) if value else None


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Export a pcap with tshark into the shared packet CSV.")
    parser.add_argument("pcap", help="input .pcap or .pcapng file")
    parser.add_argument("-o", "--output", required=True, help="packet CSV to write")
    parser.add_argument("--tshark", help="path to the tshark executable")
    return parser.parse_args(argv)


def main(argv=None):
    arguments = parse_arguments(argv)
    try:
        tshark = find_tool("tshark", arguments.tshark)
        rows = list(tshark_packets(arguments.pcap, tshark))
        write_packets(rows, arguments.output)
    except (OSError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"{len(rows)} packets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
