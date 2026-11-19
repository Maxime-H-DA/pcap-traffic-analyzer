import argparse
import sys

from pcap_parser.csv_io import write_flows, write_packets
from pcap_parser.flows import finish_flows, track_flow
from pcap_parser.reader import read_packets


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Convert a pcap or pcapng file into the shared packet CSV.")
    parser.add_argument("pcap", help="input .pcap or .pcapng file")
    parser.add_argument("-o", "--output", required=True, help="packet CSV to write")
    parser.add_argument("--flows", help="flow CSV to write")
    return parser.parse_args(argv)


def main(argv=None):
    arguments = parse_arguments(argv)
    flows = {}
    count = 0

    def packets():
        nonlocal count
        for row in read_packets(arguments.pcap):
            count += 1
            track_flow(flows, row)
            yield row

    try:
        write_packets(packets(), arguments.output)
        summary = f"{count} packets"
        if arguments.flows:
            flow_list = finish_flows(flows)
            write_flows(flow_list, arguments.flows)
            summary += f", {len(flow_list)} flows"
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
