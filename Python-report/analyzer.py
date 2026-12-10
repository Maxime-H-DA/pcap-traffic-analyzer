import argparse
import csv
import html
import json
import math
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from plotly import graph_objects as go
from scapy.all import ARP, DNS, Ether, ICMP, IP, IPv6, TCP, UDP, PcapReader
from scapy.error import Scapy_Exception


DEFAULT_CONTEXT = (
    "The capture was recorded while a YouTube video was played, followed by a "
    "Discord message and then a WhatsApp message. This is context only; traffic "
    "is not segmented or attributed to these activities."
)
SIZE_BINS = [
    (0, 63, "0-63"),
    (64, 127, "64-127"),
    (128, 255, "128-255"),
    (256, 511, "256-511"),
    (512, 1023, "512-1023"),
    (1024, 1517, "1024-1517"),
    (1518, math.inf, "1518+"),
]


def endpoint_label(address, port):
    if port is None:
        return address
    if ":" in address:
        return "[{}]:{}".format(address, port)
    return "{}:{}".format(address, port)


def packet_details(packet):
    source = destination = ""
    address_type = "other"

    if IP in packet:
        source, destination = packet[IP].src, packet[IP].dst
        address_type = "IPv4"
    elif IPv6 in packet:
        source, destination = packet[IPv6].src, packet[IPv6].dst
        address_type = "IPv6"
    elif ARP in packet:
        source, destination = packet[ARP].psrc, packet[ARP].pdst
        address_type = "ARP"
    elif Ether in packet:
        source, destination = packet[Ether].src, packet[Ether].dst
        address_type = "MAC"

    source_port = destination_port = None
    if TCP in packet:
        transport = "TCP"
        source_port, destination_port = int(packet[TCP].sport), int(packet[TCP].dport)
    elif UDP in packet:
        transport = "UDP"
        source_port, destination_port = int(packet[UDP].sport), int(packet[UDP].dport)
    elif ICMP in packet or "ICMPv6" in packet:
        transport = "ICMP"
    else:
        transport = "Other"

    if DNS in packet:
        protocol = "DNS"
    elif transport != "Other":
        protocol = transport
    elif ARP in packet:
        protocol = "ARP"
    else:
        protocol = address_type if address_type != "other" else "Other"

    return {
        "source": str(source),
        "destination": str(destination),
        "source_port": source_port,
        "destination_port": destination_port,
        "address_type": address_type,
        "transport": transport,
        "protocol": protocol,
    }


def canonical_flow(details):
    source = (details["source"], details["source_port"])
    destination = (details["destination"], details["destination_port"])
    first, second = sorted((source, destination))
    return details["transport"], details["address_type"], first, second


def flow_label(flow_key):
    transport, address_type, first, second = flow_key
    first_label = endpoint_label(first[0], first[1])
    second_label = endpoint_label(second[0], second[1])
    return "{} {} {} <-> {}".format(transport, address_type, first_label, second_label)


def iso_timestamp(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="milliseconds")


def create_plot(title, data, layout, include_plotlyjs):
    figure = go.Figure(data=data)
    figure.update_layout(title=title, template="plotly_white", **layout)
    return figure.to_html(
        full_html=False,
        include_plotlyjs=include_plotlyjs,
        config={"displaylogo": False, "responsive": True},
    )


def write_report(output_dir, capture_path, context, bin_seconds, summary, flows, buckets, sizes, flags):
    output_dir.mkdir(parents=True, exist_ok=True)

    packet_total = summary["packet_count"]
    byte_total = summary["captured_bytes"]
    duration = summary["duration_seconds"]

    with (output_dir / "flows.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "flow",
                "transport",
                "address_type",
                "endpoint_a",
                "endpoint_b",
                "packets",
                "captured_bytes",
                "start_utc",
                "end_utc",
                "duration_seconds",
            ],
        )
        writer.writeheader()
        for flow in flows:
            writer.writerow(flow)

    summary["top_flows"] = flows[:10]
    bucket_rows = sorted(buckets.items())
    summary["traffic_over_time"] = [
        {
            "bin_start_utc": iso_timestamp(index * bin_seconds),
            "captured_bytes": values[0],
            "packets": values[1],
            "captured_bytes_per_second": values[0] / bin_seconds,
            "packets_per_second": values[1] / bin_seconds,
        }
        for index, values in bucket_rows
    ]
    summary["packet_size_distribution"] = {
        label: sizes[label] for _, _, label in SIZE_BINS
    }
    with (output_dir / "summary.json").open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=2)

    labels = list(summary["protocols"].keys())
    values = [summary["protocols"][label]["captured_bytes"] for label in labels]
    protocol_html = create_plot(
        "Observed protocol composition (captured bytes)",
        [go.Pie(labels=labels, values=values, hole=0.35)],
        {"showlegend": True},
        include_plotlyjs=True,
    )

    times = [iso_timestamp(index * bin_seconds) for index, _ in bucket_rows]
    throughput = [values[0] / bin_seconds for _, values in bucket_rows]
    packet_rates = [values[1] / bin_seconds for _, values in bucket_rows]
    traffic_html = create_plot(
        "Traffic over time",
        [
            go.Scatter(x=times, y=throughput, name="Captured bytes/s", mode="lines"),
            go.Scatter(
                x=times,
                y=packet_rates,
                name="Packets/s",
                mode="lines",
                yaxis="y2",
            ),
        ],
        {
            "xaxis_title": "UTC time (bin start)",
            "yaxis": {"title": "Captured bytes/s"},
            "yaxis2": {
                "title": "Packets/s",
                "overlaying": "y",
                "side": "right",
                "showgrid": False,
            },
            "legend": {"orientation": "h"},
        },
        include_plotlyjs=False,
    )

    top_flows = flows[:10]
    flow_html = create_plot(
        "Top flows by captured bytes",
        [
            go.Bar(
                x=[flow["captured_bytes"] for flow in top_flows],
                y=[flow["flow"] for flow in top_flows],
                orientation="h",
            )
        ],
        {"xaxis_title": "Captured bytes", "yaxis": {"autorange": "reversed"}},
        include_plotlyjs=False,
    )

    size_labels = [label for _, _, label in SIZE_BINS]
    size_counts = [sizes[label] for label in size_labels]
    size_html = create_plot(
        "Packet-size distribution",
        [go.Bar(x=size_labels, y=size_counts)],
        {"xaxis_title": "Captured frame size in bytes", "yaxis_title": "Packets"},
        include_plotlyjs=False,
    )

    protocol_rows = "".join(
        "<tr><td>{}</td><td>{:,}</td><td>{:,}</td></tr>".format(
            html.escape(protocol),
            values["packets"],
            values["captured_bytes"],
        )
        for protocol, values in sorted(
            summary["protocols"].items(),
            key=lambda item: item[1]["captured_bytes"],
            reverse=True,
        )
    )
    flags_list = ", ".join(
        "{}: {:,}".format(html.escape(name), count)
        for name, count in sorted(flags.items())
        if count
    ) or "No TCP flags observed"
    capture_name = html.escape(capture_path.name)
    context_html = html.escape(context)
    start = html.escape(summary.get("start_utc") or "Unavailable")
    end = html.escape(summary.get("end_utc") or "Unavailable")
    average_rate = summary.get("average_captured_bytes_per_second")
    average_rate_text = (
        "{:,.2f} bytes/s".format(average_rate) if average_rate is not None else "Unavailable"
    )

    page = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Network Traffic Summary</title>
  <style>
    body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 1200px; margin: 2rem auto; padding: 0 1rem; color: #202124; }}
    h1, h2 {{ line-height: 1.2; }}
    .cards {{ display: flex; flex-wrap: wrap; gap: 1rem; }}
    .card {{ background: #f3f6fa; border-radius: 8px; padding: 1rem; min-width: 180px; }}
    .card strong {{ display: block; font-size: 1.35rem; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border-bottom: 1px solid #ddd; padding: .5rem; text-align: left; }}
    .note {{ background: #fff8e1; padding: 1rem; border-left: 4px solid #e0a800; }}
    .plot {{ margin: 1.5rem 0 2.5rem; }}
  </style>
</head>
<body>
  <h1>Network Traffic Summary</h1>
  <p><strong>Capture:</strong> {capture_name}</p>
  <p><strong>Capture period (UTC):</strong> {start} to {end}</p>
  <div class="note"><strong>Capture context:</strong> {context_html}<br>
    Traffic is not segmented or attributed to individual applications. This report uses packet metadata only and does not extract payload contents.
  </div>
  <h2>Overview</h2>
  <div class="cards">
    <div class="card">Packets<strong>{packet_count:,}</strong></div>
    <div class="card">Captured bytes<strong>{captured_bytes:,}</strong></div>
    <div class="card">Duration<strong>{duration:.3f} s</strong></div>
    <div class="card">Average captured rate<strong>{average_rate}</strong></div>
  </div>
  <div class="plot">{protocol_plot}</div>
  <h2>Protocol totals</h2>
  <table><thead><tr><th>Observed protocol</th><th>Packets</th><th>Captured bytes</th></tr></thead>
    <tbody>{protocol_rows}</tbody>
  </table>
  <div class="plot">{traffic_plot}</div>
  <div class="plot">{flow_plot}</div>
  <div class="plot">{size_plot}</div>
  <h2>TCP flags</h2><p>{flags}</p>
  <h2>Output files</h2>
  <ul><li><code>summary.json</code>: capture-level metrics and top flows</li>
      <li><code>flows.csv</code>: per-flow packet and byte totals</li></ul>
  <p><small>“Captured bytes” means the decoded packet/frame length recorded in the capture; it is not application goodput or necessarily wire bytes.</small></p>
</body>
</html>""".format(
        capture_name=capture_name,
        start=start,
        end=end,
        context_html=context_html,
        packet_count=packet_total,
        captured_bytes=byte_total,
        duration=duration,
        average_rate=average_rate_text,
        protocol_plot=protocol_html,
        protocol_rows=protocol_rows,
        traffic_plot=traffic_html,
        flow_plot=flow_html,
        size_plot=size_html,
        flags=flags_list,
    )
    (output_dir / "report.html").write_text(page, encoding="utf-8")


def analyze(capture_path, output_dir, context, bin_seconds):
    output_dir.mkdir(parents=True, exist_ok=True)
    protocols = defaultdict(lambda: {"packets": 0, "captured_bytes": 0})
    flows = {}
    buckets = defaultdict(lambda: [0, 0])
    sizes = Counter({label: 0 for _, _, label in SIZE_BINS})
    tcp_flags = Counter()
    packet_count = 0
    captured_bytes = 0
    start_time = None
    end_time = None
    flow_ids = {}

    with PcapReader(str(capture_path)) as packets:
        with (output_dir / "packet_metadata.csv").open(
            "w", newline="", encoding="utf-8"
        ) as packet_file:
            writer = csv.DictWriter(
                packet_file,
                fieldnames=[
                    "timestamp_utc",
                    "captured_length_bytes",
                    "protocol",
                    "transport",
                    "address_type",
                    "source",
                    "source_port",
                    "destination",
                    "destination_port",
                    "flow_id",
                ],
            )
            writer.writeheader()

            for packet in packets:
                timestamp = float(packet.time)
                packet_length = len(packet)
                details = packet_details(packet)
                flow_key = canonical_flow(details)

                if start_time is None or timestamp < start_time:
                    start_time = timestamp
                if end_time is None or timestamp > end_time:
                    end_time = timestamp

                flow_id = flow_ids.get(flow_key)
                if flow_id is None:
                    flow_id = "flow-{:06d}".format(len(flow_ids) + 1)
                    flow_ids[flow_key] = flow_id

                flow = flows.get(flow_key)
                if flow is None:
                    flow = {
                        "packets": 0,
                        "captured_bytes": 0,
                        "start": timestamp,
                        "end": timestamp,
                    }
                    flows[flow_key] = flow
                flow["packets"] += 1
                flow["captured_bytes"] += packet_length
                flow["start"] = min(flow["start"], timestamp)
                flow["end"] = max(flow["end"], timestamp)

                protocol = protocols[details["protocol"]]
                protocol["packets"] += 1
                protocol["captured_bytes"] += packet_length
                packet_count += 1
                captured_bytes += packet_length

                bucket = math.floor(timestamp / bin_seconds)
                buckets[bucket][0] += packet_length
                buckets[bucket][1] += 1

                for minimum, maximum, label in SIZE_BINS:
                    if minimum <= packet_length <= maximum:
                        sizes[label] += 1
                        break

                if TCP in packet:
                    for flag, name in (
                        (0x01, "FIN"),
                        (0x02, "SYN"),
                        (0x04, "RST"),
                        (0x08, "PSH"),
                        (0x10, "ACK"),
                        (0x20, "URG"),
                        (0x40, "ECE"),
                        (0x80, "CWR"),
                    ):
                        if int(packet[TCP].flags) & flag:
                            tcp_flags[name] += 1

                writer.writerow(
                    {
                        "timestamp_utc": iso_timestamp(timestamp),
                        "captured_length_bytes": packet_length,
                        "protocol": details["protocol"],
                        "transport": details["transport"],
                        "address_type": details["address_type"],
                        "source": details["source"],
                        "source_port": details["source_port"],
                        "destination": details["destination"],
                        "destination_port": details["destination_port"],
                        "flow_id": flow_id,
                    }
                )

    if packet_count == 0:
        (output_dir / "packet_metadata.csv").unlink(missing_ok=True)
        raise ValueError("The capture contains no packets.")

    duration = end_time - start_time
    summary = {
        "capture_file": capture_path.name,
        "capture_context": context,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "start_utc": iso_timestamp(start_time),
        "end_utc": iso_timestamp(end_time),
        "duration_seconds": duration,
        "packet_count": packet_count,
        "captured_bytes": captured_bytes,
        "average_captured_bytes_per_second": (
            captured_bytes / duration if duration > 0 else None
        ),
        "time_bin_seconds": bin_seconds,
        "protocols": dict(protocols),
        "tcp_flag_packet_counts": dict(tcp_flags),
    }

    flow_rows = []
    for flow_key, stats in flows.items():
        transport, address_type, first, second = flow_key
        flow_rows.append(
            {
                "flow": flow_label(flow_key),
                "transport": transport,
                "address_type": address_type,
                "endpoint_a": endpoint_label(first[0], first[1]),
                "endpoint_b": endpoint_label(second[0], second[1]),
                "packets": stats["packets"],
                "captured_bytes": stats["captured_bytes"],
                "start_utc": iso_timestamp(stats["start"]),
                "end_utc": iso_timestamp(stats["end"]),
                "duration_seconds": stats["end"] - stats["start"],
            }
        )
    flow_rows.sort(key=lambda row: row["captured_bytes"], reverse=True)

    plot_buckets = {
        index: (values[0], values[1])
        for index, values in buckets.items()
    }
    write_report(
        output_dir,
        capture_path,
        context,
        bin_seconds,
        summary,
        flow_rows,
        plot_buckets,
        sizes,
        tcp_flags,
    )
    return packet_count


def parse_args():
    parser = argparse.ArgumentParser(
        description="Create an HTML network traffic summary from a PCAP/PCAPNG capture."
    )
    parser.add_argument("capture", type=Path, help="Path to a .pcap or .pcapng capture")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("report-output"),
        help="Directory for generated report and data files (default: report-output)",
    )
    parser.add_argument(
        "--bin-seconds",
        type=float,
        default=1.0,
        help="Time-series bin width in seconds (default: 1)",
    )
    parser.add_argument(
        "--context",
        default=DEFAULT_CONTEXT,
        help="General capture context; it is not used to label or segment traffic",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if not args.capture.is_file():
        print("Capture file does not exist: {}".format(args.capture), file=sys.stderr)
        return 2
    if not math.isfinite(args.bin_seconds) or args.bin_seconds <= 0:
        print("--bin-seconds must be a positive finite number.", file=sys.stderr)
        return 2

    try:
        count = analyze(args.capture, args.output_dir, args.context, args.bin_seconds)
    except (OSError, ValueError, Scapy_Exception) as error:
        print("Could not analyze capture: {}".format(error), file=sys.stderr)
        return 1

    print("Analyzed {:,} packets.".format(count))
    print("Report: {}".format(args.output_dir / "report.html"))
    print("Data:   {}".format(args.output_dir / "summary.json"))
    print("        {}".format(args.output_dir / "flows.csv"))
    print("        {}".format(args.output_dir / "packet_metadata.csv"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
