import argparse
import html
import math
import os
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from plotly import graph_objects as go
from plotly.offline import get_plotlyjs
from scapy.all import ARP, DNS, Ether, ICMP, IP, IPv6, TCP, UDP, PcapReader
from scapy.error import Scapy_Exception


SIZE_BINS = [
    (0, 63, "0-63"),
    (64, 127, "64-127"),
    (128, 255, "128-255"),
    (256, 511, "256-511"),
    (512, 1023, "512-1023"),
    (1024, 1517, "1024-1517"),
    (1518, math.inf, "1518+"),
]
LATENCY_BINS = [
    (0, 0.0001, "0-0.1 ms"),
    (0.0001, 0.001, "0.1-1 ms"),
    (0.001, 0.01, "1-10 ms"),
    (0.01, 0.1, "10-100 ms"),
    (0.1, 1, "0.1-1 s"),
    (1, 10, "1-10 s"),
    (10, math.inf, "10+ s"),
]


class MetricStats:
    def __init__(self):
        self.count = 0
        self.total = 0.0
        self.minimum = None
        self.maximum = None

    def add(self, value):
        self.count += 1
        self.total += value
        self.minimum = value if self.minimum is None else min(self.minimum, value)
        self.maximum = value if self.maximum is None else max(self.maximum, value)

    @property
    def mean(self):
        return self.total / self.count if self.count else None


def metric_cells(stats, unit, scale=1):
    if not stats.count:
        return ["N/A", "N/A", "N/A", "0"]
    return [
        "{:,.3f} {}".format(stats.mean * scale, unit),
        "{:,.3f} {}".format(stats.minimum * scale, unit),
        "{:,.3f} {}".format(stats.maximum * scale, unit),
        "{:,}".format(stats.count),
    ]


def stats_table_row(label, stats, unit, purpose, scale=1):
    cells = "".join(
        "<td>{}</td>".format(html.escape(value))
        for value in metric_cells(stats, unit, scale)
    )
    return "<tr><th>{}</th><td>{}</td>{}</tr>".format(
        html.escape(label),
        html.escape(purpose),
        cells,
    )


def add_latency_bin(counter, value):
    for minimum, maximum, label in LATENCY_BINS:
        if minimum <= value < maximum:
            counter[label] += 1
            return


def flow_table_row(flow, detailed):
    throughput_values = metric_cells(flow["throughput"], "B/s")
    iat_values = metric_cells(flow["iat"], "ms", 1000)
    rtt_values = metric_cells(flow["rtt"], "ms", 1000)
    cells = [
        html.escape(flow["flow"]),
        "{:,}".format(flow["packets"]),
        "{:,}".format(flow["captured_bytes"]),
        "{:.3f} s".format(flow["duration_seconds"]),
        html.escape(throughput_values[0]),
        html.escape(throughput_values[1]),
        html.escape(throughput_values[2]),
    ]
    if detailed:
        cells.extend(
            [
                html.escape(throughput_values[3]),
                html.escape(iat_values[0]),
                html.escape(iat_values[3]),
                html.escape(rtt_values[0]),
                html.escape(rtt_values[1]),
                html.escape(rtt_values[2]),
                html.escape(rtt_values[3]),
            ]
        )
    else:
        cells.extend(
            [
                html.escape(throughput_values[3]),
                html.escape(iat_values[0]),
                html.escape(rtt_values[0]),
            ]
        )
    return "<tr>{}</tr>".format(
        "".join("<td>{}</td>".format(cell) for cell in cells)
    )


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


def is_group_mac(mac):
    return bool(int(mac.split(":")[0], 16) & 1)


def capture_host(mac_packets, mac_sources):
    candidates = [
        mac for mac, _ in mac_packets.most_common(4) if not is_group_mac(mac)
    ][:2]
    if not candidates:
        return None
    return min(
        candidates,
        key=lambda mac: (len(mac_sources[mac]) or math.inf, -mac_packets[mac]),
    )


def iso_timestamp(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="milliseconds")


def create_plot(title, data, layout, include_plotlyjs, div_id=None):
    figure = go.Figure(data=data)
    figure.update_layout(title=title, template="plotly_white", **layout)
    return figure.to_html(
        full_html=False,
        include_plotlyjs=include_plotlyjs,
        config={"displaylogo": False, "responsive": True},
        div_id=div_id,
    )


def render_capture_section(
    capture_path,
    bin_seconds,
    summary,
    flows,
    buckets,
    sizes,
    metrics,
    latency_bins,
    flags,
    directions,
    panel_id,
    tab_id,
    active,
):
    packet_total = summary["packet_count"]
    byte_total = summary["captured_bytes"]
    duration = summary["duration_seconds"]

    bucket_rows = sorted(buckets.items())

    labels = list(summary["protocols"].keys())
    byte_values = [summary["protocols"][label]["captured_bytes"] for label in labels]
    packet_values = [summary["protocols"][label]["packets"] for label in labels]
    protocol_bytes_html = create_plot(
        "Observed protocol composition (captured bytes)",
        [go.Pie(labels=labels, values=byte_values, hole=0.35)],
        {"showlegend": True},
        include_plotlyjs=False,
    )
    protocol_packets_html = create_plot(
        "Observed protocol composition (packets)",
        [go.Pie(labels=labels, values=packet_values, hole=0.35)],
        {"showlegend": True},
        include_plotlyjs=False,
    )

    times = [iso_timestamp(index * bin_seconds) for index, _ in bucket_rows]
    throughput = [values[0] / bin_seconds for _, values in bucket_rows]
    packet_rates = [values[1] / bin_seconds for _, values in bucket_rows]
    traffic_plot_id = "{}-traffic-over-time".format(panel_id)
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
            "xaxis": {
                "title": "UTC time (bin start)",
                "type": "date",
                "rangeslider": {"visible": True},
            },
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
        div_id=traffic_plot_id,
    )

    host = directions["host"]
    if host:
        download = [
            directions["download"].get(index, 0) * 8 / bin_seconds / 1e6
            for index, _ in bucket_rows
        ]
        upload = [
            directions["upload"].get(index, 0) * 8 / bin_seconds / 1e6
            for index, _ in bucket_rows
        ]
        direction_html = create_plot(
            "Traffic by direction (capture host {})".format(host),
            [
                go.Scatter(x=times, y=download, name="Download (received by host)", mode="lines"),
                go.Scatter(x=times, y=upload, name="Upload (sent by host)", mode="lines"),
            ],
            {
                "xaxis": {"title": "UTC time (bin start)", "type": "date"},
                "yaxis": {"title": "Mbit/s"},
                "legend": {"orientation": "h", "x": 0, "y": 1.02, "yanchor": "bottom"},
            },
            include_plotlyjs=False,
        )
    else:
        direction_html = "<p>No Ethernet addresses in this capture, so traffic cannot be split by direction.</p>"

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

    latency_labels = [label for _, _, label in LATENCY_BINS]

    def latency_plot(metric_key, title):
        counts = [latency_bins[metric_key][label] for label in latency_labels]
        sample_total = sum(counts)
        percentages = [
            count / sample_total * 100 if sample_total else 0
            for count in counts
        ]
        layout = {
            "xaxis_title": "Time interval",
            "yaxis_title": "Share of samples",
            "yaxis": {"ticksuffix": "%"},
        }
        if not sample_total:
            layout["annotations"] = [
                {
                    "text": "No samples available",
                    "xref": "paper",
                    "yref": "paper",
                    "x": 0.5,
                    "y": 0.5,
                    "showarrow": False,
                }
            ]
        return create_plot(
            "{} ({} samples)".format(title, sample_total),
            [
                go.Bar(
                    x=latency_labels,
                    y=percentages,
                    hovertemplate="%{x}<br>%{y:.2f}%<extra></extra>",
                )
            ],
            layout,
            include_plotlyjs=False,
        )

    iat_html = latency_plot("iat", "Per-flow inter-arrival time distribution")
    rtt_html = latency_plot("rtt", "TCP SYN-to-SYN/ACK estimate distribution")

    protocol_rows = "".join(
        "<tr><td>{}</td><td>{:,}</td><td>{:.2f}%</td><td>{:,}</td><td>{:.2f}%</td></tr>".format(
            html.escape(protocol),
            values["packets"],
            values["packets"] / packet_total * 100,
            values["captured_bytes"],
            values["captured_bytes"] / byte_total * 100 if byte_total else 0,
        )
        for protocol, values in sorted(
            summary["protocols"].items(),
            key=lambda item: item[1]["captured_bytes"],
            reverse=True,
        )
    )
    metric_rows = "".join(
        [
            stats_table_row(
                "Packet size",
                metrics["packet_size"],
                "bytes",
                "Characterizes packetization and the balance between small and large frames.",
            ),
            stats_table_row(
                "Flow duration",
                metrics["flow_duration"],
                "s",
                "Shows whether conversations are brief exchanges or sustained sessions.",
            ),
            stats_table_row(
                "Per-flow inter-arrival time",
                metrics["iat"],
                "ms",
                "Describes packet pacing within flows and can reveal bursts or pauses.",
                1000,
            ),
            stats_table_row(
                "TCP SYN to SYN/ACK RTT estimate",
                metrics["rtt"],
                "ms",
                "Provides a handshake responsiveness estimate for comparing connections.",
                1000,
            ),
        ]
    )
    top_flow_table_html = "".join(
        flow_table_row(flow, detailed=False) for flow in top_flows
    )
    all_flow_table_html = "".join(
        flow_table_row(flow, detailed=True) for flow in flows
    )
    if flags:
        flag_labels = sorted(flags)
        flags_html = create_plot(
            "TCP flag occurrences",
            [
                go.Pie(
                    labels=flag_labels,
                    values=[flags[label] for label in flag_labels],
                    hole=0.3,
                    textinfo="label+value+percent",
                )
            ],
            {"showlegend": True},
            include_plotlyjs=False,
        )
    else:
        flags_html = "<p>No TCP flags observed in the capture.</p>"
    capture_name = html.escape(capture_path.name)
    start = html.escape(summary.get("start_utc") or "Unavailable")
    end = html.escape(summary.get("end_utc") or "Unavailable")
    average_rate = summary.get("average_captured_bytes_per_second")
    average_rate_text = (
        "{:,.2f} bytes/s".format(average_rate) if average_rate is not None else "Unavailable"
    )
    hidden_attribute = "" if active else " hidden"

    page = """<section id="{panel_id}" class="capture-panel" role="tabpanel"
  aria-labelledby="{tab_id}" tabindex="0"{hidden_attribute}>
  <h2>{capture_name}</h2>
  <p><strong>Capture period (UTC):</strong> {start} to {end}</p>
  <p>This report uses packet metadata only and does not extract payload contents.</p>
  <h2>Overview</h2>
  <div class="cards">
    <div class="card">Packets<strong>{packet_count:,}</strong></div>
    <div class="card">Captured bytes<strong>{captured_bytes:,}</strong></div>
    <div class="card">Duration<strong>{duration:.3f} s</strong></div>
    <div class="card">Average captured rate<strong>{average_rate}</strong></div>
  </div>
  <p class="explanation">These overview values establish the scale and average captured load before comparing the detailed charts.</p>
  <h2>Traffic repartition by protocol</h2>
  <div class="plot">{protocol_bytes_plot}</div>
  <p class="explanation">The byte share highlights protocols contributing most to captured volume, helping identify major bandwidth consumers.</p>
  <div class="plot">{protocol_packets_plot}</div>
  <p class="explanation">The packet share highlights protocols generating many packets; this can differ from the byte share when packet sizes vary.</p>
  <div class="table-wrap">
    <table><thead><tr><th>Observed protocol</th><th>Packets</th><th>Packet share</th><th>Captured bytes</th><th>Byte share</th></tr></thead>
      <tbody>{protocol_rows}</tbody>
    </table>
  </div>
  <p class="explanation">Comparing both shares helps distinguish byte-heavy traffic from traffic that is frequent but lightweight.</p>
  <div class="plot">{traffic_plot}</div>
  <p class="explanation">Use the slider below the chart to select a time range; both throughput axes rescale to the selected interval. The chart helps locate bursts and quieter periods, but does not by itself prove congestion or packet loss.</p>
  <div class="plot">{direction_plot}</div>
  <p class="explanation">Download is the traffic received by the capture host and upload is the traffic it sent, in Mbit/s per bin. The capture host is the Ethernet address seen in the most packets with the fewest source IP addresses, which is normally the machine that ran the capture.</p>
  <div class="plot">{flow_plot}</div>
  <p class="explanation">The largest bidirectional flows identify conversations contributing most to observed traffic volume.</p>
  <div class="plot">{size_plot}</div>
  <p class="explanation">The packet-size distribution describes traffic packetization and helps distinguish small-frame-heavy patterns from larger transfers.</p>
  <h2>Timing and distribution statistics</h2>
  <div class="table-wrap">
    <table><thead><tr><th>Metric</th><th>Network-analysis goal</th><th>Mean</th><th>Minimum</th><th>Maximum</th><th>Samples</th></tr></thead>
      <tbody>{metric_rows}</tbody>
    </table>
  </div>
  <p>Inter-arrival times are measured between consecutive packets within each bidirectional flow. {out_of_order_iat_count:,} negative intervals caused by out-of-order capture timestamps were excluded.</p>
  <p>RTT is estimated only from matching TCP SYN to SYN/ACK timestamps. It is a handshake estimate, not a general RTT measurement, and is unavailable if the capture does not include a matching handshake.</p>
  <div class="plot">{iat_plot}</div>
  <p class="explanation">This distribution helps compare packet pacing across flows. Each chart normalizes its own samples so the shape can be compared without one metric's larger sample count dominating.</p>
  <div class="plot">{rtt_plot}</div>
  <p class="explanation">This distribution helps compare TCP connection-establishment response times; it is a capture-point estimate, not direct user-perceived latency.</p>
  <h2>Per-flow performance</h2>
  <p>Top 10 flows by captured bytes. Throughput uses only time bins containing packets from that flow; bin width: {bin_seconds:g} s.</p>
  <div class="table-wrap">
    <table class="flow-table flow-table-compact">
      <thead><tr><th>Flow</th><th>Packets</th><th>Captured bytes</th><th>Duration</th>
      <th>Mean throughput</th><th>Min throughput</th><th>Max throughput</th><th>Active bins</th>
      <th>Mean IAT</th><th>Mean handshake RTT</th></tr></thead>
      <tbody>{top_flow_table_rows}</tbody>
    </table>
  </div>
  <p class="explanation">This shorter view surfaces major traffic contributors; active-bin throughput shows typical and peak rates, while timing columns provide context.</p>
  <details>
    <summary>Show all flows ({flow_count})</summary>
    <div class="table-wrap">
      <table class="flow-table flow-table-full">
        <thead><tr><th>Flow</th><th>Packets</th><th>Captured bytes</th><th>Duration</th>
        <th>Mean active-bin throughput</th><th>Minimum</th><th>Maximum</th><th>Active bins</th>
        <th>Mean IAT</th><th>IAT samples</th><th>Mean handshake RTT</th>
        <th>RTT minimum</th><th>RTT maximum</th><th>RTT samples</th></tr></thead>
        <tbody>{all_flow_table_rows}</tbody>
      </table>
    </div>
  </details>
  <h2>TCP flags</h2>
  <div class="plot">{flags_plot}</div>
  <p class="explanation">The pie summarizes flag occurrences. A packet can carry multiple flags, so slices are shares of flag occurrences, not mutually exclusive shares of packets.</p>
  <p class="explanation">Flag patterns can provide context on connection setup, acknowledgements, closes, and resets; they are indicators, not proof of a fault.</p>
  <p><small>“Captured bytes” means the decoded packet/frame length recorded in the capture; it is not application goodput or necessarily wire bytes.</small></p>
  </section>""".format(
        panel_id=panel_id,
        tab_id=tab_id,
        hidden_attribute=hidden_attribute,
        capture_name=capture_name,
        start=start,
        end=end,
        packet_count=packet_total,
        captured_bytes=byte_total,
        duration=duration,
        average_rate=average_rate_text,
        protocol_bytes_plot=protocol_bytes_html,
        protocol_packets_plot=protocol_packets_html,
        protocol_rows=protocol_rows,
        traffic_plot=traffic_html,
        direction_plot=direction_html,
        flow_plot=flow_html,
        size_plot=size_html,
        metric_rows=metric_rows,
        iat_plot=iat_html,
        rtt_plot=rtt_html,
        bin_seconds=bin_seconds,
        top_flow_table_rows=top_flow_table_html,
        all_flow_table_rows=all_flow_table_html,
        flow_count=len(flows),
        out_of_order_iat_count=metrics["out_of_order_iat_count"],
        flags_plot=flags_html,
    )
    return page


def share_bars(results, counts_key, labels):
    bars = []
    for result in results:
        counts = result[counts_key] if counts_key == "sizes" else result["latency_bins"][counts_key]
        total = sum(counts[label] for label in labels)
        bars.append(
            go.Bar(
                x=labels,
                y=[counts[label] / total * 100 if total else 0 for label in labels],
                name=result["capture_path"].name,
                hovertemplate="%{x}<br>%{y:.2f}%<extra>%{fullData.name}</extra>",
            )
        )
    return bars


def render_comparison_section(results, panel_id, tab_id):
    names = [result["capture_path"].name for result in results]
    rtt_html = create_plot(
        "TCP handshake RTT per capture (one point per connection)",
        [
            go.Box(
                x=[sample * 1000 for sample in result["rtt_samples"]],
                name="{} ({} connections)".format(name, len(result["rtt_samples"])),
                boxpoints="all",
                jitter=0.5,
                pointpos=0,
                orientation="h",
                hoveron="points",
                fillcolor="rgba(0,0,0,0)",
                line={"width": 0},
                hovertemplate="%{x:.1f} ms<extra></extra>",
            )
            for name, result in zip(names, results)
        ],
        {
            "xaxis": {
                "title": "SYN to SYN/ACK time in ms (log scale)",
                "type": "log",
                "tickvals": [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000],
                "ticktext": ["1", "2", "5", "10", "20", "50", "100", "200", "500", "1000", "2000", "5000"],
            },
            "yaxis": {"autorange": "reversed"},
            "hovermode": "closest",
            "showlegend": False,
            "height": 120 + 90 * len(results),
        },
        include_plotlyjs=False,
    )
    size_labels = [label for _, _, label in SIZE_BINS]
    size_html = create_plot(
        "Packet-size distribution per capture",
        share_bars(results, "sizes", size_labels),
        {
            "barmode": "group",
            "xaxis_title": "Captured frame size in bytes",
            "yaxis": {"title": "Share of packets", "ticksuffix": "%"},
            "legend": {"orientation": "h", "x": 0, "y": 1.02, "yanchor": "bottom"},
        },
        include_plotlyjs=False,
    )
    latency_labels = [label for _, _, label in LATENCY_BINS]
    iat_html = create_plot(
        "Per-flow inter-arrival time distribution per capture",
        share_bars(results, "iat", latency_labels),
        {
            "barmode": "group",
            "xaxis_title": "Time interval",
            "yaxis": {"title": "Share of samples", "ticksuffix": "%"},
            "legend": {"orientation": "h", "x": 0, "y": 1.02, "yanchor": "bottom"},
        },
        include_plotlyjs=False,
    )
    return """<section id="{panel_id}" class="capture-panel" role="tabpanel"
  aria-labelledby="{tab_id}" tabindex="0" hidden>
  <h2>Comparison of all captures</h2>
  <p>These charts put every capture of the folder side by side. Each capture keeps the same colour in every chart.</p>
  <div class="plot">{rtt_plot}</div>
  <p class="explanation">Each point is one TCP connection whose handshake is inside the capture. The box shows the median and the middle half of the values. QUIC and other UDP traffic has no handshake RTT.</p>
  <div class="plot">{size_plot}</div>
  <p class="explanation">Each capture is normalised to its own packet count, so captures of different sizes can be compared.</p>
  <div class="plot">{iat_plot}</div>
  <p class="explanation">Gaps are measured between consecutive packets of the same flow. A larger share of short gaps means packets arrive in tighter bursts.</p>
</section>""".format(
        panel_id=panel_id,
        tab_id=tab_id,
        rtt_plot=rtt_html,
        size_plot=size_html,
        iat_plot=iat_html,
    )


def active_phase_mean(values):
    if not values or max(values) <= 0:
        return 0.0
    threshold = 0.1 * max(values)
    active = [index for index, value in enumerate(values) if value > threshold]
    window = values[active[0]:active[-1] + 1]
    return sum(window) / len(window)


def summary_values(result):
    summary = result["summary"]
    metrics = result["metrics"]
    bin_seconds = summary["time_bin_seconds"]
    keys = sorted(result["buckets"])
    total = [result["buckets"][key][0] * 8 / bin_seconds / 1e6 for key in keys]
    directions = result["directions"]
    download = [directions["download"].get(key, 0) * 8 / bin_seconds / 1e6 for key in keys]
    upload = [directions["upload"].get(key, 0) * 8 / bin_seconds / 1e6 for key in keys]
    byte_total = summary["captured_bytes"]
    protocols = summary["protocols"]
    rtts = sorted(result["rtt_samples"])
    duration = summary["duration_seconds"]

    def byte_share(name):
        return protocols.get(name, {"captured_bytes": 0})["captured_bytes"] / byte_total * 100

    return [
        ("Packets", "{:,}".format(summary["packet_count"])),
        ("Captured bytes (MB)", "{:.1f}".format(byte_total / 1e6)),
        ("Duration (s)", "{:.1f}".format(duration)),
        ("Average rate (Mbit/s)", "{:.1f}".format(byte_total * 8 / duration / 1e6) if duration > 0 else "N/A"),
        ("Peak rate in one bin (Mbit/s)", "{:.1f}".format(max(total))),
        ("Flows", "{:,}".format(len(result["flows"]))),
        ("Mean flow duration (s)", "{:.1f}".format(metrics["flow_duration"].mean)),
        ("Bytes over UDP (%)", "{:.1f}".format(byte_share("UDP"))),
        ("Bytes over TCP (%)", "{:.1f}".format(byte_share("TCP"))),
        ("Mean packet size (bytes)", "{:.0f}".format(metrics["packet_size"].mean)),
        ("TCP handshakes measured", "{:,}".format(len(rtts))),
        ("Median handshake RTT (ms)", "{:.1f}".format(rtts[len(rtts) // 2] * 1000) if rtts else "N/A"),
        ("Capture host", directions["host"] or "N/A"),
        ("Mean download in active phase (Mbit/s)", "{:.1f}".format(active_phase_mean(download))),
        ("Peak download (Mbit/s)", "{:.1f}".format(max(download))),
        ("Mean upload in active phase (Mbit/s)", "{:.1f}".format(active_phase_mean(upload))),
        ("Peak upload (Mbit/s)", "{:.1f}".format(max(upload))),
    ]


def render_summary_section(results, panel_id, tab_id):
    columns = [summary_values(result) for result in results]
    header = "".join(
        "<th>{}</th>".format(html.escape(result["capture_path"].name)) for result in results
    )
    rows = "".join(
        "<tr><th>{}</th>{}</tr>".format(
            html.escape(label),
            "".join("<td>{}</td>".format(html.escape(column[index][1])) for column in columns),
        )
        for index, (label, _) in enumerate(columns[0])
    )
    return """<section id="{panel_id}" class="capture-panel" role="tabpanel"
  aria-labelledby="{tab_id}" tabindex="0" hidden>
  <h2>Summary of all captures</h2>
  <p>One column per capture, with the main figures of every tab in a single table.</p>
  <div class="table-wrap">
    <table><thead><tr><th>Metric</th>{header}</tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <p class="explanation">Rates count whole frames, headers included. The active phase of a direction goes from the first to the last bin above 10% of that direction's peak, so idle periods before and after a transfer are left out. The median RTT uses only TCP handshakes seen in the capture.</p>
</section>""".format(panel_id=panel_id, tab_id=tab_id, header=header, rows=rows)


def analyze(capture_path, bin_seconds):
    protocols = defaultdict(lambda: {"packets": 0, "captured_bytes": 0})
    flows = {}
    buckets = defaultdict(lambda: [0, 0])
    sizes = Counter({label: 0 for _, _, label in SIZE_BINS})
    tcp_flags = Counter()
    packet_size_stats = MetricStats()
    flow_duration_stats = MetricStats()
    iat_stats = MetricStats()
    rtt_stats = MetricStats()
    latency_bins = {
        "iat": Counter(),
        "rtt": Counter(),
    }
    pending_syns = {}
    rtt_samples = []
    sent_bytes = defaultdict(Counter)
    received_bytes = defaultdict(Counter)
    mac_packets = Counter()
    mac_sources = defaultdict(set)
    out_of_order_iat_count = 0
    packet_count = 0
    captured_bytes = 0
    start_time = None
    end_time = None

    with PcapReader(str(capture_path)) as packets:
        for packet in packets:
            timestamp = float(packet.time)
            packet_length = len(packet)
            details = packet_details(packet)
            flow_key = canonical_flow(details)

            if start_time is None or timestamp < start_time:
                start_time = timestamp
            if end_time is None or timestamp > end_time:
                end_time = timestamp

            flow = flows.get(flow_key)
            if flow is None:
                flow = {
                    "packets": 0,
                    "captured_bytes": 0,
                    "start": timestamp,
                    "end": timestamp,
                    "bin_bytes": Counter(),
                    "iat": MetricStats(),
                    "rtt": MetricStats(),
                    "last_timestamp": None,
                }
                flows[flow_key] = flow

            previous_timestamp = flow["last_timestamp"]
            if previous_timestamp is not None:
                interarrival = timestamp - previous_timestamp
                if interarrival >= 0:
                    flow["iat"].add(interarrival)
                    iat_stats.add(interarrival)
                    add_latency_bin(latency_bins["iat"], interarrival)
                else:
                    out_of_order_iat_count += 1
            flow["last_timestamp"] = timestamp
            flow["packets"] += 1
            flow["captured_bytes"] += packet_length
            flow["start"] = min(flow["start"], timestamp)
            flow["end"] = max(flow["end"], timestamp)
            flow["bin_bytes"][math.floor(timestamp / bin_seconds)] += packet_length

            protocol = protocols[details["protocol"]]
            protocol["packets"] += 1
            protocol["captured_bytes"] += packet_length
            packet_count += 1
            captured_bytes += packet_length
            packet_size_stats.add(packet_length)

            bucket = math.floor(timestamp / bin_seconds)
            buckets[bucket][0] += packet_length
            buckets[bucket][1] += 1

            if Ether in packet:
                source_mac = packet[Ether].src
                destination_mac = packet[Ether].dst
                sent_bytes[source_mac][bucket] += packet_length
                received_bytes[destination_mac][bucket] += packet_length
                mac_packets[source_mac] += 1
                mac_packets[destination_mac] += 1
                if details["address_type"] in ("IPv4", "IPv6"):
                    mac_sources[source_mac].add(details["source"])

            for minimum, maximum, label in SIZE_BINS:
                if minimum <= packet_length <= maximum:
                    sizes[label] += 1
                    break

            if TCP in packet:
                tcp = packet[TCP]
                tcp_flag_value = int(tcp.flags)
                source_endpoint = (details["source"], details["source_port"])
                destination_endpoint = (
                    details["destination"],
                    details["destination_port"],
                )
                direction = (flow_key, source_endpoint, destination_endpoint)

                if tcp_flag_value & 0x02 and not tcp_flag_value & 0x10:
                    pending_syns.setdefault(direction, timestamp)
                elif tcp_flag_value & 0x02 and tcp_flag_value & 0x10:
                    reverse_direction = (
                        flow_key,
                        destination_endpoint,
                        source_endpoint,
                    )
                    syn_timestamp = pending_syns.pop(reverse_direction, None)
                    if syn_timestamp is not None:
                        rtt = timestamp - syn_timestamp
                        if rtt >= 0:
                            flow["rtt"].add(rtt)
                            rtt_stats.add(rtt)
                            rtt_samples.append(rtt)
                            add_latency_bin(latency_bins["rtt"], rtt)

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

    if packet_count == 0:
        raise ValueError("The capture contains no packets.")

    duration = end_time - start_time
    summary = {
        "capture_file": capture_path.name,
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
                "throughput": MetricStats(),
                "iat": stats["iat"],
                "rtt": stats["rtt"],
            }
        )
        flow_duration_stats.add(stats["end"] - stats["start"])
        for bin_bytes in stats["bin_bytes"].values():
            flow_rows[-1]["throughput"].add(bin_bytes / bin_seconds)
    flow_rows.sort(key=lambda row: row["captured_bytes"], reverse=True)

    plot_buckets = {
        index: (values[0], values[1])
        for index, values in buckets.items()
    }
    metrics = {
        "packet_size": packet_size_stats,
        "flow_duration": flow_duration_stats,
        "iat": iat_stats,
        "rtt": rtt_stats,
        "out_of_order_iat_count": out_of_order_iat_count,
    }
    host = capture_host(mac_packets, mac_sources)
    directions = {
        "host": host,
        "download": dict(received_bytes[host]) if host else {},
        "upload": dict(sent_bytes[host]) if host else {},
    }
    return {
        "capture_path": capture_path,
        "summary": summary,
        "flows": flow_rows,
        "buckets": plot_buckets,
        "sizes": sizes,
        "metrics": metrics,
        "latency_bins": latency_bins,
        "flags": tcp_flags,
        "directions": directions,
        "rtt_samples": rtt_samples,
    }


def write_report(output_dir, input_dir, entries):
    output_dir.mkdir(parents=True, exist_ok=True)
    tab_buttons = []
    capture_panels = []

    for index, entry in enumerate(entries):
        capture_path = entry["path"]
        tab_id = "capture-tab-{}".format(index)
        panel_id = "capture-panel-{}".format(index)
        selected = index == 0
        selected_text = "true" if selected else "false"
        tabindex = "0" if selected else "-1"
        active = selected
        tab_buttons.append(
            '<button class="capture-tab" id="{}" type="button" role="tab" '
            'aria-controls="{}" aria-selected="{}" tabindex="{}">{}</button>'.format(
                tab_id,
                panel_id,
                selected_text,
                tabindex,
                html.escape(capture_path.name),
            )
        )

        result = entry["analysis"]
        if result is None:
            hidden_attribute = "" if selected else " hidden"
            capture_panels.append(
                '<section id="{}" class="capture-panel" role="tabpanel" '
                'aria-labelledby="{}" tabindex="0"{}>'
                "<h2>{}</h2><p class=\"analysis-error\">Could not analyze this capture: {}</p>"
                "</section>".format(
                    panel_id,
                    tab_id,
                    hidden_attribute,
                    html.escape(capture_path.name),
                    html.escape(entry["error"]),
                )
            )
            continue

        capture_panels.append(
            render_capture_section(
                result["capture_path"],
                result["summary"]["time_bin_seconds"],
                result["summary"],
                result["flows"],
                result["buckets"],
                result["sizes"],
                result["metrics"],
                result["latency_bins"],
                result["flags"],
                result["directions"],
                panel_id,
                tab_id,
                active,
            )
        )

    results = [entry["analysis"] for entry in entries if entry["analysis"] is not None]
    if len(results) > 1:
        index = len(entries)
        tab_id = "capture-tab-{}".format(index)
        panel_id = "capture-panel-{}".format(index)
        tab_buttons.append(
            '<button class="capture-tab" id="{}" type="button" role="tab" '
            'aria-controls="{}" aria-selected="false" tabindex="-1">Comparison</button>'.format(
                tab_id,
                panel_id,
            )
        )
        capture_panels.append(render_comparison_section(results, panel_id, tab_id))

    if results:
        index = len(tab_buttons)
        tab_id = "capture-tab-{}".format(index)
        panel_id = "capture-panel-{}".format(index)
        tab_buttons.append(
            '<button class="capture-tab" id="{}" type="button" role="tab" '
            'aria-controls="{}" aria-selected="false" tabindex="-1">Summary</button>'.format(
                tab_id,
                panel_id,
            )
        )
        capture_panels.append(render_summary_section(results, panel_id, tab_id))

    failed_count = sum(1 for entry in entries if entry["analysis"] is None)
    failure_note = ""
    if failed_count:
        failure_note = (
            '<p class="failure-note">{} capture(s) could not be analyzed. '
            "Select the corresponding tab for details.</p>".format(failed_count)
        )

    report_generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    page = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Network Traffic Report</title>
  <style>
    body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 1200px; margin: 2rem auto; padding: 0 1rem; color: #202124; }}
    h1, h2 {{ line-height: 1.2; }}
    .cards {{ display: flex; flex-wrap: wrap; gap: 1rem; }}
    .card {{ background: #f3f6fa; border-radius: 8px; padding: 1rem; min-width: 180px; }}
    .card strong {{ display: block; font-size: 1.35rem; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border-bottom: 1px solid #ddd; padding: .5rem; text-align: left; }}
    .plot {{ margin: 1.5rem 0 2.5rem; }}
    .explanation {{ color: #4b5563; margin-top: -.5rem; }}
    .table-wrap {{ overflow-x: auto; margin: 1rem 0 2rem; }}
    .flow-table {{ border-collapse: separate; border-spacing: 0; }}
    .flow-table th {{ background: #edf2f7; position: sticky; top: 0; }}
    .flow-table tbody tr:nth-child(even) {{ background: #f7f9fc; }}
    .flow-table td:first-child {{ min-width: 260px; overflow-wrap: anywhere; font-family: ui-monospace, monospace; }}
    .flow-table-compact {{ min-width: 980px; font-size: .92rem; }}
    .flow-table-full {{ min-width: 1450px; font-size: .88rem; }}
    details {{ margin: 1rem 0 2rem; }}
    summary {{ cursor: pointer; font-weight: 600; padding: .75rem; background: #f3f6fa; border-radius: 6px; }}
    .tabs {{ position: sticky; top: 0; z-index: 1000; display: flex; gap: .5rem; overflow-x: auto; border-bottom: 1px solid #ccd3dc; margin: 1.5rem 0; padding: .5rem 0 0; background: #fff; box-shadow: 0 4px 10px rgba(0, 0, 0, .08); }}
    .capture-tab {{ border: 0; border-bottom: 3px solid transparent; background: #f3f6fa; padding: .75rem 1rem; cursor: pointer; white-space: nowrap; font: inherit; }}
    .capture-tab[aria-selected="true"] {{ border-bottom-color: #2563eb; background: #e8f0fe; font-weight: 600; }}
    .capture-panel[hidden] {{ display: none; }}
    .analysis-error, .failure-note {{ color: #9b1c1c; background: #fff1f0; border-left: 4px solid #c53030; padding: .75rem 1rem; }}
    footer {{ border-top: 1px solid #ddd; margin-top: 3rem; padding: 1rem 0; color: #555; }}
  </style>
  <script>{plotly_library}</script>
</head>
<body>
  <h1>Network Traffic Report</h1>
  <p>Capture folder: <strong>{folder_name}</strong>. Select a tab to view its summary.</p>
  {failure_note}
  <div class="tabs" role="tablist" aria-label="Capture reports">{tab_buttons}</div>
  {capture_panels}
  <footer>
    <p>This report was autogenerated by a network analyzer made by Vivien MOTTA, Theo METOIS, Maxime HOWILLER, and Clovis NOE.</p>
    <p>Generated at {report_generated} UTC.</p>
  </footer>
  <script>
    const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
    function activateTab(tab, preserveScroll=true) {{
      const scrollX = window.scrollX;
      const scrollY = window.scrollY;
      tabs.forEach((item) => {{
        const selected = item === tab;
        item.setAttribute("aria-selected", selected ? "true" : "false");
        item.setAttribute("tabindex", selected ? "0" : "-1");
        document.getElementById(item.getAttribute("aria-controls")).hidden = !selected;
      }});
      const panel = document.getElementById(tab.getAttribute("aria-controls"));
      panel.querySelectorAll(".js-plotly-plot").forEach((plot) => Plotly.Plots.resize(plot));
      if (preserveScroll) {{
        requestAnimationFrame(() => window.scrollTo(scrollX, scrollY));
      }}
    }}
    function timestampInUtc(value) {{
      if (typeof value === "number") return value;
      const text = String(value);
      const hasTimezone = /(?:Z|[+-]\\d{{2}}:\\d{{2}})$/i.test(text);
      return Date.parse(hasTimezone ? text : text.replace(" ", "T") + "Z");
    }}
    function rescaleTrafficYAxis(plot) {{
      const range = plot._fullLayout && plot._fullLayout.xaxis.range;
      if (!range || !Number.isFinite(timestampInUtc(range[0])) ||
          !Number.isFinite(timestampInUtc(range[1]))) return;
      const start = timestampInUtc(range[0]);
      const end = timestampInUtc(range[1]);
      const update = {{}};
      plot.data.forEach((trace) => {{
        const axis = trace.yaxis === "y2" ? "yaxis2" : "yaxis";
        let maximum = 0;
        trace.x.forEach((timestamp, index) => {{
          const time = timestampInUtc(timestamp);
          const value = Number(trace.y[index]);
          if (time >= start && time <= end && Number.isFinite(value)) {{
            maximum = Math.max(maximum, value);
          }}
        }});
        update[axis + ".autorange"] = false;
        update[axis + ".range"] = [0, maximum > 0 ? maximum * 1.05 : 1];
      }});
      Plotly.relayout(plot, update);
    }}
    function enableTrafficYAxisScaling(plot) {{
      plot.on("plotly_relayout", (event) => {{
        if (event["xaxis.autorange"] === true) {{
          Plotly.relayout(plot, {{"yaxis.autorange": true, "yaxis2.autorange": true}});
          return;
        }}
        if (Object.prototype.hasOwnProperty.call(event, "xaxis.range") ||
            Object.prototype.hasOwnProperty.call(event, "xaxis.range[0]") ||
            Object.prototype.hasOwnProperty.call(event, "xaxis.range[1]")) {{
          rescaleTrafficYAxis(plot);
        }}
      }});
    }}
    document.querySelectorAll('[id$="-traffic-over-time"]').forEach(enableTrafficYAxisScaling);
    tabs.forEach((tab, index) => {{
      tab.addEventListener("click", () => activateTab(tab));
      tab.addEventListener("keydown", (event) => {{
        let nextIndex = index;
        if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
        else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
        else if (event.key === "Home") nextIndex = 0;
        else if (event.key === "End") nextIndex = tabs.length - 1;
        else return;
        event.preventDefault();
        tabs[nextIndex].focus();
        activateTab(tabs[nextIndex]);
      }});
    }});
    if (tabs.length) activateTab(tabs[0], false);
  </script>
</body>
</html>""".format(
        plotly_library=get_plotlyjs(),
        folder_name=html.escape(input_dir.name or str(input_dir)),
        failure_note=failure_note,
        tab_buttons="".join(tab_buttons),
        capture_panels="".join(capture_panels),
        report_generated=report_generated,
    )
    (output_dir / "report.html").write_text(page, encoding="utf-8")


def analyze_entry(capture_path, bin_seconds):
    try:
        result = analyze(capture_path, bin_seconds)
    except (OSError, ValueError, Scapy_Exception) as error:
        return {"path": capture_path, "analysis": None, "error": str(error)}
    return {"path": capture_path, "analysis": result, "error": None}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Create one tabbed HTML report from PCAP/PCAPNG files in a folder."
    )
    parser.add_argument(
        "input_folder",
        type=Path,
        help="Folder containing .pcap and/or .pcapng files (not searched recursively)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("report-output"),
        help="Directory for the generated HTML report (default: report-output)",
    )
    parser.add_argument(
        "--bin-seconds",
        type=float,
        default=1.0,
        help="Time-series bin width in seconds (default: 1)",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if not args.input_folder.is_dir():
        print("Input folder does not exist: {}".format(args.input_folder), file=sys.stderr)
        return 2
    if not math.isfinite(args.bin_seconds) or args.bin_seconds <= 0:
        print("--bin-seconds must be a positive finite number.", file=sys.stderr)
        return 2

    try:
        capture_paths = sorted(
            (
                path
                for path in args.input_folder.iterdir()
                if path.is_file() and path.suffix.lower() in {".pcap", ".pcapng"}
            ),
            key=lambda path: path.name.casefold(),
        )
    except OSError as error:
        print("Could not read input folder: {}".format(error), file=sys.stderr)
        return 1

    if not capture_paths:
        print("No .pcap or .pcapng files found in {}".format(args.input_folder), file=sys.stderr)
        return 2

    workers = min(len(capture_paths), os.cpu_count() or 1)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        entries = list(
            pool.map(
                analyze_entry,
                capture_paths,
                [args.bin_seconds] * len(capture_paths),
            )
        )
    for entry in entries:
        if entry["analysis"] is None:
            print(
                "Could not analyze {}: {}".format(entry["path"].name, entry["error"]),
                file=sys.stderr,
            )

    try:
        write_report(args.output_dir, args.input_folder, entries)
    except OSError as error:
        print("Could not write HTML report: {}".format(error), file=sys.stderr)
        return 1

    successful_count = sum(1 for entry in entries if entry["analysis"] is not None)
    print(
        "Analyzed {:,} of {:,} capture(s).".format(
            successful_count,
            len(entries),
        )
    )
    print("Report: {}".format(args.output_dir / "report.html"))
    return 1 if successful_count < len(entries) else 0


if __name__ == "__main__":
    raise SystemExit(main())
