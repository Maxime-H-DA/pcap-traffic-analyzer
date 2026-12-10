# PCAP network traffic report

This tool reads PCAP/PCAPNG captures and writes an interactive HTML report with
protocol totals, traffic over time, top flows, packet-size distribution, TCP
flag counts, and structured metadata exports. It processes packets incrementally
and does not retain or export packet payloads.

The default capture context records that the trace was made while playing a
YouTube video, then sending a Discord message, then sending a WhatsApp message.
This is descriptive context only: the analyzer does not identify, separate, or
attribute packets to those activities.

## Requirements

- Python 3.10 or later
- Dependencies in `requirements.txt`

From this directory, install dependencies and run the analyzer:

```powershell
py -m pip install -r requirements.txt
py analyzer.py "C:\path\to\capture.pcapng" --output-dir "C:\path\to\report-output"
```

The output directory contains:

- `report.html` - self-contained interactive report (opens in a browser)
- `summary.json` - capture-level totals and the top ten flows
- `flows.csv` - one row per bidirectional flow
- `packet_metadata.csv` - one row per packet, without payload data

For a different graph time resolution, set `--bin-seconds`, for example
`--bin-seconds 5`. To change the descriptive context, use `--context "..."`.

## Metric notes

- Captured bytes are packet/frame lengths recorded in the capture; they are not
  application goodput or necessarily on-the-wire byte counts.
- Throughput is calculated from captured bytes over the observed capture
  duration. The traffic chart uses fixed UTC-aligned time bins.
- Flow grouping is bidirectional and based on transport, address type, endpoint
  addresses, and ports where present.
- Protocol labels are based on layers Scapy can decode. DNS is identified as a
  protocol, but DNS names and other payload contents are not exported.
- TCP flag counts count packets carrying each flag, not unique connections.
- A capture may be partial, filtered, or missing one traffic direction. The
  report cannot establish end-to-end packet loss or reliably identify the
  application behind encrypted traffic.
- The CSV and JSON files include endpoint addresses. Review or anonymize them
  before sharing the report.
