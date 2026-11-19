# Parser

Turns a pcap or pcapng capture into the packet CSV shared by the whole project, plus a list of flows. Every metric of the analysis is computed from this output, so it is checked field by field against tshark, including on truncated captures.

## Key points

- **Shared format**: one row per packet with the 11 columns of the project contract, sorted by timestamp, with an empty cell when a field does not apply.
- **Truncated captures**: `length` is always the original size on the wire and `payload_len` comes from the IP and TCP/UDP headers, so a 64-byte snap length does not change them. Each field is filled as soon as its bytes are in the capture, the same rule as tshark.
- **Validation**: the output is identical to a tshark export on 21 kinds of packets (TCP, UDP, ICMP, IPv6 with extension headers, fragments, tunnels, ARP, VLAN), on full captures and on 10 snap lengths from 20 to 96 bytes, over Ethernet, Linux cooked (SLL, SLL2) and raw IP links.
- **Flows**: packets grouped by 5-tuple, one flow per direction, with first and last timestamps, duration, packets, bytes and payload bytes.
- **Tests**: 166 pytest tests, 100 % coverage. Test captures are built inside the tests, so the repo holds no binary file. The tshark comparisons are skipped when Wireshark is not installed.
- **Memory**: packets are kept as compact CSV lines while sorting, about 210 MB per million packets. Flows are built during the same single pass over the capture.

## How it works

```
capture.pcap / capture.pcapng
 |
 |-- reader.py: file records (pcap, pcapng, original length kept)
 |    |-- link layer: Ethernet, VLAN, Linux SLL / SLL2, loopback, raw IP
 |    `-- IPv4 / IPv6 -> TCP / UDP / ICMP / OTHER -> one row per packet
 |
 |-- csv_io.py: sort by timestamp -> packets.csv
 |
 `-- flows.py: group by 5-tuple while reading -> flows.csv
```

## Installation

Python 3 and a virtual environment at the root of the repo. Commands are for PowerShell (Windows).

<details>
<summary>Commands</summary>

```
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cd parser
```

</details>

## Usage

<details>
<summary>Commands</summary>

```
python cli.py capture.pcap -o packets.csv --flows flows.csv
```

</details>

The packets are written to **packets.csv** and the flows to **flows.csv**, and the command prints the number of packets and flows. `--flows` is optional.

## Output format

<details>
<summary>Packet CSV</summary>

| column | meaning |
|---|---|
| timestamp | capture time, seconds since epoch, 6 decimals |
| src_ip, dst_ip | IPv4 or IPv6 addresses, empty for non-IP frames |
| src_port, dst_port | TCP or UDP ports, empty otherwise |
| protocol | TCP, UDP, ICMP or OTHER |
| length | original frame length on the wire |
| payload_len | bytes above TCP or UDP, 0 for ICMP and OTHER, empty when the header is not captured |
| tcp_flags | flag letters in the order F S R P A U E C, e.g. S, SA, PA, FA |
| seq, ack | raw TCP sequence and acknowledgement numbers |

</details>

<details>
<summary>Flow CSV</summary>

| column | meaning |
|---|---|
| src_ip, dst_ip, src_port, dst_port, protocol | the 5-tuple of the flow |
| first_seen, last_seen, duration | timestamps of the first and last packet, and their difference |
| packets, bytes | number of packets and sum of their original lengths |
| payload_bytes | sum of the known payload lengths |
| unknown_payload_packets | packets whose payload length is unknown because the header was cut |

</details>

## Validation against tshark

Requires Wireshark with TShark, found on the PATH or in `C:\Program Files\Wireshark`. The export turns off IP reassembly so that the reference does not depend on the snap length.

<details>
<summary>Commands</summary>

```
python cli.py capture.pcap -o packets.csv
python -m validation.tshark_export capture.pcap -o tshark.csv
python -m validation.compare packets.csv tshark.csv
```

For a truncated capture, cut it first with `editcap -s 64 capture.pcap capture64.pcap`.

</details>

`compare` prints **identical**, or the number of differing rows per column with the first examples. It exits with 0 only when both files match, with a 1 µs tolerance on timestamps.

## Tests

<details>
<summary>Commands</summary>

```
python -m pytest
```

</details>

The coverage report is printed after the tests and the run fails below 95 %. The tests can also be run from the VS Code Testing panel, with pytest and the `parser` folder.

## Known limits

- **Flows**: one flow per direction and no timeout, so a 5-tuple reused later counts as the same flow.
- **Fragments**: the first fragment has its ports but an unknown payload length, later fragments have no transport fields, as in tshark without reassembly.
- **pcapng**: Simple Packet Blocks, which carry no timestamp, are skipped.

## Tools used

- **Parser**: Python standard library (struct, socket, csv, argparse)
- **Tests**: pytest, pytest-cov, dpkt to build the test packets
- **Validation**: TShark, editcap
