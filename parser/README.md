# Parser

The parser reads a pcap or pcapng capture. It writes the packet CSV used by the whole project and a list of flows. All the metrics come from this output, so we check it against tshark field by field. We also check it on truncated captures.

## Key points

- It writes one row per packet with the 11 columns agreed in the team. Rows are sorted by timestamp. A field that does not apply stays empty.
- `length` is always the size of the packet on the wire. `payload_len` is read from the IP and TCP or UDP headers. A capture cut at 64 bytes gives the same values.
- A field is filled only when its bytes are in the capture. Tshark follows the same rule.
- The output matches tshark on 21 kinds of packets. This covers TCP, UDP, ICMP, IPv6 with extension headers, fragments, tunnels, ARP and VLAN.
- It also matches on 10 snap lengths from 20 to 96 bytes and on 4 link types (Ethernet, Linux SLL, SLL2 and raw IP).
- On the two team test traces the result is identical to tshark for every packet (1 033 and 11 307 packets).
- Flows are grouped by 5-tuple, one flow per direction. They are built in the same pass as the packets.
- Flows match the tshark conversations on the full team trace (232 conversations). They also match on cuts of 96 to 512 bytes. At 64 bytes tshark drops 95 conversations because their TCP header is cut. The parser keeps all 232.
- 194 pytest tests cover 100 % of the code. The test captures are built inside the tests, so the folder holds no binary file.
- One million packets take about 210 MB of memory during the sort.

## How it works

```
capture.pcap / capture.pcapng
 |
 |-- reader.py  reads each record and keeps the original length
 |    |-- link layer  Ethernet, VLAN, Linux SLL / SLL2, loopback, raw IP
 |    `-- IPv4 / IPv6 -> TCP / UDP / ICMP / OTHER -> one row per packet
 |
 |-- csv_io.py  sorts by timestamp -> packets.csv
 |
 `-- flows.py  groups by 5-tuple while reading -> flows.csv
```

## Installation

You need Python 3 and a virtual environment at the root of the repo. The commands are for PowerShell on Windows.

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

Packets are written to **packets.csv** and flows to **flows.csv**. The command prints the number of packets and flows. `--flows` is optional.

## Output format

<details>
<summary>Packet CSV</summary>

| column | meaning |
|---|---|
| timestamp | capture time in seconds since epoch, 6 decimals |
| src_ip, dst_ip | IPv4 or IPv6 address, empty for non-IP frames |
| src_port, dst_port | TCP or UDP port, empty otherwise |
| protocol | TCP, UDP, ICMP or OTHER |
| length | original frame length on the wire |
| payload_len | bytes above TCP or UDP, 0 for ICMP and OTHER, empty when the header is cut |
| tcp_flags | flag letters in the order F S R P A U E C, like S, SA, PA or FA |
| seq, ack | raw TCP sequence and acknowledgement numbers |

</details>

<details>
<summary>Flow CSV</summary>

| column | meaning |
|---|---|
| src_ip, dst_ip, src_port, dst_port, protocol | the 5-tuple of the flow |
| first_seen, last_seen, duration | time of the first and last packet, and the gap between them |
| packets, bytes | number of packets and sum of their original lengths |
| payload_bytes | sum of the known payload lengths |
| unknown_payload_packets | packets with a cut header, so their payload length is unknown |

</details>

## Validation against tshark

This needs Wireshark with TShark. The script looks for it on the PATH and in `C:\Program Files\Wireshark`. IP reassembly is turned off, so the reference does not change with the snap length.

<details>
<summary>Commands</summary>

```
python cli.py capture.pcap -o packets.csv
python -m validation.tshark_export capture.pcap -o tshark.csv
python -m validation.compare packets.csv tshark.csv
```

To test a truncated capture, cut it first with `editcap -s 64 capture.pcap capture64.pcap`.

</details>

`compare` prints **identical** when both files match. Otherwise it prints how many rows differ in each column, with a few examples. It returns 0 only when the files match. Timestamps may differ by 1 µs at most.

## Flow validation

Flows are checked against the tshark conversation tables. Packets and bytes are compared in each direction, with the start and end of each conversation.

<details>
<summary>Commands</summary>

```
python -m validation.compare_flows capture.pcap
```

</details>

It prints **identical**, or the conversations and fields that differ.

## Tests

<details>
<summary>Commands</summary>

```
python -m pytest
```

</details>

The coverage report is printed after the tests. The run fails below 95 %. The tests also run from the VS Code Testing panel with pytest on the `parser` folder.

## Known limits

- There is one flow per direction and no timeout. A 5-tuple used again later counts as the same flow.
- The first fragment of a packet has its ports but no payload length. Later fragments have no transport fields. Tshark does the same without reassembly.
- pcapng Simple Packet Blocks have no timestamp, so they are skipped.
- Tshark counts the inner packet of an IP tunnel in its conversations. The parser counts the outer packet as OTHER.
- When the TCP or UDP header is cut but the ports are captured, the packet stays in its flow. Tshark leaves it out of its conversations.

## Tools used

- **Parser** Python standard library (struct, socket, csv, argparse)
- **Tests** pytest, pytest-cov, and dpkt to build test packets
- **Validation** TShark and editcap
