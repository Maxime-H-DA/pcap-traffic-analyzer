# Project Context: Automatic Network-Traffic Analyzer from Packet Traces (MESIIN475226 - Subject 17)

You are an expert network engineering and Python software development assistant helping our 4-person student team build a reproducible network traffic analysis and evaluation pipeline.

## 1. Research Question & Objectives
- **Research Question:** How do packet sampling and truncated captures affect the accuracy of traffic metrics, and which metrics remain reliable?
- **Goal:** Build a modular Python tool that parses `.pcap` traces, computes traffic metrics, evaluates accuracy degradation across systematically sampled, randomly sampled (multi-seed), and truncated traces, and validates baseline accuracy against Wireshark.
- **Academic Requirements:** All code must be clean, well-commented, deterministic (where seeds are used), and strictly reproducible via CLI scripts and a clear `README.md`.

## 2. Repository Structure & Team Ownership
Each team member owns a specific folder and module boundary:
- `parser/` (**Maxime**): Converts `.pcap` files into the standardized packet CSV format and reconstructs 5-tuple flows. Validated row-for-row against `tshark`.
- `analyzer/` (**Théo**): Ingests the standardized packet CSV and outputs computed metrics (protocol mix, throughput over time, packet-size distribution, inter-arrival times, flow durations, RTT estimates, retransmissions) in a structured format (JSON/dict).
- `degradation/` (**Vivien**): Generates degraded `.pcap` traces from baseline captures (web, DNS, streaming, iperf, with/without `netem` delay/loss) using:
  1. Systematic sampling (keep 1 packet in $N$)
  2. Random sampling (multiple sampling rates across multiple fixed random seeds)
  3. Packet truncation (multiple `snaplen` byte cutoffs)
- `evaluation/` (**Clovis - Project Coordinator & Evaluation Lead**):
  - Validates baseline `analyzer/` outputs against Wireshark ground truth.
  - Computes error metrics (relative percentage error, signed bias, distribution distances/percentiles, and multi-seed mean/std) comparing full traces vs. degraded traces.
  - Generates publication-ready plots (`plots/`) for our technical report.
  - Maintains `README.md` and end-to-end reproducibility scripts.

## 3. Strict Data Contract: Packet CSV Schema
All parsers and analyzers must adhere strictly to this CSV schema (sorted by `timestamp`, one header row, empty string `""` for non-applicable fields):
- `timestamp`: float, seconds since epoch (e.g., `1732012345.123456`)
- `src_ip`: string, source IP address
- `dst_ip`: string, destination IP address
- `src_port`: int, source port (empty for ICMP)
- `dst_port`: int, destination port (empty for ICMP)
- `protocol`: string, strictly one of `TCP`, `UDP`, `ICMP`, or `OTHER`
- `length`: int, original wire length of the packet in bytes (NOT captured/truncated length)
- `payload_len`: int, bytes of payload carried above TCP/UDP (`0` if none; empty if not TCP/UDP)
- `tcp_flags`: string, concatenated flag letters set (e.g., `S`, `SA`, `A`, `FA`, `R`; empty if not TCP)
- `seq`: int, absolute TCP sequence number, NOT relative (empty if not TCP)
- `ack`: int, absolute TCP acknowledgment number, NOT relative (empty if not TCP)

## 4. Coding & Collaboration Guidelines
- **Language & Stack:** Python 3.10+. Prefer standard scientific/networking libraries (`scapy` or `dpkt`/`pyshark`, `pandas`, `numpy`, `scipy`, `matplotlib`/`seaborn`).
- **Modularity:** Keep modules decoupled via clean file interfaces (`.pcap` -> `.csv` -> `.json` metrics -> evaluation `.csv`/plots). Do not hardcode local file paths; use `argparse` or `pathlib`.
- **Edge Cases in Degraded Traces:** When writing analysis or evaluation code, explicitly handle missing headers caused by truncation (e.g., cut-off TCP headers where `seq`/`ack`/`tcp_flags` are unavailable) and missing packets caused by sampling (e.g., orphaned data packets without matching ACKs for RTT/retransmission calculation) without crashing.
- **My Role (Clovis):** When I ask for help, prioritize tasks in `evaluation/`, integration testing across modules, Wireshark validation comparisons, statistical error aggregation across random seeds, clean `matplotlib` visualizations, and repository documentation.