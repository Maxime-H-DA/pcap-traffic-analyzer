# Automatic Network-Traffic Analyzer from Packet Traces

**Course:** Network (MESIIN475226) — Final Project (Topic 17)  
**Instructor:** Dr. Hrishikesh Dutta, ESILV  
**Team Members:** Clovis (Evaluation & Coordination), Maxime (Parser), Théo (Analyzer), Vivien (Traces & Degradation)

---

## 1. Research Question & Overview

> **Research Question:** *How do packet sampling and truncated captures affect the accuracy of traffic metrics, and which metrics remain reliable?*

High-speed network monitoring rarely captures every packet in full due to storage, CPU, and bandwidth constraints. Operators typically rely on **packet sampling** (capturing 1-in-$N$ packets or random subsets) or **packet truncation** (slicing packets at a fixed `snaplen` byte boundary). 

This project implements a modular, reproducible Python pipeline that parses raw `.pcap` packet traces, extracts key network performance metrics, systematically degrades the traces, and quantifies the resulting estimation errors against full-trace baselines and Wireshark ground truth.

---

## 2. Repository Structure

```text
network-traffic-analyzer/
├── parser/                       # [Maxime] PCAP-to-CSV parser & 5-tuple flow reconstructor
├── analyzer/                     # [Théo] Core traffic metric computation engine
├── degradation/                  # [Vivien] Trace capture & sampling/truncation scripts
├── evaluation/                   # [Clovis] Wireshark validation, error calculation & plotting
├── data/                         # Sample traces (large .pcap/.csv files ignored via .gitignore)
│   └── sample.pcap               # Golden reference trace for integration testing
├── plots/                        # Generated figures for the technical report
├── requirements.txt              # Python dependencies
└── README.md                     # Project documentation & reproduction guide
```

---

## 3. Setup & Installation

### Prerequisites
* **Python:** 3.10 or higher
* **System Tools (for trace generation & validation):** `tshark`, `wireshark`, `tcpdump`, `iperf3`, and Linux `tc` (`netem`)

### Environment Setup
1. Clone the repository:
   ```bash
   git clone <YOUR_GITHUB_REPO_URL>
   cd network-traffic-analyzer
   ```
2. Create and activate a virtual environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```
3. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

---

## 4. Pipeline & Data Contracts

The pipeline decouples each team member's module using strict intermediate file formats:

```text
[Raw .pcap] ──(parser)──> [Packet .csv + Flows] ──(analyzer)──> [Metrics .json] ──(evaluation)──> [Error Tables & Plots]
```

### Standardized Packet CSV Format (`parser/` output)
Every parsed trace produces a CSV sorted by `timestamp` with one header line and empty cells (`""`) where a field does not apply:

| Column | Type | Description |
| :--- | :--- | :--- |
| `timestamp` | `float` | Capture time in seconds since epoch (e.g., `1732012345.123456`) |
| `src_ip` | `str` | Source IP address |
| `dst_ip` | `str` | Destination IP address |
| `src_port` | `int` | Source port (empty for ICMP) |
| `dst_port` | `int` | Destination port (empty for ICMP) |
| `protocol` | `str` | `TCP`, `UDP`, `ICMP`, or `OTHER` |
| `length` | `int` | Original packet wire length in bytes (not truncated capture length) |
| `payload_len` | `int` | Payload bytes above TCP/UDP (`0` if none; empty if not TCP/UDP) |
| `tcp_flags` | `str` | Set TCP flags concatenated, e.g., `S`, `SA`, `A`, `FA`, `R` (empty if not TCP) |
| `seq` | `int` | Absolute TCP sequence number, not relative (empty if not TCP) |
| `ack` | `int` | Absolute TCP acknowledgment number, not relative (empty if not TCP) |

---

## 5. Reproducing the Experiments

*(Note: Update script filenames and CLI flags below as modules are finalized.)*

### Step 1: Parse Baseline & Degraded PCAPs
Convert raw `.pcap` files into standardized packet tables and 5-tuple flow lists:
```bash
python parser/parse_pcap.py --input data/sample.pcap --output data/sample_packets.csv --flows data/sample_flows.csv
```

### Step 2: Generate Degraded Traces
Produce systematically sampled ($1\text{-in-}N$), multi-seed randomly sampled, and truncated (`snaplen`) versions of a baseline capture:
```bash
python degradation/degrade_trace.py --input data/baseline.pcap --output-dir data/degraded/ --seeds 42 101 202 303 404
```

### Step 3: Compute Traffic Metrics
Extract protocol mix, throughput over time, packet-size distribution, inter-arrival times, flow durations, RTT estimates, and retransmissions:
```bash
python analyzer/analyze_traffic.py --packets data/sample_packets.csv --flows data/sample_flows.csv --output data/sample_metrics.json
```

### Step 4: Validate Against Wireshark & Evaluate Degradation Error
Compare baseline metrics against Wireshark ground truth and compute error distributions across all degraded traces:
```bash
python evaluation/validate_wireshark.py --metrics data/sample_metrics.json
python evaluation/evaluate_degradation.py --baseline data/baseline_metrics.json --degraded-dir data/degraded_metrics/ --plots-dir plots/
```

---

## 6. Metrics Evaluated

* **Traffic Composition & Volume:** Protocol mix (packet and byte shares), throughput over time, and packet-size distributions.
* **Timing & Flow Behavior:** Packet inter-arrival times (IAT) and 5-tuple flow durations.
* **TCP Reliability & Latency:** Round-Trip Time (RTT) estimates (via SYN/SYN-ACK and data/ACK matching) and retransmission counts/rates.
* **Degradation Error Metrics:** Relative percentage error, signed bias (under- vs. over-estimation), percentile shifts (`p50`, `p95`, `p99`), and multi-seed mean $\pm$ standard deviation.