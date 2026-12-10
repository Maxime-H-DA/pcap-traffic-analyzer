# PCAP network performance report

We captured real traffic on four kinds of links and built a tool to analyze it.
The tool turns packet captures into one interactive HTML report. Each capture
gets its own tab with the protocol mix, traffic over time, throughput per flow,
packet sizes, timing and TCP flags.

Packets are read one by one, so even large captures fit in memory. Payloads are
never extracted or exported.

## What we captured

We recorded traffic on 2.4 GHz Wi-Fi, 5 GHz Wi-Fi, Ethernet and a phone
hotspot. The small captures in `test-files` follow the same script on each
link. We watched YouTube for five seconds, then sent a short message on Discord,
WhatsApp and a web chat app.

For the Ookla captures we ran a speed test while recording. The screenshots in
`ookla` show what the speed test measured. You can compare them with the
throughput in the speed test report.

We already generated one report for each folder. Open them in a browser to see
the result without running anything.

- `report-output/report.html` covers the captures in `test-files`.
- `ookla-report/report.html` covers the captures in `ookla`.

## Run it yourself

You need Python 3.10 or later. Clone the repository and install the
dependencies.

```powershell
git clone https://github.com/Maxime-H-DA/pcap-traffic-analyzer.git
cd pcap-traffic-analyzer
py -m pip install -r requirements.txt
```

Then run the analyzer on the small captures.

```powershell
py analyzer.py test-files
```

The report is written to `report-output/report.html`. Open it in any browser.

## Ookla captures

The Ookla captures weigh about 5 GB. GitHub refuses files over 100 MB, so we
put them on
[OneDrive](https://devinci-my.sharepoint.com/personal/maxime_howiller_edu_devinci_fr/_layouts/15/guestaccess.aspx?share=IQBZ7Su5bNaLT5E4RjvjsPBfAf8Xfqzr0kdwG0H3xd_BPao&e=iCspl2).

Download the `.pcapng` files and place them in the `ookla` folder. Then run the
analyzer on that folder.

```powershell
py analyzer.py ookla --output-dir ookla-report
```

The biggest capture is 3.6 GB, so expect this to take a while.

## Options

Use `--output-dir` to choose where the report goes. It defaults to
`report-output`.

Charts group packets into one second bins. Use `--bin-seconds` to change that,
for example `--bin-seconds 5`.

Only files directly inside the input folder are read. Subfolders are ignored.

## How metrics are computed

- Byte counts use the frame lengths stored in the capture. They are not
  application goodput.
- Throughput is captured bytes divided by capture duration. Per flow, only the
  time bins that contain packets of that flow are used.
- Flows are bidirectional. They are grouped by protocol, addresses and ports.
- Inter-arrival times are measured inside each flow. Negative gaps caused by
  out-of-order timestamps are dropped.
- RTT is the time between a TCP SYN and its SYN/ACK. Both packets must be in the
  capture.
- TCP flag counts count packets, not connections. A packet with several flags
  counts once per flag.
- Protocols are the layers Scapy can decode. DNS is recognized but names are not
  exported.
- A capture can be partial or miss one direction. The report cannot measure
  end-to-end loss or name the app behind encrypted traffic.

## Authors

Vivien MOTTA, Théo METOIS, Maxime HOWILLER and Clovis NOE.
