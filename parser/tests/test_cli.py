import csv
import runpy
import struct
import sys
from pathlib import Path

import dpkt
import pytest

from cli import main

CLI = Path(__file__).resolve().parent.parent / "cli.py"


def frame(src, dst, sport, dport):
    segment = dpkt.tcp.TCP(sport=sport, dport=dport, flags=dpkt.tcp.TH_ACK)
    ip = dpkt.ip.IP(src=bytes(src), dst=bytes(dst), p=6, data=segment)
    ip.len = 40
    return b"\x00" * 12 + b"\x08\x00" + bytes(ip)


def capture(path):
    client, server = [10, 0, 0, 1], [10, 0, 0, 2]
    frames = [
        (3, frame(client, server, 51000, 443)),
        (1, frame(client, server, 51000, 443)),
        (2, frame(server, client, 443, 51000)),
        (4, b"\xff" * 12 + b"\x08\x06" + b"\x00" * 28),
    ]
    content = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for seconds, data in frames:
        content += struct.pack("<IIII", seconds, 0, len(data), len(data)) + data
    path.write_bytes(content)
    return path


def rows(path):
    with open(path, newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def test_writes_packets_and_flows(tmp_path, capsys):
    packets = tmp_path / "packets.csv"
    flows = tmp_path / "flows.csv"
    assert main([str(capture(tmp_path / "in.pcap")), "-o", str(packets), "--flows", str(flows)]) == 0
    assert capsys.readouterr().out.strip() == "4 packets, 2 flows"
    assert [row["timestamp"] for row in rows(packets)] == ["1.000000", "2.000000", "3.000000", "4.000000"]
    assert [(row["src_port"], row["packets"]) for row in rows(flows)] == [("51000", "2"), ("443", "1")]


def test_flows_are_optional(tmp_path, capsys):
    packets = tmp_path / "packets.csv"
    assert main([str(capture(tmp_path / "in.pcap")), "-o", str(packets)]) == 0
    assert capsys.readouterr().out.strip() == "4 packets"
    assert len(rows(packets)) == 4
    assert sorted(path.name for path in tmp_path.iterdir()) == ["in.pcap", "packets.csv"]


def test_missing_input(tmp_path, capsys):
    packets = tmp_path / "packets.csv"
    assert main([str(tmp_path / "missing.pcap"), "-o", str(packets)]) == 1
    assert capsys.readouterr().err.startswith("error:")
    assert not packets.exists()


def test_not_a_capture(tmp_path, capsys):
    source = tmp_path / "notes.txt"
    source.write_text("hello")
    packets = tmp_path / "packets.csv"
    assert main([str(source), "-o", str(packets)]) == 1
    assert "not a pcap or pcapng file" in capsys.readouterr().err
    assert not packets.exists()


def test_output_folder_missing(tmp_path, capsys):
    target = tmp_path / "missing" / "packets.csv"
    assert main([str(capture(tmp_path / "in.pcap")), "-o", str(target)]) == 1
    assert capsys.readouterr().err.startswith("error:")


def test_output_is_required(tmp_path):
    with pytest.raises(SystemExit) as stop:
        main([str(capture(tmp_path / "in.pcap"))])
    assert stop.value.code == 2


def test_runs_as_a_script(tmp_path, monkeypatch, capsys):
    packets = tmp_path / "packets.csv"
    monkeypatch.setattr(sys, "argv", ["cli.py", str(capture(tmp_path / "in.pcap")), "-o", str(packets)])
    with pytest.raises(SystemExit) as stop:
        runpy.run_path(str(CLI), run_name="__main__")
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == "4 packets"
