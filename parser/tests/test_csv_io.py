import csv
import struct

import dpkt
import pytest

from pcap_parser.csv_io import FLOW_COLUMNS, PACKET_COLUMNS, read_packets_csv, write_flows, write_packets
from pcap_parser.flows import build_flows
from pcap_parser.reader import read_packets


def packet(timestamp, **fields):
    row = {
        "timestamp": timestamp,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 51000,
        "dst_port": 443,
        "protocol": "TCP",
        "length": 60,
        "payload_len": 6,
        "tcp_flags": "PA",
        "seq": 4000000000,
        "ack": 12,
    }
    row.update(fields)
    return row


def arp(timestamp):
    return packet(
        timestamp,
        src_ip=None,
        dst_ip=None,
        src_port=None,
        dst_port=None,
        protocol="OTHER",
        length=42,
        payload_len=0,
        tcp_flags=None,
        seq=None,
        ack=None,
    )


def csv_lines(path):
    with open(path, newline="", encoding="utf-8") as source:
        return list(csv.reader(source))


def test_header_matches_the_shared_contract(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([packet(1.0)], path)
    assert csv_lines(path)[0] == [
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "length",
        "payload_len",
        "tcp_flags",
        "seq",
        "ack",
    ]


def test_tcp_row_cells(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([packet(1732012345.123456)], path)
    assert csv_lines(path)[1] == [
        "1732012345.123456",
        "10.0.0.1",
        "10.0.0.2",
        "51000",
        "443",
        "TCP",
        "60",
        "6",
        "PA",
        "4000000000",
        "12",
    ]


def test_missing_values_are_empty_cells(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([arp(2.0)], path)
    assert csv_lines(path)[1] == ["2.000000", "", "", "", "", "OTHER", "42", "0", "", "", ""]


def test_unknown_payload_is_empty_not_zero(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([packet(1.0, payload_len=None, src_port=None, dst_port=None)], path)
    cells = dict(zip(PACKET_COLUMNS, csv_lines(path)[1]))
    assert cells["payload_len"] == ""
    assert cells["src_port"] == ""


@pytest.mark.parametrize(
    "timestamp, text",
    [
        (1732012345.0, "1732012345.000000"),
        (1732012345.1234567, "1732012345.123457"),
        (0.5, "0.500000"),
    ],
)
def test_timestamp_has_six_decimals(tmp_path, timestamp, text):
    path = tmp_path / "packets.csv"
    write_packets([packet(timestamp)], path)
    assert csv_lines(path)[1][0] == text


def test_rows_are_sorted_by_timestamp(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([packet(3.0, seq=3), packet(1.0, seq=1), packet(2.0, seq=2)], path)
    assert [line[9] for line in csv_lines(path)[1:]] == ["1", "2", "3"]


def test_equal_timestamps_keep_file_order(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([packet(5.0, seq=10), packet(1.0, seq=0), packet(5.0, seq=11), packet(5.0, seq=12)], path)
    assert [line[9] for line in csv_lines(path)[1:]] == ["0", "10", "11", "12"]


def test_accepts_a_generator(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets((packet(float(index)) for index in range(3)), path)
    assert len(csv_lines(path)) == 4


def test_no_packets_writes_only_the_header(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([], path)
    assert csv_lines(path) == [list(PACKET_COLUMNS)]


def test_round_trip_keeps_values_and_types(tmp_path):
    rows = [packet(1732012345.123456), arp(1732012346.5), packet(1732012347.0, payload_len=None)]
    path = tmp_path / "packets.csv"
    write_packets(rows, path)
    back = list(read_packets_csv(path))
    assert back == [
        {**rows[0], "timestamp": pytest.approx(1732012345.123456, abs=1e-6)},
        rows[1],
        rows[2],
    ]
    assert isinstance(back[0]["seq"], int)
    assert isinstance(back[0]["timestamp"], float)


def test_read_ignores_extra_columns(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([packet(1.0)], path)
    lines = csv_lines(path)
    with open(path, "w", newline="", encoding="utf-8") as output:
        csv.writer(output).writerows([lines[0] + ["note"], lines[1] + ["x"]])
    assert list(read_packets_csv(path)) == [packet(1.0)]


def test_lines_end_without_blank_rows(tmp_path):
    path = tmp_path / "packets.csv"
    write_packets([packet(1.0), packet(2.0)], path)
    assert path.read_bytes().count(b"\r\n\r\n") == 0
    assert len(path.read_bytes().splitlines()) == 3


def test_pcap_to_csv(tmp_path):
    segment = dpkt.tcp.TCP(sport=51000, dport=443, seq=7, flags=dpkt.tcp.TH_SYN)
    ip = dpkt.ip.IP(src=bytes([10, 0, 0, 1]), dst=bytes([10, 0, 0, 2]), p=6, data=segment)
    ip.len = 40
    frame = b"\x00" * 12 + b"\x08\x00" + bytes(ip)
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    records = b"".join(
        struct.pack("<IIII", seconds, 0, len(frame), len(frame)) + frame for seconds in (20, 10)
    )
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(header + records)
    path = tmp_path / "packets.csv"
    write_packets(read_packets(pcap), path)
    assert csv_lines(path)[1:] == [
        ["10.000000", "10.0.0.1", "10.0.0.2", "51000", "443", "TCP", "54", "0", "S", "7", "0"],
        ["20.000000", "10.0.0.1", "10.0.0.2", "51000", "443", "TCP", "54", "0", "S", "7", "0"],
    ]


def test_flow_header(tmp_path):
    path = tmp_path / "flows.csv"
    write_flows([], path)
    assert csv_lines(path) == [
        [
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "first_seen",
            "last_seen",
            "duration",
            "packets",
            "bytes",
            "payload_bytes",
            "unknown_payload_packets",
        ]
    ]


def test_flow_rows_sorted_by_first_seen(tmp_path):
    rows = [packet(5.0, src_port=2), packet(1.0, src_port=1), packet(7.25, src_port=1), arp(0.5)]
    path = tmp_path / "flows.csv"
    write_flows(build_flows(rows), path)
    assert csv_lines(path)[1:] == [
        ["10.0.0.1", "10.0.0.2", "1", "443", "TCP", "1.000000", "7.250000", "6.250000", "2", "120", "12", "0"],
        ["10.0.0.1", "10.0.0.2", "2", "443", "TCP", "5.000000", "5.000000", "0.000000", "1", "60", "6", "0"],
    ]


def test_flow_without_ports_has_empty_cells(tmp_path):
    icmp = packet(1.0, src_port=None, dst_port=None, protocol="ICMP", payload_len=0)
    path = tmp_path / "flows.csv"
    write_flows(build_flows([icmp]), path)
    cells = dict(zip(FLOW_COLUMNS, csv_lines(path)[1]))
    assert cells["src_port"] == ""
    assert cells["dst_port"] == ""
    assert cells["protocol"] == "ICMP"
