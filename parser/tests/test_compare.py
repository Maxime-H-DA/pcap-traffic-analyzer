import runpy
import sys

import pytest

from pcap_parser.csv_io import write_packets
from validation import compare
from validation.compare import EXAMPLES, compare_packets, format_report, identical, main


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
        "seq": 1,
        "ack": 1,
    }
    row.update(fields)
    return row


def test_same_packets_are_identical():
    rows = [packet(1.0), packet(2.0)]
    report = compare_packets(rows, [dict(row) for row in rows])
    assert identical(report)
    assert report["ours"] == report["reference"] == 2


def test_timestamp_within_one_microsecond_is_equal():
    assert identical(compare_packets([packet(1.0)], [packet(1.0000009)]))


def test_timestamp_beyond_one_microsecond_differs():
    report = compare_packets([packet(1.0)], [packet(1.000002)])
    assert report["differences"] == {"timestamp": 1}


def test_column_differences_are_counted():
    ours = [packet(1.0, payload_len=None), packet(2.0, src_port=1), packet(3.0, payload_len=None)]
    reference = [packet(1.0), packet(2.0), packet(3.0)]
    report = compare_packets(ours, reference)
    assert report["differences"] == {"payload_len": 2, "src_port": 1}
    assert report["examples"][0] == (1, "payload_len", None, 6)


def test_missing_rows_are_reported():
    report = compare_packets([packet(1.0)], [packet(1.0), packet(2.0)])
    assert (report["ours"], report["reference"]) == (1, 2)
    assert not identical(report)
    assert report["differences"] == {}


def test_examples_are_limited():
    ours = [packet(float(index), seq=0) for index in range(EXAMPLES + 5)]
    reference = [packet(float(index)) for index in range(EXAMPLES + 5)]
    report = compare_packets(ours, reference)
    assert report["differences"] == {"seq": EXAMPLES + 5}
    assert len(report["examples"]) == EXAMPLES


def test_report_text_when_identical():
    assert format_report(compare_packets([packet(1.0)], [packet(1.0)])) == "packets: 1 ours, 1 reference\nidentical"


def test_report_text_with_differences():
    text = format_report(compare_packets([packet(1.0, protocol="UDP")], [packet(1.0)]))
    assert text.splitlines() == [
        "packets: 1 ours, 1 reference",
        "protocol: 1 rows differ",
        "row 1 protocol: ours=UDP reference=TCP",
    ]


@pytest.mark.parametrize("changed, code", [({}, 0), ({"ack": 2}, 1)])
def test_main_exit_code(tmp_path, capsys, changed, code):
    ours = tmp_path / "ours.csv"
    reference = tmp_path / "reference.csv"
    write_packets([packet(1.0, **changed)], ours)
    write_packets([packet(1.0)], reference)
    assert main([str(ours), str(reference)]) == code
    assert capsys.readouterr().out.startswith("packets: 1 ours, 1 reference")


def test_runs_as_a_script(tmp_path, monkeypatch, capsys):
    path = tmp_path / "packets.csv"
    write_packets([packet(1.0)], path)
    monkeypatch.setattr(sys, "argv", ["compare.py", str(path), str(path)])
    with pytest.raises(SystemExit) as stop:
        runpy.run_path(compare.__file__, run_name="__main__")
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip().endswith("identical")


def test_main_missing_file(tmp_path, capsys):
    assert main([str(tmp_path / "a.csv"), str(tmp_path / "b.csv")]) == 1
    assert capsys.readouterr().err.startswith("error:")
