import pandas as pd
import pytest

from Analyzer.analyzer import analyze_packets, load_packets, throughput_series
from evaluation.metrics import metrics_from_json


COLUMNS = [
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


def packet(timestamp, **values):
    row = {
        "timestamp": timestamp,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 1234,
        "dst_port": 80,
        "protocol": "TCP",
        "length": 60,
        "payload_len": 0,
        "tcp_flags": "A",
        "seq": 0,
        "ack": 0,
    }
    row.update(values)
    return row


def frame(*rows):
    return pd.DataFrame(rows, columns=COLUMNS)


def test_load_packets_preserves_unknown_payload_and_does_not_mutate_input():
    packets = frame(packet(1, payload_len=None))
    before = packets.copy(deep=True)

    loaded = load_packets(packets)
    report = analyze_packets(packets)

    pd.testing.assert_frame_equal(packets, before)
    assert pd.isna(loaded.loc[0, "payload_len"])
    assert report["capture"]["unknown_payload_packets"] == 1
    assert report["packet_size"]["mean_bytes"] == 60


def test_throughput_series_includes_empty_time_windows():
    packets = frame(
        packet(0.1, length=100, protocol="UDP"),
        packet(2.1, length=200, protocol="UDP"),
    )

    assert throughput_series(packets).tolist() == [800.0, 0.0, 1600.0]
    assert throughput_series(frame()).empty
    with pytest.raises(ValueError, match="positive finite"):
        throughput_series(packets, window=0)


def test_retransmissions_exclude_keep_alive_and_detect_partial_overlap():
    packets = frame(
        packet(1, seq=100, payload_len=10, tcp_flags="PA"),
        packet(2, seq=109, payload_len=1, tcp_flags="A"),
        packet(2.5, seq=109, payload_len=1, tcp_flags="A"),
        packet(3, seq=105, payload_len=5, tcp_flags="PA"),
    )

    retransmissions = analyze_packets(packets)["retransmissions"]

    assert retransmissions["keep_alive_count"] == 2
    assert retransmissions["retransmission_count"] == 1
    assert retransmissions["packets"][0]["seq"] == 105


def test_bidirectional_flows_use_timeout_and_keep_missing_ports():
    packets = frame(
        packet(1, src_port=None, dst_port=None),
        packet(
            2,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=None,
            dst_port=None,
            length=70,
        ),
        packet(20, src_port=None, dst_port=None, length=80),
    )

    report = analyze_packets(packets, flow_timeout=10)

    assert len(report["flows"]) == 2
    assert report["flows"][0]["packets"] == 2
    assert report["flows"][0]["A_to_B_packets"] == 1
    assert report["flows"][0]["B_to_A_packets"] == 1
    assert report["flows"][1]["bytes"] == 80


def test_data_ack_rtt_matches_reverse_acknowledgment():
    packets = frame(
        packet(1, seq=100, payload_len=10, tcp_flags="PA"),
        packet(
            1.1,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=80,
            dst_port=1234,
            seq=500,
            ack=110,
            tcp_flags="A",
        ),
    )

    report = analyze_packets(packets)
    result = report["rtt_data_ack_ms"]

    assert result["n"] == 1
    assert result["samples"] == pytest.approx([100.0])
    evaluation_metrics = metrics_from_json(report)
    assert "packet_size.mean_bytes" in evaluation_metrics
    assert "rtt_data_ack_ms.mean" in evaluation_metrics


def test_global_inter_arrival_includes_packets_without_ip_or_ports():
    packets = frame(
        packet(1, src_ip=None, dst_ip=None, src_port=None, dst_port=None),
        packet(3, src_port=None, dst_port=None),
    )

    report = analyze_packets(packets)

    assert report["inter_arrival_seconds"]["samples"] == [2.0]
    assert report["capture"]["packets_without_flow_endpoints"] == 1


def test_csv_path_is_accepted(tmp_path):
    path = tmp_path / "packets.csv"
    frame(packet(1)).to_csv(path, index=False)

    assert analyze_packets(path)["capture"]["packet_count"] == 1
