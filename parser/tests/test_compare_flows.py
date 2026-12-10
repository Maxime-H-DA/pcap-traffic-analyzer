import runpy
import subprocess
import sys

import dpkt
import pytest

from test_reader import CLIENT, SERVER, ethernet, ipv4, ipv6, pcap_file, tcp_frame, udp_datagram
from test_tshark_export import EDITCAP, TSHARK, needs_wireshark, varied_frames
from validation import compare_flows
from validation.compare_flows import (
    compare_conversations,
    format_report,
    identical,
    main,
    our_conversations,
    parse_conversations,
    tshark_conversations,
)

HEADER = """================================================================================
{protocol} Conversations
Filter:<No Filter>
                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
"""
TCP_OUTPUT = HEADER.format(protocol="TCP") + (
    "192.168.1.10:51000         <-> 93.184.216.34:443                2 120 bytes         3 15 kB             5 15 kB         0,000000000         2,0000\n"
    "================================================================================\n"
)
UDP_OUTPUT = HEADER.format(protocol="UDP") + (
    "2001:db8::1:53000          <-> 2001:db8::2:53                   0 0 bytes         1 112 bytes         1 112 bytes     1.500000000         0.0000\n"
    "================================================================================\n"
)
CLIENT_TCP = ("192.168.1.10", 51000)
SERVER_TCP = ("93.184.216.34", 443)


def test_parse_tcp_conversation():
    conversations = parse_conversations(TCP_OUTPUT)
    conversation = conversations[("TCP", CLIENT_TCP, SERVER_TCP)]
    assert conversation["first"] == 0.0
    assert conversation["last"] == 2.0
    assert conversation["directions"] == {
        (SERVER_TCP, CLIENT_TCP): [2, 120.0, 0],
        (CLIENT_TCP, SERVER_TCP): [3, 15000.0, 1000],
    }


def test_parse_ipv6_with_dot_decimals():
    conversations = parse_conversations(UDP_OUTPUT)
    conversation = conversations[("UDP", ("2001:db8::1", 53000), ("2001:db8::2", 53))]
    assert conversation["first"] == 1.5
    assert conversation["directions"] == {(("2001:db8::1", 53000), ("2001:db8::2", 53)): [1, 112.0, 0]}


def test_parse_reused_tuple_adds_up():
    second = TCP_OUTPUT.splitlines()[5].replace("0,000000000", "10,000000000")
    conversations = parse_conversations(TCP_OUTPUT + second + "\n")
    conversation = conversations[("TCP", CLIENT_TCP, SERVER_TCP)]
    assert (conversation["first"], conversation["last"]) == (0.0, 12.0)
    assert conversation["directions"][(CLIENT_TCP, SERVER_TCP)] == [6, 30000.0, 2000]


def test_parse_ignores_other_tables():
    text = HEADER.format(protocol="IPv4") + "192.168.1.10:1 <-> 93.184.216.34:2 1 60 bytes 1 60 bytes 2 120 bytes 0,0 0,0\n"
    assert parse_conversations(text) == {}


def reply_frame():
    segment = dpkt.tcp.TCP(sport=443, dport=51000, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, data=b"")
    packet = dpkt.ip.IP(src=SERVER, dst=CLIENT, p=dpkt.ip.IP_PROTO_TCP, data=segment)
    packet.len = 20 + len(bytes(segment))
    return ethernet(packet)


def test_our_conversations(tmp_path):
    echo = dpkt.icmp.ICMP(type=8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"ping"))
    frames = [
        b"\x00" * 12 + b"\x08\x06" + b"\x00" * 28,
        tcp_frame(),
        reply_frame(),
        tcp_frame(flags=dpkt.tcp.TH_ACK),
        ethernet(ipv4(echo, dpkt.ip.IP_PROTO_ICMP)),
        ethernet(ipv6(udp_datagram(), dpkt.ip.IP_PROTO_UDP), dpkt.ethernet.ETH_TYPE_IP6),
        ethernet(ipv4(b"\x00" * 40, offset=1480)),
    ]
    conversations = our_conversations(pcap_file(tmp_path / "flows.pcap", frames))
    assert sorted(key[0] for key in conversations) == ["TCP", "UDP"]
    tcp = conversations[("TCP", CLIENT_TCP, SERVER_TCP)]
    assert (tcp["first"], tcp["last"]) == (1.0, 3.0)
    assert tcp["directions"][(CLIENT_TCP, SERVER_TCP)][0] == 2
    assert tcp["directions"][(SERVER_TCP, CLIENT_TCP)][0] == 1


def test_our_conversations_on_empty_capture(tmp_path):
    assert our_conversations(pcap_file(tmp_path / "empty.pcap", [])) == {}


KEY = ("TCP", CLIENT_TCP, SERVER_TCP)
UP = (CLIENT_TCP, SERVER_TCP)
UP_LABEL = "192.168.1.10:51000 -> 93.184.216.34:443"


def conversation(first=0.0, last=2.0, up=None):
    return {"first": first, "last": last, "directions": {UP: up} if up else {}}


REFERENCE = {KEY: conversation(up=[3, 15000.0, 1000])}


def test_same_conversations_are_identical():
    report = compare_conversations({KEY: conversation(up=[3, 15020, 0])}, REFERENCE)
    assert identical(report)
    assert format_report(report) == "conversations: 1 ours, 1 reference\nidentical"


def test_time_within_tolerance():
    assert identical(compare_conversations({KEY: conversation(first=0.00003, up=[3, 15000, 0])}, REFERENCE))


@pytest.mark.parametrize(
    "mine, field",
    [
        (conversation(first=0.5, up=[3, 15000, 0]), "first"),
        (conversation(last=3.0, up=[3, 15000, 0]), "last"),
        (conversation(up=[4, 15000, 0]), f"packets {UP_LABEL}"),
        (conversation(up=[3, 16500, 0]), f"bytes {UP_LABEL}"),
    ],
)
def test_differences(mine, field):
    report = compare_conversations({KEY: mine}, REFERENCE)
    assert [difference[1] for difference in report["differences"]] == [field]


def test_direction_missing_on_our_side():
    report = compare_conversations({KEY: conversation()}, REFERENCE)
    assert [difference[1] for difference in report["differences"]] == [f"packets {UP_LABEL}", f"bytes {UP_LABEL}"]


def test_missing_and_extra_conversations():
    other = ("UDP", ("10.0.0.1", 53000), ("10.0.0.2", 53))
    report = compare_conversations({KEY: conversation()}, {other: conversation()})
    assert not identical(report)
    assert format_report(report).splitlines() == [
        "conversations: 1 ours, 1 reference",
        "missing in ours: UDP 10.0.0.1:53000 <-> 10.0.0.2:53",
        "only in ours: TCP 192.168.1.10:51000 <-> 93.184.216.34:443",
        "0 differences",
    ]


def test_report_lists_at_most_ten_differences():
    ours = {KEY: conversation(first=1.0, last=5.0)}
    report = compare_conversations(ours, {KEY: conversation()})
    report["differences"] *= 10
    lines = format_report(report).splitlines()
    assert lines[1] == "20 differences"
    assert len(lines) == 12
    assert lines[2] == "TCP 192.168.1.10:51000 <-> 93.184.216.34:443 first: ours=1.0 reference=0.0"


class Result:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def fake_run(monkeypatch, result):
    calls = []
    monkeypatch.setattr(compare_flows.subprocess, "run", lambda command, **options: calls.append(command) or result)
    return calls


def test_tshark_command_and_output(monkeypatch):
    calls = fake_run(monkeypatch, Result(TCP_OUTPUT + UDP_OUTPUT))
    conversations = tshark_conversations("in.pcap", "tshark")
    assert len(conversations) == 2
    assert calls[0][:4] == ["tshark", "-n", "-r", "in.pcap"]
    assert "conv,tcp" in calls[0] and "conv,udp" in calls[0]
    assert "ip.defragment:FALSE" in calls[0]


def test_tshark_failure(monkeypatch):
    fake_run(monkeypatch, Result(stderr="tshark: The file doesn't exist.", returncode=2))
    with pytest.raises(RuntimeError, match="doesn't exist"):
        tshark_conversations("in.pcap", "tshark")


def two_way_capture(tmp_path):
    return pcap_file(tmp_path / "two_way.pcap", [tcp_frame(), reply_frame(), tcp_frame(flags=dpkt.tcp.TH_ACK)])


def matching_output():
    return HEADER.format(protocol="TCP") + (
        "192.168.1.10:51000 <-> 93.184.216.34:443 1 54 bytes 2 108 bytes 3 162 bytes 0,000000000 2,0000\n"
    )


def test_main_identical(monkeypatch, tmp_path, capsys):
    fake_run(monkeypatch, Result(matching_output()))
    assert main([str(two_way_capture(tmp_path)), "--tshark", "tshark"]) == 0
    assert capsys.readouterr().out.strip().endswith("identical")


def test_main_different(monkeypatch, tmp_path, capsys):
    fake_run(monkeypatch, Result(matching_output().replace(" 2 108 bytes", " 5 108 bytes")))
    assert main([str(two_way_capture(tmp_path)), "--tshark", "tshark"]) == 1
    assert "1 differences" in capsys.readouterr().out


def test_main_without_tshark(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(compare_flows, "find_tool", lambda name, given=None: (_ for _ in ()).throw(FileNotFoundError("tshark not found")))
    assert main([str(tmp_path / "in.pcap")]) == 1
    assert "tshark not found" in capsys.readouterr().err


def test_main_with_bad_file(monkeypatch, tmp_path, capsys):
    fake_run(monkeypatch, Result(""))
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a capture")
    assert main([str(bad), "--tshark", "tshark"]) == 1
    assert "not a pcap" in capsys.readouterr().err


def test_runs_as_a_script(monkeypatch, tmp_path, capsys):
    fake_run(monkeypatch, Result(matching_output()))
    monkeypatch.setattr(sys, "argv", ["compare_flows.py", str(two_way_capture(tmp_path)), "--tshark", "tshark"])
    with pytest.raises(SystemExit) as stop:
        runpy.run_path(compare_flows.__file__, run_name="__main__")
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip().endswith("identical")


def large_flows():
    frames = []
    for port, count in ((1, 1), (2, 10), (3, 1000)):
        datagram = dpkt.udp.UDP(sport=port, dport=53, ulen=8 + 1458, data=b"x" * 1458)
        frames += [ethernet(ipv4(datagram, dpkt.ip.IP_PROTO_UDP))] * count
    return frames


def is_tunnel(frame):
    return frame[12:14] == b"\x08\x00" and frame[23] == 4


def frames_without_tunnel():
    return [frame for frame in varied_frames() if not is_tunnel(frame)] + [reply_frame()]


def tshark_report(pcap):
    return compare_conversations(our_conversations(pcap), tshark_conversations(pcap, TSHARK))


def assert_same_as_tshark(pcap):
    report = tshark_report(pcap)
    assert identical(report), format_report(report)


@needs_wireshark
def test_same_as_tshark_on_varied_packets(tmp_path):
    assert_same_as_tshark(pcap_file(tmp_path / "varied.pcap", frames_without_tunnel()))


@needs_wireshark
def test_tshark_counts_the_inner_packet_of_a_tunnel(tmp_path):
    tunnel = next(frame for frame in varied_frames() if is_tunnel(frame))
    report = tshark_report(pcap_file(tmp_path / "tunnel.pcap", [tunnel]))
    assert report["ours"] == 0
    assert report["missing"] == [KEY]


@needs_wireshark
def test_same_as_tshark_on_large_flows(tmp_path):
    assert_same_as_tshark(pcap_file(tmp_path / "large.pcap", large_flows()))


def truncated_capture(folder, snaplen):
    pcap = pcap_file(folder / "varied.pcap", frames_without_tunnel())
    cut = folder / f"snap{snaplen}.pcap"
    subprocess.run([EDITCAP, "-s", str(snaplen), str(pcap), str(cut)], check=True)
    return cut


@needs_wireshark
@pytest.mark.parametrize("snaplen", [54, 96])
def test_same_as_tshark_on_truncated_captures(tmp_path, snaplen):
    assert_same_as_tshark(truncated_capture(tmp_path, snaplen))


@needs_wireshark
def test_tshark_drops_packets_with_a_cut_transport_header(tmp_path):
    report = tshark_report(truncated_capture(tmp_path, 64))
    assert report["extra"] == [("TCP", ("2001:db8::1", 51000), ("2001:db8::2", 443))]
    assert report["missing"] == []
    assert report["differences"] == []
