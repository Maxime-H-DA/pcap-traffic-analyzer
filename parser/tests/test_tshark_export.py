import io
import runpy
import struct
import subprocess
import sys

import dpkt
import pytest

from pcap_parser.csv_io import read_packets_csv, write_packets
from pcap_parser.reader import read_packets
from test_reader import CLIENT, SERVER, ethernet, ipv4, ipv6, pcap_file, tcp_frame, tcp_segment, udp_datagram
from validation import tshark_export
from validation.compare import compare_packets, format_report, identical
from validation.tshark_export import FIELDS, find_tool, main, normalise, tshark_command, tshark_packets


FIELD_NAMES = {field.replace(".", "_"): field for field in FIELDS}


def line(**values):
    fields = {field: "" for field in FIELDS}
    fields.update({"frame.time_epoch": "1732012345.123456000", "frame.len": "60"})
    fields.update({FIELD_NAMES[key]: value for key, value in values.items()})
    return fields


def tcp_line(**values):
    base = {
        "frame_protocols": "eth:ethertype:ip:tcp",
        "ip_src": "10.0.0.1",
        "ip_dst": "10.0.0.2",
        "ip_proto": "6",
        "tcp_srcport": "51000",
        "tcp_dstport": "443",
        "tcp_len": "6",
        "tcp_flags": "0x0018",
        "tcp_seq_raw": "4000000000",
        "tcp_ack_raw": "12",
    }
    base.update(values)
    return line(**base)


def test_tcp_line():
    assert normalise(tcp_line()) == {
        "timestamp": pytest.approx(1732012345.123456),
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


def test_tcp_line_cut_before_flags():
    row = normalise(tcp_line(tcp_len="", tcp_flags="", tcp_seq_raw="", tcp_ack_raw=""))
    assert row["src_port"] == 51000
    assert row["payload_len"] is None
    assert row["tcp_flags"] is None
    assert row["seq"] is None


def test_udp_line():
    row = normalise(line(ip_src="10.0.0.1", ip_proto="17", udp_srcport="53000", udp_dstport="53", udp_length="20"))
    assert (row["protocol"], row["src_port"], row["dst_port"], row["payload_len"]) == ("UDP", 53000, 53, 12)


def test_udp_line_without_length():
    assert normalise(line(ip_proto="17", udp_srcport="53000"))["payload_len"] is None


def test_icmp_error_ignores_inner_ports():
    row = normalise(line(ip_src="10.0.0.1", ip_proto="1", udp_srcport="53000", udp_dstport="53", udp_length="9"))
    assert row["protocol"] == "ICMP"
    assert row["src_port"] is None
    assert row["payload_len"] == 0


def test_ipv6_line():
    row = normalise(tcp_line(ip_src="", ip_dst="", ip_proto="", ipv6_src="2001:db8::1", ipv6_dst="2001:db8::2", ipv6_nxt="6"))
    assert (row["src_ip"], row["dst_ip"], row["protocol"]) == ("2001:db8::1", "2001:db8::2", "TCP")


@pytest.mark.parametrize(
    "layers, protocol",
    [
        ("eth:ethertype:ipv6:ipv6.hopopts:tcp", "TCP"),
        ("eth:ethertype:ipv6:ipv6.hopopts:ipv6.routing:udp", "UDP"),
        ("eth:ethertype:ipv6:ah:udp:dns", "UDP"),
        ("eth:ethertype:ipv6:ipv6.hopopts:icmpv6", "ICMP"),
        ("eth:ethertype:ipv6:ipv6.hopopts:sctp", "OTHER"),
        ("eth:ethertype:ipv6:ipv6.hopopts", "OTHER"),
    ],
)
def test_ipv6_extension_headers(layers, protocol):
    assert normalise(line(ipv6_src="2001:db8::1", ipv6_nxt="0", frame_protocols=layers))["protocol"] == protocol


def test_ipv6_fragment_header():
    row = normalise(line(ipv6_src="2001:db8::1", ipv6_nxt="44", ipv6_fraghdr_nxt="17", frame_protocols="eth:ipv6:ipv6.fraghdr:data"))
    assert row["protocol"] == "UDP"
    assert row["payload_len"] is None


@pytest.mark.parametrize("values", [{}, {"ip_src": "10.0.0.1", "ip_proto": "47"}])
def test_other_lines(values):
    row = normalise(line(**values))
    assert row["protocol"] == "OTHER"
    assert row["payload_len"] == 0
    assert row["src_port"] is None


def test_command_lists_every_field():
    command = tshark_command("tshark", "in.pcap")
    assert command[:3] == ["tshark", "-r", "in.pcap"]
    assert "ip.defragment:FALSE" in command
    assert [command[index + 1] for index, value in enumerate(command) if value == "-e"] == list(FIELDS)


def test_find_tool_given_path():
    assert find_tool("tshark", "D:/tools/tshark.exe") == "D:/tools/tshark.exe"


def test_find_tool_on_path(monkeypatch):
    monkeypatch.setattr(tshark_export.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert find_tool("tshark") == "/usr/bin/tshark"


def test_find_tool_in_wireshark_folder(monkeypatch, tmp_path):
    (tmp_path / "tshark.exe").write_text("")
    monkeypatch.setattr(tshark_export.shutil, "which", lambda name: None)
    monkeypatch.setattr(tshark_export, "WINDOWS_FOLDER", tmp_path)
    assert find_tool("tshark") == str(tmp_path / "tshark.exe")


def test_find_tool_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(tshark_export.shutil, "which", lambda name: None)
    monkeypatch.setattr(tshark_export, "WINDOWS_FOLDER", tmp_path)
    with pytest.raises(FileNotFoundError):
        find_tool("tshark")


class FakeProcess:
    def __init__(self, output, error="", returncode=0):
        self.stdout = io.StringIO(output)
        self.stderr = io.StringIO(error)
        self.returncode = returncode

    def __enter__(self):
        return self

    def __exit__(self, *details):
        return False


def fake_tshark(monkeypatch, lines, error="", returncode=0):
    output = ",".join(FIELDS) + "\n" + "".join(",".join(item[field] for field in FIELDS) + "\n" for item in lines)
    process = FakeProcess(output, error, returncode)
    monkeypatch.setattr(tshark_export.subprocess, "Popen", lambda *args, **kwargs: process)


def test_tshark_packets_reads_the_output(monkeypatch):
    fake_tshark(monkeypatch, [tcp_line(), line()])
    rows = list(tshark_packets("in.pcap", "tshark"))
    assert [row["protocol"] for row in rows] == ["TCP", "OTHER"]


def test_tshark_failure(monkeypatch):
    fake_tshark(monkeypatch, [], "tshark: The file doesn't exist.", 2)
    with pytest.raises(RuntimeError, match="doesn't exist"):
        list(tshark_packets("in.pcap", "tshark"))


def test_main_writes_the_csv(monkeypatch, tmp_path, capsys):
    fake_tshark(monkeypatch, [tcp_line(frame_time_epoch="2.0"), tcp_line(frame_time_epoch="1.0")])
    output = tmp_path / "tshark.csv"
    assert main(["in.pcap", "-o", str(output), "--tshark", "tshark"]) == 0
    assert capsys.readouterr().out.strip() == "2 packets"
    assert [row["timestamp"] for row in read_packets_csv(output)] == [1.0, 2.0]


def test_main_without_tshark(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(tshark_export, "find_tool", lambda name, given=None: (_ for _ in ()).throw(FileNotFoundError("tshark not found")))
    assert main(["in.pcap", "-o", str(tmp_path / "out.csv")]) == 1
    assert "tshark not found" in capsys.readouterr().err


def test_runs_as_a_script(monkeypatch, tmp_path, capsys):
    fake_tshark(monkeypatch, [tcp_line()])
    monkeypatch.setattr(sys, "argv", ["tshark_export.py", "in.pcap", "-o", str(tmp_path / "out.csv"), "--tshark", "tshark"])
    with pytest.raises(SystemExit) as stop:
        runpy.run_path(tshark_export.__file__, run_name="__main__")
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == "1 packets"


def installed(name):
    try:
        return find_tool(name)
    except FileNotFoundError:
        return None


TSHARK = installed("tshark")
EDITCAP = installed("editcap")
needs_wireshark = pytest.mark.skipif(not (TSHARK and EDITCAP), reason="Wireshark (tshark, editcap) is not installed")


def varied_frames():
    echo = dpkt.icmp.ICMP(type=8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"ping"))
    echo6 = dpkt.icmp6.ICMP6(type=128, data=b"\x00\x01\x00\x01ping")
    inner = bytes(ipv4(udp_datagram(b"q"), dpkt.ip.IP_PROTO_UDP))[:28]
    unreachable = dpkt.icmp.ICMP(type=3, code=3, data=b"\x00" * 4 + inner)
    hop_by_hop = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + b"\x01\x04\x00\x00\x00\x00"
    first_fragment = ipv4(tcp_segment(payload=b"a" * 100))
    first_fragment.mf = 1
    first_fragment6 = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + struct.pack(">HI", 1, 9)
    later_fragment6 = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + struct.pack(">HI", 1480, 9)
    authentication = bytes([dpkt.ip.IP_PROTO_UDP, 1]) + b"\x00" * 10
    six = dpkt.ethernet.ETH_TYPE_IP6
    return [
        tcp_frame(flags=dpkt.tcp.TH_SYN, seq=4000000000),
        tcp_frame(flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, seq=12, ack=4000000001),
        tcp_frame(flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, payload=b"x" * 1400, seq=4000000001, ack=13),
        tcp_frame(flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, seq=4000001401, ack=13),
        ethernet(ipv4(udp_datagram(b"abc"), dpkt.ip.IP_PROTO_UDP)) + b"\x00" * 15,
        ethernet(ipv4(udp_datagram(b"d" * 900), dpkt.ip.IP_PROTO_UDP)),
        ethernet(ipv4(echo, dpkt.ip.IP_PROTO_ICMP)),
        ethernet(ipv4(unreachable, dpkt.ip.IP_PROTO_ICMP)),
        ethernet(ipv6(tcp_segment(payload=b"y" * 300)), six),
        ethernet(ipv6(udp_datagram(b"q" * 50), dpkt.ip.IP_PROTO_UDP), six),
        ethernet(ipv6(echo6, dpkt.ip.IP_PROTO_ICMP6), six),
        ethernet(ipv6(tcp_segment(payload=b"z" * 10), 0, hop_by_hop), six),
        ethernet(ipv6(udp_datagram(b"abcd"), 51, authentication), six),
        ethernet(first_fragment),
        ethernet(ipv4(b"\x00" * 40, offset=1480)),
        ethernet(ipv6(tcp_segment(payload=b"b" * 30), 44, first_fragment6), six),
        ethernet(ipv6(b"\x00" * 40, 44, later_fragment6), six),
        ethernet(ipv4(bytes(ipv4(tcp_segment())), protocol=4)),
        ethernet(dpkt.arp.ARP(spa=CLIENT, tpa=SERVER), dpkt.ethernet.ETH_TYPE_ARP),
        ethernet(ipv4(b"\x00" * 8, protocol=47)),
        b"\x00" * 12 + b"\x81\x00\x00\x0a\x08\x00" + bytes(ipv4(tcp_segment(payload=b"v" * 200))),
    ]


def assert_same_as_tshark(pcap, folder):
    ours = folder / "ours.csv"
    reference = folder / "tshark.csv"
    write_packets(read_packets(pcap), ours)
    write_packets(tshark_packets(pcap, TSHARK), reference)
    report = compare_packets(read_packets_csv(ours), read_packets_csv(reference))
    assert identical(report), format_report(report)


@needs_wireshark
@pytest.mark.parametrize("snaplen", [None, 20, 30, 38, 42, 54, 60, 64, 70, 96])
def test_same_as_tshark_on_ethernet(tmp_path, snaplen):
    pcap = pcap_file(tmp_path / "varied.pcap", varied_frames())
    if snaplen:
        cut = tmp_path / f"snap{snaplen}.pcap"
        subprocess.run([EDITCAP, "-s", str(snaplen), str(pcap), str(cut)], check=True)
        pcap = cut
    assert_same_as_tshark(pcap, tmp_path)


@needs_wireshark
@pytest.mark.parametrize(
    "linktype, header",
    [
        (113, lambda ethertype: struct.pack(">HHH8sH", 0, 1, 6, b"\x00" * 8, ethertype)),
        (276, lambda ethertype: struct.pack(">HHiHBB8s", ethertype, 0, 1, 1, 0, 6, b"\x00" * 8)),
        (101, lambda ethertype: b""),
    ],
)
def test_same_as_tshark_on_other_links(tmp_path, linktype, header):
    frames = [frame for frame in varied_frames() if frame[12:14] in (b"\x08\x00", b"\x86\xdd")]
    packets = [header(struct.unpack(">H", frame[12:14])[0]) + frame[14:] for frame in frames]
    assert_same_as_tshark(pcap_file(tmp_path / "links.pcap", packets, linktype=linktype), tmp_path)
