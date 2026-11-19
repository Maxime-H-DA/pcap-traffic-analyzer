import struct

import dpkt
import pytest

from pcap_parser.reader import parse_packet, read_packets, tcp_flags

SECONDS = 1732012345
CLIENT = bytes([192, 168, 1, 10])
SERVER = bytes([93, 184, 216, 34])
CLIENT6 = bytes.fromhex("20010db8000000000000000000000001")
SERVER6 = bytes.fromhex("20010db8000000000000000000000002")


def tcp_segment(flags=dpkt.tcp.TH_SYN, payload=b"", seq=1000, ack=0):
    return dpkt.tcp.TCP(sport=51000, dport=443, seq=seq, ack=ack, flags=flags, data=payload)


def udp_datagram(payload=b"query"):
    return dpkt.udp.UDP(sport=53000, dport=53, ulen=8 + len(payload), data=payload)


def ipv4(transport, protocol=dpkt.ip.IP_PROTO_TCP, offset=0):
    packet = dpkt.ip.IP(src=CLIENT, dst=SERVER, p=protocol, data=transport)
    packet.offset = offset
    packet.len = 20 + len(bytes(transport))
    return packet


def ipv6(transport, protocol=dpkt.ip.IP_PROTO_TCP, extension=b""):
    payload = extension + bytes(transport)
    packet = dpkt.ip6.IP6(src=CLIENT6, dst=SERVER6, nxt=protocol, hlim=64, plen=len(payload))
    return packet.pack_hdr() + payload


def ethernet(network, ethertype=dpkt.ethernet.ETH_TYPE_IP):
    header = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + struct.pack(">H", ethertype)
    return header + bytes(network)


def tcp_frame(**fields):
    return ethernet(ipv4(tcp_segment(**fields)))


def pcap_file(path, frames, linktype=1, endian="<", nano=False, snaplen=65535):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    fraction = 123456789 if nano else 123456
    content = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype)
    for index, frame in enumerate(frames):
        data = frame[:snaplen]
        content += struct.pack(endian + "IIII", SECONDS + index, fraction, len(data), len(frame))
        content += data
    path.write_bytes(content)
    return path


def block(endian, block_type, body):
    body += b"\x00" * (-len(body) % 4)
    length = len(body) + 12
    return struct.pack(endian + "II", block_type, length) + body + struct.pack(endian + "I", length)


def option(endian, code, value):
    return struct.pack(endian + "HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def section(endian="<"):
    body = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    return block(endian, 0x0A0D0D0A, body)


def interface(endian="<", linktype=1, options=b""):
    if options:
        options += struct.pack(endian + "HH", 0, 0)
    return block(endian, 1, struct.pack(endian + "HHI", linktype, 0, 65535) + options)


def enhanced_packet(frame, ticks, endian="<", interface_id=0, snaplen=65535):
    data = frame[:snaplen]
    header = struct.pack(endian + "IIIII", interface_id, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(frame))
    return block(endian, 6, header + data)


def read_one(path):
    rows = list(read_packets(path))
    assert len(rows) == 1
    return rows[0]


def test_tcp_syn_fills_every_column(tmp_path):
    row = read_one(pcap_file(tmp_path / "syn.pcap", [tcp_frame(seq=123456789)]))
    assert row == {
        "timestamp": pytest.approx(SECONDS + 0.123456, abs=1e-6),
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "src_port": 51000,
        "dst_port": 443,
        "protocol": "TCP",
        "length": 54,
        "payload_len": 0,
        "tcp_flags": "S",
        "seq": 123456789,
        "ack": 0,
    }


@pytest.mark.parametrize(
    "flags, letters",
    [
        (dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, "SA"),
        (dpkt.tcp.TH_ACK, "A"),
        (dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, "FA"),
        (dpkt.tcp.TH_RST, "R"),
        (dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, "PA"),
        (dpkt.tcp.TH_URG | dpkt.tcp.TH_ECE | dpkt.tcp.TH_CWR, "UEC"),
        (0, ""),
    ],
)
def test_tcp_flag_letters(flags, letters):
    assert tcp_flags(flags) == letters


def test_tcp_data_payload_and_raw_sequence_numbers(tmp_path):
    frame = tcp_frame(flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, payload=b"x" * 500, seq=4000000000, ack=77)
    row = read_one(pcap_file(tmp_path / "data.pcap", [frame]))
    assert row["length"] == 554
    assert row["payload_len"] == 500
    assert row["tcp_flags"] == "PA"
    assert row["seq"] == 4000000000
    assert row["ack"] == 77


def test_udp_ignores_ethernet_padding(tmp_path):
    frame = ethernet(ipv4(udp_datagram(b"abc"), dpkt.ip.IP_PROTO_UDP)) + b"\x00" * 15
    row = read_one(pcap_file(tmp_path / "udp.pcap", [frame]))
    assert row["protocol"] == "UDP"
    assert (row["src_port"], row["dst_port"]) == (53000, 53)
    assert row["payload_len"] == 3
    assert row["length"] == 60
    assert row["tcp_flags"] is None
    assert row["seq"] is None


def test_icmp_has_no_ports(tmp_path):
    echo = dpkt.icmp.ICMP(type=8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"ping"))
    row = read_one(pcap_file(tmp_path / "icmp.pcap", [ethernet(ipv4(echo, dpkt.ip.IP_PROTO_ICMP))]))
    assert row["protocol"] == "ICMP"
    assert row["src_port"] is None
    assert row["dst_port"] is None
    assert row["payload_len"] == 0


def test_icmpv6_is_icmp(tmp_path):
    echo = dpkt.icmp6.ICMP6(type=128, data=b"\x00\x01\x00\x01ping")
    frame = ethernet(ipv6(echo, dpkt.ip.IP_PROTO_ICMP6), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "icmp6.pcap", [frame]))
    assert row["protocol"] == "ICMP"
    assert row["src_ip"] == "2001:db8::1"
    assert row["dst_ip"] == "2001:db8::2"


def test_tcp_over_ipv6(tmp_path):
    frame = ethernet(ipv6(tcp_segment(payload=b"y" * 100)), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "tcp6.pcap", [frame]))
    assert row["protocol"] == "TCP"
    assert row["src_ip"] == "2001:db8::1"
    assert row["dst_port"] == 443
    assert row["payload_len"] == 100


def test_ipv6_extension_header_is_not_payload(tmp_path):
    hop_by_hop = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + b"\x01\x04\x00\x00\x00\x00"
    frame = ethernet(ipv6(tcp_segment(payload=b"z" * 10), 0, hop_by_hop), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "ext6.pcap", [frame]))
    assert row["protocol"] == "TCP"
    assert row["payload_len"] == 10


def test_arp_is_other_without_addresses(tmp_path):
    arp = dpkt.arp.ARP(spa=CLIENT, tpa=SERVER)
    row = read_one(pcap_file(tmp_path / "arp.pcap", [ethernet(arp, dpkt.ethernet.ETH_TYPE_ARP)]))
    assert row["protocol"] == "OTHER"
    assert row["src_ip"] is None
    assert row["payload_len"] == 0
    assert row["length"] == 42


def test_other_ip_protocol_keeps_addresses(tmp_path):
    frame = ethernet(ipv4(b"\x00" * 8, protocol=47))
    row = read_one(pcap_file(tmp_path / "gre.pcap", [frame]))
    assert row["protocol"] == "OTHER"
    assert row["src_ip"] == "192.168.1.10"
    assert row["src_port"] is None
    assert row["payload_len"] == 0


def test_vlan_tagged_frame(tmp_path):
    segment = bytes(ipv4(tcp_segment()))
    frame = b"\x00" * 12 + b"\x81\x00\x00\x0a\x08\x00" + segment
    row = read_one(pcap_file(tmp_path / "vlan.pcap", [frame]))
    assert row["protocol"] == "TCP"
    assert row["dst_ip"] == "93.184.216.34"


def test_linux_cooked_capture(tmp_path):
    header = struct.pack(">HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800)
    row = read_one(pcap_file(tmp_path / "sll.pcap", [header + bytes(ipv4(tcp_segment()))], linktype=113))
    assert row["protocol"] == "TCP"
    assert row["src_port"] == 51000


def test_linux_cooked_capture_v2(tmp_path):
    header = struct.pack(">HHiHBB8s", 0x0800, 0, 1, 1, 0, 6, b"\x00" * 8)
    row = read_one(pcap_file(tmp_path / "sll2.pcap", [header + bytes(ipv4(tcp_segment()))], linktype=276))
    assert row["protocol"] == "TCP"
    assert row["src_port"] == 51000


def test_bsd_loopback(tmp_path):
    frame = struct.pack("<I", 2) + bytes(ipv4(udp_datagram(), dpkt.ip.IP_PROTO_UDP))
    row = read_one(pcap_file(tmp_path / "null.pcap", [frame], linktype=0))
    assert row["protocol"] == "UDP"


@pytest.mark.parametrize("linktype", [101, 228])
def test_raw_ipv4(tmp_path, linktype):
    row = read_one(pcap_file(tmp_path / "raw.pcap", [bytes(ipv4(tcp_segment()))], linktype=linktype))
    assert row["protocol"] == "TCP"
    assert row["length"] == 40


def test_raw_ipv6(tmp_path):
    row = read_one(pcap_file(tmp_path / "raw6.pcap", [ipv6(tcp_segment())], linktype=229))
    assert row["src_ip"] == "2001:db8::1"
    assert row["protocol"] == "TCP"


@pytest.mark.parametrize("frame", [b"", b"\x00" * 30])
def test_raw_without_ip_version_is_other(tmp_path, frame):
    row = read_one(pcap_file(tmp_path / "raw.pcap", [frame], linktype=101))
    assert row["protocol"] == "OTHER"


def test_unknown_linktype_is_other(tmp_path):
    row = read_one(pcap_file(tmp_path / "wifi.pcap", [tcp_frame()], linktype=105))
    assert row["protocol"] == "OTHER"
    assert row["length"] == 54


def test_truncated_capture_keeps_original_sizes(tmp_path):
    frame = tcp_frame(flags=dpkt.tcp.TH_ACK, payload=b"x" * 1400, seq=555, ack=666)
    row = read_one(pcap_file(tmp_path / "snap64.pcap", [frame], snaplen=64))
    assert row["length"] == 1454
    assert row["payload_len"] == 1400
    assert row["seq"] == 555
    assert row["ack"] == 666


def test_truncated_udp_keeps_payload_size(tmp_path):
    frame = ethernet(ipv4(udp_datagram(b"d" * 1000), dpkt.ip.IP_PROTO_UDP))
    row = read_one(pcap_file(tmp_path / "udp64.pcap", [frame], snaplen=64))
    assert row["payload_len"] == 1000
    assert row["dst_port"] == 53


@pytest.mark.parametrize(
    "captured, ports, sequence",
    [
        (34, (None, None), None),
        (37, (None, None), None),
        (38, (51000, 443), None),
        (47, (51000, 443), None),
        (48, (51000, 443), 555),
        (53, (51000, 443), 555),
    ],
)
def test_cut_inside_tcp_header(tmp_path, captured, ports, sequence):
    frame = tcp_frame(flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, payload=b"x" * 100, seq=555, ack=666)
    row = read_one(pcap_file(tmp_path / "cut.pcap", [frame], snaplen=captured))
    assert row["protocol"] == "TCP"
    assert row["src_ip"] == "192.168.1.10"
    assert (row["src_port"], row["dst_port"]) == ports
    assert row["seq"] == sequence
    assert row["ack"] == (666 if sequence else None)
    assert row["tcp_flags"] == ("PA" if sequence else None)
    assert row["payload_len"] == (100 if sequence else None)
    assert row["length"] == 154


@pytest.mark.parametrize(
    "captured, ports, payload",
    [
        (36, (None, None), None),
        (38, (53000, 53), None),
        (40, (53000, 53), 100),
    ],
)
def test_cut_inside_udp_header(tmp_path, captured, ports, payload):
    frame = ethernet(ipv4(udp_datagram(b"d" * 100), dpkt.ip.IP_PROTO_UDP))
    row = read_one(pcap_file(tmp_path / "cut.pcap", [frame], snaplen=captured))
    assert row["protocol"] == "UDP"
    assert (row["src_port"], row["dst_port"]) == ports
    assert row["payload_len"] == payload


def test_cut_inside_ipv6_tcp_header(tmp_path):
    frame = ethernet(ipv6(tcp_segment(payload=b"y" * 300)), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "cut6.pcap", [frame], snaplen=64))
    assert (row["src_port"], row["dst_port"]) == (51000, 443)
    assert row["seq"] is None
    assert row["payload_len"] is None


def test_cut_inside_link_header():
    row = parse_packet(1.0, 60, 1, b"\x00" * 10)
    assert row["protocol"] == "OTHER"
    assert row["length"] == 60


def test_cut_inside_cooked_header():
    assert parse_packet(1.0, 60, 113, b"\x00" * 5)["protocol"] == "OTHER"


def test_later_ipv4_fragment_has_no_ports(tmp_path):
    frame = ethernet(ipv4(b"\x00" * 40, offset=1480))
    row = read_one(pcap_file(tmp_path / "fragment.pcap", [frame]))
    assert row["protocol"] == "TCP"
    assert row["src_port"] is None
    assert row["payload_len"] is None


@pytest.mark.parametrize(
    "captured, protocol, source, destination",
    [
        (14, "OTHER", None, None),
        (23, "OTHER", None, None),
        (24, "TCP", None, None),
        (30, "TCP", "192.168.1.10", None),
        (34, "TCP", "192.168.1.10", "93.184.216.34"),
    ],
)
def test_cut_inside_ipv4_header(tmp_path, captured, protocol, source, destination):
    row = read_one(pcap_file(tmp_path / "cut.pcap", [tcp_frame(payload=b"x" * 100)], snaplen=captured))
    assert (row["protocol"], row["src_ip"], row["dst_ip"]) == (protocol, source, destination)
    assert row["src_port"] is None
    assert row["length"] == 154


@pytest.mark.parametrize(
    "captured, protocol, source, destination",
    [
        (20, "OTHER", None, None),
        (21, "TCP", None, None),
        (38, "TCP", "2001:db8::1", None),
        (54, "TCP", "2001:db8::1", "2001:db8::2"),
    ],
)
def test_cut_inside_ipv6_header(tmp_path, captured, protocol, source, destination):
    frame = ethernet(ipv6(tcp_segment(payload=b"y" * 100)), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "cut6.pcap", [frame], snaplen=captured))
    assert (row["protocol"], row["src_ip"], row["dst_ip"]) == (protocol, source, destination)
    assert row["src_port"] is None
    assert row["payload_len"] == (0 if protocol == "OTHER" else None)


@pytest.mark.parametrize("captured", [54, 55, 61])
def test_cut_inside_ipv6_extension_header(tmp_path, captured):
    hop_by_hop = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + b"\x01\x04\x00\x00\x00\x00"
    frame = ethernet(ipv6(tcp_segment(), 0, hop_by_hop), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "ext.pcap", [frame], snaplen=captured))
    assert row["protocol"] == "OTHER"
    assert row["dst_ip"] == "2001:db8::2"
    assert row["payload_len"] == 0


def test_ipv6_authentication_header(tmp_path):
    authentication = bytes([dpkt.ip.IP_PROTO_UDP, 1]) + b"\x00" * 10
    frame = ethernet(ipv6(udp_datagram(b"abcd"), 51, authentication), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "ah.pcap", [frame]))
    assert row["protocol"] == "UDP"
    assert row["dst_port"] == 53
    assert row["payload_len"] == 4


def test_bsd_loopback_big_endian_ipv6(tmp_path):
    frame = struct.pack(">I", 30) + ipv6(tcp_segment())
    row = read_one(pcap_file(tmp_path / "null6.pcap", [frame], linktype=0))
    assert row["protocol"] == "TCP"
    assert row["src_ip"] == "2001:db8::1"


def test_ethernet_cut_inside_vlan_tag():
    assert parse_packet(1.0, 60, 1, b"\x00" * 12 + b"\x81\x00\x00")["protocol"] == "OTHER"


def test_later_ipv6_fragment_has_no_ports(tmp_path):
    fragment = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + struct.pack(">HI", 1480 | 1, 7)
    frame = ethernet(ipv6(b"\x00" * 40, 44, fragment), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "fragment6.pcap", [frame]))
    assert row["protocol"] == "TCP"
    assert row["src_port"] is None
    assert row["payload_len"] is None


def test_first_ipv6_fragment_has_ports_but_unknown_payload(tmp_path):
    fragment = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + struct.pack(">HI", 1, 7)
    frame = ethernet(ipv6(tcp_segment(seq=9), 44, fragment), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "fragment6.pcap", [frame]))
    assert row["protocol"] == "TCP"
    assert row["src_port"] == 51000
    assert row["seq"] == 9
    assert row["payload_len"] is None


def test_unfragmented_ipv6_fragment_header_has_ports(tmp_path):
    fragment = bytes([dpkt.ip.IP_PROTO_TCP, 0]) + struct.pack(">HI", 0, 7)
    frame = ethernet(ipv6(tcp_segment(), 44, fragment), dpkt.ethernet.ETH_TYPE_IP6)
    row = read_one(pcap_file(tmp_path / "atomic6.pcap", [frame]))
    assert row["src_port"] == 51000


@pytest.mark.parametrize(
    "transport, protocol",
    [
        (tcp_segment(payload=b"a" * 100, seq=9), dpkt.ip.IP_PROTO_TCP),
        (udp_datagram(b"b" * 100), dpkt.ip.IP_PROTO_UDP),
    ],
)
def test_first_ipv4_fragment_has_ports_but_unknown_payload(tmp_path, transport, protocol):
    packet = ipv4(transport, protocol)
    packet.mf = 1
    row = read_one(pcap_file(tmp_path / "fragment.pcap", [ethernet(packet)]))
    assert row["src_ip"] == "192.168.1.10"
    assert row["src_port"] in (51000, 53000)
    assert row["payload_len"] is None
    assert row["seq"] == (9 if protocol == dpkt.ip.IP_PROTO_TCP else None)


def test_big_endian_pcap(tmp_path):
    row = read_one(pcap_file(tmp_path / "be.pcap", [tcp_frame()], endian=">"))
    assert row["timestamp"] == pytest.approx(SECONDS + 0.123456, abs=1e-6)
    assert row["protocol"] == "TCP"


def test_nanosecond_pcap(tmp_path):
    row = read_one(pcap_file(tmp_path / "nano.pcap", [tcp_frame()], nano=True))
    assert row["timestamp"] == pytest.approx(SECONDS + 0.123456789, abs=1e-6)


def test_packets_keep_file_order(tmp_path):
    frames = [tcp_frame(seq=1), tcp_frame(seq=2), tcp_frame(seq=3)]
    rows = list(read_packets(pcap_file(tmp_path / "three.pcap", frames)))
    assert [row["seq"] for row in rows] == [1, 2, 3]
    assert [int(row["timestamp"]) for row in rows] == [SECONDS, SECONDS + 1, SECONDS + 2]


def test_empty_pcap(tmp_path):
    assert list(read_packets(pcap_file(tmp_path / "empty.pcap", []))) == []


def test_pcap_cut_in_record_header(tmp_path):
    path = pcap_file(tmp_path / "cut.pcap", [tcp_frame()])
    path.write_bytes(path.read_bytes() + b"\x00" * 7)
    assert len(list(read_packets(path))) == 1


def test_pcap_cut_in_packet_data(tmp_path):
    path = pcap_file(tmp_path / "cut.pcap", [tcp_frame(), tcp_frame()])
    path.write_bytes(path.read_bytes()[:-10])
    assert len(list(read_packets(path))) == 1


def test_not_a_capture(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_bytes(b"hello world")
    with pytest.raises(ValueError):
        list(read_packets(path))


def test_pcapng_default_resolution(tmp_path):
    ticks = SECONDS * 1_000_000 + 123456
    path = tmp_path / "capture.pcapng"
    path.write_bytes(section() + interface() + enhanced_packet(tcp_frame(), ticks))
    row = read_one(path)
    assert row["timestamp"] == pytest.approx(SECONDS + 0.123456, abs=1e-6)
    assert row["protocol"] == "TCP"
    assert row["length"] == 54


def test_pcapng_nanosecond_resolution_and_offset(tmp_path):
    options = option("<", 9, b"\x09") + option("<", 14, struct.pack("<q", 100))
    ticks = 5 * 1_000_000_000 + 250_000_000
    path = tmp_path / "nano.pcapng"
    path.write_bytes(section() + interface(options=options) + enhanced_packet(tcp_frame(), ticks))
    assert read_one(path)["timestamp"] == pytest.approx(105.25)


def test_pcapng_power_of_two_resolution(tmp_path):
    options = option("<", 2, b"eth0") + option("<", 9, bytes([0x80 | 10]))
    path = tmp_path / "binary.pcapng"
    path.write_bytes(section() + interface(options=options) + enhanced_packet(tcp_frame(), 3 * 1024 + 512))
    assert read_one(path)["timestamp"] == pytest.approx(3.5)


def test_pcapng_big_endian(tmp_path):
    path = tmp_path / "be.pcapng"
    path.write_bytes(section(">") + interface(">") + enhanced_packet(tcp_frame(), 2_000_000, ">"))
    row = read_one(path)
    assert row["timestamp"] == pytest.approx(2.0)
    assert row["protocol"] == "TCP"


def test_pcapng_several_interfaces_and_sections(tmp_path):
    raw = bytes(ipv4(udp_datagram(), dpkt.ip.IP_PROTO_UDP))
    content = section() + interface() + interface(linktype=101)
    content += enhanced_packet(tcp_frame(), 1_000_000) + enhanced_packet(raw, 2_000_000, interface_id=1)
    content += section(">") + interface(">", linktype=101) + enhanced_packet(raw, 3_000_000, ">")
    path = tmp_path / "multi.pcapng"
    path.write_bytes(content)
    rows = list(read_packets(path))
    assert [row["protocol"] for row in rows] == ["TCP", "UDP", "UDP"]
    assert [row["timestamp"] for row in rows] == pytest.approx([1.0, 2.0, 3.0])


def test_pcapng_skips_other_blocks(tmp_path):
    name_resolution = block("<", 4, struct.pack("<HH", 0, 0))
    path = tmp_path / "blocks.pcapng"
    path.write_bytes(section() + interface() + name_resolution + enhanced_packet(tcp_frame(), 1_000_000))
    assert read_one(path)["protocol"] == "TCP"


def test_pcapng_truncated_capture(tmp_path):
    frame = tcp_frame(flags=dpkt.tcp.TH_ACK, payload=b"x" * 1000)
    path = tmp_path / "snap.pcapng"
    path.write_bytes(section() + interface() + enhanced_packet(frame, 1_000_000, snaplen=64))
    row = read_one(path)
    assert row["length"] == 1054
    assert row["payload_len"] == 1000


def test_pcapng_cut_in_block(tmp_path):
    content = section() + interface() + enhanced_packet(tcp_frame(), 1_000_000)
    path = tmp_path / "cut.pcapng"
    path.write_bytes(content + enhanced_packet(tcp_frame(), 2_000_000)[:-20])
    assert len(list(read_packets(path))) == 1
