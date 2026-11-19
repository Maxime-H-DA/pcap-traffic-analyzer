import socket
import struct

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAPNG_LITTLE_ENDIAN = b"\x4d\x3c\x2b\x1a"
BLOCK_INTERFACE = 1
BLOCK_ENHANCED_PACKET = 6
OPTION_END = 0
OPTION_TS_RESOLUTION = 9
OPTION_TS_OFFSET = 14

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = (12, 14, 101, 228, 229)
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
VLAN_TAGS = {0x8100, 0x88A8, 0x9100}
NULL_FAMILIES = {2: ETHERTYPE_IPV4, 24: ETHERTYPE_IPV6, 28: ETHERTYPE_IPV6, 30: ETHERTYPE_IPV6}
IP_VERSIONS = {4: ETHERTYPE_IPV4, 6: ETHERTYPE_IPV6}

PROTOCOLS = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMP"}
IPV6_FRAGMENT = 44
IPV6_AUTHENTICATION = 51
IPV6_EXTENSIONS = {0, 43, IPV6_FRAGMENT, IPV6_AUTHENTICATION, 60, 135}
TCP_FLAG_LETTERS = (
    (0x01, "F"),
    (0x02, "S"),
    (0x04, "R"),
    (0x08, "P"),
    (0x10, "A"),
    (0x20, "U"),
    (0x40, "E"),
    (0x80, "C"),
)


def read_packets(path):
    for timestamp, length, linktype, data in read_records(path):
        yield parse_packet(timestamp, length, linktype, data)


def read_records(path):
    with open(path, "rb") as capture:
        magic = capture.read(4)
        if magic in PCAP_MAGICS:
            yield from pcap_records(capture, *PCAP_MAGICS[magic])
        elif magic == PCAPNG_MAGIC:
            capture.seek(0)
            yield from pcapng_records(capture)
        else:
            raise ValueError(f"{path} is not a pcap or pcapng file")


def pcap_records(capture, endian, divisor):
    linktype = struct.unpack(endian + "16xI", capture.read(20))[0] & 0xFFFF
    while True:
        header = capture.read(16)
        if len(header) < 16:
            return
        seconds, fraction, captured, length = struct.unpack(endian + "IIII", header)
        data = capture.read(captured)
        if len(data) < captured:
            return
        yield seconds + fraction / divisor, length, linktype, data


def pcapng_records(capture):
    endian = "<"
    interfaces = []
    while True:
        header = capture.read(8)
        if len(header) < 8:
            return
        if header[:4] == PCAPNG_MAGIC:
            byte_order = capture.read(4)
            endian = "<" if byte_order == PCAPNG_LITTLE_ENDIAN else ">"
            block_length = struct.unpack(endian + "I", header[4:])[0]
            capture.read(block_length - 12)
            interfaces = []
            continue
        block_type, block_length = struct.unpack(endian + "II", header)
        body = capture.read(block_length - 8)
        if len(body) < block_length - 8:
            return
        if block_type == BLOCK_INTERFACE:
            interfaces.append(parse_interface(body, endian))
        elif block_type == BLOCK_ENHANCED_PACKET:
            interface, high, low, captured, length = struct.unpack(endian + "IIIII", body[:20])
            linktype, divisor, offset = interfaces[interface]
            timestamp = offset + ((high << 32) | low) / divisor
            yield timestamp, length, linktype, body[20:20 + captured]


def parse_interface(body, endian):
    linktype = struct.unpack(endian + "H", body[:2])[0]
    divisor = 1e6
    offset = 0
    options = body[8:-4]
    position = 0
    while position + 4 <= len(options):
        code, size = struct.unpack(endian + "HH", options[position:position + 4])
        value = options[position + 4:position + 4 + size]
        if code == OPTION_END:
            break
        if code == OPTION_TS_RESOLUTION:
            base = 2 if value[0] & 0x80 else 10
            divisor = float(base ** (value[0] & 0x7F))
        elif code == OPTION_TS_OFFSET:
            offset = struct.unpack(endian + "q", value)[0]
        position += 4 + (size + 3) // 4 * 4
    return linktype, divisor, offset


def parse_packet(timestamp, length, linktype, data):
    row = {
        "timestamp": timestamp,
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "protocol": "OTHER",
        "length": length,
        "payload_len": 0,
        "tcp_flags": None,
        "seq": None,
        "ack": None,
    }
    ethertype, packet = link_payload(linktype, data)
    if ethertype == ETHERTYPE_IPV4:
        transport, transport_length = add_ipv4(row, packet)
    elif ethertype == ETHERTYPE_IPV6:
        transport, transport_length = add_ipv6(row, packet)
    else:
        return row
    if row["protocol"] in ("TCP", "UDP"):
        row["payload_len"] = None
        if transport is not None:
            add_transport(row, transport, transport_length)
    return row


def link_payload(linktype, data):
    if linktype == LINKTYPE_ETHERNET:
        offset = 12
        while data[offset:offset + 2] and number(data, offset, 2) in VLAN_TAGS:
            offset += 4
        if len(data) < offset + 2:
            return None, b""
        return number(data, offset, 2), data[offset + 2:]
    if linktype == LINKTYPE_LINUX_SLL and len(data) >= 16:
        return number(data, 14, 2), data[16:]
    if linktype == LINKTYPE_LINUX_SLL2 and len(data) >= 20:
        return number(data, 0, 2), data[20:]
    if linktype == LINKTYPE_NULL and len(data) >= 4:
        family = int.from_bytes(data[:4], "little")
        if family > 0xFFFF:
            family = int.from_bytes(data[:4], "big")
        return NULL_FAMILIES.get(family), data[4:]
    if linktype in LINKTYPE_RAW and data:
        return IP_VERSIONS.get(data[0] >> 4), data
    return None, b""


def add_ipv4(row, packet):
    if len(packet) >= 10:
        row["protocol"] = PROTOCOLS.get(packet[9], "OTHER")
    if len(packet) >= 16:
        row["src_ip"] = socket.inet_ntop(socket.AF_INET, packet[12:16])
    if len(packet) >= 20:
        row["dst_ip"] = socket.inet_ntop(socket.AF_INET, packet[16:20])
    header_length = (packet[0] & 0x0F) * 4 if packet else 0
    fragment = number(packet, 6, 2)
    if len(packet) < max(header_length, 20) or fragment & 0x1FFF:
        return None, None
    if fragment & 0x2000:
        return packet[header_length:], None
    return packet[header_length:], number(packet, 2, 2) - header_length


def add_ipv6(row, packet):
    if len(packet) < 7:
        return None, None
    if len(packet) >= 24:
        row["src_ip"] = socket.inet_ntop(socket.AF_INET6, packet[8:24])
    if len(packet) >= 40:
        row["dst_ip"] = socket.inet_ntop(socket.AF_INET6, packet[24:40])
    next_header = packet[6]
    offset = 40
    fragment = 0
    while next_header in IPV6_EXTENSIONS:
        if len(packet) < offset + 2:
            return None, None
        size = extension_size(next_header, packet[offset + 1])
        if len(packet) < offset + size:
            return None, None
        if next_header == IPV6_FRAGMENT:
            fragment = number(packet, offset + 2, 2)
        next_header = packet[offset]
        offset += size
    row["protocol"] = PROTOCOLS.get(next_header, "OTHER")
    if len(packet) < 40 or fragment & 0xFFF8:
        return None, None
    if fragment & 0x0001:
        return packet[offset:], None
    return packet[offset:], number(packet, 4, 2) - (offset - 40)


def extension_size(header, length_field):
    if header == IPV6_FRAGMENT:
        return 8
    if header == IPV6_AUTHENTICATION:
        return (length_field + 2) * 4
    return (length_field + 1) * 8


def add_transport(row, header, transport_length):
    if len(header) >= 4:
        row["src_port"], row["dst_port"] = struct.unpack(">HH", header[:4])
    if row["protocol"] == "TCP" and len(header) >= 14:
        row["seq"], row["ack"], offset_and_flags = struct.unpack(">IIH", header[4:14])
        row["tcp_flags"] = tcp_flags(offset_and_flags)
        if transport_length is not None:
            row["payload_len"] = transport_length - (offset_and_flags >> 12) * 4
    elif row["protocol"] == "UDP" and len(header) >= 6 and transport_length is not None:
        row["payload_len"] = transport_length - 8


def number(data, offset, size):
    return int.from_bytes(data[offset:offset + size], "big")


def tcp_flags(flags):
    return "".join(letter for bit, letter in TCP_FLAG_LETTERS if flags & bit)
