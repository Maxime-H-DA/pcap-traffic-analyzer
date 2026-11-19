import pytest

from pcap_parser.flows import build_flows


def packet(timestamp, src="10.0.0.1", dst="10.0.0.2", sport=51000, dport=443, protocol="TCP", length=60, payload=6):
    return {
        "timestamp": timestamp,
        "src_ip": src,
        "dst_ip": dst,
        "src_port": sport,
        "dst_port": dport,
        "protocol": protocol,
        "length": length,
        "payload_len": payload,
        "tcp_flags": "A" if protocol == "TCP" else None,
        "seq": 1 if protocol == "TCP" else None,
        "ack": 1 if protocol == "TCP" else None,
    }


def reply(timestamp, **fields):
    return packet(timestamp, src="10.0.0.2", dst="10.0.0.1", sport=443, dport=51000, **fields)


def by_source(flows):
    return {(flow["src_ip"], flow["src_port"]): flow for flow in flows}


def test_single_flow_totals():
    flows = build_flows([packet(1.0, length=60, payload=6), packet(2.5, length=1500, payload=1446)])
    assert flows == [
        {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 51000,
            "dst_port": 443,
            "protocol": "TCP",
            "first_seen": 1.0,
            "last_seen": 2.5,
            "duration": 1.5,
            "packets": 2,
            "bytes": 1560,
            "payload_bytes": 1452,
            "unknown_payload_packets": 0,
        }
    ]


def test_each_direction_is_its_own_flow():
    flows = by_source(build_flows([packet(1.0), reply(1.1), packet(1.2), reply(1.3), reply(1.4)]))
    assert flows[("10.0.0.1", 51000)]["packets"] == 2
    assert flows[("10.0.0.2", 443)]["packets"] == 3
    assert flows[("10.0.0.2", 443)]["dst_port"] == 51000


@pytest.mark.parametrize(
    "change",
    [
        {"src": "10.0.0.9"},
        {"dst": "10.0.0.9"},
        {"sport": 51001},
        {"dport": 80},
        {"protocol": "UDP"},
    ],
)
def test_any_key_field_makes_a_new_flow(change):
    assert len(build_flows([packet(1.0), packet(2.0, **change)])) == 2


def test_icmp_flow_has_no_ports():
    flows = build_flows([packet(1.0, sport=None, dport=None, protocol="ICMP", payload=0)] * 3)
    assert len(flows) == 1
    assert flows[0]["src_port"] is None
    assert flows[0]["protocol"] == "ICMP"
    assert flows[0]["packets"] == 3


def test_non_ip_packets_are_not_flows():
    arp = packet(1.0, src=None, dst=None, sport=None, dport=None, protocol="OTHER", payload=0)
    assert build_flows([arp, arp]) == []


def test_other_ip_protocol_is_a_flow():
    gre = packet(1.0, sport=None, dport=None, protocol="OTHER", payload=0)
    assert build_flows([gre])[0]["protocol"] == "OTHER"


def test_unknown_payload_is_counted_apart():
    flows = build_flows([packet(1.0, payload=100), packet(2.0, payload=None), packet(3.0, payload=None)])
    assert flows[0]["payload_bytes"] == 100
    assert flows[0]["unknown_payload_packets"] == 2
    assert flows[0]["packets"] == 3


def test_out_of_order_packets():
    flows = build_flows([packet(5.0), packet(2.0), packet(9.0), packet(3.0)])
    assert flows[0]["first_seen"] == 2.0
    assert flows[0]["last_seen"] == 9.0
    assert flows[0]["duration"] == 7.0


def test_single_packet_flow_has_zero_duration():
    assert build_flows([packet(4.2)])[0]["duration"] == 0.0


def test_no_packets():
    assert build_flows([]) == []


def test_accepts_a_generator():
    assert build_flows(packet(float(index)) for index in range(4))[0]["packets"] == 4
