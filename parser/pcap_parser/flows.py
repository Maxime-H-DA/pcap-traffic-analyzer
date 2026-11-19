FLOW_KEY = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")


def build_flows(rows):
    flows = {}
    for row in rows:
        track_flow(flows, row)
    return finish_flows(flows)


def track_flow(flows, row):
    if row["src_ip"] is None:
        return
    key = tuple(row[field] for field in FLOW_KEY)
    flow = flows.get(key)
    if flow is None:
        flow = flows[key] = new_flow(key, row["timestamp"])
    add_packet(flow, row)


def finish_flows(flows):
    for flow in flows.values():
        flow["duration"] = flow["last_seen"] - flow["first_seen"]
    return list(flows.values())


def new_flow(key, timestamp):
    flow = dict(zip(FLOW_KEY, key))
    flow.update(
        first_seen=timestamp,
        last_seen=timestamp,
        duration=0.0,
        packets=0,
        bytes=0,
        payload_bytes=0,
        unknown_payload_packets=0,
    )
    return flow


def add_packet(flow, row):
    flow["first_seen"] = min(flow["first_seen"], row["timestamp"])
    flow["last_seen"] = max(flow["last_seen"], row["timestamp"])
    flow["packets"] += 1
    flow["bytes"] += row["length"]
    if row["payload_len"] is None:
        flow["unknown_payload_packets"] += 1
    else:
        flow["payload_bytes"] += row["payload_len"]
