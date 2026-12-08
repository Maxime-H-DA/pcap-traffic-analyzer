import json
from pathlib import Path

import pandas as pd


FLOW = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol"]


def stats(values):
    values = values.dropna()
    if values.empty:
        return {"mean": None, "min": None, "max": None, "percentiles": {}}
    return {
        "mean": float(values.mean()),
        "min": float(values.min()),
        "max": float(values.max()),
        "percentiles": {f"p{p}": float(values.quantile(p / 100)) for p in (50, 95, 99)},
    }


def calculate_metrics(path):
    packets = pd.read_csv(path)
    if packets.empty:
        raise ValueError(f"No packets found in {path}")
    numeric = ["timestamp", "length", "payload_len", "src_port", "dst_port", "seq", "ack"]
    packets[numeric] = packets[numeric].apply(pd.to_numeric, errors="coerce")
    packets = packets.sort_values("timestamp")
    packets["payload_len"] = packets.payload_len.fillna(0)

    protocol = packets.groupby("protocol", dropna=False).length.agg(["count", "sum"])
    total_bytes = protocol["sum"].sum()
    traffic = [{
        "protocol": str(name), "packets": int(row["count"]), "bytes": int(row["sum"]),
        "share_pct": float(row["sum"] / total_bytes * 100) if total_bytes else 0,
    } for name, row in protocol.iterrows()]

    flows = packets.groupby(FLOW, dropna=False)
    flow_duration = flows.timestamp.max() - flows.timestamp.min()
    flow_rate = (flows.payload_len.sum() * 8 / flow_duration).dropna()
    flow_rate = flow_rate[flow_duration > 0]
    iat = flows.timestamp.diff().dropna()

    tcp = packets[packets.protocol == "TCP"].copy()
    flags = tcp.tcp_flags.fillna("")
    syn = tcp[flags.str.contains("S") & ~flags.str.contains("A")]
    syn = syn.dropna(subset=["timestamp", "seq"]).drop_duplicates(FLOW + ["seq"]).copy()
    syn["key"] = list(zip(
        syn.dst_ip, syn.src_ip, syn.dst_port, syn.src_port, (syn.seq + 1) % (2 ** 32)
    ))
    syn = syn.rename(columns={"timestamp": "syn_time"})

    ack = tcp[flags.str.contains("S") & flags.str.contains("A")]
    ack = ack.dropna(subset=["timestamp", "ack"]).copy()
    ack["key"] = list(zip(ack.src_ip, ack.dst_ip, ack.src_port, ack.dst_port, ack.ack))
    ack = ack[["timestamp", "key"]].rename(columns={"timestamp": "ack_time"})
    rtt = syn.merge(ack, on="key")
    rtt = rtt[rtt.ack_time >= rtt.syn_time].drop_duplicates(FLOW + ["seq"])
    rtt = (rtt.ack_time - rtt.syn_time) * 1000

    tcp["seq_len"] = (
        tcp.payload_len.fillna(0)
        + tcp.tcp_flags.fillna("").str.contains("S").astype(int)
        + tcp.tcp_flags.fillna("").str.contains("F").astype(int)
    )
    segments = tcp.dropna(subset=["seq"])
    segments = segments[segments.seq_len > 0]
    retransmissions = int(segments.duplicated(FLOW + ["seq", "seq_len"]).sum())

    payload = stats(packets.payload_len)
    return {
        "protocol_mix": {
            "packet_counts": packets.protocol.value_counts().to_dict(),
            "traffic_by_bytes": traffic,
        },
        "throughput": {
            "capture_average_bps": float(packets.payload_len.sum() * 8 / (packets.timestamp.max() - packets.timestamp.min()))
            if packets.timestamp.max() > packets.timestamp.min() else 0,
            "mean_per_flow_bps": stats(flow_rate)["mean"],
        },
        "packet_size": {
            "mean_payload_bytes": payload["mean"],
            "min_payload_bytes": payload["min"],
            "max_payload_bytes": payload["max"],
            "percentiles": payload["percentiles"],
        },
        "inter_arrival_seconds": stats(iat),
        "flow_duration_seconds": stats(flow_duration),
        "rtt_handshake_ms": {**stats(rtt), "median": float(rtt.median()) if not rtt.empty else None},
        "retransmissions": {
            "segment_count": len(segments),
            "retransmission_count": retransmissions,
            "percentage": retransmissions / len(segments) * 100 if len(segments) else 0,
        },
    }


def flatten_metrics(metrics):
    flat = {}
    counts = metrics.get("protocol_mix", {}).get("packet_counts", {})
    traffic = metrics.get("protocol_mix", {}).get("traffic_by_bytes", [])
    total_packets, total_bytes = sum(counts.values()), sum(row["bytes"] for row in traffic)
    for protocol in ("TCP", "UDP", "ICMP", "OTHER"):
        packets = counts.get(protocol, 0)
        byte_count = next((row["bytes"] for row in traffic if row["protocol"] == protocol), 0)
        flat.update({
            f"protocol.{protocol}.packet_count": packets,
            f"protocol.{protocol}.byte_count": byte_count,
            f"protocol.{protocol}.packet_share_pct": packets / total_packets * 100 if total_packets else 0,
            f"protocol.{protocol}.byte_share_pct": byte_count / total_bytes * 100 if total_bytes else 0,
        })
    for section, values in metrics.items():
        if section == "protocol_mix" or not isinstance(values, dict):
            continue
        for name, value in values.items():
            if isinstance(value, dict):
                flat.update({f"{section}.{key}": item for key, item in value.items()})
            elif isinstance(value, (int, float)) or value is None:
                flat[f"{section}.{name}"] = value
    return flat


def write_metrics(metrics, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(metrics, indent=2, allow_nan=False) + "\n", encoding="utf-8")
