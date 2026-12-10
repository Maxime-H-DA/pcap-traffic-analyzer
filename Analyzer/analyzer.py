"""Metrics computed from the packet CSV produced by the parser."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pandas as pd


PACKET_COLUMNS = (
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
)
FLOW_KEY_COLUMNS = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")
TCP_SEQUENCE_MODULUS = 2**32


def load_packets(source: str | Path | pd.DataFrame) -> pd.DataFrame:
    """Load and validate packet data without changing a caller-owned DataFrame."""
    packets = source.copy() if isinstance(source, pd.DataFrame) else pd.read_csv(source)
    missing = sorted(set(PACKET_COLUMNS) - set(packets.columns))
    if missing:
        raise ValueError(f"Missing required packet columns: {', '.join(missing)}")

    for column in ("timestamp", "length", "payload_len", "src_port", "dst_port", "seq", "ack"):
        packets[column] = pd.to_numeric(packets[column], errors="coerce")

    if packets["timestamp"].isna().any():
        raise ValueError("Packet timestamps must be present and numeric.")
    if packets["length"].isna().any():
        raise ValueError("Packet lengths must be present and numeric.")
    if (packets["length"] < 0).any():
        raise ValueError("Packet lengths cannot be negative.")

    return packets.sort_values("timestamp", kind="stable").reset_index(drop=True)


def throughput_series(
    df: pd.DataFrame, window: float = 1.0
) -> pd.Series:
    """Return bits per second per elapsed-time window, including empty windows."""
    if window <= 0 or not math.isfinite(window):
        raise ValueError("window must be a positive finite number.")
    packets = load_packets(df)
    if packets.empty:
        return pd.Series(dtype=float, name="throughput_bps")

    elapsed = packets["timestamp"] - packets["timestamp"].iloc[0]
    bins = (elapsed // window).astype(int)
    totals = packets.assign(_window=bins).groupby("_window")["length"].sum()
    result = totals.reindex(range(int(bins.max()) + 1), fill_value=0) * 8 / window
    result.index.name = "elapsed_window"
    result.name = "throughput_bps"
    return result.astype(float)


def analyze_packets(
    source: str | Path | pd.DataFrame,
    *,
    flow_timeout: float = 60.0,
    throughput_window: float = 1.0,
) -> dict[str, Any]:
    """Compute the analyzer report from packets.csv or an equivalent DataFrame."""
    if flow_timeout <= 0 or not math.isfinite(flow_timeout):
        raise ValueError("flow_timeout must be a positive finite number.")
    if throughput_window <= 0 or not math.isfinite(throughput_window):
        raise ValueError("throughput_window must be a positive finite number.")

    packets = load_packets(source)
    lengths = packets["length"]
    payload_lengths = packets["payload_len"]
    duration = (
        float(packets["timestamp"].iloc[-1] - packets["timestamp"].iloc[0])
        if len(packets) > 1
        else 0.0
    )
    throughput = throughput_series(packets, throughput_window)
    flows, unassigned_flow_packets = _build_flows(packets, flow_timeout)
    flow_rates = [
        flow["bytes"] * 8 / flow["duration"]
        for flow in flows
        if flow["duration"] > 0
    ]
    global_iat = packets["timestamp"].diff().dropna()
    flow_iat = _flow_inter_arrivals(packets)
    handshake_rtt = _handshake_rtts(packets)
    data_ack_rtt = _data_ack_rtts(packets)
    retransmissions = _find_retransmissions(packets)
    protocol_bytes = _protocol_byte_mix(packets)
    tcp_flags = _tcp_flag_counts(packets)
    asymmetry = _traffic_asymmetry(flows)

    return {
        "capture": {
            "packet_count": int(len(packets)),
            "duration_seconds": duration,
            "unknown_payload_packets": int(payload_lengths.isna().sum()),
            "max_packet_length_bytes": _optional_float(lengths.max()),
            "possible_offload_aggregation": bool((lengths > 1500).any()),
            "packets_without_flow_endpoints": unassigned_flow_packets,
            "flow_timeout_seconds": float(flow_timeout),
        },
        "protocol_mix": {
            "packet_counts": _counts(packets["protocol"].map(_normalized_protocol)),
            "traffic_by_bytes": protocol_bytes,
        },
        "throughput": {
            "capture_average_bps": (
                float(lengths.sum() * 8 / duration) if duration > 0 else None
            ),
            "mean_per_flow_bps": _mean_or_none(flow_rates),
            "min_per_flow_bps": min(flow_rates) if flow_rates else None,
            "max_per_flow_bps": max(flow_rates) if flow_rates else None,
            "window_seconds": float(throughput_window),
            "time_series": [
                {"elapsed_seconds": float(index * throughput_window), "bps": float(value)}
                for index, value in throughput.items()
            ],
        },
        "packet_size": {
            "mean_bytes": _optional_float(lengths.mean()),
            "min_bytes": _optional_float(lengths.min()),
            "max_bytes": _optional_float(lengths.max()),
            "distribution": _counts(lengths),
            "mean_payload_bytes": _optional_float(payload_lengths.mean()),
            "min_payload_bytes": _optional_float(payload_lengths.min()),
            "max_payload_bytes": _optional_float(payload_lengths.max()),
            "payload_distribution": _counts(payload_lengths.dropna()),
            "unknown_payload_count": int(payload_lengths.isna().sum()),
        },
        "inter_arrival_seconds": {
            **_describe(global_iat),
            "samples": [float(value) for value in global_iat],
        },
        "inter_arrival_by_flow_seconds": {
            **_describe(flow_iat),
            "samples": [float(value) for value in flow_iat],
        },
        "flow_duration_seconds": _describe(
            pd.Series([flow["duration"] for flow in flows], dtype=float)
        ),
        "flows": flows,
        "rtt_handshake_ms": handshake_rtt,
        "rtt_data_ack_ms": data_ack_rtt,
        "retransmissions": retransmissions,
        "tcp_flags": tcp_flags,
        "traffic_asymmetry": asymmetry,
    }


def write_metrics(report: dict[str, Any], destination: str | Path) -> None:
    """Write an analyzer report as UTF-8 JSON."""
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as output:
        json.dump(report, output, ensure_ascii=False, indent=2, allow_nan=False)


def _describe(values: pd.Series) -> dict[str, Any]:
    values = pd.to_numeric(values, errors="coerce").dropna()
    return {
        "n": int(len(values)),
        "mean": _optional_float(values.mean()),
        "median": _optional_float(values.median()),
        "p95": _optional_float(values.quantile(0.95)) if len(values) else None,
        "min": _optional_float(values.min()),
        "max": _optional_float(values.max()),
    }


def _counts(values: pd.Series) -> dict[str, int]:
    return {str(key): int(count) for key, count in values.value_counts(dropna=True).sort_index().items()}


def _optional_float(value: Any) -> float | None:
    if pd.isna(value):
        return None
    return float(value)


def _mean_or_none(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def _normalized_protocol(value: Any) -> str:
    return str(value) if pd.notna(value) else "UNKNOWN"


def _endpoint(ip: Any, port: Any) -> tuple[str, int | None]:
    return str(ip), int(port) if pd.notna(port) else None


def _endpoint_sort_key(endpoint: tuple[str, int | None]) -> tuple[str, int]:
    return endpoint[0], endpoint[1] if endpoint[1] is not None else -1


def _build_flows(
    packets: pd.DataFrame, timeout: float
) -> tuple[list[dict[str, Any]], int]:
    active: dict[tuple[Any, ...], dict[str, Any]] = {}
    flows: list[dict[str, Any]] = []
    unassigned = 0

    for row in packets.to_dict(orient="records"):
        if pd.isna(row["src_ip"]) or pd.isna(row["dst_ip"]):
            unassigned += 1
            continue

        source = _endpoint(row["src_ip"], row["src_port"])
        destination = _endpoint(row["dst_ip"], row["dst_port"])
        if _endpoint_sort_key(source) <= _endpoint_sort_key(destination):
            endpoint_a, endpoint_b, direction = source, destination, "A_to_B"
        else:
            endpoint_a, endpoint_b, direction = destination, source, "B_to_A"
        protocol = _normalized_protocol(row["protocol"])
        key = (protocol, endpoint_a, endpoint_b)
        timestamp = float(row["timestamp"])
        flow = active.get(key)
        if flow is None or timestamp - flow["last_seen"] > timeout:
            flow = _new_flow(protocol, endpoint_a, endpoint_b, timestamp)
            flows.append(flow)
            active[key] = flow

        flow["last_seen"] = timestamp
        flow["duration"] = timestamp - flow["first_seen"]
        flow["packets"] += 1
        flow["bytes"] += int(row["length"])
        flow[f"{direction}_packets"] += 1
        flow[f"{direction}_bytes"] += int(row["length"])
        if pd.isna(row["payload_len"]):
            flow["unknown_payload_packets"] += 1
        else:
            flow["payload_bytes"] += int(row["payload_len"])

    for flow_id, flow in enumerate(flows):
        flow["flow_id"] = flow_id
    return flows, unassigned


def _new_flow(
    protocol: str,
    endpoint_a: tuple[str, int | None],
    endpoint_b: tuple[str, int | None],
    timestamp: float,
) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "endpoint_a_ip": endpoint_a[0],
        "endpoint_a_port": endpoint_a[1],
        "endpoint_b_ip": endpoint_b[0],
        "endpoint_b_port": endpoint_b[1],
        "first_seen": timestamp,
        "last_seen": timestamp,
        "duration": 0.0,
        "packets": 0,
        "bytes": 0,
        "payload_bytes": 0,
        "unknown_payload_packets": 0,
        "A_to_B_packets": 0,
        "A_to_B_bytes": 0,
        "B_to_A_packets": 0,
        "B_to_A_bytes": 0,
    }


def _flow_inter_arrivals(packets: pd.DataFrame) -> pd.Series:
    if packets.empty:
        return pd.Series(dtype=float)
    return (
        packets.groupby(list(FLOW_KEY_COLUMNS), dropna=False, sort=False)["timestamp"]
        .diff()
        .dropna()
    )


def _tcp_packets(packets: pd.DataFrame) -> pd.DataFrame:
    return packets.loc[packets["protocol"].astype("string").str.upper().eq("TCP")].copy()


def _flags(row: dict[str, Any]) -> str:
    value = row.get("tcp_flags")
    return str(value).upper() if pd.notna(value) else ""


def _direction_key(row: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(row.get(field) for field in FLOW_KEY_COLUMNS)


def _reverse_key(row: dict[str, Any]) -> tuple[Any, ...]:
    return (
        row.get("dst_ip"),
        row.get("src_ip"),
        row.get("dst_port"),
        row.get("src_port"),
        row.get("protocol"),
    )


def _rtt_result(samples: list[float]) -> dict[str, Any]:
    values = pd.Series(samples, dtype=float)
    return {**_describe(values), "samples": samples}


def _handshake_rtts(packets: pd.DataFrame) -> dict[str, Any]:
    tcp = _tcp_packets(packets)
    rows = tcp.to_dict(orient="records")
    syns: dict[tuple[tuple[Any, ...], int], dict[str, Any]] = {}
    syn_acks = []
    for row in rows:
        flags = _flags(row)
        if "S" not in flags or pd.isna(row["seq"]):
            continue
        if "A" not in flags:
            syns.setdefault((_direction_key(row), int(row["seq"])), row)
        elif not pd.isna(row["ack"]):
            syn_acks.append(row)

    samples = []
    for (direction, sequence), syn in syns.items():
        expected_ack = (sequence + 1) % TCP_SEQUENCE_MODULUS
        candidates = [
            row for row in syn_acks
            if _reverse_key(row) == direction
            and int(row["ack"]) % TCP_SEQUENCE_MODULUS == expected_ack
            and float(row["timestamp"]) >= float(syn["timestamp"])
        ]
        if candidates:
            first = min(candidates, key=lambda row: float(row["timestamp"]))
            samples.append(
                (float(first["timestamp"]) - float(syn["timestamp"])) * 1000
            )
    return _rtt_result(samples)


def _ack_covers(ack: int, sequence_end: int) -> bool:
    distance = (ack - sequence_end) % TCP_SEQUENCE_MODULUS
    return distance < TCP_SEQUENCE_MODULUS // 2


def _data_ack_rtts(packets: pd.DataFrame) -> dict[str, Any]:
    tcp = _tcp_packets(packets)
    rows = tcp.to_dict(orient="records")
    acknowledgments = [
        row for row in rows
        if "A" in _flags(row) and not pd.isna(row["ack"])
    ]
    samples = []
    for segment in rows:
        payload_length = segment["payload_len"]
        if (
            pd.isna(payload_length)
            or payload_length <= 0
            or pd.isna(segment["seq"])
        ):
            continue
        sequence_end = (
            int(segment["seq"]) + int(payload_length)
        ) % TCP_SEQUENCE_MODULUS
        candidates = [
            row for row in acknowledgments
            if _reverse_key(row) == _direction_key(segment)
            and float(row["timestamp"]) >= float(segment["timestamp"])
            and _ack_covers(int(row["ack"]) % TCP_SEQUENCE_MODULUS, sequence_end)
        ]
        if candidates:
            first = min(candidates, key=lambda row: float(row["timestamp"]))
            samples.append(
                (float(first["timestamp"]) - float(segment["timestamp"])) * 1000
            )
    return _rtt_result(samples)


def _split_sequence_range(start: int, length: int) -> list[tuple[int, int]]:
    start %= TCP_SEQUENCE_MODULUS
    end = start + length
    if end <= TCP_SEQUENCE_MODULUS:
        return [(start, end)]
    return [(start, TCP_SEQUENCE_MODULUS), (0, end - TCP_SEQUENCE_MODULUS)]


def _merge_ranges(
    ranges: list[tuple[int, int]], additions: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    merged = sorted(ranges + additions)
    result: list[tuple[int, int]] = []
    for start, end in merged:
        if result and start <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((start, end))
    return result


def _find_retransmissions(packets: pd.DataFrame) -> dict[str, Any]:
    tcp = _tcp_packets(packets)
    known_ranges: dict[tuple[Any, ...], list[tuple[int, int]]] = {}
    highest_end: dict[tuple[Any, ...], int] = {}
    retransmitted = []
    keep_alive_count = 0
    unknown_payload_count = 0
    analyzed = 0

    for row in tcp.to_dict(orient="records"):
        payload_length = row["payload_len"]
        if pd.isna(payload_length):
            unknown_payload_count += 1
            continue
        flags = _flags(row)
        sequence_length = int(payload_length) + int("S" in flags) + int("F" in flags)
        if sequence_length <= 0 or pd.isna(row["seq"]):
            continue
        key = _direction_key(row)
        sequence = int(row["seq"]) % TCP_SEQUENCE_MODULUS
        prior = known_ranges.get(key, [])

        is_keep_alive = (
            int(payload_length) == 1
            and "A" in flags
            and not any(flag in flags for flag in ("S", "F", "P"))
            and highest_end.get(key) is not None
            and sequence == (highest_end[key] - 1) % TCP_SEQUENCE_MODULUS
        )
        if is_keep_alive:
            keep_alive_count += 1
            continue

        analyzed += 1
        current_ranges = _split_sequence_range(sequence, sequence_length)
        overlaps = any(
            current_start < prior_end and prior_start < current_end
            for current_start, current_end in current_ranges
            for prior_start, prior_end in prior
        )
        if overlaps:
            retransmitted.append(
                {
                    "timestamp": float(row["timestamp"]),
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "src_port": _json_number(row["src_port"]),
                    "dst_port": _json_number(row["dst_port"]),
                    "seq": int(row["seq"]),
                    "payload_len": int(payload_length),
                    "tcp_flags": flags,
                }
            )
        known_ranges[key] = _merge_ranges(prior, current_ranges)
        expected_end = (sequence + sequence_length) % TCP_SEQUENCE_MODULUS
        if key not in highest_end or _ack_covers(expected_end, highest_end[key]):
            highest_end[key] = expected_end

    count = len(retransmitted)
    return {
        "analyzed_segment_count": analyzed,
        "retransmission_count": count,
        "keep_alive_count": keep_alive_count,
        "unknown_payload_tcp_packet_count": unknown_payload_count,
        "percentage": count / analyzed * 100 if analyzed else 0.0,
        "packets": retransmitted,
    }


def _json_number(value: Any) -> int | float | None:
    if pd.isna(value):
        return None
    return int(value) if float(value).is_integer() else float(value)


def _protocol_byte_mix(packets: pd.DataFrame) -> list[dict[str, Any]]:
    data = packets.assign(
        _protocol=packets["protocol"].map(_normalized_protocol)
    )
    grouped = data.groupby("_protocol", sort=True).agg(
        packets=("length", "count"), bytes=("length", "sum")
    )
    total_bytes = int(grouped["bytes"].sum())
    return [
        {
            "protocol": str(protocol),
            "packets": int(row["packets"]),
            "bytes": int(row["bytes"]),
            "share_pct": float(row["bytes"] / total_bytes * 100) if total_bytes else 0.0,
        }
        for protocol, row in grouped.iterrows()
    ]


def _tcp_flag_counts(packets: pd.DataFrame) -> dict[str, Any]:
    flags = _tcp_packets(packets)["tcp_flags"].fillna("").astype(str).str.upper()
    tcp_count = int(len(flags))
    known_flags = ("F", "S", "R", "P", "A", "U", "E", "C", "N")
    per_flag = {
        flag: {
            "packets": int(flags.str.contains(flag, regex=False).sum()),
            "share_of_tcp_packets_pct": (
                float(flags.str.contains(flag, regex=False).sum() / tcp_count * 100)
                if tcp_count
                else 0.0
            ),
        }
        for flag in known_flags
    }
    combinations = flags.replace("", "(none)").value_counts().to_dict()
    return {
        "per_flag": per_flag,
        "combinations": {str(key): int(value) for key, value in combinations.items()},
    }


def _traffic_asymmetry(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for flow in flows:
        total = flow["A_to_B_bytes"] + flow["B_to_A_bytes"]
        result.append(
            {
                "flow_id": flow["flow_id"],
                "protocol": flow["protocol"],
                "endpoint_a_ip": flow["endpoint_a_ip"],
                "endpoint_a_port": flow["endpoint_a_port"],
                "endpoint_b_ip": flow["endpoint_b_ip"],
                "endpoint_b_port": flow["endpoint_b_port"],
                "A_to_B": flow["A_to_B_bytes"],
                "B_to_A": flow["B_to_A_bytes"],
                "total_bytes": total,
                "difference_bytes": flow["A_to_B_bytes"] - flow["B_to_A_bytes"],
                "asymmetry_index": (
                    abs(flow["A_to_B_bytes"] - flow["B_to_A_bytes"]) / total
                    if total
                    else None
                ),
            }
        )
    return result
