import statistics


def metrics_from_json(data):
    results = {}

    counts = data.get("protocol_mix", {}).get("packet_counts", {})
    packets = [name for name, count in counts.items() for _ in range(int(count))]
    for name in counts:
        results[f"protocol.{name}.packet_share_pct"] = (
            packets, lambda sample, protocol=name: sample.count(protocol) / len(sample) * 100
        )

    packet_size = data.get("packet_size", {})
    distribution = packet_size.get("distribution", {})
    sizes = [float(size) for size, count in distribution.items() for _ in range(int(count))]
    if sizes:
        metric_name = (
            "packet_size.mean_bytes"
            if "mean_bytes" in packet_size
            else "packet_size.mean_payload_bytes"
        )
        results[metric_name] = (sizes, lambda sample: sum(sample) / len(sample))

    for section, fields in (
        ("inter_arrival_seconds", ("mean",)),
        ("rtt_handshake_ms", ("mean", "median")),
        ("rtt_data_ack_ms", ("mean", "median")),
    ):
        values = data.get(section, {}).get("samples", [])
        if values:
            for field in fields:
                results[f"{section}.{field}"] = (
                    values,
                    statistics.median if field == "median" else statistics.mean,
                )
    return results
