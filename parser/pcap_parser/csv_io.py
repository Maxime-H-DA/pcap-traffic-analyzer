import csv
from operator import itemgetter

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
INTEGER_COLUMNS = {"src_port", "dst_port", "length", "payload_len", "seq", "ack"}
FLOW_COLUMNS = (
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "first_seen",
    "last_seen",
    "duration",
    "packets",
    "bytes",
    "payload_bytes",
    "unknown_payload_packets",
)
TIME_COLUMNS = {"first_seen", "last_seen", "duration"}


def write_packets(rows, path):
    lines = sorted((packet_line(row) for row in rows), key=itemgetter(0))
    with open(path, "w", newline="", encoding="utf-8") as output:
        output.write(",".join(PACKET_COLUMNS) + "\r\n")
        output.writelines(line for _, line in lines)


def packet_line(row):
    cells = [f"{row['timestamp']:.6f}"]
    cells += ["" if row[column] is None else str(row[column]) for column in PACKET_COLUMNS[1:]]
    return row["timestamp"], ",".join(cells) + "\r\n"


def write_flows(flows, path):
    with open(path, "w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(FLOW_COLUMNS)
        for flow in sorted(flows, key=itemgetter("first_seen")):
            writer.writerow(flow_cell(column, flow[column]) for column in FLOW_COLUMNS)


def flow_cell(column, value):
    if value is None:
        return ""
    if column in TIME_COLUMNS:
        return f"{value:.6f}"
    return value


def read_packets_csv(path):
    with open(path, newline="", encoding="utf-8") as source:
        for line in csv.DictReader(source):
            yield {column: typed(column, line[column]) for column in PACKET_COLUMNS}


def typed(column, value):
    if value == "":
        return None
    if column == "timestamp":
        return float(value)
    if column in INTEGER_COLUMNS:
        return int(value)
    return value
