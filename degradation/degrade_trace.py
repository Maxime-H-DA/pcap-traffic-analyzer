#!/usr/bin/env python3
"""Build degraded versions of a classic pcap file. No dependencies.

Modes:
  nth       keep 1 packet in N
  random    keep each packet with probability P (seeded)
  truncate  cut each packet to S captured bytes (orig_len is preserved)
  all       generate every variant with the default parameters below

Examples:
  python degrade_pcap.py nth trace.pcap out/ -n 10
  python degrade_pcap.py random trace.pcap out/ -p 0.1 --seed 3
  python degrade_pcap.py truncate trace.pcap out/ -s 96
  python degrade_pcap.py all trace.pcap out/
"""
import argparse
import random
import struct
from pathlib import Path


MAGICS = {
    0xA1B2C3D4: ("<", False),
    0xD4C3B2A1: (">", False),
    0xA1B23C4D: ("<", True),
    0x4D3CB2A1: (">", True),
}

DEFAULT_NS = [2, 5, 10, 20, 50, 100]
DEFAULT_RATES = [0.5, 0.2, 0.1, 0.05, 0.01]
DEFAULT_SEEDS = [1, 2, 3, 4, 5]
DEFAULT_SNAPLENS = [64, 96, 128, 256, 512]


def read_pcap(path):
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        raise ValueError("file too short to be a pcap")
    magic = struct.unpack("<I", raw[:4])[0]
    if magic not in MAGICS:
        raise ValueError("not a classic pcap file (pcapng? convert with: editcap -F pcap in.pcapng out.pcap)")
    endian, _ = MAGICS[magic]
    hdr = list(struct.unpack(endian + "IHHiIII", raw[:24]))
    records = []
    pos = 24
    while pos + 16 <= len(raw):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", raw[pos:pos + 16])
        pos += 16
        data = raw[pos:pos + incl_len]
        if len(data) < incl_len: 
            break
        pos += incl_len
        records.append((ts_sec, ts_frac, orig_len, data))
    return hdr, endian, records


def write_pcap(path, hdr, endian, records, snaplen=None):
    hdr = list(hdr)
    if snaplen is not None:
        hdr[5] = min(hdr[5], snaplen)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack(endian + "IHHiIII", *hdr))
        for ts_sec, ts_frac, orig_len, data in records:
            f.write(struct.pack(endian + "IIII", ts_sec, ts_frac, len(data), orig_len))
            f.write(data)


def keep_nth(records, n, offset=0):
    return [r for i, r in enumerate(records) if i % n == offset]


def keep_random(records, p, seed):
    rng = random.Random(seed)
    return [r for r in records if rng.random() < p]


def truncate(records, snaplen):
    return [(s, f, o, d[:snaplen]) for s, f, o, d in records]


def tag(x):
    return str(x).replace(".", "p")


def run_all(src, outdir, hdr, endian, records):
    stem = Path(src).stem
    jobs = []
    for n in DEFAULT_NS:
        jobs.append((f"{stem}_nth{n}.pcap", keep_nth(records, n), None))
    for p in DEFAULT_RATES:
        for seed in DEFAULT_SEEDS:
            jobs.append((f"{stem}_rand{tag(p)}_s{seed}.pcap", keep_random(records, p, seed), None))
    for s in DEFAULT_SNAPLENS:
        jobs.append((f"{stem}_snap{s}.pcap", truncate(records, s), s))
    for name, recs, snap in jobs:
        write_pcap(outdir / name, hdr, endian, recs, snap)
        print(f"{name}: {len(recs)}/{len(records)} packets")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    for name in ("nth", "random", "truncate", "all"):
        sp = sub.add_parser(name)
        sp.add_argument("input")
        sp.add_argument("outdir")
        if name == "nth":
            sp.add_argument("-n", type=int, required=True)
            sp.add_argument("--offset", type=int, default=0)
        if name == "random":
            sp.add_argument("-p", type=float, required=True, help="keep probability, 0..1")
            sp.add_argument("--seed", type=int, default=0)
        if name == "truncate":
            sp.add_argument("-s", type=int, required=True, help="captured bytes kept per packet")
    a = ap.parse_args()

    hdr, endian, records = read_pcap(a.input)
    outdir = Path(a.outdir)
    stem = Path(a.input).stem
    print(f"{a.input}: {len(records)} packets")

    if a.mode == "all":
        run_all(a.input, outdir, hdr, endian, records)
        return
    if a.mode == "nth":
        recs, name, snap = keep_nth(records, a.n, a.offset), f"{stem}_nth{a.n}.pcap", None
    elif a.mode == "random":
        recs, name, snap = keep_random(records, a.p, a.seed), f"{stem}_rand{tag(a.p)}_s{a.seed}.pcap", None
    else:
        recs, name, snap = truncate(records, a.s), f"{stem}_snap{a.s}.pcap", a.s
    write_pcap(outdir / name, hdr, endian, recs, snap)
    print(f"{name}: {len(recs)}/{len(records)} packets")


if __name__ == "__main__":
    main()
