#!/usr/bin/env python3
"""
Live sniffer for Spiral Knights / Three Rings 'Presents' traffic.

Captures live TCP traffic on port 47624 (Spiral Knights game server) and
prints, per packet:
  timestamp, direction (C->S / S->C), TCP stream id,
  endpoints, payload length, extracted ASCII tokens
  (class names, items, scenes, player), and a short hex preview.

Needs raw-socket capability:
    sudo ./live_monitor.py
    # or: sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))

Usage:
    sudo ./live_monitor.py                   # auto-detect interface
    sudo ./live_monitor.py -i wlan0
    sudo ./live_monitor.py --ports 47620-47640   # change game port range
    sudo ./live_monitor.py --min-len 8       # hide tiny payloads
"""
import argparse
import re
import sys
import time
from scapy.all import sniff, conf, TCP, IP, Raw

C_RESET = "\033[0m"
C_DIM   = "\033[2m"
C_RED   = "\033[31m"
C_GRN   = "\033[32m"
C_YEL   = "\033[33m"
C_BLU   = "\033[34m"
C_MAG   = "\033[35m"
C_CYN   = "\033[36m"
C_BOLD  = "\033[1m"

STR_RE = re.compile(rb"[ -~]{4,}")
JAVA_CLASS_RE = re.compile(r"^[a-z][a-z0-9_.]*\.[A-Z][\w$]+$")


def classify(s: str) -> str:
    if JAVA_CLASS_RE.match(s):
        return "class"
    if s.startswith(("Accessory/", "Material/", "Gear/", "Weapon/",
                     "Rarity/", "Equipment/")):
        return "item"
    if s.startswith("t/") or "Recon Module" in s or "Arcade" in s:
        return "scene"
    return "str"


def color_for(kind: str) -> str:
    return {
        "class": C_DIM + C_CYN,
        "item":  C_GRN,
        "scene": C_MAG,
        "str":   C_YEL,
    }.get(kind, C_RESET)


def extract_tokens(payload: bytes, limit: int = 8):
    seen = []
    for m in STR_RE.findall(payload):
        try:
            s = m.decode("ascii")
        except UnicodeDecodeError:
            continue
        if s in seen:
            continue
        seen.append(s)
        if len(seen) >= limit:
            break
    return seen


def hex_preview(b: bytes, n: int = 16) -> str:
    head = b[:n].hex()
    return " ".join(head[i:i+2] for i in range(0, len(head), 2))


class Monitor:
    def __init__(self, port_lo: int, port_hi: int, min_len: int):
        self.port_lo = port_lo
        self.port_hi = port_hi
        self.min_len = min_len
        self.start = time.monotonic()
        self.streams: dict = {}
        self.bytes_c2s: dict = {}
        self.bytes_s2c: dict = {}
        self.pkt_counts: dict = {}
        self.total = 0

    def stream_id(self, pkt) -> int:
        ip = pkt[IP]; tcp = pkt[TCP]
        key = frozenset(((ip.src, tcp.sport), (ip.dst, tcp.dport)))
        if key not in self.streams:
            sid = len(self.streams)
            self.streams[key] = sid
            ep = " <-> ".join(f"{h}:{p}" for h, p in key)
            print(f"{C_BOLD}[+ new stream s{sid}]{C_RESET} {ep}")
        return self.streams[key]

    def __call__(self, pkt):
        if not (IP in pkt and TCP in pkt and Raw in pkt):
            return
        payload = bytes(pkt[Raw].load)
        if len(payload) < self.min_len:
            return

        sid = self.stream_id(pkt)
        ip = pkt[IP]; tcp = pkt[TCP]
        is_to_server = self.port_lo <= tcp.dport <= self.port_hi
        if is_to_server:
            arrow = f"{C_BLU}C->S{C_RESET}"
            self.bytes_c2s[sid] = self.bytes_c2s.get(sid, 0) + len(payload)
        else:
            arrow = f"{C_RED}S->C{C_RESET}"
            self.bytes_s2c[sid] = self.bytes_s2c.get(sid, 0) + len(payload)
        self.pkt_counts[sid] = self.pkt_counts.get(sid, 0) + 1
        self.total += 1

        rel = time.monotonic() - self.start
        wall = time.strftime("%H:%M:%S")
        head = (f"{C_DIM}{wall} t+{rel:7.2f}s{C_RESET} "
                f"[s{sid}] {arrow} "
                f"{ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport} "
                f"{C_BOLD}{len(payload):5d}B{C_RESET} "
                f"#{self.pkt_counts[sid]}")
        print(head)

        toks = extract_tokens(payload)
        if toks:
            colored = [f"{color_for(classify(t))}{t}{C_RESET}" for t in toks]
            print("    " + " | ".join(colored))

        print(f"    {C_DIM}hex:{C_RESET} {hex_preview(payload)}  "
              f"{C_DIM}c2s={self.bytes_c2s.get(sid,0)} "
              f"s2c={self.bytes_s2c.get(sid,0)}{C_RESET}")
        sys.stdout.flush()

    def summary(self):
        print()
        print(f"{C_BOLD}=== Summary ({self.total} pkts) ==={C_RESET}")
        for key, sid in self.streams.items():
            ep = " <-> ".join(f"{h}:{p}" for h, p in key)
            print(f"  s{sid} {ep}  pkts={self.pkt_counts.get(sid,0)} "
                  f"c2s={self.bytes_c2s.get(sid,0)}B "
                  f"s2c={self.bytes_s2c.get(sid,0)}B")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-i", "--iface", default=None,
                    help="Interface to sniff (default: scapy auto).")
    ap.add_argument("--ports", default="47620-47640",
                    help="Game server TCP port range LO-HI "
                         "(default 47620-47640).")
    ap.add_argument("--min-len", type=int, default=1,
                    help="Skip payloads shorter than this many bytes.")
    args = ap.parse_args()

    try:
        lo_str, hi_str = args.ports.split("-", 1)
        port_lo, port_hi = int(lo_str), int(hi_str)
        if port_lo > port_hi:
            raise ValueError
    except ValueError:
        print(f"Invalid --ports {args.ports!r}; expected LO-HI",
              file=sys.stderr)
        return 2

    iface = args.iface or conf.iface
    bpf = f"tcp portrange {port_lo}-{port_hi}"
    print(f"{C_BOLD}Sniffing{C_RESET} iface={iface}  filter='{bpf}'  "
          f"(Ctrl-C to stop)")

    mon = Monitor(port_lo, port_hi, args.min_len)
    try:
        sniff(iface=iface, filter=bpf, prn=mon, store=False)
    except PermissionError:
        print("Need raw-socket privileges. Run with sudo.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        mon.summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())
