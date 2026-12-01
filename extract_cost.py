"""
extract_cost.py - measures how much CPU time each GROUP of flow features costs to compute from raw packets.

Idea: a live detector must (1) parse packets, then (2) keep per-flow state to compute features.
Different features need different amounts of state, so we add the feature groups one at a time and time each step.

  level 0 : flow table only (find/create the flow for each packet)   <- floor cost
  level 1 : + counters, flag counts, header lengths, window sizes     (Tier 1)
  level 2 : + packet-length statistics                                (Tier 2)
  level 3 : + timing / inter-arrival statistics                       (Tier 3)
  level 4 : + active/idle periods and bulk-transfer detection         (Tier 4)

Note on flow direction: "forward" is assigned by ordering the two (address, port) endpoints, not by which
side sent the first packet (as CICFlowMeter does). This changes which counters are labelled forward or backward
but not the number of operations performed per packet, so the timing results are not materially affected.

This is a state-equivalent Python re-implementation of each feature group, written to time the work a live
extractor must do. It is not a reimplementation of CICFlowMeter and does not reproduce its exact feature values.

Usage:   python extract_cost.py capture.pcap 100000      (second argument = number of packets to read)
"""
import sys, time, gc, struct, statistics
import dpkt

LEVEL_NAMES = ["flow table only", "+ counters/flags/headers (T1)", "+ packet-length stats (T2)",
               "+ timing/IAT stats (T3)", "+ active/idle/bulk (T4)"]
ACTIVE_TIMEOUT = 5.0     # seconds of silence that ends an "active" period (same idea as CICFlowMeter)
BULK_GAP       = 1.0     # max gap (s) between packets of one bulk transfer


# ------------------------------------------------------------------ 1. parse the PCAP once
def _open_reader(f):
    try:
        return dpkt.pcap.Reader(f)
    except (ValueError, dpkt.dpkt.NeedData):
        f.seek(0)
        return dpkt.pcapng.Reader(f)


def read_packets(path, max_packets=300_000):
    """
    Parse a PCAP into light tuples: (ts, flow_key, is_fwd, length, header_len, tcp_flags, window, payload_len).
    Returns (packets, parse_seconds). IPv6 and non-IP frames are skipped.
    """
    pkts = []
    t0 = time.perf_counter()
    with open(path, "rb") as f:
        reader = _open_reader(f)
        dl = reader.datalink()
        for ts, buf in reader:
            try:
                if dl == 1:                                   # Ethernet
                    ip = dpkt.ethernet.Ethernet(buf).data
                elif dl in (12, 14, 101):                     # raw IP
                    ip = dpkt.ip.IP(buf)
                elif dl == 113:                               # Linux cooked capture
                    ip = dpkt.sll.SLL(buf).data
                else:
                    continue
                if not isinstance(ip, dpkt.ip.IP):
                    continue
                l4, ip_hl = ip.data, ip.hl * 4
                sport = dport = flags = win = payload = 0
                if isinstance(l4, dpkt.tcp.TCP):
                    sport, dport, flags, win = l4.sport, l4.dport, l4.flags, l4.win
                    hdr, payload = ip_hl + l4.off * 4, len(l4.data)
                elif isinstance(l4, dpkt.udp.UDP):
                    sport, dport = l4.sport, l4.dport
                    hdr, payload = ip_hl + 8, len(l4.data)
                else:                                          # ICMP, fragments, other
                    hdr = ip_hl
                    payload = len(l4) if isinstance(l4, (bytes, bytearray)) else 0
            except (dpkt.dpkt.UnpackError, AttributeError, IndexError, struct.error):
                continue
            a, b = (ip.src, sport), (ip.dst, dport)
            fwd = a <= b                                       # canonical direction
            key = (a, b, ip.p) if fwd else (b, a, ip.p)
            pkts.append((ts, key, fwd, len(buf), hdr, flags, win, payload))
            if len(pkts) >= max_packets:
                break
    return pkts, time.perf_counter() - t0


# ------------------------------------------------------------------ 2. feature-group updaters
def _acc(a, x):
    """running [count, sum, sum of squares, min, max]"""
    a[0] += 1; a[1] += x; a[2] += x * x
    if x < a[3]: a[3] = x
    if x > a[4]: a[4] = x


def _stats(a):
    n = a[0]
    if n == 0:
        return [0.0, 0.0, 0.0, 0.0, 0.0]
    mean = a[1] / n
    var = max(a[2] / n - mean * mean, 0.0)
    return [mean, var ** 0.5, var, a[3], a[4]]


def _new_acc():
    return [0, 0.0, 0.0, 1e18, 0.0]


class Counters:                                                # Tier 1
    __slots__ = ("fp", "bp", "fb", "bb", "fh", "bh", "syn", "ack", "fin", "rst", "psh", "urg",
                 "iwf", "iwb", "adp", "mseg")
    def __init__(self):
        self.fp = self.bp = self.fb = self.bb = self.fh = self.bh = 0
        self.syn = self.ack = self.fin = self.rst = self.psh = self.urg = 0
        self.iwf = self.iwb = -1
        self.adp = 0
        self.mseg = 1 << 30
    def update(self, ts, fwd, length, hdr, flags, win, payload):
        if fwd:
            self.fp += 1; self.fb += length; self.fh += hdr
            if self.iwf < 0: self.iwf = win
            if payload > 0: self.adp += 1
            if hdr < self.mseg: self.mseg = hdr
        else:
            self.bp += 1; self.bb += length; self.bh += hdr
            if self.iwb < 0: self.iwb = win
        if flags:
            if flags & 0x02: self.syn += 1
            if flags & 0x10: self.ack += 1
            if flags & 0x01: self.fin += 1
            if flags & 0x04: self.rst += 1
            if flags & 0x08: self.psh += 1
            if flags & 0x20: self.urg += 1
    def export(self):
        return [self.fp, self.bp, self.fb, self.bb, self.fh, self.bh, self.syn, self.ack, self.fin,
                self.rst, self.psh, self.urg, self.iwf, self.iwb, self.adp, self.mseg,
                self.bp / self.fp if self.fp else 0.0]


class LengthStats:                                             # Tier 2
    __slots__ = ("allp", "f", "b")
    def __init__(self):
        self.allp, self.f, self.b = _new_acc(), _new_acc(), _new_acc()
    def update(self, ts, fwd, length, hdr, flags, win, payload):
        _acc(self.allp, length)
        _acc(self.f if fwd else self.b, length)
    def export(self):
        return _stats(self.allp) + _stats(self.f) + _stats(self.b)


class Timing:                                                  # Tier 3
    __slots__ = ("first", "last", "lastf", "lastb", "flow", "fwd", "bwd", "nbytes", "npk")
    def __init__(self):
        self.first = self.last = self.lastf = self.lastb = None
        self.flow, self.fwd, self.bwd = _new_acc(), _new_acc(), _new_acc()
        self.nbytes = self.npk = 0
    def update(self, ts, fwd, length, hdr, flags, win, payload):
        if self.first is None: self.first = ts
        if self.last is not None: _acc(self.flow, ts - self.last)
        self.last = ts
        if fwd:
            if self.lastf is not None: _acc(self.fwd, ts - self.lastf)
            self.lastf = ts
        else:
            if self.lastb is not None: _acc(self.bwd, ts - self.lastb)
            self.lastb = ts
        self.nbytes += length; self.npk += 1
    def export(self):
        dur = (self.last - self.first) if self.first is not None else 0.0
        rate_b = self.nbytes / dur if dur > 0 else 0.0
        rate_p = self.npk / dur if dur > 0 else 0.0
        return [dur, rate_b, rate_p] + _stats(self.flow) + _stats(self.fwd) + _stats(self.bwd)


class ActiveBulk:                                              # Tier 4
    __slots__ = ("start", "last", "active", "idle", "bdir", "bcount", "bbytes", "blast",
                 "bulks", "bpk", "bby")
    def __init__(self):
        self.start = self.last = None
        self.active, self.idle = _new_acc(), _new_acc()
        self.bdir = None; self.bcount = self.bbytes = 0; self.blast = None
        self.bulks = self.bpk = self.bby = 0
    def _close_bulk(self):
        if self.bcount >= 4:
            self.bulks += 1; self.bpk += self.bcount; self.bby += self.bbytes
        self.bcount = self.bbytes = 0
    def update(self, ts, fwd, length, hdr, flags, win, payload):
        if self.last is None:
            self.start = ts
        else:
            gap = ts - self.last
            if gap > ACTIVE_TIMEOUT:                           # silence ends an active period
                _acc(self.active, self.last - self.start)
                _acc(self.idle, gap)
                self.start = ts
        self.last = ts
        if payload > 0:                                        # bulk = same-direction data packets close together
            if self.bdir == fwd and self.blast is not None and ts - self.blast <= BULK_GAP:
                self.bcount += 1; self.bbytes += payload
            else:
                self._close_bulk(); self.bdir = fwd; self.bcount = 1; self.bbytes = payload
            self.blast = ts
    def export(self):
        if self.last is not None:
            _acc(self.active, self.last - self.start)
        self._close_bulk()
        return _stats(self.active) + _stats(self.idle) + [self.bulks, self.bpk, self.bby]


GROUPS = [Counters, LengthStats, Timing, ActiveBulk]


# ------------------------------------------------------------------ 3. run a cumulative level
def run_level(pkts, level):
    """Process every packet with feature groups 1..level, then export one feature vector per flow."""
    flows = {}
    for ts, key, fwd, length, hdr, flags, win, payload in pkts:
        st = flows.get(key)
        if st is None:
            st = flows[key] = [g() for g in GROUPS[:level]]
        for g in st:
            g.update(ts, fwd, length, hdr, flags, win, payload)
    checksum = 0.0
    for st in flows.values():                                  # "flow export" is part of the cost
        for g in st:
            checksum += g.export()[0]
    return len(flows), checksum


def time_levels(pkts, repeats=3):
    """Median wall-clock time per level. Returns a list of dict rows."""
    n = len(pkts)
    rows, prev = [], 0.0
    for level in range(5):
        times = []
        for _ in range(repeats):
            gc.collect(); gc.disable()
            t0 = time.perf_counter()
            nflows, _ = run_level(pkts, level)
            times.append(time.perf_counter() - t0)
            gc.enable()
        med = statistics.median(times)
        us = med / n * 1e6
        rows.append({"level": level, "name": LEVEL_NAMES[level], "packets": n, "flows": nflows,
                     "total_s": med, "us_per_packet": us, "packets_per_s": n / med,
                     "incremental_us_per_packet": us - prev})
        prev = us
    return rows


if __name__ == "__main__":
    path = sys.argv[1]
    maxp = int(sys.argv[2]) if len(sys.argv) > 2 else 300_000
    pk, parse_s = read_packets(path, maxp)
    print(f"parsed {len(pk):,} packets in {parse_s:.2f}s = {parse_s / len(pk) * 1e6:.1f} us/packet")
    for r in time_levels(pk):
        print(f"{r['name']:34s} {r['us_per_packet']:8.2f} us/pkt  (+{r['incremental_us_per_packet']:6.2f})  {r['packets_per_s']:10,.0f} pkt/s")