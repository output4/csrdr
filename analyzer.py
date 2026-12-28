"""Статистика по потокам в реальном времени. Содержимое пакетов не расшифровывается."""
import collections
import math
import statistics
import threading

HISTORY = 120  # секунд на графиках
BIN = 100  # ширина столбца гистограммы, байт
BINS = 14
GAP_SECONDS = 0.15
SPIKE_RATIO = 1.8
MIN_ENTROPY_SAMPLE = 16 * 1024
FLOW_TTL = 300


class Bucket:
    """Одна секунда потока."""

    __slots__ = ("in_pkts", "out_pkts", "in_bytes", "out_bytes", "intervals")

    def __init__(self):
        self.in_pkts = self.out_pkts = self.in_bytes = self.out_bytes = 0
        self.intervals = []


class Flow:
    def __init__(self, key, ts):
        self.key = key
        self.first = self.last = ts
        self.last_in = None
        self.in_pkts = self.out_pkts = self.in_bytes = self.out_bytes = 0
        self.buckets = {}
        self.hist_in = [0] * BINS
        self.hist_out = [0] * BINS
        self.byte_counts = collections.Counter()

    def add(self, packet):
        """Возвращает паузу перед входящим пакетом в секундах или None."""
        size = len(packet.payload)
        second = int(packet.ts)
        bucket = self.buckets.get(second)
        if bucket is None:
            bucket = self.buckets[second] = Bucket()
            for old in [s for s in self.buckets if s < second - HISTORY - 2]:
                del self.buckets[old]
        self.last = packet.ts
        self.byte_counts.update(packet.payload)
        index = min(size // BIN, BINS - 1)
        if packet.outbound:
            self.out_pkts += 1
            self.out_bytes += size
            bucket.out_pkts += 1
            bucket.out_bytes += size
            self.hist_out[index] += 1
            return None
        self.in_pkts += 1
        self.in_bytes += size
        bucket.in_pkts += 1
        bucket.in_bytes += size
        self.hist_in[index] += 1
        gap = None if self.last_in is None else packet.ts - self.last_in
        self.last_in = packet.ts
        if gap is not None:
            bucket.intervals.append(gap)
        return gap

    def recent_packets(self, second):
        return sum(
            b.in_pkts + b.out_pkts for s, b in self.buckets.items() if s >= second - 10
        )

    def entropy(self):
        """Энтропия Шеннона, бит на байт. None, пока данных мало."""
        total = sum(self.byte_counts.values())
        if total < MIN_ENTROPY_SAMPLE:
            return None
        return -sum(c / total * math.log2(c / total) for c in self.byte_counts.values())


class Analyzer:
    def __init__(self):
        self._lock = threading.Lock()
        self.flows = {}
        self.primary = None
        self.events = collections.deque(maxlen=50)
        self._second = None

    def add(self, packet):
        with self._lock:
            second = int(packet.ts)
            if second != self._second:
                self._on_new_second(second, packet.ts)
            key = (packet.local_port, packet.remote_ip, packet.remote_port)
            flow = self.flows.get(key)
            if flow is None:
                flow = self.flows[key] = Flow(key, packet.ts)
            gap = flow.add(packet)
            # Паузы длиннее 5 с - это уже переподключение, а не потери.
            if flow is self.primary and gap and GAP_SECONDS < gap < 5 and flow.in_pkts > 100:
                self._event(packet.ts, "gap", f"Нет входящих пакетов {gap * 1000:.0f} мс")

    def _event(self, ts, kind, text):
        self.events.appendleft({"ts": ts, "kind": kind, "text": text})

    def _on_new_second(self, second, ts):
        self._second = second
        for key in [k for k, f in self.flows.items() if ts - f.last > FLOW_TTL]:
            if self.flows[key] is not self.primary:
                del self.flows[key]
        if not self.flows:
            return
        # Основной поток - самый активный. Остальные обычно лишь пинги релеев.
        best = max(self.flows.values(), key=lambda f: (f.recent_packets(second), f.last))
        if best is not self.primary and best.recent_packets(second) >= 20:
            self.primary = best
            self._event(ts, "flow", f"Основной поток: {best.key[1]}:{best.key[2]}")
        if self.primary:
            self._check_spike(self.primary, second - 1, ts)

    def _check_spike(self, flow, second, ts):
        current = flow.buckets.get(second)
        previous = [flow.buckets[s].in_bytes for s in range(second - 15, second) if s in flow.buckets]
        if not current or len(previous) < 10:
            return
        average = statistics.fmean(previous)
        if current.in_bytes > 5000 and current.in_bytes > average * SPIKE_RATIO:
            self._event(
                ts, "spike", f"Всплеск входящего трафика: x{current.in_bytes / max(average, 1):.1f} к среднему"
            )

    def snapshot(self, ts):
        """Состояние для интерфейса. Текущая неполная секунда не показывается."""
        with self._lock:
            end = int(ts)
            flow = self.primary
            result = {
                "primary": None,
                "flows": [self._flow_row(f, end) for f in self._top_flows()],
                "events": list(self.events),
            }
            if flow:
                result["primary"] = {
                    **self._flow_row(flow, end),
                    "series": [self._point(flow.buckets.get(s)) for s in range(end - HISTORY, end)],
                    "hist_in": flow.hist_in,
                    "hist_out": flow.hist_out,
                    "bin": BIN,
                    "entropy": flow.entropy(),
                    "duration": flow.last - flow.first,
                }
            return result

    def _top_flows(self):
        return sorted(self.flows.values(), key=lambda f: f.in_bytes + f.out_bytes, reverse=True)[:20]

    def _flow_row(self, flow, end):
        return {
            "local_port": flow.key[0],
            "remote": f"{flow.key[1]}:{flow.key[2]}",
            "in_pkts": flow.in_pkts,
            "out_pkts": flow.out_pkts,
            "in_bytes": flow.in_bytes,
            "out_bytes": flow.out_bytes,
            "active": end - flow.last < 5,
            "is_primary": flow is self.primary,
        }

    @staticmethod
    def _point(bucket):
        if bucket is None:
            return {"in_pps": 0, "out_pps": 0, "in_kbps": 0, "out_kbps": 0, "spread": None, "max_gap": None}
        ms = [i * 1000 for i in bucket.intervals]
        return {
            "in_pps": bucket.in_pkts,
            "out_pps": bucket.out_pkts,
            "in_kbps": round(bucket.in_bytes * 8 / 1000, 1),
            "out_kbps": round(bucket.out_bytes * 8 / 1000, 1),
            "spread": round(statistics.pstdev(ms), 2) if len(ms) > 1 else None,
            "max_gap": round(max(ms), 1) if ms else None,
        }
