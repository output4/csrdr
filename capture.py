"""Источники пакетов: живой захват, повтор pcap и синтетическая симуляция.

Процесс игры не открывается и не читается: PID берётся из общего списка
процессов Windows, а порты - из системной таблицы UDP-сокетов.
"""
import ctypes
import math
import os
import random
import socket
import struct
import threading
import time
from ctypes import wintypes

from protocol import Packet

# time.time() в Windows имеет шаг около 15 мс, для интервалов между пакетами это грубо.
_EPOCH = time.time() - time.perf_counter()


def now():
    return _EPOCH + time.perf_counter()


def parse_udp(data, local_ip, ts):
    """Разбирает IPv4/UDP. Возвращает None, если пакет не подходит."""
    if len(data) < 28 or data[0] >> 4 != 4 or data[9] != socket.IPPROTO_UDP:
        return None
    if ((data[6] & 0x1F) << 8) | data[7]:
        return None  # не первый фрагмент: UDP-заголовка в нём нет
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 8:
        return None
    sport, dport, length = struct.unpack_from("!HHH", data, ihl)
    payload = data[ihl + 8 : ihl + length] if length >= 8 else data[ihl + 8 :]
    src, dst = data[12:16], data[16:20]
    if src == local_ip:
        return Packet(ts, True, sport, socket.inet_ntoa(dst), dport, payload)
    if dst == local_ip:
        return Packet(ts, False, dport, socket.inet_ntoa(src), sport, payload)
    return None


# --- Поиск портов процесса ---------------------------------------------------


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def find_pids(name):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    for func in (kernel32.Process32FirstW, kernel32.Process32NextW):
        func.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    snapshot = kernel32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snapshot == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    pids = set()
    try:
        entry = _ProcessEntry(dwSize=ctypes.sizeof(_ProcessEntry))
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.lower() == name.lower():
                pids.add(entry.th32ProcessID)
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return pids


def udp_ports(pids):
    """Локальные UDP-порты процессов.

    Таблица IPv6 тоже нужна: dual-stack сокет числится только в ней, хотя
    передаёт и IPv4-трафик.
    """
    ports = set()
    if not pids:
        return ports
    get_table = ctypes.WinDLL("iphlpapi").GetExtendedUdpTable
    # (семейство, размер строки, смещение порта); PID идёт сразу за портом
    for family, row_size, port_offset in ((2, 12, 4), (23, 28, 20)):
        size = wintypes.DWORD(0)
        get_table(None, ctypes.byref(size), False, family, 1, 0)
        for _ in range(5):  # таблица может вырасти между вызовами
            buf = ctypes.create_string_buffer(size.value)
            result = get_table(buf, ctypes.byref(size), False, family, 1, 0)
            if result != 122:  # ERROR_INSUFFICIENT_BUFFER
                break
        if result != 0:
            continue
        (count,) = struct.unpack_from("<I", buf.raw, 0)
        for i in range(count):
            offset = 4 + i * row_size + port_offset
            port, pid = struct.unpack_from("!H2x", buf.raw, offset)[0], struct.unpack_from(
                "<I", buf.raw, offset + 4
            )[0]
            if pid in pids:
                ports.add(port)
    return ports


# --- Источники ---------------------------------------------------------------


def default_ip():
    """IP интерфейса с маршрутом в интернет. connect() для UDP ничего не отправляет."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 53))
        return s.getsockname()[0]


class LiveSource:
    def __init__(self, process, ip):
        self.process = process
        self.ip = ip
        self.ports = set()
        self.status = f"Ожидание {process}"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.sock.bind((ip, 0))
        self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        self.sock.settimeout(0.5)

    def _watch_ports(self, stop):
        while not stop.is_set():
            pids = find_pids(self.process)
            self.ports = udp_ports(pids)
            if not pids:
                self.status = f"Ожидание {self.process}"
            elif not self.ports:
                self.status = f"{self.process} запущен, UDP-сокетов пока нет"
            else:
                self.status = f"Захват: {self.process}, UDP-портов: {len(self.ports)}"
            stop.wait(2)

    def run(self, sink, stop):
        threading.Thread(target=self._watch_ports, args=(stop,), daemon=True).start()
        local_ip = socket.inet_aton(self.ip)
        try:
            while not stop.is_set():
                try:
                    data = self.sock.recv(65535)
                except socket.timeout:
                    continue
                packet = parse_udp(data, local_ip, now())
                if packet and packet.local_port in self.ports:
                    sink(packet, data)
        finally:
            self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            self.sock.close()


class ReplaySource:
    """Воспроизводит pcap, записанный через --record, с исходными интервалами."""

    def __init__(self, path):
        self.records = list(read_pcap(path))
        if not self.records:
            raise ValueError(f"в {path} нет пакетов")
        self.status = f"Повтор: {os.path.basename(path)}"

    def run(self, sink, stop):
        start, first = now(), self.records[0][0]
        for ts, outbound, data in self.records:
            target = start + ts - first
            while not stop.is_set() and (delay := target - now()) > 0:
                time.sleep(min(delay, 0.5))
            if stop.is_set():
                return
            packet = parse_udp(data, data[12:16] if outbound else data[16:20], target)
            if packet:
                sink(packet, data)
        self.status = "Повтор завершён"


class SimulatedSource:
    """Выдуманный трафик, чтобы проверить интерфейс без игры и прав администратора."""

    status = "СИМУЛЯЦИЯ: данные ненастоящие"
    LOCAL, REMOTE = "192.168.0.2", "203.0.113.10"  # TEST-NET-3

    def _build(self, outbound, size):
        src, dst = (self.LOCAL, self.REMOTE) if outbound else (self.REMOTE, self.LOCAL)
        sport, dport = (50000, 27020) if outbound else (27020, 50000)
        ip = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 28 + size, 0, 0, 64, 17, 0,
            socket.inet_aton(src), socket.inet_aton(dst),
        )
        return ip + struct.pack("!HHHH", sport, dport, 8 + size, 0) + os.urandom(size)

    def run(self, sink, stop):
        local_ip = socket.inet_aton(self.LOCAL)
        start, tick = now(), 0
        while not stop.is_set():
            tick += 1
            delay = start + tick / 64 - now()
            if delay > 0:
                time.sleep(delay)
            seconds = tick / 64
            fight = 2.8 if seconds % 25 > 21 else 1.0
            size = int(random.gauss(320 + 60 * math.sin(seconds / 6), 50) * fight)
            lost = seconds % 40 > 39.7  # короткий обрыв раз в 40 секунд
            for outbound, length in ((True, random.randint(70, 140)), (False, size)):
                if lost and not outbound:
                    continue
                data = self._build(outbound, max(40, min(length, 1200)))
                sink(parse_udp(data, local_ip, now()), data)


# --- pcap --------------------------------------------------------------------

# Тип канала 113 (Linux SLL): его 16-байтный заголовок хранит направление пакета.
_PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535 + 16, 113)
_SLL_IN, _SLL_OUT = (struct.pack("!HHH8xH", kind, 1, 0, 0x0800) for kind in (0, 4))


class PcapWriter:
    def __init__(self, path):
        self._file = open(path, "wb")
        self._file.write(_PCAP_HEADER)
        self._lock = threading.Lock()

    def write(self, ts, outbound, data):
        data = (_SLL_OUT if outbound else _SLL_IN) + data
        micros = int(ts * 1_000_000)
        record = struct.pack(
            "<IIII", micros // 1_000_000, micros % 1_000_000, len(data), len(data)
        )
        with self._lock:
            if not self._file.closed:
                self._file.write(record + data)

    def close(self):
        with self._lock:
            self._file.close()


def read_pcap(path):
    with open(path, "rb") as f:
        if f.read(24) != _PCAP_HEADER:
            raise ValueError(f"{path}: поддерживаются только файлы, созданные через --record")
        while len(header := f.read(16)) == 16:
            sec, micros, length, _ = struct.unpack("<IIII", header)
            data = f.read(length)
            if len(data) < length:
                return  # запись оборвалась на середине пакета
            yield sec + micros / 1_000_000, data[:16] == _SLL_OUT, data[16:]
