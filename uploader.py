"""Отправка пакетов на удалённый сервер пачками."""
import collections
import http.client
import secrets
import threading
import time
from urllib.parse import urlsplit

from protocol import INGEST_PATH, encode_batch

INTERVAL = 0.25  # как часто отправлять накопленное, с
HEARTBEAT = 1.0  # пустая пачка, чтобы сервер видел агента
BATCH_BYTES = 1024 * 1024
QUEUE_BYTES = 16 * 1024 * 1024  # запас на время обрыва связи
OVERHEAD = 32  # примерный размер служебных полей пакета


class Uploader:
    def __init__(self, url, token, name, status, clock, port=None):
        """status() возвращает текст состояния захвата, clock() - время агента.

        port - порт сервера, если его нет в url. Без него берётся 80 или 443.
        """
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("адрес сервера должен начинаться с http:// или https://")
        if port and parts.port and port != parts.port:
            raise ValueError(f"в адресе указан порт {parts.port}, а в --port {port}")
        self.insecure = parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1")
        connection = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        self._connection = connection(parts.hostname, parts.port or port, timeout=10)
        self._path = parts.path.rstrip("/") + INGEST_PATH
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        self.address = f"{parts.scheme}://{host}:{self._connection.port}"
        self._token = token
        self._name = name
        self._status = status
        self._clock = clock
        self._session = secrets.token_hex(8)
        self._seq = 0
        self._lock = threading.Lock()
        self._queue = collections.deque()
        self._queued = 0
        self.dropped = 0
        self.error = None  # причина, по которой повторять отправку бессмысленно

    def add(self, packet):
        with self._lock:
            self._queue.append(packet)
            self._queued += len(packet.payload) + OVERHEAD
            while self._queued > QUEUE_BYTES:
                self._queued -= len(self._queue.popleft().payload) + OVERHEAD
                self.dropped += 1

    def _take(self):
        packets, size = [], 0
        with self._lock:
            while self._queue and size < BATCH_BYTES:
                packet = self._queue.popleft()
                size += len(packet.payload) + OVERHEAD
                packets.append(packet)
            self._queued -= size
        return packets

    def _post(self, packets):
        """True - принято, False - стоит повторить. Неисправимое пишет в self.error."""
        header = {
            "name": self._name, "session": self._session, "seq": self._seq,
            "sent_at": self._clock(), "status": self._status(), "dropped": self.dropped,
        }
        try:
            self._connection.request(
                "POST", self._path, encode_batch(header, packets),
                {"Authorization": f"Bearer {self._token}", "Content-Type": "application/octet-stream"},
            )
            response = self._connection.getresponse()
            response.read()
        except (OSError, http.client.HTTPException) as error:
            self._connection.close()
            self._problem = str(error) or type(error).__name__
            return False
        if response.status == 200:
            return True
        if response.status >= 500 or response.status in (408, 429):
            self._problem = f"HTTP {response.status}"
        elif response.status == 401:
            self.error = "сервер не принял токен"
        else:
            self.error = f"сервер ответил HTTP {response.status}, проверьте адрес"
        return False

    def run(self, stop):
        connected, delay, last_sent = None, 1.0, 0.0
        while not stop.is_set():
            packets = self._take()
            if not packets and time.monotonic() - last_sent < HEARTBEAT:
                stop.wait(INTERVAL)
                continue
            # Номер пачки при повторах не меняется, поэтому сервер отбросит дубль.
            while not self._post(packets):
                if self.error:
                    return
                if connected is not False:
                    print(f"Нет связи с сервером ({self._problem}), повторяю", flush=True)
                    connected = False
                if stop.wait(delay):
                    return
                delay = min(delay * 2, 10)
            if not connected:
                print("Связь с сервером есть", flush=True)
            connected, delay, last_sent = True, 1.0, time.monotonic()
            self._seq += 1
            stop.wait(INTERVAL)
        packets = self._take()
        if packets and connected:
            self._post(packets)
        self._connection.close()
