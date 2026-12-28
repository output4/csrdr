"""Сервер: принимает пакеты от агентов и показывает их анализ в браузере.

  python3 server.py                 только с этой машины (SSH-туннель или прокси с HTTPS)
  python3 server.py --port 9000     другой порт
  python3 server.py --host 0.0.0.0  доступ из сети; HTTP не шифруется

Карты и разобранные демо хранятся в папке data рядом с программой.
Токен берётся из CS2_TOKEN или token.txt; если его нет, файл создаётся.
"""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import select
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from analyzer import Analyzer
from library import Library
from protocol import (
    DEFAULT_PORT, INGEST_PATH, MAX_BODY, TOKEN_FILE, decode_batch, load_token, port_number,
)

PAGES = {
    "/": ("dashboard.html", "text/html; charset=utf-8"),
    "/map.js": ("map.js", "text/javascript; charset=utf-8"),
}
GSI_PATH = "/api/gsi"
UPLOADS = {"/api/map": Library.add_map, "/api/replay": Library.add_replay}
MAX_UPLOAD = 32 * 1024 * 1024
WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WEBSOCKET_PING = 20
OFFLINE_AFTER = 5
MAX_AGENTS = 50


class RemoteAgent:
    def __init__(self, session):
        self.session = session
        self.seq = -1
        self.analyzer = Analyzer()
        self.header = None
        self.received = 0.0

    def ingest(self, header, packets):
        if header["seq"] <= self.seq:
            return  # повтор пачки, ответ на которую не дошёл до агента
        for packet in packets:
            self.analyzer.add(packet)
        self.seq = header["seq"]
        self.header = header
        self.received = time.monotonic()

    @property
    def online(self):
        return time.monotonic() - self.received < OFFLINE_AFTER

    def state(self):
        silence = time.monotonic() - self.received
        status = self.header["status"]
        if not self.online:
            status = f"Агент не на связи {silence:.0f} с"
        if self.header["dropped"]:
            status += f" (не доставлено пакетов: {self.header['dropped']})"
        # Время отсчитывается по часам агента: часы сервера могут расходиться.
        # Полсекунды запаса, чтобы последняя секунда успела дойти целиком.
        agent_now = self.header["sent_at"] + silence - 0.5
        return {"status": status, **self.analyzer.snapshot(agent_now)}


class Hub:
    """Агенты по именам. У агента есть online, received и state()."""

    def __init__(self):
        self._lock = threading.Lock()
        self.agents = {}

    def ingest(self, header, packets):
        with self._lock:
            agent = self.agents.get(header["name"])
            if agent is None or agent.session != header["session"]:
                agent = RemoteAgent(header["session"])  # агент перезапущен
            agent.ingest(header, packets)
            self.agents[header["name"]] = agent
            if len(self.agents) > MAX_AGENTS:
                del self.agents[min(self.agents, key=lambda n: self.agents[n].received)]

    def state(self, name=None):
        with self._lock:
            agents = dict(self.agents)
        if name not in agents:
            name = max(agents, key=lambda n: agents[n].received, default=None)
        result = {
            "agents": [{"name": n, "online": a.online} for n, a in sorted(agents.items())],
            "agent": name,
        }
        if name is None:
            return {**result, "status": "Агенты ещё не подключались", "primary": None, "flows": [], "events": []}
        return {**result, **agents[name].state()}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # В Windows этот флаг позволил бы двум процессам занять один порт,
    # а в Linux без него сервер не перезапустить сразу.
    allow_reuse_address = os.name != "nt"

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], ConnectionError):  # браузер просто закрыли
            super().handle_error(request, client_address)


def websocket_frame(opcode, data=b""):
    size = len(data)
    if size < 126:
        return struct.pack("!BB", 0x80 | opcode, size) + data
    if size < 65536:
        return struct.pack("!BBH", 0x80 | opcode, 126, size) + data
    return struct.pack("!BBQ", 0x80 | opcode, 127, size) + data


def make_server(host, port, hub, token, library):
    """token=None - локальный режим: без пароля и без приёма трафика."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30
        disable_nagle_algorithm = True

        def do_GET(self):
            url = urlsplit(self.path)
            if not self._authorized():
                self._unauthorized()
            elif url.path in PAGES:
                name, content_type = PAGES[url.path]
                self._send(200, content_type, Path(__file__).with_name(name).read_bytes())
            elif url.path == "/api/state":
                name = parse_qs(url.query).get("agent", [None])[0]
                self._send_json(hub.state(name))
            elif url.path == "/api/live":
                self._send_json(library.live())
            elif url.path in ("/api/map", "/api/replay"):
                name = parse_qs(url.query).get("name", [""])[0]
                body = library.read(url.path[5:], name)
                if body is None:
                    return self.send_error(404)
                self._send(200, "application/json", body, {"Content-Encoding": "gzip"})
            elif url.path == "/ws":
                self._websocket()
            else:
                self.send_error(404)

        def _websocket(self):
            """Шлёт library.live() при каждом изменении."""
            key = self.headers.get("Sec-WebSocket-Key")
            if self.headers.get("Upgrade", "").lower() != "websocket" or not key:
                return self.send_error(400)
            if not self._same_origin():
                return self.send_error(403)
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            digest = hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()
            self.send_header("Sec-WebSocket-Accept", base64.b64encode(digest).decode())
            self.end_headers()
            self.close_connection = True
            last, sent = None, time.monotonic()
            try:
                while True:
                    message = json.dumps(library.live()).encode()
                    if message != last:
                        self.wfile.write(websocket_frame(0x1, message))
                        last, sent = message, time.monotonic()
                    elif time.monotonic() - sent > WEBSOCKET_PING:
                        self.wfile.write(websocket_frame(0x9))
                        sent = time.monotonic()
                    if select.select([self.connection], [], [], 0.2)[0]:
                        data = self.connection.recv(4096)
                        if not data or data[0] & 0x0F == 0x8:  # закрытие
                            return
            except OSError:
                pass  # браузер отключился

        def _same_origin(self):
            """Чужой сайт не должен обращаться к серверу от имени открытого браузера."""
            origin = self.headers.get("Origin")
            return origin is None or urlsplit(origin).netloc == self.headers.get("Host")

        def do_POST(self):
            length = self.headers.get("Content-Length", "")
            if not length.isdecimal():
                return self.send_error(411)
            length = int(length)
            if length > (MAX_UPLOAD if self.path in UPLOADS else MAX_BODY):
                return self.send_error(413)
            if not self._same_origin():
                return self.send_error(403)
            if self.path == GSI_PATH:
                return self._game_state(self.rfile.read(length))
            if not self._authorized():
                # Тело нужно дочитать, иначе агент увидит обрыв вместо кода 401.
                while length > 0 and (chunk := self.rfile.read(min(length, 65536))):
                    length -= len(chunk)
                return self._unauthorized()
            body = self.rfile.read(length)
            try:
                if self.path in UPLOADS:
                    UPLOADS[self.path](library, body)
                elif self.path == INGEST_PATH and token is not None:
                    hub.ingest(*decode_batch(body))
                else:
                    return self.send_error(404)
            except (ValueError, OverflowError) as error:
                return self._send(400, "text/plain; charset=utf-8", str(error).encode())
            self._send_json({})

        def _game_state(self, body):
            """CS2 не умеет слать заголовки, поэтому её токен лежит внутри JSON."""
            try:
                payload = json.loads(body)
                supplied = str(payload.get("auth", {}).get("token", ""))
            except (ValueError, AttributeError):
                return self.send_error(400)
            if token is not None and not hmac.compare_digest(supplied.encode(), token.encode()):
                return self._unauthorized()
            library.update_match(payload)
            self._send_json({})

        def _authorized(self):
            if token is None:
                return True
            scheme, _, value = self.headers.get("Authorization", "").partition(" ")
            if scheme.lower() == "basic":  # вход из браузера: пароль = токен
                try:
                    value = base64.b64decode(value).decode().partition(":")[2]
                except (binascii.Error, UnicodeDecodeError):
                    return False
            elif scheme.lower() != "bearer":
                return False
            return hmac.compare_digest(value.encode(), token.encode())

        def _unauthorized(self):
            self._send(
                401, "text/plain; charset=utf-8", "Нужен токен".encode(),
                {"WWW-Authenticate": 'Basic realm="CS2 traffic", charset="UTF-8"'},
            )

        def _send_json(self, data):
            self._send(200, "application/json", json.dumps(data).encode())

        def _send(self, code, content_type, body, headers=None):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Server((host, port), Handler)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--host", default="127.0.0.1", help="адрес для приёма (127.0.0.1)")
    parser.add_argument(
        "--port", type=port_number, default=DEFAULT_PORT, help=f"порт сервера ({DEFAULT_PORT})"
    )
    args = parser.parse_args()
    try:
        token = load_token(create=True)
        server = make_server(args.host, args.port, Hub(), token, Library())
    except (OSError, ValueError) as error:
        sys.exit(f"Ошибка запуска: {error}")
    shown_host = "<IP этого сервера>" if args.host in ("0.0.0.0", "") else args.host
    print(f"Веб-интерфейс: http://{shown_host}:{args.port}  (Ctrl+C - выход)")
    print("Вход: имя любое, пароль - токен")
    print(f"Токен: переменная CS2_TOKEN или файл {TOKEN_FILE}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
