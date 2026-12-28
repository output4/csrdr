"""Общее для агента и сервера: формат пачки пакетов и токен доступа.

Пачка: длина заголовка (uint32), JSON-заголовок, затем пакеты подряд.
Заголовок: name, session, seq, sent_at, status, dropped.
"""
import argparse
import json
import os
import secrets
import socket
import struct
from pathlib import Path
from typing import NamedTuple

DEFAULT_PORT = 8765
INGEST_PATH = "/api/packets"
MAX_BODY = 4 * 1024 * 1024
TOKEN_ENV = "CS2_TOKEN"
TOKEN_FILE = Path(__file__).with_name("token.txt")

_LENGTH = struct.Struct("!I")
# время, исходящий, локальный порт, удалённый IP, удалённый порт, длина данных
_RECORD = struct.Struct("!d?H4sHH")


class Packet(NamedTuple):
    ts: float
    outbound: bool
    local_port: int
    remote_ip: str
    remote_port: int
    payload: bytes


def encode_batch(header, packets):
    head = json.dumps(header).encode()
    parts = [_LENGTH.pack(len(head)), head]
    for p in packets:
        parts.append(
            _RECORD.pack(
                p.ts, p.outbound, p.local_port, socket.inet_aton(p.remote_ip),
                p.remote_port, len(p.payload),
            )
        )
        parts.append(p.payload)
    return b"".join(parts)


def decode_batch(body):
    """Возвращает (заголовок, пакеты). ValueError, если данные повреждены."""
    try:
        (head_size,) = _LENGTH.unpack_from(body, 0)
        offset = _LENGTH.size + head_size
        raw = json.loads(body[_LENGTH.size : offset])
        header = {
            "name": str(raw["name"])[:64],
            "session": str(raw["session"]),
            "seq": int(raw["seq"]),
            "sent_at": float(raw["sent_at"]),
            "status": str(raw["status"])[:200],
            "dropped": int(raw["dropped"]),
        }
        packets = []
        while offset < len(body):
            ts, outbound, local_port, ip, remote_port, size = _RECORD.unpack_from(body, offset)
            offset += _RECORD.size
            if offset + size > len(body):
                raise ValueError("пакет обрезан")
            packets.append(
                Packet(ts, outbound, local_port, socket.inet_ntoa(ip), remote_port, body[offset : offset + size])
            )
            offset += size
        return header, packets
    except (struct.error, KeyError, TypeError, OverflowError) as error:
        raise ValueError(f"неверный формат пачки: {error}") from error


def port_number(text):
    """Тип аргумента --port для argparse."""
    if not text.isdecimal() or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError(f"порт должен быть числом от 1 до 65535, а не «{text}»")
    return int(text)


def load_token(create=False):
    """Токен из переменной CS2_TOKEN или token.txt. None, если его нет."""
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token and TOKEN_FILE.exists():
        token = TOKEN_FILE.read_text(encoding="ascii").strip()
    if not token and create:
        token = secrets.token_urlsafe(24)
        descriptor = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as f:
            f.write(token + "\n")
    return token or None
