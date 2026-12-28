"""Данные вкладки «Карта»: схемы и разобранные демо на диске, текущий матч в памяти."""
import hashlib
import json
import os
import re
import threading
import time
import zlib
from pathlib import Path

DATA = Path(__file__).with_name("data")
MAX_UNPACKED = 200 * 1024 * 1024
MATCH_TTL = 35  # CS2 напоминает о себе каждые 10 с
_NAME = re.compile(r"[a-z0-9_]{1,64}")


def unpack(body):
    """JSON из gzip с ограничением размера."""
    decoder = zlib.decompressobj(31)
    try:
        raw = decoder.decompress(body, MAX_UNPACKED)
    except zlib.error as error:
        raise ValueError("ожидались данные gzip") from error
    if not decoder.eof:
        raise ValueError("данные обрезаны или слишком велики")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("ожидался объект JSON")
    return data


def _dict(value):
    return value if isinstance(value, dict) else {}


def match_from_gsi(payload):
    """Только карта, счёт, раунд и сам игрок. Остальное, включая позиции, отбрасывается."""
    game = _dict(payload.get("map"))
    if not game.get("name"):
        return None  # игрок в меню
    current = _dict(payload.get("round"))
    match = {
        "map": str(game["name"]).replace("\\", "/").rsplit("/", 1)[-1].lower(),
        "mode": game.get("mode"),
        "phase": game.get("phase"),
        "round": game.get("round"),
        "ct": _dict(game.get("team_ct")).get("score"),
        "t": _dict(game.get("team_t")).get("score"),
        "round_phase": current.get("phase"),
        "bomb": current.get("bomb"),
        "player": None,
    }
    # После смерти игра присылает того, за кем вы наблюдаете.
    player, owner = _dict(payload.get("player")), _dict(payload.get("provider")).get("steamid")
    if owner and player.get("steamid") == owner:
        state, stats = _dict(player.get("state")), _dict(player.get("match_stats"))
        match["player"] = {
            "name": player.get("name"),
            "team": player.get("team"),
            **{key: state.get(key) for key in ("health", "armor", "money")},
            **{key: stats.get(key) for key in ("kills", "assists", "deaths")},
        }
    return match


class Library:
    def __init__(self, folder=DATA):
        self._maps, self._replays = Path(folder) / "maps", Path(folder) / "replays"
        self._lock = threading.Lock()
        self._list = {}
        self._match, self._match_time = None, None
        for path in self._replays.glob("*.json.gz"):
            try:
                self._list[path.name[:-8]] = self._summary(unpack(path.read_bytes()), path)
            except (OSError, ValueError, KeyError, TypeError) as error:
                print(f"Пропускаю повреждённый файл {path}: {error}")

    @staticmethod
    def _summary(data, path):
        return {
            "id": path.name[:-8],
            "map": str(data["map"]),
            "score": [int(s) for s in data["score"]],
            "played": str(data["played"]),
            "rounds": len(data["rounds"]),
        }

    @staticmethod
    def _store(path, body):
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(f".{threading.get_ident()}.tmp")
        temporary.write_bytes(body)
        os.replace(temporary, path)

    def add_map(self, body):
        data = unpack(body)
        name = data.get("name")
        if not isinstance(name, str) or not _NAME.fullmatch(name) or not data.get("layers"):
            raise ValueError("неверное описание карты")
        self._store(self._maps / f"{name}.json.gz", body)

    def add_replay(self, body):
        path = self._replays / f"{hashlib.sha256(body).hexdigest()[:16]}.json.gz"
        try:
            summary = self._summary(unpack(body), path)
        except (KeyError, TypeError) as error:
            raise ValueError(f"неверный формат демо: {error}") from error
        self._store(path, body)
        with self._lock:
            self._list[summary["id"]] = summary

    def read(self, kind, name):
        """Сжатый JSON карты или демо, None если такого нет."""
        folder = {"map": self._maps, "replay": self._replays}[kind]
        if not _NAME.fullmatch(name or ""):
            return None
        try:
            return (folder / f"{name}.json.gz").read_bytes()
        except FileNotFoundError:
            return None

    def update_match(self, payload):
        with self._lock:
            self._match, self._match_time = match_from_gsi(payload), time.monotonic()

    def live(self):
        """То, что рассылается по WebSocket при каждом изменении."""
        with self._lock:
            connected = self._match_time is not None and time.monotonic() - self._match_time < MATCH_TTL
            return {
                "connected": connected,
                "match": self._match if connected else None,
                "replays": sorted(self._list.values(), key=lambda r: (r["played"], r["id"]), reverse=True),
                "maps": sorted(p.name[:-8] for p in self._maps.glob("*.json.gz")),
            }
