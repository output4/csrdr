"""Разбор демо CS2 после матча и отправка на вкладку «Карта».

  pip install -r requirements.txt
  python demo.py match.dem                                 на панель этого ПК
  python demo.py match.dem.zst --host 203.0.113.5 --port 9000

Принимает .dem, .dem.gz и .dem.zst. Демо остаётся на этом ПК, на сервер уходит
только результат: позиции, убийства, гранаты и бомба.
"""
import argparse
import gzip
import shutil
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import client

TICKRATE = 64
STEP = 8  # позиция каждые 8 тиков, 8 раз в секунду; между ними браузер сглаживает
SIDES = (2, 3)  # 2 - T, 3 - CT
# событие: (вид, событие окончания, длительность по умолчанию в секундах)
GRENADES = {
    "smokegrenade_detonate": ("smoke", "smokegrenade_expired", 22),
    "inferno_startburn": ("fire", "inferno_expire", 7),
    "flashbang_detonate": ("flash", None, 0.6),
    "hegrenade_detonate": ("he", None, 0.6),
}


@contextmanager
def unpacked(path):
    """Путь к распакованному .dem; временный файл удаляется после разбора."""
    if path.suffix not in (".gz", ".zst"):
        yield path
        return
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        target = Path(folder) / "match.dem"
        with open(path, "rb") as source, open(target, "wb") as output:
            if path.suffix == ".gz":
                with gzip.open(source) as stream:
                    shutil.copyfileobj(stream, output)
            else:
                import zstandard

                zstandard.ZstdDecompressor().copy_stream(source, output)
        yield target


def split_rounds(freeze_ends, round_ends, last_tick):
    """[(сыграно раундов до этого, начало, конец)].

    Ножевой раунд и рестарты повторяют тот же счётчик, поэтому берётся последний.
    """
    starts = {}
    for event in sorted(freeze_ends, key=lambda e: e["tick"]):
        if not event["is_warmup_period"]:
            starts[int(event["total_rounds_played"])] = int(event["tick"])
    borders = sorted({int(e["tick"]) for e in [*round_ends, *freeze_ends]} | {last_tick})
    rounds = []
    for played, start in sorted(starts.items()):
        end = next((tick for tick in borders if tick > start), None)
        if end:
            rounds.append((played, start, end))
    return rounds


def parse(path):
    try:
        from demoparser2 import DemoParser
    except ImportError as error:
        raise ValueError("нужен парсер: pip install -r requirements.txt") from error

    parser = DemoParser(str(path))
    map_name = parser.parse_header()["map_name"]
    available = set(parser.list_game_events())

    def events(name, **options):
        if name not in available:
            return []
        frame = parser.parse_event(name, **options)
        return frame.to_dict("records") if len(frame) else []

    deaths = events("player_death")
    finish = events("cs_win_panel_match")
    last_tick = int(finish[-1]["tick"]) if finish else max(
        (int(d["tick"]) + 5 * TICKRATE for d in deaths), default=0
    )
    rounds = split_rounds(
        events("round_freeze_end", other=["total_rounds_played", "is_warmup_period"]),
        events("round_officially_ended"),
        last_tick,
    )
    if not rounds:
        raise ValueError("в демо не нашлось сыгранных раундов")

    # Позиции: одна таблица на все раунды, затем раскладка по кадрам.
    slots = {}
    for index, (_, start, end) in enumerate(rounds):
        for frame, tick in enumerate(range(start, end, STEP)):
            slots[tick] = (index, frame)
    table = parser.parse_ticks(
        ["X", "Y", "Z", "yaw", "health", "is_alive", "team_num", "team_rounds_total"],
        ticks=sorted([*slots, last_tick]),
    )
    players, tracks = {}, {}
    scores = [{} for _ in rounds]
    final = {}
    columns = ("tick", "steamid", "name", "team_num", "team_rounds_total", "X", "Y", "Z", "yaw", "health", "is_alive")
    for tick, steamid, name, team, wins, x, y, z, yaw, health, alive in zip(*(table[c].tolist() for c in columns)):
        if team not in SIDES:
            continue
        if tick == last_tick:
            final[int(team)] = int(wins)
        if tick not in slots or x != x:  # NaN: игрок ещё не появился
            continue
        index, frame = slots[tick]
        player = players.setdefault(str(steamid), {"name": name})
        player["name"] = name
        track = tracks.setdefault((index, str(steamid)), {"side": int(team), "frames": {}})
        track["frames"][frame] = (int(x), int(y), int(z), int(yaw), int(health) if alive else 0)
        scores[index].setdefault(int(team), int(wins))

    ids = {steamid: i for i, steamid in enumerate(players)}

    def player_index(value):
        return ids.get(str(value))

    result = []
    for index, (played, start, end) in enumerate(rounds):
        count = len(range(start, end, STEP))
        round_players = []
        for steamid in players:
            track = tracks.get((index, steamid))
            round_players.append(track and {"side": track["side"], **_columns(track["frames"], count)})
        result.append(
            {
                "number": played + 1,
                "ct": scores[index].get(3, 0),
                "t": scores[index].get(2, 0),
                "length": round((end - start) / TICKRATE, 2),
                "players": round_players,
                "kills": [
                    {
                        "at": _seconds(d["tick"], start),
                        "by": player_index(d["attacker_steamid"]),
                        "who": player_index(d["user_steamid"]),
                        "weapon": str(d["weapon"]),
                        "headshot": bool(d["headshot"]),
                    }
                    for d in deaths
                    if start <= d["tick"] < end
                ],
                "grenades": [],
                "bomb": [],
            }
        )

    def add(kind, tick, item):
        for target, (_, start, end) in zip(result, rounds):
            if start <= tick < end:
                target[kind].append({"at": _seconds(tick, start), **item})

    for name, (kind, ending, duration) in GRENADES.items():
        endings = events(ending) if ending else []
        for e in events(name):
            stop = min(
                (o["tick"] for o in endings if o["entityid"] == e["entityid"] and 0 < o["tick"] - e["tick"] < 30 * TICKRATE),
                default=e["tick"] + duration * TICKRATE,
            )
            add("grenades", e["tick"], {
                "kind": kind, "for": round((stop - e["tick"]) / TICKRATE, 2),
                "x": int(e["x"]), "y": int(e["y"]), "z": int(e["z"]),
            })
    for e in events("bomb_planted", player=["X", "Y", "Z"]):
        add("bomb", e["tick"], {"kind": "planted", "x": int(e["user_X"]), "y": int(e["user_Y"]), "z": int(e["user_Z"])})
    for name, kind in (("bomb_defused", "defused"), ("bomb_exploded", "exploded")):
        for e in events(name):
            add("bomb", e["tick"], {"kind": kind})

    return {
        "map": map_name,
        "score": [final.get(3, result[-1]["ct"]), final.get(2, result[-1]["t"])],
        "rate": TICKRATE / STEP,
        "players": [p["name"] for p in players.values()],
        "rounds": result,
    }


def _seconds(tick, start):
    return round((int(tick) - start) / TICKRATE, 2)


def _columns(frames, count):
    """Кадры игрока столбцами; пропуски заполняются последним известным значением."""
    current = frames[min(frames)]
    rows = []
    for frame in range(count):
        current = frames.get(frame, current)
        rows.append(current)
    return dict(zip(("x", "y", "z", "yaw", "hp"), (list(c) for c in zip(*rows))))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("demo", type=Path)
    client.add_arguments(parser)
    args = parser.parse_args()
    try:
        server = client.Client(args)
        print("Разбираю демо...", flush=True)
        with unpacked(args.demo) as path:
            replay = parse(path)
        replay["played"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(args.demo.stat().st_mtime))
        print(f"{replay['map']}: раундов {len(replay['rounds'])}, игроков {len(replay['players'])}")
        server.post_json("/api/replay", replay)
        print(f"Готово: {server.url}/#map")
    except (OSError, ValueError, ImportError) as error:
        sys.exit(f"Ошибка: {error}")


if __name__ == "__main__":
    main()
