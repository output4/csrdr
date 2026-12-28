"""Включает Game State Integration: CS2 сама сообщает серверу карту и счёт.

  python gsi.py                                 на панель этого ПК
  python gsi.py --host 203.0.113.5 --port 9000  на удалённый server.py
  python gsi.py --remove                        выключить

Создаёт один файл настроек в папке cfg игры. После этого перезапустите CS2.
Токен сохраняется в этом файле открытым текстом.
"""
import argparse
import sys
from pathlib import Path

import client
from mapdata import find_game
from protocol import load_token

FILE_NAME = "gamestate_integration_csrdr.cfg"
# Позиции не запрашиваются: только карта, раунд и состояние самого игрока.
DATA = ("provider", "map", "round", "player_id", "player_state", "player_match_stats")


def config(url, token):
    data = "\n".join(f'        "{name}" "1"' for name in DATA)
    return f'''"csrdr"
{{
    "uri" "{url}/api/gsi"
    "timeout" "5.0"
    "buffer" "0.5"
    "throttle" "0.5"
    "heartbeat" "10.0"
    "auth"
    {{
        "token" "{token or ''}"
    }}
    "data"
    {{
{data}
    }}
}}
'''


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    client.add_arguments(parser)
    parser.add_argument("--game", type=Path, help="папка game\\csgo, если не нашлась сама")
    parser.add_argument("--remove", action="store_true", help="удалить файл настроек")
    args = parser.parse_args()
    try:
        target = (args.game or find_game()) / "cfg" / FILE_NAME
        if args.remove:
            target.unlink(missing_ok=True)
            print(f"Удалено: {target}")
        else:
            target.write_text(config(client.server_url(args), load_token()), encoding="utf-8")
            print(f"Создано: {target}\nПерезапустите CS2.")
    except (OSError, ValueError) as error:
        sys.exit(f"Ошибка: {error}")


if __name__ == "__main__":
    main()
