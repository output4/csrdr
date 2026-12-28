import base64
import gzip
import hashlib
import http.client
import json
import socket
import struct
import tempfile
import threading
import unittest

import demo
import gsi
import mapdata
from library import Library, match_from_gsi
from server import WEBSOCKET_GUID, Hub, make_server

TOKEN = "secret"
MAP = {"name": "de_test", "pos_x": 0, "pos_y": 0, "scale": 5, "layers": [{"name": "default", "png": ""}]}
REPLAY = {"map": "de_test", "score": [13, 9], "played": "2026-12-28 20:00", "rounds": [{}] * 22}
GAME_STATE = {
    "auth": {"token": TOKEN},
    "provider": {"steamid": "1"},
    "map": {"name": "workshop/123/de_test", "phase": "live", "round": 3, "team_ct": {"score": 2}, "team_t": {"score": 1}},
    "round": {"phase": "live", "bomb": "planted"},
    "player": {"steamid": "1", "name": "me", "team": "CT", "position": "1, 2, 3", "state": {"health": 80}},
    "allplayers": {"2": {"name": "enemy", "position": "4, 5, 6"}},
}


def pack(data):
    return gzip.compress(json.dumps(data).encode())


class TextureTests(unittest.TestCase):
    def test_lz4_literals_and_overlapping_match(self):
        # литералы "abc", затем повтор 9 байт со смещением 3, затем литерал "!"
        self.assertEqual(mapdata.lz4_block(b"\x35abc\x03\x00\x10!", 13), b"abcabcabcabc!")
        with self.assertRaises(ValueError):
            mapdata.lz4_block(b"\x30abc", 5)

    def test_dxt5_solid_block(self):
        red = 0b11111 << 11
        block = bytes([128, 128]) + bytes(6) + struct.pack("<HHI", red, red, 0)
        self.assertEqual(mapdata.dxt5(block, 4, 4), bytes([0, 0, 255, 128]) * 16)

    def test_overview_parsing(self):
        text = '// комментарий\n"de_x"\n{\n "pos_x" "-10" // левый край\n "verticalsections" { "lower" { "AltitudeMax" "5" } }\n}'
        self.assertEqual(
            mapdata.parse_keyvalues(text), {"de_x": {"pos_x": "-10", "verticalsections": {"lower": {"altitudemax": "5"}}}}
        )


class DemoTests(unittest.TestCase):
    def test_knife_round_and_warmup_are_skipped(self):
        def freeze(tick, played, warmup=False):
            return {"tick": tick, "total_rounds_played": played, "is_warmup_period": warmup}

        freezes = [freeze(100, 0), freeze(300, 0, True), freeze(500, 0), freeze(1000, 1)]
        self.assertEqual(
            demo.split_rounds(freezes, [{"tick": 200}, {"tick": 900}], 1500), [(0, 500, 900), (1, 1000, 1500)]
        )

    def test_missing_frames_repeat_last_known(self):
        columns = demo._columns({1: (5, 6, 7, 8, 100), 3: (9, 6, 7, 8, 0)}, 5)
        self.assertEqual((columns["x"], columns["hp"]), ([5, 5, 5, 9, 9], [100, 100, 100, 0, 0]))


class GameStateTests(unittest.TestCase):
    def test_positions_and_other_players_are_dropped(self):
        match = match_from_gsi(GAME_STATE)
        self.assertEqual((match["map"], match["ct"], match["t"], match["bomb"]), ("de_test", 2, 1, "planted"))
        self.assertEqual((match["player"]["name"], match["player"]["health"]), ("me", 80))
        self.assertNotIn("position", json.dumps(match))
        self.assertNotIn("enemy", json.dumps(match))

    def test_spectated_player_is_not_shown(self):
        payload = {**GAME_STATE, "player": {"steamid": "2", "name": "enemy", "state": {"health": 5}}}
        self.assertIsNone(match_from_gsi(payload)["player"])

    def test_menu_and_garbage(self):
        for payload in ({}, {"map": None}, {"map": "x", "player": 5}):
            self.assertIsNone(match_from_gsi(payload))

    def test_config_does_not_request_positions(self):
        text = gsi.config("http://127.0.0.1:9000", TOKEN)
        self.assertIn('"uri" "http://127.0.0.1:9000/api/gsi"', text)
        self.assertNotIn("position", text)
        self.assertNotIn("allplayers", text)


class ServerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.server = make_server("127.0.0.1", 0, Hub(), TOKEN, Library(self.folder))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, body=None, token=TOKEN, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(connection.close)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, response.read()

    def test_upload_and_download(self):
        self.assertEqual(self.request("POST", "/api/map", pack(MAP))[0], 200)
        self.assertEqual(self.request("POST", "/api/replay", pack(REPLAY))[0], 200)
        live = json.loads(self.request("GET", "/api/live")[1])
        self.assertEqual((live["maps"], live["replays"][0]["rounds"]), (["de_test"], 22))
        status, body = self.request("GET", "/api/replay?name=" + live["replays"][0]["id"])
        self.assertEqual((status, json.loads(gzip.decompress(body))), (200, REPLAY))
        self.assertEqual(Library(self.folder).live()["replays"], live["replays"])  # после перезапуска

    def test_bad_uploads_and_names(self):
        evil = {**MAP, "name": "../../evil"}
        for path, body in (("/api/map", pack(evil)), ("/api/map", b"plain"), ("/api/replay", pack({})), ("/api/replay", pack([]))):
            self.assertEqual(self.request("POST", path, body)[0], 400, (path, body))
        for name in ("..%2F..%2Fserver", "none", ""):
            self.assertEqual(self.request("GET", "/api/map?name=" + name)[0], 404)

    def test_access(self):
        self.assertEqual(self.request("POST", "/api/map", pack(MAP), token=None)[0], 401)
        self.assertEqual(self.request("GET", "/api/live", token=None)[0], 401)
        self.assertEqual(self.request("GET", "/ws", token=None)[0], 401)
        self.assertEqual(self.request("POST", "/api/map", pack(MAP), Origin="http://evil.example")[0], 403)
        wrong = json.dumps({**GAME_STATE, "auth": {"token": "x"}})
        self.assertEqual(self.request("POST", "/api/gsi", wrong, token=None)[0], 401)
        self.assertEqual(self.request("POST", "/api/gsi", "[]", token=None)[0], 400)

    def test_websocket_pushes_match_change(self):
        key = base64.b64encode(b"0123456789abcdef").decode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s, s.makefile("rb") as stream:
            s.sendall(
                f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode()
            )
            self.assertIn(b"101", stream.readline())
            headers = dict(iter(lambda: tuple(stream.readline().decode().strip().partition(": ")[::2]), ("", "")))
            expected = base64.b64encode(hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()).decode()
            self.assertEqual(headers["Sec-WebSocket-Accept"], expected)

            def message():
                first, size = stream.read(2)
                self.assertEqual(first, 0x81)
                if size == 126:
                    (size,) = struct.unpack("!H", stream.read(2))
                return json.loads(stream.read(size))

            self.assertIsNone(message()["match"])
            self.assertEqual(self.request("POST", "/api/gsi", json.dumps(GAME_STATE), token=None)[0], 200)
            self.assertEqual(message()["match"]["map"], "de_test")


if __name__ == "__main__":
    unittest.main()
