"""Схемы карт из установленной CS2: извлечение и отправка на сервер.

  python mapdata.py                                 на панель этого ПК
  python mapdata.py --host 203.0.113.5 --port 9000  на удалённый server.py

Файлы игры только читаются. Повторите после обновления CS2, если карты изменились.
"""
import argparse
import base64
import re
import struct
import sys
import zlib
from pathlib import Path

import client

GAME = Path("steamapps/common/Counter-Strike Global Offensive/game/csgo")
IMAGES = "panorama/images/overheadmaps/"
OVERVIEWS = "resource/overviews/"
_DXT5 = 2
_BGRA8888 = 28
_COMPRESSED_MIPS = 4


def find_game():
    """Папка game/csgo по данным Steam."""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as key:
            steam = Path(winreg.QueryValueEx(key, "SteamPath")[0])
        config = (steam / "steamapps/libraryfolders.vdf").read_text(encoding="utf-8")
    except OSError as error:
        raise FileNotFoundError("Steam не найден, укажите папку через --game") from error
    libraries = [Path(p.replace("\\\\", "\\")) for p in re.findall(r'"path"\s+"([^"]+)"', config)]
    for library in [steam, *libraries]:
        if (library / GAME / "pak01_dir.vpk").exists():
            return library / GAME
    raise FileNotFoundError("CS2 не найдена, укажите папку game\\csgo через --game")


class Vpk:
    """Чтение архива Valve (VPK версии 2)."""

    def __init__(self, folder):
        self.folder = Path(folder)
        data = (self.folder / "pak01_dir.vpk").read_bytes()
        signature, version, tree_size = struct.unpack_from("<III", data, 0)
        if signature != 0x55AA1234 or version != 2:
            raise ValueError("неизвестный формат pak01_dir.vpk")
        self._data, self._base, self.files = data, 28 + tree_size, {}
        position = 28

        def text():
            nonlocal position
            end = data.index(b"\0", position)
            value = data[position:end].decode("utf-8", "replace")
            position = end + 1
            return value

        while extension := text():
            while folder_name := text():
                while name := text():
                    _, preload, archive, offset, size, _ = struct.unpack_from("<IHHIIH", data, position)
                    position += 18
                    self.files[f"{folder_name}/{name}.{extension}"] = (position, preload, archive, offset, size)
                    position += preload

    def read(self, name):
        start, preload, archive, offset, size = self.files[name]
        head = self._data[start : start + preload]
        if archive == 0x7FFF:  # содержимое лежит в самом каталоге
            return head + self._data[self._base + offset : self._base + offset + size]
        with open(self.folder / f"pak01_{archive:03}.vpk", "rb") as f:
            f.seek(offset)
            return head + f.read(size)


def lz4_block(data, size):
    out, i = bytearray(), 0

    def extended(length):
        nonlocal i
        if length == 15:
            while True:
                extra = data[i]
                i += 1
                length += extra
                if extra != 255:
                    break
        return length

    while i < len(data):
        token = data[i]
        i += 1
        literals = extended(token >> 4)
        out += data[i : i + literals]
        i += literals
        if i >= len(data):
            break  # последняя последовательность состоит только из литералов
        distance = data[i] | data[i + 1] << 8
        i += 2
        length = extended(token & 15) + 4
        start = len(out) - distance
        if distance == 0 or start < 0:
            raise ValueError("повреждённые данные LZ4")
        if distance >= length:
            out += out[start : start + length]
        else:  # источник и результат перекрываются: повторяющийся узор
            pattern = bytes(out[start:])
            out += (pattern * (length // distance + 1))[:length]
    if len(out) != size:
        raise ValueError(f"LZ4: получено {len(out)} байт вместо {size}")
    return bytes(out)


def dxt5(data, width, height):
    """Распаковывает блоки 4x4 в BGRA."""
    out, row = bytearray(width * height * 4), width * 4
    position = 0
    for by in range(0, height, 4):
        for bx in range(0, width, 4):
            a0, a1 = data[position], data[position + 1]
            alpha_bits = int.from_bytes(data[position + 2 : position + 8], "little")
            c0, c1, color_bits = struct.unpack_from("<HHI", data, position + 8)
            position += 16
            if a0 > a1:
                alphas = [a0, a1] + [((7 - i) * a0 + i * a1) // 7 for i in range(1, 7)]
            else:
                alphas = [a0, a1] + [((5 - i) * a0 + i * a1) // 5 for i in range(1, 5)] + [0, 255]
            first, second = (
                ((c & 31) * 255 // 31, (c >> 5 & 63) * 255 // 63, (c >> 11) * 255 // 31) for c in (c0, c1)
            )
            colors = [
                bytes(first), bytes(second),
                bytes((2 * p + q) // 3 for p, q in zip(first, second)),
                bytes((p + 2 * q) // 3 for p, q in zip(first, second)),
            ]
            for y in range(4):
                line = b"".join(
                    colors[color_bits >> 2 * (y * 4 + x) & 3] + bytes((alphas[alpha_bits >> 3 * (y * 4 + x) & 7],))
                    for x in range(4)
                )
                start = (by + y) * row + bx * 4
                out[start : start + 16] = line
    return bytes(out)


def png(width, height, bgra):
    pixels = bytearray(bgra)
    pixels[0::4], pixels[2::4] = bgra[2::4], bgra[0::4]
    row = width * 4
    raw = b"".join(b"\0" + pixels[y * row : (y + 1) * row] for y in range(height))

    def chunk(kind, body):
        return struct.pack("!I", len(body)) + kind + body + struct.pack("!I", zlib.crc32(kind + body))

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def texture_to_png(data):
    """Самый крупный уровень текстуры .vtex_c в виде PNG."""
    (block_offset, block_count) = struct.unpack_from("<II", data, 8)
    for i in range(block_count):
        entry = 8 + block_offset + i * 12
        if data[entry : entry + 4] == b"DATA":
            header = entry + 4 + struct.unpack_from("<I", data, entry + 4)[0]
            break
    else:
        raise ValueError("в текстуре нет блока DATA")
    width, height, _, pixel_format, _ = struct.unpack_from("<HHHBB", data, header + 20)
    if pixel_format not in (_BGRA8888, _DXT5) or width % 4 or height % 4:
        raise ValueError(f"формат текстуры {pixel_format} не поддерживается")
    size = width * height * (4 if pixel_format == _BGRA8888 else 1)
    extra_offset, extra_count = struct.unpack_from("<II", data, header + 32)
    stored = size
    for i in range(extra_count):
        entry = header + 32 + extra_offset + i * 12
        kind, offset, _ = struct.unpack_from("<III", data, entry)
        if kind == _COMPRESSED_MIPS:
            body = entry + 4 + offset
            compressed, sizes_offset = struct.unpack_from("<II", data, body)
            if compressed:
                (stored,) = struct.unpack_from("<I", data, body + 4 + sizes_offset)
    pixels = data[-stored:]  # крупный уровень всегда последний
    if stored < size:
        pixels = lz4_block(pixels, size)
    return png(width, height, pixels if pixel_format == _BGRA8888 else dxt5(pixels, width, height))


def parse_keyvalues(text):
    tokens = re.findall(r'"([^"]*)"|([{}])', re.sub(r"//[^\n]*", "", text))
    position = 0

    def block():
        nonlocal position
        result = {}
        while position < len(tokens):
            key, brace = tokens[position]
            position += 1
            if brace == "}":
                break
            value, brace = tokens[position]
            position += 1
            result[key.lower()] = block() if brace == "{" else value
        return result

    return block()


def map_names(pak):
    """Карты, у которых есть и описание, и схема."""
    names = (n[len(OVERVIEWS) : -4] for n in pak.files if n.startswith(OVERVIEWS))
    return sorted(n for n in names if _image_name(pak, n))


def _image_name(pak, name):
    for suffix in ("_radar_psd", "_radar_tga"):
        if (path := f"{IMAGES}{name}{suffix}.vtex_c") in pak.files:
            return path
    return None


def load_map(pak, name):
    overview = next(iter(parse_keyvalues(pak.read(f"{OVERVIEWS}{name}.txt").decode("utf-8-sig", "replace")).values()))
    sections = overview.get("verticalsections") or {"default": {}}
    layers = []
    for section, limits in sections.items():
        path = _image_name(pak, name if section == "default" else f"{name}_{section}")
        if path:
            layers.append(
                {
                    "name": section,
                    "min": float(limits.get("altitudemin", -1e6)),
                    "max": float(limits.get("altitudemax", 1e6)),
                    "png": base64.b64encode(texture_to_png(pak.read(path))).decode(),
                }
            )
    return {
        "name": name,
        "pos_x": float(overview["pos_x"]),
        "pos_y": float(overview["pos_y"]),
        "scale": float(overview["scale"]),
        "layers": layers,
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    client.add_arguments(parser)
    parser.add_argument("--game", type=Path, help="папка game\\csgo, если не нашлась сама")
    args = parser.parse_args()
    try:
        server = client.Client(args)
        pak = Vpk(args.game or find_game())
        for name in map_names(pak):
            try:
                data = load_map(pak, name)
            except (ValueError, KeyError) as error:
                print(f"{name}: пропущена ({error})")
                continue
            server.post_json("/api/map", data)
            print(f"{name}: уровней {len(data['layers'])}", flush=True)
    except (OSError, ValueError) as error:
        sys.exit(f"Ошибка: {error}")


if __name__ == "__main__":
    main()
