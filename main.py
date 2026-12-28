"""Агент: собирает сетевой трафик CS2 (только наблюдение).

  python main.py                             захват и панель на этом же ПК
  python main.py --host 127.0.0.1 --port 9000  захват и отправка на server.py
  python main.py --send https://example.com  то же через HTTPS
  python main.py --record match.pcap         запись, файл открывается в Wireshark
  python main.py --replay match.pcap         повтор записи вместо захвата
  python main.py --simulate                  ненастоящий трафик для проверки

Для захвата нужен терминал администратора. Токен для отправки берётся из
переменной CS2_TOKEN или файла token.txt рядом с программой.
"""
import argparse
import socket
import sys
import threading
import webbrowser

import capture
from analyzer import Analyzer
from library import Library
from protocol import DEFAULT_PORT, TOKEN_FILE, load_token, port_number
from server import Hub, make_server
from uploader import Uploader


class LocalAgent:
    """Источник на этом же ПК, показывается без отправки по сети."""

    online = True
    received = 0.0

    def __init__(self, source):
        self.source = source
        self.analyzer = Analyzer()

    def state(self):
        return {"status": self.source.status, **self.analyzer.snapshot(capture.now())}


def make_source(args):
    if args.simulate:
        return capture.SimulatedSource()
    if args.replay:
        return capture.ReplaySource(args.replay)
    if sys.platform != "win32":
        sys.exit("Живой захват работает только в Windows. Доступны --replay и --simulate.")
    ip = args.ip or capture.default_ip()
    try:
        source = capture.LiveSource(args.process, ip)
    except PermissionError:
        sys.exit("Нужны права администратора: откройте PowerShell от имени администратора.")
    print(f"Слушаю интерфейс {ip}")
    return source


def make_uploader(args, source):
    token = load_token()
    if not token:
        sys.exit(f"Нет токена: задайте CS2_TOKEN или скопируйте с сервера {TOKEN_FILE.name}.")
    uploader = Uploader(args.send, token, args.name, lambda: source.status, capture.now, args.port)
    if uploader.insecure:
        print("ВНИМАНИЕ: http:// не шифруется, токен и пакеты видны в сети. Лучше HTTPS или SSH-туннель.")
    return uploader


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--replay", metavar="FILE", help="воспроизвести pcap")
    mode.add_argument("--simulate", action="store_true", help="синтетический трафик")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--host", help="отправлять на server.py по этому IP или имени (HTTP)")
    target.add_argument("--send", metavar="URL", help="то же, но полный адрес, например с https://")
    parser.add_argument("--name", default=socket.gethostname(), help="имя агента на сервере")
    parser.add_argument("--record", metavar="FILE", help="записывать пакеты в pcap")
    parser.add_argument("--process", default="cs2.exe", help="имя процесса (cs2.exe)")
    parser.add_argument("--ip", help="IP сетевого интерфейса, если автовыбор ошибся (VPN)")
    parser.add_argument(
        "--port", type=port_number,
        help=f"порт сервера, а без --host и --send - порт локальной панели ({DEFAULT_PORT})",
    )
    parser.add_argument("--no-browser", action="store_true", help="не открывать браузер")
    args = parser.parse_args()
    if args.record and args.replay:
        parser.error("--record нельзя использовать вместе с --replay")
    if args.host is not None:
        if not args.host or any(c in args.host for c in ":/@?# "):
            parser.error("--host принимает только IP или имя; порт задаёт --port, полный адрес - --send")
        args.send = f"http://{args.host}"
        args.port = args.port or DEFAULT_PORT

    server = uploader = None
    try:
        source = make_source(args)
        if args.send:
            uploader = make_uploader(args, source)
            consume = uploader.add
        else:
            hub, agent = Hub(), LocalAgent(source)
            hub.agents[args.name] = agent
            server = make_server("127.0.0.1", args.port or DEFAULT_PORT, hub, None, Library())
            consume = agent.analyzer.add
        writer = capture.PcapWriter(args.record) if args.record else None
    except (OSError, ValueError) as error:
        sys.exit(f"Ошибка запуска: {error}")

    def sink(packet, raw):
        consume(packet)
        if writer:
            writer.write(packet.ts, packet.outbound, raw)

    stop = threading.Event()

    def run_source():
        try:
            source.run(sink, stop)
        except Exception as error:
            source.status = f"Захват остановлен из-за ошибки: {error}"
            raise

    workers = [threading.Thread(target=run_source, daemon=True)]
    if uploader:
        workers.append(threading.Thread(target=uploader.run, args=(stop,), daemon=True))
    for worker in workers:
        worker.start()
    try:
        if uploader:
            print(f"Отправляю на {uploader.address} как «{args.name}»  (Ctrl+C - выход)", flush=True)
            while workers[-1].is_alive():
                workers[-1].join(0.5)
        else:
            url = f"http://127.0.0.1:{server.server_address[1]}"
            print(f"Панель: {url}  (Ctrl+C - выход)", flush=True)
            if not args.no_browser:
                webbrowser.open(url)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        for worker in workers:
            worker.join(timeout=3)
        if server:
            server.server_close()
        if writer:
            writer.close()
            print(f"Записано: {args.record}")
    if uploader and uploader.error:
        sys.exit(f"Отправка остановлена: {uploader.error}")


if __name__ == "__main__":
    main()
