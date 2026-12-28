"""Отправка разовых данных на сервер: карты и разобранные демо."""
import gzip
import json
import urllib.error
import urllib.request

from protocol import DEFAULT_PORT, load_token, port_number


def add_arguments(parser):
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--host", default="127.0.0.1", help="IP или имя сервера (127.0.0.1)")
    target.add_argument("--send", metavar="URL", help="полный адрес, например https://example.com")
    parser.add_argument(
        "--port", type=port_number, help=f"порт сервера, с --host по умолчанию {DEFAULT_PORT}"
    )


def server_url(args):
    if not args.send:
        if not args.host or any(c in args.host for c in ":/@?# "):
            raise ValueError("--host принимает только IP или имя; полный адрес - --send")
        return f"http://{args.host}:{args.port or DEFAULT_PORT}"
    if not args.send.startswith(("http://", "https://")):
        raise ValueError("адрес в --send должен начинаться с http:// или https://")
    if args.port:
        raise ValueError("с --send порт указывается в самом адресе")
    return args.send.rstrip("/")


class Client:
    def __init__(self, args):
        self.url = server_url(args)
        self._token = load_token()  # локальной панели main.py токен не нужен

    def post_json(self, path, data):
        headers = {"Content-Type": "application/json", "Content-Encoding": "gzip"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        body = gzip.compress(json.dumps(data, separators=(",", ":")).encode(), mtime=0)
        request = urllib.request.Request(self.url + path, body, headers)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code == 401:
                raise ValueError("сервер не принял токен (CS2_TOKEN или token.txt)") from error
            detail = error.read().decode("utf-8", "replace")[:200]
            raise ValueError(f"сервер ответил HTTP {error.code}: {detail}") from error
        except urllib.error.URLError as error:
            raise ValueError(f"нет связи с {self.url}: {error.reason}") from error
