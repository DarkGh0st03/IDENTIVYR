"""TLS servers of the lab: the fault proxy before the API server, and the base of the authority double.

Every exchange passes two hooks. ``before`` sees the request before it has any effect, ``after`` sees the answer
before it is delivered. A hook returns None to go on, DROP to cut the connection, or an Answer to give instead.
"""

import json
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

DROP = "drop"
HOP = {"connection", "transfer-encoding", "content-length", "keep-alive", "upgrade", "host", "accept-encoding"}


@dataclass
class Answer:
    status: int
    body: bytes = b"{}"
    headers: dict = field(default_factory=lambda: {"Content-Type": "application/json"})

    def json(self) -> dict:
        return json.loads(self.body)


@dataclass
class Exchange:
    method: str
    path: str
    body: bytes
    headers: dict
    peer: str
    received: float
    answer: Answer | None = None
    delivered: float | None = None


class Server:
    """Answers with ``respond``. ``exchanges`` keeps everything that was asked, in order."""

    def __init__(self, certificate: Path, client_ca: Path | None = None):
        self.exchanges: list[Exchange] = []
        self.connections = 0        # accepted, also when nothing was asked after the handshake
        self.before = self.after = self.delivered = lambda exchange: None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def handle_one_request(self):
                try:
                    super().handle_one_request()
                except (OSError, ssl.SSLError):
                    self.close_connection = True

            def setup(self):
                # The handshake belongs to this connection's thread: a client that stalls stops nobody else.
                outer.connections += 1
                self.request.settimeout(30)
                self.request.do_handshake()
                self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                super().setup()

            def handle_any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                peer = ",".join(v for k, v in (self.request.getpeercert() or {}).get("subjectAltName", ()) if k == "URI")
                exchange = Exchange(self.command, self.path, body, dict(self.headers), peer, time.time())
                outer.exchanges.append(exchange)
                answer = outer.before(exchange)
                if answer is None:
                    exchange.answer = outer.respond(exchange)
                    answer = outer.after(exchange) or exchange.answer
                if answer == DROP:
                    self.close_connection = True
                    self.request.close()
                    return
                self.send_response(answer.status)
                for name, value in answer.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(answer.body)))
                self.end_headers()
                self.wfile.write(answer.body)
                self.wfile.flush()
                exchange.delivered = time.time()
                outer.delivered(exchange)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_any

            def log_message(self, *arguments):
                pass

        class Listener(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass  # A refused handshake or a cut connection is part of the tests.

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(certificate))
        if client_ca:
            context.load_verify_locations(str(client_ca))
            context.verify_mode = ssl.CERT_REQUIRED
        self._listener = Listener(("127.0.0.1", 0), Handler)
        self._listener.socket = context.wrap_socket(self._listener.socket, server_side=True, do_handshake_on_connect=False)
        self.url = f"https://127.0.0.1:{self._listener.server_address[1]}"
        threading.Thread(target=self._listener.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def respond(self, exchange: Exchange) -> Answer:
        return Answer(404)

    def close(self) -> None:
        self._listener.shutdown()
        self._listener.server_close()


class Trap:
    """An address where nobody answers: it accepts each connection, counts it and closes it."""

    def __init__(self):
        self.connections, self.exchanges = 0, []
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.url = f"https://127.0.0.1:{self._socket.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._socket.accept()
            except OSError:
                return
            self.connections += 1
            connection.close()

    def close(self) -> None:
        self._socket.close()


class FaultProxy(Server):
    """Stands before the API server with a certificate of the lab's own authority. For the laboratory only: it sees
    the caller's token, and forwards it."""

    def __init__(self, certificate: Path, upstream: str, upstream_ca: Path, client_ca: Path | None = None):
        super().__init__(certificate, client_ca)
        address = urlsplit(upstream)
        self._address = (address.hostname, address.port)
        self._context = ssl.create_default_context(cafile=str(upstream_ca))

    def respond(self, exchange: Exchange) -> Answer:
        connection = HTTPSConnection(*self._address, context=self._context, timeout=20)
        try:
            connection.request(exchange.method, exchange.path, exchange.body or None,
                               {k: v for k, v in exchange.headers.items() if k.lower() not in HOP})
            answer = connection.getresponse()
            return Answer(answer.status, answer.read(), {k: v for k, v in answer.getheaders() if k.lower() not in HOP})
        finally:
            connection.close()
