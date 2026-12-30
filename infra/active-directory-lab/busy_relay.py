"""Stands in front of the DC's own LDAPS port, inside its container, and answers some requests "busy".

    busy_relay.py PORT once|binds|none

A real domain controller cannot be told to be busy at a given request. This relay holds the DC's certificate, passes
every message on to the DC, and answers with resultCode 51 (busy, RFC 4511 §4.1.9) in its place:

  once    the first two binds (a health check's and a discovery's), the first search after them, and the first search
          that asks for a further page
  binds   every bind
  none    nothing: it only counts

It writes one line for each bind and search to LOG: "bind", "search" or "page", then "busy" or "passed". Nothing that a
message carries is written. Standard library only; it ends with its container or with `ad-lab.sh relay-stop`.
"""

import re
import select
import socket
import ssl
import sys
import threading

TLS = "/var/lib/samba/private/tls/"
LOG = "/run/idv-relay.log"
BIND, SEARCH = 0x60, 0x63
# The paged results control (RFC 2696), critical or not: its value is SEQUENCE { INTEGER size, OCTET STRING cookie }.
PAGED = re.compile(rb"1\.2\.840\.113556\.1\.4\.319(?:\x01\x01.)?\x04.{1,3}?\x30.{1,3}?\x02(?:\x01.|\x02..)\x04(.)", re.DOTALL)


class Side:
    """One side of a connection. One thread alone uses it: Python 3.13.5 does not guard a TLS connection that one thread reads
    while another writes, and about one connection in twenty-five ended with a broken record."""

    def __init__(self, connection: ssl.SSLSocket):
        self.connection, self.data, self.ended = connection, b"", False

    def fill(self) -> None:
        """Takes what has arrived, without waiting: what the socket has can be TLS's own, with nothing to read in it."""
        self.connection.settimeout(0)
        try:
            while part := self.connection.recv(65536):
                self.data += part
            self.ended = True
        except ssl.SSLWantReadError:
            pass
        finally:
            self.connection.settimeout(60)

    def everything(self) -> bytes:
        data, self.data = self.data, b""
        return data

    def message(self) -> bytes:
        """One LDAP message, whole; empty if it is not all here yet."""
        head = 2 + (self.data[1] & 0x7F if len(self.data) > 1 and self.data[1] >= 0x80 else 0)
        if len(self.data) < head:
            return b""
        size = head + (int.from_bytes(self.data[2:head], "big") if head > 2 else self.data[1])
        if len(self.data) < size:
            return b""
        data, self.data = self.data[:size], self.data[size:]
        return data


class Relay:
    def __init__(self, mode: str):
        self.mode, self.lock, self.binds, self.done = mode, threading.Lock(), 0, set()

    def busy(self, kind: str) -> bool:
        with self.lock:
            self.binds += kind == "bind"
            if self.mode == "binds":
                answer = kind == "bind"
            elif self.mode == "once" and kind == "bind":
                answer = self.binds <= 2
            else:
                answer = self.mode == "once" and kind not in self.done
                self.done.add(kind)
            with open(LOG, "a", encoding="ascii") as log:
                log.write(f"{kind} {'busy' if answer else 'passed'}\n")
            return answer

    def serve(self, client: socket.socket, server_side: ssl.SSLContext) -> None:
        to_dc = ssl.create_default_context(cafile=TLS + "idv-ca.pem")
        try:
            with server_side.wrap_socket(client, server_side=True) as near, \
                    to_dc.wrap_socket(socket.create_connection(("127.0.0.1", 636)), server_hostname="dc1.lab.identivyr.test") as far:
                asks, answers = Side(near), Side(far)
                while not (asks.ended or answers.ended):
                    for ready in select.select([near, far], [], [])[0]:
                        (asks if ready is near else answers).fill()
                    if data := answers.everything():
                        near.sendall(data)
                    while data := asks.message():
                        self.ask(data, near, far)
        except OSError:
            pass  # One side has gone.

    def ask(self, data: bytes, near: ssl.SSLSocket, far: ssl.SSLSocket) -> None:
        """Passes a request on, or answers it."""
        body = data[2 + (data[1] & 0x7F if data[1] >= 0x80 else 0):]
        identifier = body[:2 + body[1]]
        operation = body[len(identifier)]
        if operation in (BIND, SEARCH):
            cookie = PAGED.search(data)
            kind = "bind" if operation == BIND else "page" if cookie and cookie.group(1) != b"\0" else "search"
            if self.busy(kind):
                result = bytes([0x61 if operation == BIND else 0x65, 7, 0x0A, 1, 51, 4, 0, 4, 0])
                near.sendall(bytes([0x30, len(identifier) + len(result)]) + identifier + result)
                return
        far.sendall(data)


def main() -> None:
    port, mode = int(sys.argv[1]), sys.argv[2]
    if mode not in ("once", "binds", "none"):
        sys.exit("usage: busy_relay.py PORT once|binds|none")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(TLS + "idv-server.pem", TLS + "idv-server.key")
    relay = Relay(mode)
    with socket.create_server(("", port)) as listener:
        open(LOG, "w", encoding="ascii").close()  # Its presence says that the relay is listening.
        while True:
            client, _ = listener.accept()
            threading.Thread(target=relay.serve, args=(client, context), daemon=True).start()


if __name__ == "__main__":
    main()
