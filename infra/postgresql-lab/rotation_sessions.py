#!/usr/bin/env python3
"""Rotates the discovery identity's certificate while clients that hold the old one are already connected.

    rotation_sessions.py <address of the target>

Before `postgresql-lab.sh rotate` it opens, with a copy of the certificate in use, one session that is signed in,
connections that have sent nothing yet, and one that has only asked for TLS. The server process of a connection
keeps the revocation list that it found when the connection was opened. When the rotation has ended, none of them
may read anything; the new certificate must.

Standard library only. No secret is printed. Exit status 0: as expected.
"""

import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROBE, CA = HERE / ".secrets/probe", HERE / ".secrets/ca/ca.pem"
WAITING = 4


class Refused(Exception):
    pass


def ask_for_tls(connection: socket.socket) -> None:
    connection.sendall(struct.pack("!ii", 8, 80877103))
    if connection.recv(1) != b"S":
        raise Refused("no TLS")


def sign_in(connection: socket.socket, credential: Path, asked: bool = False) -> ssl.SSLSocket:
    if not asked:
        ask_for_tls(connection)
    context = ssl.create_default_context(cafile=str(CA))
    context.load_cert_chain(credential / "client.pem", credential / "client.key")
    session = context.wrap_socket(connection, server_hostname="idv-pg-target")
    parameters = b"user\0idv_discovery\0database\0finance\0\0"
    session.sendall(struct.pack("!ii", len(parameters) + 8, 196608) + parameters)
    until_ready(session)
    return session


def until_ready(session: ssl.SSLSocket) -> bytes:
    """The data rows of an answer, read message by message up to ReadyForQuery."""
    def exactly(size: int) -> bytes:
        data = b""
        while len(data) < size:
            part = session.recv(size - len(data))
            if not part:
                raise Refused("closed")
            data += part
        return data
    rows = b""
    while True:
        kind, size = exactly(1), struct.unpack("!i", exactly(4))[0]
        body = exactly(size - 4)
        if kind == b"E":
            raise Refused("error")
        if kind == b"D":
            rows += body
        if kind == b"Z":
            return rows


def reads(session: ssl.SSLSocket) -> bool:
    query = b"select 'read ' || count(*) from pg_class\0"
    session.sendall(b"Q" + struct.pack("!i", len(query) + 4) + query)
    return b"read " in until_ready(session)


def can_read(action) -> bool:
    try:
        return reads(action())
    except (Refused, OSError):  # ssl.SSLError is an OSError.
        return False


def main() -> int:
    address = (sys.argv[1], 5432)

    def connect() -> socket.socket:
        return socket.create_connection(address, timeout=15)

    with tempfile.TemporaryDirectory() as directory:
        old = Path(directory) / "old"
        shutil.copytree(PROBE, old)
        signed_in = sign_in(connect(), old)
        if not reads(signed_in):
            sys.exit("FAIL: the certificate in use reads nothing before the rotation")
        waiting = [connect() for _ in range(WAITING)]
        asked = connect()
        ask_for_tls(asked)
        status = subprocess.run([str(HERE / "postgresql-lab.sh"), "rotate"]).returncode
        if status:
            sys.exit(f"FAIL: rotate ended with status {status}")
        still = {"a session that was signed in": can_read(lambda: signed_in),
                 "a connection that had asked for TLS": can_read(lambda: sign_in(asked, old, asked=True)),
                 "a new connection": can_read(lambda: sign_in(connect(), old))}
        for n, connection in enumerate(waiting, 1):
            still[f"waiting connection {n}"] = can_read(lambda c=connection: sign_in(c, old))
        wrong = [name for name, read in still.items() if read]
        if wrong:
            sys.exit(f"FAIL: after the rotation the old certificate still reads through: {', '.join(wrong)}")
        if not can_read(lambda: sign_in(connect(), PROBE)):
            sys.exit("FAIL: the new certificate reads nothing")
    print(f"ok   opened before the rotation, unusable after it: a session, {WAITING} connections that had sent nothing, one that had asked for TLS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
