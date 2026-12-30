"""Somebody who asks without end, in a process of its own, so that it does not take the time of the people (A32, C13).

  with Flood(port, [("/approval", {"Host": "..."}), ...], slow="POST ...") as many:     from here on something was refused
      ...
  many.answers      how many of each status, "closed" for a connection that ended without one, "aside" for those that say nothing

A third element of a request is a status that it gets with the limits and without them: it is neither a refusal nor an answer.

`slow` is the beginning of a request whose body never comes. More connections are kept with it than one address may have:
every second one says nothing at all.
"""

import contextlib
import http.client
import json
import resource
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

THREADS, PAUSE, OPEN = 8, 0.008, 1200       # not as fast as it can: many times what is allowed, and the computer still works


class Flood:

    def __init__(self, port: int, asks: list, slow: str = ""):
        self.plan, self.answers = {"port": port, "asks": asks, "slow": slow}, Counter()

    def __enter__(self) -> "Flood":
        self.process = subprocess.Popen([sys.executable, "-m", "gate.flood"], cwd=Path(__file__).resolve().parents[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.process.stdin.write(json.dumps(self.plan) + "\n")
        self.process.stdin.flush()
        self.process.stdout.readline()
        return self

    def __exit__(self, *_) -> None:
        out, _ = self.process.communicate(timeout=60)      # the end of its input is the end of it
        self.answers = Counter(json.loads(out))

    def problems(self) -> list[str]:
        """What it was for: nearly everything was refused."""
        refused, others = self.answers["429"], sum(n for k, n in self.answers.items() if k.isdigit() and k != "429")
        return [] if refused > 3 * others else [f"who asks without end is answered: {dict(self.answers)}"]


def main() -> None:
    plan, stop, counted, lock, refused = json.loads(sys.stdin.readline()), threading.Event(), Counter(), threading.Lock(), threading.Event()
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))

    def asks(path: str, headers: dict, aside: int = 0) -> None:
        mine, connection = Counter(), http.client.HTTPConnection("127.0.0.1", plan["port"], timeout=20)
        while not stop.is_set():
            try:
                connection.request("GET", path, headers=headers)
                answer = connection.getresponse()
                answer.read()
                mine["aside" if answer.status == aside else str(answer.status)] += 1
                if answer.status == 429:
                    refused.set()
            except (OSError, http.client.HTTPException):
                mine["closed"] += 1
                connection.close()
            time.sleep(PAUSE)
        with lock:
            counted.update(mine)

    def slowly() -> None:
        held = []
        while not stop.is_set():
            with contextlib.suppress(OSError):
                held.append(socket.create_connection(("127.0.0.1", plan["port"]), 5))
                if len(held) % 2:
                    held[-1].sendall(plan["slow"].encode())
            if len(held) > OPEN:
                held.pop(0).close()
            time.sleep(0.002)

    threads = [threading.Thread(target=asks, args=plan["asks"][n % len(plan["asks"])]) for n in range(THREADS)]
    threads += [threading.Thread(target=slowly)] if plan["slow"] else []
    for t in threads:
        t.start()
    refused.wait(10)        # if nobody is refused the case says so
    if plan["slow"]:
        time.sleep(4)       # until the connections are open
    print("asking", flush=True)
    sys.stdin.read()
    stop.set()
    for t in threads:
        t.join()
    print(json.dumps(counted))


if __name__ == "__main__":
    main()
