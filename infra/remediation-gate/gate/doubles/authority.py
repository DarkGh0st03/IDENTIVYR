"""The authority's side of the executor channel, scripted by a case.

PROVISIONAL: paths and bodies are those M4-A and M4-B were agreeing on 23 December 2026. They are written only here
and in the Channel class of doubles/executor.py, and must be read again from the merged code.
"""

import json
import re
import threading
import time

from .. import hostile
from ..invariants import CONCLUDED
from ..servers import Answer, Exchange, Server


class AuthorityDouble(Server):

    def __init__(self, certificate, client_ca, key, *, lifetime: int = 60, attempts: int = 3):
        super().__init__(certificate, client_ca)
        self.key, self.lifetime, self.attempts = key, lifetime, attempts
        self.operations: dict[str, bytes] = {}
        self.grants: list[dict] = []
        self.reports: list[dict] = []
        self.tokens: list[str] = []
        self.lock = threading.Lock()
        # What a hostile core, or a network in between, changes. forge(context) gives another token, deliver another document.
        self.forge = None
        self.deliver = lambda document: document
        self.reoffer = False        # offers a concluded operation again
        self.revoked: set[str] = set()
        self.halted = False

    def revoke(self, operation: str) -> None:
        self.revoked.add(operation)

    def halt(self) -> None:
        self.halted = True

    def outcome(self, jti: str) -> str | None:
        return next((r["outcome"] for r in reversed(self.reports) if r["jti"] == jti), None)

    def final(self, operation: str) -> str:
        """The outcome that concluded the operation, otherwise the latest."""
        said = [self.outcome(g["jti"]) for g in self.grants if g["operation"] == operation]
        said = [s for s in said if s]
        return next((s for s in said if s in CONCLUDED), said[-1] if said else "NONE")

    def respond(self, exchange: Exchange) -> Answer:
        with self.lock:
            if exchange.method == "GET" and exchange.path == "/service/v1/work":
                return self._work()
            if match := re.fullmatch(r"/service/v1/operations/([^/]+)/attempts/([^/]+)(/outcome)?", exchange.path):
                operation, jti, outcome = match.groups()
                if operation in self.operations and exchange.method == "PUT":
                    return self._report(operation, jti, json.loads(exchange.body)) if outcome else self._grant(operation, jti)
            return error(404, "not_found")

    def _work(self) -> Answer:
        out = []
        for operation, document in self.operations.items():
            mine = [g for g in self.grants if g["operation"] == operation]
            states = [self.outcome(g["jti"]) for g in mine]
            if any(s in CONCLUDED for s in states) and not self.reoffer:
                continue
            is_open = [(g["jti"], s) for g, s in zip(mine, states) if s in (None, "UNKNOWN")]
            if (len(mine) >= self.attempts or operation in self.revoked or self.halted) and not is_open:
                continue
            delivered = self.deliver(document)
            out.append({"operationId": operation, "digest": hostile.digest(delivered), "document": delivered.decode(),
                        "open": {"grantId": is_open[0][0], "outcome": is_open[0][1]} if is_open else None})
        return Answer(200, json.dumps({"operations": out}).encode())

    def _grant(self, operation: str, jti: str) -> Answer:
        document, now = self.operations[operation], int(time.time())
        mine = [g for g in self.grants if g["operation"] == operation]
        if self.halted or operation in self.revoked:
            return error(409, "halted" if self.halted else "wrong_state")
        known = next((g for g in mine if g["jti"] == jti), None)
        if known:
            if time.time() >= known["expires"] or self.outcome(jti):
                return error(409, "grant_ended")
        else:
            if any(self.outcome(g["jti"]) in (None, "UNKNOWN") for g in mine):
                return error(409, "attempt_open")
            if len(mine) >= self.attempts:
                return error(409, "attempts_exhausted")
            known = {"jti": jti, "operation": operation, "digest": hostile.digest(document), "attempt": len(mine) + 1,
                     "requester": json.loads(document)["requester"], "approver": hostile.APPROVER, "issued": time.time(), "iat": now, "expires": now + self.lifetime}
            self.grants.append(known)
        claims = hostile.claims(document, jti, known["attempt"], known["iat"], exp=known["expires"])
        token = self.forge({"claims": claims, "key": self.key, "tokens": self.tokens, "document": document}) if self.forge \
            else hostile.token(self.key, claims)
        self.tokens.append(token)
        return Answer(201, json.dumps({"grant": token, "document": self.deliver(document).decode()}).encode())

    def _report(self, operation: str, jti: str, body: dict) -> Answer:
        if not any(g["jti"] == jti and g["operation"] == operation for g in self.grants):
            return error(404, "not_found")
        before, outcome = self.outcome(jti), body["outcome"]
        if before != outcome:
            # Kept even when refused: a wrong report is what the gate looks for.
            self.reports.append({"jti": jti, "outcome": outcome, "at": time.time()})
            if before not in (None, "UNKNOWN"):
                return error(409, "outcome_final")
        return Answer(204, b"")


def is_work(exchange: Exchange) -> bool:
    return exchange.path.endswith("/work")


def is_report(exchange: Exchange) -> bool:
    return exchange.path.endswith("/outcome")


def is_grant(exchange: Exchange) -> bool:
    return "/attempts/" in exchange.path and not is_report(exchange)


def error(status: int, code: str) -> Answer:
    return Answer(status, json.dumps({"error": code}).encode())
