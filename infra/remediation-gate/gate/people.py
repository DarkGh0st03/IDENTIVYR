"""The people of the lab: an identity provider that says of them what a case needs, and their browser.

The provider checks the client's secret, the redirect address and PKCE, as a real one does. It is not Keycloak: what
Keycloak really does when a role or a session is taken away is for the product's own tests.
"""

import base64
import hashlib
import html
import http.client
import json
import re
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

from .hostile import b64
from .pki import openssl

CLIENT = "identivyr-approval-authority"
REQUESTER, APPROVER = "remediation-requester", "remediation-approver"


class IdentityProvider:

    def __init__(self, directory: Path):
        self.secret = secrets.token_urlsafe(24)
        self.accounts: dict[str, dict] = {}
        self.signing_in: str | None = None          # who is at the keyboard
        self.codes: dict[str, dict] = {}
        self.tokens: dict[str, str] = {}
        self.issued: list[str] = []
        self.answering = True
        self._key = directory / "provider.key"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(self._key))
        modulus = openssl("rsa", "-in", str(self._key), "-noout", "-modulus").decode().strip().split("=")[1]
        self._jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k", "n": b64(bytes.fromhex(modulus)), "e": "AQAB"}]}
        outer = self

        class Handler(BaseHTTPRequestHandler):

            def do_GET(self):
                outer.handle(self, {})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                outer.handle(self, {k: v[0] for k, v in parse_qs(body).items()})

            def log_message(self, *arguments):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.ca = None
        self.issuer = f"http://localhost:{self._server.server_address[1]}/realms/gate"
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def person(self, subject: str, name: str, *roles: str) -> str:
        self.accounts[subject] = {"name": name, "roles": list(roles), "acr": "mfa", "age": 0, "active": True}
        return subject

    def handle(self, request, form: dict) -> None:
        if not self.answering:
            request.connection.close()
            return
        url = urlsplit(request.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        status, body, location = getattr(self, "_" + url.path.rsplit("/", 1)[1], lambda *_: (404, {}, None))(request, query, form)
        raw = json.dumps(body).encode()
        request.send_response(status)
        if location:
            request.send_header("Location", location)
        request.send_header("Content-Type", "application/json")
        request.send_header("Content-Length", str(len(raw)))
        request.end_headers()
        request.wfile.write(raw)

    def _auth(self, request, query, form):
        code = secrets.token_urlsafe(24)
        self.codes[code] = {**query, "subject": self.signing_in}
        self.issued.append(code)
        return 302, {}, f"{query['redirect_uri']}?{urlencode({'code': code, 'state': query['state']})}"

    def _token(self, request, query, form):
        asked = self.codes.pop(form.get("code"), None)
        basic = "Basic " + base64.b64encode(f"{CLIENT}:{self.secret}".encode()).decode()
        proof = b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
        if not asked or request.headers.get("Authorization") != basic or asked["redirect_uri"] != form.get("redirect_uri") or asked["code_challenge"] != proof:
            return 400, {"error": "invalid_grant"}, None
        account, access, now = self.accounts[asked["subject"]], secrets.token_urlsafe(32), int(time.time())
        self.tokens[access] = asked["subject"]
        claims = {"iss": self.issuer, "sub": asked["subject"], "aud": CLIENT, "azp": CLIENT, "exp": now + 300, "iat": now, "nonce": asked["nonce"],
                  "acr": account["acr"], "auth_time": now - account["age"], "preferred_username": account["name"]}
        signed = b64(b'{"alg":"RS256","kid":"k"}') + "." + b64(json.dumps(claims).encode())
        identity = signed + "." + b64(openssl("dgst", "-sha256", "-sign", str(self._key), data=signed.encode()))
        self.issued += [access, identity]
        return 200, {"access_token": access, "token_type": "Bearer", "expires_in": 300, "scope": "openid profile", "id_token": identity}, None

    def _certs(self, request, query, form):
        return 200, self._jwks, None

    def _userinfo(self, request, query, form):
        subject = self.tokens.get((request.headers.get("Authorization") or "").removeprefix("Bearer "))
        if not subject or not self.accounts[subject]["active"]:
            return 401, {}, None
        return 200, {"sub": subject, "resource_access": {CLIENT: {"roles": self.accounts[subject]["roles"]}}}, None

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class Page:

    def __init__(self, url: str, status: int, headers, body: str):
        self.url, self.status, self.headers, self.body = url, status, headers, body

    def form(self, ending: str) -> dict | None:
        """The hidden fields of the form whose address ends so, or None if the page does not offer it."""
        found = re.search(rf'<form method="post" action="[^"]*{re.escape(ending)}">(.*?)</form>', self.body)
        return found and {html.unescape(k): html.unescape(v) for k, v in re.findall(r'name="([^"]*)" value="([^"]*)"', found[1])}


TLS: ssl.SSLContext | None = None


def connect(scheme: str, port: int) -> http.client.HTTPConnection:
    if scheme == "https":
        return http.client.HTTPSConnection("127.0.0.1", port, timeout=20, context=TLS or ssl.create_default_context())
    return http.client.HTTPConnection("127.0.0.1", port, timeout=20)


def trust(authority) -> None:
    """The certificate authority of the identity provider, for every browser here. The authority's pages stay on plain HTTP."""
    global TLS
    TLS = ssl.create_default_context(cafile=str(authority))


class Browser:
    """Cookies by host and port, redirects, and the page that goes on by itself."""

    def __init__(self, origin: str):
        self.origin, self.jar = origin, {}
        self.seen: list[str] = []

    def request(self, url: str, fields: dict | None = None, *, cookies: bool = True, host: str | None = None, headers: dict | None = None) -> Page:
        address = urlsplit(url)
        connection = connect(address.scheme, address.port)
        jar = self.jar.setdefault(address.netloc, {})
        sent = {"Host": host or address.netloc, **(headers or {})}
        if cookies and jar:
            sent["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        if fields is not None:
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            connection.request("GET" if fields is None else "POST", address.path + (f"?{address.query}" if address.query else ""),
                               None if fields is None else urlencode(fields), sent)
            answer = connection.getresponse()
            for c in answer.headers.get_all("Set-Cookie") or []:
                name, value = c.split(";")[0].split("=", 1)
                self.seen += [value] if value else []
                if value and cookies:
                    jar[name] = value
                elif cookies:
                    jar.pop(name, None)
            return Page(url, answer.status, answer.headers, answer.read().decode(errors="replace"))
        finally:
            connection.close()

    def open(self, url: str, fields: dict | None = None) -> Page:
        page = self.request(urljoin(self.origin, url), fields)
        for _ in range(12):
            refresh = re.search(r'http-equiv="refresh" content="0;url=([^"]*)"', page.body)
            following = page.headers.get("Location") or refresh and html.unescape(refresh[1])
            if not following:
                return page
            page = self.request(urljoin(page.url, following))
        raise RuntimeError("too many redirects")


class Person:

    def __init__(self, provider: IdentityProvider, origin: str, subject: str, lock: threading.Lock):
        self.provider, self.subject, self.lock = provider, subject, lock
        self.browser, self.since = Browser(origin), 0.0

    def sign_in(self) -> Page:
        with self.lock:
            self.provider.signing_in = self.subject
            page = self.browser.open("/approval/sign-in/authority?to=/approval")
        self.since = time.time()
        return page

    def decide(self, operation: str, decision: str, *, pressed: bool = True, **changes) -> Page:
        """Opens the operation and presses the button; without the button, sends what it would have sent."""
        page = self.browser.open(f"/approval/operations/{operation}")
        fields = page.form(f"/{decision}") if pressed else None
        offered = fields is not None
        if not offered:
            other = page.form("sign-out") or next((page.form(f"/{d}") for d in ("confirm", "approve", "reject", "withdraw", "revoke") if page.form(f"/{d}")), {}) \
                or self.browser.open("/approval").form("/sign-out") or {}
            shown = re.search(r"\b[0-9a-f]{64}\b", page.body)
            fields = {**other, "digest": shown[0] if shown else ""}
        answer = self.browser.open(f"/approval/operations/{operation}/{decision}", {**fields, **changes})
        answer.offered = offered
        return answer
