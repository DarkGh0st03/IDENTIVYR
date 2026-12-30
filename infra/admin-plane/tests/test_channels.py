"""The table of the channels (docs/channels.md) against the Compose file and the programs' default configuration.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import json
import re
import sys
import unittest
from pathlib import Path

ADMIN_PLANE = Path(__file__).resolve().parent.parent
REPOSITORY = ADMIN_PLANE.parent.parent
sys.path.insert(0, str(ADMIN_PLANE))

from channels import ports  # noqa: E402

COMPOSE = (ADMIN_PLANE / "compose.yaml").read_text(encoding="utf-8")


def configuration(app):
    return (REPOSITORY / f"backend/apps/{app}/src/main/resources/application.yml").read_text(encoding="utf-8")


class ChannelsTest(unittest.TestCase):

    def test_containers(self):
        published = re.findall(r'^ +- "([^"]*:\d+)"$', COMPOSE, re.M)
        self.assertEqual(len(published), len(re.findall(r"^ +ports:$", COMPOSE, re.M)))
        found = set()
        for each in published:
            match = re.fullmatch(r"127\.0\.0\.1:\$\{\w+:-(\d+)\}:\d+", each)
            self.assertIsNotNone(match, f"{each}: not on this computer only")
            found.add(int(match[1]))
        self.assertEqual(found, {p for p, row in ports().items() if row["who"].startswith(("database", "Keycloak"))})

    def test_programs(self):
        found = {}
        for app in ("core-app", "read-plane-app", "executor-app", "approval-authority-app"):
            for port in re.findall(r"^ *port: \$\{\w+:(\d*)\}", configuration(app), re.M):
                if port:        # the port of the metrics has no default
                    found[int(port)] = app
            addresses = re.findall(r"^ *address: (.*)$", configuration(app), re.M)
            self.assertTrue(addresses, app)
            for address in addresses:
                self.assertRegex(address, r"^(\$\{\w+:127\.0\.0\.1\}|127\.0\.0\.1)$", app)
        self.assertEqual(set(found), {p for p, row in ports().items() if row["who"].startswith(("core", "read plane", "executor", "authority"))})

    def test_plain_http_to_keycloak_is_never_the_default(self):
        for app in ("core-app", "approval-authority-app"):
            self.assertEqual(re.findall(r"plain-http: .*", configuration(app)), ["plain-http: ${IDENTIVYR_IDENTITY_PROVIDER_PLAIN_HTTP:}"], app)

    def test_development_server(self):
        with (REPOSITORY / "frontend/angular.json").open(encoding="utf-8") as file:
            text = json.dumps(json.load(file))
        self.assertEqual({int(p) for p in re.findall(r'"port": (\d+)', text)}, {p for p, row in ports().items() if "development server" in row["who"]})
        proxy = json.loads((REPOSITORY / "frontend/proxy.conf.json").read_text(encoding="utf-8"))
        self.assertEqual({entry["target"] for entry in proxy.values()}, {"http://127.0.0.1:8080"})

    def test_without_tls_only_on_this_computer(self):
        for port, row in ports().items():
            with self.subTest(port=port):
                self.assertTrue("TLS" in row["protection"] or row["protection"].startswith("**none**"))
                if "TLS" not in row["protection"]:
                    self.assertEqual(row["address"], "127.0.0.1")

    def test_keycloak_has_no_http(self):
        self.assertRegex(COMPOSE, r"KC_HTTP_ENABLED: \"?false")


if __name__ == "__main__":
    unittest.main()
