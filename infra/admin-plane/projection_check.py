#!/usr/bin/env python3
"""Checks a projection report (the core's projection-report command, M1.4b) in the lab scenarios.

Usage: projection_check.py REPORT SOURCE CHECK...

Each CHECK is one argument:

  source FIELD OP VALUE                 a field of the source state (dotted path), e.g.
                                        "source health == SUCCEEDING", "source freshness.state == FRESH";
                                        "source healthFindings has CODE" for a finding's reason code
  objects|relationships|coverage FILTER... count OP N
                                        how many items of the source match every FILTER (KEY=VALUE or
                                        KEY!=VALUE, dotted keys, VALUE "null" for a missing value; KEY~CODE
                                        for "has a finding with this reason code")
  limitation NAME                       the source declares this limitation

OP is == or !=; for counts also >=.

Whatever the checks, the report must hold these invariants, which are the lab's statement that no
claim exceeds its evidence:
  * a CONTEMPORARY object or relationship is OBSERVED, FRESH, from a non-fuzzy entry, with its identity
    CONFIRMED or not applicable, and its source has no unsuccessful attempt since its latest publication;
  * a CONTEMPORARY relationship has both endpoints resolved and CONTEMPORARY, in the same snapshot scope;
  * a NOT_OBSERVED_IN_COMPLETE_RUN item names the run that did not observe it and carries the finding
    "negative-observation-not-proof-of-deletion";
  * no key anywhere in the report names a credential, and no source time is outside "claims".

Exit status 0 when every check and invariant holds; 1 with one line per failure otherwise.
"""

import json
import sys

SENSITIVE_KEYS = ("password", "secret", "token", "privatekey", "private_key", "credential", "keystore")
CORE_TIME_KEYS = {"evaluatedAt", "receivedAt", "lastActivityAt", "closedAt", "recordedAt", "runReceivedAt", "anchor",
                  "intervalEnd"}
SOURCE_TIME_KEYS = {"startedAt", "finishedAt", "firstObservedAt", "observedAt"}


def get(item, path):
    for part in path.split("."):
        if not isinstance(item, dict):
            return None
        item = item.get(part)
    return item


def text(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def matches(item, flt):
    if "~" in flt:
        key, code = flt.split("~", 1)
        return any(f.get("code") == code for f in (get(item, key) or []))
    if "!=" in flt:
        key, value = flt.split("!=", 1)
        return text(get(item, key)) != value
    key, value = flt.split("=", 1)
    return text(get(item, key)) == value


def compare(actual, op, expected):
    if op == "==":
        return actual == expected
    if op == "!=":
        return actual != expected
    if op == ">=":
        return int(actual) >= int(expected)
    raise ValueError("unknown operator " + op)


def invariants(report):
    failures = []

    def walk(node, path, in_claims):
        if isinstance(node, dict):
            for key, value in node.items():
                lowered = key.lower()
                if any(s in lowered for s in SENSITIVE_KEYS):
                    failures.append(f"sensitive key {path}.{key}")
                if key in SOURCE_TIME_KEYS and not in_claims:
                    failures.append(f"source time {path}.{key} outside claims")
                walk(value, f"{path}.{key}", in_claims or key == "claims")
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, f"{path}[{i}]", in_claims)

    walk(report, "report", False)
    for doc in report["sources"]:
        source = doc["source"]
        name = source["source"]
        later_failures = bool(source.get("unsuccessfulSinceLatestPublished")) or bool(
            source.get("unsuccessfulSinceLatestPublishedCount"))
        for kind in ("objects", "relationships"):
            for item in doc[kind]:
                label = f"{name} {kind[:-1]} {item.get('type')} {item.get('nativeId') or text(get(item, 'from.nativeId'))}"
                codes = {f.get("code") for f in item.get("findings") or []}
                # The item's age is its own: anchored on the run that last observed it, never on a later run
                # that covered its entry (M1.4b review, R01).
                own = get(item, "evidence.positiveFreshness.anchor")
                if own != get(item, "latestObservation.runReceivedAt"):
                    failures.append(f"{label}: item age anchored at {own}, not at its own observation's run")
                if item["applicability"] == "CONTEMPORARY":
                    if item["presence"] != "OBSERVED":
                        failures.append(f"{label}: CONTEMPORARY but {item['presence']}")
                    if get(item, "evidence.positiveFreshness.state") != "FRESH":
                        failures.append(f"{label}: CONTEMPORARY but freshness {get(item, 'evidence.positiveFreshness.state')}")
                    if get(item, "evidence.positiveConsistency") == "FUZZY":
                        failures.append(f"{label}: CONTEMPORARY from a FUZZY entry")
                    if get(item, "evidence.positiveEntryStatus") != "COMPLETE":
                        failures.append(f"{label}: CONTEMPORARY from a {get(item, 'evidence.positiveEntryStatus')} entry")
                    if get(item, "coverage.laterThanItemEvidence"):
                        failures.append(f"{label}: CONTEMPORARY although later coverage did not re-observe it")
                    if item["identityConfidence"] not in ("CONFIRMED", "NOT_APPLICABLE"):
                        failures.append(f"{label}: CONTEMPORARY with identity {item['identityConfidence']}")
                    if later_failures:
                        failures.append(f"{label}: CONTEMPORARY after an unsuccessful later attempt")
                    if kind == "relationships":
                        for end in ("from", "to"):
                            if not get(item, end + ".resolved") or get(item, end + ".applicability") != "CONTEMPORARY":
                                failures.append(f"{label}: CONTEMPORARY with endpoint {end} {item[end]}")
                        if item["snapshot"] != "SAME_SCOPE":
                            failures.append(f"{label}: CONTEMPORARY across snapshots ({item['snapshot']})")
                if item["applicability"] == "NOT_OBSERVED_IN_COMPLETE_RUN":
                    if not get(item, "evidence.negativeObservationRun"):
                        failures.append(f"{label}: not observed without the run that did not observe it")
                    if not get(item, "evidence.negativeFreshness.anchor"):
                        failures.append(f"{label}: a negative observation without its own age")
                    if "negative-observation-not-proof-of-deletion" not in codes:
                        failures.append(f"{label}: absence without 'negative-observation-not-proof-of-deletion'")
    return failures


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        report = json.load(f)
    docs = [d for d in report["sources"] if d["source"]["source"] == argv[2]]
    failures = invariants(report)
    if len(docs) != 1:
        failures.append(f"source {argv[2]} is not in the report exactly once")
        doc = None
    else:
        doc = docs[0]
    for check in argv[3:] if doc else []:
        words = check.split()
        if words[0] == "source":
            _, field, op, expected = words
            if op == "has":
                if not any(f.get("code") == expected for f in get(doc["source"], field) or []):
                    failures.append(f"'{check}': {get(doc['source'], field)}")
                continue
            actual = text(get(doc["source"], field))
            if not compare(actual, op, expected):
                failures.append(f"'{check}': {field} is {actual}")
        elif words[0] == "limitation":
            if words[1] not in doc["source"].get("limitations", []):
                failures.append(f"'{check}': not declared")
        elif words[0] in ("objects", "relationships", "coverage"):
            filters, (_, op, expected) = words[1:-3], words[-3:]
            n = sum(1 for item in doc[words[0]] if all(matches(item, flt) for flt in filters))
            if not compare(str(n), op, expected):
                failures.append(f"'{check}': {n}")
        else:
            failures.append(f"unknown check '{check}'")
    for failure in failures:
        print("projection: " + failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
