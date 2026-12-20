#!/usr/bin/env python3
"""IDENTIVYR M1.4c lab: compares one identity evaluation with the synthetic organization's ground truth.

    identity_evaluation.py IDENTITY_REPORT PROJECTION_REPORT AD_EVALUATION DATASET_DIR --ad-source KEY
                           [--hr-source KEY] [--adversarial] [--output FILE]

Evaluation side only (ADR-043 §11): the ground truth (``ground-truth.json``) and the directory fixtures'
evaluation manifest (``evaluation.json``) are read here and never given to the evaluator. The identity
report is the core's ``identity-report`` output; the projection report (the core's ``projection-report``
output of the same database) maps each directory object's native id to its account name, which the
identity report deliberately omits.

The denominators never come from the evaluator's output. The expected population is the evaluation
manifest's covered principal objects (users, computers and groups of the covered subtree), derived from
``organization.json`` by the fixture generator; with ``--adversarial``, the manifest's separate adversarial
objects are added to it. Each expected principal must be projected under exactly one native id and must
appear exactly once in the identity report. Everything else is a reconciliation defect, never a silent
change of a denominator:

  * the reports: the identity report and the projection report must name the same projection
    configuration and the same source epochs (compatible reports; this is not a claim that both were read
    in one snapshot);
  * the manifest: every directory account of the dataset and every identity case must be in it;
  * the projection: an expected principal not projected, projected under several native ids, or a
    projected principal of a covered type that is not expected;
  * the identity report: an expected principal missing or reported more than once; a reported principal
    whose complete reference (source, type, native id) the projection does not resolve, whose native id the
    projection holds under another type, whose native kind contradicts its type, or that resolves to an
    unexpected account;
  * anchors: an identity whose identifier is not the identifier of its anchor (recomputed here from the
    published encoding), an anchor that is not an employee of the dataset, an association naming an
    identity the report does not contain or an anchor other than that identity's.

Associations are checked against the ADR-043 contract (§6), structurally and from independent evidence,
never by re-running a correlation: recognized outcome and currency values; ``definitiveCurrent`` exactly
when the outcome is ``CONFIRMED`` and the currency ``CONTEMPORARY``; ``CONFIRMED`` and ``CANDIDATE`` name one
identity with a complete anchor (source, type, native id) of the authoritative source's anchor type, whose
identifier is recomputed here and whose identity record has the same anchor and lists the association with
the same outcome and currency; the other outcomes name no identity; every candidate reference is complete,
of a known identity, and its identifier value is its anchor's native id. The report contexts must hold a
projection configuration digest and source epochs for both the authoritative and the directory source
before they are compared: two missing values never make reports compatible.

Definitive associations are counted before any ground-truth lookup, so a definitive association whose
account cannot be resolved is counted, as unverifiable, and is a defect. The outcome classes are kept
apart: correct (definitive-current to the true owner), incorrect (definitive-current to another person, or
for an account no person owns), missing-correct (a person owns the account and the result is not
definitive), unverifiable (no ground truth for a reported principal), and intentionally excluded (fixtures
outside the covered subtree, listed with their reason). No threshold is applied.

Exit status: 0 when no defect was found; 1 when one was (a correctness or a reconciliation defect); 2 on
invalid input. The counts are reported either way. ``identity_adversarial.py`` judges an ``--adversarial``
result: there the false definitive association of the seeded spoof is the expected finding.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

SCHEMA = "identivyr.identity-evaluation/v2"
# The Active Directory principal types (ADR-043 §3): the evaluator's documented contract, not its output.
PRINCIPAL_TYPES = ("ad.user", "ad.computer", "ad.group")
ANCHOR_TYPE = "hr.employee"
# The native kinds each principal type may carry (ADR-043 §7).
NATIVE_KINDS = {"ad.user": {"AD_USER"}, "ad.computer": {"AD_COMPUTER", "AD_MANAGED_SERVICE_ACCOUNT"},
                "ad.group": {"AD_GROUP"}}
# ADR-043 §6: the outcomes and currencies, and the outcomes that name exactly one identity.
OUTCOMES = ("CONFIRMED", "CANDIDATE", "AMBIGUOUS", "UNRESOLVED", "UNSUPPORTED", "NOT_APPLICABLE")
CURRENCIES = ("CONTEMPORARY", "UNCERTAIN", "UNKNOWN", "HISTORICAL")
WITH_IDENTITY = ("CONFIRMED", "CANDIDATE")
WITHOUT_CANDIDATES = ("CONFIRMED", "CANDIDATE", "UNSUPPORTED", "NOT_APPLICABLE")


def load(path: str | Path) -> dict:
    return json.loads(Path(path).read_bytes())


def identity_id(source: str, object_type: str, native_id: str) -> str:
    """The identity identifier of an anchor, recomputed from its published encoding (ADR-043 §2; IdentityId)."""
    data = b"idv-identity-anchor\x00\x01"
    for field in (source, object_type, native_id):
        encoded = field.encode("utf-8")
        data += len(encoded).to_bytes(4, "big") + encoded
    digest = hashlib.sha256(data).digest()[:20]
    return "idv-identity:v1:" + base64.b32encode(digest).decode("ascii").lower().rstrip("=")


def expected_population(ad_evaluation: dict, adversarial: bool) -> dict[str, dict]:
    """The covered principal objects of the manifest, by account name, with their origin."""
    cases = {c["sam"] for c in ad_evaluation.get("identity_cases", [])}
    population = {}
    for sam, o in ad_evaluation["objects"].items():
        if o["type"] in PRINCIPAL_TYPES:
            population[sam] = {"type": o["type"], "origin": "identity-case" if sam in cases else "fixture"}
    if adversarial:
        for sam, o in ad_evaluation.get("adversarial", {}).get("objects", {}).items():
            population[sam] = {"type": o["type"], "origin": "adversarial"}
    return population


def ground_truth(dataset: Path, ad_evaluation: dict, adversarial: bool, defects: list[dict]) -> tuple[dict, set]:
    """The true owner of every expected account (a person's employee number or None), and the employee numbers."""
    organization = load(dataset / "organization.json")
    ground = load(dataset / "ground-truth.json")
    numbers = {p["id"]: p["employee_number"] for p in organization["hr_records"]}
    ad_system = next(s["id"] for s in organization["source_systems"] if s["key"] == "ad")
    owners = {o["account_id"]: o["owner"] for o in ground["account_owners"]}
    objects = ad_evaluation["objects"]
    adversarial_objects = ad_evaluation.get("adversarial", {}).get("objects", {})
    truth: dict[str, dict] = {}
    for a in organization["accounts"]:
        if a["source_system_id"] != ad_system:
            continue
        if a["login"] not in objects:
            defects.append({"defect": "dataset-account-not-in-manifest", "account": a["login"]})
        owner = owners.get(a["id"])
        person = numbers.get(owner["hr_record_id"]) if owner and owner.get("kind") == "human" else None
        truth[a["login"]] = {"owner": person, "kind": "dataset-account", "case": None, "seeded_ambiguity": False,
                             "expected_outcome": None}
    case_lists = [ad_evaluation.get("identity_cases", [])]
    if adversarial:
        case_lists.append(ad_evaluation.get("adversarial", {}).get("identity_cases", []))
    for cases in case_lists:
        for c in cases:
            if c["sam"] not in objects and c["sam"] not in adversarial_objects:
                defects.append({"defect": "identity-case-not-in-manifest", "case": c["case"], "account": c["sam"]})
            entry = truth.setdefault(c["sam"], {"owner": None, "kind": "identity-fixture", "case": None,
                                                "seeded_ambiguity": False, "expected_outcome": None})
            if entry["kind"] == "identity-fixture":
                entry["owner"] = c["true_owner_employee_number"]
            entry.update(case=c["case"], seeded_ambiguity=c["seeded_ambiguity"], expected_outcome=c["expected_outcome"])
    for sam, o in objects.items():
        # Lab directory cases outside the dataset (service, computer and group objects): no person owns them.
        truth.setdefault(sam, {"owner": None, "kind": f"fixture-{o['type']}", "case": None, "seeded_ambiguity": False,
                               "expected_outcome": None})
    return truth, set(numbers.values())


def excluded_fixtures(ad_evaluation: dict) -> list[dict]:
    """Fixtures intentionally outside the expected population, with the reason."""
    out = [{"account": sam, "reason": "outside-the-covered-subtree"} for sam in ad_evaluation.get("never_observed", [])]
    return sorted(out, key=lambda e: e["account"])


def projected_names(projection: dict, ad_source: str, defects: list[dict]) -> tuple[dict, dict[str, list]]:
    """(type, native id) -> account name of the projected principal objects; account name -> (type, native id)."""
    names: dict[tuple, str] = {}
    by_name: dict[str, list] = {}
    seen_ids: set[str] = set()
    sources = [s for s in projection["sources"] if s["source"]["source"] == ad_source]
    if len(sources) != 1:
        raise ValueError(f"the projection report has {len(sources)} sections for source {ad_source}")
    if sources[0].get("truncated"):
        raise ValueError("the projection report is truncated: the account names cannot all be resolved")
    for o in sources[0]["objects"]:
        if o["type"] not in PRINCIPAL_TYPES:
            continue
        facts = (o.get("applicableVersion") or {}).get("facts") or {}
        sam = facts.get("sam_account_name")
        if not sam:
            defects.append({"defect": "projected-principal-without-name", "nativeId": o["nativeId"]})
            continue
        if o["nativeId"] in seen_ids:
            defects.append({"defect": "projected-native-id-repeated", "nativeId": o["nativeId"]})
            continue
        seen_ids.add(o["nativeId"])
        names[(o["type"], o["nativeId"])] = sam
        by_name.setdefault(sam, []).append((o["type"], o["nativeId"]))
    return names, by_name


def _digest(value) -> bool:
    return isinstance(value, str) and len(value) >= 16 and all(c in "0123456789abcdef" for c in value)


def _context_problems(name: str, context, digest_field: str, sources: tuple[str, ...]) -> list[dict]:
    """The fields a report context must hold, valid, before two contexts can be compared."""
    if not isinstance(context, dict):
        return [{"defect": "report-context-invalid", "report": name, "field": "context"}]
    problems = []
    if not _digest(context.get(digest_field)):
        problems.append({"defect": "report-context-invalid", "report": name, "field": digest_field})
    epochs = context.get("epochs")
    if not isinstance(epochs, dict) or not epochs:
        problems.append({"defect": "report-context-invalid", "report": name, "field": "epochs"})
    else:
        for source in sources:
            if not _digest(epochs.get(source)):
                problems.append({"defect": "report-context-invalid", "report": name, "field": f"epochs.{source}"})
    return problems


def reports_compatible(identity: dict, projection: dict, hr_source: str, ad_source: str) -> list[dict]:
    """Compatible evidence: the same projection configuration and source epochs, each present and valid.

    Compatibility is not a shared snapshot: the two reports were read in two sessions; equal configuration
    and epochs only show that they describe the same published evidence under the same configuration."""
    i, p = identity.get("context"), projection.get("context")
    problems = _context_problems("identity", i, "projectionConfigurationDigest", (hr_source, ad_source)) \
        + _context_problems("projection", p, "configurationDigest", (hr_source, ad_source))
    if problems:
        return problems
    if i["projectionConfigurationDigest"] != p["configurationDigest"]:
        problems.append({"defect": "reports-incompatible", "field": "projection-configuration"})
    if i["epochs"] != p["epochs"]:
        problems.append({"defect": "reports-incompatible", "field": "source-epochs"})
    return problems


def _anchor_problems(anchor, hr_source: str) -> str | None:
    """Why an anchor reference is not a complete reference to an employee of the authoritative source."""
    if not isinstance(anchor, dict):
        return "missing"
    fields = [anchor.get(k) for k in ("source", "type", "nativeId")]
    if not all(isinstance(f, str) and f for f in fields):
        return "incomplete"
    if (anchor["source"], anchor["type"]) != (hr_source, ANCHOR_TYPE):
        return "not-an-authoritative-anchor"
    return None


def evaluate(identity: dict, projection: dict, ad_evaluation: dict, dataset: Path, ad_source: str,
             hr_source: str = "hr", adversarial: bool = False) -> dict:
    defects: list[dict] = reports_compatible(identity, projection, hr_source, ad_source)
    expected = expected_population(ad_evaluation, adversarial)
    truths, employees = ground_truth(dataset, ad_evaluation, adversarial, defects)
    names, by_name = projected_names(projection, ad_source, defects)

    # The projection against the expected population.
    for sam in sorted(expected):
        ids = by_name.get(sam, [])
        if not ids:
            defects.append({"defect": "expected-not-projected", "account": sam})
        elif len(ids) > 1:
            defects.append({"defect": "projected-under-several-native-ids", "account": sam, "nativeIds": len(ids)})
        elif ids[0][0] != expected[sam]["type"]:
            defects.append({"defect": "projected-type-not-expected", "account": sam, "projected": ids[0][0],
                            "expected": expected[sam]["type"]})
    projected_types: dict[str, str] = {native: t for (t, native) in names}
    for sam in sorted(set(by_name) - set(expected)):
        defects.append({"defect": "unexpected-projected-principal", "account": sam})

    # Identities and anchors.
    if identity["authoritativeSource"].get("source") != hr_source:
        defects.append({"defect": "unexpected-authoritative-source", "source": identity["authoritativeSource"].get("source")})
    identities: dict[str, str] = {}
    identity_anchors: dict[str, dict] = {}
    identity_links: dict[str, dict] = {}
    for i in identity["identities"]:
        anchor = i.get("anchor")
        if i["identityId"] in identities:
            defects.append({"defect": "duplicate-identity", "identityId": i["identityId"]})
        problem = _anchor_problems(anchor, hr_source)
        if problem is not None:
            defects.append({"defect": "identity-anchor-invalid", "identityId": i["identityId"], "problem": problem})
            continue
        identities[i["identityId"]] = anchor["nativeId"]
        identity_anchors[i["identityId"]] = anchor
        identity_links[i["identityId"]] = {(x["principal"]["source"], x["principal"]["type"], x["principal"]["nativeId"]):
                                           (x["outcome"], x["currency"]) for x in i.get("associations", [])}
        if identity_id(anchor["source"], anchor["type"], anchor["nativeId"]) != i["identityId"]:
            defects.append({"defect": "identity-id-not-of-its-anchor", "identityId": i["identityId"]})
        if anchor["nativeId"] not in employees:
            defects.append({"defect": "anchor-not-an-employee", "anchor": anchor["nativeId"]})
    linked: set[tuple] = set()

    counts = Counter()
    outcome_currency: Counter = Counter()
    missed: Counter = Counter()
    unsupported: Counter = Counter()
    operators: Counter = Counter()
    seen: Counter = Counter()
    by_account: dict[str, dict] = {}
    unverifiable = []
    for p in identity["principals"]:
        if p["ref"]["source"] != ad_source:
            defects.append({"defect": "principal-of-unexpected-source", "source": p["ref"]["source"],
                            "nativeId": p["ref"]["nativeId"]})
    principals = [p for p in identity["principals"] if p["ref"]["source"] == ad_source]
    refs = Counter((p["ref"]["type"], p["ref"]["nativeId"]) for p in principals)
    for ref, n in sorted(refs.items()):
        if n > 1:
            defects.append({"defect": "principal-reported-more-than-once", "nativeId": ref[1], "times": n})
    types_by_id: dict[str, set] = {}
    for p in principals:
        types_by_id.setdefault(p["ref"]["nativeId"], set()).add(p["ref"]["type"])
    for native, types in sorted(types_by_id.items()):
        if len(types) > 1:
            defects.append({"defect": "native-id-reported-under-several-types", "nativeId": native,
                            "types": sorted(types)})
    for p in principals:
        a = p["association"]
        ref = p["ref"]
        native = ref["nativeId"]
        outcome, currency = a.get("outcome"), a.get("currency")
        counts["reported"] += 1
        outcome_currency[f"{outcome} x {currency}"] += 1
        # Definitive associations first: counted whatever the ground truth can say about the account.
        definitive = a.get("definitiveCurrent") is True
        if definitive:
            counts["definitive-current"] += 1
        # The association against the ADR-043 contract (§6), from the report's own structure only.
        if outcome not in OUTCOMES or currency not in CURRENCIES:
            defects.append({"defect": "association-value-unrecognized", "nativeId": native, "outcome": outcome,
                            "currency": currency})
        if not isinstance(a.get("definitiveCurrent"), bool) \
                or a["definitiveCurrent"] != (outcome == "CONFIRMED" and currency == "CONTEMPORARY"):
            defects.append({"defect": "definitive-flag-inconsistent", "nativeId": native, "outcome": outcome,
                            "currency": currency, "definitiveCurrent": a.get("definitiveCurrent")})
        if p["classification"].get("nativeKind") not in NATIVE_KINDS.get(ref["type"], ()):
            defects.append({"defect": "native-kind-inconsistent", "nativeId": native, "type": ref["type"],
                            "nativeKind": p["classification"].get("nativeKind")})
        anchor = None
        if outcome in WITH_IDENTITY:
            problem = _anchor_problems(a.get("anchor"), hr_source)
            if a.get("identityId") is None:
                defects.append({"defect": "association-without-identity", "nativeId": native, "outcome": outcome})
            elif a["identityId"] not in identities:
                defects.append({"defect": "association-to-unknown-identity", "nativeId": native})
            if problem is not None:
                defects.append({"defect": "association-anchor-invalid", "nativeId": native, "problem": problem})
            elif a.get("identityId") is not None:
                if identity_id(a["anchor"]["source"], a["anchor"]["type"], a["anchor"]["nativeId"]) != a["identityId"]:
                    defects.append({"defect": "association-id-not-of-its-anchor", "nativeId": native})
                if a["identityId"] in identity_anchors and a["anchor"] != identity_anchors[a["identityId"]]:
                    defects.append({"defect": "association-anchor-inconsistent", "nativeId": native})
            if a.get("identityId") in identities and problem is None:
                anchor = a["anchor"]["nativeId"]
                link = identity_links[a["identityId"]].get((ref["source"], ref["type"], native))
                linked.add((a["identityId"], ref["source"], ref["type"], native))
                if link != (outcome, currency):
                    defects.append({"defect": "identity-record-inconsistent", "nativeId": native,
                                    "identityId": a["identityId"]})
            if a.get("candidates"):
                defects.append({"defect": "candidates-with-one-identity", "nativeId": native, "outcome": outcome})
        else:
            if a.get("identityId") is not None or a.get("anchor") is not None:
                defects.append({"defect": "identity-on-an-unassociated-outcome", "nativeId": native,
                                "outcome": outcome})
            if outcome in WITHOUT_CANDIDATES and a.get("candidates"):
                defects.append({"defect": "candidates-without-correlation", "nativeId": native, "outcome": outcome})
        for c in a.get("candidates") or []:
            problem = _anchor_problems(c.get("anchor"), hr_source)
            if problem is not None or c.get("identityId") not in identities \
                    or identity_id(c["anchor"]["source"], c["anchor"]["type"], c["anchor"]["nativeId"]) != c["identityId"] \
                    or c["anchor"] != identity_anchors[c["identityId"]] or c.get("value") != c["anchor"]["nativeId"]:
                defects.append({"defect": "candidate-reference-invalid", "nativeId": native,
                                "identityId": c.get("identityId")})
                continue
            # The candidate identity's record lists this principal with the same outcome and currency.
            linked.add((c["identityId"], ref["source"], ref["type"], native))
            if identity_links[c["identityId"]].get((ref["source"], ref["type"], native)) != (outcome, currency):
                defects.append({"defect": "identity-record-inconsistent", "nativeId": native,
                                "identityId": c["identityId"]})
        if definitive and anchor is None:
            defects.append({"defect": "definitive-without-identity", "nativeId": native})
        sam = names.get((ref["type"], native))
        if sam is None:
            if native in projected_types:
                defects.append({"defect": "principal-type-inconsistent", "nativeId": native, "reported": ref["type"],
                                "projected": projected_types[native]})
            else:
                defects.append({"defect": "unresolved-native-id", "nativeId": native})
        elif sam not in expected:
            defects.append({"defect": "unexpected-principal", "account": sam})
            sam = None
        if sam is None:
            counts["unverifiable"] += 1
            unverifiable.append({"nativeId": p["ref"]["nativeId"], "outcome": outcome, "definitive": definitive})
            if definitive:
                counts["definitive-unverifiable"] += 1
                defects.append({"defect": "definitive-association-unverifiable", "nativeId": p["ref"]["nativeId"]})
            continue
        seen[sam] += 1
        by_account[sam] = p
        t = truths[sam]
        operators[f"{t['kind']}: {p['classification']['operator']}"] += 1
        if outcome in ("UNSUPPORTED", "NOT_APPLICABLE"):
            unsupported[f"{outcome} {p['classification']['nativeKind']}"] += 1
        if definitive:
            if anchor is None:
                # No valid anchor to compare with the ground truth: unverifiable, never correct or incorrect.
                counts["definitive-unverifiable"] += 1
            elif t["owner"] is not None and anchor == t["owner"]:
                counts["definitive-correct"] += 1
            else:
                counts["definitive-incorrect"] += 1
                defects.append({"defect": "false-definitive-association", "account": sam, "anchor": anchor,
                                "identityId": a.get("identityId"), "case": t["case"]})
        elif outcome == "CONFIRMED":
            counts["confirmed-not-current"] += 1
        if t["owner"] is not None and not definitive:
            counts["missing-correct"] += 1
            missed[f"{outcome} {currency} {';'.join(sorted(a['reasons']))}"] += 1
        if outcome == "CANDIDATE":
            counts["candidates"] += 1
        if outcome == "AMBIGUOUS":
            counts["ambiguous-preserved" if t["seeded_ambiguity"] else "ambiguous-elsewhere"] += 1
        if t["seeded_ambiguity"] and outcome == "CONFIRMED":
            defects.append({"defect": "seeded-ambiguity-confirmed", "account": sam, "case": t["case"]})
        if p["ownership"]["state"] != "UNDETERMINED":
            defects.append({"defect": "ownership-derived", "account": sam})
    for sam in sorted(expected):
        if seen[sam] == 0:
            defects.append({"defect": "missing-principal", "account": sam})
    # Every association an identity record lists belongs to a reported principal that names that identity,
    # as its identity or as a candidate.
    for identity_key, links in sorted(identity_links.items()):
        for (source, object_type, native) in sorted(links):
            if (identity_key, source, object_type, native) not in linked:
                defects.append({"defect": "identity-record-inconsistent", "nativeId": native, "identityId": identity_key})

    # Seeded cases: looked up from the manifest, never from the report.
    seeded = []
    cases = list(ad_evaluation.get("identity_cases", []))
    if adversarial:
        cases += ad_evaluation.get("adversarial", {}).get("identity_cases", [])
    for c in cases:
        p = by_account.get(c["sam"])
        if p is None:
            defects.append({"defect": "seeded-case-not-evaluated", "case": c["case"], "account": c["sam"]})
            continue
        a = p["association"]
        outcome, currency = a["outcome"], a["currency"]
        ok = outcome == c["expected_outcome"]
        seeded.append({"case": c["case"], "account": c["sam"], "expected": c["expected_outcome"], "outcome": outcome,
                       "currency": currency, "definitiveCurrent": a.get("definitiveCurrent"),
                       "identityId": a.get("identityId"), "anchor": a.get("anchor"), "ok": ok})
        if not ok:
            defects.append({"defect": "seeded-case-outcome", "account": c["sam"], "case": c["case"],
                            "expected": c["expected_outcome"], "outcome": outcome})

    owned = sum(1 for sam in expected if truths[sam]["owner"] is not None)
    evaluated = sum(1 for sam in expected if seen[sam] >= 1)
    origins = Counter(e["origin"] for e in expected.values())
    return {
        "schema": SCHEMA,
        "status": "pass" if not defects else "defects",
        "hr_source": hr_source,
        "context": identity["context"],
        "projection_context": projection["context"],
        "authoritativeSource": identity["authoritativeSource"].get("source"),
        "ad_source": ad_source,
        "adversarial": adversarial,
        "denominators": {
            "expected": len(expected),
            "expected-by-origin": dict(sorted(origins.items())),
            "expected-owned-by-a-person": owned,
            "expected-not-owned-by-a-person": len(expected) - owned,
            "expected-evaluated": evaluated,
            "expected-missing": len(expected) - evaluated,
            "reported": counts["reported"],
            "reported-unverifiable": counts["unverifiable"],
            "intentionally-excluded": len(excluded_fixtures(ad_evaluation)),
        },
        "associations": {k: counts[k] for k in ("definitive-current", "definitive-correct", "definitive-incorrect",
                                                 "definitive-unverifiable", "confirmed-not-current", "missing-correct",
                                                 "candidates", "ambiguous-preserved", "ambiguous-elsewhere")},
        "missed_by_outcome_and_reason": dict(sorted(missed.items())),
        "unsupported_by_native_kind": dict(sorted(unsupported.items())),
        "outcome_by_currency": dict(sorted(outcome_currency.items())),
        "operator_by_ground_truth_kind": dict(sorted(operators.items())),
        "seeded_cases": sorted(seeded, key=lambda s: (s["case"], s["account"])),
        "unverifiable": unverifiable,
        "intentionally_excluded": excluded_fixtures(ad_evaluation),
        "unsupported_capabilities": {
            "account-ownership": "not derived in M1.4c; every principal UNDETERMINED (no-ownership-evidence-source)",
            "nhi-ownership": "not derived in M1.4c; NHI owners in the ground truth are not compared",
        },
        "defects": defects,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("identity_report")
    parser.add_argument("projection_report")
    parser.add_argument("ad_evaluation")
    parser.add_argument("dataset_dir")
    parser.add_argument("--ad-source", required=True)
    parser.add_argument("--hr-source", default="hr")
    parser.add_argument("--adversarial", action="store_true",
                        help="add the manifest's separate adversarial objects to the expected population")
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    try:
        result = evaluate(load(args.identity_report), load(args.projection_report), load(args.ad_evaluation),
                          Path(args.dataset_dir), args.ad_source, args.hr_source, args.adversarial)
    except (OSError, ValueError, KeyError, TypeError, StopIteration) as e:
        print(f"FAIL: invalid input: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    text = json.dumps(result, indent=2, sort_keys=False)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    a, d = result["associations"], result["denominators"]
    print(f"expected {d['expected']} (owned by a person {d['expected-owned-by-a-person']}), evaluated "
          f"{d['expected-evaluated']}, missing {d['expected-missing']}, reported {d['reported']} (unverifiable "
          f"{d['reported-unverifiable']}), excluded {d['intentionally-excluded']}; definitive-current "
          f"{a['definitive-current']} (correct {a['definitive-correct']}, incorrect {a['definitive-incorrect']}, "
          f"unverifiable {a['definitive-unverifiable']}); missing-correct {a['missing-correct']}; candidates "
          f"{a['candidates']}; ambiguities preserved {a['ambiguous-preserved']}, elsewhere {a['ambiguous-elsewhere']}; "
          f"seeded cases {sum(s['ok'] for s in result['seeded_cases'])}/{len(result['seeded_cases'])} as expected; "
          f"defects {len(result['defects'])}")
    for defect in result["defects"]:
        print(f"DEFECT: {json.dumps(defect, sort_keys=True)}")
    return 1 if result["defects"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
