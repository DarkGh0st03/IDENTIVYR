#!/usr/bin/env python3
"""IDENTIVYR M2-13: the campaigns of the three domains in one format, and one report from them.

  m2_report.py convert DOMAIN RAW --commit ID --seed N --out FILE     what one comparison printed, in the common format
  m2_report.py report DIRECTORY                                       report.json and report.md; exit code 1 if a gate is not met

A question is in exactly one place: it is no request that the target knows, it was refused by a bound, or it was answered. An answer is
CONFIRMED, DENIED, POTENTIAL or UNKNOWN, and every rate is a share of all the answers: UNKNOWN is never left out. A result whose
numbers do not add up is refused, so that nothing can get lost between a comparison and the report.
"""
import argparse
import json
import pathlib
import sys

FORMAT = "identivyr-m2-campaign/1"
OUTCOMES = ("CONFIRMED", "DENIED", "POTENTIAL", "UNKNOWN")
NAMES = {"kubernetes": "Kubernetes", "kubernetes-potential": "Kubernetes potential",
         "postgresql": "PostgreSQL", "postgresql-potential": "PostgreSQL potential", "postgresql-rows": "PostgreSQL rows", "active-directory": "Active Directory"}
# Kubernetes: this comparison hands the evaluator what is read back from the target. PostgreSQL: the connector is that of the other two campaigns.
WITHOUT_CONNECTOR = {"kubernetes-potential", "postgresql-potential"}
# M2-13, gate 1. For the other comparisons the number is declared and has no threshold.
DECIDED_AT_LEAST = {"kubernetes": 50_000, "postgresql": 50_000}


class Refused(Exception):
    """The numbers of a campaign contradict each other, or something that has to be there is missing."""


def kubernetes(raw):
    answers, not_requests, other = dict.fromkeys(OUTCOMES, 0), 0, {}
    compared = {"agree": 0, "false_confirmed": 0, "false_denied": 0, "other": 0}
    for cls, verdicts in raw["by_class"].items():
        for verdict, n in verdicts.items():
            if verdict.startswith("not-compared"):
                not_requests += n
            elif verdict in ("unknown", "out-of-domain-unknown"):
                answers["UNKNOWN"] += n
            elif verdict.startswith("agreement:"):
                answers[verdict.removeprefix("agreement:").upper()] += n
                compared["agree"] += n
            else:
                other[verdict] = other.get(verdict, 0) + n
    if raw.get("real_requests", None) and raw["real_requests"]["contradictions"]:
        other["REAL-REQUEST"] = raw["real_requests"]["contradictions"]
    # An outcome is known for these; for the others the comparison says only what was wrong, and one is enough to fail the gate.
    for verdict, outcome in (("FALSE-CONFIRMATION", "CONFIRMED"), ("FALSE-DENIAL", "DENIED"), ("DENIED-WITHOUT-KNOWLEDGE", "DENIED"),
                             ("UNEXPLAINED-UNKNOWN", "UNKNOWN"), ("MISSED-CONFIRMATION", "UNKNOWN")):
        answers[outcome] += other.get(verdict, 0)
    compared["false_confirmed"], compared["false_denied"] = other.get("FALSE-CONFIRMATION", 0), other.get("FALSE-DENIAL", 0)
    compared["other"] = sum(other.values()) - compared["false_confirmed"] - compared["false_denied"]
    compared["disturbances_not_noticed"] = raw["disturbances_not_noticed"]
    way = raw.get("end_to_end") or {}
    # Only the questions about what is wholly known count for the threshold, as in M2-5.
    strictly = sum(n for k, n in raw["by_class"].get("decided", {}).items() if k.startswith("agreement:"))
    return {"target": f"kube-apiserver {raw['server']}", "counted_for_the_threshold": strictly, "asked": raw["asked"], "not_requests": not_requests, "refused": other.get("REFUSED-REQUEST", 0), "answers": answers,
            "compared": compared, "unknown": raw["unknown_by_reason"], "digests": raw["digests"],
            "way": {"samples": way.get("samples", 0), "questions": sum(n for k, n in way.items() if k.split(" ")[0] in raw["by_class"])},
            "also": {"real requests": sum(n for k, n in (raw.get("real_requests") or {}).items() if k in ("allowed", "refused"))}}


def kubernetes_potential(raw):
    """No question is left out and nothing is withheld, so an UNKNOWN is a wrong answer. A POTENTIAL is right only with a step and an account that worked."""
    answers = dict.fromkeys(OUTCOMES, 0)
    for k, n in raw["answers"].items():
        answers[k.split(" ")[0]] += n
    false = {o: sum(w["evaluator"][0] == o for w in raw["wrong"]) for o in OUTCOMES}
    asked = sum(answers.values())
    return {"target": f"kube-apiserver {raw['server']}", "counted_for_the_threshold": asked - answers["UNKNOWN"], "asked": asked, "not_requests": 0, "refused": 0,
            "answers": answers,
            "compared": {"agree": asked - len(raw["wrong"]), "false_confirmed": false["CONFIRMED"], "false_denied": false["DENIED"], "other": false["POTENTIAL"] + false["UNKNOWN"]},
            "unknown": {"see the raw result": {"cluster": answers["UNKNOWN"]}} if answers["UNKNOWN"] else {}, "digests": raw["digests"],
            "way": {"samples": 0, "questions": 0},
            "also": {"real requests": raw["real requests"], "POTENTIAL as an account that does not exist": sum(raw["as an account that does not exist"].values())}}


def counted(lines):
    """What a comparison with PostgreSQL printed: its counts, its UNKNOWN by reason and place, and how many of those were explained."""
    raw = {}
    for line in lines:
        k, _, v = line.partition("\t")
        if k != "WRONG" or v.isdigit():  # the others are the descriptions of what is counted there
            raw[k] = v
    unknown = {}
    for k, v in raw.items():
        if k.startswith("reason: "):
            reason, _, partition = k.removeprefix("reason: ").partition(" in ")
            unknown.setdefault(reason, {})[partition] = int(v)
    return raw, lambda k: int(raw.get(k, 0)), unknown, lambda start: sum(int(v) for k, v in raw.items() if k.startswith(start))


def postgresql(lines):
    raw, n, unknown, total = counted(lines)
    explained = total("UNKNOWN: ")
    false_confirmed, false_denied, missing = n("false: CONFIRMED"), n("false: DENIED"), n("decided about a column that does not exist")
    return {"target": "PostgreSQL " + raw["servers"].strip("[]"), "counted_for_the_threshold": n("decided"), "asked": n("questions"), "not_requests": n("not a request") + missing, "refused": 0,
            "answers": {"CONFIRMED": n("decided: CONFIRMED"), "DENIED": n("decided: DENIED"), "POTENTIAL": 0, "UNKNOWN": explained},
            "compared": {"agree": n("decided") - false_confirmed - false_denied, "false_confirmed": false_confirmed, "false_denied": false_denied,
                         "other": n("WRONG") - false_confirmed - false_denied},
            "unknown": unknown, "digests": {k: raw["digest of the " + k] for k in ("questions", "answers")},
            "way": {"samples": n("samples through the store, the projection and the loader"), "questions": n("compared with the answer from the projection")},
            "also": {"statements run": total("attempts: "), "about a column that does not exist, counted as no request": missing}}


def postgresql_potential(lines):
    """Every step of every role is really made. A decided answer without coverage, or with a step that does not give the access, is wrong too."""
    raw, n, unknown, total = counted(lines)
    answers, false = ({o: n(f"{k}: {o}") for o in OUTCOMES} for k in ("questions", "false"))
    whole = sum(false.values())
    return {"target": "PostgreSQL " + raw["servers"].strip("[]"), "counted_for_the_threshold": n("decided"), "asked": n("questions"), "not_requests": 0, "refused": 0,
            "answers": answers,
            "compared": {"agree": sum(answers.values()) - answers["UNKNOWN"] - whole, "false_confirmed": false["CONFIRMED"], "false_denied": false["DENIED"],
                         "other": n("WRONG") - false["CONFIRMED"] - false["DENIED"]},
            "unknown": unknown, "digests": {k: raw["digest of the " + k] for k in ("questions", "answers")}, "way": {"samples": 0, "questions": 0},
            "also": {"steps tried": n("steps tried"), "steps made": total("steps made: "), "statements run after a step": total("statements after the step: ")}}


def postgresql_rows(lines):
    """One login and one statement for each question; what fails for everybody, whatever its privileges, is no question about access."""
    raw, n, unknown, total = counted(lines)
    confirmed, denied, false_confirmed, false_denied = (n(k) for k in ("decided: CONFIRMED", "decided: DENIED", "false: CONFIRMED", "false: DENIED"))
    return {"target": "PostgreSQL " + raw["servers"].strip("[]"), "counted_for_the_threshold": confirmed + denied, "asked": n("questions"),
            "not_requests": total("not compared: "), "refused": 0,
            "answers": {"CONFIRMED": confirmed, "DENIED": denied, "POTENTIAL": 0, "UNKNOWN": total("UNKNOWN: ")},
            "compared": {"agree": confirmed + denied - false_confirmed - false_denied, "false_confirmed": false_confirmed, "false_denied": false_denied,
                         "other": n("WRONG") - false_confirmed - false_denied},
            "unknown": unknown, "digests": {k: raw["digest of the " + k] for k in ("questions", "answers")},
            "way": {"samples": n("samples through the store, the projection and the loader"), "questions": n("compared with the answer from the projection")},
            "also": {"asked again with knowledge taken away": total("degraded: ")}}


def active_directory(raw):
    return {"target": f"{raw['server']}, {raw['state']}", "counted_for_the_threshold": sum(raw["answers"].values()) - raw["answers"]["UNKNOWN"], "asked": sum(raw["answers"].values()), "not_requests": 0, "refused": 0, "answers": raw["answers"],
            "compared": raw["compared"], "unknown": raw["unknown"], "digests": raw["digests"],
            "way": {"samples": 1, "questions": sum(raw["answers"].values())}, "also": raw["also"]}


def check(r):
    """Refuses a result whose numbers do not add up."""
    name = f"{r['domain']} ({r['target']})"
    answered = sum(r["answers"].values())
    if set(r["answers"]) != set(OUTCOMES):
        raise Refused(f"{name}: the outcomes are {sorted(r['answers'])}")
    if r["asked"] != r["not_requests"] + r["refused"] + answered:
        raise Refused(f"{name}: {r['asked']} asked, but {r['not_requests']} no requests, {r['refused']} refused and {answered} answered")
    if not answered:
        raise Refused(f"{name}: nothing was answered")
    c = r["compared"]
    if r["domain"] not in ("kubernetes", "kubernetes-potential", "postgresql-potential") or not c["other"]:
        decided = answered - r["answers"]["UNKNOWN"]
        if c["agree"] + c["false_confirmed"] + c["false_denied"] != decided:
            raise Refused(f"{name}: {decided} decided, but {c['agree']} agree and {c['false_confirmed'] + c['false_denied']} do not")
    # An answer can have several reasons, and one reason in several places: together at least as many as the answers, each at most as many.
    given = {f"{k} in {where}": n for k, v in r["unknown"].items() for where, n in v.items()}
    if sum(given.values()) < r["answers"]["UNKNOWN"] or any(n > r["answers"]["UNKNOWN"] for n in given.values()):
        raise Refused(f"{name}: {r['answers']['UNKNOWN']} UNKNOWN, with the reasons {given}")
    if not all(len(r["digests"].get(k, "")) == 64 for k in ("questions", "answers")):
        raise Refused(f"{name}: no digest of the questions or of the answers")
    return r


def convert(domain, text, commit, seed):
    made = {"kubernetes": lambda: kubernetes(json.loads(text)), "kubernetes-potential": lambda: kubernetes_potential(json.loads(text)),
            "postgresql": lambda: postgresql(text.splitlines()), "postgresql-rows": lambda: postgresql_rows(text.splitlines()),
            "postgresql-potential": lambda: postgresql_potential(text.splitlines()),
            "active-directory": lambda: active_directory(json.loads(text))}[domain]()
    return check({"format": FORMAT, "domain": domain, "commit": commit, "seed": seed, **made})


def wrong(r):
    c = r["compared"]
    return c["false_confirmed"] + c["false_denied"] + c["other"] + c.get("disturbances_not_noticed", 0)


def gates(results, controls, repeats):
    """(gate, met, what it rests on). A gate for which there is no evidence is not met."""
    out = []
    commits = {r["commit"] for r in results}
    out.append(("One commit", len(commits) == 1 and not any(c.endswith("-modified") for c in commits), ", ".join(sorted(commits)) or "no campaign"))
    for d, name in NAMES.items():
        mine = [r for r in results if r["domain"] == d]
        # Each campaign has to reach the threshold by itself: two halves of a campaign are not one.
        n, bad, least = [r["counted_for_the_threshold"] for r in mine], sum(map(wrong, mine)), DECIDED_AT_LEAST.get(d, 1)
        out.append((f"1. {name}: no wrong answer" + (f", {least:,} decided" if d in DECIDED_AT_LEAST else ""), bool(mine) and not bad and min(n) >= least,
                    f"{' and '.join(f'{x:,}' for x in n)} decided, {bad} wrong" if mine else "no campaign"))
        for part in ("evaluator",) if d in WITHOUT_CONNECTOR else ("evaluator", "connector"):
            tried = [c for c in controls if c["domain"] == d and c["part"] == part]
            missed = [c["fault"] for c in tried if c["detected"] != c["expected"]]
            clean = any(not c["expected"] for c in tried)  # the same run without a fault finds nothing, otherwise a detection means nothing
            faults = [c for c in tried if c["expected"]]
            why = f"{sum(c['detected'] for c in faults)} of {len(faults)}" + ("" if clean else ", without a control") + (f"; not as expected: {', '.join(missed)}" if missed else "")
            out.append((f"2. {name}: a fault in the {part} is noticed", bool(faults) and clean and not missed, why if tried else "not tried"))
        again = [(r, s) for r in mine for s in repeats if (s["domain"], s["target"], s["seed"], s["asked"]) == (d, r["target"], r["seed"], r["asked"])]
        out.append((f"5. {name}: the same seed gives the same questions and answers", bool(again) and all(r["digests"] == s["digests"] for r, s in again),
                    f"{len(again)} repeated" if again else "not repeated"))
    return out


def share(n, of):
    return f"{100 * n / of:.1f} %" if of else "-"


def table(head, rows):
    return ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |", *("| " + " | ".join(map(str, r)) + " |" for r in rows), ""]


def markdown(results, controls, met):
    out = ["# M2: the three domains, compared with their own systems", "", "Written by `m2_report.py`. Do not edit.", "", "## Gates", ""]
    out += table(("Gate", "", "Evidence"), [(g, "met" if ok else "**not met**", why) for g, ok, why in met])
    out += ["## Questions and answers", "", "Shares are of all answers. A question that no request can make is counted apart and is no agreement.", ""]
    rows = []
    for r in results:
        a, n = r["answers"], sum(r["answers"].values())
        rows.append((NAMES[r["domain"]], r["target"], r["seed"], f"{r['asked']:,}", f"{r['not_requests']:,}", r["refused"], *(f"{a[o]:,} ({share(a[o], n)})" for o in OUTCOMES), wrong(r)))
    out += table(("Domain", "Target", "Seed", "Asked", "No request", "Refused", *OUTCOMES, "Wrong"), rows)
    out += ["## The whole way", "", "Answers that went through the discovery, the store, the projection and the loader.", ""]
    out += table(("Domain", "Target", "Samples", "Questions", "Also"), [(NAMES[r["domain"]], r["target"], r["way"]["samples"], f"{r['way']['questions']:,}",
                                                                          "; ".join(f"{k}: {v:,}" for k, v in r["also"].items())) for r in results])
    out += ["## UNKNOWN, by reason and partition", "", "An answer with several reasons, or with one in several places, is counted under each of them.", ""]
    rows = []
    for r in results:
        for reason, places in sorted(r["unknown"].items(), key=lambda x: -sum(x[1].values())):
            rows.append((NAMES[r["domain"]], r["target"], f"`{reason}`", f"{sum(places.values()):,}",
                         ", ".join(f"{p} {n:,}" for p, n in sorted(places.items(), key=lambda x: (-x[1], x[0]))[:6]) + (f", {len(places) - 6} more" if len(places) > 6 else "")))
    out += table(("Domain", "Target", "Reason", "Times", "Where"), rows)
    if controls:
        out += ["## Faults put in on purpose", ""]
        out += table(("Domain", "Part", "Fault", "Wrong answers", ""), [(NAMES[c["domain"]], c["part"], c["fault"], f"{c['wrong']:,}",
                     ("noticed" if c["detected"] else "**not noticed**") if c["expected"] else ("**a finding without a fault**" if c["detected"] else "nothing, as expected")) for c in controls])
    out += ["## Digests", ""]
    out += table(("Domain", "Target", "Questions", "Answers"), [(NAMES[r["domain"]], r["target"], *(f"`{r['digests'][k][:16]}`" for k in ("questions", "answers"))) for r in results])
    return "\n".join(out)


def report(directory):
    """campaigns are DOMAIN.json or DOMAIN-*.json, repetitions of them repeat-*.json, and faults put in on purpose controls-*.json."""
    read = lambda pattern: [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob(pattern))]
    campaigns = [check(r) for start in {n.split("-")[0] for n in NAMES} for r in read(f"{start}*.json")]
    results = sorted(campaigns, key=lambda r: (list(NAMES).index(r["domain"]), r["target"]))
    controls = [c for f in read("controls-*.json") for c in f]
    met = gates(results, controls, [check(r) for r in read("repeat-*.json")])
    (directory / "report.json").write_text(json.dumps({"format": FORMAT, "gates": [dict(gate=g, met=ok, evidence=why) for g, ok, why in met], "results": results,
                                                       "controls": controls}, indent=1) + "\n", encoding="utf-8", newline="\n")
    (directory / "report.md").write_text(markdown(results, controls, met), encoding="utf-8", newline="\n")
    for g, ok, why in met:
        print("ok  " if ok else "!!  ", g, "|", why)
    return 0 if all(ok for _, ok, _ in met) else 1


def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="command", required=True)
    c = s.add_parser("convert")
    c.add_argument("domain", choices=NAMES)
    c.add_argument("raw", type=pathlib.Path)
    c.add_argument("--commit", required=True)
    c.add_argument("--seed", type=int, required=True)
    c.add_argument("--out", type=pathlib.Path, required=True)
    s.add_parser("report").add_argument("directory", type=pathlib.Path)
    a = p.parse_args()
    try:
        if a.command == "report":
            return report(a.directory)
        a.out.write_text(json.dumps(convert(a.domain, a.raw.read_text(encoding="utf-8"), a.commit, a.seed), indent=1) + "\n", encoding="utf-8", newline="\n")
        return 0
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
