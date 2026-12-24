#!/usr/bin/env python3
"""IDENTIVYR M2-13, gate 2: is an error of an evaluator or of a connector noticed by the campaign of its domain? Laboratory only.

  faults.py run DOMAIN OUT [--only TEXT]     every fault, each with a small campaign of its own, into OUT/controls-DOMAIN.json
  faults.py build active-directory DIRECTORY                the same faults, compiled, for the laboratory that runs them (campaign.sh)
  faults.py collect active-directory DIRECTORY OUT          what that laboratory found

A fault changes a copy of the source in one place; the repository is never changed. The first of each domain changes nothing: with it the
same questions must give no wrong answer, otherwise a wrong answer would be no sign of the fault. The faults of single evaluators are far
more (tools/mutation and the lists named below), and unit tests find them; here it matters that the comparison with the target does.
"""
import argparse
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
BACKEND = REPOSITORY / "backend"
ACCESS, READ = BACKEND / "modules/access/src/main/java/io/identivyr/access", BACKEND / "apps/read-plane-app/src/main/java/io/identivyr/app/readplane/connector"
CORE = BACKEND / "apps/core-app/src/main/java/io/identivyr/app/core/access"


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def kubernetes():
    lists = module(REPOSITORY / "tools/mutation/m2_4_kubernetes.py")
    known = {name: (BACKEND / file, old, new) for name, file, old, new, _ in lists.M}
    for name in ("no authenticated group", "no sa namespace group", "sa namespace ignored", "resource grants subresource", "api group ignored", "names ignored",
                 "url prefix without star", "missing name denied", "groups never needed"):
        yield "evaluator", name, [known[name]]
    connector = module(REPOSITORY / "infra/kubernetes-lab/k8s_pipeline_faults.py")
    for name, file, old, new in connector.FAULTS:
        if name not in connector.HARMLESS:
            yield "connector", name, [(READ / "kubernetes" / file, old, new)]


def kubernetes_potential():
    lists = module(REPOSITORY / "tools/mutation/m2_10_kubernetes.py")
    known = {name: (BACKEND / file, old, new) for name, file, old, new, _ in lists.M}
    for name in ("ability asked about the account", "access asked about the subject", "pods created anywhere", "account of another namespace", "managing accounts is a step",
                 "no step by a pod", "no step by impersonation", "managing pods is a step", "impersonation leads to impersonation", "no account without a name"):
        yield "evaluator", name, [known[name]]


def kubernetes_forward():
    """How the access API puts the two evaluators together, and one fault of a step."""
    f = CORE / "KubernetesDomain.java"
    step, direct = ("evaluator, KubernetesPotentialEvaluator.provenance(loaded.context(), source, groups)", "direct, KubernetesRbacEvaluator.provenance(loaded.context(), source, groups)")
    for name, old, new in (("only the direct access is asked", step, direct), ("the declared groups do not reach the search for a step", step, step.replace("groups", "Optional.empty()")),
                           ("the direct access beside a step forgets the declared groups", direct, direct.replace("groups", "Optional.empty()")),
                           ("another subject is asked about", "AccessQuery query = query(source, user, request);", 'AccessQuery query = query(source, "idv-ops", request);')):
        yield "evaluator", name, [(f, old, new)]
    yield from (x for x in kubernetes_potential() if x[1] in ("pods created anywhere", "no step by impersonation"))


def postgresql():
    lists = module(REPOSITORY / "infra/postgresql-lab/privileges/mutations.py")
    known = {name: (ACCESS / file, old, new) for name, file, old, new in lists.MISTAKES}
    for name in ("public-ignored", "inherit-option-ignored", "first-membership-only", "default-acl-ignored", "database-owner-rule-missing", "superuser-ignored",
                 "read-all-ignored", "column-is-table", "set-is-inherit"):
        yield "evaluator", name, [known[name]]
    f = READ / "postgresql/PostgresqlConnector.java"
    for name, old, new in (
            ("the INHERIT option is the ADMIN option", '"inherit_option", bool(r, 6)', '"inherit_option", bool(r, 5)'),
            ("nobody is a superuser", 'f.put("superuser", bool(r, 3));', 'f.put("superuser", "false");'),
            ("the default privileges of a relation are not recognized", '"acl_state", r.getString(7), "is_partition"', '"acl_state", "explicit", "is_partition"'),
            ("only the first privilege of an entry is recorded", 'f.put("privileges", String.join(",", item.privileges));', 'f.put("privileges", item.privileges.first());'),
            ("a column has the number of the next one", 'f.put("column_number", Integer.toString(item.column));', 'f.put("column_number", Integer.toString(item.column + 1));'),
            ("the member and the role of a membership are exchanged",
             'plan.relationship(p, GRANTED_ROLE, membership, ref(ROLE, Long.toString(r.getLong(2))), at, unresolved(roles, r.getLong(2)));\n'
             '                    plan.relationship(p, MEMBER, membership, ref(ROLE, Long.toString(r.getLong(3))), at, unresolved(roles, r.getLong(3)));',
             'plan.relationship(p, GRANTED_ROLE, membership, ref(ROLE, Long.toString(r.getLong(3))), at, unresolved(roles, r.getLong(3)));\n'
             '                    plan.relationship(p, MEMBER, membership, ref(ROLE, Long.toString(r.getLong(2))), at, unresolved(roles, r.getLong(2)));'),
            ("a relation belongs to the first role", 'plan.relationship(p, OWNED_BY, relation, ref(ROLE, Long.toString(r.getLong(4)))', 'plan.relationship(p, OWNED_BY, relation, ref(ROLE, "10")')):
        yield "connector", name, [(f, old, new)]


def postgresql_potential():
    lists = module(REPOSITORY / "tools/mutation/m2_10_postgresql.py")
    known = {name: (BACKEND / file, old, new) for name, file, old, new, _ in lists.M}
    for name in ("SET ROLE by a membership that only inherits", "SET ROLE by any membership", "no SET ROLE at all", "no ADMIN step at all", "ADMIN is not needed", "ADMIN the other way",
                 "SET is taken for ADMIN", "ADMIN on a superuser may be granted", "a role may act by ADMIN of a role it could switch to", "CONNECT after a switch"):
        yield "evaluator", name, [known[name]]


def postgresql_forward():
    f = CORE / "PostgresqlDomain.java"
    for name, old, new in (("only the direct access is asked", "evaluator, PostgresqlPotentialEvaluator.provenance(", "direct, PostgresqlEvaluator.provenance("),
                           ("another role is asked about", 'new EntityRef(source, "pg.role", role)', 'new EntityRef(source, "pg.role", "10")')):
        yield "evaluator", name, [(f, old, new)]
    yield from (x for x in postgresql_potential() if x[1] in ("SET ROLE by any membership", "no ADMIN step at all"))


def postgresql_rows():
    lists = module(REPOSITORY / "infra/postgresql-lab/privileges/mutations.py")
    known = {name: (ACCESS / file, old, new) for name, file, old, new in lists.MISTAKES}
    for name in ("schema-not-required", "login-ignored", "connection-limit-ignored", "rls-ignored", "bypass-ignored", "bypass-inherited", "owner-subject-to-rls",
                 "force-ignored", "restrictive-is-enough", "policy-command-ignored", "policy-role-ignored"):
        yield "evaluator", name, [known[name]]
    f = READ / "postgresql/PostgresqlConnector.java"
    for name, old, new in (
            ("every role can log in", '"can_login", bool(r, 7)', '"can_login", "true"'),
            ("no role has a limit of connections", '"connection_limit", Integer.toString(r.getInt(10))', '"connection_limit", "-1"'),
            ("BYPASSRLS is not recorded", '"bypass_rls", bool(r, 9)', '"bypass_rls", "false"'),
            ("row security is off everywhere", '"row_security", bool(r, 5), "force', '"row_security", "false", "force'),
            ("FORCE is not recorded", '"force_row_security", bool(r, 6)', '"force_row_security", "false"'),
            ("every policy is permissive", 'f.put("permissive", bool(r, 5));', 'f.put("permissive", "true");'),
            ("every policy is for SELECT", 'f.put("command", policyCommand(r.getString(4)));', 'f.put("command", policyCommand("r"));')):
        yield "connector", name, [(f, old, new)]


def active_directory():
    e, c = ACCESS / "directory/DirectoryMembershipEvaluator.java", READ / "activedirectory/ActiveDirectoryConnector.java"
    parents = "Optional<Edge> next = facts.parents(at).stream().filter(which)"
    yield "evaluator", "primary groups are ignored", [(e, parents, parents + ".filter(x -> x.name().equals(DirectoryFacts.MEMBER_OF))")]
    yield "evaluator", "only direct memberships", [(e, "                        todo.add(e.from().nativeId());\n", "")]
    yield "evaluator", "groups are followed for two levels", [(e, "&& distance.putIfAbsent(", "&& distance.get(group) < 2 && distance.putIfAbsent(")]
    yield "evaluator", "the members of a group are members of what it contains", [
        (e, "List<Edge> any = path(possible, e -> true);", "List<Edge> any = facts.members(who.nativeId()).stream().filter(x -> x.from().equals(target)).limit(1).toList();\n"
            "            if (!any.isEmpty()) {\n                return new Confirmed(query, layer(), new Witness(query, List.of(Step.observed(StepKind.MEMBERSHIP, any.getFirst().name(), who, target,\n"
            "                        any.getFirst().applicability(), Set.of(), any.getFirst().run(), any.getFirst().observation().observationId()))), provenance);\n            }\n"
            "            any = path(possible, e -> true);")]
    yield "connector", "only the first range of a member list is read", [(c, 'if (m.group(2).equals("*")) {', "if (true) {")]
    yield "connector", "every primary group is Domain Users", [(c, 'lookups.sid(domainSid + "-" + rid.get(), source)', 'lookups.sid(domainSid + "-513", source)')]
    yield "connector", "names that differ by a space are one", [(c, "byDn.put(read.dn(), s.get());", 'byDn.put(read.dn().replace(" ", ""), s.get());'),
                                                              (c, "Scanned s = byDn.get(dn);", 'Scanned s = byDn.get(dn.replace(" ", ""));')]
    member = "plan.relationship(p, MEMBER_OF, from.get(), to, locator(to.nativeId().value()), Set.of());"
    yield "connector", "groups in groups are not recorded", [(c, member, "if (!from.get().type().equals(GROUP)) {\n                " + member + "\n            }")]


FAULTS = {"kubernetes-forward": kubernetes_forward, "postgresql-forward": postgresql_forward, "kubernetes": kubernetes, "kubernetes-potential": kubernetes_potential, "postgresql": postgresql, "postgresql-potential": postgresql_potential, "postgresql-rows": postgresql_rows,
          "active-directory": active_directory}


def all_of(domain, only=""):
    """Each part that has faults starts with the unchanged source."""
    found = list(FAULTS[domain]())
    for part in ("evaluator", "connector"):
        mine = [f for f in found if f[0] == part]
        yield from [(part, "nothing", [])] * bool(mine)
        yield from (f for f in mine if only in f[1])


def build(edits, part, classes, classpath):
    """The changed files, compiled into a directory that goes before everything else in a class path."""
    changed = {}
    for file, old, new in edits:
        text = changed.get(file) or file.read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise SystemExit(f"not applicable, {text.count(old)} places in {file.name}: {old[:80]}")
        changed[file] = text.replace(old, new)
    classes.mkdir(parents=True)
    if changed:
        with tempfile.TemporaryDirectory() as d:
            for file, text in changed.items():
                (pathlib.Path(d) / file.name).write_text(text, encoding="utf-8")
            subprocess.run(["javac", "-proc:none", "-nowarn", "-cp", classpath, "-d", str(classes), *(str(pathlib.Path(d) / f.name) for f in changed)], check=True)


def classpath():
    """What campaign.sh and privileges.sh compiled."""
    out = [BACKEND / "modules/access/target/classes"]
    for app in ("core-app", "read-plane-app"):
        listed = BACKEND / f"apps/{app}/target/classpath.txt"
        if not listed.exists():
            subprocess.run(["./mvnw", "-q", "-DskipTests", "-pl", "apps/core-app,apps/read-plane-app", "-am", "test-compile", "dependency:build-classpath",
                            "-Dmdep.outputFile=target/classpath.txt", "-Dmdep.includeScope=test"], cwd=BACKEND, check=True)
        out += [BACKEND / f"apps/{app}/target/classes", listed.read_text().strip()]
    return os.pathsep.join(map(str, out))


def wrong_answers(domain, directory):
    if domain == "kubernetes-potential":
        return len(json.loads(next(directory.glob("raw-kubernetes-potential-*.json")).read_text(encoding="utf-8"))["wrong"])
    if domain == "kubernetes-forward":
        found = json.loads(next(directory.glob("forward-kubernetes-*.json")).read_text(encoding="utf-8"))
        return len(found["wrong"]) + sum(v for k, v in found["beside the direct evaluator"].items() if k.startswith("WRONG"))
    if domain == "kubernetes":
        return json.loads(next(directory.glob("raw-kubernetes-*.json")).read_text(encoding="utf-8"))["findings"]
    lines = (line.partition("\t")[::2] for line in (directory / ("forward-postgresql.tsv" if domain == "postgresql-forward" else f"raw-{domain}.tsv")).read_text(encoding="utf-8").splitlines())
    return sum(int(v) for k, v in lines if k == "WRONG" and v.isdigit())


# Potential access of Kubernetes: 25 samples show every fault but this one. With 100, the first of the list ends the
# evaluator, because the model refuses a derivation that starts at another subject, and there is nothing to count.
MORE_SAMPLES = {"impersonation leads to impersonation": "100"}


def run(domain, out, only):
    results, cp = [], classpath()
    small = {"IDV_M2_PG_SAMPLES": "4", "IDV_M2_PG_PUBLISHED": "0", "IDV_M2_PG_POTENTIAL": "4", "IDV_M2_K8S_FORWARD": "25", "IDV_M2_PG_FORWARD": "4", "IDV_M2_SEED": "3"}
    for part, name, edits in all_of(domain, only):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            build(edits, part, d / "classes", cp)
            # An evaluator is noticed without the whole way, which takes most of the time; one sample still goes it.
            small["IDV_M2_K8S_POTENTIAL"] = MORE_SAMPLES.get(name, "25")
            small |= {"IDV_M2_K8S_SAMPLES": "14", "IDV_M2_K8S_EVERY": "1"} if part == "connector" else {"IDV_M2_K8S_SAMPLES": "200", "IDV_M2_K8S_EVERY": "200"}
            r = subprocess.run([str(HERE / "campaign.sh"), domain, str(d / "out")], capture_output=True, text=True,
                               env={**os.environ, **{k: os.environ.get(k + "_FAULTS", v) for k, v in small.items()}, "IDV_M2_CLASSES": str(d / "classes")})
            try:
                wrong = wrong_answers(domain, d / "out")
            except (StopIteration, FileNotFoundError):
                raise SystemExit(f"{name}: no result\n{r.stdout[-1000:]}\n{r.stderr[-3000:]}")
        results.append({"domain": domain, "part": part, "fault": name, "wrong": wrong, "detected": wrong > 0, "expected": bool(edits)})
        print(part, "|", name, "|", wrong, "wrong", flush=True)
        good = write(domain, out, results)  # after each one, because all of them take half an hour
    return good


def write(domain, out, results):
    out.mkdir(parents=True, exist_ok=True)
    (out / f"controls-{domain}.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0 if all(r["detected"] == r["expected"] for r in results) else 1


def build_all(domain, directory):
    """NN/part, NN/name, NN/classes, and for a connector NN/read-plane.jar: the read plane runs in a container, from its one jar."""
    cp = classpath()
    jar = next((BACKEND / "apps/read-plane-app/target").glob("read-plane-app-*-exec.jar"))
    for i, (part, name, edits) in enumerate(all_of(domain)):
        d = directory / f"{i:02}"
        build(edits, part, d / "classes", cp)
        (d / "part").write_text(part)
        (d / "name").write_text(name)
        if part == "connector":
            new = {f"BOOT-INF/classes/{p.relative_to(d / 'classes').as_posix()}": p for p in (d / "classes").rglob("*.class")}
            with zipfile.ZipFile(jar) as old, zipfile.ZipFile(d / "read-plane.jar", "w") as z:
                missing = new.keys() - set(old.namelist())
                if missing:
                    raise SystemExit(f"not in the jar: {sorted(missing)}")
                for item in old.infolist():  # the libraries inside have to stay as they are, uncompressed
                    z.writestr(item, new[item.filename].read_bytes() if item.filename in new else old.read(item.filename), compress_type=item.compress_type)
    return 0


def collect(domain, directory, out):
    results = []
    for d in sorted(p for p in directory.iterdir() if p.is_dir()):
        name, c = (d / "name").read_text(), json.loads((d / "compared.json").read_text(encoding="utf-8"))["compared"]
        wrong = c["false_confirmed"] + c["false_denied"] + c["other"]
        results.append({"domain": domain, "part": (d / "part").read_text(), "fault": name, "wrong": wrong, "detected": wrong > 0, "expected": name != "nothing"})
    return write(domain, out, results)


def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="command", required=True)
    r = s.add_parser("run")
    r.add_argument("domain", choices=[d for d in FAULTS if d != "active-directory"])
    r.add_argument("out", type=pathlib.Path)
    r.add_argument("--only", default="")
    b = s.add_parser("build")
    b.add_argument("domain", choices=("active-directory",))
    b.add_argument("directory", type=pathlib.Path)
    c = s.add_parser("collect")
    c.add_argument("domain", choices=("active-directory",))
    c.add_argument("directory", type=pathlib.Path)
    c.add_argument("out", type=pathlib.Path)
    a = p.parse_args()
    if a.command == "run":
        return run(a.domain, a.out, a.only)
    return build_all(a.domain, a.directory) if a.command == "build" else collect(a.domain, a.directory, a.out)


if __name__ == "__main__":
    sys.exit(main())
