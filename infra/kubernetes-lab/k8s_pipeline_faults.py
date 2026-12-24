"""M2-5: does the end-to-end comparison notice an error of the connector? NOT product code, laboratory only.

Each fault is put into a copy of the Kubernetes connector, compiled, and used by the read plane of k8s_differential.py --pipeline, where
every sample goes the whole way. The unchanged connector must give no finding with the same questions. The repository is never changed.

  python -I k8s_pipeline_faults.py --java-home JDK --read-plane <class path> [--samples 12] [--only TEXT] -- <arguments of k8s_differential.py, --pipeline included>
Exit code 0 only if every fault is detected, and nothing is found with the unchanged connector and with the faults in HARMLESS.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "backend/apps/read-plane-app/src/main/java/io/identivyr/app/readplane/connector/kubernetes"
CONNECTOR, API = "KubernetesConnector.java", "KubernetesApi.java"
# The evaluator joins a binding to its role by kind and name and never by the link that the connector records (ADR-048 2.3), so an error
# in that link must change no answer.
HARMLESS = ("nothing", "the link to the role is wrong")
FAULTS = [
    ("nothing", CONNECTOR, "", ""),
    ("resource names are not recorded", CONNECTOR, 'putList(facts, "resource_names", resourceNames);', ""),
    ("the empty resource name is dropped", CONNECTOR, 'List<String> resourceNames = strings(rule.path("resourceNames"));',
     'List<String> resourceNames = strings(rule.path("resourceNames")).stream().filter(n -> !n.isEmpty()).toList();'),
    ("rules that differ in their names only are one", CONNECTOR, "ruleDigest(groups, resources, verbs, resourceNames, urls);", "ruleDigest(groups, resources, verbs, List.of(), urls);"),
    ("rules that differ in their verbs only are one", CONNECTOR, "ruleDigest(groups, resources, verbs, resourceNames, urls);", "ruleDigest(groups, resources, List.of(), resourceNames, urls);"),
    ("the core API group is dropped", CONNECTOR, 'List<String> groups = strings(rule.path("apiGroups"));',
     'List<String> groups = strings(rule.path("apiGroups")).stream().filter(n -> !n.isEmpty()).toList();'),
    ("URLs are not recorded", CONNECTOR, 'putList(facts, "non_resource_urls", urls);', ""),
    ("only the first verb is recorded", CONNECTOR, 'putList(facts, "verbs", verbs);', 'putList(facts, "verbs", verbs.subList(0, 1));'),
    ("only the first page of a list is read", API, "if (next.isEmpty()) {", "if (true) {"),
    ("the namespace of a ServiceAccount is the one of its binding", CONNECTOR, "if (namespace.isEmpty()) {", "if (namespace.isEmpty() || bindingNamespace != null) {"),
    ("the kind of the role is recorded wrong", CONNECTOR, 'facts.put("role_ref_kind", refKind);', 'facts.put("role_ref_kind", "ClusterRole");'),
    ("the link to the role is wrong", CONNECTOR, 'refKind.equals("Role") ? resolver.roles.get(ns) : resolver.clusterRoles;', "resolver.clusterRoles;"),
    ("groups are recorded as users", CONNECTOR, 'KubernetesApi.text(s.path("kind")).orElseThrow(() -> new Rejected("kubernetes.invalid-subject"));',
     'KubernetesApi.text(s.path("kind")).map(k -> k.equals("Group") ? "User" : k).orElseThrow(() -> new Rejected("kubernetes.invalid-subject"));'),
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--java-home", required=True)
    p.add_argument("--read-plane", required=True)
    p.add_argument("--samples", default="12")
    p.add_argument("--only", default="")
    p.add_argument("--out")
    p.add_argument("rest", nargs="*")
    a = p.parse_args()
    results = {}
    for name, file, old, new in FAULTS:
        if a.only not in name:
            continue
        with tempfile.TemporaryDirectory() as d:
            for f in SOURCE.glob("*.java"):
                text = f.read_text(encoding="utf-8")
                if f.name == file and old:
                    if text.count(old) != 1:
                        raise SystemExit(f"not applicable: {name}")
                    text = text.replace(old, new)
                (pathlib.Path(d) / f.name).write_text(text, encoding="utf-8")
            subprocess.run([os.path.join(a.java_home, "bin/javac"), "-proc:none", "-nowarn", "-cp", a.read_plane, "-d", d + "/classes",
                            *map(str, pathlib.Path(d).glob("*.java"))], check=True)
            r = subprocess.run([sys.executable, "-I", str(HERE / "k8s_differential.py"), *a.rest, "--samples", a.samples, "--every", "1", "--reduce", "0",
                                "--read-plane", os.pathsep.join([d + "/classes", a.read_plane]), "--out", d + "/out.json"], capture_output=True, text=True)
            try:
                out = json.loads(pathlib.Path(d, "out.json").read_text(encoding="utf-8"))
            except FileNotFoundError:
                raise SystemExit(f"{name}: no result\n{r.stderr[-2000:]}")
        kinds = {}
        for c in out["by_class"].values():
            for k, v in c.items():
                if k.startswith(("FALSE", "UNEXPLAINED", "OUT-OF", "REFUSED", "DENIED", "MISSED")):
                    kinds[k] = kinds.get(k, 0) + v
        results[name] = kinds
        print(name, "->", kinds or "no finding", flush=True)
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0 if all(bool(v) == (k not in HARMLESS) for k, v in results.items()) else 1


if __name__ == "__main__":
    sys.exit(main())
