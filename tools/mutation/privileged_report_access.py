"""Deliberate faults in the privileged-report readers (access module), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py access tools/mutation/privileged_report_access.py

Each fault is a single, reverted change; the sources are never modified on disk. Every fault must be KILLED by a test.
"""

K = "KubernetesPrivileges.java"
P = "PostgresqlPrivileges.java"
D = "DirectoryPrivileges.java"

FAST = [
    "io.identivyr.access.kubernetes.KubernetesPrivilegesTest",
    "io.identivyr.access.kubernetes.RevK8sTest",
    "io.identivyr.access.kubernetes.RevCertainTest",
    "io.identivyr.access.kubernetes.RevAmbiguousTest",
    "io.identivyr.access.kubernetes.RevLimitTest",
    "io.identivyr.access.kubernetes.PrivilegedReportPropertiesTest",
    "io.identivyr.access.postgresql.PostgresqlPrivilegesTest",
    "io.identivyr.access.postgresql.RevPgTest",
    "io.identivyr.access.postgresql.RevPgLimitTest",
    "io.identivyr.access.directory.DirectoryPrivilegesTest",
    "io.identivyr.access.directory.RevDirTest",
    "io.identivyr.access.directory.RevDirThirdTest",
]
SLOW = []

FAULTS = [
    # Kubernetes
    ("k8s: a wildcard rule is not cluster-admin", K, 'r.verbs().contains("*")', "false", "killed"),
    ("k8s: an ambiguous role name is chosen anyway", K, "boolean ambiguous = usableRoles > (role.item().usable() ? 1 : 0);", "boolean ambiguous = false;", "killed"),
    ("k8s: certainty ignores the consistency scope", K, " && facts.oneScope(premises)", "", "killed"),
    ("k8s: a grant limited to named resources is certain", K, "boolean certain = names.isEmpty() && contemporary;", "boolean certain = contemporary;", "killed"),
    ("k8s: an unknown premise becomes a line", K, "if (unusable != null) {", "if (false) {", "killed"),
    ("k8s: a refused walk keeps a partial list", K, "            rows.clear();\n", "", "killed"),
    # PostgreSQL
    ("pg: a superuser is not its own line", P, "if (Boolean.TRUE.equals(superuser)) {", "if (false) {", "killed"),
    ("pg: bypass_rls is not a criterion", P, 'Map.entry("bypass_rls", "pg-bypassrls"),\n            ', "", "killed"),
    ("pg: pg_read_all_data is not powerful", P, '"pg_read_all_data", "pg_write_all_data"', '"pg_write_all_data"', "killed"),
    ("pg: set-role and grant-itself are swapped", P, 'RoleStep.Kind.SET_ROLE ? "pg-can-set-role" : "pg-can-grant-itself"', 'RoleStep.Kind.SET_ROLE ? "pg-can-grant-itself" : "pg-can-set-role"', "killed"),
    ("pg: a refused walk keeps a partial list", P, "            rows.clear();\n", "", "killed"),
    ("pg: an unknown reach vanishes", P, 'case UNKNOWN -> missing.add(new Missing(subject, criterion, new Reason("premise-unknown", s.role())));', "case UNKNOWN -> { }", "killed"),
    # Active Directory
    ("ad: a group is counted as its own member", D, "if (p.equals(group)) {", "if (false) {", "killed"),
    ("ad: a membership is always certain", D, "group, groupName, r.definitive(), admitted,", "group, groupName, true, admitted,", "killed"),
    ("ad: a named-but-uncertain member is dropped", D, "} else if (r.outcome() == Outcome.POTENTIAL || namedButUncertain(r)) {", "} else if (false) {", "killed"),
    ("ad: a member named by a superseded reading loses its name", D, 'x.code().equals("premise-unknown") || x.detail().contains(">")', 'x.code().equals("premise-unknown")', "killed"),
    ("ad: the admitted flag is always false", D, "boolean admitted = memberName != null && declared.admits(key.get(), p, memberName);", "boolean admitted = false;", "killed"),
    ("ad: a refusal is mislabelled, not seen as a refusal", D, '"ad-refused",\n                    Reason.of', '"ad-member",\n                    Reason.of', "killed"),
]
