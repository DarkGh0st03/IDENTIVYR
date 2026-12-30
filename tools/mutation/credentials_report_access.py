"""Deliberate faults in the credentials-report readers (access module), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py access tools/mutation/credentials_report_access.py

Each fault is a single, reverted change; the sources are never modified on disk. Every fault must be KILLED by a test.
These readers only ever carry credential metadata, never a value: a fault that would leak one is not among the faults,
it is forbidden by construction (the connector allow-list and SecretValuePolicy).
"""

P = "CredentialsPostgresql.java"
K = "CredentialsKubernetes.java"
D = "CredentialsDirectory.java"

FAST = [
    "io.identivyr.access.postgresql.CredentialsPostgresqlTest",
    "io.identivyr.access.kubernetes.CredentialsKubernetesTest",
    "io.identivyr.access.directory.CredentialsDirectoryTest",
]
SLOW = []

FAULTS = [
    # PostgreSQL
    ("pg: a null valid_until becomes not-observed instead of no-expiry-set", P,
     '            return "no-expiry-set"; // read: if there is a password it does not expire — not the same as not-observed',
     '            return "not-observed";', "killed"),
    ("pg: infinity is no longer no-expiry", P, 'if (validUntil.equals("infinity")) {', "if (false) {", "killed"),
    ("pg: -infinity is no longer expired-no-date", P, 'return "expired-no-date";', 'return "no-expiry";', "killed"),
    ("pg: expires and expired are swapped", P,
     'return when.isAfter(asOf) ? "expires:" + validUntil : "expired:" + validUntil;',
     'return when.isAfter(asOf) ? "expired:" + validUntil : "expires:" + validUntil;', "killed"),
    ("pg: a predefined role is not flagged", P, "ServerVersion.isPredefined(oid)", "false", "killed"),
    ("pg: can_login is not read", P, 'PostgresqlFacts.bool(role.facts().get("can_login"))', "null", "killed"),
    # Kubernetes
    ("k8s: the secrets field is labelled imagePullSecrets", K,
     'credentials.add(new Credential(sa, name, namespace, secret, "secrets", automount, o.applicability(), o.latestObservation()));',
     'credentials.add(new Credential(sa, name, namespace, secret, "imagePullSecrets", automount, o.applicability(), o.latestObservation()));', "killed"),
    ("k8s: a service account not read is not named in missing", K, '"k8s-service-account-not-read"', '"zz-not-read"', "killed"),
    ("k8s: an unreadable reference list is not named in missing", K, '"k8s-references-unreadable"', '"zz-unreadable"', "killed"),
    ("k8s: an object not observed in a complete run is not skipped", K,
     ".filter(o -> o.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN)", ".filter(o -> true)", "killed"),
    ("k8s: a value that is not an array is guessed instead of refused", K,
     "if (s == null || s.length() < 2 || s.charAt(0) != '[' || s.charAt(s.length() - 1) != ']') {", "if (false) {", "killed"),
    ("k8s: an absent chunked fact becomes null instead of empty", K,
     '        if (first == null) {\n            return List.of();\n        }', '        if (first == null) {\n            return null;\n        }', "killed"),
    ("k8s: a missing comma between values is accepted", K, "} else if (s.charAt(i) == ',') {", "} else if (false) {", "killed"),
    # Active Directory
    ("ad: the closed expiry tokens are parsed as dates", D,
     'if (fact.equals("no-expiry") || fact.equals("change-at-next-sign-in") || fact.equals("not-observed") || fact.equals("not-set")) {',
     "if (false) {", "killed"),
    ("ad: expires and expired are swapped", D,
     'return when.isAfter(asOf) ? "expires:" + fact : "expired:" + fact;',
     'return when.isAfter(asOf) ? "expired:" + fact : "expires:" + fact;', "killed"),
    ("ad: change-at-next-sign-in is parsed as a date", D,
     'if (fact.equals("change-at-next-sign-in") || fact.equals("not-set")) {', "if (false) {", "killed"),
    ("ad: a computer or managed account is treated as persistent", D, "if (computer || managed) {", "if (false) {", "killed"),
    ("ad: a user's persistence yes and no are swapped", D,
     'return computedExpiry.equals("no-expiry") ? "yes" : "no";', 'return computedExpiry.equals("no-expiry") ? "no" : "yes";', "killed"),
    ("ad: existence yes and not-observed are swapped", D,
     'return changed.equals("not-observed") || changed.equals("change-at-next-sign-in") || changed.equals("not-set") ? "not-observed" : "yes";',
     'return changed.equals("not-observed") || changed.equals("change-at-next-sign-in") || changed.equals("not-set") ? "yes" : "not-observed";',
     "killed"),
    ("ad: not-set makes existence claim a password exists", D,
     'return changed.equals("not-observed") || changed.equals("change-at-next-sign-in") || changed.equals("not-set") ? "not-observed" : "yes";',
     'return changed.equals("not-observed") || changed.equals("change-at-next-sign-in") ? "not-observed" : "yes";', "killed"),
    ("ad: a not-set computed expiry is treated as persistent", D,
     'if (computedExpiry == null || computedExpiry.equals("not-observed") || computedExpiry.equals("not-set")) {',
     'if (computedExpiry == null || computedExpiry.equals("not-observed")) {', "killed"),
    ("ad: a source that collected no dates is silent", D, "if (anyAccount && !anyDateFact) {", "if (false) {", "killed"),
    ("ad: an account not read is not named in missing", D, '"ad-account-not-read"', '"zz-not-read"', "killed"),
    ("ad: the last sign-in 'never' token is parsed as a date", D, 'if (fact.equals("never") || fact.equals("not-observed")) {', "if (false) {", "killed"),
]
