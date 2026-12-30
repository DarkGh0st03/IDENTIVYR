"""Deliberate faults in the credentials-report command (apps/core-app), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/credentials_report_command.py

The sources are never modified on disk. Every fault must be KILLED by a FAST test; ReportCommandsIT (Docker) is the SLOW net.
"""

R = "CredentialsReport.java"
FAST = ["io.identivyr.app.core.access.CredentialsReportTest"]
SLOW = ["io.identivyr.app.core.access.ReportCommandsIT"]

FAULTS = [
    ("cmd: a source that is not covered is not named", R, "&& !HUMAN_RESOURCES.equals(s.connectorType())) {", "&& false) {", "killed"),
    ("cmd: human resources are said to be not covered", R, "&& !HUMAN_RESOURCES.equals(s.connectorType())) {", ") {", "killed"),
    ("cmd: a source that is not covered is named also when one source was asked for", R,
     "if (options.source().isEmpty() && options.system().isEmpty() && !HUMAN", "if (options.system().isEmpty() && !HUMAN", "killed"),
    ("cmd: a source that is not covered is named also when one system was asked for", R,
     "if (options.source().isEmpty() && options.system().isEmpty() && !HUMAN", "if (options.source().isEmpty() && !HUMAN", "killed"),
    ("cmd: a source that is not covered has another reason", R, '"source-not-covered", "this report', '"source-never-read", "this report', "killed"),
    ("cmd: the limits do not say that a Secret named by a workload is no row", R, "one that only a workload names (in", "some (in", "killed"),
    ("cmd: an unknown source is accepted", R,
     'throw new EvaluationRefusedException("unknown-or-not-a-credential-source");',
     'throw new EvaluationRefusedException("zz-unknown");', "killed"),
    ("cmd: no source read is not said", R,
     'missing.add(miss(null, null, "no-source-read", "no " + scope + " source was read"));',
     'missing.add(miss(null, null, "zz-no-source", "no " + scope + " source was read"));', "killed"),
    ("cmd: an incomplete read is named with a code no test knows", R, 'miss(key, key, "source-" + reading', 'miss(key, key, "zz-source-" + reading', "killed"),
    ("cmd: a PostgreSQL row claims the password is persistent", R,
     'row.put("persistent", "not-observed"); // valid_until says nothing about whether a password exists (C7)',
     'row.put("persistent", "yes"); // valid_until says nothing about whether a password exists (C7)', "killed"),
    ("cmd: a PostgreSQL row claims the password exists", R,
     'row.put("persistent", "not-observed"); // valid_until says nothing about whether a password exists (C7)\n            row.put("existence", "not-observed");',
     'row.put("persistent", "not-observed"); // valid_until says nothing about whether a password exists (C7)\n            row.put("existence", "yes");', "killed"),
    ("cmd: a cited Kubernetes Secret is given a type", R,
     'secret.put("type", "not-observed"); // never "token"', 'secret.put("type", "token"); // never "token"', "killed"),
    ("cmd: a Kubernetes row dates the Secret from the service account", R,
     'row.put("changed_at", "not-observed"); // created is the ServiceAccount\'s, not the Secret\'s (C8)',
     'row.put("changed_at", "2020-01-01T00:00:00Z"); // created is the ServiceAccount\'s, not the Secret\'s (C8)', "killed"),
    ("cmd: a cited Kubernetes Secret is said to exist", R,
     'row.put("existence", "not-observed"); // cited is not present', 'row.put("existence", "yes"); // cited is not present', "killed"),
    ("cmd: the Active Directory rows carry the wrong system", R,
     'Map<String, Object> row = row(s.state().source(), "directory", "password", c.subject(), c.subjectName(), c.observation());',
     'Map<String, Object> row = row(s.state().source(), "postgresql", "password", c.subject(), c.subjectName(), c.observation());', "killed"),
    ("cmd: an Active Directory row drops its password expiry", R,
     'row.put("changed_at", c.changedAt());\n            row.put("password_expiry", c.passwordExpiry());',
     'row.put("changed_at", c.changedAt());\n            row.put("password_expiry", "not-observed");', "killed"),
    ("cmd: an Active Directory row drops its persistence", R,
     'row.put("persistent", c.persistent());', 'row.put("persistent", "no");', "killed"),
    ("cmd: the missing block is written after the credentials", R,
     '        out.put("missing", missing);\n        out.put("credentials", rows);',
     '        out.put("credentials", rows);\n        out.put("missing", missing);', "killed"),
    ("cmd: the text report's limit lines lose their marker", R,
     'b.append("LIMIT: ").append(safe(String.valueOf(limit))).append(\'\\n\');',
     'b.append("limit: ").append(safe(String.valueOf(limit))).append(\'\\n\');', "killed"),
    ("cmd: no-source-read ignores the system filter", R,
     'case "postgresql" -> "PostgreSQL";', 'case "postgresql" -> "Kubernetes";', "killed"),
    ("cmd: the text report drops the last change date", R,
     'b.append(" changed:").append(r.get("changed_at")).append(" password:").append(r.get("password_expiry"))',
     'b.append(" password:").append(r.get("password_expiry"))', "killed"),
]
