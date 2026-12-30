"""Deliberate faults in the privileged-report command (apps/core-app), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/privileged_report_command.py

The sources are never modified on disk. Every fault must be KILLED by a FAST test; ReportCommandsIT (Docker) is the SLOW net.
"""

R = "PrivilegedReport.java"
FAST = [
    "io.identivyr.app.core.access.PrivilegedReportOptionsTest",
    "io.identivyr.app.core.access.PrivilegedReportDeclaredDirectoryTest",
    "io.identivyr.app.core.access.RevCommandTest",
    "io.identivyr.app.core.access.RevSecondTest",
    "io.identivyr.app.core.access.RevThirdTest",
    "io.identivyr.app.core.access.PrivilegedReportMissingTest",
    "io.identivyr.app.core.access.PrivilegedReportReaderMissingTest",
]
SLOW = ["io.identivyr.app.core.access.ReportCommandsIT"]

FAULTS = [
    ("cmd: a source that is not covered is silent", R, "if (options.source().isEmpty() && options.system().isEmpty() && !HUMAN_RESOURCES", "if (false && !HUMAN_RESOURCES", "killed"),
    ("cmd: a source that is not covered is named also under a system", R, "if (options.source().isEmpty() && options.system().isEmpty() && !HUMAN",
     "if (options.source().isEmpty() && !HUMAN", "killed"),
    ("cmd: a source that is not covered is named also under a source", R, "if (options.source().isEmpty() && options.system().isEmpty() && !HUMAN",
     "if (options.system().isEmpty() && !HUMAN", "killed"),
    ("cmd: human resources are named as not covered", R, " && !HUMAN_RESOURCES.equals(s.connectorType())", "", "killed"),
    ("cmd: a source that is not covered has another reason", R, 'miss(s.source(), "source-not-covered"', 'miss(s.source(), "source-never-read"', "killed"),
    ("cmd: a refusal ends with status 0", R, "        return 3;", "        return 0;", "killed"),
    ("cmd: an option not understood is accepted", R, '} else if (!name.startsWith("--") || !name.contains(".") || meantForThis(name)) {', "} else if (false) {", "killed"),
    ("cmd: the default format is text", R, 'case "json" -> false;', 'case "json" -> true;', "killed"),
    ("cmd: a directory refusal is not propagated", R, '.filter(m -> m.criterion().equals("ad-refused"))', ".filter(m -> false)", "killed"),
    ("cmd: a read directory without its own groups is silent", R, "if (byKey.isEmpty()) {", "if (false) {", "killed"),
    ("cmd: a declared directory not read is silent", R, ".filter(dir -> !keys.contains(dir))", ".filter(dir -> false)", "killed"),
    ("cmd: a directory read with no declarations file is silent", R,
     'missing.add(miss(s.state().source(), "no-declarations", "no declarations file: the privileged Active Directory groups are not known"));', "", "killed"),
    ("cmd: a Kubernetes reader's own doubts never reach missing", R,
     '''            if (r.wildcard()) {
                row.put("note", "grants everything: contains the other Kubernetes criteria");
            }
            observedAt(r.observation()).ifPresent(t -> row.put("observed_at", t));
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(id(m.about()), m.criterion() + "/" + m.reason().code(), m.reason().detail())));''',
     '''            if (r.wildcard()) {
                row.put("note", "grants everything: contains the other Kubernetes criteria");
            }
            observedAt(r.observation()).ifPresent(t -> row.put("observed_at", t));
            rows.add(row);
        }''', "killed"),
    ("cmd: a PostgreSQL reader's own doubts never reach missing", R,
     '        report.missing().forEach(m -> missing.add(miss(id(m.subject()), m.criterion() + "/" + m.reason().code(), m.reason().detail())));', "", "killed"),
    ("cmd: a directory reader's own doubts never reach missing", R,
     '''            row.put("expiry", "expiry-not-observed");
            row.put("admitted", r.admitted());
            if (r.canEnter() != null) {
                row.put("can_enter", r.canEnter());
            }
            observedAt(r.observation()).ifPresent(t -> row.put("observed_at", t));
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(id(m.about()), m.criterion() + "/" + m.reason().code(), m.reason().detail())));''',
     '''            row.put("expiry", "expiry-not-observed");
            row.put("admitted", r.admitted());
            if (r.canEnter() != null) {
                row.put("can_enter", r.canEnter());
            }
            observedAt(r.observation()).ifPresent(t -> row.put("observed_at", t));
            rows.add(row);
        }''', "killed"),
    ("cmd: a source not read to the end is named with a code no test knows", R,
     'miss(key, "source-" + reading', 'miss(key, "zz-source-" + reading', "killed"),
]
