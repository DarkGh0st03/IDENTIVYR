"""Deliberate faults in the command workloads-report (apps/core-app), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/workloads_report.py

The sources are never modified on disk. Every fault must be KILLED by a FAST test; ReportCommandsIT (Docker) is the SLOW net.
"""

R, L = "WorkloadsReport.java", "SourceLoader.java"
FAST = ["io.identivyr.app.core.access.WorkloadsReportTest", "io.identivyr.app.core.access.SourceLoaderTest"]
SLOW = ["io.identivyr.app.core.access.ReportCommandsIT"]

FAULTS = [
    ("a refusal ends with status 0", R, "        return 3;", "        return 0;", "killed"),
    ("an option not understood is accepted", R, '} else if (!name.startsWith("--") || !name.contains(".") || meantForThis(name)) {', "} else if (false) {", "killed"),
    ("an empty or repeated option is accepted", R, "if (end < 0 || arg.substring(end + 1).isBlank() || own.put(name, arg.substring(end + 1)) != null) {", "own.put(name, arg.substring(end + 1)); if (false) {", "killed"),
    ("too many rows are written", R, "if (used > MAX_ROWS) {", "if (false) {", "killed"),
    ("an unknown source gives an empty report", R, "if (options.source().isPresent() && known.isEmpty()) {", "if (false) {", "killed"),
    ("no source read is silent", R, 'rows.miss(null, null, "no-source-read");', "", "killed"),
    ("a namespace that was not read whole is silent", R, """                if (!reading.conclusive()) {""", "                if (false) {", "killed"),
    ("a class without a declaration is ordinary", R, 'List.of("not-declared")', 'List.of("ordinary")', "killed"),
    ("a cited object is an observed one", R, 'observed == null ? "cited" : "observed"', '"observed"', "killed"),
    ("a declared resource that nobody cites is nowhere", R, "unmatched(d, why.isEmpty()", "if (false) unmatched(d, why.isEmpty()", "killed"),
    ("the doubts on a declared resource are dropped", R, 'why.isEmpty() ? List.of("no-observed-workload-cites-it") : why', 'List.of("no-observed-workload-cites-it")', "killed"),
    ("a declared resource of a source that was not read is nowhere", R, "declared.stream().filter(d -> !known.containsKey(d.source())).forEach(", "declared.stream().filter(d -> false).forEach(", "killed"),
    ("the relations of a database are listed", R, '!o.type().equals("pg.relation") || classes.containsKey(name)', "true", "killed"),
    ("a declared relation is not listed", R, '!o.type().equals("pg.relation") || classes.containsKey(name)', '!o.type().equals("pg.relation")', "killed"),
    ("a relation that is no longer seen is counted", R, """            if (!seen(o)) {
                continue;
            }""", "", "killed"),
    ("a citation that could not be read is not said", R, 'm.put("citations_incomplete", true);', "", "killed"),
    ("a pod that keeps the token is not said", R, 'm.put("a_pod_still_mounts_the_token", true);', "", "killed"),
    ("a pod that cites more is not said", R, 'm.put("a_pod_cites_more", true);', "", "killed"),
    ("a path of the node is not said", R, 'm.put("mounts_a_path_of_the_node", true);', "", "killed"),
]
