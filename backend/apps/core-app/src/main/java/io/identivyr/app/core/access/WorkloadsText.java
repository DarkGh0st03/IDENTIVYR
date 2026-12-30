package io.identivyr.app.core.access;

import java.util.List;
import java.util.Map;

/** The {@code workloads-report} document as text: one line for each fact, what was not read before what was. */
final class WorkloadsText {

    private final StringBuilder out = new StringBuilder();

    private WorkloadsText() {
    }

    static String of(Map<String, Object> report) {
        WorkloadsText t = new WorkloadsText();
        t.report(report);
        return t.out.toString().stripTrailing();
    }

    private void report(Map<String, Object> r) {
        ((List<?>) r.get("limits")).forEach(l -> line("LIMIT: " + l));
        if (r.get("evaluated_at") != null) {
            line("evaluated at " + r.get("evaluated_at"));
        }
        line(r.get("declarations") == null ? "no declarations: no resource has a declared class"
                : "declarations " + map(r.get("declarations")).get("id") + " version " + map(r.get("declarations")).get("version"));
        for (Map<String, Object> s : list(r, "sources")) {
            line("source " + s.get("source") + " (" + s.get("system") + ")" + (Boolean.TRUE.equals(s.get("run_in_progress")) ? ", a run in progress" : ""));
            for (Map<String, Object> n : list(s, "namespaces")) {
                line("  namespace " + n.get("namespace") + ": service accounts " + n.get("service_accounts") + ", workloads " + n.get("workloads") + ", citations " + n.get("citations")
                        + ", not seen again " + n.get("workloads_not_seen_again"));
            }
        }
        list(r, "missing").forEach(m -> line("MISSING: " + m.get("reason") + (m.get("source") == null ? "" : " in " + m.get("source"))
                + (m.get("partition") == null ? "" : " " + m.get("partition"))));
        for (Map<String, Object> a : list(r, "service_accounts")) {
            line("service account " + a.get("source") + "/" + a.get("namespace") + "/" + a.get("name") + ": " + a.get("conclusion")
                    + (Boolean.TRUE.equals(a.get("account_observed")) ? "" : " (the account itself was not observed)"));
            list(a, "workloads").forEach(w -> line("  " + w.get("kind") + " " + w.get("name") + ": " + w.get("state") + ", token " + w.get("token")
                    + (w.get("controller_kind") == null ? "" : ", made by a " + w.get("controller_kind"))
                    + (w.containsKey("mounts_a_path_of_the_node") ? ", mounts a path of the node" : "")
                    + (w.containsKey("a_pod_still_mounts_the_token") ? ", a pod of it still mounts the token" : "")
                    + (w.containsKey("a_pod_cites_more") ? ", a pod cites more than it" : "")
                    + (w.containsKey("citations_incomplete") ? ", not all it cites could be read" : "") + ", observed " + w.get("observed_at")));
            list(a, "workloads_citing_its_secrets").forEach(c -> line("  its token secret is cited by " + cited(c)));
            list(a, "depends_on").forEach(d -> line("  depends on " + d.get("type") + " " + d.get("name")));
        }
        for (Map<String, Object> x : list(r, "resources")) {
            line("resource " + name(x) + ": " + x.get("nature") + ", " + joined(x.get("classes")) + ", " + x.get("evidence"));
            list(x, "cited_by").forEach(c -> line("  cited by " + cited(c)));
        }
        map(r.get("resource_counts")).forEach((nature, types) -> map(types).forEach((type, n) -> line("count " + nature + " " + type + ": " + n)));
        list(r, "declared_resources_not_matched").forEach(d -> line("DECLARED, NOT MATCHED: " + name(d) + " (" + joined(d.get("classes")) + "): "
                + joined(d.get("reasons"))));
    }

    private static String cited(Map<String, Object> c) {
        return c.get("kind") + " " + c.get("name") + " (" + c.get("state") + ", as " + c.get("service_account") + ") by " + joined(c.get("ways"))
                + (Boolean.TRUE.equals(c.get("optional")) ? ", optional" : "");
    }

    private static String name(Map<String, Object> resource) {
        StringBuilder b = new StringBuilder(resource.get("type") + " " + resource.get("source"));
        ((List<?>) resource.get("place")).forEach(p -> b.append('/').append(p));
        return b.append('/').append(resource.get("name")).toString();
    }

    private static String joined(Object values) {
        return String.join(", ", ((List<?>) values).stream().map(String::valueOf).toList());
    }

    private void line(String text) {
        // Names come from the sources: none may start a line of its own or move the cursor.
        out.append(PrivilegedReport.safe(text)).append('\n');
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> parent, String key) {
        return (List<Map<String, Object>>) parent.getOrDefault(key, List.of());
    }
}
