package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;

import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.ConsistencyClass;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;

/** Synthetic sources of a given size for the inverse questions, with the types, partitions and facts of the three connectors. */
final class InverseData {

    static final String CORP = "subtree:ou=corp";
    private static final List<String> AD_OBJECTS = List.of("ad.user", "ad.computer", "ad.group");
    private static final List<String> AD_LINKS = List.of("ad.member-of", "ad.primary-group");
    private static final List<String> K8S_PARTS = List.of("k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> K8S_LINKS = List.of("k8s.has-rule", "k8s.has-subject");
    private static final List<String> PG_LINKS = List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee");
    private static final Map<String, String> PREDEFINED = Map.ofEntries(Map.entry("3373", "pg_monitor"), Map.entry("3374", "pg_read_all_settings"),
            Map.entry("3375", "pg_read_all_stats"), Map.entry("3377", "pg_stat_scan_tables"), Map.entry("4200", "pg_signal_backend"),
            Map.entry("4544", "pg_checkpoint"), Map.entry("4550", "pg_use_reserved_connections"), Map.entry("4569", "pg_read_server_files"),
            Map.entry("4570", "pg_write_server_files"), Map.entry("4571", "pg_execute_server_program"), Map.entry("6171", "pg_database_owner"),
            Map.entry("6181", "pg_read_all_data"), Map.entry("6182", "pg_write_all_data"), Map.entry("6304", "pg_create_subscription"));

    private InverseData() {
    }

    static String guid(String name) {
        return UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static Run bracketed(Run run) {
        run.boundary.forEach((p, types) -> types.forEach(t -> run.consistency(p, t.value(), ConsistencyClass.BRACKETED)));
        return run;
    }

    // --- Active Directory ---------------------------------------------------------------------------------------------

    static ProjectionLab directory(ProjectionLab lab, String source) {
        return lab.configure(source, "ad-1", "active-directory", "S-1-5-21-1-2-3", grant(CORP, AD_OBJECTS, AD_LINKS));
    }

    /** Accounts {@code u0…} in {@code perAccount} groups each, and groups {@code g0…}, each but the first in one of a lower number. */
    static Run directory(ProjectionLab lab, String source, int accounts, int groups, int perAccount) {
        Run run = bracketed(lab.run(source).connectorVersion("0.2.0"));
        for (int i = 0; i < groups; i++) {
            run.object(CORP, "ad.group", guid("g" + i), "group_scope", "universal", "security_enabled", "true");
            if (i > 0) {
                run.relationship(CORP, "ad.member-of", "ad.group", guid("g" + i), "ad.group", guid("g" + i / 4));
            }
        }
        for (int i = 0; i < accounts; i++) {
            run.object(CORP, "ad.user", guid("u" + i), "account_disabled", "false");
            run.relationship(CORP, "ad.primary-group", "ad.user", guid("u" + i), "ad.group", guid("g" + (groups - 1)));
            for (int k = 0; k < perAccount; k++) {
                run.relationship(CORP, "ad.member-of", "ad.user", guid("u" + i), "ad.group", guid("g" + (i * 7 + k * 31) % (groups - 1)));
            }
        }
        return run;
    }

    // --- Kubernetes ----------------------------------------------------------------------------------------------------

    static ProjectionLab cluster(ProjectionLab lab, String source, int namespaces) {
        List<Grant> grants = new ArrayList<>();
        List<String> cluster = new ArrayList<>(List.of("k8s.cluster-role", "k8s.cluster-role-binding"));
        cluster.addAll(K8S_PARTS);
        grants.add(grant("cluster", cluster, K8S_LINKS));
        List<String> own = new ArrayList<>(List.of("k8s.service-account", "k8s.role", "k8s.role-binding"));
        own.addAll(K8S_PARTS);
        IntStream.range(0, namespaces).forEach(n -> grants.add(grant("namespace:ns" + n, own, K8S_LINKS)));
        return lab.configure(source, "k8s-1", "kubernetes", "uid-a", grants.toArray(Grant[]::new));
    }

    /** Accounts {@code sa0…}, cluster roles of three rules each, and bindings that give them to accounts, and one in ten to a user or a group. */
    static Run cluster(ProjectionLab lab, String source, int namespaces, int accounts, int roles, int bindings) {
        Run run = lab.run(source);
        for (int i = 0; i < accounts; i++) {
            String ns = "ns" + i % namespaces;
            run.object("namespace:" + ns, "k8s.service-account", "id-sa" + i, "name", "sa" + i, "namespace", ns);
        }
        for (int i = 0; i < roles; i++) {
            run.object("cluster", "k8s.cluster-role", "role" + i, "name", "role" + i, "rule_count", "3");
            for (int k = 0; k < 3; k++) {
                String rule = "role" + i + ":" + k;
                run.object("cluster", "k8s.policy-rule", rule, "verbs", "[\"" + List.of("get", "list", "watch").get(k) + "\"]", "api_groups", "[\"\"]", "resources",
                        i % 3 == 0 ? "[\"secrets\"]" : "[\"pods\"]");
                run.relationship("cluster", "k8s.has-rule", "k8s.cluster-role", "role" + i, "k8s.policy-rule", rule);
            }
        }
        for (int i = 0; i < bindings; i++) {
            boolean account = i % 10 != 0;
            int n = i % namespaces;
            String partition = i % 4 == 0 ? "cluster" : "namespace:ns" + n;
            String type = i % 4 == 0 ? "k8s.cluster-role-binding" : "k8s.role-binding";
            int a = i * 7 % accounts;
            run.object(partition, type, "b" + i, "name", "b" + i, "role_ref_kind", "ClusterRole", "role_ref_name", "role" + i % roles, "subject_count", "1");
            if (account) {
                run.object(partition, "k8s.binding-subject", "s" + i, "kind", "ServiceAccount", "name", "sa" + a, "namespace", "ns" + a % namespaces);
            } else {
                run.object(partition, "k8s.binding-subject", "s" + i, "kind", i % 20 == 0 ? "User" : "Group", "name", "external" + i % 100);
            }
            run.relationship(partition, "k8s.has-subject", type, "b" + i, "k8s.binding-subject", "s" + i);
        }
        return run;
    }

    // --- PostgreSQL ------------------------------------------------------------------------------------------------------

    static ProjectionLab database(ProjectionLab lab, String source) {
        return lab.configure(source, "pg-1", "postgresql", "7000000000000000001",
                grant("cluster", List.of("pg.role", "pg.membership", "pg.database", "pg.acl-entry"), with("pg.member", "pg.granted-role")),
                grant("database:app", List.of("pg.schema", "pg.acl-entry"), PG_LINKS), grant("schema:app.s", List.of("pg.relation", "pg.acl-entry"), PG_LINKS));
    }

    private static List<String> with(String... more) {
        List<String> out = new ArrayList<>(PG_LINKS);
        out.addAll(List.of(more));
        return out;
    }

    /** Roles {@code 20000…}, each but the first in one of a lower number, and tables {@code 5.40000…} with grants of SELECT. */
    static Run database(ProjectionLab lab, String source, int roles, int tables, int grantsPerTable) {
        Run run = bracketed(lab.run(source));
        PREDEFINED.forEach((oid, name) -> run.object("cluster", "pg.role", oid, "name", name, "superuser", "false"));
        run.object("cluster", "pg.role", "10", "superuser", "true");
        run.object("cluster", "pg.database", "5", "acl_state", "default");
        run.relationship("cluster", "pg.owned-by", "pg.database", "5", "pg.role", "10");
        for (int i = 0; i < roles; i++) {
            run.object("cluster", "pg.role", "" + (20_000 + i), "superuser", "false");
            if (i > 0) {
                String m = "" + (90_000 + i);
                run.object("cluster", "pg.membership", m, "inherit_option", "true", "set_option", "true", "admin_option", "false");
                run.relationship("cluster", "pg.member", "pg.membership", m, "pg.role", "" + (20_000 + i));
                run.relationship("cluster", "pg.granted-role", "pg.membership", m, "pg.role", "" + (20_000 + i / 3));
            }
        }
        for (int i = 0; i < tables; i++) {
            String table = "5." + (40_000 + i);
            run.object("schema:app.s", "pg.relation", table, "kind", "table", "acl_state", "explicit");
            run.relationship("schema:app.s", "pg.owned-by", "pg.relation", table, "pg.role", "10");
            for (int k = 0; k < grantsPerTable; k++) {
                String to = "" + (20_000 + (i * 5 + k * 13) % roles);
                String acl = "relation:" + table + "/" + to + "/10";
                run.object("schema:app.s", "pg.acl-entry", acl, "object_kind", "relation", "privileges", "SELECT", "grantee_public", "false");
                run.relationship("schema:app.s", "pg.acl-on", "pg.acl-entry", acl, "pg.relation", table);
                run.relationship("schema:app.s", "pg.acl-grantee", "pg.acl-entry", acl, "pg.role", to);
            }
        }
        return run;
    }
}
