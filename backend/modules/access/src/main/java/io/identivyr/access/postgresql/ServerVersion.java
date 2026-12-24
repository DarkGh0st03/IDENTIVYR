package io.identivyr.access.postgresql;

import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * The major versions whose rules are known, told apart by their predefined roles: the projection does not keep the
 * version the connector reads (ADR-049 §5). Predefined roles have fixed OIDs and can be neither dropped nor renamed, and
 * nobody can make another {@code pg_} role, so a version that adds one is recognized as another. One that adds none is not:
 * 18 and 19 have the same roles, and the rules of this evaluator were compared with both.
 */
enum ServerVersion {

    V16(Map.ofEntries(Map.entry("3373", "pg_monitor"), Map.entry("3374", "pg_read_all_settings"), Map.entry("3375", "pg_read_all_stats"),
            Map.entry("3377", "pg_stat_scan_tables"), Map.entry("4200", "pg_signal_backend"), Map.entry("4544", "pg_checkpoint"),
            Map.entry("4550", "pg_use_reserved_connections"), Map.entry("4569", "pg_read_server_files"),
            Map.entry("4570", "pg_write_server_files"), Map.entry("4571", "pg_execute_server_program"),
            Map.entry("6171", "pg_database_owner"), Map.entry("6181", "pg_read_all_data"), Map.entry("6182", "pg_write_all_data"),
            Map.entry("6304", "pg_create_subscription"))),
    V17(and(V16.roles, "6337", "pg_maintain")),
    V18_OR_19(and(V17.roles, "6392", "pg_signal_autovacuum_worker"));

    /** The role {@code initdb} makes: its name is free, and it is no predefined role. */
    private static final String BOOTSTRAP = "10";

    private final Map<String, String> roles;

    ServerVersion(Map<String, String> roles) {
        this.roles = roles;
    }

    private static Map<String, String> and(Map<String, String> roles, String oid, String name) {
        Map<String, String> all = new TreeMap<>(roles);
        all.put(oid, name);
        return Map.copyOf(all);
    }

    static boolean isPredefined(String role) {
        return !role.equals(BOOTSTRAP) && role.matches("[0-9]{1,5}") && Long.parseLong(role) < PostgresqlRequest.FIRST_USER_OID;
    }

    /** Whether some supported version could have these roles: if not, the rules of the server are not known. */
    static boolean supports(Map<String, String> observed) {
        return observed.entrySet().stream().allMatch(e -> V18_OR_19.roles.containsKey(e.getKey())
                && (e.getValue() == null || V18_OR_19.roles.get(e.getKey()).equals(e.getValue())));
    }

    /** The version that has exactly these roles. */
    static Optional<ServerVersion> of(Map<String, String> observed) {
        for (ServerVersion v : values()) {
            if (v.roles.equals(observed)) {
                return Optional.of(v);
            }
        }
        return Optional.empty();
    }
}
