package io.identivyr.access.kubernetes;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

/**
 * The golden cases of M2-4 and the RBAC objects they were asked about. Test data only: written by
 * {@code k8s_golden_cases.py} from the answers of a disposable cluster, never edited by hand.
 */
final class GoldenCases {

    /** What the oracle's answer to a case is worth. */
    enum Kind {
        /** The oracle decides, and an evaluator is compared with it. */
        IN_DOMAIN,
        /** The oracle answers a question that no real request asks. Never counted as agreement. */
        ORACLE_ARTEFACT,
        /** Another authorizer decides. The only right answer is UNKNOWN, and never DENIED. */
        OUT_OF_DOMAIN
    }

    enum Answer { CONFIRMED, DENIED, UNKNOWN }

    record Request(String verb, String apiGroup, String resource, String subresource, String namespace, String name, String url) {
    }

    record Case(String id, Kind kind, Answer expected, boolean oracleAllows, boolean groupsKnown, String user, Set<String> groups,
            Request request, String what) {
        @Override
        public String toString() {
            return id + " " + what;
        }
    }

    record Role(String kind, String namespace, String name) {
    }

    record Rule(Role role, Set<String> verbs, Set<String> apiGroups, Set<String> resources, Set<String> names, Set<String> urls) {
    }

    record Binding(String kind, String namespace, String name, String roleKind, String role, String subjectKind, String subjectNamespace,
            String subject) {
    }

    record Rbac(List<Role> roles, List<Rule> rules, List<Binding> bindings) {
    }

    private GoldenCases() {
    }

    static List<Case> all() {
        return rows("golden-cases.tsv").map(f -> new Case(f[0], Kind.valueOf(f[1]), Answer.valueOf(f[2]), f[3].equals("ALLOWED"),
                Boolean.parseBoolean(f[4]), f[5], many(f[6]), new Request(f[7], one(f[8]), one(f[9]), one(f[10]), one(f[11]), one(f[12]),
                        one(f[13])), f[14])).toList();
    }

    static Rbac rbac() {
        return new Rbac(rows("rbac-fixture.tsv").filter(f -> f[0].equals("role")).map(f -> new Role(f[1], one(f[2]), f[3])).toList(),
                rows("rbac-fixture.tsv").filter(f -> f[0].equals("rule")).map(f -> new Rule(new Role(f[1], one(f[2]), f[3]), many(f[4]),
                        many(f[5]), many(f[6]), names(f[7]), many(f[8]))).toList(),
                rows("rbac-fixture.tsv").filter(f -> f[0].equals("binding")).map(f -> new Binding(f[1], one(f[2]), f[3], f[4], f[5], f[6],
                        one(f[7]), f[8])).toList());
    }

    private static java.util.stream.Stream<String[]> rows(String file) {
        try (InputStream in = GoldenCases.class.getResourceAsStream(file)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().filter(l -> !l.startsWith("#")).map(l -> l.split("\t"))
                    .toList().stream();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String one(String field) {
        return field.equals("-") ? null : field;
    }

    private static Set<String> many(String field) {
        return field.equals("-") ? Set.of() : Set.of(field.split(","));
    }

    /** Resource names: {@code ""} is the empty name, which a rule can have and which covers a request without a name. */
    static Set<String> names(String field) {
        return many(field).stream().map(n -> n.equals("\"\"") ? "" : n).collect(java.util.stream.Collectors.toSet());
    }
}
