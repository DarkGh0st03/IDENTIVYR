package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.Condition;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.directory.DirectoryReach;
import io.identivyr.access.directory.DirectoryReach.How;
import io.identivyr.access.kubernetes.KubernetesStepChains;
import io.identivyr.access.postgresql.PostgresqlReach;
import io.identivyr.access.postgresql.PostgresqlReach.Count;
import io.identivyr.access.postgresql.PostgresqlReach.Everywhere;
import io.identivyr.access.postgresql.PostgresqlReach.Held;
import io.identivyr.access.postgresql.PostgresqlReach.Other;
import io.identivyr.access.postgresql.PostgresqlReach.Owner;
import io.identivyr.access.postgresql.PostgresqlReach.Rest;
import io.identivyr.access.postgresql.PostgresqlStepChains;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Every value of the lists of a role and of a principal and of the chains, in its place in the document. The answers are written by hand so that no two
 * values are alike: they need not be ones that an evaluator gives. In what is expected, {@code "@type:id"} is an entity and {@code "!code|detail"} a reason.
 */
class ListAnswerDocumentsTest {

    private static final EvaluationProvenance PROVENANCE = new EvaluationProvenance(Instant.parse("2026-12-26T10:00:00Z"), "cfg", Map.of("s", "e1"), "evaluator", "7",
            Map.of("d", "x"), Map.of("a", "y"));
    private static final ReachQuestion ROLE = TestQuestions.readReach("""
            {"format":"access-reach-question/1","domain":"postgresql-privileges","source":"s","subject":{"kind":"role","nativeId":"1"}}""");
    private static final ReachQuestion PRINCIPAL = TestQuestions.readReach("""
            {"format":"access-reach-question/1","domain":"active-directory-membership","source":"s",
             "subject":{"kind":"account","type":"ad.user","nativeId":"00000000-0000-0000-0000-000000000001"}}""");
    private static final StepsQuestion STEPS = TestQuestions.readSteps("""
            {"format":"access-steps-question/1","domain":"postgresql-privileges","source":"s","subject":{"kind":"role","nativeId":"1"}}""");

    @Test
    @DisplayName("What a role has")
    void role() {
        var known = new PostgresqlReach.Answer(ref("pg.role", "1"), true, false, null, true, Set.of(), List.of(
                new Everywhere("read-all", "SELECT", "pg.relation", null, List.of(ref("pg.role", "2")), Map.of("schema:a", new Count(9, 5, 3, 2)))),
                List.of(new PostgresqlReach.Line(ref("pg.relation", "5"), 4, "schema:a", "view", new Owner(ref("pg.role", "3"), null), List.of(
                        new Held("INSERT", true, Currency.CONTEMPORARY, Set.of(new Reason("r1", "x")), "granted", List.of(ref("pg.role", "4")), ref("pg.acl-entry", "6"))))),
                List.of(new Rest("schema:a", "pg.relation", 11, 7, 6, 8, List.of(new PostgresqlReach.Doubt(new Reason("r2", "y"), Set.of("DELETE"))))),
                List.of(new Other(ref("pg.role", "8"), true, null)));
        assertDocument(new RoleReachAnswer(known, PROVENANCE), ROLE, "role-reach-evaluation/1", PostgresqlDomain.REACH_LIMITS, """
                {"layer": "L1", "subjectObserved": true, "superuser": false, "complete": true, "why": [],
                 "everywhere": [{"rule": "read-all", "outcome": "CONFIRMED", "privilege": "SELECT", "type": "pg.relation", "doubt": null, "through": ["@pg.role:2"],
                   "objects": [{"partition": "schema:a", "objects": 9, "contemporary": 5, "uncertain": 3, "otherwise": 2}]}],
                 "partitions": [{"partition": "schema:a", "type": "pg.relation", "objects": 11, "listed": 7, "unreadable": 6, "notEvaluated": 8,
                   "why": [{"reason": "!r2|y", "privileges": ["DELETE"]}]}],
                 "lines": [{"object": "@pg.relation:5", "column": 4, "partition": "schema:a", "kind": "view", "ownedAs": {"role": "@pg.role:3", "doubt": null},
                   "privileges": [{"privilege": "INSERT", "outcome": "CONFIRMED", "currency": "CONTEMPORARY", "reasons": ["!r1|x"], "by": "granted",
                     "through": ["@pg.role:4"], "grant": "@pg.acl-entry:6"}]}],
                 "otherRoles": [{"role": "@pg.role:8", "superuser": true, "doubt": null}]}""");
        var doubtful = new PostgresqlReach.Answer(ref("pg.role", "1"), false, null, null, false, Set.of(Reason.of("work-limit-reached")), List.of(
                new Everywhere("superuser", null, "pg.schema", new Reason("r3", "z"), List.of(), Map.of())),
                List.of(new PostgresqlReach.Line(ref("pg.schema", "5"), 0, "database:d", null, new Owner(ref("pg.role", "3"), new Reason("r4", "o")), List.of(
                        new Held("USAGE", false, null, Set.of(), "owner", List.of(), null))),
                        new PostgresqlReach.Line(ref("pg.schema", "6"), 0, "database:d", null, null, List.of())),
                List.of(), List.of(new Other(null, null, new Reason("r5", "p"))));
        assertDocument(new RoleReachAnswer(doubtful, PROVENANCE), ROLE, "role-reach-evaluation/1", PostgresqlDomain.REACH_LIMITS, """
                {"layer": "L1", "subjectObserved": false, "superuser": null, "complete": false, "why": ["!work-limit-reached|"],
                 "everywhere": [{"rule": "superuser", "outcome": "UNKNOWN", "privilege": null, "type": "pg.schema", "doubt": "!r3|z", "through": [], "objects": []}],
                 "partitions": [],
                 "lines": [{"object": "@pg.schema:5", "column": null, "partition": "database:d", "kind": null, "ownedAs": {"role": "@pg.role:3", "doubt": "!r4|o"},
                   "privileges": [{"privilege": "USAGE", "outcome": "UNKNOWN", "currency": null, "reasons": [], "by": "owner", "through": [], "grant": null}]},
                  {"object": "@pg.schema:6", "column": null, "partition": "database:d", "kind": null, "ownedAs": null, "privileges": []}],
                 "otherRoles": [{"role": null, "superuser": null, "doubt": "!r5|p"}]}""");
        assertThat(PostgresqlDomain.REACH_LIMITS).as("a list that is complete does not have what is granted on the columns of a sequence")
                .anyMatch(l -> l.startsWith("the columns of a sequence are not observed"));
        assertThat(new RoleReachAnswer(known, PROVENANCE).workLimit()).isFalse();
        assertThat(new RoleReachAnswer(doubtful, PROVENANCE).workLimit()).isTrue();
    }

    @Test
    @DisplayName("The groups of a principal")
    void membership() {
        List<DirectoryReach.Line> lines = List.of(
                new DirectoryReach.Line(ref("ad.group", "2"), How.PRIMARY_GROUP, true, Currency.UNCERTAIN, Set.of(new Reason("r1", "x")), List.of()),
                new DirectoryReach.Line(ref("ad.group", "3"), How.NESTED, false, null, Set.of(new Reason("r2", "y")), List.of(ref("ad.group", "4"))));
        List<DirectoryReach.Cause> causes = List.of(new DirectoryReach.Cause(new Reason("r3", "z"), 3));
        String expected = """
                {"elsewhere": "not-observed", "layer": "L1", "subjectObserved": %s, "complete": false, "why": ["!only-configured-subtrees|"],
                 "groups": {"known": 9, "undecided": %d, "onlyCounted": %s, "undecidedGroups": ["@ad.group:3"], "causes": [{"reason": "!r3|z", "groups": 3}]},
                 "lines": [{"group": "@ad.group:2", "how": "primary-group", "outcome": "CONFIRMED", "currency": "UNCERTAIN", "reasons": ["!r1|x"], "through": []},
                  {"group": "@ad.group:3", "how": "nested", "outcome": "UNKNOWN", "currency": null, "reasons": ["!r2|y"], "through": ["@ad.group:4"]}]}""";
        for (boolean all : List.of(true, false)) {
            var answer = new MembershipReachAnswer(new DirectoryReach.Answer(ref("ad.user", "1"), all, lines, 9, all ? 1 : 5, List.of(ref("ad.group", "3")), causes), PROVENANCE);
            assertDocument(answer, PRINCIPAL, "membership-reach-evaluation/1", DirectoryDomain.REACH_LIMITS, expected.formatted(all, all ? 1 : 5, !all));
            assertThat(answer.complete()).isFalse();
        }
    }

    @Test
    @DisplayName("Chains of a Kubernetes account")
    void accounts() {
        Set<Condition> open = Set.of(Condition.of("c1", "x"));
        List<Step> path = List.of(Step.rule("rule-1", ref("t", "1"), ref("t", "2")));
        var chains = new KubernetesStepChains.Answer(ref("k8s.user", "u"), false, false, Set.of(Reason.of("work-limit-reached")), List.of(
                new KubernetesStepChains.Line(-1, "by1", "step1", KubernetesStepChains.As.IMPERSONATION, 1, "ns1", "a1", 1, 0, Set.of(), path, open),
                new KubernetesStepChains.Line(0, "by2", "step2", KubernetesStepChains.As.TOKEN, 2, "ns2", null, 7, 5, Set.of(new Reason("r1", "y")), path, open)),
                List.of(new KubernetesStepChains.Doubt("step3", "ns3", "a3", 4, Set.of(new Reason("r2", "z")))));
        String basis = """
                "path": [{"kind": "RULE", "name": "rule-1", "from": "@t:1", "to": "@t:2", "applicability": null, "findings": [], "run": null, "observation": null}],
                "residualConditions": ["!c1|x"]""";
        var answer = new StepChainsAnswer.Kubernetes(chains, PROVENANCE);
        assertDocument(answer, STEPS, "access-steps-evaluation/1", KubernetesDomain.STEPS_LIMITS, """
                {"layer": "L1", "subjectObserved": false, "complete": false, "why": ["!work-limit-reached|"], "maxLength": 6, "notSought": %s,
                 "lines": [{"outcome": "POTENTIAL", "before": null, "length": 1, "step": "step1", "by": "by1", "as": "IMPERSONATION", "namespace": "ns1", "account": "a1",
                   "observed": 1, "onlyNamed": 0, "gaps": [], %s},
                  {"outcome": "POTENTIAL", "before": 0, "length": 2, "step": "step2", "by": "by2", "as": "TOKEN", "namespace": "ns2", "account": null,
                   "observed": 7, "onlyNamed": 5, "gaps": ["!r1|y"], %s}],
                 "undecided": [{"step": "step3", "namespace": "ns3", "account": "a3", "by": 4, "reasons": ["!r2|z"]}]}"""
                .formatted(JsonMapper.shared().writeValueAsString(KubernetesStepChains.NOT_SOUGHT), basis, basis));
        assertThat(KubernetesStepChains.NOT_SOUGHT).isNotEmpty();
        assertThat(answer.workLimit()).isTrue();
        assertThat(answer.complete()).isFalse();
    }

    @Test
    @DisplayName("Chains of a PostgreSQL role")
    void roles() {
        Set<Condition> open = Set.of(Condition.of("c1", "x"));
        List<Step> path = List.of(Step.rule("rule-1", ref("t", "1"), ref("t", "2")));
        String expected = """
                {"layer": "L1", "subjectObserved": %1$s, "superuser": %2$s, "canLogin": %3$s, "reachesSuperuser": %1$s, "complete": %1$s, "why": %4$s, "maxLength": 6,
                 "notSought": %5$s, "ofTheSession": %6$s,
                 "lines": [{"outcome": "POTENTIAL", "before": 3, "length": 2, "step": "step1", "by": "@pg.role:4", "role": "@pg.role:5", "superuser": %2$s,
                   "path": [{"kind": "RULE", "name": "rule-1", "from": "@t:1", "to": "@t:2", "applicability": null, "findings": [], "run": null, "observation": null}],
                   "residualConditions": ["!c1|x"]}],
                 "undecided": [{"step": "step2", "role": "@pg.role:6", "by": 7, "reasons": ["!r2|z"]}, {"step": "step3", "role": null, "by": 8, "reasons": []}]}""";
        for (boolean all : List.of(true, false)) {
            Boolean superuser = all ? true : null;
            var chains = new PostgresqlStepChains.Answer(ref("pg.role", "1"), all, superuser, all ? false : null, all, all, all ? Set.of() : Set.of(new Reason("r1", "y")),
                    List.of(new PostgresqlStepChains.Line(3, "4", "step1", 2, "5", superuser, path, open)), Arrays.asList(
                            new PostgresqlStepChains.Doubt("step2", "6", 7, Set.of(new Reason("r2", "z"))), new PostgresqlStepChains.Doubt("step3", null, 8, Set.of())));
            assertDocument(new StepChainsAnswer.Postgresql(chains, PROVENANCE), STEPS, "access-steps-evaluation/1", PostgresqlDomain.STEPS_LIMITS,
                    expected.formatted(all, superuser, all ? false : null, all ? "[]" : "[\"!r1|y\"]", JsonMapper.shared().writeValueAsString(PostgresqlStepChains.NOT_SOUGHT),
                            JsonMapper.shared().writeValueAsString(PostgresqlStepChains.OF_THE_SESSION)));
        }
        assertThat(PostgresqlStepChains.NOT_SOUGHT).isNotEmpty();
        assertThat(PostgresqlStepChains.OF_THE_SESSION).isNotEmpty();
    }

    private static EntityRef ref(String type, String id) {
        return new EntityRef("s", type, id);
    }

    private static void assertDocument(ListAnswer answer, AskedQuestion question, String format, List<String> limits, String expected) {
        JsonMapper json = JsonMapper.shared();
        ObjectNode d = (ObjectNode) json.readTree(expected
                .replaceAll("\"@([^:\"]+):([^\"]*)\"", "{\"source\": \"s\", \"type\": \"$1\", \"nativeId\": \"$2\"}")
                .replaceAll("\"!([^|\"]+)\\|([^\"]*)\"", "{\"code\": \"$1\", \"detail\": \"$2\"}"));
        d.put("format", format);
        d.set("question", json.valueToTree(question.normalised()));
        d.set("provenance", json.readTree("""
                {"evaluatedAt": "2026-12-26T10:00:00Z", "configurationDigest": "cfg", "epochs": {"s": "e1"}, "evaluator": "evaluator", "evaluatorVersion": "7",
                 "domain": {"d": "x"}, "assumptions": {"a": "y"}}"""));
        d.set("digests", json.createObjectNode().put("question", question.digest()));
        d.set("limits", json.valueToTree(limits));
        JsonNode written = json.readTree(json.writeValueAsString(answer.document(question)));
        assertThat(written).isEqualTo(d);
    }
}
