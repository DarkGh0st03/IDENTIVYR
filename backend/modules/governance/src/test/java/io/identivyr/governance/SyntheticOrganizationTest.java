package io.identivyr.governance;

import static io.identivyr.governance.World.current;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Association;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.observation.projection.Projection.Applicability;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * Precision and recall on the synthetic organization. The scenario is written by {@code tools/synthetic-org}
 * ({@code export-governance}); its evaluation manifest is read only to compare. What no observation can settle is
 * counted apart and never as a success. The path from the real projection and correlation is checked by M3-B.
 *
 * <p>Another exported scenario is used with {@code -Dgovernance.scenario=DIR} (DIR holds input/ and evaluation/).
 */
class SyntheticOrganizationTest {

    private static final Path SCENARIO = Path.of(System.getProperty("governance.scenario", "src/test/resources/scenario"));

    private record Score(int found, int falsePositives, int missed, int notEvaluable, int violationsNotEvaluable) {
    }

    @Test
    void everyEvaluableViolationIsFoundAndNothingElse() throws IOException {
        Evaluation e = world().evaluate();
        JsonNode truth = read("evaluation/evaluation.json");
        Set<String> violations = keys(truth.get("violations"));
        Set<String> undecidable = keys(truth.get("not_evaluable"));
        Map<Rule, Score> scores = new TreeMap<>();
        for (Rule rule : List.of(Rule.G01, Rule.G02, Rule.G03, Rule.G04)) {
            Set<String> real = of(rule, violations);
            Set<String> hidden = of(rule, undecidable);
            Set<String> found = having(e, rule, Outcome.VIOLATION);
            Set<String> evaluable = minus(real, hidden);
            scores.put(rule, new Score(found.size(), minus(found, real).size(), minus(evaluable, found).size(),
                    having(e, rule, Outcome.NOT_EVALUABLE).size(), minus(real, evaluable).size()));
            assertThat(found).as(rule + " findings").isEqualTo(evaluable);
            assertThat(found).as(rule + " is tried").isNotEmpty();
            assertThat(having(e, rule, Outcome.NOT_EVALUABLE)).as(rule + " not evaluable").isEqualTo(hidden);
        }
        System.out.println("governance scenario " + SCENARIO.getFileName() + ": " + e.assessments().size() + " assessments, " + scores);
        assertThat(World.findings(e, Rule.G05)).as("only the accounts without a settled person are blind spots")
                .extracting(Finding::object).containsExactly(GovernanceRules.control(Rule.G01, "ad"));
    }

    @Test
    void theExampleDeclarationsAreValid() throws IOException {
        Declarations d = Declarations.decode(tree("input/declarations.json"));
        assertThat(d.id()).isEqualTo("idv-sample-bank");
        assertThat(d.privilegedGroups()).hasSize(2);
    }

    @Test
    void noProductionSourceNamesTheGroundTruth() throws IOException {
        Pattern names = Pattern.compile("ground.?truth|account_owners|identity_cases|evaluation\\.json|synthetic-org", Pattern.CASE_INSENSITIVE);
        try (Stream<Path> files = Files.walk(Path.of("src", "main"))) {
            List<Path> sources = files.filter(Files::isRegularFile).toList();
            assertThat(sources).hasSizeGreaterThan(10);
            for (Path f : sources) {
                assertThat(Files.readString(f)).as(f.toString()).doesNotContainPattern(names);
            }
        }
    }

    /** The observations as facts, all current. The correlation is a stand-in: one number, in HR, claimed by one account. */
    private static World world() throws IOException {
        JsonNode o = read("input/observations.json");
        World w = new World();
        w.people.clear();
        w.declarations.clear();
        w.declarations.putAll(tree("input/declarations.json"));
        Set<String> people = new TreeSet<>();
        for (JsonNode p : o.get("people")) {
            people.add(text(p, "id"));
            w.people.add(new Person(World.employee(text(p, "id")), Employment.valueOf(text(p, "status").toUpperCase(java.util.Locale.ROOT)), current("source")));
        }
        Map<String, Integer> claims = new HashMap<>();
        o.get("accounts").forEach(a -> a.get("employee_numbers").forEach(n -> claims.merge(n.asString(), 1, Integer::sum)));
        for (JsonNode a : o.get("accounts")) {
            JsonNode numbers = a.get("employee_numbers");
            Association link = numbers.isEmpty() ? World.without(Link.NO_IDENTIFIER)
                    : numbers.size() == 1 && people.contains(numbers.get(0).asString()) && claims.get(numbers.get(0).asString()) == 1
                    ? World.definitive(World.employee(numbers.get(0).asString())) : World.without(Link.UNSETTLED, "not-the-only-claimant");
            w.accounts.add(new Account(World.user(text(a, "id")), text(a, "name"), java.util.Optional.of(a.get("enabled").asBoolean()), link,
                    current("subtree:ou=x")));
        }
        for (JsonNode n : o.get("non_humans")) {
            w.nonHumans.add(new NonHuman(new EntityRef(text(n, "source"), text(n, "type"), text(n, "id")), text(n, "namespace"), text(n, "name"),
                    n.get("needs_owner").asBoolean(), current(text(n, "source").equals("ad") ? "subtree:ou=x" : "namespace:a")));
        }
        for (JsonNode b : o.get("role_bindings")) {
            List<SubjectLink> subjects = new ArrayList<>();
            b.get("subjects").forEach(s -> subjects.add(World.link(new Subject(text(s, "kind"), text(s, "namespace"), text(s, "name")))));
            w.bindings.add(new Binding(World.binding(text(b, "id")), text(b, "namespace"), text(b, "name"),
                    new RoleRef(text(b.get("role_ref"), "kind"), text(b.get("role_ref"), "name")), subjects.size(), subjects, current("namespace:a")));
        }
        Set<List<String>> members = new java.util.HashSet<>();
        for (JsonNode g : o.get("groups")) {
            w.groups.add(new Group(World.group(text(g, "id")), text(g, "name"), current("subtree:ou=x")));
            g.get("members").forEach(m -> members.add(List.of(m.asString(), text(g, "id"))));
        }
        Map<String, EntityRef> refs = new HashMap<>();
        w.accounts.forEach(a -> refs.put(a.ref().nativeId(), a.ref()));
        w.nonHumans.forEach(n -> refs.put(n.ref().nativeId(), n.ref()));
        w.groups.forEach(g -> refs.put(g.ref().nativeId(), g.ref()));
        w.memberships = World.answering(
                (p, g) -> World.membership(p, g, members.contains(List.of(p.nativeId(), g.nativeId())) ? Applicability.CONTEMPORARY : null),
                // A member that is not among the observations keeps its identifier: it would show as not observed.
                g -> members.stream().filter(m -> m.get(1).equals(g.nativeId()))
                        .map(m -> refs.getOrDefault(m.getFirst(), World.user(m.getFirst()))).toList());
        return w;
    }

    private static Set<String> having(Evaluation e, Rule rule, Outcome outcome) {
        Set<String> out = new TreeSet<>();
        e.assessments().stream().filter(a -> a.rule() == rule && a.outcome() == outcome).forEach(a -> out.add(
                rule + "/" + a.object().nativeId() + "/" + a.related().map(EntityRef::nativeId).orElse("")));
        return out;
    }

    private static Set<String> keys(JsonNode entries) {
        Set<String> out = new TreeSet<>();
        entries.forEach(v -> out.add(text(v, "rule") + "/" + text(v, "object") + "/" + (v.get("group").isNull() ? "" : text(v, "group"))));
        return out;
    }

    private static Set<String> of(Rule rule, Set<String> keys) {
        return new TreeSet<>(keys.stream().filter(k -> k.startsWith(rule + "/")).toList());
    }

    private static Set<String> minus(Set<String> a, Set<String> b) {
        Set<String> out = new TreeSet<>(a);
        out.removeAll(b);
        return out;
    }

    private static String text(JsonNode n, String key) {
        return n.get(key).asString();
    }

    private static JsonNode read(String file) throws IOException {
        return DeclarationsTest.JSON.readTree(Files.readString(SCENARIO.resolve(file), StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> tree(String file) throws IOException {
        return DeclarationsTest.JSON.readValue(Files.readString(SCENARIO.resolve(file), StandardCharsets.UTF_8), Map.class);
    }
}
