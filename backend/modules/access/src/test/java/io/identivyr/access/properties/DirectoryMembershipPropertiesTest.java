package io.identivyr.access.properties;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.access.directory.DirectoryWorld;
import io.identivyr.access.properties.Graphs.Observation;
import io.identivyr.access.properties.Graphs.StepBudgetExceeded;
import io.identivyr.access.properties.Properties.Property;
import io.identivyr.access.properties.Properties.Run;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * P1 to P9 of the generic kit (M2-3) for the evaluator of M2-8. The kit's model fits a directory: a subject is a user,
 * a group a group, and a permission a group whose members are its holders, in a subtree of its own.
 *
 * <p>Memberships that nobody observed ("parents not observed") have no exact counterpart, because a directory says who is
 * in a group and not in which groups somebody is. For a user it is the primary group that was not read. For a group it
 * can only mean that some member list was not read whole, and nobody knows which: then all of them are PARTIAL.
 */
class DirectoryMembershipPropertiesTest {

    private static final Map<Property, String> REPORT = new TreeMap<>();
    private static final String BASE = "the primary group of everybody";
    /** One observation is asked about many times. */
    private Observation last;
    private long budget;
    private DirectoryWorld world;
    private io.identivyr.access.directory.DirectoryFacts facts;
    private final Map<String, String> names = new HashMap<>();

    private AccessResult evaluate(Observation o, String subject, String permission) {
        if (o != last || o.budget != budget) {
            last = o;
            budget = o.budget;
            world = world(o);
            facts = world.facts();
        }
        try {
            return named(DirectoryWorld.ask(facts, new DirectoryMembershipEvaluator(List.of("ou=any"), (int) Math.min(o.budget, 1_000_000)),
                    "ad.user", subject, permission));
        } catch (EvaluationRefusedException e) {
            throw new StepBudgetExceeded();
        }
    }

    private DirectoryWorld world(Observation o) {
        DirectoryWorld w = new DirectoryWorld().cover("ou=base", EntryResult.COMPLETE_ELIGIBLE).group(BASE, "ou=base", "global", true);
        boolean listsKnown = o.parentsNotObserved.stream().noneMatch(n -> n.startsWith("g"));
        o.entryComplete.forEach((e, ok) -> w.cover("ou=" + e, ok && listsKnown ? EntryResult.COMPLETE_ELIGIBLE : EntryResult.PARTIAL));
        o.aclComplete.forEach((p, ok) -> w.cover("ou=" + p, ok && listsKnown ? EntryResult.COMPLETE_ELIGIBLE : EntryResult.PARTIAL)
                .group(p, "ou=" + p, "universal", true));
        o.entryOf.forEach((g, e) -> w.group(g, "ou=" + e, "universal", true));
        names.clear();
        o.nodes.forEach(n -> names.put(DirectoryWorld.guid(n), n));
        o.aclComplete.keySet().forEach(p -> names.put(DirectoryWorld.guid(p), p));
        o.subjects().forEach(s -> {
            w.account("ad.user", s, "ou=base");
            if (!o.parentsNotObserved.contains(s)) {
                w.primary("ad.user", s, BASE, "ou=base", Applicability.CONTEMPORARY);
            }
        });
        o.memberFacts.forEach(f -> w.member(type(f.edge().from()), f.edge().from(), f.edge().to(), "ou=" + o.entryOf.get(f.edge().to()), f.state()));
        o.grantFacts.forEach(f -> w.member(type(f.edge().from()), f.edge().from(), f.edge().to(), "ou=" + f.edge().to(), f.state()));
        return w;
    }

    private static String type(String node) {
        return node.startsWith("s") ? "ad.user" : "ad.group";
    }

    /** The kit looks the steps of a derivation up by the names of its own model. */
    private AccessResult named(AccessResult r) {
        if (!(r instanceof Confirmed c)) {
            return r;
        }
        List<Step> steps = c.witness().steps().stream().map(s -> ReferenceEvaluator.step(s.kind(), name(s.from().nativeId()), name(s.to().nativeId()),
                s.applicability())).toList();
        return ReferenceEvaluator.confirmed(steps.getFirst().from().nativeId(), steps.getLast().to().nativeId(), steps);
    }

    private String name(String guid) {
        return names.get(guid);
    }

    @ParameterizedTest
    @EnumSource(Property.class)
    @DisplayName("The evaluator holds the property, and the kit's negative control does not")
    void property(Property p) {
        Run good = PropertyKitTest.verify(p, this::evaluate, p.control(), PropertyKitTest.SEED);
        REPORT.put(p, "| %s | %s | %d | 0 | %d | %s |%n".formatted(p, p.title, p.cases, p.run(p.control(), PropertyKitTest.SEED).violations(), good.seen()));
    }

    /** The adapter must not hide a fault of what is behind it: the same evaluator, told that what is missing is absent. */
    @ParameterizedTest
    @EnumSource(value = Property.class, names = {"P3", "P4"})
    @DisplayName("Behind the same adapter, an observation that is taken as whole is rejected")
    void adapterHidesNothing(Property p) {
        assertThatThrownBy(() -> PropertyKitTest.verify(p, (o, s, x) -> {
            Map<String, Boolean> all = new TreeMap<>(o.entryComplete);
            all.replaceAll((k, v) -> true);
            Map<String, Boolean> acl = new TreeMap<>(o.aclComplete);
            acl.replaceAll((k, v) -> true);
            return evaluate(new Observation(o.nodes, o.memberFacts.stream().filter(f -> f.state() != Applicability.UNKNOWN).toList(),
                    o.grantFacts.stream().filter(f -> f.state() != Applicability.UNKNOWN).toList(), o.entryOf, all, List.of(), acl), s, x);
        }, p.control(), PropertyKitTest.SEED)).isInstanceOf(AssertionError.class).hasMessageContaining(p.title);
    }

    @AfterAll
    static void report() throws IOException {
        Files.writeString(Path.of("target", "directory-properties.md"), "# P1 to P9 for the Active Directory membership evaluator (M2-8)\n\nSeed: "
                + PropertyKitTest.SEED + "\n\n| Property | What it says | Generated cases | Violations | Violations of the negative control | Questions |\n"
                + "| --- | --- | --- | --- | --- | --- |\n" + String.join("", REPORT.values()));
    }
}
