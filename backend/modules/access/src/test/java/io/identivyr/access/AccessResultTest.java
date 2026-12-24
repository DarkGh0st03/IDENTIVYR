package io.identivyr.access;

import static io.identivyr.access.Fixtures.CONTEXT;
import static io.identivyr.access.Fixtures.OTHER_RUN;
import static io.identivyr.access.Fixtures.RUN;
import static io.identivyr.access.Fixtures.SOURCE;
import static io.identivyr.access.Fixtures.SUPPOSED;
import static io.identivyr.access.Fixtures.context;
import static io.identivyr.access.Fixtures.entry;
import static io.identivyr.access.Fixtures.node;
import static io.identivyr.access.Fixtures.query;
import static io.identivyr.access.Fixtures.step;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.DependencySet.Missing;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.observation.projection.Projection;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** M2-2: what the model lets anybody say, over every combination of its dimensions. */
class AccessResultTest {

    static final AccessQuery Q = query("s", "p");

    private static void refused(String what, ThrowingCallable action) {
        assertThatExceptionOfType(InvalidAccessResultException.class).as(what).isThrownBy(action);
    }

    private static Witness witness(boolean uncertain) {
        return new Witness(Q, List.of(step(StepKind.MEMBERSHIP, "s", "g", Applicability.CONTEMPORARY),
                step(StepKind.DECLARATION, "g", "p", uncertain ? Applicability.UNCERTAIN : Applicability.CONTEMPORARY)));
    }

    private static DependencySet coverage(boolean uncertain) {
        return DependencySet.of(List.of(entry("a", true), entry("b", EntryResult.COMPLETE_ELIGIBLE, true, true,
                uncertain ? FreshnessState.STALE : FreshnessState.FRESH, IdentityConfidence.CONFIRMED, false, RUN, "run")));
    }

    private static AccessResult sample(Outcome o, Layer l, boolean uncertain, EvaluationProvenance context) {
        return switch (o) {
            case CONFIRMED -> new Confirmed(Q, l, witness(uncertain), context);
            case POTENTIAL -> new Potential(Q, l, witness(uncertain), Set.of(Condition.of("open", "x")), context);
            case DENIED -> new Denied(Q, l, coverage(uncertain), context);
            case UNKNOWN -> new Unknown(Q, l, Set.of(Reason.of("premise-unknown")), Set.of(), context);
        };
    }

    private static AccessResult sample(Outcome o, Layer l, boolean uncertain) {
        return sample(o, l, uncertain, CONTEXT);
    }

    // --- Outcome, currency, layer ---------------------------------------------------------------------

    @Test
    @DisplayName("Outcome by currency by layer: 28 of 48 cells can be built, 8 are definitive, UNKNOWN has no currency")
    void everyCell() {
        int definitive = 0;
        Set<String> built = new HashSet<>();
        for (Layer l : Layer.values()) {
            for (Outcome o : Outcome.values()) {
                for (boolean uncertain : new boolean[] {false, true}) {
                    AccessResult r = sample(o, l, uncertain);
                    Optional<Currency> expected = o == Outcome.UNKNOWN ? Optional.empty()
                            : Optional.of(uncertain ? Currency.UNCERTAIN : Currency.CONTEMPORARY);
                    assertThat(r.outcome()).isEqualTo(o);
                    assertThat(r.layer()).isEqualTo(l);
                    assertThat(r.currency()).as("%s %s", o, uncertain).isEqualTo(expected);
                    boolean fact = !uncertain && (o == Outcome.CONFIRMED || o == Outcome.DENIED);
                    assertThat(r.definitive()).as("%s %s", o, uncertain).isEqualTo(fact);
                    if (uncertain && o != Outcome.UNKNOWN) {
                        assertThat(r.reasons()).as("an uncertain %s says why", o).isNotEmpty();
                    }
                    if (built.add(l + "|" + o + "|" + expected)) {
                        definitive += r.definitive() ? 1 : 0;
                    }
                }
            }
        }
        assertThat(built).hasSize(28);
        assertThat(definitive).isEqualTo(8);
    }

    // --- Negative answers -----------------------------------------------------------------------------

    @Test
    @DisplayName("Absence, 6,048 states of an entry: 32 allow a DENIED, 2 a contemporary one, every other gives UNKNOWN")
    void everyEntryState() {
        int n = 0;
        Map<Outcome, Integer> outcomes = new EnumMap<>(Outcome.class);
        int definitive = 0;
        DependencySet.Entry other = entry("b", true);
        for (EntryResult result : EntryResult.values()) {
            for (FreshnessState age : FreshnessState.values()) {
                for (IdentityConfidence identity : IdentityConfidence.values()) {
                    for (Boolean requested : new Boolean[] {true, false, null}) {
                        for (int bits = 0; bits < 8; bits++) {
                            boolean inScope = (bits & 1) == 0;
                            boolean tie = (bits & 2) != 0;
                            boolean otherScope = (bits & 4) != 0;
                            DependencySet set = DependencySet.of(List.of(other, entry("a", result, inScope, requested, age,
                                    identity, tie, RUN, otherScope ? "scope-2" : "run")));
                            // The expected answer, written out from ADR-044 §2.1 and not from the code.
                            boolean supported = result == EntryResult.COMPLETE_ELIGIBLE && inScope
                                    && requested != null && requested
                                    && (age == FreshnessState.FRESH || age == FreshnessState.STALE)
                                    && !identity.name().contains("CONFLICT");
                            boolean current = supported && age == FreshnessState.FRESH && !tie && !otherScope
                                    && identity != IdentityConfidence.NOT_RECENTLY_CONFIRMED
                                    && identity != IdentityConfidence.UNIDENTIFIED;
                            AccessResult r = AccessResult.noPath(Q, Layer.L1, set, CONTEXT);
                            String at = result + " " + age + " " + identity + " " + requested + " " + bits;
                            assertThat(r.outcome()).as(at).isEqualTo(supported ? Outcome.DENIED : Outcome.UNKNOWN);
                            assertThat(r.definitive()).as(at).isEqualTo(current);
                            if (!supported) {
                                assertThat(r.currency()).as(at).isEmpty();
                                refused(at, () -> new Denied(Q, Layer.L1, set, CONTEXT));
                            }
                            n++;
                            outcomes.merge(r.outcome(), 1, Integer::sum);
                            definitive += r.definitive() ? 1 : 0;
                        }
                    }
                }
            }
        }
        assertThat(n).isEqualTo(6048);
        assertThat(outcomes).containsEntry(Outcome.DENIED, 32).containsEntry(Outcome.UNKNOWN, 6016);
        assertThat(definitive).isEqualTo(2);
    }

    @Test
    @DisplayName("Absence: no entry, an entry that was not reported and an unrecorded scope prove nothing")
    void missingEvidence() {
        assertThat(codes(AccessResult.noPath(Q, Layer.L1, DependencySet.of(List.of()), CONTEXT)))
                .containsExactly("no-dependency-entry");
        EntryKey a = new EntryKey("a", Kind.OBJECT, "t");
        EntryKey z = new EntryKey("z", Kind.OBJECT, "t");
        DependencySet set = DependencySet.resolve(new DependencyRequest(Map.of(SOURCE, Set.of(a, z))),
                List.of(entry("a", true), entry("b", false)));
        assertThat(set.entries()).hasSize(1);
        assertThat(set.missing()).containsExactly(new Missing(SOURCE, z));
        AccessResult r = AccessResult.noPath(Q, Layer.L1, set, CONTEXT);
        assertThat(r.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(r.reasons()).containsExactly(new Reason("coverage-not-reported", "src/z/t"));
        DependencySet noScope = DependencySet.of(List.of(entry("a", EntryResult.COMPLETE_ELIGIBLE, true, true,
                FreshnessState.FRESH, IdentityConfidence.CONFIRMED, false, RUN, null)));
        assertThat(codes(AccessResult.noPath(Q, Layer.L1, noScope, CONTEXT))).containsExactly("consistency-scope-not-recorded");
    }

    private static List<String> codes(AccessResult r) {
        return r.reasons().stream().map(Reason::code).toList();
    }

    @Test
    @DisplayName("Absence: the same scope name in two runs, or in two sources, is not one scope")
    void scopesAcrossRunsAndSources() {
        DependencySet twoRuns = DependencySet.of(List.of(entry("a", true), entry("b", EntryResult.COMPLETE_ELIGIBLE, true, true,
                FreshnessState.FRESH, IdentityConfidence.CONFIRMED, false, OTHER_RUN, "run")));
        assertThat(new Denied(Q, Layer.L1, twoRuns, CONTEXT).currency()).contains(Currency.UNCERTAIN);
        DependencySet.Entry first = entry("a", true);
        DependencySet twoSources = DependencySet.of(List.of(first, new DependencySet.Entry("other", first.state(), first.identity())));
        assertThat(twoSources.qualifying()).containsExactly(Reason.of("cross-consistency-scope"));
        refused("a source without an epoch", () -> new Denied(Q, Layer.L1, twoSources, CONTEXT));
    }

    // --- Forbidden values -----------------------------------------------------------------------------

    @Test
    @DisplayName("Premises: only CONTEMPORARY and UNCERTAIN facts, whatever states the projection has")
    void premises() {
        for (Applicability a : Applicability.values()) {
            for (StepKind k : List.of(StepKind.DECLARATION, StepKind.MEMBERSHIP, StepKind.IDENTITY_SWITCH)) {
                if (a == Applicability.CONTEMPORARY || a == Applicability.UNCERTAIN) {
                    assertThat(step(k, "s", "g", a).applicability()).isEqualTo(a);
                } else {
                    refused(a.name(), () -> step(k, "s", "g", a));
                }
            }
        }
    }

    @Test
    @DisplayName("Conclusions without their evidence are refused, not corrected")
    void forbidden() {
        Step fact = step(StepKind.DECLARATION, "s", "p", Applicability.CONTEMPORARY);
        refused("no step", () -> new Witness(Q, List.of()));
        refused("a rule alone", () -> new Witness(Q, List.of(Step.rule("superuser", node("s"), node("p")))));
        refused("a gap in the derivation", () -> new Witness(Q, List.of(step(StepKind.MEMBERSHIP, "s", "g",
                Applicability.CONTEMPORARY), step(StepKind.DECLARATION, "h", "p", Applicability.CONTEMPORARY))));
        refused("another subject", () -> new Witness(query("x", "p"), List.of(fact)));
        refused("another resource", () -> new Witness(query("s", "q"), List.of(fact)));
        for (AccessQuery other : List.of(query("x", "p"), query("s", "q"), new AccessQuery(Q.subject(),
                new AccessQuery.Action("delete"), Q.resource()))) {
            refused("a derivation reused for " + other, () -> new Confirmed(other, Layer.L1, witness(false), CONTEXT));
            refused("enabling steps reused for " + other, () -> new Potential(other, Layer.L1, witness(false),
                    Set.of(Condition.of("open", "x")), CONTEXT));
        }
        EvaluationProvenance elsewhere = context("cfg", Map.of("other", "e1"));
        refused("a derivation from a source without an epoch", () -> new Confirmed(Q, Layer.L1, witness(false), elsewhere));
        refused("enabling steps from a source without an epoch", () -> new Potential(Q, Layer.L1, witness(false),
                Set.of(Condition.of("open", "x")), elsewhere));
        EntityRef foreign = new EntityRef("other", "group", "g");
        refused("one step through a source without an epoch", () -> new Confirmed(Q, Layer.L1, new Witness(Q, List.of(
                Step.rule("same-person", node("s"), foreign), Step.observed(StepKind.DECLARATION, "edge", foreign, node("p"),
                        Applicability.CONTEMPORARY, Set.of(), RUN, RUN))), CONTEXT));
        EntityRef foreignResource = new EntityRef("other", "node", "p");
        AccessQuery toForeign = new AccessQuery(Q.subject(), Q.action(), new AccessQuery.Resource(foreignResource));
        refused("a resource of a source without an epoch", () -> new Confirmed(toForeign, Layer.L1, new Witness(toForeign,
                List.of(Step.observed(StepKind.DECLARATION, "edge", node("s"), foreignResource, Applicability.CONTEMPORARY,
                        Set.of(), RUN, RUN))), CONTEXT));
        refused("an assumption without a value", () -> context("test", "1", Map.of(), new java.util.HashMap<>(
                java.util.Collections.singletonMap("groups", null))));
        refused("an observed step without its run", () -> Step.observed(StepKind.DECLARATION, "e", node("s"), node("p"),
                Applicability.CONTEMPORARY, Set.of(), null, new UUID(0, 0)));
        refused("a rule with evidence", () -> new Step(StepKind.RULE, "r", node("s"), node("p"), Applicability.CONTEMPORARY,
                Set.of(), RUN, RUN));
        refused("an undeclared assumption", () -> new Confirmed(Q, Layer.L1,
                new Witness(Q, List.of(Step.assumption("undeclared", node("s"), node("p")))), CONTEXT));
        refused("POTENTIAL without an open precondition", () -> new Potential(Q, Layer.L1, witness(false), Set.of(), CONTEXT));
        refused("UNKNOWN without a reason", () -> new Unknown(Q, Layer.L1, Set.of(), Set.of(), CONTEXT));
        refused("DENIED over a partial entry", () -> new Denied(Q, Layer.L1, DependencySet.of(List.of(entry("a", false))), CONTEXT));
        refused("DENIED without coverage", () -> new Denied(Q, Layer.L1, DependencySet.of(List.of()), CONTEXT));
        refused("two states for one entry", () -> DependencySet.of(List.of(entry("a", true), entry("a", false))));
        refused("a request without entries", () -> new DependencyRequest(Map.of(SOURCE, Set.of())));
        refused("a reason with free text", () -> new Reason("Something went wrong", ""));
        refused("provenance without an epoch", () -> EvaluationProvenance.of(new EvaluationContext(CONTEXT.evaluatedAt(), "cfg",
                Map.of()), List.of(SOURCE), "e", "1", Map.of(), Map.of()));
    }

    @Test
    @DisplayName("A rule does not weaken a derivation; an assumption does, and is reported")
    void rulesAndAssumptions() {
        Step fact = step(StepKind.DECLARATION, "g", "p", Applicability.CONTEMPORARY);
        AccessResult byRule = new Confirmed(Q, Layer.L1, new Witness(Q, List.of(Step.rule("everyone", node("s"), node("g")), fact)),
                CONTEXT);
        assertThat(byRule.definitive()).isTrue();
        AccessResult assumed = new Confirmed(Q, Layer.L1,
                new Witness(Q, List.of(Step.assumption("groups", node("s"), node("g")), fact)), SUPPOSED);
        assertThat(assumed.definitive()).isFalse();
        assertThat(assumed.currency()).contains(Currency.UNCERTAIN);
        assertThat(assumed.reasons()).containsExactly(new Reason("assumption", "groups"));
        assertThat(assumed.conditionalOn()).containsExactly("groups");
        AccessResult possible = new Potential(Q, Layer.L1, new Witness(Q, List.of(Step.assumption("groups", node("s"),
                node("g")), fact)), Set.of(Condition.of("open", "x")), SUPPOSED);
        assertThat(possible.currency()).contains(Currency.UNCERTAIN);
        assertThat(possible.conditionalOn()).containsExactly("groups");
    }

    @Test
    @DisplayName("Conditional and observed judgments: a hypothesis that is not used changes a derivation nothing, an absence always")
    void hypotheses() {
        AccessResult observed = sample(Outcome.CONFIRMED, Layer.L1, false, SUPPOSED);
        assertThat(observed.conditionalOn()).as("the derivation does not use the hypothesis").isEmpty();
        assertThat(observed.definitive()).isTrue();
        assertThat(observed.semanticDigest()).isEqualTo(sample(Outcome.CONFIRMED, Layer.L1, false).semanticDigest());

        AccessResult denied = AccessResult.noPath(Q, Layer.L1, coverage(false), CONTEXT);
        AccessResult supposed = AccessResult.noPath(Q, Layer.L1, coverage(false), SUPPOSED);
        AccessResult otherwise = AccessResult.noPath(Q, Layer.L1, coverage(false), context("test", "1", CONTEXT.domain(),
                Map.of("groups", "h")));
        assertThat(denied.definitive()).isTrue();
        assertThat(denied.conditionalOn()).isEmpty();
        assertThat(supposed.outcome()).as("no other outcome is needed").isEqualTo(Outcome.DENIED);
        assertThat(supposed.definitive()).isFalse();
        assertThat(supposed.conditionalOn()).containsExactly("groups");
        assertThat(supposed.reasons()).containsExactly(new Reason("assumption", "groups"));
        assertThat(Set.of(denied.semanticDigest(), supposed.semanticDigest(), otherwise.semanticDigest())).hasSize(3);
        // Still distinct when the observed one is uncertain too: the currency alone does not tell them apart.
        assertThat(AccessResult.noPath(Q, Layer.L1, coverage(true), CONTEXT).semanticDigest())
                .isNotEqualTo(AccessResult.noPath(Q, Layer.L1, coverage(true), SUPPOSED).semanticDigest());
        assertThat(sample(Outcome.UNKNOWN, Layer.L1, false, SUPPOSED).conditionalOn()).isEmpty();
    }

    @Test
    @DisplayName("An absence needs coverage of the source of the resource, not only of some source")
    void coverageOfTheResource() {
        DependencySet.Entry e = entry("a", true);
        EvaluationProvenance both = context("cfg", Map.of(SOURCE, "e1", "other", "e1"));
        DependencySet foreign = DependencySet.of(List.of(new DependencySet.Entry("other", e.state(), e.identity())));
        refused("coverage of another source", () -> new Denied(Q, Layer.L1, foreign, both));
        assertThat(new Denied(Q, Layer.L1, DependencySet.of(List.of(e, foreign.entries().getFirst())), both).currency())
                .contains(Currency.UNCERTAIN);
    }

    // --- Composition ----------------------------------------------------------------------------------

    @Test
    @DisplayName("Composition: all 343 combinations of three layers")
    void composition() {
        List<AccessResult[]> kinds = new ArrayList<>();
        for (Outcome o : Outcome.values()) {
            for (boolean u : o == Outcome.UNKNOWN ? new boolean[] {false} : new boolean[] {false, true}) {
                kinds.add(new AccessResult[] {sample(o, Layer.L1, u), sample(o, Layer.L2, u), sample(o, Layer.L3, u)});
            }
        }
        int n = 0;
        for (AccessResult[] a : kinds) {
            for (AccessResult[] b : kinds) {
                for (AccessResult[] c : kinds) {
                    List<AccessResult> in = List.of(a[0], b[1], c[2]);
                    Set<Outcome> outs = new HashSet<>(in.stream().map(AccessResult::outcome).toList());
                    boolean anyUncertain = in.stream().anyMatch(r -> r.currency().equals(Optional.of(Currency.UNCERTAIN)));
                    boolean currentDenied = in.stream().anyMatch(r -> r.outcome() == Outcome.DENIED && r.reasons().isEmpty());
                    CompositeResult r = new CompositeResult(a[0], b[1], c[2]);
                    if (outs.contains(Outcome.DENIED)) {
                        assertThat(r.outcome()).isEqualTo(Outcome.DENIED);
                        assertThat(r.currency()).contains(currentDenied ? Currency.CONTEMPORARY : Currency.UNCERTAIN);
                    } else if (outs.contains(Outcome.UNKNOWN)) {
                        assertThat(r.outcome()).isEqualTo(Outcome.UNKNOWN);
                        assertThat(r.currency()).isEmpty();
                    } else {
                        assertThat(r.outcome()).isEqualTo(outs.contains(Outcome.POTENTIAL) ? Outcome.POTENTIAL : Outcome.CONFIRMED);
                        assertThat(r.currency()).contains(anyUncertain ? Currency.UNCERTAIN : Currency.CONTEMPORARY);
                    }
                    assertThat(r.layers()).containsExactlyElementsOf(in);
                    n++;
                }
            }
        }
        assertThat(n).isEqualTo(343);
    }

    @Test
    @DisplayName("Composition: a layer missing or out of place, another query or another evaluation is refused")
    void forbiddenComposition() {
        AccessResult l1 = sample(Outcome.CONFIRMED, Layer.L1, false);
        AccessResult l2 = sample(Outcome.CONFIRMED, Layer.L2, false);
        AccessResult l3 = sample(Outcome.CONFIRMED, Layer.L3, false);
        refused("a layer twice", () -> new CompositeResult(l1, l1, l3));
        refused("out of order", () -> new CompositeResult(l2, l1, l3));
        refused("L4 in place of L3", () -> new CompositeResult(l1, l2, sample(Outcome.CONFIRMED, Layer.L4, false)));
        refused("another query", () -> new CompositeResult(l1, l2, new Unknown(query("s", "q"), Layer.L3,
                Set.of(Reason.of("x")), Set.of(), CONTEXT)));
        EvaluationProvenance later = new EvaluationProvenance(CONTEXT.evaluatedAt().plusSeconds(1), "cfg", CONTEXT.epochs(),
                "test", "1", CONTEXT.domain(), Map.of());
        for (EvaluationProvenance other : List.of(later, context("cfg2", CONTEXT.epochs()), context("cfg", Map.of(SOURCE, "e2")),
                SUPPOSED, context("test", "2", CONTEXT.domain(), Map.of()), context("test", "1", Map.of("chain", "webhook"), Map.of()))) {
            // In every position: no layer is exempt.
            refused("L3 " + other, () -> new CompositeResult(l1, l2, sample(Outcome.UNKNOWN, Layer.L3, false, other)));
            refused("L2 " + other, () -> new CompositeResult(l1, sample(Outcome.UNKNOWN, Layer.L2, false, other), l3));
            refused("L1 " + other, () -> new CompositeResult(sample(Outcome.UNKNOWN, Layer.L1, false, other), l2, l3));
        }
        // L1 and L3 disagree on something that L2 does not use.
        AccessResult silent = sample(Outcome.UNKNOWN, Layer.L2, false, new EvaluationProvenance(CONTEXT.evaluatedAt(), "cfg",
                Map.of("other", "e1"), "rls", "1", Map.of(), Map.of()));
        assertThat(new CompositeResult(l1, silent, l3).outcome()).isEqualTo(Outcome.UNKNOWN);
        refused("another epoch behind a silent layer", () -> new CompositeResult(l1, silent,
                sample(Outcome.CONFIRMED, Layer.L3, false, context("cfg", Map.of(SOURCE, "e2")))));
        refused("another domain behind a silent layer", () -> new CompositeResult(l1, silent,
                sample(Outcome.CONFIRMED, Layer.L3, false, context("login", "1", Map.of("chain", "webhook"), Map.of()))));
        refused("another version behind a silent layer", () -> new CompositeResult(l1, silent,
                sample(Outcome.CONFIRMED, Layer.L3, false, context("test", "2", Map.of(), Map.of()))));
        // The same with the silent layer in the first and in the last place.
        EvaluationProvenance otherDomain = context("login", "1", Map.of("chain", "webhook"), Map.of());
        AccessResult silentFirst = new Unknown(Q, Layer.L1, Set.of(Reason.of("x")), Set.of(), silent.provenance());
        AccessResult silentLast = new Unknown(Q, Layer.L3, Set.of(Reason.of("x")), Set.of(), silent.provenance());
        assertThat(new CompositeResult(silentFirst, l2, l3).outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(new CompositeResult(l1, l2, silentLast).outcome()).isEqualTo(Outcome.UNKNOWN);
        refused("L2 and L3 disagree, L1 is silent", () -> new CompositeResult(silentFirst, l2,
                sample(Outcome.CONFIRMED, Layer.L3, false, otherDomain)));
        refused("L1 and L2 disagree, L3 is silent", () -> new CompositeResult(l1,
                sample(Outcome.CONFIRMED, Layer.L2, false, otherDomain), silentLast));
        // Evaluators of different layers have their own versions, and each its own domain.
        assertThat(new CompositeResult(l1, l2, sample(Outcome.CONFIRMED, Layer.L3, false,
                context("login", "3", Map.of("hba", "password"), Map.of()))).definitive()).isTrue();
    }

    @Test
    @DisplayName("Composition under one hypothesis: it is refused if the values differ, and it stays visible in the conclusion")
    void hypotheticalComposition() {
        AccessResult l1 = sample(Outcome.CONFIRMED, Layer.L1, false, SUPPOSED);
        AccessResult l2 = sample(Outcome.CONFIRMED, Layer.L2, false, SUPPOSED);
        AccessResult denied = sample(Outcome.DENIED, Layer.L3, false, SUPPOSED);
        for (Map<String, String> other : List.of(Map.<String, String>of(), Map.of("groups", "h"), Map.of("groups", ""),
                Map.of("roles", "g"), Map.of("groups", "g", "roles", "r"))) {
            refused("assumptions " + other, () -> new CompositeResult(l1, l2,
                    sample(Outcome.CONFIRMED, Layer.L3, false, context("login", "1", Map.of(), other))));
        }
        CompositeResult r = new CompositeResult(l1, l2, denied);
        assertThat(r.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(r.definitive()).isFalse();
        assertThat(r.conditionalOn()).containsExactly("groups");
        CompositeResult unused = new CompositeResult(l1, l2, sample(Outcome.CONFIRMED, Layer.L3, false, SUPPOSED));
        assertThat(unused.conditionalOn()).isEmpty();
        assertThat(unused.definitive()).isTrue();
        AccessResult assumed = new Confirmed(Q, Layer.L1, new Witness(Q, List.of(Step.assumption("groups", node("s"), node("g")),
                step(StepKind.DECLARATION, "g", "p", Applicability.CONTEMPORARY))), SUPPOSED);
        CompositeResult used = new CompositeResult(assumed, l2, sample(Outcome.CONFIRMED, Layer.L3, false, SUPPOSED));
        assertThat(used.conditionalOn()).containsExactly("groups");
        assertThat(used.definitive()).isFalse();
        assertThat(new CompositeResult(assumed, l2, sample(Outcome.UNKNOWN, Layer.L3, false, SUPPOSED)).conditionalOn()).isEmpty();
    }

    // --- Digests --------------------------------------------------------------------------------------

    @Test
    @DisplayName("Digests: set order and repetition change nothing; the order of a witness is part of the content")
    void digestStability() {
        AccessResult one = new Denied(Q, Layer.L1, DependencySet.of(List.of(entry("a", true), entry("b", true))), CONTEXT);
        AccessResult two = new Denied(Q, Layer.L1, DependencySet.of(List.of(entry("b", true), entry("a", true), entry("b", true))),
                CONTEXT);
        assertThat(two.contentDigest()).isEqualTo(one.contentDigest());

        AccessQuery loop = query("s", "s");
        Step out = step(StepKind.MEMBERSHIP, "s", "s", Applicability.CONTEMPORARY);
        Step back = step(StepKind.DECLARATION, "s", "s", Applicability.CONTEMPORARY);
        AccessResult forth = new Confirmed(loop, Layer.L1, new Witness(loop, List.of(out, back)), CONTEXT);
        AccessResult reversed = new Confirmed(loop, Layer.L1, new Witness(loop, List.of(back, out)), CONTEXT);
        assertThat(reversed.contentDigest()).isNotEqualTo(forth.contentDigest());
        assertThat(reversed.semanticDigest()).isEqualTo(forth.semanticDigest());
    }

    @Test
    @DisplayName("Digests: each covers its own part, and the three never coincide")
    void digestMeanings() {
        AccessResult base = sample(Outcome.CONFIRMED, Layer.L1, false);
        List<EvaluationProvenance> contexts = List.of(
                new EvaluationProvenance(CONTEXT.evaluatedAt().plusSeconds(1), "cfg", CONTEXT.epochs(), "test", "1",
                        CONTEXT.domain(), Map.of()),
                context("cfg2", CONTEXT.epochs()), context("cfg", Map.of(SOURCE, "e2")),
                context("other", "1", CONTEXT.domain(), Map.of()), context("test", "2", CONTEXT.domain(), Map.of()),
                context("test", "1", Map.of(), Map.of()), context("test", "1", Map.of("chain", "webhook"), Map.of()), SUPPOSED,
                context("test", "1", CONTEXT.domain(), Map.of("groups", "")),
                // The same pair as an assumption and as part of the domain.
                context("test", "1", Map.of(), CONTEXT.domain()));
        Set<String> seen = new HashSet<>(Set.of(base.contextDigest()));
        for (EvaluationProvenance p : contexts) {
            AccessResult r = sample(Outcome.CONFIRMED, Layer.L1, false, p);
            assertThat(seen.add(r.contextDigest())).as("every part of the context counts: %s", p).isTrue();
            assertThat(r.contentDigest()).isEqualTo(base.contentDigest());
            assertThat(r.semanticDigest()).isEqualTo(base.semanticDigest());
        }
        // Another run observed the same facts: the same conclusion on other evidence.
        AccessResult again = new Confirmed(Q, Layer.L1, new Witness(Q, base instanceof Confirmed c ? c.witness().steps().stream()
                .map(s -> new Step(s.kind(), s.name(), s.from(), s.to(), s.applicability(), s.findings(), OTHER_RUN,
                        s.observationId())).toList() : List.of()), CONTEXT);
        assertThat(again.semanticDigest()).isEqualTo(base.semanticDigest());
        assertThat(again.contentDigest()).isNotEqualTo(base.contentDigest());
        assertThat(Set.of(base.semanticDigest(), base.contentDigest(), base.contextDigest())).hasSize(3);
    }

    @Test
    @DisplayName("Digests: query, layer, outcome and currency each change what is concluded")
    void semanticDigests() {
        Set<String> semantic = new HashSet<>();
        Set<String> content = new HashSet<>();
        int n = 0;
        for (Layer l : Layer.values()) {
            for (Outcome o : Outcome.values()) {
                for (boolean u : o == Outcome.UNKNOWN ? new boolean[] {false} : new boolean[] {false, true}) {
                    semantic.add(sample(o, l, u).semanticDigest());
                    content.add(sample(o, l, u).contentDigest());
                    n++;
                }
            }
        }
        AccessResult other = new Unknown(query("s", "q"), Layer.L1, Set.of(Reason.of("premise-unknown")), Set.of(), CONTEXT);
        semantic.add(other.semanticDigest());
        content.add(other.contentDigest());
        assertThat(semantic).hasSize(n + 1);
        assertThat(content).hasSize(n + 1);
        // Reasons and conditions are content, and one never passes for the other.
        AccessResult reason = new Unknown(Q, Layer.L1, Set.of(Reason.of("a"), Reason.of("b")), Set.of(), CONTEXT);
        AccessResult condition = new Unknown(Q, Layer.L1, Set.of(Reason.of("a")), Set.of(Condition.of("b", "")), CONTEXT);
        assertThat(reason.contentDigest()).isNotEqualTo(condition.contentDigest());
        assertThat(reason.semanticDigest()).isEqualTo(condition.semanticDigest());
        // A boundary between two fields cannot be moved by their content.
        assertThat(new Canonical("d").value("ab").value("c").hex()).isNotEqualTo(new Canonical("d").value("a").value("bc").hex());
        assertThat(new Canonical("d").value("aVb").hex()).as("a tag inside a value")
                .isNotEqualTo(new Canonical("d").value("a").value("b").hex());
        assertThat(new Canonical("d").value(null).hex()).isNotEqualTo(new Canonical("d").value("").hex());
        assertThat(new Canonical("d").rows(List.of(List.of("a"), List.of("b"))).hex()).as("a boundary between rows")
                .isNotEqualTo(new Canonical("d").rows(List.of(List.of("a", "b"))).hex());
        assertThat(new Canonical("d").rows(List.of(List.of("a", "b"), List.of("c"))).hex()).as("the same number of rows")
                .isNotEqualTo(new Canonical("d").rows(List.of(List.of("a"), List.of("b", "c"))).hex());
        assertThat(new Canonical("d").rows(List.of(List.of("a"))).rows(List.of()).hex()).as("a boundary between lists")
                .isNotEqualTo(new Canonical("d").rows(List.of()).rows(List.of(List.of("a"))).hex());
        refused("text that UTF-8 would replace by '?'", () -> new Canonical("d").value("\uD800"));
        assertThat(new Canonical("d").value("\uD83D\uDE00").hex()).isNotEqualTo(new Canonical("d").value("?").hex());
    }

    @Test
    @DisplayName("The vocabulary keeps four outcomes, two currencies and no score")
    void vocabulary() {
        assertThat(Outcome.values()).extracting(Enum::name).containsExactly("CONFIRMED", "DENIED", "POTENTIAL", "UNKNOWN");
        assertThat(Currency.values()).extracting(Enum::name).containsExactly("CONTEMPORARY", "UNCERTAIN");
        for (Class<?> type : List.of(Confirmed.class, Denied.class, Potential.class, Unknown.class, CompositeResult.class)) {
            assertThat(type.getRecordComponents()).as(type.getSimpleName()).noneMatch(c -> Number.class.isAssignableFrom(c.getType())
                    || c.getType().isPrimitive() || c.getType() == Currency.class || c.getType() == Outcome.class);
        }
        assertThat(Projection.Reason.values()).as("every projection finding is a valid reason code")
                .allSatisfy(r -> assertThat(Reason.of(r.code()).code()).isEqualTo(r.code()));
    }

    @Test
    @DisplayName("The limits of a DENIED are reasons: they only weaken it, and they never replace coverage (ADR-049)")
    void limitsOfADenied() {
        Set<Reason> limits = Set.of(new Reason("path-not-modelled", "views"));
        AccessResult plain = AccessResult.noPath(Q, Layer.L1, coverage(false), CONTEXT);
        AccessResult limited = AccessResult.noPath(Q, Layer.L1, coverage(false), limits, CONTEXT);
        assertThat(plain).isEqualTo(AccessResult.noPath(Q, Layer.L1, coverage(false), Set.of(), CONTEXT));
        assertThat(plain.currency()).contains(Currency.CONTEMPORARY);
        assertThat(limited.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(limited.currency()).contains(Currency.UNCERTAIN);
        assertThat(limited.definitive()).isFalse();
        assertThat(limited.reasons()).isEqualTo(limits).isEqualTo(((Denied) limited).limits());
        assertThat(limited.contentDigest()).isNotEqualTo(plain.contentDigest());
        AccessResult uncovered = AccessResult.noPath(Q, Layer.L1, DependencySet.of(List.of(entry("a", false))), limits, CONTEXT);
        assertThat(uncovered.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(uncovered.reasons()).doesNotContainAnyElementsOf(limits);
    }
}
