package io.identivyr.identity;

import static io.identivyr.identity.TestStates.AD;
import static io.identivyr.identity.TestStates.HR;
import static io.identivyr.identity.TestStates.employees;
import static io.identivyr.identity.TestStates.standard;
import static io.identivyr.identity.TestStates.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.identity.CorrelationRules.Derived;
import io.identivyr.identity.CorrelationRules.Inputs;
import io.identivyr.identity.CorrelationRules.SourceInfo;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.identity.Results.Association;
import io.identivyr.identity.Results.ClaimantGroup;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.IdentityResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/**
 * Real resource bounds (M1.4c corrective review, §3): concentrated claimant sets are represented once, in a
 * shared group, with linear work and output; nested lists beyond {@code max-nested-entries} are refused as a
 * whole before they are built; the time bound is checked throughout correlation and digest construction.
 */
class ResourceBoundsTest {

    private static final Applicability C = Applicability.CONTEMPORARY;

    /** {@code n} contemporary accounts that all carry employee number e1000, plus e1001's own account. */
    static List<ObjectState> concentrated(int n) {
        List<ObjectState> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(user(String.format("u%06d", i), C, "employee_id", "e1000"));
        }
        out.add(user("u-other", C, "employee_id", "e1001"));
        return out;
    }

    static IdentityConfiguration nested(int maxNested) {
        return new IdentityConfiguration(Optional.of(HR), true, standard().rules(),
                EvaluationBounds.laboratory().withMaxNestedEntries(maxNested));
    }

    @Test
    void aLargeAdmittedAmbiguityIsOneSharedGroupWithLinearOutput() {
        int n = 5_000;
        Derived d = CorrelationRules.correlate(TestStates.inputs(employees("e1000", "e1001"), concentrated(n)), standard());
        String key = ClaimantGroup.key(AD, IdentityId.of(HR, "hr.employee", "e1000"));
        assertThat(d.claimantGroups()).singleElement().satisfies(g -> {
            assertThat(g.key()).isEqualTo(key);
            assertThat(g.claimants()).hasSize(n);
            assertThat(g.claimants()).isSorted();
        });
        long ambiguous = 0;
        for (PrincipalResult p : d.principals()) {
            Association a = p.association();
            if (!p.ref().nativeId().equals("u-other")) {
                assertThat(a.definitiveCurrent()).as("no definitive association of a shared identifier").isFalse();
                assertThat(a.outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
                assertThat(a.reasons()).contains(IdentityReason.SHARED_IDENTIFIER);
                assertThat(a.claimantGroups()).containsExactly(key);
                ambiguous++;
            } else {
                assertThat(a.outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
                assertThat(a.claimantGroups()).isEmpty();
            }
        }
        assertThat(ambiguous).isEqualTo(n);
        IdentityResult shared = d.identities().stream()
                .filter(i -> i.anchor().nativeId().equals("e1000")).findFirst().orElseThrow();
        assertThat(shared.associations()).hasSize(n);
        assertThat(shared.findings()).contains(IdentityReason.SHARED_IDENTIFIER_CONFLICT);
        // Linear: every principal serializes a bounded number of entries; the claimants appear once.
        int entries = Results.CorrelationResult.entries(d.identities(), d.principals(), d.references(), d.claimantGroups());
        assertThat(entries).isLessThan(10 * (n + 2));
    }

    @Test
    void nestedEvidenceBeyondItsBoundIsRefusedAsAWhole() {
        // Exactly at the bound: admitted and complete.
        Derived atBound = CorrelationRules.correlate(TestStates.inputs(employees("e1000", "e1001"), concentrated(100)),
                nested(100));
        assertThat(atBound.claimantGroups().getFirst().claimants()).hasSize(100);
        // One more claimant of one value: refused, never truncated.
        assertThatThrownBy(() -> CorrelationRules.correlate(TestStates.inputs(employees("e1000", "e1001"),
                concentrated(101)), nested(100)))
                .isInstanceOf(EvaluationRefusedException.class)
                .hasMessageStartingWith("bound:max-nested-entries")
                .satisfies(e -> assertThat(((EvaluationRefusedException) e).boundExceeded()).isTrue());
        // The associations of one identity across sources: 60 + 60 claimants of one number in two sources.
        String ad2 = "ad2";
        List<ObjectState> principals = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            principals.add(user("a" + i, C, "employee_id", "e1000"));
            principals.add(TestStates.obj(ad2, "ad.user", "b" + i, C, "employee_id", "e1000"));
        }
        CorrelationRule second = new CorrelationRule("ad2-employee-identifier", true, true, ad2, "ad.user",
                List.of("employee_id"), HR, "PO decision 2026-12-15 (R02)", IdentityConfiguration.APPROVAL_SCOPE);
        IdentityConfiguration twoSources = new IdentityConfiguration(Optional.of(HR), true,
                List.of(standard().rules().getFirst(), second), EvaluationBounds.laboratory().withMaxNestedEntries(100));
        Inputs in = new Inputs(Optional.of(TestStates.hrInfo(IdentityConfidence.NOT_APPLICABLE)),
                Map.of(AD, TestStates.adInfo(IdentityConfidence.CONFIRMED),
                        ad2, new SourceInfo(ad2, "active-directory", DiscoveryHealth.SUCCEEDING, IdentityConfidence.CONFIRMED)),
                employees("e1000"), principals, Map.of(), Map.of());
        assertThatThrownBy(() -> CorrelationRules.correlate(in, twoSources))
                .hasMessageStartingWith("bound:max-nested-entries").hasMessageContaining("associations");
    }

    @Test
    void theDeadlineIsCheckedThroughoutCorrelationAndAnyCheckRefuses() {
        AtomicInteger checks = new AtomicInteger();
        Inputs in = TestStates.inputs(employees("e1000", "e1001"), concentrated(20_000));
        IdentityConfiguration config = nested(50_000);
        CorrelationRules.correlate(in, config, checks::incrementAndGet);
        // Every stage ticks (one shared counter, every 1024 steps): principals, claims, associations, identity
        // associations and results each walk the 20,001 principals.
        assertThat(checks.get()).isGreaterThanOrEqualTo(5 * 20_000 / 1024);
        for (int failAt : List.of(1, checks.get() / 2, checks.get())) {
            AtomicInteger n = new AtomicInteger();
            assertThatThrownBy(() -> CorrelationRules.correlate(in, config, () -> {
                if (n.incrementAndGet() == failAt) {
                    throw new EvaluationRefusedException("bound:max-evaluation-time", "late");
                }
            })).hasMessageStartingWith("bound:max-evaluation-time");
        }
    }

    @Test
    void theEvaluationTimeBoundCoversCorrelationAndDigestsWithTheDocumentedRefusal() {
        EvaluationTest.FakeSession lab = EvaluationTest.lab(1_500);
        IdentityConfiguration config = new IdentityConfiguration(Optional.of(HR), true, standard().rules(),
                EvaluationBounds.laboratory().withMaxEvaluationTime(Duration.ofSeconds(1)));
        AtomicLong reads = new AtomicLong();
        CorrelationResult ok = IdentityCorrelation.evaluate(lab, config, () -> {
            reads.incrementAndGet();
            return 0L;
        });
        int pages = 2 * (1_500 / 500 + 1);
        assertThat(reads.get()).as("checks beyond the page reads").isGreaterThan(pages + 20L);
        // Late at any one check, from the first to the last (after the digests): the same documented refusal.
        long total = reads.get();
        for (long lateFrom = 0; lateFrom < total - 1; lateFrom += Math.max(1, total / 20)) {
            long from = lateFrom;
            AtomicLong n = new AtomicLong();
            assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab, config,
                    () -> n.getAndIncrement() > from ? 2_000_000_000L : 0L))
                    .isInstanceOf(EvaluationRefusedException.class).hasMessageStartingWith("bound:max-evaluation-time");
        }
        AtomicLong n = new AtomicLong();
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab, config,
                () -> n.getAndIncrement() >= total - 1 ? 2_000_000_000L : 0L))
                .as("the last check, after the digests").hasMessageStartingWith("bound:max-evaluation-time");
        assertThat(ok.identities()).hasSize(1_500);
    }

    @Test
    void ambiguousCandidatesKeepTheAuthoritativeSourceIdentityGuard() {
        // C-62: two identifier attributes naming two people, while HR's source identity is in conflict.
        Inputs conflict = new Inputs(Optional.of(TestStates.hrInfo(IdentityConfidence.CONFLICTS_WITH_CONFIGURATION)),
                Map.of(AD, TestStates.adInfo(IdentityConfidence.CONFIRMED)), employees("e1001", "e1002"),
                List.of(user("u", C, "employee_id", "e1001", "employee_number", "e1002"),
                        user("v", C, "employee_id", "e1003", "employee_number", "e1004")),
                Map.of(), Map.of());
        Derived d = CorrelationRules.correlate(conflict, standard());
        Association a = CorrelationRulesTest.association(d, "u");
        assertThat(a.outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
        assertThat(a.currency()).isEqualTo(EvidenceCurrency.UNKNOWN);
        assertThat(a.reasons()).contains(IdentityReason.IDENTIFIERS_DISAGREE,
                IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_CONFLICT);
        // No candidate anchor: the guard has nothing to qualify.
        Association none = CorrelationRulesTest.association(d, "v");
        assertThat(none.candidates()).isEmpty();
        assertThat(none.reasons()).doesNotContain(IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_CONFLICT);
        // A shared identifier under the same conflict (single-valued): guarded as before.
        Inputs shared = new Inputs(conflict.authoritative(), conflict.sources(), employees("e1001"),
                List.of(user("x", C, "employee_id", "e1001"), user("y", C, "employee_id", "e1001")), Map.of(), Map.of());
        Association s = CorrelationRulesTest.association(CorrelationRules.correlate(shared, standard()), "x");
        assertThat(s.outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
        assertThat(s.currency()).isEqualTo(EvidenceCurrency.UNKNOWN);
        assertThat(s.reasons()).contains(IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_CONFLICT);
    }
}
