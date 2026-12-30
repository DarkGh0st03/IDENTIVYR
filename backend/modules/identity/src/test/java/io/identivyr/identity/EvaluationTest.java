package io.identivyr.identity;

import static io.identivyr.identity.TestStates.AD;
import static io.identivyr.identity.TestStates.HR;
import static io.identivyr.identity.TestStates.T;
import static io.identivyr.identity.TestStates.employee;
import static io.identivyr.identity.TestStates.obj;
import static io.identivyr.identity.TestStates.standard;
import static io.identivyr.identity.TestStates.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/**
 * The orchestration over a projection session, against an in-memory session: bounds and whole-evaluation
 * refusal (C-55), exact reproducibility and permutation invariance (C-37, R05), configuration checks against
 * the projected sources.
 */
class EvaluationTest {

    /** An in-memory session honouring the paging contract of {@code ProjectionSession}. */
    static final class FakeSession implements ProjectionSession {
        final Map<String, SourceState> sources = new TreeMap<>();
        final Map<String, List<ObjectState>> objects = new TreeMap<>();
        /** Served in the given order, in one page (the tests keep them below the page size). */
        final Map<String, List<RelationshipState>> relationships = new TreeMap<>();
        Map<String, String> epochs = Map.of(HR, "e-hr-1", AD, "e-ad-1");

        FakeSession source(String key, String connectorType, boolean configured) {
            sources.put(key, new SourceState(key, configured, key + "-1", connectorType, List.of(), null, null, null, null,
                    null, null, null, List.of(), 0, false, DiscoveryHealth.SUCCEEDING, List.of(),
                    IdentityConfidence.NOT_APPLICABLE, List.of(), null, null, List.of(), "epoch"));
            return this;
        }

        /** The most items the session gives in a page, whatever is asked for. */
        int cap = Integer.MAX_VALUE;

        FakeSession objects(String source, List<ObjectState> list) {
            List<ObjectState> sorted = new ArrayList<>(list);
            sorted.sort(Comparator.comparing(ObjectState::type).thenComparing(ObjectState::nativeId));
            objects.put(source, sorted);
            return this;
        }

        @Override
        public EvaluationContext context() {
            return new EvaluationContext(T, "projection-config", epochs);
        }

        @Override
        public List<SourceState> sources() {
            return List.copyOf(sources.values());
        }

        @Override
        public Optional<SourceState> source(String source) {
            return Optional.ofNullable(sources.get(source));
        }

        @Override
        public List<CoverageEntryState> coverage(String source) {
            return List.of();
        }

        @Override
        public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
            List<ObjectState> all = objects.getOrDefault(source, List.of());
            List<ObjectState> out = new ArrayList<>();
            limit = Math.min(limit, cap);
            for (ObjectState o : all) {
                if (after.isPresent()) {
                    int c = o.type().compareTo(after.get().type());
                    if (c < 0 || c == 0 && o.nativeId().compareTo(after.get().nativeId()) <= 0) {
                        continue;
                    }
                }
                out.add(o);
                if (out.size() == Math.min(limit, cap)) {
                    break;
                }
            }
            return out;
        }

        @Override
        public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
            // By type, as the projection; within a type in the order in which a test put them, so that a test can shuffle them.
            if (after.isPresent() && !after.get().fromType().isEmpty()) {
                return List.of();
            }
            String from = after.map(RelationshipKey::type).orElse("");
            List<RelationshipState> all = relationships.getOrDefault(source, List.of()).stream().filter(r -> r.type().compareTo(from) >= 0)
                    .sorted(Comparator.comparing(RelationshipState::type)).toList();
            if (all.size() > limit) {
                throw new IllegalStateException("the fake session serves the relationships of a type in one page only");
            }
            return all;
        }
    }

    static FakeSession lab(int users) {
        FakeSession s = new FakeSession().source(HR, "hr-csv", true).source(AD, "active-directory", true)
                .source("old", "active-directory", false);
        List<ObjectState> hr = new ArrayList<>();
        List<ObjectState> ad = new ArrayList<>();
        for (int i = 0; i < users; i++) {
            String n = "e" + (1000 + i);
            hr.add(employee(n, Applicability.CONTEMPORARY));
            ad.add(user("u" + i, Applicability.CONTEMPORARY, "employee_id", n));
        }
        ad.add(obj(AD, "ad.organizational-unit", "ou", Applicability.CONTEMPORARY));
        return s.objects(HR, hr).objects(AD, ad);
    }

    static IdentityConfiguration bounded(EvaluationBounds b) {
        return new IdentityConfiguration(Optional.of(HR), true, standard().rules(), b);
    }

    static EvaluationBounds bounds(int maxSources, long objects, int anchors, int principals, int claims, int entries,
            Duration time, int page) {
        return new EvaluationBounds(maxSources, objects, 1000, anchors, principals, claims, entries, 10_000, time, page);
    }

    @Test
    void evaluatesConfiguredSourcesAndListsTheOthers() {
        CorrelationResult r = IdentityCorrelation.evaluate(lab(3), standard());
        assertThat(r.principals()).hasSize(3);
        assertThat(r.identities()).hasSize(3);
        assertThat(r.sources()).filteredOn(s -> !s.evaluated()).extracting(Results.SourceResult::reason)
                .containsExactly("source-not-configured");
        assertThat(r.context().enabledRules()).containsExactly("ad-employee-identifier");
        assertThat(r.authoritativeSource().configured()).isTrue();
    }

    @Test
    void onlyWhatIsUsedIsReadAndCounted() {
        Duration t = Duration.ofMinutes(1);
        List<ObjectState> tables = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            tables.add(obj("db", "pg.relation", "r" + i, Applicability.CONTEMPORARY));
        }
        // Three employees, three users and one role: of the organizational unit and of the tables nothing is read.
        FakeSession s = lab(3).source("db", "postgresql", true);
        tables.add(obj("db", "pg.role", "1", Applicability.CONTEMPORARY));
        s.objects("db", tables);
        CorrelationResult r = IdentityCorrelation.evaluate(s, bounded(bounds(8, 7, 100, 100, 100, 100, t, 2)));
        assertThat(r.context().evaluatorVersion()).isEqualTo("identity-correlation/3");
        assertThat(r.scan().objectsScanned()).isEqualTo(7);
        assertThat(r.principals()).hasSize(4);
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(s, bounded(bounds(8, 6, 100, 100, 100, 100, t, 2))))
                .hasMessageStartingWith("bound:max-objects-scanned");
    }

    @Test
    void ofTheRelationshipsOnlyTwoTypesAreReadAndCounted() {
        String k8s = ReferenceProvenanceTest.K8S;
        FakeSession s = lab(1).source(k8s, "kubernetes", true).objects(k8s, List.of(obj(k8s, "k8s.binding-subject", "rb:0", Applicability.CONTEMPORARY, "kind", "ServiceAccount")));
        s.relationships.put(k8s, List.of(
                ReferenceProvenanceTest.rel("k8s.has-rule", "k8s.role", "r", "k8s.policy-rule", "r:0", Applicability.CONTEMPORARY, true, Applicability.CONTEMPORARY),
                ReferenceProvenanceTest.rel("k8s.has-subject", "k8s.role-binding", "rb", "k8s.binding-subject", "rb:0", Applicability.CONTEMPORARY, true, Applicability.CONTEMPORARY),
                ReferenceProvenanceTest.rel("k8s.in-namespace", "k8s.role", "r", "k8s.namespace", "n", Applicability.CONTEMPORARY, true, Applicability.CONTEMPORARY),
                ReferenceProvenanceTest.rel("k8s.subject-service-account", "k8s.binding-subject", "rb:0", "k8s.service-account", "sa", Applicability.CONTEMPORARY, true,
                        Applicability.CONTEMPORARY)));
        CorrelationResult r = IdentityCorrelation.evaluate(s, bounded(bounds(8, 100, 100, 100, 100, 100, Duration.ofMinutes(1), 500)));
        assertThat(r.scan().relationshipsScanned()).isEqualTo(2);
        assertThat(r.references()).singleElement().satisfies(x -> {
            assertThat(x.reference().bindings()).extracting(b -> b.binding().nativeId()).containsExactly("rb");
            assertThat(x.reference().serviceAccounts()).hasSize(1);
        });
    }

    @Test
    void everyBoundRefusesTheWholeEvaluation() {
        Duration t = Duration.ofMinutes(1);
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab(3), bounded(bounds(1, 1000, 100, 100, 100, 100, t, 2))))
                .hasMessageStartingWith("bound:max-sources");
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 5, 100, 100, 100, 100, t, 2))))
                .hasMessageStartingWith("bound:max-objects-scanned");
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 1000, 2, 100, 100, 100, t, 2))))
                .hasMessageStartingWith("bound:max-anchors");
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 1000, 100, 2, 100, 100, t, 2))))
                .hasMessageStartingWith("bound:max-principals");
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 1000, 100, 100, 2, 100, t, 2))))
                .hasMessageStartingWith("bound:max-claims");
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 1000, 100, 100, 100, 5, t, 2))))
                .hasMessageStartingWith("bound:max-result-entries");
        AtomicLong clock = new AtomicLong();
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 1000, 100, 100, 100, 100,
                Duration.ofSeconds(1), 2)), () -> clock.addAndGet(600_000_000L)))
                .isInstanceOf(EvaluationRefusedException.class).hasMessageStartingWith("bound:max-evaluation-time");
        // Within every bound, small pages give the same result as large ones.
        CorrelationResult small = IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 1000, 100, 100, 100, 100, t, 1)));
        CorrelationResult large = IdentityCorrelation.evaluate(lab(3), bounded(bounds(8, 1000, 100, 100, 100, 100, t, 500)));
        assertThat(small.contentDigest()).isEqualTo(large.contentDigest());
        // The same if the session gives fewer than were asked for: a short page is not the end.
        FakeSession capped = lab(3);
        capped.cap = 2;
        assertThat(IdentityCorrelation.evaluate(capped, bounded(bounds(8, 1000, 100, 100, 100, 100, t, 500))).contentDigest()).isEqualTo(large.contentDigest());
    }

    @Test
    void configurationThatDoesNotMatchTheProjectedSourcesIsRefused() {
        FakeSession noHr = lab(1);
        noHr.sources.remove(HR);
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(noHr, standard()))
                .hasMessageStartingWith("configuration:authoritative-source");
        FakeSession wrongType = lab(1).source(AD, "postgresql", true);
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(wrongType, standard()))
                .hasMessageStartingWith("configuration:rule-source");
    }

    @Test
    void identicalContextAndEvidenceGiveIdenticalDigestsUnderAnyInputOrder() {
        CorrelationResult reference = IdentityCorrelation.evaluate(lab(20), standard());
        Random random = new Random(20261215L);
        for (int i = 0; i < 50; i++) {
            List<ObjectState> anchors = new ArrayList<>(lab(20).objects.get(HR));
            List<ObjectState> principals = new ArrayList<>(lab(20).objects.get(AD));
            // Shared and retired claimants too, so the claimant sets are non-trivial.
            principals.add(user("dup", Applicability.CONTEMPORARY, "employee_id", "e1003"));
            principals.add(user("old", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN, "employee_id", "e1004"));
            Collections.shuffle(anchors, random);
            Collections.shuffle(principals, random);
            var shuffled = CorrelationRules.correlate(TestStates.inputs(anchors, principals), standard());
            List<ObjectState> sortedPrincipals = new ArrayList<>(principals);
            sortedPrincipals.sort(Comparator.comparing(ObjectState::nativeId));
            var sorted = CorrelationRules.correlate(TestStates.inputs(lab(20).objects.get(HR), sortedPrincipals), standard());
            String a = new Canonical("t").value(shuffled.identities()).value(shuffled.principals()).hex();
            String b = new Canonical("t").value(sorted.identities()).value(sorted.principals()).hex();
            assertThat(a).isEqualTo(b);
        }
        CorrelationResult again = IdentityCorrelation.evaluate(lab(20), standard());
        assertThat(again.contentDigest()).isEqualTo(reference.contentDigest());
        assertThat(again.context().evaluationContextDigest()).isEqualTo(reference.context().evaluationContextDigest());
        assertThat(again.semanticDigest()).isEqualTo(reference.semanticDigest());
    }

    @Test
    void theContextIdentifiesTheApprovedBindingsReproducibly() {
        CorrelationResult r = IdentityCorrelation.evaluate(lab(2), standard());
        Results.Context c = r.context();
        assertThat(c.authoritativeSource()).isEqualTo(HR);
        assertThat(c.laboratory()).isTrue();
        assertThat(c.rules()).singleElement().satisfies(b -> {
            assertThat(b.id()).isEqualTo("ad-employee-identifier");
            assertThat(b.trusted()).isTrue();
            assertThat(b.approval()).isEqualTo("PO decision 2026-12-15 (R02)");
            assertThat(b.approvalScope()).isEqualTo(IdentityConfiguration.APPROVAL_SCOPE);
            assertThat(b.attributes()).containsExactly("employee_id", "employee_number");
        });
        // Anyone holding the context can recompute the configuration digest it names.
        assertThat(IdentityConfiguration.digest(c.authoritativeSource(), c.laboratory(), c.rules()))
                .isEqualTo(c.identityConfigurationDigest());
        // Another approval reference is another configuration; the bounds are not part of it.
        Results.RuleBinding b = c.rules().getFirst();
        Results.RuleBinding other = new Results.RuleBinding(b.id(), b.trusted(), b.source(), b.principalType(),
                b.attributes(), b.authoritativeSource(), "another decision", b.approvalScope());
        assertThat(IdentityConfiguration.digest(HR, true, List.of(other))).isNotEqualTo(c.identityConfigurationDigest());
        IdentityConfiguration tighter = bounded(EvaluationBounds.laboratory().withMaxNestedEntries(5));
        assertThat(tighter.digest()).isEqualTo(standard().digest());
    }

    @Test
    void changedEpochsChangeTheContextDigestButNotTheSemanticOutcome() {
        CorrelationResult first = IdentityCorrelation.evaluate(lab(5), standard());
        FakeSession later = lab(5);
        later.epochs = Map.of(HR, "e-hr-2", AD, "e-ad-2");
        CorrelationResult second = IdentityCorrelation.evaluate(later, standard());
        assertThat(second.context().evaluationContextDigest()).isNotEqualTo(first.context().evaluationContextDigest());
        assertThat(second.semanticDigest()).isEqualTo(first.semanticDigest());
    }

    @Test
    void classificationOnlyEvaluationStatesTheMissingAuthoritativeSource() {
        CorrelationResult r = IdentityCorrelation.evaluate(lab(2), IdentityConfiguration.classificationOnly());
        assertThat(r.authoritativeSource().configured()).isFalse();
        assertThat(r.identities()).isEmpty();
        assertThat(r.principals()).allSatisfy(p -> assertThat(p.association().reasons())
                .containsExactly(IdentityReason.NO_AUTHORITATIVE_IDENTITY_SOURCE));
        // Without an authoritative source, the HR source is not a principal source either.
        assertThat(r.sources()).filteredOn(s -> s.source().equals(HR)).extracting(Results.SourceResult::reason)
                .containsExactly("no-principal-types");
    }
}
