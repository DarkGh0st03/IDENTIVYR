package io.identivyr.identity;

import static io.identivyr.identity.TestStates.AD;
import static io.identivyr.identity.TestStates.HR;
import static io.identivyr.identity.TestStates.candidate;
import static io.identivyr.identity.TestStates.config;
import static io.identivyr.identity.TestStates.employee;
import static io.identivyr.identity.TestStates.employees;
import static io.identivyr.identity.TestStates.inputs;
import static io.identivyr.identity.TestStates.obj;
import static io.identivyr.identity.TestStates.standard;
import static io.identivyr.identity.TestStates.trusted;
import static io.identivyr.identity.TestStates.user;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.identity.CorrelationRules.Derived;
import io.identivyr.identity.CorrelationRules.Inputs;
import io.identivyr.identity.Results.Association;
import io.identivyr.identity.Results.IdentityResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Vocabulary.ClassificationBasis;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.identity.Vocabulary.NativeKind;
import io.identivyr.identity.Vocabulary.OperatorIndication;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** The correlation and classification rules (ADR-043 §4–§7), case by case, without a database. */
class CorrelationRulesTest {

    private static final Applicability C = Applicability.CONTEMPORARY;

    static Derived run(IdentityConfiguration config, List<ObjectState> anchors, List<ObjectState> principals) {
        return CorrelationRules.correlate(inputs(anchors, principals), config);
    }

    static PrincipalResult principal(Derived d, String nativeId) {
        return java.util.stream.Stream.concat(d.principals().stream(), d.references().stream())
                .filter(p -> p.ref().nativeId().equals(nativeId)).findFirst().orElseThrow();
    }

    static Association association(Derived d, String nativeId) {
        return principal(d, nativeId).association();
    }

    static IdentityResult identity(Derived d, String employee) {
        String id = IdentityId.of(HR, "hr.employee", employee);
        return d.identities().stream().filter(i -> i.identityId().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void authoritativeCorrelationIsConfirmedAndDefinitiveWithItsQualifications() {
        Derived d = run(standard(), employees("e1001"), List.of(user("u1", C, "employee_id", "e1001", "employee_number", "e1001")));
        Association a = association(d, "u1");
        assertThat(a.outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
        assertThat(a.currency()).isEqualTo(EvidenceCurrency.CONTEMPORARY);
        assertThat(a.definitiveCurrent()).isTrue();
        assertThat(a.identityId()).isEqualTo(IdentityId.of(HR, "hr.employee", "e1001"));
        assertThat(a.basis()).containsExactly("ad-employee-identifier");
        assertThat(a.qualifications()).contains(IdentityReason.CROSS_SOURCE_EVIDENCE_NOT_SIMULTANEOUS,
                IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_NOT_VERIFIED);
        assertThat(principal(d, "u1").classification().operator()).isEqualTo(OperatorIndication.HUMAN_ASSOCIATED);
    }

    @Test
    void sharedIdentifierAmongCurrentPrincipalsIsAmbiguousForEveryClaimant() {
        // C-04 (two accounts of one person) and C-04B (a fraudulent duplicate) are the same observations.
        Derived d = run(standard(), employees("e1002"), List.of(
                user("u-ordinary", C, "employee_id", "e1002", "employee_number", "e1002"),
                user("u-admin", C, "employee_id", "e1002", "employee_number", "e1002")));
        for (String u : List.of("u-ordinary", "u-admin")) {
            Association a = association(d, u);
            assertThat(a.outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
            assertThat(a.reasons()).contains(IdentityReason.SHARED_IDENTIFIER);
            assertThat(a.identityId()).isNull();
            assertThat(a.candidates()).extracting(c -> c.anchor().nativeId()).containsExactly("e1002");
            assertThat(a.claimantGroups()).containsExactly(Results.ClaimantGroup.key(AD, IdentityId.of(HR, "hr.employee", "e1002")));
            assertThat(principal(d, u).classification().operator()).isNotEqualTo(OperatorIndication.HUMAN_ASSOCIATED);
        }
        assertThat(identity(d, "e1002").findings()).contains(IdentityReason.SHARED_IDENTIFIER_CONFLICT);
        // The claimants are listed once, in the shared group, not per principal.
        assertThat(d.claimantGroups()).singleElement().satisfies(g -> assertThat(g.claimants())
                .extracting(PrincipalRef::nativeId).containsExactly("u-admin", "u-ordinary"));
    }

    @Test
    void retiredClaimantDoesNotBlockItsReplacementButSeveralRetiredAreAmbiguous() {
        Derived d = run(standard(), employees("e1001"), List.of(
                user("u-current", C, "employee_id", "e1001"),
                user("u-retired-1", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN, "employee_id", "e1001"),
                user("u-retired-2", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN, "employee_id", "e1001")));
        assertThat(association(d, "u-current").outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
        assertThat(association(d, "u-current").reasons()).contains(IdentityReason.RETIRED_CLAIMANT_PRESENT);
        assertThat(association(d, "u-retired-1").outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
        assertThat(association(d, "u-retired-1").currency()).isEqualTo(EvidenceCurrency.HISTORICAL);
    }

    @Test
    void recreatedAccountIsConfirmedAndTheOldOneIsHistorical() {
        Derived d = run(standard(), employees("e1001"), List.of(
                user("u-old", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN, "employee_id", "e1001"),
                user("u-new", C, "employee_id", "e1001")));
        assertThat(association(d, "u-new").definitiveCurrent()).isTrue();
        Association old = association(d, "u-old");
        assertThat(old.outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
        assertThat(old.currency()).isEqualTo(EvidenceCurrency.HISTORICAL);
        assertThat(old.reasons()).contains(IdentityReason.CURRENT_CLAIMANT_PRESENT);
        assertThat(old.definitiveCurrent()).isFalse();
    }

    @Test
    void uncertainUnknownAndConcealedClaimantsStillBlock() {
        for (Applicability other : List.of(Applicability.UNCERTAIN, Applicability.UNKNOWN, Applicability.HISTORICAL_ONLY)) {
            Derived d = run(standard(), employees("e1002"), List.of(
                    user("u-clear", C, "employee_id", "e1002"),
                    user("u-other", other, "employee_id", "e1002")));
            assertThat(association(d, "u-clear").outcome()).as(other.name()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
            assertThat(association(d, "u-other").outcome()).as(other.name()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
        }
    }

    @Test
    void contradictingIdentifiersAreAmbiguousEvenWhenOnlyOneResolves() {
        Derived d = run(standard(), employees("e1004", "e1005"), List.of(
                user("u-disagree", C, "employee_id", "e1004", "employee_number", "e1005"),
                user("u-one-resolves", C, "employee_id", "e1004", "employee_number", "e9998")));
        Association both = association(d, "u-disagree");
        assertThat(both.outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
        assertThat(both.reasons()).contains(IdentityReason.IDENTIFIERS_DISAGREE);
        assertThat(both.candidates()).extracting(c -> c.value()).containsExactly("e1004", "e1005");
        Association one = association(d, "u-one-resolves");
        assertThat(one.outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
        assertThat(one.candidates()).extracting(c -> c.value()).containsExactly("e1004");
        assertThat(one.unresolvedValues()).containsExactly("e9998");
    }

    @Test
    void overlappingRulesCombineWithoutIgnoringAContradiction() {
        IdentityConfiguration rules = config(trusted("a-trusted", "employee_id"), candidate("b-candidate", "employee_number"));
        Derived d = run(rules, employees("e1001", "e1007", "e1008"), List.of(
                user("u-agree", C, "employee_id", "e1001", "employee_number", "e1001"),
                user("u-disagree", C, "employee_id", "e1007", "employee_number", "e1008")));
        assertThat(association(d, "u-agree").outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
        assertThat(association(d, "u-agree").basis()).containsExactly("a-trusted");
        assertThat(association(d, "u-disagree").reasons()).contains(IdentityReason.IDENTIFIERS_DISAGREE,
                IdentityReason.RULES_DISAGREE);
        // A candidate-only claim on the same identity is still a second blocking claimant of the source.
        Derived shared = run(rules, employees("e1001"), List.of(
                user("u-agree", C, "employee_id", "e1001", "employee_number", "e1001"),
                user("u-trusted-missing", C, "employee_number", "e1001")));
        assertThat(association(shared, "u-agree").outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
        assertThat(association(shared, "u-trusted-missing").outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);

        Derived alone = run(rules, employees("e1001"), List.of(user("u-trusted-missing", C, "employee_number", "e1001")));
        Association a = association(alone, "u-trusted-missing");
        assertThat(a.outcome()).isEqualTo(CorrelationOutcome.CANDIDATE);
        assertThat(a.reasons()).contains(IdentityReason.CANDIDATE_RULE, IdentityReason.TRUSTED_BINDING_WITHOUT_IDENTIFIER);
        assertThat(principal(alone, "u-trusted-missing").classification().operator()).isEqualTo(OperatorIndication.UNDETERMINED);
    }

    @Test
    void missingAndUnknownIdentifiersAreUnresolvedWithTheAuthoritativeSourceState() {
        Inputs failing = new Inputs(Optional.of(new CorrelationRules.SourceInfo(HR, "hr-csv", DiscoveryHealth.FAILING,
                IdentityConfidence.NOT_APPLICABLE)), Map.of(), employees("e1001"),
                List.of(user("u-none", C), user("u-unknown", C, "employee_id", "e9999")), Map.of(), Map.of());
        Derived d = CorrelationRules.correlate(failing, standard());
        assertThat(association(d, "u-none").reasons()).containsExactly(IdentityReason.NO_IDENTIFIER);
        assertThat(association(d, "u-unknown").reasons()).contains(IdentityReason.REFERENCES_UNKNOWN_IDENTITY,
                IdentityReason.AUTHORITATIVE_SOURCE_INCOMPLETE);
    }

    @Test
    void currencyFollowsTheProjectionAndTheIdentityGuards() {
        Derived uncertain = run(standard(), employees("e1001"), List.of(user("u", Applicability.UNCERTAIN, "employee_id", "e1001")));
        assertThat(association(uncertain, "u").currency()).isEqualTo(EvidenceCurrency.UNCERTAIN);
        assertThat(principal(uncertain, "u").classification().operator()).isEqualTo(OperatorIndication.HUMAN_ASSOCIATED);
        assertThat(principal(uncertain, "u").classification().currency()).isEqualTo(EvidenceCurrency.UNCERTAIN);

        Derived historicalAnchor = run(standard(), List.of(employee("e1001", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN)),
                List.of(user("u", C, "employee_id", "e1001")));
        assertThat(association(historicalAnchor, "u").currency()).isEqualTo(EvidenceCurrency.HISTORICAL);
        assertThat(identity(historicalAnchor, "e1001").findings()).contains(IdentityReason.ANCHOR_HISTORICAL);

        Inputs conflict = new Inputs(Optional.of(TestStates.hrInfo(IdentityConfidence.CONFLICTS_WITH_CONFIGURATION)),
                Map.of(AD, TestStates.adInfo(IdentityConfidence.CONFIRMED)), employees("e1001"),
                List.of(user("u", C, "employee_id", "e1001")), Map.of(), Map.of());
        Association guarded = association(CorrelationRules.correlate(conflict, standard()), "u");
        assertThat(guarded.currency()).isEqualTo(EvidenceCurrency.UNKNOWN);
        assertThat(guarded.reasons()).contains(IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_CONFLICT);
        assertThat(guarded.definitiveCurrent()).isFalse();
    }

    @Test
    void namesNeverCorrelateAndOtherPrincipalsAreClassifiedOnly() {
        Derived d = run(standard(), employees("e1009"), List.of(
                user("u-login", C, "sam_account_name", "jdoe1", "employee_id", "e1009"),
                obj("pg", "pg.role", "16400", C, "name", "jdoe1", "can_login", "true"),
                obj("pg", "pg.role", "16401", C, "name", "readers", "can_login", "false"),
                obj("k8s", "k8s.service-account", "uid-sa", C, "name", "batch"),
                obj("k8s", "k8s.binding-subject", "uid-b:1", C, "kind", "User", "name", "jdoe1"),
                obj("k8s", "k8s.binding-subject", "uid-b:2", C, "kind", "Group", "name", "admins"),
                obj(AD, "ad.computer", "c1", C, "managed_service_account", "true"),
                obj(AD, "ad.group", "g1", C)));
        assertThat(association(d, "u-login").identityId()).isEqualTo(IdentityId.of(HR, "hr.employee", "e1009"));
        assertThat(association(d, "16400").outcome()).isEqualTo(CorrelationOutcome.UNSUPPORTED);
        assertThat(association(d, "16400").reasons()).containsExactly(IdentityReason.NO_IDENTIFIER_EVIDENCE);
        assertThat(principal(d, "16400").classification().reasons()).contains(IdentityReason.ROLE_MAY_ALSO_ACT_AS_GROUP);
        assertThat(association(d, "16401").outcome()).isEqualTo(CorrelationOutcome.NOT_APPLICABLE);
        assertThat(principal(d, "uid-sa").classification().operator()).isEqualTo(OperatorIndication.NON_HUMAN_BY_NATIVE_TYPE);
        assertThat(principal(d, "uid-sa").classification().basis()).isEqualTo(ClassificationBasis.NATIVE_TYPE);
        assertThat(principal(d, "c1").classification().nativeKind()).isEqualTo(NativeKind.AD_MANAGED_SERVICE_ACCOUNT);
        assertThat(d.references()).extracting(p -> p.ref().nativeId()).containsExactly("uid-b:1", "uid-b:2");
        assertThat(association(d, "uid-b:2").outcome()).isEqualTo(CorrelationOutcome.NOT_APPLICABLE);
        assertThat(association(d, "g1").outcome()).isEqualTo(CorrelationOutcome.NOT_APPLICABLE);
        assertThat(d.principals()).allSatisfy(p -> assertThat(p.ownershipReasons())
                .containsExactly(IdentityReason.NO_OWNERSHIP_EVIDENCE_SOURCE));
    }

    @Test
    void withoutAnAuthoritativeSourceNothingIsCorrelatedOrManufactured() {
        Inputs none = new Inputs(Optional.empty(), Map.of(), List.of(), List.of(user("u", C, "employee_id", "e1001")),
                Map.of(), Map.of());
        Derived d = CorrelationRules.correlate(none, IdentityConfiguration.classificationOnly());
        assertThat(d.identities()).isEmpty();
        assertThat(association(d, "u").reasons()).containsExactly(IdentityReason.NO_AUTHORITATIVE_IDENTITY_SOURCE);
    }

    @Test
    void sameIdentityThroughTwoSourcesIsNotAConflict() {
        IdentityConfiguration two = config(trusted("domain-a", "employee_id"),
                new IdentityConfiguration.CorrelationRule("domain-b", true, true, "ad2", "ad.user", List.of("employee_id"),
                        HR, "PO decision", IdentityConfiguration.APPROVAL_SCOPE));
        Derived d = run(two, employees("e1001"), List.of(user("ua", C, "employee_id", "e1001"),
                obj("ad2", "ad.user", "ub", C, "employee_id", "e1001")));
        assertThat(association(d, "ua").outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
        assertThat(association(d, "ub").outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
        assertThat(identity(d, "e1001").findings()).contains(IdentityReason.PRINCIPALS_IN_MULTIPLE_SOURCES);
    }
}
