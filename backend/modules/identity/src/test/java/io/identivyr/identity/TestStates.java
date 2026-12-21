package io.identivyr.identity;

import io.identivyr.identity.CorrelationRules.Inputs;
import io.identivyr.identity.CorrelationRules.SourceInfo;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Builders of projected states and configurations for the identity module's unit tests. */
final class TestStates {

    static final Instant T = Instant.parse("2026-12-15T08:00:00Z");
    static final UUID RUN = UUID.fromString("00000000-0000-0000-0000-000000000001");
    static final String HR = "hr";
    static final String AD = "ad";

    private TestStates() {
    }

    static ObjectState obj(String source, String type, String id, Applicability a, String... facts) {
        Map<String, String> f = new LinkedHashMap<>();
        for (int i = 0; i + 1 < facts.length; i += 2) {
            f.put(facts[i], facts[i + 1]);
        }
        return new ObjectState(source, type, id, "p", a, List.of(), "present", new FactVersion(1, RUN, RUN, T, f),
                new LatestObservation(RUN, RUN, T, T, List.of()), RUN, T, null, null, IdentityConfidence.NOT_APPLICABLE);
    }

    static ObjectState employee(String number, Applicability a, String... facts) {
        List<String> f = new ArrayList<>(List.of("employment_status", "active", "hire_date", "2020-01-01"));
        f.addAll(List.of(facts));
        return obj(HR, "hr.employee", number, a, f.toArray(String[]::new));
    }

    static ObjectState user(String id, Applicability a, String... facts) {
        return obj(AD, "ad.user", id, a, facts);
    }

    static CorrelationRule trusted(String id, String... attributes) {
        return new CorrelationRule(id, true, true, AD, "ad.user", List.of(attributes), HR, "PO decision 2026-12-15 (R02)",
                IdentityConfiguration.APPROVAL_SCOPE);
    }

    static CorrelationRule candidate(String id, String... attributes) {
        return new CorrelationRule(id, true, false, AD, "ad.user", List.of(attributes), HR, null, null);
    }

    static IdentityConfiguration config(CorrelationRule... rules) {
        return new IdentityConfiguration(Optional.of(HR), true, List.of(rules), EvaluationBounds.laboratory());
    }

    static IdentityConfiguration standard() {
        return config(trusted("ad-employee-identifier", "employee_id", "employee_number"));
    }

    static SourceInfo hrInfo(IdentityConfidence c) {
        return new SourceInfo(HR, "hr-csv", DiscoveryHealth.SUCCEEDING, c);
    }

    static SourceInfo adInfo(IdentityConfidence c) {
        return new SourceInfo(AD, "active-directory", DiscoveryHealth.SUCCEEDING, c);
    }

    static Inputs inputs(List<ObjectState> anchors, List<ObjectState> principals) {
        return new Inputs(Optional.of(hrInfo(IdentityConfidence.NOT_APPLICABLE)),
                Map.of(AD, adInfo(IdentityConfidence.CONFIRMED)), anchors, principals, Map.of(), Map.of());
    }

    static List<ObjectState> employees(String... numbers) {
        List<ObjectState> out = new ArrayList<>();
        for (String n : numbers) {
            out.add(employee(n, Applicability.CONTEMPORARY));
        }
        return out;
    }
}
