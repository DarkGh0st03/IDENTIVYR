package io.identivyr.app.core.identity;

import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration of the identity derivation (M1.4c, ADR-043), under {@code identivyr.identity}. Nothing is
 * configured by default: evaluations are then classification-only. Validated at startup by
 * {@link IdentityConfiguration}; an invalid configuration stops the core.
 *
 * @param authoritativeSource the authoritative identity source (an {@code hr-csv} source)
 * @param laboratory whether this core is the controlled synthetic laboratory (required for a trusted binding)
 * @param rules correlation rules (disabled unless {@code enabled: true})
 * @param bounds evaluation bounds; the defaults are laboratory configuration limits
 * @param api the bounds of the administrative API
 */
@ConfigurationProperties("identivyr.identity")
public record IdentityProperties(String authoritativeSource, Boolean laboratory, List<Rule> rules, Bounds bounds, Api api) {

    public IdentityProperties {
        rules = rules == null ? List.of() : List.copyOf(rules);
        bounds = bounds == null ? new Bounds(null, null, null, null, null, null, null, null, null, null) : bounds;
        api = api == null ? new Api(null, null, null) : api;
    }

    /** The validated configuration for the batch command. */
    public IdentityConfiguration configuration() {
        return configuration(bounds.toBounds(bounds.maxEvaluationTime()));
    }

    /** The validated configuration for the administrative API: its own time bound. */
    public IdentityConfiguration apiConfiguration() {
        return configuration(bounds.toBounds(api.maxEvaluationTime()));
    }

    private IdentityConfiguration configuration(EvaluationBounds b) {
        String auth = authoritativeSource == null || authoritativeSource.isBlank() ? null : authoritativeSource;
        List<CorrelationRule> rs = rules.stream().map(Rule::toRule).toList();
        return new IdentityConfiguration(Optional.ofNullable(auth), Boolean.TRUE.equals(laboratory), rs, b);
    }

    /** One correlation rule; see {@link CorrelationRule}. */
    public record Rule(String id, Boolean enabled, Boolean trusted, String source, String principalType,
            List<String> attributes, String authoritativeSource, String approval, String approvalScope) {

        CorrelationRule toRule() {
            return new CorrelationRule(id, Boolean.TRUE.equals(enabled), Boolean.TRUE.equals(trusted), source, principalType,
                    attributes, authoritativeSource, approval, approvalScope);
        }
    }

    /** Evaluation bounds; unset values take the laboratory limits. */
    public record Bounds(Integer maxSources, Long maxObjectsScanned, Long maxRelationshipsScanned, Integer maxAnchors,
            Integer maxPrincipals, Integer maxClaims, Integer maxResultEntries, Integer maxNestedEntries,
            Duration maxEvaluationTime, Integer pageSize) {

        EvaluationBounds toBounds(Duration time) {
            EvaluationBounds lab = EvaluationBounds.laboratory();
            return new EvaluationBounds(or(maxSources, lab.maxSources()), or(maxObjectsScanned, lab.maxObjectsScanned()),
                    or(maxRelationshipsScanned, lab.maxRelationshipsScanned()), or(maxAnchors, lab.maxAnchors()),
                    or(maxPrincipals, lab.maxPrincipals()), or(maxClaims, lab.maxClaims()),
                    or(maxResultEntries, lab.maxResultEntries()), or(maxNestedEntries, lab.maxNestedEntries()),
                    time == null ? lab.maxEvaluationTime() : time,
                    or(pageSize, lab.pageSize()));
        }

        private static <T> T or(T value, T fallback) {
            return value == null ? fallback : value;
        }
    }

    /**
     * Bounds of the administrative API.
     *
     * @param maxEvaluationTime the time bound of one API evaluation (default 30 s)
     * @param maxConcurrentEvaluations API evaluations running at once; excess requests are refused (default 2)
     * @param maxListingEntries entries of the inventory listing beyond which it is refused (default 5000)
     */
    public record Api(Duration maxEvaluationTime, Integer maxConcurrentEvaluations, Integer maxListingEntries) {

        public Api {
            maxEvaluationTime = maxEvaluationTime == null ? Duration.ofSeconds(30) : maxEvaluationTime;
            maxConcurrentEvaluations = maxConcurrentEvaluations == null ? 2 : maxConcurrentEvaluations;
            maxListingEntries = maxListingEntries == null ? 5000 : maxListingEntries;
            if (maxConcurrentEvaluations < 1 || maxConcurrentEvaluations > 16) {
                throw new IllegalArgumentException("identivyr.identity.api.max-concurrent-evaluations must be between 1 and 16");
            }
            if (maxListingEntries < 1) {
                throw new IllegalArgumentException("identivyr.identity.api.max-listing-entries must be positive");
            }
        }
    }
}
