package io.identivyr.governance;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * One evaluation of every rule: the findings, what was said about every object, and what both depended on. The
 * same declarations and facts give an equal value, whatever the order they were given in.
 */
public record Evaluation(Instant evaluatedAt, String rulesVersion, String declarationsId, int declarationsVersion,
        String declarationsDigest, String projectionConfigurationDigest, Map<String, String> epochs,
        List<Finding> findings, List<Assessment> assessments) {

    public Evaluation {
        findings = List.copyOf(findings);
        assessments = List.copyOf(assessments);
    }
}
