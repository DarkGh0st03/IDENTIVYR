package io.identivyr.app.core.remediation;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/** The findings that a remediation can answer. Implemented by whoever stores the findings; read-only. */
@FunctionalInterface
public interface RemediableFindings {

    /**
     * An open finding about one RoleBinding.
     *
     * @param key the governance key of the finding
     * @param condition what the rule says about the binding, for example {@code NOT_DECLARED}
     * @param source the source system that observes the cluster
     * @param bindingUid the RoleBinding. What it says is read again from the observation, not taken from the finding
     * @param subjects whom the binding named when the rule judged it, each as {@code kind/namespace/name}. The rest of a
     *     RoleBinding never changes; if these did, the judgement is about something else
     */
    record RemediableFinding(String key, String condition, String source, String bindingUid, Set<String> subjects) {
        public RemediableFinding {
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(condition, "condition");
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(bindingUid, "bindingUid");
            subjects = Set.copyOf(subjects);
        }
    }

    /** The finding, if it is open now and deleting the RoleBinding would correct it. */
    Optional<RemediableFinding> open(String key);
}
