package io.identivyr.governance;

import io.identivyr.access.Reason;
import java.time.Instant;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * What the observations allow to say about one object or link, and which observation says it (ADR-051 §3).
 *
 * @param partition the coverage partition it was read in; null if none was recorded
 * @param reasons why it is not {@link Standing#CURRENT}, and notes that travel with it if it is
 * @param runId the run that last observed it, with {@code observationId}
 * @param since when the core received the start of that run: the age is counted from here
 */
public record Observed(String partition, Standing standing, Set<Reason> reasons, UUID runId, UUID observationId,
        Instant since, Age age) {

    /** The five states of the projection (ADR-042 §9), one for one. Only {@link #CURRENT} supports a conclusion alone. */
    public enum Standing {
        /** Observed by the latest evidence, complete, consistent and fresh. */
        CURRENT,
        /** Observed by the latest evidence, with a reservation that {@code reasons} name. */
        QUALIFIED,
        /** Observed once; whether it is still so is not known. */
        UNKNOWN,
        /** Not found by a complete and eligible run. It says nothing about later runs. */
        NOT_OBSERVED,
        /** Outside what is observed today. */
        OUT_OF_SCOPE
    }

    public enum Age { FRESH, STALE, UNDETERMINED }

    public Observed {
        Objects.requireNonNull(standing, "standing");
        reasons = Collections.unmodifiableSet(new TreeSet<>(reasons));
        Objects.requireNonNull(runId, "run");
        Objects.requireNonNull(observationId, "observation");
        Objects.requireNonNull(since, "since");
        Objects.requireNonNull(age, "age");
        if (standing == Standing.CURRENT && age != Age.FRESH) {
            throw new IllegalArgumentException("an observation that is not fresh is not current");
        }
    }

    boolean current() {
        return standing == Standing.CURRENT;
    }
}
