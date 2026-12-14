package io.identivyr.observation;

import java.util.List;

/**
 * When a run may record that something it did not observe was "not observed in a complete run"
 * (ADR-037, M1.1 conservative policy; amended in M1.2 for coverage boundaries and per-entry
 * consistency).
 *
 * <p>A negative observation is never proof of deletion. It states only that an eligible run of an
 * equivalent boundary looked for the whole of a type in a partition and did not see a previously
 * observed object or relationship there. A coverage entry (partition and type) is eligible only if
 * all of the following hold:
 *
 * <ul>
 *   <li><b>Full</b> discovery: an incremental run reports changes after a cursor, and its silence about
 *       an object says nothing about it (E-02a: deletions are invisible to the tested incremental
 *       reader).
 *   <li><b>Complete outcome</b>: every entry of the run's boundary is complete or explicitly
 *       unsupported. A partial or failed run concludes nothing from what it did not see, not even for an
 *       entry it covered completely: whether independently complete coverage within an otherwise
 *       partial run is enough needs a semantic model of independence that is not in place.
 *   <li><b>The entry is complete</b>: an unsupported entry was not looked at.
 *   <li><b>The entry's consistency is sufficient</b>: {@link ConsistencyClass#POINT_IN_TIME} or
 *       {@link ConsistencyClass#BRACKETED}. A {@link ConsistencyClass#FUZZY} entry may have missed an
 *       object that was moved, renamed or recreated while it read, so its gaps are not evidence.
 *       {@code BRACKETED} is <em>not</em> an atomic snapshot: it states that the source's change marker
 *       did not move across the read, at the marker's granularity and over the entry the marker covers.
 *       {@code POINT_IN_TIME} for one entry (a Kubernetes list at one resource version) says nothing
 *       about another entry: an entry that combines collections (a resolved reference) is FUZZY.
 * </ul>
 *
 * <p>Further conditions depend on stored history and are enforced by the store: only objects and
 * relationships last observed in the <b>same partition</b> by a run of the <b>same connector instance
 * and connector type</b>, an <b>equal coverage boundary</b> (canonical form: source, partitions, types
 * and filters) and the <b>same observed source identity</b> may be marked. A run with another
 * namespace set, another cluster (another source identity) or another source partition is never
 * equivalent. Runs recorded before the boundary existed (migration V3) are equivalent to none.
 */
public final class NegativeObservationPolicy {

    /** Whether an entry or run may record negative observations, and if not, why not. */
    public enum Eligibility {

        ELIGIBLE("eligible"),
        INCREMENTAL_RUN("incremental-run"),
        INCOMPLETE_RUN("incomplete-run"),
        INSUFFICIENT_CONSISTENCY("insufficient-consistency"),
        ENTRY_NOT_COMPLETE("entry-not-complete");

        private final String code;

        Eligibility(String code) {
            this.code = code;
        }

        /** A stable code for logs. */
        public String code() {
            return code;
        }
    }

    private NegativeObservationPolicy() {
    }

    /** The run-level conditions, for a run whose entries all have the given consistency. */
    public static Eligibility assess(DiscoveryMode mode, RunOutcome outcome, ConsistencyClass consistency) {
        Checks.present(mode, "discovery mode");
        Checks.present(outcome, "outcome");
        Checks.present(consistency, "consistency class");
        if (mode != DiscoveryMode.FULL) {
            return Eligibility.INCREMENTAL_RUN;
        }
        if (outcome != RunOutcome.COMPLETE) {
            return Eligibility.INCOMPLETE_RUN;
        }
        if (consistency == ConsistencyClass.FUZZY) {
            return Eligibility.INSUFFICIENT_CONSISTENCY;
        }
        return Eligibility.ELIGIBLE;
    }

    /** Whether one coverage entry of a run may record negative observations. */
    public static Eligibility assess(DiscoveryMode mode, RunOutcome outcome, Coverage entry) {
        Checks.present(entry, "coverage entry");
        Eligibility run = assess(mode, outcome, entry.consistency());
        if (run == Eligibility.INCREMENTAL_RUN || run == Eligibility.INCOMPLETE_RUN) {
            return run;
        }
        if (entry.status() != CoverageStatus.COMPLETE) {
            return Eligibility.ENTRY_NOT_COMPLETE;
        }
        return run;
    }

    /**
     * A summary for logs: {@link Eligibility#ELIGIBLE} if at least one entry is, otherwise the reason
     * that applies to the whole run or, failing that, to the entries.
     */
    public static Eligibility summarize(DiscoveryMode mode, RunOutcome outcome, List<Coverage> coverage) {
        Eligibility result = null;
        for (Coverage entry : coverage) {
            Eligibility e = assess(mode, outcome, entry);
            if (e == Eligibility.ELIGIBLE) {
                return e;
            }
            if (result == null || e.ordinal() < result.ordinal()) {
                result = e;
            }
        }
        return result == null ? Eligibility.INCOMPLETE_RUN : result;
    }
}
