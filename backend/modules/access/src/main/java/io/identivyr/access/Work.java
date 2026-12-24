package io.identivyr.access;

/**
 * How many steps several evaluations of one question may take together: what each evaluator counts for its own bound, summed,
 * and more for what takes much longer than a comparison.
 * It is a number of steps and never a time, so the same facts give the same answer. For one question and one thread.
 */
public final class Work {

    /** The common limit is spent. The evaluation it interrupted has no answer: not UNKNOWN, not DENIED. */
    public static final class ExhaustedException extends RuntimeException {

        private ExhaustedException() {
            super("the work for this question is spent", null, false, false);
        }
    }

    private long left;

    private Work(long left) {
        this.left = left;
    }

    public static Work atMost(long steps) {
        if (steps < 1) {
            throw new IllegalArgumentException("the bound of the work must be positive");
        }
        return new Work(steps);
    }

    /** For a single evaluation, which has a bound of its own. */
    public static Work unlimited() {
        return new Work(Long.MAX_VALUE);
    }

    /** @throws ExhaustedException if no step is left, now and from then on */
    public void step() {
        steps(1);
    }

    /** For something that costs about as much as so many steps. If they are not all left, none is. */
    public void steps(int count) {
        if (left < count) {
            left = 0;
            throw new ExhaustedException();
        }
        left -= count;
    }
}
