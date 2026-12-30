package io.identivyr.platform.security.requests;

import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * How often each of many may do something: some at once, then so many a second (a token bucket for each key).
 *
 * <p>The memory is bounded, whoever asks. Only keys that have used nothing lately are forgotten, so filling the table gives
 * nobody a new start; while it is full of others, those who come new share one allowance.
 */
final class Allowances {

    static final int MAX_KEYS = 10_000;
    private static final long SECOND = 1_000_000_000L;
    private static final long MINUTE = 60 * SECOND;

    /** What one key can still do, at a moment. */
    private static final class Left {
        double number;
        long at;

        Left(double number, long at) {
            this.number = number;
            this.at = at;
        }
    }

    private final double perSecond;
    private final int atOnce;
    private final int maxKeys;
    private final LongSupplier nanos;
    private final Map<Object, Left> keys = new HashMap<>();
    private final Left shared;
    private long cleaned;

    Allowances(double perSecond, int atOnce, int maxKeys, LongSupplier nanos) {
        this.perSecond = perSecond;
        this.atOnce = atOnce;
        this.maxKeys = maxKeys;
        this.nanos = nanos;
        this.cleaned = nanos.getAsLong() - SECOND;
        this.shared = new Left(atOnce, nanos.getAsLong());
    }

    /** 0 if this one is allowed, and then it is counted; otherwise after how many seconds, at least 1, to come back. */
    synchronized long take(Object key) {
        long now = nanos.getAsLong();
        if (now - cleaned >= MINUTE) {
            clean(now); // an address or a person is not kept longer than the count needs
        }
        Left left = keys.get(key);
        if (left == null) {
            // The search costs as much as the table is long: once a second at most, or whoever fills it makes everybody pay.
            if (keys.size() >= maxKeys && now - cleaned >= SECOND) {
                clean(now);
            }
            if (keys.size() < maxKeys) {
                left = new Left(atOnce, now);
                keys.put(key, left);
            } else {
                left = shared;
            }
        }
        left.number = now(left, now);
        left.at = now;
        if (left.number < 1) {
            return Math.max(1, (long) Math.ceil((1 - left.number) / perSecond));
        }
        left.number--;
        return 0;
    }

    private void clean(long now) {
        cleaned = now;
        keys.values().removeIf(l -> now(l, now) >= atOnce);
    }

    private double now(Left left, long now) {
        return Math.min(atOnce, left.number + (now - left.at) * perSecond / SECOND);
    }

    synchronized int size() {
        return keys.size();
    }
}
