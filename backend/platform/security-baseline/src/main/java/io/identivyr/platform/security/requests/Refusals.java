package io.identivyr.platform.security.requests;

import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.platform.security.metrics.Metrics.Label;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;
import java.util.TreeMap;
import java.util.function.LongSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * What was refused for being too much: a measure, and a line in the log at most once a minute. Never in the ledger, which
 * somebody could fill so, and never with an address or a name.
 */
final class Refusals {

    enum Reason {
        /** One address, without a sign-in. */
        ADDRESS,
        /** One person. */
        PERSON,
        /** One person who keeps asking for what they are not allowed. */
        NOT_ALLOWED,
        /** A person who has one stop running and one waiting. */
        STOP,
        /** Too many at the same time. */
        AT_ONCE,
        /** Too many sign-ins that end at the same time. */
        SIGN_IN,
        PROBE,
        /** Connections closed to make room for new ones of the same address. */
        CONNECTION;

        String label() {
            return name().toLowerCase(Locale.ROOT).replace('_', '-');
        }
    }

    private static final Logger LOG = LoggerFactory.getLogger(Refusals.class);
    private static final long MINUTE = 60_000_000_000L;

    private final LongSupplier nanos;
    private final Map<Reason, Long> total = new EnumMap<>(Reason.class);
    private final Map<Reason, Long> unsaid = new EnumMap<>(Reason.class);
    private Long said;

    Refusals(Metrics metrics, LongSupplier nanos) {
        this.nanos = nanos;
        metrics.counter("identivyr_requests_refused_total", "Requests refused, and connections closed, for being too many.",
                Label.of("reason", Arrays.stream(Reason.values()).map(Reason::label).toArray(String[]::new)), this::totals);
    }

    synchronized void add(Reason reason) {
        total.merge(reason, 1L, Long::sum);
        unsaid.merge(reason, 1L, Long::sum);
        long now = nanos.getAsLong();
        if (said == null || now - said >= MINUTE) {
            said = now;
            StringJoiner numbers = new StringJoiner(", ");
            unsaid.forEach((r, number) -> numbers.add(r.label() + " " + number));
            unsaid.clear();
            LOG.warn("Requests refused for being too many since the last such line: {}", numbers);
        }
    }

    private synchronized Map<String, Long> totals() {
        Map<String, Long> found = new TreeMap<>();
        total.forEach((reason, number) -> found.put(reason.label(), number));
        return found;
    }
}
