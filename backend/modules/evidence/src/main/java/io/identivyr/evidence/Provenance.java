package io.identivyr.evidence;

import java.util.regex.Pattern;

/**
 * Where an event was produced (DR-004).
 *
 * @param component the IDENTIVYR runtime that recorded the event, for example {@code identivyr-core}
 * @param channel how the action reached that runtime, for example {@code admin-api}; for future
 *     evidence, the observation channel (connector, verifier) that produced it
 */
public record Provenance(String component, String channel) {

    private static final Pattern COMPONENT = Pattern.compile("[a-z][a-z0-9-]{0,63}");
    private static final Pattern CHANNEL = Pattern.compile("[a-z][a-z0-9_.:-]{0,127}");

    public Provenance {
        Text.requireMatch(component, COMPONENT, "provenance component");
        Text.requireMatch(channel, CHANNEL, "provenance channel");
    }
}
