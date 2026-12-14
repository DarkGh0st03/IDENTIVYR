package io.identivyr.observation;

import java.util.UUID;

/** Identifier of one discovery run, chosen by the read plane when the run starts. */
public record RunId(UUID value) {

    public RunId {
        Checks.present(value, "run id");
    }

    public static RunId random() {
        return new RunId(UUID.randomUUID());
    }

    public static RunId parse(String value) {
        try {
            return new RunId(UUID.fromString(Checks.text(value, "run id", 36)));
        } catch (IllegalArgumentException e) {
            throw new InvalidObservationException("run id must be a UUID");
        }
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
