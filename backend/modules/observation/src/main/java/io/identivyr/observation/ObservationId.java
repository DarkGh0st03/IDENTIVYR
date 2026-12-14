package io.identivyr.observation;

import java.util.UUID;

/** Identifier of one observation (one object or relationship as seen once, in one run). */
public record ObservationId(UUID value) {

    public ObservationId {
        Checks.present(value, "observation id");
    }

    public static ObservationId random() {
        return new ObservationId(UUID.randomUUID());
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
