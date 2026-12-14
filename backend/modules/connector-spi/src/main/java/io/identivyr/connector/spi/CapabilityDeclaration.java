package io.identivyr.connector.spi;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/**
 * A connector's declaration of every {@link Capability}: total by construction, so an omitted
 * capability is an error, never an implicit "supported" or "unsupported".
 */
public record CapabilityDeclaration(Map<Capability, Support> declared) {

    public CapabilityDeclaration {
        if (declared == null) {
            throw new IllegalArgumentException("capabilities are required");
        }
        EnumMap<Capability, Support> copy = new EnumMap<>(Capability.class);
        declared.forEach((capability, support) -> {
            if (capability == null || support == null) {
                throw new IllegalArgumentException("capability declarations must not hold nulls");
            }
            copy.put(capability, support);
        });
        for (Capability capability : Capability.values()) {
            if (!copy.containsKey(capability)) {
                throw new IllegalArgumentException("capability " + capability + " is not declared");
            }
        }
        if (!copy.get(Capability.FULL_DISCOVERY).usable()) {
            throw new IllegalArgumentException("every connector must support full discovery");
        }
        declared = Collections.unmodifiableMap(copy);
    }

    public Support of(Capability capability) {
        return declared.get(capability);
    }

    public boolean usable(Capability capability) {
        return declared.get(capability).usable();
    }
}
