package io.identivyr.connector.spi;

import java.util.regex.Pattern;

/**
 * What a connector implementation is: its type (for example {@code hr-csv}) and version. Recorded as
 * provenance on every run.
 */
public record ConnectorDescriptor(String type, String version) {

    private static final Pattern TYPE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final Pattern VERSION = Pattern.compile("[0-9A-Za-z][0-9A-Za-z.+-]{0,63}");

    public ConnectorDescriptor {
        if (type == null || !TYPE.matcher(type).matches()) {
            throw new IllegalArgumentException("connector type must match " + TYPE.pattern());
        }
        if (version == null || !VERSION.matcher(version).matches()) {
            throw new IllegalArgumentException("connector version must match " + VERSION.pattern());
        }
    }
}
