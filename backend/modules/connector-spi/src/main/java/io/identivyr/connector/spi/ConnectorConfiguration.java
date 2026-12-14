package io.identivyr.connector.spi;

import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.SecretValuePolicy;
import io.identivyr.observation.SourceSystemKey;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Configuration of one connector instance: which source system it observes, and non-secret settings
 * (paths, base names, page sizes).
 *
 * <p>Settings never hold credentials: a setting whose name denotes a secret is refused. A connector
 * that needs a credential receives it from the read plane's per-target credential store by
 * reference, at the point of use, and the credential never leaves the read plane (no target
 * credential reaches the core).
 */
public record ConnectorConfiguration(ConnectorInstanceId instance, SourceSystemKey source, Map<String, String> settings) {

    public ConnectorConfiguration {
        if (instance == null || source == null || settings == null) {
            throw new IllegalArgumentException("connector instance, source system and settings are required");
        }
        settings.forEach((name, value) -> {
            if (name == null || value == null) {
                throw new IllegalArgumentException("connector settings must not hold nulls");
            }
            if (SecretValuePolicy.isSecretName(name)) {
                throw new IllegalArgumentException("connector setting " + name
                        + " denotes a secret; credentials are passed by reference, never as settings");
            }
        });
        settings = Collections.unmodifiableSortedMap(new TreeMap<>(settings));
    }

    public Optional<String> setting(String name) {
        return Optional.ofNullable(settings.get(name));
    }

    public String requiredSetting(String name) throws ConnectorException {
        return setting(name).orElseThrow(() -> ConnectorException.configuration("setting.missing"));
    }

    @Override
    public String toString() {
        return "ConnectorConfiguration[" + instance + " observes " + source + ", settings " + settings.keySet() + "]";
    }
}
