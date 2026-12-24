package io.identivyr.app.accessverifier;

import io.identivyr.platform.security.ServiceIdentity;
import java.io.IOException;
import java.io.Reader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.DateTimeException;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The verifier's configuration, its own and nobody else's (ADR-054): a properties file without secrets, named by
 * {@code IDENTIVYR_VERIFIER_CONFIG}, and one file for each secret in {@code IDENTIVYR_VERIFIER_SECRETS_DIR} (default
 * {@value #DEFAULT_SECRETS_DIR}): {@code service_keystore_password}, {@code service_truststore_password} and
 * {@code kubernetes_token_<source>}.
 *
 * <pre>
 * core.endpoint=https://127.0.0.1:8443      core.identity=spiffe://identivyr.lab/core
 * tls.keystore=/abs/verifier.p12            tls.truststore=/abs/truststore.p12
 * cluster.k8s-lab.uid=...                   the UID of kube-system, for the source k8s-lab
 * cluster.k8s-lab.api-server=https://127.0.0.1:6443      cluster.k8s-lab.ca-file=/abs/cluster-ca.pem
 * verifier.attempts=5                       how often a "yes" is asked, 1 to 20 (optional)
 * verifier.pause=PT2S                       between two times, 0 to 30 s (optional)
 * verifier.timeout=PT10S                    of one request, 1 to 60 s (optional)
 * </pre>
 */
record VerifierConfiguration(URI core, String coreIdentity, Path keystore, Path truststore, Map<String, Cluster> clusters, int attempts,
        Duration pause, Duration timeout, Path secrets) {

    static final String DEFAULT_SECRETS_DIR = "/run/secrets/identivyr-verifier";
    private static final Pattern CLUSTER = Pattern.compile("cluster\\.([a-z][a-z0-9-]{0,62})\\.(uid|api-server|ca-file)");
    private static final Pattern UID = Pattern.compile("[0-9A-Za-z][0-9A-Za-z-]{0,63}");

    record Cluster(String uid, URI apiServer, Path caFile) {
    }

    /** @throws IllegalArgumentException naming what is wrong, never a value */
    static VerifierConfiguration load(Map<String, String> environment) throws IOException {
        String file = environment.get("IDENTIVYR_VERIFIER_CONFIG");
        if (file == null) {
            throw new IllegalArgumentException("IDENTIVYR_VERIFIER_CONFIG is not set");
        }
        Properties p = new Properties();
        try (Reader in = Files.newBufferedReader(Path.of(file), StandardCharsets.UTF_8)) {
            p.load(in);
        } catch (IOException e) {
            throw new IOException("cannot read the configuration file");
        }
        Map<String, Cluster> clusters = new HashMap<>();
        for (String name : p.stringPropertyNames()) {
            Matcher m = CLUSTER.matcher(name);
            if (m.matches()) {
                String prefix = "cluster." + m.group(1) + ".";
                String uid = required(p, prefix + "uid");
                if (!UID.matcher(uid).matches()) {
                    throw new IllegalArgumentException(prefix + "uid is not valid");
                }
                clusters.put(m.group(1), new Cluster(uid, uri(p, prefix + "api-server"), Path.of(required(p, prefix + "ca-file"))));
            } else if (name.startsWith("cluster.")) {
                throw new IllegalArgumentException("unknown configuration property for a cluster");
            }
        }
        if (clusters.isEmpty()) {
            throw new IllegalArgumentException("no cluster is configured");
        }
        int attempts;
        try {
            attempts = Integer.parseInt(p.getProperty("verifier.attempts", "5").strip());
        } catch (NumberFormatException e) {
            attempts = 0;
        }
        if (attempts < 1 || attempts > 20) {
            throw new IllegalArgumentException("verifier.attempts must be between 1 and 20");
        }
        return new VerifierConfiguration(uri(p, "core.endpoint"), ServiceIdentity.require(required(p, "core.identity")),
                Path.of(required(p, "tls.keystore")), Path.of(required(p, "tls.truststore")), Map.copyOf(clusters), attempts,
                duration(p, "verifier.pause", "PT2S", Duration.ZERO, Duration.ofSeconds(30)),
                duration(p, "verifier.timeout", "PT10S", Duration.ofSeconds(1), Duration.ofSeconds(60)),
                Path.of(environment.getOrDefault("IDENTIVYR_VERIFIER_SECRETS_DIR", DEFAULT_SECRETS_DIR)));
    }

    String secret(String name) throws IOException {
        String value;
        try {
            value = Files.readString(secrets.resolve(name), StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            throw new IOException("cannot read the secret file " + name);
        }
        if (value.isEmpty()) {
            throw new IOException("the secret file " + name + " is empty");
        }
        return value;
    }

    private static URI uri(Properties p, String name) {
        try {
            return URI.create(required(p, name));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(name + " is missing or not a URL");
        }
    }

    private static Duration duration(Properties p, String name, String otherwise, Duration min, Duration max) {
        try {
            Duration value = Duration.parse(p.getProperty(name, otherwise).strip());
            if (value.compareTo(min) >= 0 && value.compareTo(max) <= 0) {
                return value;
            }
        } catch (DateTimeException e) {
            // refused below
        }
        throw new IllegalArgumentException(name + " must be between " + min + " and " + max);
    }

    private static String required(Properties p, String name) {
        String value = p.getProperty(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("missing configuration property " + name);
        }
        return value.strip();
    }
}
