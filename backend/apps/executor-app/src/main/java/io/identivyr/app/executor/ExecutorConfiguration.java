package io.identivyr.app.executor;

import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.platform.security.ServiceIdentity;
import java.io.IOException;
import java.io.Reader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The executor's configuration: a properties file without secrets, named by {@code IDENTIVYR_EXECUTOR_CONFIG}, and
 * one file for each secret in {@code IDENTIVYR_EXECUTOR_SECRETS_DIR} (default {@value #DEFAULT_SECRETS_DIR}).
 *
 * <pre>
 * executor.identity=spiffe://identivyr.lab/executor/kubernetes
 * executor.halt-file=/abs/halt            while it exists, or cannot be looked for, nothing new is started
 * executor.max-attempts=3                 1 to 10 (optional)
 * executor.quiet-period=PT75S             see {@link Executor} (optional, not below kubernetes.timeout)
 * ledger.url=jdbc:postgresql://127.0.0.1:15434/identivyr_executor
 * authority.endpoint=https://127.0.0.1:8444       authority.identity=spiffe://identivyr.lab/approval-authority
 * authority.key.grant-1=/abs/grant-1.pem          the authority's public keys (PEM), by key identifier
 * tls.keystore=/abs/executor.p12                  tls.truststore=/abs/executor-truststore.p12
 * kubernetes.api-server=https://127.0.0.1:6443    kubernetes.ca-file=/abs/cluster-ca.pem
 * kubernetes.namespaces=payments,orders           the covered namespaces
 * kubernetes.protected-namespaces=platform        where IDENTIVYR runs, if not in identivyr* (optional)
 * authority.timeout=PT10S  kubernetes.timeout=PT10S      (optional)
 * </pre>
 */
record ExecutorConfiguration(String identity, Path haltFile, int maxAttempts, Duration quietPeriod, String ledgerUrl,
        URI authorityEndpoint, String authorityIdentity, Map<String, PublicKey> authorityKeys, Duration authorityTimeout,
        Path keystore, Path truststore, URI apiServer, Path clusterCa, TargetRules rules, Duration targetTimeout, Path secrets) {

    static final String KEYSTORE_PASSWORD = "service_keystore_password";
    static final String TRUSTSTORE_PASSWORD = "service_truststore_password";
    static final String KUBERNETES_TOKEN = "kubernetes_token";
    static final String LEDGER_PASSWORD = "executor_db_password";
    static final String DEFAULT_SECRETS_DIR = "/run/secrets/identivyr-executor";
    private static final String KEY_PREFIX = "authority.key.";
    private static final Set<String> KNOWN = Set.of("executor.identity", "executor.halt-file", "executor.max-attempts", "executor.quiet-period",
            "ledger.url", "authority.endpoint", "authority.identity", "authority.timeout", "tls.keystore", "tls.truststore",
            "kubernetes.api-server", "kubernetes.ca-file", "kubernetes.namespaces", "kubernetes.protected-namespaces", "kubernetes.timeout");

    /** @throws IllegalArgumentException naming what is wrong, never a value */
    static ExecutorConfiguration load(Map<String, String> environment) throws IOException, GeneralSecurityException {
        String file = environment.get("IDENTIVYR_EXECUTOR_CONFIG");
        if (file == null) {
            throw new IllegalArgumentException("IDENTIVYR_EXECUTOR_CONFIG is not set");
        }
        for (String name : environment.keySet()) { // The authority's are its own: the two may share an environment.
            if (name.startsWith("IDENTIVYR_") && name.contains("PROTECT") && !name.startsWith("IDENTIVYR_AUTHORITY_")) {
                throw new IllegalArgumentException("unknown variable " + name + ": write kubernetes.protected-namespaces in the configuration file");
            }
        }
        Properties p = new Properties() {
            @Override
            public synchronized Object put(Object name, Object value) {
                if (containsKey(name)) { // Only the last one would count, and what the first protects would not be protected.
                    throw new IllegalArgumentException("configuration property " + name + " is written twice");
                }
                return super.put(name, value);
            }
        };
        try (Reader in = Files.newBufferedReader(Path.of(file), StandardCharsets.UTF_8)) {
            p.load(in);
        }
        Map<String, PublicKey> keys = new HashMap<>();
        for (String name : p.stringPropertyNames()) {
            if (name.startsWith(KEY_PREFIX)) {
                keys.put(name.substring(KEY_PREFIX.length()), publicKey(Path.of(required(p, name))));
            } else if (!KNOWN.contains(name)) { // Ignored, it would protect nothing.
                throw new IllegalArgumentException("unknown configuration property " + name);
            }
        }
        Set<String> namespaces = list(required(p, "kubernetes.namespaces"));
        Set<String> protectedNamespaces = p.containsKey("kubernetes.protected-namespaces")
                ? list(required(p, "kubernetes.protected-namespaces")) : Set.of();
        int maxAttempts = Integer.parseInt(p.getProperty("executor.max-attempts", "3"));
        Duration targetTimeout = duration(p, "kubernetes.timeout", "PT10S");
        Duration quietPeriod = duration(p, "executor.quiet-period", "PT75S");
        if (maxAttempts < 1 || maxAttempts > 10) {
            throw new IllegalArgumentException("executor.max-attempts must be between 1 and 10");
        }
        if (quietPeriod.compareTo(targetTimeout) < 0) {
            throw new IllegalArgumentException("executor.quiet-period must not be below kubernetes.timeout");
        }
        Path secrets = Path.of(environment.getOrDefault("IDENTIVYR_EXECUTOR_SECRETS_DIR", DEFAULT_SECRETS_DIR));
        String ledgerUrl = required(p, "ledger.url");
        DatabaseChannel.url(ledgerUrl, secrets.resolve(DatabaseChannel.CERTIFICATE_FILE)); // Refused here, before anyone is contacted.
        return new ExecutorConfiguration(ServiceIdentity.require(required(p, "executor.identity")),
                Path.of(required(p, "executor.halt-file")).toAbsolutePath(), maxAttempts, quietPeriod, ledgerUrl,
                URI.create(required(p, "authority.endpoint")), ServiceIdentity.require(required(p, "authority.identity")), keys,
                duration(p, "authority.timeout", "PT10S"), Path.of(required(p, "tls.keystore")), Path.of(required(p, "tls.truststore")),
                URI.create(required(p, "kubernetes.api-server")), Path.of(required(p, "kubernetes.ca-file")), new TargetRules(namespaces, protectedNamespaces),
                targetTimeout, secrets);
    }

    Path ledgerCertificate() {
        return secrets.resolve(DatabaseChannel.CERTIFICATE_FILE);
    }

    String secret(String name) throws IOException {
        return secret(secrets, name);
    }

    static String secret(Path directory, String name) throws IOException {
        String value;
        try {
            value = Files.readString(directory.resolve(name), StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            throw new IOException("cannot read the secret file " + name);
        }
        if (value.isEmpty()) {
            throw new IOException("the secret file " + name + " is empty");
        }
        return value;
    }

    /** Whether the local halt is in force. Not being able to tell counts as a halt. */
    boolean halted() {
        return !Files.isDirectory(haltFile.getParent()) || !Files.notExists(haltFile);
    }

    private static PublicKey publicKey(Path pem) throws IOException, GeneralSecurityException {
        String text = Files.readString(pem, StandardCharsets.US_ASCII).replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "").replaceAll("\\s", "");
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(text)));
    }

    private static Duration duration(Properties p, String name, String defaultValue) {
        Duration value;
        try {
            value = Duration.parse(p.getProperty(name, defaultValue).strip());
        } catch (java.time.format.DateTimeParseException e) {
            throw new IllegalArgumentException(name + " is not a duration");
        }
        if (value.compareTo(Duration.ofSeconds(1)) < 0 || value.compareTo(Duration.ofMinutes(10)) > 0) {
            throw new IllegalArgumentException(name + " must be between 1 second and 10 minutes");
        }
        return value;
    }

    private static Set<String> list(String value) {
        return Arrays.stream(value.split(",")).map(String::strip).collect(Collectors.toSet());
    }

    private static String required(Properties p, String name) {
        String value = p.getProperty(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("missing configuration property " + name);
        }
        return value.strip();
    }
}
