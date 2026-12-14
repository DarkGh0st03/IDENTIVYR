package io.identivyr.testsupport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * A throwaway service PKI for mutual-TLS tests (M1.1), made with the JDK's own {@code keytool}: no
 * test-only cryptography and no extra library. Every store is PKCS#12 with a random password that
 * exists only in memory and in the temporary directory.
 *
 * <p>Two certificate authorities: the service CA, which the tested runtime trusts, and an untrusted
 * CA with the same name, for negative tests. Leaf certificates use EC P-256.
 */
public final class TestServicePki {

    /** Extended key usage of a leaf certificate. */
    public enum Usage { SERVER, CLIENT }

    /** Validity of a leaf certificate relative to now. */
    public enum Validity { VALID, EXPIRED, NOT_YET_VALID }

    /** A PKCS#12 store and its password. */
    public record Store(Path path, char[] password) {
        public String passwordText() {
            return new String(password);
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private final Path directory;
    private final Store trustedCa;
    private final Store untrustedCa;
    private final Store truststore;
    private int serial;

    private TestServicePki(Path directory) throws IOException {
        this.directory = directory;
        this.trustedCa = ca("service-ca");
        this.untrustedCa = ca("untrusted-ca");
        Path caPem = directory.resolve("service-ca.pem");
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", trustedCa.path().toString(), "-storepass",
                trustedCa.passwordText(), "-file", caPem.toString());
        this.truststore = new Store(directory.resolve("service-truststore.p12"), password());
        keytool("-importcert", "-noprompt", "-alias", "service-ca", "-file", caPem.toString(), "-keystore",
                truststore.path().toString(), "-storetype", "PKCS12", "-storepass", truststore.passwordText());
    }

    /** Creates the two CAs and the trust store (holding the service CA only) in {@code directory}. */
    public static TestServicePki create(Path directory) throws IOException {
        Files.createDirectories(directory);
        return new TestServicePki(directory);
    }

    /** Trust store holding only the service CA. */
    public Store truststore() {
        return truststore;
    }

    /** A valid certificate from the service CA. */
    public Store issue(String identity, Usage usage) throws IOException {
        return issue(identity, usage, Validity.VALID, true);
    }

    /**
     * Issues a key and certificate.
     *
     * @param identity the URI subject alternative name, or {@code null} for none
     * @param usage server (also DNS {@code localhost} and IP {@code 127.0.0.1} names) or client
     * @param validity valid now, expired, or not yet valid
     * @param trusted issued by the service CA, or by the untrusted CA of the same name
     */
    public Store issue(String identity, Usage usage, Validity validity, boolean trusted) throws IOException {
        return issue("leaf-" + (++serial), identity, usage, validity, trusted);
    }

    /**
     * Issues a valid certificate from the service CA whose subject common name is {@code commonName}
     * (M1.3: PostgreSQL certificate authentication maps the common name to the database role).
     */
    public Store issueNamed(String commonName, Usage usage) throws IOException {
        if (!commonName.matches("[a-z][a-z0-9_-]{0,62}")) {
            throw new IllegalArgumentException("common name must be a simple lower-case name");
        }
        return issue(commonName, null, usage, Validity.VALID, true);
    }

    /** The service CA certificate, PEM. */
    public Path caCertificate() {
        return directory.resolve("service-ca.pem");
    }

    private Store issue(String name, String identity, Usage usage, Validity validity, boolean trusted) throws IOException {
        Store ca = trusted ? trustedCa : untrustedCa;
        Store leaf = new Store(directory.resolve(name + ".p12"), password());
        Path csr = directory.resolve(name + ".csr");
        Path pem = directory.resolve(name + ".pem");
        Path caPem = directory.resolve(name + "-ca.pem");
        keytool("-genkeypair", "-alias", "service", "-keyalg", "EC", "-groupname", "secp256r1", "-dname",
                "CN=" + name + ",O=IDENTIVYR test", "-validity", "30", "-keystore", leaf.path().toString(), "-storetype",
                "PKCS12", "-storepass", leaf.passwordText());
        keytool("-certreq", "-alias", "service", "-keystore", leaf.path().toString(), "-storepass", leaf.passwordText(),
                "-file", csr.toString());
        List<String> gencert = new ArrayList<>(List.of("-gencert", "-rfc", "-alias", "ca", "-keystore", ca.path().toString(),
                "-storepass", ca.passwordText(), "-infile", csr.toString(), "-outfile", pem.toString()));
        switch (validity) {
            case VALID -> gencert.addAll(List.of("-startdate", "-1d", "-validity", "30"));
            case EXPIRED -> gencert.addAll(List.of("-startdate", "-40d", "-validity", "30"));
            case NOT_YET_VALID -> gencert.addAll(List.of("-startdate", "+10d", "-validity", "30"));
        }
        gencert.addAll(List.of("-ext", "bc:c=ca:false", "-ext", "ku:c=digitalSignature",
                "-ext", "eku=" + (usage == Usage.SERVER ? "serverAuth" : "clientAuth")));
        List<String> names = new ArrayList<>();
        if (identity != null) {
            names.add("uri:" + identity);
        }
        if (usage == Usage.SERVER) {
            names.add("dns:localhost");
            names.add("ip:127.0.0.1");
        }
        if (!names.isEmpty()) {
            gencert.addAll(List.of("-ext", "san=" + String.join(",", names)));
        }
        keytool(gencert.toArray(String[]::new));
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", ca.path().toString(), "-storepass", ca.passwordText(),
                "-file", caPem.toString());
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", caPem.toString(), "-keystore", leaf.path().toString(),
                "-storepass", leaf.passwordText());
        keytool("-importcert", "-alias", "service", "-file", pem.toString(), "-keystore", leaf.path().toString(),
                "-storepass", leaf.passwordText());
        return leaf;
    }

    private Store ca(String name) throws IOException {
        Store store = new Store(directory.resolve(name + ".p12"), password());
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "EC", "-groupname", "secp256r1", "-dname",
                "CN=IDENTIVYR test service CA,O=IDENTIVYR test", "-validity", "60", "-startdate", "-2d",
                "-ext", "bc:c=ca:true,pathlen:0", "-ext", "ku:c=keyCertSign,cRLSign",
                "-keystore", store.path().toString(), "-storetype", "PKCS12", "-storepass", store.passwordText());
        return store;
    }

    private static char[] password() {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        char[] value = new char[24];
        for (int i = 0; i < value.length; i++) {
            value[i] = alphabet.charAt(RANDOM.nextInt(alphabet.length()));
        }
        return value;
    }

    private static void keytool(String... args) throws IOException {
        String exe = System.getProperty("os.name").toLowerCase().contains("win") ? "keytool.exe" : "keytool";
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", exe).toString());
        command.addAll(List.of(args));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        try {
            process.getOutputStream().close();
            byte[] output = process.getInputStream().readAllBytes();
            if (!process.waitFor(60, TimeUnit.SECONDS) || process.exitValue() != 0) {
                throw new IOException("keytool " + args[0] + " failed: " + new String(output, StandardCharsets.UTF_8));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("keytool interrupted", e);
        }
    }
}
