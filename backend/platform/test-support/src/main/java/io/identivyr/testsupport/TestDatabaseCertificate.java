package io.identivyr.testsupport;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Base64;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * A self-signed server certificate of a test database, as {@code admin-plane.sh bootstrap} makes one for each database
 * of the lab: clients trust this certificate and no other.
 */
public final class TestDatabaseCertificate {

    private static final String PASSWORD = "in-a-temporary-directory";
    private static TestDatabaseCertificate shared;

    private final KeyStore store;
    private final Path file;

    private TestDatabaseCertificate(String names) {
        try {
            Path directory = Files.createTempDirectory("identivyr-database");
            Path keys = directory.resolve("server.p12");
            KeytoolWorker.run("-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=test database",
                    "-validity", "30", "-startdate", "-1d", "-ext", "bc:c=ca:false", "-ext", "eku=serverAuth", "-ext", "san=" + names,
                    "-keystore", keys.toString(), "-storetype", "PKCS12", "-storepass", PASSWORD);
            store = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(keys)) {
                store.load(in, PASSWORD.toCharArray());
            }
            file = Files.writeString(directory.resolve("certificate.pem"), certificate());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The certificate of every test database of this JVM, for {@code localhost} and {@code 127.0.0.1}. */
    public static synchronized TestDatabaseCertificate shared() {
        if (shared == null) {
            shared = new TestDatabaseCertificate("dns:localhost,ip:127.0.0.1");
        }
        return shared;
    }

    /** @param names as in {@code keytool -ext san=}, such as {@code dns:other.example} */
    public static TestDatabaseCertificate create(String names) {
        return new TestDatabaseCertificate(names);
    }

    /** The certificate, PEM: what a client is given. */
    public Path file() {
        return file;
    }

    public String certificate() {
        try {
            return pem("CERTIFICATE", store.getCertificate("server").getEncoded());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public String key() {
        try {
            return pem("PRIVATE KEY", store.getKey("server", PASSWORD.toCharArray()).getEncoded());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    SSLContext server() throws GeneralSecurityException {
        KeyManagerFactory keys = KeyManagerFactory.getInstance("PKIX");
        keys.init(store, PASSWORD.toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        return context;
    }

    private static String pem(String type, byte[] content) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(content)
                + "\n-----END " + type + "-----\n";
    }
}
