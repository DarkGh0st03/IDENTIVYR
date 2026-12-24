package io.identivyr.platform.security;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * What every connection to a database of the platform requires, whoever opens it (SR-014).
 *
 * <p>While a database is stopped, another local user can listen on its port. Unless it is told not to, the driver
 * accepts any server there, goes on without TLS, and answers whatever it is asked for, a password in clear included.
 * Here the server must show the certificate that this client was given, for the host in the address, and accept
 * SCRAM: the password itself is never sent.
 *
 * <p>The two applications with a connection pool set the same in {@code application.yml}, and
 * {@link DatabaseChannelConfiguration} does not let them start with anything else.
 */
public final class DatabaseChannel {

    /** The server's certificate, in the directory of the credentials for that database. */
    public static final String CERTIFICATE_FILE = "database_certificate.pem";
    private static final Set<String> ALLOWED = Set.of("applicationname", "connecttimeout", "logintimeout", "sockettimeout", "tcpkeepalive");
    private static final Map<String, String> REQUIRED = Map.of("requireAuth", "scram-sha-256", "sslmode", "verify-full");
    private static final String TRUSTED = "sslrootcert";

    private DatabaseChannel() {
    }

    /**
     * The address with the required settings.
     *
     * @param certificate the only server certificate to trust (or its CA), PEM
     * @throws IllegalArgumentException if there is no such file, if the address is not a PostgreSQL one, or if it sets
     *     anything but a name or a timeout: the driver lets the address override what the program asks for
     */
    public static String url(String address, Path certificate) {
        check(address, certificate);
        return address + (address.indexOf('?') < 0 ? "?" : "&") + "requireAuth=scram-sha-256&sslmode=verify-full&sslrootcert="
                + URLEncoder.encode(certificate.toString(), StandardCharsets.UTF_8);
    }

    /**
     * The same for a client that gives the driver its settings apart from the address.
     *
     * @throws IllegalArgumentException also if the settings are not exactly the required ones: others can undo them
     */
    static void check(String address, Properties settings) {
        String certificate = settings.getProperty(TRUSTED, "");
        if (settings.size() != REQUIRED.size() + 1 || certificate.isBlank()
                || !REQUIRED.entrySet().stream().allMatch(r -> r.getValue().equals(settings.getProperty(r.getKey())))) {
            throw new IllegalArgumentException("the settings of the database's driver must be " + REQUIRED + " and " + TRUSTED + ", and no other");
        }
        check(address, Path.of(certificate));
    }

    private static void check(String address, Path certificate) {
        if (!Files.isRegularFile(certificate)) {
            throw new IllegalArgumentException("the certificate of the database is missing: " + certificate);
        }
        if (address == null || !address.startsWith("jdbc:postgresql://")) {
            throw new IllegalArgumentException("not the address of a PostgreSQL database");
        }
        int query = address.indexOf('?');
        if (query >= 0) {
            for (String parameter : address.substring(query + 1).split("&", -1)) {
                if (!ALLOWED.contains(parameter.split("=", 2)[0].toLowerCase(Locale.ROOT))) {
                    throw new IllegalArgumentException("the address of a database may set only a name and timeouts");
                }
            }
        }
    }
}
