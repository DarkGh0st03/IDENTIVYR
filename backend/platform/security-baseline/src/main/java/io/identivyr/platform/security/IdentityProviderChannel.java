package io.identivyr.platform.security;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.SimpleClientHttpRequestFactory;

/**
 * How a runtime reaches the administrative identity provider (SR-014, ADR-064): the keys that sign the tokens and the
 * confirmation of a session come from there, so whoever can stand in for it decides who gets in.
 *
 * <ul>
 *   <li>HTTPS with one certificate authority, named in the configuration. The list that comes with Java is never used.
 *   <li>The name in the certificate is always checked. A client that asks not to check it is refused here.
 *   <li>Plain HTTP only to this computer, and only if the configuration chooses it.
 *   <li>No redirect is followed: it would lead to an address that nobody configured.
 * </ul>
 *
 * <p>A certificate that is refused is written to the log with the reason, at most once a minute for each reason.
 */
public final class IdentityProviderChannel {

    static final String CA_FILE = "identivyr.identity-provider.ca-file";
    static final String PLAIN_HTTP = "identivyr.identity-provider.plain-http";
    /** The only value of {@link #PLAIN_HTTP}. */
    static final String LOOPBACK = "loopback";

    private static final Logger LOG = LoggerFactory.getLogger(IdentityProviderChannel.class);
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");
    private static final String SERVER_AUTHENTICATION = "1.3.6.1.5.5.7.3.1";
    private static final String ANY_PURPOSE = "2.5.29.37.0";
    private static final long QUIET = Duration.ofMinutes(1).toNanos();

    /** Why a certificate is refused, in words of ours: nothing that the other side sent reaches the log. */
    enum Reason {
        EXPIRED("its certificate has expired"),
        NOT_YET_VALID("its certificate is not valid yet"),
        ANOTHER_AUTHORITY("its certificate is not from the configured certificate authority"),
        ANOTHER_NAME("its certificate is for another name"),
        AUTHORITY_EXPIRED("the configured certificate authority has expired, or is not valid yet"),
        NAME_NOT_CHECKED("this program was asked not to check the name in the certificate"),
        NOT_ACCEPTABLE("its certificate is not acceptable"),
        NO_TLS("it does not speak TLS as required");

        private final String text;

        Reason(String text) {
            this.text = text;
        }
    }

    private final SSLContext tls;
    private final Path caFile;
    private final boolean plainHttp;
    private final LongSupplier nanos;
    private final Map<Reason, Long> written = new ConcurrentHashMap<>();

    /**
     * @param caFile the certificate of the only authority to trust, PEM; null, blank or a file
     *     that does not exist if every address is plain HTTP
     * @param plainHttp {@code loopback} to allow plain HTTP to this computer; null or blank not to
     * @throws IllegalArgumentException if a value cannot be used
     */
    public IdentityProviderChannel(String caFile, String plainHttp) {
        this(caFile, plainHttp, System::nanoTime);
    }

    IdentityProviderChannel(String caFile, String plainHttp, LongSupplier nanos) {
        this.nanos = nanos;
        if (plainHttp != null && !plainHttp.isBlank() && !plainHttp.equals(LOOPBACK)) {
            throw new IllegalArgumentException(PLAIN_HTTP + " can only be \"" + LOOPBACK + "\", or not set");
        }
        this.plainHttp = LOOPBACK.equals(plainHttp);
        this.caFile = caFile == null || caFile.isBlank() ? null : Path.of(caFile.strip());
        this.tls = this.caFile == null || !Files.exists(this.caFile) ? null : context(this.caFile);
    }

    /**
     * Checks, when the program starts, an address of the identity provider.
     *
     * @param issuer the issuer, which the other addresses must not be less protected than
     * @throws IllegalArgumentException if it could not be reached as this class requires
     */
    public void require(String property, URI address, URI issuer) {
        boolean https = "https".equals(scheme(address));
        if (https && tls == null) {
            throw new IllegalArgumentException(property + " uses https: " + CA_FILE
                    + " must name the certificate of the authority that signed the identity provider's, and "
                    + (caFile == null ? "it is not set" : "there is no file " + caFile));
        }
        if (https) {
            return;
        }
        if (!"http".equals(scheme(address)) || address.getHost() == null || !LOOPBACK_HOSTS.contains(address.getHost().toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException(property + " must use https");
        }
        if (!plainHttp) {
            throw new IllegalArgumentException(property + " uses plain http. Use https, with " + CA_FILE + ", or accept plain http to this computer with "
                    + PLAIN_HTTP + "=" + LOOPBACK);
        }
        if ("https".equals(scheme(issuer))) {
            throw new IllegalArgumentException(property + " must use https, as the issuer does");
        }
    }

    /** A connection that is not open yet, with its limits of time. The caller reports what goes wrong with {@link #failed}. */
    public HttpURLConnection connection(URI address, Duration timeout) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) address.toURL().openConnection();
        connection.setConnectTimeout((int) Math.max(1, timeout.toMillis()));
        connection.setReadTimeout((int) Math.max(1, timeout.toMillis()));
        connection.setUseCaches(false);
        protect(connection);
        return connection;
    }

    /** The same for a client of Spring. */
    public ClientHttpRequestFactory requests(Duration timeout) {
        var factory = new SimpleClientHttpRequestFactory() {
            @Override
            protected void prepareConnection(HttpURLConnection connection, String method) throws IOException {
                super.prepareConnection(connection, method);
                protect(connection);
            }
        };
        factory.setConnectTimeout(timeout);
        factory.setReadTimeout(timeout);
        return (address, method) -> {
            var request = factory.createRequest(address, method);
            return new ReportingRequest(request, this::failed);
        };
    }

    /**
     * The client of Java, for one address. The caller reports what goes wrong with {@link #failed}.
     *
     * @throws IllegalArgumentException as {@link #require}
     */
    public HttpClient client(String property, URI address, Duration timeout) {
        require(property, address, address);
        HttpClient.Builder client = HttpClient.newBuilder().connectTimeout(timeout).followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1);
        return (tls == null ? client : client.sslContext(tls)).build();
    }

    private void protect(HttpURLConnection connection) throws IOException {
        connection.setInstanceFollowRedirects(false);
        if (connection instanceof HttpsURLConnection https) {
            if (tls == null) {
                throw new IOException("no certificate authority is configured");
            }
            https.setSSLSocketFactory(tls.getSocketFactory());
        } else if (!plainHttp) {
            throw new IOException("plain http is not allowed");
        }
    }

    /** Writes why a call failed, if the reason is TLS. A refused certificate has already been written. */
    public void failed(Exception failure) {
        if (failure instanceof SSLException && !(cause(failure, CertificateException.class) instanceof CertificateException)) {
            write(Reason.NO_TLS);
        }
    }

    private void write(Reason reason) {
        long now = nanos.getAsLong();
        Long before = written.get(reason);
        if (before == null ? written.putIfAbsent(reason, now) == null : now - before >= QUIET && written.replace(reason, before, now)) {
            LOG.warn("The identity provider is not trusted: {}. Nobody can sign in", reason.text);
        }
    }

    private static String scheme(URI address) {
        return address == null || address.getScheme() == null ? "" : address.getScheme().toLowerCase(Locale.ROOT);
    }

    private SSLContext context(Path caFile) {
        X509Certificate ca = authority(caFile);
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            store.setCertificateEntry("ca", ca);
            TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
            factory.init(store);
            for (TrustManager manager : factory.getTrustManagers()) {
                if (manager instanceof X509ExtendedTrustManager pkix) {
                    SSLContext context = SSLContext.getInstance("TLS");
                    context.init(null, new TrustManager[] {new OneAuthority(ca, pkix)}, null);
                    return context;
                }
            }
            throw new GeneralSecurityException("no X.509 trust manager");
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalArgumentException(CA_FILE + " cannot be used", e);
        }
    }

    private static X509Certificate authority(Path file) {
        Collection<? extends Certificate> found;
        try (InputStream in = Files.newInputStream(file)) {
            found = CertificateFactory.getInstance("X.509").generateCertificates(in);
        } catch (IOException | CertificateException e) {
            throw new IllegalArgumentException(CA_FILE + " cannot be read as a certificate: " + file, e);
        }
        if (found.size() != 1) {
            throw new IllegalArgumentException(CA_FILE + " must hold exactly one certificate: " + file);
        }
        X509Certificate ca = (X509Certificate) found.iterator().next();
        if (ca.getBasicConstraints() < 0) {
            throw new IllegalArgumentException(CA_FILE + " must hold the certificate of an authority: " + file);
        }
        return ca;
    }

    static <T extends Throwable> Throwable cause(Throwable thrown, Class<T> type) {
        Throwable t = thrown;
        for (int depth = 0; t != null && depth < 20; depth++, t = t.getCause()) {
            if (type.isInstance(t)) {
                return t;
            }
        }
        return null;
    }

    /** The checks of Java against the one authority, and two that Java leaves to others: its own dates, and that the name is checked. */
    private final class OneAuthority extends X509ExtendedTrustManager {

        private final X509Certificate ca;
        private final X509ExtendedTrustManager pkix;

        OneAuthority(X509Certificate ca, X509ExtendedTrustManager pkix) {
            this.ca = ca;
            this.pkix = pkix;
        }

        private interface Check {
            void run() throws CertificateException;
        }

        private void check(X509Certificate[] chain, SSLParameters parameters, Check check) throws CertificateException {
            if (parameters == null || !"HTTPS".equalsIgnoreCase(parameters.getEndpointIdentificationAlgorithm())) {
                write(Reason.NAME_NOT_CHECKED);
                throw new CertificateException("the name is not checked");
            }
            try {
                ca.checkValidity();
            } catch (CertificateException e) {
                write(Reason.AUTHORITY_EXPIRED);
                throw e;
            }
            try {
                check.run();
            } catch (CertificateException e) {
                write(reason(chain, e));
                throw e;
            }
        }

        private Reason reason(X509Certificate[] chain, CertificateException refused) throws CertificateException {
            if (cause(refused, CertificateExpiredException.class) != null) {
                return Reason.EXPIRED;
            }
            if (cause(refused, CertificateNotYetValidException.class) != null) {
                return Reason.NOT_YET_VALID;
            }
            if (cause(refused, CertPathValidatorException.class) instanceof CertPathValidatorException path && path.getReason() == BasicReason.EXPIRED) {
                return Reason.EXPIRED;
            }
            try {
                chain[0].verify(ca.getPublicKey());
            } catch (GeneralSecurityException e) {
                return Reason.ANOTHER_AUTHORITY;
            }
            // Signed by the authority and in date. Java gives no type to what it refuses after the path: the purpose, then the name.
            return refused.getCause() == null && forServers(chain[0]) ? Reason.ANOTHER_NAME : Reason.NOT_ACCEPTABLE;
        }

        private static boolean forServers(X509Certificate certificate) throws CertificateException {
            List<String> purposes = certificate.getExtendedKeyUsage();
            return purposes == null || purposes.contains(SERVER_AUTHENTICATION) || purposes.contains(ANY_PURPOSE);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type, Socket socket) throws CertificateException {
            check(chain, socket instanceof SSLSocket s ? s.getSSLParameters() : null, () -> pkix.checkServerTrusted(chain, type, socket));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type, SSLEngine engine) throws CertificateException {
            check(chain, engine == null ? null : engine.getSSLParameters(), () -> pkix.checkServerTrusted(chain, type, engine));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
            check(chain, null, () -> pkix.checkServerTrusted(chain, type));
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String type, Socket socket) throws CertificateException {
            throw new CertificateException("this context accepts no clients");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String type, SSLEngine engine) throws CertificateException {
            throw new CertificateException("this context accepts no clients");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
            throw new CertificateException("this context accepts no clients");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return pkix.getAcceptedIssuers();
        }
    }
}
