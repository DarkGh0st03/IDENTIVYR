package io.identivyr.platform.security;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Optional;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * TLS client contexts of the runtimes that call another service (M1.1; shared since M4-B): JDK JSSE only.
 *
 * <p>{@link #clientContext}, between IDENTIVYR services, TLS 1.3:
 *
 * <ul>
 *   <li>Client authentication with the runtime's own key and certificate (PKCS#12).
 *   <li>Server trust: only the service CA in the trust store (never the JDK default trust store),
 *       PKIX validation by the JDK, host-name verification by the HTTP client, and then the server's
 *       exact service identity is pinned: a certificate from the same CA with another identity is
 *       refused during the handshake, before any request is sent.
 * </ul>
 *
 * <p>{@link #trusting}, towards a target that has its own CA: that CA only, no client certificate.
 */
public final class ServiceTls {

    private ServiceTls() {
    }

    public static SSLContext clientContext(Path keystore, char[] keystorePassword, Path truststore,
            char[] truststorePassword, String expectedServerIdentity) throws GeneralSecurityException, IOException {
        ServiceIdentity.require(expectedServerIdentity);
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(load(keystore, keystorePassword), keystorePassword);
        TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX");
        trust.init(load(truststore, truststorePassword));
        X509ExtendedTrustManager pkix = null;
        for (TrustManager tm : trust.getTrustManagers()) {
            if (tm instanceof X509ExtendedTrustManager x) {
                pkix = x;
            }
        }
        if (pkix == null) {
            throw new GeneralSecurityException("no X.509 trust manager");
        }
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keys.getKeyManagers(), new TrustManager[] {new PinnedServerIdentity(pkix, expectedServerIdentity)}, null);
        return context;
    }

    /** Trusts only the one to four CA certificates of a PEM file. The caller must ask for host name verification. */
    public static SSLContext trusting(Path caFile) throws GeneralSecurityException, IOException {
        Collection<? extends Certificate> cas;
        try (InputStream in = Files.newInputStream(caFile)) {
            cas = CertificateFactory.getInstance("X.509").generateCertificates(in);
        }
        if (cas.isEmpty() || cas.size() > 4) {
            throw new IllegalArgumentException("the CA file must hold one to four certificates");
        }
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        int n = 0;
        for (Certificate ca : cas) {
            trust.setCertificateEntry("ca-" + n++, ca);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(trust);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, tmf.getTrustManagers(), null);
        return tls;
    }

    private static KeyStore load(Path path, char[] password) throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            store.load(in, password);
        }
        return store;
    }

    /** PKIX validation by the JDK first, then the exact expected service identity of the server. */
    static final class PinnedServerIdentity extends X509ExtendedTrustManager {

        private final X509ExtendedTrustManager pkix;
        private final String expected;

        PinnedServerIdentity(X509ExtendedTrustManager pkix, String expected) {
            this.pkix = pkix;
            this.expected = expected;
        }

        private void pin(X509Certificate[] chain) throws CertificateException {
            Optional<String> identity = ServiceIdentity.of(chain[0]);
            if (identity.isEmpty() || !identity.get().equals(expected)) {
                throw new CertificateException("the server does not present the expected service identity");
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            pkix.checkServerTrusted(chain, authType, socket);
            pin(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            pkix.checkServerTrusted(chain, authType, engine);
            pin(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            pkix.checkServerTrusted(chain, authType);
            pin(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("this context accepts no TLS clients");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("this context accepts no TLS clients");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("this context accepts no TLS clients");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return pkix.getAcceptedIssuers();
        }
    }
}
