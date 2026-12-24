package io.identivyr.app.core.observation;

import jakarta.servlet.http.HttpServletRequest;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;

/**
 * The separate mutual-TLS port of the observation-ingest API (M1.1), added to the core's embedded
 * Tomcat next to the admin port. TLS is configured with Tomcat's JSSE implementation from PKCS#12
 * stores; no custom cryptography.
 *
 * <ul>
 *   <li>TLS 1.3 only. A client certificate is <b>required</b>: without one the handshake fails.
 *   <li>Client certificates are validated (PKIX, validity period, extended key usage) against the
 *       trust store, which holds the service CA only; the identity check comes after, in the
 *       security chain.
 *   <li>Bounded: short connection and keep-alive timeouts, few threads and connections, 8 KiB of
 *       headers; bodies are bounded by the controller.
 * </ul>
 */
public final class ObservationIngestListener {

    private final ObservationIngestProperties properties;
    private Connector connector;

    public ObservationIngestListener(ObservationIngestProperties properties) {
        this.properties = properties;
    }

    public boolean enabled() {
        return properties.enabled();
    }

    void addTo(TomcatServletWebServerFactory factory) {
        if (!properties.enabled()) {
            return;
        }
        Connector c = new Connector(Http11NioProtocol.class.getName());
        c.setPort(properties.port());
        c.setScheme("https");
        c.setSecure(true);
        c.setProperty("address", properties.address());
        c.setAllowTrace(false);
        c.setMaxPostSize(0);
        Http11NioProtocol protocol = (Http11NioProtocol) c.getProtocolHandler();
        protocol.setSSLEnabled(true);
        protocol.setConnectionTimeout(10_000);
        protocol.setKeepAliveTimeout(10_000);
        protocol.setMaxKeepAliveRequests(200);
        // Fewer than the connections to the database, so that read planes leave some to the administrators.
        protocol.setMaxThreads(3);
        protocol.setMinSpareThreads(1);
        protocol.setMaxConnections(32);
        protocol.setAcceptCount(16);
        protocol.setMaxHttpHeaderSize(8192);
        // Lets a rejected oversized body be drained (bounded) so that the client still reads the 413.
        protocol.setMaxSwallowSize(properties.maxRequestBytes() + 64 * 1024);
        SSLHostConfig ssl = new SSLHostConfig();
        ssl.setProtocols("TLSv1.3");
        ssl.setCertificateVerification("required");
        ssl.setTruststoreFile(properties.truststore().toAbsolutePath().toString());
        ssl.setTruststorePassword(properties.truststorePassword());
        ssl.setTruststoreType("PKCS12");
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(ssl, SSLHostConfigCertificate.Type.UNDEFINED);
        certificate.setCertificateKeystoreFile(properties.keystore().toAbsolutePath().toString());
        certificate.setCertificateKeystorePassword(properties.keystorePassword());
        certificate.setCertificateKeystoreType("PKCS12");
        ssl.addCertificate(certificate);
        protocol.addSslHostConfig(ssl);
        factory.addAdditionalConnectors(c);
        this.connector = c;
    }

    /** The port the listener is bound to, or -1 if it is disabled or not started. */
    public int localPort() {
        return connector == null ? -1 : connector.getLocalPort();
    }

    /** True if the request arrived on the ingest listener (and not on the admin port). */
    public boolean isIngestRequest(HttpServletRequest request) {
        int port = localPort();
        return port > 0 && request.getLocalPort() == port && request.isSecure();
    }
}
