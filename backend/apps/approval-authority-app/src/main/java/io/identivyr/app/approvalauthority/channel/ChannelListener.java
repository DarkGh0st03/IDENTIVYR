package io.identivyr.app.approvalauthority.channel;

import jakarta.servlet.http.HttpServletRequest;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;

/**
 * The service port, added to the authority's Tomcat next to the port of its pages: TLS 1.3 only, a client certificate of
 * the service CA required to finish the handshake, bounded in time, connections and threads. Same construction as the
 * core's ingest listener (ADR-038); the runtimes share no code beyond the security baseline.
 */
public final class ChannelListener {

    private final ChannelProperties properties;
    private Connector connector;

    ChannelListener(ChannelProperties properties) {
        this.properties = properties;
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
        protocol.setMaxThreads(8);
        protocol.setMinSpareThreads(1);
        protocol.setMaxConnections(32);
        protocol.setAcceptCount(16);
        protocol.setMaxHttpHeaderSize(8192);
        // A refused body is not read: sent slowly on enough connections, it would keep every thread from the other service.
        protocol.setMaxSwallowSize(0);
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

    /** The bound port, or -1 if the listener is disabled or not started. */
    public int localPort() {
        return connector == null ? -1 : connector.getLocalPort();
    }

    boolean isServiceRequest(HttpServletRequest request) {
        int port = localPort();
        return port > 0 && request.getLocalPort() == port && request.isSecure();
    }
}
