package io.identivyr.testsupport;

import com.sun.net.httpserver.Filter;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.identivyr.testsupport.TestServicePki.Store;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

/** A local HTTPS server whose certificate a test can replace while clients use it. */
public final class TlsStandIn {

    private TlsStandIn() {
    }

    public static HttpsServer create(Store certificate) throws IOException {
        HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(new Replaceable(context(certificate))));
        return server;
    }

    /** The certificate of every connection from now on. No connection resumes one of before. */
    public static void present(HttpsServer server, Store certificate) throws IOException {
        ((Replaceable) server.getHttpsConfigurator().getSSLContext()).spi.current = context(certificate);
    }

    private static SSLContext context(Store certificate) throws IOException {
        try (InputStream in = Files.newInputStream(certificate.path())) {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(in, certificate.password());
            KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keys.init(store, certificate.password());
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keys.getKeyManagers(), null, null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    /** The server keeps the context that it had when it started, so what changes is inside this one. */
    private static final class Replaceable extends SSLContext {

        private final Current spi;

        Replaceable(SSLContext first) {
            this(new Current(first), first);
        }

        private Replaceable(Current spi, SSLContext first) {
            super(spi, first.getProvider(), first.getProtocol());
            this.spi = spi;
        }
    }

    private static final class Current extends SSLContextSpi {

        private volatile SSLContext current;

        Current(SSLContext first) {
            current = first;
        }

        @Override
        protected void engineInit(KeyManager[] keys, TrustManager[] trust, SecureRandom random) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            return current.getSocketFactory();
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            return current.getServerSocketFactory();
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return current.createSSLEngine();
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(String host, int port) {
            return current.createSSLEngine(host, port);
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return current.getServerSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return current.getClientSessionContext();
        }
    }

    /** One request for each connection, so that the next one sees the certificate of that moment. */
    public static void closeAfterEach(HttpContext context) {
        context.getFilters().add(Filter.beforeHandler("one request for each connection", TlsStandIn::close));
    }

    private static void close(HttpExchange exchange) {
        exchange.getResponseHeaders().set("Connection", "close");
    }
}
