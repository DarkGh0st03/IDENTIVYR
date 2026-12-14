package io.identivyr.app.readplane.connector.kubernetes;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Collection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

/**
 * How the Kubernetes connector reaches the API server: {@code GET} only. The connector never sends
 * any other method, so the transport has no other operation (read-only by construction; the target
 * identity's RBAC denies writes as well, verified in the lab).
 */
interface KubernetesTransport {

    /** Largest response body accepted for one request (one page of a list). */
    int MAX_BODY_BYTES = 8 * 1024 * 1024;

    /** A response: status and body, the body bounded by {@link #MAX_BODY_BYTES}. */
    record Response(int status, byte[] body) {
    }

    /** Sends {@code GET} for a path with query (for example {@code /api/v1/namespaces/a}). */
    Response get(String pathAndQuery) throws IOException, InterruptedException;

    /**
     * HTTPS to the API server: TLS 1.2 or 1.3, trusting only the cluster CA from {@code caFile}, with
     * host name verification; the bearer token is read from {@code tokenFile} when the transport is
     * created, is sent only to this server, and redirects are never followed (a token never goes
     * anywhere else). The token is a short-lived service-account token minted for the run by the lab's
     * provisioning identity; the read plane never holds a kubeconfig or a long-lived credential.
     */
    static KubernetesTransport https(URI server, Path caFile, Path tokenFile, Duration timeout)
            throws IOException, GeneralSecurityException {
        if (!"https".equals(server.getScheme()) || server.getHost() == null || server.getRawPath() != null
                && !server.getRawPath().isEmpty() || server.getRawQuery() != null || server.getRawUserInfo() != null) {
            throw new IllegalArgumentException("the API server must be an https origin without path, query or user info");
        }
        String token = Files.readString(tokenFile, StandardCharsets.US_ASCII).strip();
        if (token.isEmpty() || token.length() > 8192 || !token.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
            throw new IllegalArgumentException("the service-account token file is empty or malformed");
        }
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        Collection<? extends Certificate> cas;
        try (InputStream in = Files.newInputStream(caFile)) {
            cas = CertificateFactory.getInstance("X.509").generateCertificates(in);
        }
        if (cas.isEmpty() || cas.size() > 4) {
            throw new IllegalArgumentException("the CA file must hold one to four certificates");
        }
        int n = 0;
        for (Certificate ca : cas) {
            trust.setCertificateEntry("cluster-ca-" + n++, ca);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(trust);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, tmf.getTrustManagers(), null);
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        HttpClient client = HttpClient.newBuilder().sslContext(tls).sslParameters(parameters)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout).build();
        String authorization = "Bearer " + token;
        return path -> {
            if (!path.startsWith("/") || path.startsWith("//")) {
                throw new IllegalArgumentException("request paths are absolute paths on the API server");
            }
            HttpRequest request = HttpRequest.newBuilder(server.resolve(path)).timeout(timeout)
                    .header("Authorization", authorization).header("Accept", "application/json").GET().build();
            HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream body = response.body()) {
                byte[] bytes = body.readNBytes(MAX_BODY_BYTES + 1);
                if (bytes.length > MAX_BODY_BYTES) {
                    throw new IOException("response body exceeds the limit");
                }
                return new Response(response.statusCode(), bytes);
            }
        };
    }
}
