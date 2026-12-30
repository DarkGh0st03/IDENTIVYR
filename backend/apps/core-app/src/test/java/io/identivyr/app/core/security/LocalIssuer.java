package io.identivyr.app.core.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TlsStandIn;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

/**
 * A local stand-in for the admin Keycloak realm, for token validation tests that need precise
 * control over every claim: an RSA key pair, a loopback JWKS endpoint and a token builder.
 *
 * <p>Tokens are shaped like Keycloak admin access tokens. Real Keycloak behaviour is covered
 * separately by {@code KeycloakAdminAuthenticationIT}.
 *
 * <p>For availability tests the JWKS endpoint can be made unavailable (HTTP 503), a second
 * ("rotated") key can be published, and key-set requests are counted.
 */
public final class LocalIssuer implements AutoCloseable {

    static final String REALM_PATH = "/realms/identivyr-admin";
    static final String JWKS_PATH = REALM_PATH + "/protocol/openid-connect/certs";
    static final String USERINFO_PATH = REALM_PATH + "/protocol/openid-connect/userinfo";
    public static final String AUDIENCE = "identivyr-core-api";
    static final String CLIENT = "identivyr-admin-web";

    private final RSAKey trustedKey;
    private final RSAKey untrustedKeyWithSameKid;
    private final RSAKey rotatedKey;
    private final HttpServer server;
    private final AtomicBoolean available = new AtomicBoolean(true);
    private final AtomicBoolean rotatedKeyPublished = new AtomicBoolean(false);
    private final AtomicInteger jwksRequests = new AtomicInteger();
    private final AtomicBoolean userinfoAvailable = new AtomicBoolean(true);
    private final AtomicInteger userinfoRequests = new AtomicInteger();
    private volatile long userinfoDelayMillis;
    /** Subjects whose session the test has ended, and subjects whose role it has removed. */
    private final java.util.Set<String> endedSessions = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final Map<String, List<String>> changedRoles = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.Set<String> removedRoles = java.util.concurrent.ConcurrentHashMap.newKeySet();

    public LocalIssuer() {
        this(null);
    }

    /** With TLS, and this certificate until another is {@linkplain #present presented}; null for plain HTTP. */
    public LocalIssuer(TestServicePki.Store certificate) {
        try {
            trustedKey = new RSAKeyGenerator(2048).keyID("local-issuer-key").generate();
            untrustedKeyWithSameKid = new RSAKeyGenerator(2048).keyID("local-issuer-key").generate();
            rotatedKey = new RSAKeyGenerator(2048).keyID("local-issuer-key-2").generate();
            byte[] jwks = new JWKSet(trustedKey.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
            byte[] rotatedJwks = new JWKSet(List.of(trustedKey.toPublicJWK(), rotatedKey.toPublicJWK()))
                    .toString().getBytes(StandardCharsets.UTF_8);
            server = certificate == null ? HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
                    : TlsStandIn.create(certificate);
            var keys = server.createContext(JWKS_PATH, exchange -> {
                jwksRequests.incrementAndGet();
                if (!available.get()) {
                    exchange.sendResponseHeaders(503, -1);
                    exchange.close();
                    return;
                }
                byte[] body = rotatedKeyPublished.get() ? rotatedJwks : jwks;
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                try (var out = exchange.getResponseBody()) {
                    out.write(body);
                }
            });
            // The userinfo endpoint, as Keycloak answers it: 401 when the session is gone, otherwise the
            // subject and its current client roles. The token's signature is checked with the trusted key.
            var userinfo = server.createContext(USERINFO_PATH, exchange -> {
                userinfoRequests.incrementAndGet();
                if (userinfoDelayMillis > 0) {
                    try {
                        Thread.sleep(userinfoDelayMillis);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                int status;
                byte[] body = new byte[0];
                String authorization = exchange.getRequestHeaders().getFirst("Authorization");
                JWTClaimsSet claims = verified(authorization);
                if (!userinfoAvailable.get()) {
                    status = 503;
                } else if (claims == null || endedSessions.contains(claims.getSubject())) {
                    status = 401;
                    exchange.getResponseHeaders().add("WWW-Authenticate", "Bearer error=\"invalid_token\"");
                } else {
                    status = 200;
                    Map<String, Object> info = new java.util.LinkedHashMap<>();
                    info.put("sub", claims.getSubject());
                    if (changedRoles.containsKey(claims.getSubject())) {
                        info.put("resource_access", Map.of(AUDIENCE, Map.of("roles", changedRoles.get(claims.getSubject()))));
                    } else if (!removedRoles.contains(claims.getSubject())) {
                        info.put("resource_access", claims.getClaim("resource_access"));
                    }
                    body = com.nimbusds.jose.util.JSONObjectUtils.toJSONString(info).getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                }
                exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
                try (var out = exchange.getResponseBody()) {
                    out.write(body);
                }
            });
            TlsStandIn.closeAfterEach(keys);
            TlsStandIn.closeAfterEach(userinfo);
            server.start();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public String issuer() {
        return (server instanceof HttpsServer ? "https" : "http") + "://127.0.0.1:" + server.getAddress().getPort() + REALM_PATH;
    }

    /** Changes the certificate, as Keycloak does when its file changes. */
    public void present(TestServicePki.Store certificate) throws IOException {
        TlsStandIn.present((HttpsServer) server, certificate);
    }

    private JWTClaimsSet verified(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            return null;
        }
        try {
            SignedJWT jwt = SignedJWT.parse(authorization.substring("Bearer ".length()));
            return jwt.verify(new com.nimbusds.jose.crypto.RSASSAVerifier(trustedKey.toRSAPublicKey())) ? jwt.getJWTClaimsSet() : null;
        } catch (java.text.ParseException | JOSEException e) {
            return null;
        }
    }

    /** Ends the subject's session at the IdP: its tokens stay valid by signature, userinfo answers 401. */
    public void endSession(String subject) {
        endedSessions.add(subject);
    }

    /** Changes the roles of the subject at the IdP: issued tokens still carry the earlier ones. */
    public void changeRoles(String subject, String... roles) {
        changedRoles.put(subject, List.of(roles));
    }

    /** Removes every role from the subject at the IdP: issued tokens still carry it. */
    public void removeRole(String subject) {
        removedRoles.add(subject);
    }

    /** Restores the subject's session and role. */
    public void restore(String subject) {
        endedSessions.remove(subject);
        removedRoles.remove(subject);
        changedRoles.remove(subject);
    }

    /** Simulates an outage of the userinfo endpoint only. */
    public void setUserinfoAvailable(boolean value) {
        userinfoAvailable.set(value);
    }

    /** Delays every userinfo answer (a slow IdP); 0 to answer at once. */
    public void setUserinfoDelay(java.time.Duration delay) {
        userinfoDelayMillis = delay.toMillis();
    }

    public int userinfoRequests() {
        return userinfoRequests.get();
    }

    public String jwkSetUri() {
        return (server instanceof HttpsServer ? "https" : "http") + "://127.0.0.1:" + server.getAddress().getPort() + JWKS_PATH;
    }

    /** Claims of a valid admin access token; tests derive invalid variants from it. */
    JWTClaimsSet.Builder validClaims() {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .issuer(issuer())
                .subject("8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10")
                .audience(List.of(AUDIENCE))
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
                .claim("auth_time", now.getEpochSecond())
                .claim("typ", "Bearer")
                .claim("azp", CLIENT)
                .claim("acr", "mfa")
                .claim("preferred_username", "local-admin")
                .claim("resource_access", Map.of(AUDIENCE, Map.of("roles", List.of("platform-admin"))));
    }

    String sign(JWTClaimsSet claims) {
        return sign(claims, trustedKey);
    }

    /** A valid admin access token, for tests outside this package that check it is refused elsewhere. */
    public String adminToken() {
        return sign(validClaims().build());
    }

    /** A token derived from a valid admin token; public for tests of other packages (M1.4a step-up). */
    public String token(UnaryOperator<JWTClaimsSet.Builder> customizer) {
        return sign(customizer.apply(validClaims()).build());
    }

    /** An access token with these client roles of the core, in this order. */
    public String tokenWithRoles(String... roles) {
        return token(c -> c.claim("resource_access", Map.of(AUDIENCE, Map.of("roles", List.of(roles)))));
    }

    /** A valid token signed with the second key, which the JWKS publishes only after rotation. */
    String tokenSignedWithRotatedKey() {
        return sign(validClaims().build(), rotatedKey);
    }

    /** Simulates an identity-provider outage: the JWKS endpoint answers 503 while unavailable. */
    void setAvailable(boolean value) {
        available.set(value);
    }

    /** Publishes the second key next to the first, as Keycloak does during key rotation. */
    void publishRotatedKey(boolean value) {
        rotatedKeyPublished.set(value);
    }

    int jwksRequests() {
        return jwksRequests.get();
    }

    /** Same key id as the trusted key, different key material. */
    String signWithUntrustedKey(JWTClaimsSet claims) {
        return sign(claims, untrustedKeyWithSameKid);
    }

    /** An unsigned token ({@code alg: none}). */
    String unsigned(JWTClaimsSet claims) {
        return new PlainJWT(claims).serialize();
    }

    /** HS256 using the public modulus as shared secret: the classic algorithm-confusion attempt. */
    String hmacWithPublicKey(JWTClaimsSet claims) {
        try {
            byte[] secret = trustedKey.toRSAPublicKey().getEncoded();
            var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(trustedKey.getKeyID()).build(), claims);
            jwt.sign(new MACSigner(secret));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String sign(JWTClaimsSet claims, RSAKey key) {
        try {
            var header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(key.getKeyID())
                    .type(JOSEObjectType.JWT)
                    .build();
            var jwt = new SignedJWT(header, claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
