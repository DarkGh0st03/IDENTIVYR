package io.identivyr.app.approvalauthority.support;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;
import tools.jackson.databind.json.JsonMapper;

/**
 * An OpenID provider for the negative cases that a real Keycloak does not produce on request: another authentication
 * level, an old authentication, a false signature, no answer. It checks the client's secret, redirect address, PKCE and
 * nonce as a provider does. {@code KeycloakApprovalIT} covers the real one.
 */
public final class LocalIdentityProvider {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** How userinfo answers when asked again for a decision. */
    public enum Userinfo { NORMAL, UNAUTHORIZED, FORBIDDEN, ERROR, REDIRECT, OTHER_SUBJECT, NOT_JSON, TOO_LARGE, SILENT, NO_ROLES }

    /** What the next sign-in produces. */
    public record Login(String subject, String name, List<String> roles, String acr, Instant authenticatedAt, String issuer, String audience,
            boolean trustedKey, boolean sameNonce) {
    }

    public final String clientId;
    public final String clientSecret = AuthorityTestDatabase.secret();
    private final Clock clock;
    private final HttpServer server;
    private final KeyPair key = rsa();
    private final KeyPair untrustedKey = rsa();
    private final Map<String, Map<String, String>> codes = new ConcurrentHashMap<>();
    private final Map<String, Login> tokens = new ConcurrentHashMap<>();
    public volatile Userinfo userinfo = Userinfo.NORMAL;
    public volatile Map<String, String> lastAuthorization = Map.of();
    /** The key set answers with a redirect to where the real one is. */
    public volatile boolean redirectedKeys;
    private volatile Login next;

    public LocalIdentityProvider(String clientId, Clock clock) {
        this.clientId = clientId;
        this.clock = clock;
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        String base = "/realms/test/protocol/openid-connect/";
        server.createContext(base + "auth", this::authorize);
        server.createContext(base + "token", this::token);
        server.createContext(base + "certs", x -> {
            if (redirectedKeys && x.getRequestURI().getRawQuery() == null) {
                x.getResponseHeaders().add("Location", issuer() + "/protocol/openid-connect/certs?moved");
                answer(x, 302, "");
            } else {
                answer(x, 200, jwks());
            }
        });
        server.createContext(base + "userinfo", this::userinfo);
        server.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread thread = new Thread(r, "local-idp");
            thread.setDaemon(true);
            return thread;
        }));
        server.start();
    }

    public String issuer() {
        return "http://localhost:" + server.getAddress().getPort() + "/realms/test";
    }

    public Login login(String subject, String name, String... roles) {
        return new Login(subject, name, List.of(roles), "mfa", clock.instant(), issuer(), clientId, true, true);
    }

    public void next(Login login) {
        next = login;
    }

    public java.util.Set<String> issuedTokens() {
        return java.util.Set.copyOf(tokens.keySet());
    }

    private void authorize(HttpExchange x) throws IOException {
        Map<String, String> q = form(x.getRequestURI().getRawQuery());
        lastAuthorization = q;
        String code = AuthorityTestDatabase.secret();
        codes.put(code, q);
        x.getResponseHeaders().add("Location", q.get("redirect_uri") + "?code=" + code + "&state=" + java.net.URLEncoder.encode(q.get("state"), StandardCharsets.UTF_8));
        x.sendResponseHeaders(302, -1);
        x.close();
    }

    private void token(HttpExchange x) throws IOException {
        Map<String, String> f = form(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        Map<String, String> q = codes.remove(String.valueOf(f.get("code")));
        String basic = "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
        if (q == null || !basic.equals(x.getRequestHeaders().getFirst("Authorization")) || !q.get("redirect_uri").equals(f.get("redirect_uri"))
                || !challenge(f.get("code_verifier")).equals(q.get("code_challenge"))) {
            answer(x, 400, "{\"error\":\"invalid_grant\"}");
            return;
        }
        Login login = next;
        String access = AuthorityTestDatabase.secret();
        tokens.put(access, login);
        long now = clock.instant().getEpochSecond();
        Map<String, Object> claims = new HashMap<>(Map.of("iss", login.issuer(), "sub", login.subject(), "aud", login.audience(), "azp", clientId,
                "exp", now + 300, "iat", now, "nonce", login.sameNonce() ? q.get("nonce") : "other", "acr", login.acr(), "preferred_username", login.name()));
        if (login.authenticatedAt() != null) {
            claims.put("auth_time", login.authenticatedAt().getEpochSecond());
        }
        answer(x, 200, JSON.writeValueAsString(Map.of("access_token", access, "token_type", "Bearer", "expires_in", 300, "scope", "openid profile",
                "id_token", sign(JSON.writeValueAsString(claims), login.trustedKey() ? key : untrustedKey))));
    }

    private void userinfo(HttpExchange x) throws IOException {
        String header = String.valueOf(x.getRequestHeaders().getFirst("Authorization"));
        Login login = header.startsWith("Bearer ") ? tokens.get(header.substring(7)) : null;
        Userinfo how = login == null ? Userinfo.UNAUTHORIZED : userinfo;
        switch (how) {
            case UNAUTHORIZED -> answer(x, 401, "");
            case FORBIDDEN -> answer(x, 403, "");
            case ERROR -> answer(x, 500, "");
            case REDIRECT -> {
                x.getResponseHeaders().add("Location", x.getRequestURI() + "?again");
                answer(x, 302, "");
            }
            case NOT_JSON -> answer(x, 200, "<html>");
            case TOO_LARGE -> answer(x, 200, info(login.subject(), login.roles()).replaceFirst("\\{", "{\"x\":\"" + "x".repeat(70_000) + "\","));
            case SILENT -> {
                try {
                    Thread.sleep(3000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                x.close();
            }
            case OTHER_SUBJECT -> answer(x, 200, info("someone-else", login.roles()));
            case NO_ROLES -> answer(x, 200, info(login.subject(), List.of()));
            case NORMAL -> answer(x, 200, info(login.subject(), login.roles()));
        }
    }

    private String info(String subject, List<String> roles) {
        return JSON.writeValueAsString(Map.of("sub", subject, "resource_access", Map.of(clientId, Map.of("roles", roles))));
    }

    private String jwks() {
        RSAPublicKey k = (RSAPublicKey) key.getPublic();
        return "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"k\",\"n\":\"" + number(k.getModulus()) + "\",\"e\":\""
                + number(k.getPublicExponent()) + "\"}]}";
    }

    private static String sign(String claims, KeyPair key) {
        try {
            String input = encode("{\"alg\":\"RS256\",\"kid\":\"k\"}".getBytes(StandardCharsets.UTF_8)) + "." + encode(claims.getBytes(StandardCharsets.UTF_8));
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initSign(key.getPrivate());
            s.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + encode(s.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String challenge(String verifier) {
        try {
            return encode(MessageDigest.getInstance("SHA-256").digest(String.valueOf(verifier).getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String number(BigInteger value) {
        byte[] b = value.toByteArray();
        return encode(b[0] == 0 ? Arrays.copyOfRange(b, 1, b.length) : b);
    }

    private static String encode(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static KeyPair rsa() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void answer(HttpExchange x, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().add("Content-Type", "application/json");
        x.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            x.getResponseBody().write(bytes);
        }
        x.close();
    }

    static Map<String, String> form(String text) {
        return Arrays.stream(text.split("&")).map(p -> p.split("=", 2)).collect(Collectors.toMap(p -> p[0],
                p -> URLDecoder.decode(p[1], StandardCharsets.UTF_8)));
    }

}
