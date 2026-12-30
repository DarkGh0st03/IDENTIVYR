package io.identivyr.app.core.security;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Drives the real Keycloak browser login of a public client, as the Angular console does:
 * Authorization Code with PKCE (S256), the username and password form, then the TOTP form, then the
 * code exchange. HTML forms are submitted exactly as a browser would submit them.
 *
 * <p>Cookies are kept by hand because Keycloak marks them {@code Secure}. Browsers send secure
 * cookies to {@code http://localhost} (a secure context); {@link java.net.CookieManager} does not.
 */
public final class KeycloakBrowserLogin {

    static final String REDIRECT_URI = "http://localhost:4200/";

    private static final Pattern FORM = Pattern.compile("<form\\b[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ATTRIBUTE = Pattern.compile("\\b(id|action)=\"([^\"]*)\"");
    private static final Pattern TOTP_SECRET = Pattern.compile(
            "<input\\b[^>]*\\bname=\"totpSecret\"[^>]*\\bvalue=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final URI realm;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    private final Map<String, String> cookies = new LinkedHashMap<>();

    public KeycloakBrowserLogin(URI realm) {
        this.realm = realm;
    }

    /** Outcome of a login attempt: either tokens, or the page where the flow stopped. */
    public record Result(Optional<JsonNode> tokens, int lastStatus, String lastLocation, String lastPage) {

        public String accessToken() {
            return tokens.orElseThrow(() -> new AssertionError("login did not complete: status " + lastStatus
                    + ", location " + lastLocation)).get("access_token").asString();
        }
    }

    /**
     * Outcome of a first login with required actions.
     *
     * @param result tokens, or the page where the flow stopped
     * @param pages the required-action pages Keycloak showed, in order
     * @param totpSecret the TOTP secret enrolled during the flow, if any
     * @param silentAuthorizationDuringActions where a {@code prompt=none} authorization request,
     *     sent with the same browser cookies while the required actions were still pending, was
     *     redirected
     */
    public record FirstLogin(Result result, List<String> pages, String totpSecret, String silentAuthorizationDuringActions) {
    }

    /**
     * First login of a user with a temporary password and the {@code CONFIGURE_TOTP} and
     * {@code UPDATE_PASSWORD} required actions, as a browser would perform it. Each update-password
     * page consumes the next of {@code newPasswords}; a page shown again means the previous
     * candidate was refused. The flow stops as soon as Keycloak redirects back to the client, so a
     * code issued before all required actions are done would show as missing pages.
     */
    public FirstLogin firstLogin(String clientId, String username, String temporaryPassword, Deque<String> newPasswords)
            throws IOException, InterruptedException {
        String verifier = randomToken(32);
        String state = randomToken(16);
        HttpResponse<String> page = send(HttpRequest.newBuilder(URI.create(authorizeUri(clientId, state, verifier, false))).GET());
        Optional<String> loginAction = formAction(page.body(), "kc-form-login");
        if (page.statusCode() != 200 || loginAction.isEmpty()) {
            return new FirstLogin(stopped(page), List.of(), null, null);
        }
        HttpResponse<String> response = post(loginAction.get(), Map.of(
                "username", username, "password", temporaryPassword, "credentialId", ""));
        List<String> pages = new ArrayList<>();
        String totpSecret = null;
        String silent = null;
        for (int step = 0; step < 12; step++) {
            String location = response.headers().firstValue("Location").orElse("");
            if (response.statusCode() == 302 && location.startsWith(REDIRECT_URI)) {
                break;
            }
            if (response.statusCode() == 302) {
                response = send(HttpRequest.newBuilder(realm.resolve(location)).GET());
                continue;
            }
            Optional<String> totpAction = formAction(response.body(), "kc-totp-settings-form");
            Optional<String> passwordAction = formAction(response.body(), "kc-passwd-update-form");
            if (response.statusCode() == 200 && totpAction.isPresent()) {
                pages.add("CONFIGURE_TOTP");
                Matcher secret = TOTP_SECRET.matcher(response.body());
                if (!secret.find()) {
                    break;
                }
                totpSecret = secret.group(1);
                response = post(totpAction.get(), Map.of(
                        "totp", Totp.code(totpSecret, Clock.systemUTC()),
                        "totpSecret", totpSecret,
                        "userLabel", "first-login test"));
            } else if (response.statusCode() == 200 && passwordAction.isPresent() && !newPasswords.isEmpty()) {
                pages.add("UPDATE_PASSWORD");
                if (silent == null) {
                    silent = silentAuthorization(clientId);
                }
                String candidate = newPasswords.poll();
                response = post(passwordAction.get(), Map.of("password-new", candidate, "password-confirm", candidate));
            } else {
                break;
            }
        }
        return new FirstLogin(exchange(clientId, response, state, verifier), List.copyOf(pages), totpSecret, silent);
    }

    /** A {@code prompt=none} authorization request with the current cookies; returns its redirect. */
    private String silentAuthorization(String clientId) throws IOException, InterruptedException {
        HttpResponse<String> response = send(HttpRequest.newBuilder(
                URI.create(authorizeUri(clientId, randomToken(16), randomToken(32), true))).GET());
        return response.statusCode() + " " + response.headers().firstValue("Location").orElse("");
    }

    private String authorizeUri(String clientId, String state, String verifier, boolean silent) {
        Map<String, String> parameters = new LinkedHashMap<>(Map.of(
                "client_id", clientId,
                "response_type", "code",
                "scope", "openid",
                "redirect_uri", REDIRECT_URI,
                "state", state,
                "nonce", randomToken(16),
                "code_challenge", challenge(verifier),
                "code_challenge_method", "S256"));
        if (silent) {
            parameters.put("prompt", "none");
        }
        return realm + "/protocol/openid-connect/auth?" + form(parameters);
    }

    /** Code exchange after the redirect back to the client; any other response means "stopped". */
    private Result exchange(String clientId, HttpResponse<String> response, String state, String verifier)
            throws IOException, InterruptedException {
        String location = response.headers().firstValue("Location").orElse("");
        if (response.statusCode() != 302 || !location.startsWith(REDIRECT_URI)) {
            return stopped(response);
        }
        Map<String, String> callback = query(URI.create(location));
        if (!state.equals(callback.get("state")) || !callback.containsKey("code")) {
            return stopped(response);
        }
        HttpResponse<String> tokenResponse = post(realm + "/protocol/openid-connect/token", Map.of(
                "grant_type", "authorization_code",
                "client_id", clientId,
                "code", callback.get("code"),
                "redirect_uri", REDIRECT_URI,
                "code_verifier", verifier));
        if (tokenResponse.statusCode() != 200) {
            return stopped(tokenResponse);
        }
        return new Result(Optional.of(JSON.readTree(tokenResponse.body())), 200, location, "");
    }

    /**
     * Runs the flow. {@code otp} supplies the TOTP code when Keycloak shows the OTP form; it is not
     * called otherwise.
     */
    public Result login(String clientId, String username, String password, Supplier<String> otp) throws IOException, InterruptedException {
        String verifier = randomToken(32);
        String state = randomToken(16);
        HttpResponse<String> page = send(HttpRequest.newBuilder(URI.create(authorizeUri(clientId, state, verifier, false))).GET());
        Optional<String> loginAction = formAction(page.body(), "kc-form-login");
        if (page.statusCode() != 200 || loginAction.isEmpty()) {
            return stopped(page);
        }
        HttpResponse<String> response = post(loginAction.get(), Map.of(
                "username", username, "password", password, "credentialId", ""));

        Optional<String> otpAction = formAction(response.body(), "kc-otp-login-form");
        if (response.statusCode() == 200 && otpAction.isPresent()) {
            response = post(otpAction.get(), Map.of("otp", otp.get(), "login", "Sign in"));
        }
        return exchange(clientId, response, state, verifier);
    }

    /** Outcome of an authorization request in an existing browser session, and the forms Keycloak showed. */
    record Reauthentication(Result result, List<String> pages) {
    }

    /**
     * An authorization request in this browser session (its cookies), with extra request parameters such
     * as {@code max_age} or {@code prompt}. Submits the password form and the TOTP form if, and only if,
     * Keycloak shows them, and records which it showed.
     */
    Reauthentication authorize(String clientId, Map<String, String> extra, String username, String password,
            Supplier<String> otp)
            throws IOException, InterruptedException {
        String verifier = randomToken(32);
        String state = randomToken(16);
        Map<String, String> parameters = new LinkedHashMap<>(extra);
        String uri = authorizeUri(clientId, state, verifier, false) + (parameters.isEmpty() ? "" : "&" + form(parameters));
        HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create(uri)).GET());
        List<String> pages = new ArrayList<>();
        for (int step = 0; step < 6; step++) {
            String location = response.headers().firstValue("Location").orElse("");
            if (response.statusCode() == 302 && location.startsWith(REDIRECT_URI)) {
                break;
            }
            if (response.statusCode() == 302) {
                response = send(HttpRequest.newBuilder(realm.resolve(location)).GET());
                continue;
            }
            Optional<String> loginAction = formAction(response.body(), "kc-form-login");
            Optional<String> otpAction = formAction(response.body(), "kc-otp-login-form");
            if (response.statusCode() == 200 && loginAction.isPresent()) {
                pages.add("PASSWORD");
                response = post(loginAction.get(), Map.of("username", username, "password", password, "credentialId", ""));
            } else if (response.statusCode() == 200 && otpAction.isPresent()) {
                pages.add("OTP");
                response = post(otpAction.get(), Map.of("otp", otp.get(), "login", "Sign in"));
            } else {
                break;
            }
        }
        return new Reauthentication(exchange(clientId, response, state, verifier), List.copyOf(pages));
    }

    private Result stopped(HttpResponse<String> response) {
        return new Result(Optional.empty(), response.statusCode(),
                response.headers().firstValue("Location").orElse(""), response.body());
    }

    private HttpResponse<String> post(String url, Map<String, String> fields) throws IOException, InterruptedException {
        return send(HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(fields))));
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        if (!cookies.isEmpty()) {
            request.header("Cookie", cookies.entrySet().stream()
                    .map(cookie -> cookie.getKey() + "=" + cookie.getValue())
                    .collect(Collectors.joining("; ")));
        }
        HttpResponse<String> response = http.send(request.timeout(Duration.ofSeconds(30)).build(),
                HttpResponse.BodyHandlers.ofString());
        for (String header : response.headers().allValues("Set-Cookie")) {
            String pair = header.split(";", 2)[0];
            int equals = pair.indexOf('=');
            if (equals > 0) {
                cookies.put(pair.substring(0, equals).strip(), pair.substring(equals + 1).strip());
            }
        }
        return response;
    }

    /** The action URL of the form with the given id, HTML entities decoded. */
    static Optional<String> formAction(String html, String formId) {
        Matcher form = FORM.matcher(html);
        while (form.find()) {
            String id = null;
            String action = null;
            Matcher attribute = ATTRIBUTE.matcher(form.group());
            while (attribute.find()) {
                if (attribute.group(1).equals("id")) {
                    id = attribute.group(2);
                } else {
                    action = attribute.group(2);
                }
            }
            if (formId.equals(id) && action != null) {
                return Optional.of(action.replace("&amp;", "&"));
            }
        }
        return Optional.empty();
    }

    private static Map<String, String> query(URI uri) {
        Map<String, String> values = new LinkedHashMap<>();
        String raw = uri.getRawQuery();
        if (raw == null) {
            return values;
        }
        for (String pair : raw.split("&")) {
            String[] parts = pair.split("=", 2);
            values.put(decode(parts[0]), parts.length > 1 ? decode(parts[1]) : "");
        }
        return values;
    }

    private static String decode(String value) {
        return java.net.URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    static String form(Map<String, String> fields) {
        return fields.entrySet().stream()
                .map(field -> URLEncoder.encode(field.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }

    public static String randomToken(int bytes) {
        byte[] value = new byte[bytes];
        RANDOM.nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static String challenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
