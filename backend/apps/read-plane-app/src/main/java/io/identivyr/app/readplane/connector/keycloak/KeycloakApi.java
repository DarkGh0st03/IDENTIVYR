package io.identivyr.app.readplane.connector.keycloak;

import io.identivyr.app.readplane.connector.keycloak.KeycloakTransport.Response;
import io.identivyr.app.readplane.connector.keycloak.Shape.Selected;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ErrorClass;
import java.io.IOException;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.function.IntFunction;
import javax.net.ssl.SSLException;

/**
 * Asks Keycloak for lists and objects, signing in again when the access token is about to expire.
 *
 * <p>Refusals for the moment (429, 5xx, time-outs, connection failures) are asked again a few times, never before the
 * time that the server names nor after the run's deadline. A 401 is asked again once, with a new token: the old one may
 * have been revoked. What still fails stops the run, except the two answers a caller can account for: {@code 403} and
 * {@code 404}. A run that needs more requests than allowed is refused, never cut short.
 *
 * <p>Answers are parsed for the wanted fields and dropped. No part of an answer is in a problem, an error or a log.
 */
final class KeycloakApi {

    static final int ATTEMPTS = 3;
    /** A token is renewed when it has less than this to live. */
    private static final Duration MARGIN = Duration.ofSeconds(30);
    private static final Shape TOKEN = Shape.of("access_token", "expires_in");
    private static final byte[] REFRESH = "\"refresh_token\"".getBytes(StandardCharsets.US_ASCII);
    private static final Shape CLAIMS = Shape.of("iss", "sub", "realm_access.roles", "resource_access.realm-management.roles");

    private final KeycloakTransport transport;
    private final Clock clock;
    private final Instant deadline;
    private final int pageSize;
    private final int maxRequests;
    private final Duration backoff;
    private int requests;
    private String token;
    private Instant renewAt = Instant.MIN;

    KeycloakApi(KeycloakTransport transport, Clock clock, Instant deadline, int pageSize, int maxRequests, Duration backoff) {
        this.transport = transport;
        this.clock = clock;
        this.deadline = deadline;
        this.pageSize = pageSize;
        this.maxRequests = maxRequests;
        this.backoff = backoff;
    }

    /** An answer that was refused with 403 or did not exist (404), or a body to read. */
    record Answer(int status, byte[] body) {

        boolean ok() {
            return status == 200;
        }
    }

    /** What the access token says of its holder. The token came over the verified connection to the server that issued it. */
    Selected claims() throws ConnectorException {
        String[] parts = token().split("\\.", -1);
        if (parts.length != 3) {
            throw invalid();
        }
        try {
            return CLAIMS.object(Base64.getUrlDecoder().decode(parts[1])).orElseThrow(KeycloakApi::invalid);
        } catch (IllegalArgumentException e) {
            throw invalid();
        }
    }

    /** Signs in again, so that the next answers and {@link #claims} follow the rights as they are now. */
    void renew() throws ConnectorException {
        renewAt = Instant.MIN;
        token();
    }

    Answer get(Route route) throws ConnectorException {
        boolean renewed = false;
        while (true) {
            String current = token();
            Response r = send(() -> transport.get(route, current));
            if (r.status() == 401 && !renewed) {
                renewed = true;
                renewAt = Instant.MIN;
                continue;
            }
            return switch (r.status()) {
                case 200, 403, 404 -> new Answer(r.status(), r.body());
                case 401 -> throw new ConnectorException(ErrorClass.AUTHENTICATION, "keycloak.unauthenticated");
                default -> throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "keycloak.unexpected-status");
            };
        }
    }

    /** One object, or empty if it does not exist (404). */
    Optional<Selected> object(Route route, Shape shape) throws ConnectorException {
        Answer a = allowed(get(route));
        return a.ok() ? Optional.of(shape.object(a.body()).orElseThrow(KeycloakApi::invalid)) : Optional.empty();
    }

    /** A list that comes in one answer, or empty if its owner does not exist (404). */
    Optional<List<Selected>> list(Route route, Shape shape) throws ConnectorException {
        Answer a = allowed(get(route));
        return a.ok() ? Optional.of(shape.list(a.body()).orElseThrow(KeycloakApi::invalid)) : Optional.empty();
    }

    /** Receives the entries of a list as they come. */
    interface Entries {
        void entry(Selected s) throws ConnectorException;
    }

    /**
     * Every page of a list; false if its owner does not exist (404). A page shorter than asked for is the last one, except
     * where accounts have just left their directory: Keycloak takes a page and then leaves them out of it. The reader
     * counts them first ({@link RealmReader}), and trusts the end of a list only if there are none.
     */
    boolean pages(IntFunction<Route> page, Shape shape, Entries entries) throws ConnectorException {
        return pages(page, shape, entries, pageSize);
    }

    /** Every page of a list whose pages can be short before the last one: it ends with a page that holds nothing. */
    boolean pagesToEmpty(IntFunction<Route> page, Shape shape, Entries entries) throws ConnectorException {
        return pages(page, shape, entries, 1);
    }

    private boolean pages(IntFunction<Route> page, Shape shape, Entries entries, int enough) throws ConnectorException {
        for (int first = 0;; first += pageSize) {
            Optional<List<Selected>> read = list(page.apply(first), shape);
            if (read.isEmpty()) {
                return false;
            }
            for (Selected s : read.get()) {
                entries.entry(s);
            }
            if (read.get().size() < enough) {
                return true;
            }
        }
    }

    int pageSize() {
        return pageSize;
    }

    static ConnectorException forbidden() {
        return new ConnectorException(ErrorClass.AUTHORIZATION, "keycloak.forbidden");
    }

    static ConnectorException invalid() {
        return new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-response");
    }

    private static Answer allowed(Answer a) throws ConnectorException {
        if (a.status() == 403) {
            throw forbidden();
        }
        return a;
    }

    private String token() throws ConnectorException {
        if (token == null || !clock.instant().isBefore(renewAt)) {
            Response r = send(transport::signIn);
            if (r.status() == 400 || r.status() == 401) {
                throw new ConnectorException(ErrorClass.AUTHENTICATION, "keycloak.unauthenticated");
            }
            if (r.status() != 200) {
                throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "keycloak.unexpected-status");
            }
            if (KeycloakTransport.contains(r.body(), REFRESH)) {
                // Keycloak keeps a session for every sign-in of such a client. Looked for, never made into a value.
                throw new ConnectorException(ErrorClass.CONFIGURATION, "keycloak.reader-keeps-sessions");
            }
            Selected s = TOKEN.object(r.body()).orElseThrow(KeycloakApi::invalid);
            token = s.text("access_token").filter(t -> t.matches("[A-Za-z0-9._~+/=-]{16,16384}")).orElseThrow(KeycloakApi::invalid);
            long seconds;
            try {
                seconds = Math.clamp(Long.parseLong(s.text("expires_in").orElse("0")), 0, 86_400);
            } catch (NumberFormatException e) {
                throw invalid();
            }
            // A token that lives less than the margin is used once and asked for again.
            renewAt = clock.instant().plusSeconds(seconds).minus(MARGIN);
        }
        return token;
    }

    private interface Exchange {
        Response send() throws IOException, InterruptedException;
    }

    private Response send(Exchange exchange) throws ConnectorException {
        ConnectorException last = null;
        Duration asked = Duration.ZERO;
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            Duration own = backoff.multipliedBy(attempt - 1L);
            Duration wait = asked.compareTo(own) > 0 ? asked : own;
            if (!clock.instant().plus(wait).isBefore(deadline)) {
                throw last != null ? last : new ConnectorException(ErrorClass.TIMEOUT, "discovery.deadline-reached");
            }
            if (++requests > maxRequests) {
                throw new ConnectorException(ErrorClass.LIMIT_EXCEEDED, "keycloak.too-many-requests");
            }
            try {
                Thread.sleep(wait);
                Response r = exchange.send();
                if (r.status() != 429 && r.status() < 500) {
                    return r;
                }
                asked = r.retryAfter();
                last = new ConnectorException(ErrorClass.UNAVAILABLE, r.status() == 429 ? "keycloak.throttled" : "keycloak.server-error");
            } catch (KeycloakTransport.TooLargeException e) {
                throw new ConnectorException(ErrorClass.LIMIT_EXCEEDED, "keycloak.answer-too-large");
            } catch (SSLException e) {
                throw new ConnectorException(ErrorClass.AUTHENTICATION, "keycloak.tls");
            } catch (HttpTimeoutException e) {
                last = new ConnectorException(ErrorClass.TIMEOUT, "keycloak.timeout");
            } catch (IOException e) {
                last = new ConnectorException(ErrorClass.UNAVAILABLE, "keycloak.unreachable");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ConnectorException(ErrorClass.INTERNAL, "discovery.interrupted");
            }
        }
        throw last;
    }
}
