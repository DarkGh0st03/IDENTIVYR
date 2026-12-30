package io.identivyr.app.core.idp;

import io.identivyr.platform.security.IdentityProviderChannel;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads the events of the realm, with a client that can do nothing else (ADR-062). It asks and never changes. An answer
 * that is not what Keycloak documents is no answer; nothing of an answer is ever in a message.
 */
final class IdpEventReader {

    static final int PAGE = 100;
    static final int MAX_ANSWER = 16 * 1024 * 1024;
    private static final int MAX_TOKEN_ANSWER = 64 * 1024;
    /** A token of the client lives for a minute. */
    private static final Duration TOKEN_USE = Duration.ofSeconds(30);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** What the realm records. */
    record Recording(boolean adminEvents, boolean adminEventDetails, boolean userEvents, Set<String> userTypes, Duration userLifetime) {
    }

    /** Takes a page of events, oldest first. */
    @FunctionalInterface
    interface Page<E extends Exception> {
        void take(List<JsonNode> events) throws E;
    }

    /** The code says why, and is written here: it repeats nothing of the answer. */
    static final class ReadException extends Exception {
        private static final long serialVersionUID = 1L;
        private final String code;

        ReadException(String code) {
            super(code);
            this.code = code;
        }

        String code() {
            return code;
        }
    }

    private static final class TooLargeException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    private final URI issuer;
    private final URI administration;
    private final IdpEventsProperties properties;
    private final int maxAnswer;
    private final IdentityProviderChannel channel;
    private final HttpClient http;
    private String token;
    private long tokenAt;

    IdpEventReader(URI issuer, IdpEventsProperties properties, IdentityProviderChannel channel) {
        this(issuer, properties, channel, MAX_ANSWER);
    }

    IdpEventReader(URI issuer, IdpEventsProperties properties, IdentityProviderChannel channel, int maxAnswer) {
        this.issuer = issuer;
        this.administration = IdpEventsProperties.administration(issuer);
        this.properties = properties;
        this.maxAnswer = maxAnswer;
        this.channel = channel;
        this.http = channel.client("identivyr.security.admin-oidc.issuer-uri", issuer, properties.timeout());
    }

    Recording recording() throws ReadException {
        JsonNode c;
        try {
            c = get("/events/config");
        } catch (TooLargeException e) {
            throw new ReadException("idp-answer-not-valid");
        }
        if (!c.path("adminEventsEnabled").isBoolean() || !c.path("adminEventsDetailsEnabled").isBoolean() || !c.path("eventsEnabled").isBoolean()) {
            throw new ReadException("idp-answer-not-valid");
        }
        Set<String> types = new HashSet<>();
        c.path("enabledEventTypes").forEach(t -> types.add(t.asString("")));
        return new Recording(c.path("adminEventsEnabled").asBoolean(), c.path("adminEventsDetailsEnabled").asBoolean(), c.path("eventsEnabled").asBoolean(), types,
                Duration.ofSeconds(Math.max(0, c.path("eventsExpiration").asLong(0))));
    }

    /**
     * Gives every event since {@code from}, oldest first, page by page. Pages are asked by time and not by position: the realm
     * deletes its oldest events meanwhile, and a position would skip others. The last instant is therefore read twice, and what
     * was already given is not given again.
     */
    <E extends Exception> void events(IdpEvent.Kind kind, Instant from, Page<E> page) throws ReadException, E {
        long since = Math.max(0, from.toEpochMilli());
        Set<String> given = new HashSet<>();
        int size = PAGE;
        while (true) {
            int asked = size + given.size();
            JsonNode answer;
            try {
                answer = get(path(kind, since, asked));
            } catch (TooLargeException e) {
                if (size == 1) {
                    throw new ReadException("idp-event-too-large");
                }
                size = size / 2;
                continue;
            }
            if (!answer.isArray()) {
                throw new ReadException("idp-answer-not-valid");
            }
            List<JsonNode> fresh = new ArrayList<>();
            long last = since;
            for (JsonNode event : answer) {
                long time = event.path("time").asLong(-1);
                if (time < last || !event.path("id").isString()) {
                    throw new ReadException("idp-answer-not-valid"); // not in order, or earlier than asked
                }
                if (time > last) {
                    given.clear();
                    last = time;
                }
                if (given.add(event.path("id").asString())) {
                    fresh.add(event);
                }
            }
            since = last;
            if (!fresh.isEmpty()) {
                page.take(fresh);
            }
            if (answer.size() < asked) {
                return;
            }
            if (fresh.isEmpty()) {
                throw new ReadException("idp-answer-not-valid"); // more than was asked for would be needed to go on
            }
        }
    }

    private static String path(IdpEvent.Kind kind, long since, int max) {
        if (kind == IdpEvent.Kind.ADMIN) {
            return "/admin-events?direction=asc&first=0&max=" + max + "&dateFrom=" + since;
        }
        return "/events?direction=asc&first=0&max=" + max + "&dateFrom=" + since + "&type=" + String.join("&type=", IdpEvent.USER_TYPES);
    }

    private JsonNode get(String path) throws ReadException, TooLargeException {
        if (token == null || System.nanoTime() - tokenAt > TOKEN_USE.toNanos()) {
            token = signIn();
            tokenAt = System.nanoTime();
        }
        return send(HttpRequest.newBuilder(URI.create(administration + path)).header("Authorization", "Bearer " + token).GET(), maxAnswer,
                "idp-refused");
    }

    private String signIn() throws ReadException {
        String form = "grant_type=client_credentials&client_id=" + encoded(properties.clientId()) + "&client_secret="
                + encoded(properties.clientSecret());
        JsonNode answer;
        try {
            answer = send(HttpRequest.newBuilder(URI.create(issuer + "/protocol/openid-connect/token"))
                    .header("Content-Type", "application/x-www-form-urlencoded").POST(BodyPublishers.ofString(form)), MAX_TOKEN_ANSWER,
                    "idp-sign-in-refused");
        } catch (TooLargeException e) {
            throw new ReadException("idp-answer-not-valid");
        }
        String value = answer.path("access_token").asString("");
        if (!value.matches("[A-Za-z0-9._~+/=-]{1,16384}")) {
            throw new ReadException("idp-answer-not-valid");
        }
        return value;
    }

    private JsonNode send(HttpRequest.Builder request, int limit, String refused) throws ReadException, TooLargeException {
        try {
            HttpResponse<InputStream> answer = http.send(request.timeout(properties.timeout()).header("Accept", "application/json").build(),
                    BodyHandlers.ofInputStream());
            try (InputStream in = answer.body()) {
                if (answer.statusCode() >= 400 && answer.statusCode() < 500) {
                    throw new ReadException(refused);
                }
                if (answer.statusCode() != 200) {
                    throw new ReadException("idp-unavailable");
                }
                byte[] body = in.readNBytes(limit + 1);
                if (body.length > limit) {
                    throw new TooLargeException();
                }
                return JSON.readTree(new String(body, StandardCharsets.UTF_8));
            }
        } catch (TooLargeException e) {
            throw e;
        } catch (IOException e) {
            channel.failed(e);
            throw new ReadException("idp-unavailable");
        } catch (JacksonException e) {
            throw new ReadException("idp-answer-not-valid");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ReadException("idp-unavailable");
        }
    }

    private static String encoded(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
