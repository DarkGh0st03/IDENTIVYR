package io.identivyr.app.core.idp;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.identivyr.app.core.idp.IdpEventCollection.Gap;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.platform.security.IdentityProviderChannel;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/** Collections of events that the real Keycloak cannot be made to give in {@link IdpEventsCollectIT}, with the real database. */
class IdpEventCollectionIT {

    private static final Instant NOON = Instant.parse("2026-12-20T12:00:00Z");

    private final PlatformTestDatabase db = PlatformTestDatabase.dedicated();
    /** The administrative events that the identity provider has, by identifier. */
    private final Map<String, Map.Entry<Instant, String>> events = new TreeMap<>();
    private HttpServer server;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] body = answer(exchange.getRequestURI().toString()).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
        db.close();
    }

    private String answer(String path) {
        if (path.endsWith("/token")) {
            return "{\"access_token\":\"abc\"}";
        }
        if (path.endsWith("/events/config")) {
            return "{\"adminEventsEnabled\":true,\"adminEventsDetailsEnabled\":true,\"eventsEnabled\":true,\"eventsExpiration\":2592000,\"enabledEventTypes\":[\""
                    + String.join("\",\"", IdpEvent.USER_TYPES) + "\"]}";
        }
        if (!path.contains("/admin-events?")) {
            return "[]";
        }
        long from = Long.parseLong(path.replaceAll(".*dateFrom=(\\d+).*", "$1"));
        return events.entrySet().stream().filter(e -> e.getValue().getKey().toEpochMilli() >= from)
                .sorted(Comparator.comparing(e -> e.getValue().getKey()))
                .map(e -> "{\"id\":\"" + e.getKey() + "\",\"time\":" + e.getValue().getKey().toEpochMilli() + ",\"operationType\":\"UPDATE\",\"resourceType\":\""
                        + e.getValue().getValue() + "\"}")
                .collect(Collectors.joining(",", "[", "]"));
    }

    private void happened(Instant at, String resource) {
        events.put(UUID.randomUUID().toString(), Map.entry(at, resource));
    }

    private IdpEventCollection.Result collect() throws Exception {
        IdpEventsProperties properties = new IdpEventsProperties("c", "s", null, Duration.ofSeconds(5));
        return new IdpEventCollection(new DriverManagerDataSource(db.jdbcUrl(), "identivyr_app", db.appPassword()),
                new IdpEventReader(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/realms/r"), properties,
                        new IdentityProviderChannel(null, "loopback")),
                properties.adminEventsLifetime(), Clock.fixed(NOON.plus(Duration.ofHours(1)), Clock.systemUTC().getZone())).collect();
    }

    private String lastCollection() {
        return db.superuser("SELECT outcome || ' ' || (payload::jsonb ->> 'gaps') FROM identivyr.ledger_event "
                + "WHERE event_type = 'idp.events_collected' ORDER BY sequence DESC LIMIT 1");
    }

    @Test
    @DisplayName("SR-006: an event of a form that is not known is a gap; the others are collected, before and after it")
    void notReadable() throws Exception {
        happened(NOON, "USER");
        assertThat(collect().gaps()).isEmpty();
        assertThat(lastCollection()).isEqualTo("SUCCESS []");
        happened(NOON.plusSeconds(1), "not a word");
        happened(NOON.plusSeconds(2), "USER");

        IdpEventCollection.Result result = collect();

        assertThat(result.gaps()).containsExactly(Gap.EVENT_NOT_READABLE);
        assertThat(result.recorded()).isEqualTo(1);
        assertThat(lastCollection()).isEqualTo("FAILURE [\"event-not-readable\"]");
        assertThat(db.superuser("SELECT count(*) FROM identivyr.ledger_event WHERE payload LIKE '%not a word%'")).isEqualTo("0");
    }

    @Test
    @DisplayName("SR-006: an event written late, with a time before the last one collected, is still found within ten minutes, and once")
    void writtenLate() throws Exception {
        happened(NOON, "USER");
        assertThat(collect().recorded()).isEqualTo(1);
        happened(NOON.minus(Duration.ofMinutes(9)), "USER");
        assertThat(List.of(collect().recorded(), collect().recorded())).containsExactly(1L, 0L);
        happened(NOON.minus(Duration.ofMinutes(11)), "USER");
        assertThat(collect().recorded()).as("later than that it is not found, as the guide says").isZero();
    }
}
