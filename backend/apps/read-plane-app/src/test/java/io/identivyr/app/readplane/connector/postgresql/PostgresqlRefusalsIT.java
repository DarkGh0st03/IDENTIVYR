package io.identivyr.app.readplane.connector.postgresql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import java.net.ConnectException;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;

/**
 * What the PostgreSQL connector does when a real PostgreSQL refuses it: for the moment (no free connection, recovering,
 * stopping), which is asked again a few times, and for good (a certificate of another role), which is not.
 * The tests run in order: the last one stops the server.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class PostgresqlRefusalsIT {

    private static final List<Duration> WAITS = List.of(Duration.ofMillis(100), Duration.ofMillis(200), Duration.ofMillis(400));
    private static final int ATTEMPTS = WAITS.size() + 1;
    private static final String NO_CONNECTION = "ALTER ROLE idv_discovery CONNECTION LIMIT 0;";
    private static final String CONNECTIONS = "ALTER ROLE idv_discovery CONNECTION LIMIT -1;";

    private static final ObservationSink NOTHING = new ObservationSink() {
        @Override
        public void object(ObjectObservation o) {
        }

        @Override
        public void relationship(RelationshipObservation r) {
        }
    };

    private PostgresTarget target;
    /** What a run says when nothing is refused. */
    private Set<String> undisturbed;

    /** One discovery, with every login it tried and what stopped it, if anything. */
    private static final class Discovery {
        final List<Long> logins = new ArrayList<>();
        final Set<String> seen = new TreeSet<>();
        DiscoveryResult result;
        ConnectorException failure;
    }

    @BeforeAll
    void start() throws ConnectorException {
        target = new PostgresTarget();
        target.superuser(PostgresqlConnectorIT.FIXTURE);
        Discovery first = discover(db -> { });
        assertThat(first.logins).as("one login for each database").hasSize(2);
        undisturbed = first.seen;
        assertThat(undisturbed).isNotEmpty();
    }

    @AfterAll
    void stop() {
        if (target != null) {
            target.close();
        }
    }

    private interface Before {
        void login(int number) throws SQLException;
    }

    private Discovery discover(Before before) throws ConnectorException {
        ConnectorConfiguration configuration = target.configuration("it_app,it_other", "it_app.ledger", Map.of());
        return discover(configuration, target.connections(configuration, PostgresTarget.DISCOVERY), WAITS, Duration.ofMinutes(2), before);
    }

    private static Discovery discover(ConnectorConfiguration configuration, PostgresqlConnector.Connections real, List<Duration> waits,
            Duration limit, Before before) throws ConnectorException {
        Discovery d = new Discovery();
        PostgresqlConnector.Connections counted = db -> {
            before.login(d.logins.size() + 1);
            d.logins.add(System.nanoTime());
            return real.open(db);
        };
        try {
            d.result = new PostgresqlConnector(configuration, Clock.systemUTC(), counted, waits).discoverFull(
                    new DiscoveryRequest(RunId.random(), Instant.now().plus(limit)), new ObservationSink() {
                        @Override
                        public void object(ObjectObservation o) {
                            d.seen.add(o.object() + " " + o.facts().values());
                        }

                        @Override
                        public void relationship(RelationshipObservation r) {
                            d.seen.add(r.key());
                        }
                    });
        } catch (ConnectorException e) {
            d.failure = e;
        }
        return d;
    }

    private static void refusedFourTimes(Discovery d, String code) {
        assertThat(d.failure).as("the run fails with its cause").isNotNull();
        assertThat(d.failure.code()).isEqualTo(code);
        assertThat(d.failure.errorClass()).isEqualTo(ErrorClass.UNAVAILABLE);
        assertThat(d.seen).as("nothing is said about the source").isEmpty();
        // The first database is asked for with every attempt; after that the server is taken as overloaded.
        assertThat(d.logins).hasSize(ATTEMPTS + 1);
        for (int i = 0; i < WAITS.size(); i++) {
            assertThat(Duration.ofNanos(d.logins.get(i + 1) - d.logins.get(i))).as("wait " + i).isGreaterThanOrEqualTo(WAITS.get(i));
        }
    }

    private void sameAsUndisturbed(Discovery d) {
        assertThat(d.failure).isNull();
        assertThat(d.result.problems()).isEmpty();
        assertThat(d.result.coverage()).isNotEmpty().allMatch(c -> c.status() == CoverageStatus.COMPLETE);
        assertThat(d.seen).isEqualTo(undisturbed);
    }

    @Test
    @Order(1)
    @DisplayName("No connection for the role, then one: the run is complete and says what an undisturbed one does")
    void refusedThenAccepted() throws ConnectorException {
        target.superuser(NO_CONNECTION);
        try {
            Discovery d = discover(login -> {
                if (login == 3) {
                    target.superuser(CONNECTIONS);
                }
            });
            sameAsUndisturbed(d);
            assertThat(d.logins).as("two refusals, then one login for each database").hasSize(4);

            // The connector as the product makes it, with its own waits.
            target.superuser(NO_CONNECTION);
            ConnectorConfiguration one = target.configuration("it_app", null, Map.of());
            PostgresqlConnector.Connections real = target.connections(one, PostgresTarget.DISCOVERY);
            List<Long> logins = new ArrayList<>();
            assertThat(new PostgresqlConnector(one, Clock.systemUTC(), db -> {
                if (!logins.isEmpty()) {
                    target.superuser(CONNECTIONS);
                }
                logins.add(System.nanoTime());
                return real.open(db);
            }).discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(120)), NOTHING).problems()).isEmpty();
            assertThat(Duration.ofNanos(logins.get(1) - logins.get(0))).isGreaterThanOrEqualTo(Duration.ofSeconds(1));
        } finally {
            target.superuser(CONNECTIONS);
        }
    }

    @Test
    @Order(2)
    @DisplayName("Every slot of the server taken: a few spaced attempts, then the run fails and names the cause")
    void everySlotTaken() throws Exception {
        List<Connection> held = new ArrayList<>();
        try {
            SQLException full = null;
            while (full == null) {
                try {
                    held.add(target.writableConnection(PostgresTarget.OVERPRIVILEGED, "it_app"));
                } catch (SQLException e) {
                    full = e;
                }
            }
            assertThat(full.getSQLState()).isEqualTo("53300");
            refusedFourTimes(discover(login -> { }), "postgresql.too-many-connections");
        } finally {
            for (Connection c : held) {
                c.close();
            }
        }
    }

    @Test
    @Order(3)
    @DisplayName("Refused only for the second database: its partitions fail, the first ones stay complete, nothing is absent")
    void refusedForTheSecondDatabase() throws ConnectorException {
        try {
            Discovery d = discover(login -> {
                if (login == 2) {
                    target.superuser("ALTER DATABASE it_other CONNECTION LIMIT 0;");
                }
            });
            assertThat(d.logins).hasSize(1 + ATTEMPTS);
            assertThat(d.result.coverage()).filteredOn(c -> c.partition().equals(Partition.database("it_other")))
                    .isNotEmpty().allMatch(c -> c.status() == CoverageStatus.FAILED);
            assertThat(d.result.coverage()).filteredOn(c -> !c.partition().equals(Partition.database("it_other")))
                    .isNotEmpty().allMatch(c -> c.status() == CoverageStatus.COMPLETE);
            assertThat(d.result.problems()).extracting(p -> p.errorClass() + " " + p.code())
                    .containsExactly("UNAVAILABLE postgresql.too-many-connections");
        } finally {
            target.superuser("ALTER DATABASE it_other CONNECTION LIMIT -1;");
        }
    }

    @Test
    @Order(4)
    @DisplayName("A wait that would pass the deadline of the run is not begun: it fails at once, still with the cause")
    void theDeadlineIsKept() throws ConnectorException {
        target.superuser(NO_CONNECTION);
        try {
            ConnectorConfiguration configuration = target.configuration("it_app", null, Map.of());
            long start = System.nanoTime();
            Discovery d = discover(configuration, target.connections(configuration, PostgresTarget.DISCOVERY),
                    List.of(Duration.ofMinutes(5)), Duration.ofMinutes(1), login -> { });
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(30));
            assertThat(d.logins).hasSize(1);
            assertThat(d.failure.code()).isEqualTo("postgresql.too-many-connections");
        } finally {
            target.superuser(CONNECTIONS);
        }
    }

    @Test
    @Order(5)
    @DisplayName("A wrong credential, a denied database and another cluster are asked for once")
    void refusedForGood() throws ConnectorException {
        ConnectorConfiguration one = target.configuration("it_app", null, Map.of());
        Path[] another = target.clients.get(PostgresTarget.OVERPRIVILEGED);
        Discovery wrong = discover(one, PostgresqlConnector.tls(one, another[0].toAbsolutePath(), another[1].toAbsolutePath()), WAITS,
                Duration.ofMinutes(2), login -> { });
        assertThat(wrong.failure.code()).isEqualTo("postgresql.authentication-failed");
        assertThat(wrong.failure.errorClass()).isEqualTo(ErrorClass.AUTHENTICATION);
        assertThat(wrong.logins).hasSize(1);

        ConnectorConfiguration outside = target.configuration("it_outside", null, Map.of());
        Discovery denied = discover(outside, target.connections(outside, PostgresTarget.DISCOVERY), WAITS, Duration.ofMinutes(2), login -> { });
        assertThat(denied.failure.code()).isEqualTo("postgresql.permission-denied");
        assertThat(denied.logins).hasSize(1);

        ConnectorConfiguration cluster = target.configuration("it_app", null, Map.of("system-identifier", "1"));
        Discovery other = discover(cluster, target.connections(cluster, PostgresTarget.DISCOVERY), WAITS, Duration.ofMinutes(2), login -> { });
        assertThat(other.failure.code()).isEqualTo("postgresql.cluster-mismatch");
        assertThat(other.logins).hasSize(1);
    }

    @Test
    @Order(6)
    @DisplayName("A server that recovers from a crash refuses, then accepts: the run is complete")
    void recovering() throws ConnectorException {
        // Enough to replay for the recovery to be caught, and held, before it ends.
        target.superuser("CREATE TABLE replay AS SELECT g, repeat('x', 500) AS x FROM generate_series(1, 600000) g;\nDROP TABLE replay;");
        target.shell("pkill -9 -f '^postgres: walwriter'; for i in $(seq 1 300); do"
                + " pkill -STOP -f '^postgres: startup' && exit 0; sleep 0.01; done; exit 1");
        try {
            refusedFourTimes(discover(login -> { }), "postgresql.starting-or-stopping");
        } finally {
            target.shell("pkill -CONT -f '^postgres: startup'");
        }
        ConnectorConfiguration configuration = target.configuration("it_app,it_other", "it_app.ledger", Map.of());
        sameAsUndisturbed(discover(configuration, target.connections(configuration, PostgresTarget.DISCOVERY),
                java.util.Collections.nCopies(60, Duration.ofMillis(500)), Duration.ofMinutes(2), login -> { }));
    }

    @Test
    @Order(7)
    @DisplayName("A server that is stopping, and one that is not there: the same few attempts, each with its own cause")
    void stopping() throws Exception {
        try (Connection open = target.writableConnection(PostgresTarget.DISCOVERY, "it_app")) {
            target.shell("kill -TERM 1"); // a smart shutdown waits for the open connection
            Discovery d = discover(login -> { });
            refusedFourTimes(d, "postgresql.starting-or-stopping");
            assertThat(open.isClosed()).isFalse();
        }
        SQLException gone = null;
        for (int i = 0; i < 300 && (gone == null || !(gone.getCause() instanceof ConnectException)); i++) {
            Thread.sleep(100);
            gone = catchThrowableOfType(SQLException.class, () -> target.writableConnection(PostgresTarget.DISCOVERY, "it_app").close());
        }
        refusedFourTimes(discover(login -> { }), "postgresql.unavailable");
    }
}
