package io.identivyr.app.core.governance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.governance.GovernanceReader.Attempts;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.evidence.LedgerUnavailableException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/** FR-103: the attempts far apart in the ledger, and what one attempt may write there. */
class GovernanceAttemptsPagesIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private final DataSource dataSource = new DriverManagerDataSource(DB.jdbcUrl(), "identivyr_app", DB.appPassword());
    private final GovernanceAttempts attempts = new GovernanceAttempts(dataSource);

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void empty() {
        DB.resetLedger();
    }

    /** An attempt, then as many events that are not one. */
    private String attempt(int others) {
        UUID id = UUID.randomUUID();
        attempts.started(id);
        for (int i = 0; i < others; i++) {
            attempts.ended(UUID.randomUUID(), GovernanceAttempts.FAILED, "x", null);
        }
        return id.toString();
    }

    @ParameterizedTest(name = "{0} events a page")
    @ValueSource(ints = {1, 2, 3, 7, 13, 14, 100})
    @DisplayName("A page looks at a bounded part of the ledger: it can be short or empty and go on; all of them are read once, in order")
    void aBoundedPart(int window) {
        List<String> expected = new ArrayList<>();
        for (int others : List.of(0, 5, 0, 0, 4)) {
            expected.addFirst(attempt(others));
        }
        GovernanceReader reader = new GovernanceReader(dataSource, Clock.systemUTC(), window);
        for (int limit : List.of(1, 2, 50)) {
            List<String> seen = new ArrayList<>();
            Optional<Long> next = Optional.empty();
            int pages = 0;
            do {
                Attempts page = reader.attempts(next, limit);
                page.attempts().forEach(a -> seen.add((String) a.get("id")));
                assertThat(page.attempts()).hasSizeLessThanOrEqualTo(Math.min(limit, window));
                next = page.next();
                assertThat(++pages).as("it ends").isLessThan(20);
            } while (next.isPresent());
            assertThat(seen).as("limit " + limit).isEqualTo(expected);
            if (limit == 50) {
                assertThat(pages).as("14 events").isEqualTo(Math.ceilDiv(14, window));
            }
        }
    }

    @Test
    @DisplayName("An attempt ends once, whatever is written first")
    void oneEnd() {
        UUID id = UUID.randomUUID();
        attempts.started(id);
        attempts.ended(id, GovernanceAttempts.REFUSED, "first", null);
        for (String type : List.of(GovernanceAttempts.REFUSED, GovernanceAttempts.FAILED)) {
            assertThatThrownBy(() -> attempts.ended(id, type, "second", null)).isInstanceOf(LedgerUnavailableException.class);
        }
        assertThat(new GovernanceReader(dataSource, Clock.systemUTC()).attempts(Optional.empty(), 5).attempts().getFirst()).containsEntry("reason", "first");
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.ledger_event")).isEqualTo("2");
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "Ada Lovelace", "bound:max sources", "secret_name", "9", "/etc/declarations.json", "a\n"})
    @DisplayName("Only a code is a reason")
    void onlyACode(String text) {
        assertThat(GovernanceAttempts.reason(text)).isEqualTo("unexpected-error");
        assertThat(GovernanceAttempts.reason("a".repeat(65))).isEqualTo("unexpected-error");
        for (String code : List.of("bound:max-sources", "configuration:rule-source", "kubernetes-max-steps")) {
            assertThat(GovernanceAttempts.reason(code)).isEqualTo(code);
        }
    }
}
