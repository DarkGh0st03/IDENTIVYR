package io.identivyr.app.approvalauthority.persistence;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.zaxxer.hikari.HikariDataSource;
import io.identivyr.app.approvalauthority.operation.Person;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityTestDatabase;
import io.identivyr.app.approvalauthority.support.MutableClock;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;

/** A verification next to the work of the authority, on its real database. */
class LedgerViewIT {

    private static final AuthorityTestDatabase DATABASE = AuthorityTestDatabase.shared();
    private static final MutableClock CLOCK = new MutableClock();

    @Test
    @DisplayName("A grant is issued while a verification is half way, and the verification does not see it")
    void aGrantDuringAVerification() throws Exception {
        DATABASE.reset();
        try (HikariDataSource pool = pool()) {
            var operations = Authority.service(pool, Authority.properties(), CLOCK);
            var o = Authority.operation(CLOCK);
            operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
            operations.confirm(person(REQUESTER), o.operationId(), o.digest());
            operations.approve(person(APPROVER), o.operationId(), o.digest());

            var reached = new CountDownLatch(1);
            var goOn = new CountDownLatch(1);
            var view = new LedgerView(before(pool, "FROM ledger_event ORDER BY", () -> { // the head was read
                reached.countDown();
                assertThat(goOn.await(20, TimeUnit.SECONDS)).isTrue();
            }));
            var verification = CompletableFuture.supplyAsync(() -> view.verify(null));
            try {
                assertThat(reached.await(20, TimeUnit.SECONDS)).isTrue();
                assertThat(operations.claim(EXECUTOR, o.operationId(), UUID.randomUUID()).issued()).isTrue();
                assertThatThrownBy(() -> view.verify(null)).isInstanceOf(LedgerView.BusyException.class);
                assertThat(verification).isNotDone();
            } finally {
                goOn.countDown();
            }
            assertThat(verification.get().verified()).isTrue();
            assertThat(verification.get().eventCount()).isEqualTo(3);
            assertThat(view.verify(null).eventCount()).as("free again").isEqualTo(4);

            // What it changed on its connection does not stay there.
            try (Connection c = pool.getConnection()) {
                assertThat(c.isReadOnly()).isFalse();
                assertThat(c.getAutoCommit()).isTrue();
            }
            view.before(Long.MAX_VALUE, true);
            operations.halt(person(APPROVER), true);
            assertThat(view.before(Long.MAX_VALUE, true).end()).isEqualTo(5);
        }
    }

    @Test
    @DisplayName("A record added between the end and the records is not on the page, and is not taken for a missing one")
    void onePictureForThePage() throws Exception {
        DATABASE.reset();
        try (HikariDataSource pool = pool()) {
            var operations = Authority.service(pool, Authority.properties(), CLOCK);
            operations.halt(person(APPROVER), true);
            var added = new java.util.concurrent.atomic.AtomicInteger();
            var view = new LedgerView(before(pool, "WHERE sequence < ?", () -> {
                operations.halt(person(APPROVER), false);
                added.incrementAndGet();
            }));
            LedgerView.Records page = view.before(Long.MAX_VALUE, true);
            assertThat(added).hasValue(1);
            assertThat(page.end()).isEqualTo(1);
            assertThat(page.entries()).extracting(LedgerView.Entry::sequence).containsExactly(1L);
            assertThat(page.missing()).isFalse();
        }
    }

    @Test
    @DisplayName("A verification that ends in an error leaves the place free")
    void anErrorLeavesThePlaceFree() {
        var view = new LedgerView((DataSource) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {DataSource.class}, (p, m, a) -> {
            throw new java.sql.SQLException("no", "08006");
        }));
        for (int i = 0; i < 2; i++) {
            assertThatThrownBy(() -> view.verify(null)).isInstanceOf(DataAccessResourceFailureException.class);
        }
    }

    private static Person person(String id) {
        return new Person(id, "name", CLOCK.instant(), CLOCK.instant().plusSeconds(10));
    }

    private static HikariDataSource pool() {
        HikariDataSource pool = new HikariDataSource();
        pool.setJdbcUrl(DATABASE.url());
        pool.setUsername("approval_app");
        pool.setPassword(DATABASE.appPassword());
        pool.setMaximumPoolSize(2);
        pool.setMinimumIdle(0);
        return pool;
    }

    private interface Step {
        void run() throws Exception;
    }

    /** Does something just before the statement that contains a text. */
    private static DataSource before(DataSource real, String text, Step step) {
        return proxy(DataSource.class, (method, arguments) -> {
            Object result = method.invoke(real, arguments);
            return !(result instanceof Connection c) ? result : proxy(Connection.class, (m, a) -> {
                if (m.getName().equals("prepareStatement") && a[0].toString().contains(text)) {
                    step.run();
                }
                return m.invoke(c, a);
            });
        });
    }

    private interface Call {
        Object on(java.lang.reflect.Method method, Object[] arguments) throws Exception;
    }

    private static <T> T proxy(Class<T> type, Call call) {
        return type.cast(Proxy.newProxyInstance(LedgerViewIT.class.getClassLoader(), new Class<?>[] {type}, (p, m, a) -> call.on(m, a)));
    }
}
