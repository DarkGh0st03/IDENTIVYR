package io.identivyr.app.executor.ledger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.testsupport.FalsePostgres;
import io.identivyr.testsupport.Impostor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Whoever listens on the port of the stopped database learns nothing (SR-014). */
class FalseDatabaseTest {

    private static final String PASSWORD = "the-database-password";

    @ParameterizedTest
    @EnumSource
    @DisplayName("The ledger, its schema check and the migration give a false server neither the password nor a query")
    void falseServer(Impostor impostor) throws Exception {
        try (FalsePostgres server = impostor.start()) {
            String url = "jdbc:postgresql://127.0.0.1:" + server.port() + "/any";
            assertThatThrownBy(() -> ExecutorDatabase.migrate(url, PASSWORD, impostor.trusted())).isInstanceOf(RuntimeException.class);
            assertThatThrownBy(() -> ExecutorDatabase.requireCurrentSchema(url, PASSWORD, impostor.trusted()))
                    .isInstanceOf(LedgerUnavailableException.class);
            assertThatThrownBy(() -> JdbcExecutionLedger.connect(url, PASSWORD, impostor.trusted())).isInstanceOf(java.sql.SQLException.class);
            assertThat(server.contacts()).isGreaterThanOrEqualTo(3);
            impostor.learnedNothing(server);
        }
    }
}
