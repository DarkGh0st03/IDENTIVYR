package io.identivyr.app.executor.fixture;

/** Test fixture: executor code outside its ledger that illegally uses JDBC. */
public final class ExecutorUsingJdbc {

    public java.sql.Connection connection;
}
