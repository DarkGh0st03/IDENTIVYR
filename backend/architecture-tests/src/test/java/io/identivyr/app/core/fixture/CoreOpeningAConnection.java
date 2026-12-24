package io.identivyr.app.core.fixture;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/** Test fixture: core code that illegally opens a connection without the requirements of DatabaseChannel. */
public final class CoreOpeningAConnection {

    public Connection connection(String address) throws SQLException {
        return DriverManager.getConnection(address);
    }
}
