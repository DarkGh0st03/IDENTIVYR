package io.identivyr.app.readplane.fixture;

import java.sql.Connection;
import javax.sql.DataSource;

/** Test fixture: read-plane code outside the PostgreSQL connector that illegally uses JDBC and a data source. */
public final class ReadPlaneUsingJdbc {

    public Connection illegal(DataSource source) throws java.sql.SQLException {
        return source.getConnection();
    }
}
