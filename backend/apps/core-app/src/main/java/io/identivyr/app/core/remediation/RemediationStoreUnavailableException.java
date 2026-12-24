package io.identivyr.app.core.remediation;

import java.sql.SQLException;

/** The remediations cannot be read or written. Names the SQL state only. */
public final class RemediationStoreUnavailableException extends RuntimeException {

    RemediationStoreUnavailableException(SQLException e) {
        super("the remediation store failed (SQL state " + e.getSQLState() + ")", e);
    }
}
