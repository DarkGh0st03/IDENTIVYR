package io.identivyr.app.core.governance;

import javax.sql.DataSource;

/** The history as a build before V17 writes it: without the register of owners (ADR-066). */
public final class HistoryOfBefore {

    private HistoryOfBefore() {
    }

    public static GovernanceHistory on(DataSource dataSource) {
        return new GovernanceHistory(dataSource, false);
    }
}
