package io.identivyr.app.core.governance;

import java.time.Clock;
import javax.sql.DataSource;

/** A reader that looks for the attempts in few events of the ledger. */
public final class ShortSighted {

    private ShortSighted() {
    }

    public static GovernanceReader reader(DataSource dataSource, int window) {
        return new GovernanceReader(dataSource, Clock.systemUTC(), window);
    }
}
