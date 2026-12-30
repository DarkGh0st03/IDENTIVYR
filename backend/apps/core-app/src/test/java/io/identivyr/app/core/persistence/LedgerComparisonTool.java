package io.identivyr.app.core.persistence;

import io.identivyr.app.core.persistence.LedgerComparisons.Comparison;
import io.identivyr.evidence.LedgerHash;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Map;
import java.util.TreeMap;
import javax.sql.DataSource;

/** What the comparing command does, for the tests of what follows it. */
public final class LedgerComparisonTool {

    private final LedgerComparisons comparisons;

    public LedgerComparisonTool(DataSource dataSource) {
        this.comparisons = new LedgerComparisons(dataSource, Clock.systemUTC());
    }

    /** @param positions as the authority has them, with the hash in hexadecimal; @return how it ended */
    public String compare(Map<Long, String> positions) {
        return compare(positions, false);
    }

    /** @param accept whether a list that lost positions is the new starting point */
    public String compare(Map<Long, String> positions, boolean accept) {
        TreeMap<Long, LedgerHash> list = new TreeMap<>();
        positions.forEach((sequence, hash) -> list.put(sequence, LedgerHash.ofHex(hash)));
        try {
            Comparison comparison = comparisons.compare(new LedgerPositions(list), accept);
            comparisons.record(comparison);
            return comparison.result().name();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    /** An event that has nothing to do with a remediation. */
    public static void append(DataSource dataSource) {
        new JdbcLedger(dataSource).append(LedgerTestEvents.draft(1));
    }
}
