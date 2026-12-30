package io.identivyr.app.core.persistence;

import io.identivyr.evidence.Actor;
import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.LedgerHash;
import io.identivyr.evidence.LedgerHead;
import io.identivyr.evidence.LedgerRecordConsumer;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import javax.sql.DataSource;

/**
 * Compares the core's ledger with the positions that the Approval Authority keeps of it, and records how it ended (ADR-062,
 * SR-030). The chain alone does not show that the last events were deleted, or that all of it was written again.
 */
public final class LedgerComparisons {

    static final String COMPARED = "ledger.compared";
    private static final Provenance PROVENANCE = new Provenance("identivyr-core", "verify-ledger");

    /** The names are in the database: do not change them. */
    enum Result { EQUAL, DIFFERENT, NOTHING_TO_COMPARE }

    /** Why they differ. The names are in the ledger: do not change them. */
    enum Difference {
        /** The chain of the ledger is broken. */
        CHAIN_NOT_VERIFIED,
        /** The ledger ends before a position, or has no event there. */
        POSITION_NOT_REACHED,
        /** Another event is at a position. */
        OTHER_EVENT,
        /** The list itself is not a continuation of the last one that was not cut. */
        LIST_CUT;

        String code() {
            return name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
        }
    }

    /**
     * @param first the lowest position that the ledger does not hold, or null
     * @param accepted whether the list was cut, and whoever runs the comparison accepts it as it is now
     */
    record Comparison(Result result, IntegrityReport report, LedgerPositions list, List<Difference> differences, Long first, boolean accepted) {
    }

    private final DataSource dataSource;
    private final JdbcLedger ledger;
    private final Clock clock;

    public LedgerComparisons(DataSource dataSource, Clock clock) {
        this.dataSource = dataSource;
        this.ledger = new JdbcLedger(dataSource);
        this.clock = clock;
    }

    /**
     * Reads the whole ledger once: its chain, and what it holds at each position.
     *
     * @param accept whether a list that was cut is the new starting point, after a restore of the authority that is explained
     */
    Comparison compare(LedgerPositions list, boolean accept) throws SQLException {
        List<Difference> differences = new ArrayList<>();
        Map<Long, LedgerHash> left = new TreeMap<>(list.positions());
        boolean[] other = new boolean[1];
        ChainVerifier chain = new ChainVerifier(null, clock);
        long[] first = {Long.MAX_VALUE};
        LedgerHead head = ledger.scan(new LedgerRecordConsumer() {
            @Override
            public void event(LedgerEvent event) {
                chain.event(event);
                at(event.sequence(), event.hash());
            }

            @Override
            public void malformed(long sequence, LedgerHash storedHash, String reason) {
                chain.malformed(sequence, storedHash, reason);
                at(sequence, storedHash);
            }

            private void at(long sequence, LedgerHash hash) {
                LedgerHash known = left.remove(sequence);
                if (known != null && !known.equals(hash)) {
                    other[0] = true;
                    first[0] = Math.min(first[0], sequence);
                }
            }
        });
        IntegrityReport report = chain.finish(head);
        if (!report.verified()) {
            differences.add(Difference.CHAIN_NOT_VERIFIED);
        }
        if (!left.isEmpty()) {
            differences.add(Difference.POSITION_NOT_REACHED);
            first[0] = Math.min(first[0], left.keySet().iterator().next());
        }
        if (other[0]) {
            differences.add(Difference.OTHER_EVENT);
        }
        boolean cut = !continues(list);
        if (cut && !accept) {
            differences.add(Difference.LIST_CUT);
        }
        Result result = !differences.isEmpty() ? Result.DIFFERENT : list.isEmpty() ? Result.NOTHING_TO_COMPARE : Result.EQUAL;
        return new Comparison(result, report, list, differences, first[0] == Long.MAX_VALUE ? null : first[0], cut && accept);
    }

    /** Whether the list holds what the last one that was not cut did: the authority only adds to it. So a list that was cut stays cut. */
    private boolean continues(LedgerPositions list) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement query = connection.prepareStatement("SELECT positions, last_position, last_hash FROM ledger_comparison "
                        + "WHERE NOT list_cut ORDER BY comparison_sequence DESC LIMIT 1");
                ResultSet row = query.executeQuery()) {
            if (!row.next() || row.getLong(1) == 0) {
                return true;
            }
            return list.positions().size() >= row.getLong(1) && LedgerHash.of(row.getBytes(3)).equals(list.positions().get(row.getLong(2)));
        }
    }

    /** The event of the ledger and the row that a later comparison starts from, both or neither. */
    void record(Comparison comparison) throws SQLException {
        LedgerPositions list = comparison.list();
        Payload.Builder payload = Payload.builder().put("result", comparison.result().name()).put("positions", (long) list.positions().size())
                .put("events", comparison.report().eventCount());
        if (!list.isEmpty()) {
            payload.put("lastPosition", list.positions().lastKey()).put("lastHash", list.positions().get(list.positions().lastKey()).hex());
        }
        if (!comparison.differences().isEmpty()) {
            payload.put("differences", comparison.differences().stream().map(Difference::code).toList());
        }
        if (comparison.accepted()) {
            payload.put("listAccepted", true);
        }
        if (comparison.first() != null) {
            payload.put("firstDifferent", comparison.first());
        }
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                LedgerEvent event = ledger.appendWithin(connection, LedgerEventDraft.audit(COMPARED).actor(Actor.system("identivyr-core"))
                        .target(new Target("ledger", "identivyr")).correlationId(java.util.UUID.randomUUID().toString()).provenance(PROVENANCE)
                        .outcome(comparison.result() == Result.DIFFERENT ? Outcome.FAILURE : Outcome.SUCCESS).payload(payload.build()).build());
                try (PreparedStatement insert = connection.prepareStatement("INSERT INTO ledger_comparison (comparison_sequence, compared_at, "
                        + "outcome, positions, last_position, last_hash, list_cut, ledger_event_id) "
                        + "SELECT coalesce(max(comparison_sequence), 0) + 1, ?, ?, ?, ?, ?, ?, ? FROM ledger_comparison")) {
                    insert.setObject(1, OffsetDateTime.ofInstant(clock.instant().truncatedTo(ChronoUnit.MICROS), ZoneOffset.UTC));
                    insert.setString(2, comparison.result().name());
                    insert.setLong(3, list.positions().size());
                    insert.setObject(4, list.isEmpty() ? null : list.positions().lastKey(), java.sql.Types.BIGINT);
                    insert.setBytes(5, list.isEmpty() ? null : list.positions().get(list.positions().lastKey()).toBytes());
                    insert.setBoolean(6, comparison.differences().contains(Difference.LIST_CUT));
                    insert.setObject(7, event.eventId());
                    insert.executeUpdate();
                }
                connection.commit();
            } catch (SQLException | RuntimeException e) {
                connection.rollback();
                throw e;
            }
        }
    }

    /**
     * Whether the last comparison found nothing wrong and was recorded after this position of the ledger: then what the
     * ledger holds now is worth keeping at the authority.
     */
    public boolean goodAfter(long sequence) {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement query = connection.prepareStatement("SELECT c.outcome <> 'DIFFERENT' AND e.sequence > ? FROM ledger_comparison c "
                        + "JOIN ledger_event e ON e.event_id = c.ledger_event_id ORDER BY c.comparison_sequence DESC LIMIT 1")) {
            query.setLong(1, sequence);
            try (ResultSet row = query.executeQuery()) {
                return row.next() && row.getBoolean(1);
            }
        } catch (SQLException e) {
            throw new io.identivyr.evidence.LedgerUnavailableException("the last comparison cannot be read (SQL state " + e.getSQLState() + ")", e);
        }
    }
}
