package io.identivyr.app.approvalauthority.persistence;

import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HexFormat;
import java.util.Map;

/**
 * The {@code core-positions} command: writes on standard output every position of the core's ledger that this authority was
 * told of, for the core's {@code verify-ledger} to compare with (ADR-062). It reads only. The last line has their number: a
 * list without it is not whole. Exit status 0 written, 1 not all written, 2 not run.
 */
public final class CorePositions {

    static final String FORMAT = "identivyr-core-positions/1";
    private static final int BATCH = 1000;

    private CorePositions() {
    }

    public static int run(Map<String, String> environment) {
        return CommandEvent.record(CorePositions.class, "identivyr-approval-authority", "core-positions", WhenStopped.SAY_SO, System.err,
                event -> LedgerVerification.onDatabase("core-positions", environment, event, connection -> write(connection, event)));
    }

    private static int write(Connection connection, CommandEvent event) throws SQLException {
        connection.setReadOnly(true);
        connection.setAutoCommit(false); // Or the driver would read all of them at once.
        long count = 0;
        System.out.println(FORMAT);
        try (PreparedStatement query = connection.prepareStatement("SELECT sequence, hash FROM core_checkpoint ORDER BY sequence")) {
            query.setFetchSize(BATCH);
            try (ResultSet rows = query.executeQuery()) {
                while (rows.next()) {
                    System.out.println(rows.getLong(1) + " " + HexFormat.of().formatHex(rows.getBytes(2)));
                    count++;
                }
            }
        }
        connection.rollback();
        System.out.println("end " + count);
        event.count("positions", count);
        if (System.out.checkError()) {
            System.err.println("core-positions: standard output did not take the whole list");
            event.reason("output-not-written");
            return 1;
        }
        return 0;
    }
}
