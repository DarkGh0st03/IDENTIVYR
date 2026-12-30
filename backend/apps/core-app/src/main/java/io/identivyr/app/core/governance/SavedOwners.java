package io.identivyr.app.core.governance;

import io.identivyr.app.core.governance.GovernanceReader.OwnersFilter;
import io.identivyr.app.core.governance.OwnersReport.Report;
import io.identivyr.governance.OwnerRegister.Declared;
import io.identivyr.governance.OwnerRegister.Entry;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * The tables of V17: the register of declared owners of one evaluation, the last that saved it (UIR-003, ADR-066). They hold what
 * {@code owners-report} writes of each identity, and are replaced whole. A declaration that no identity has is only counted: its
 * name and its owner stay in the declarations.
 */
final class SavedOwners {

    private static final int BATCH = 200;

    private SavedOwners() {
    }

    /** @param next the place of the last entry, if others follow it */
    record Saved(long sequence, String document, int matching, List<String> entries, Optional<Integer> next) {
    }

    /** In the transaction that records the evaluation. */
    static void replace(Connection connection, long sequence, Report owners) throws SQLException {
        try (Statement s = connection.createStatement()) {
            s.executeUpdate("DELETE FROM governance_owner_register"); // and with it its entries
        }
        List<Entry> entries = owners.whole().entries();
        Map<String, Object> document = OwnersReport.sources(owners);
        document.put("without_identity", counted(owners.whole().withoutIdentity()));
        try (PreparedStatement s = connection.prepareStatement(
                "INSERT INTO governance_owner_register (evaluation_sequence, entry_count, document) VALUES (?, ?, ?)")) {
            s.setLong(1, sequence);
            s.setInt(2, entries.size());
            s.setString(3, GovernanceDocuments.write(document));
            s.executeUpdate();
        }
        try (PreparedStatement s = connection.prepareStatement("INSERT INTO governance_owner_entry (evaluation_sequence, ordinal, source, type, "
                + "outcome, declared, search_name, document) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
            int ordinal = 0;
            for (Entry e : entries) {
                int i = 1;
                s.setLong(i++, sequence);
                s.setInt(i++, ++ordinal);
                s.setString(i++, e.ref().source());
                s.setString(i++, e.ref().type());
                s.setString(i++, OwnersReport.outcome(e));
                s.setBoolean(i++, e.owner().isPresent() || e.person().isPresent());
                s.setString(i++, searched(e.name()));
                s.setString(i, GovernanceDocuments.write(OwnersReport.entry(e)));
                s.addBatch();
                if (ordinal % BATCH == 0) {
                    s.executeBatch();
                }
            }
            s.executeBatch();
        }
    }

    private static List<Map<String, Object>> counted(List<Declared> declared) {
        Map<String, Map<String, Integer>> counts = new TreeMap<>();
        declared.forEach(d -> counts.computeIfAbsent(d.source(), s -> new TreeMap<>()).merge(OwnersReport.code(d.why()), 1, Integer::sum));
        List<Map<String, Object>> out = new ArrayList<>();
        counts.forEach((source, reasons) -> reasons.forEach((reason, count) -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("source", source);
            m.put("reason", reason);
            m.put("count", count);
            out.add(m);
        }));
        return out;
    }

    /** Written and asked with the same function: the one of the database depends on how it was created. */
    private static String searched(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    static Optional<Saved> read(Connection connection, OwnersFilter filter, int after, int limit) throws SQLException {
        long sequence;
        String document;
        try (Statement s = connection.createStatement();
                ResultSet r = s.executeQuery("SELECT evaluation_sequence, document FROM governance_owner_register")) {
            if (!r.next()) {
                return Optional.empty();
            }
            sequence = r.getLong(1);
            document = r.getString(2);
        }
        StringBuilder where = new StringBuilder("evaluation_sequence = ?");
        List<Object> values = new ArrayList<>(List.of(sequence));
        filter.source().ifPresent(v -> condition(where, values, "source = ?", v));
        filter.type().ifPresent(v -> condition(where, values, "type = ?", v));
        filter.outcome().ifPresent(v -> condition(where, values, "outcome = ?", v));
        filter.declared().ifPresent(v -> condition(where, values, "declared = ?", v));
        // Not a pattern: % and _ are characters of a name.
        filter.name().ifPresent(v -> condition(where, values, "strpos(search_name, ?) > 0", searched(v)));
        int matching;
        try (PreparedStatement s = prepared(connection, "SELECT count(*) FROM governance_owner_entry WHERE " + where, values); ResultSet r = s.executeQuery()) {
            r.next();
            matching = r.getInt(1);
        }
        condition(where, values, "ordinal > ?", after);
        values.add(limit + 1);
        List<String> entries = new ArrayList<>();
        List<Integer> places = new ArrayList<>();
        try (PreparedStatement s = prepared(connection, "SELECT ordinal, document FROM governance_owner_entry WHERE " + where + " ORDER BY ordinal LIMIT ?",
                values); ResultSet r = s.executeQuery()) {
            while (r.next()) {
                places.add(r.getInt(1));
                entries.add(r.getString(2));
            }
        }
        boolean more = entries.size() > limit;
        return Optional.of(new Saved(sequence, document, matching, more ? entries.subList(0, limit) : entries,
                more ? Optional.of(places.get(limit - 1)) : Optional.empty()));
    }

    private static void condition(StringBuilder where, List<Object> values, String sql, Object value) {
        where.append(" AND ").append(sql);
        values.add(value);
    }

    private static PreparedStatement prepared(Connection connection, String sql, List<Object> values) throws SQLException {
        PreparedStatement s = connection.prepareStatement(sql);
        for (int i = 0; i < values.size(); i++) {
            s.setObject(i + 1, values.get(i));
        }
        return s;
    }
}
