package io.identivyr.app.core.identity;

import io.identivyr.identity.IdentityId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.NegativeObservationPolicy;
import io.identivyr.observation.NegativeObservationPolicy.Eligibility;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RunOutcome;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import javax.sql.DataSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The history of the HR data of one person (FR-026), from what the core already keeps: the versions of the facts, and the
 * published runs. It writes nothing and correlates nothing.
 *
 * <p>The database keeps whether a person is observed now, not when they were absent before. The past absences are derived here
 * from the published runs, in the order in which they were published, with the conditions under which a publication records an
 * absence ({@link NegativeObservationPolicy} and {@code JdbcObservationStore.markAbsent}). The state that this gives at the end
 * must be the recorded one, read in the same snapshot of the database: otherwise there is no answer.
 *
 * <p>Personal data: the values of {@link #SHOWN} and no other. Of the name and the title an entry says that they changed.
 */
public final class IdentityHistoryReader {

    static final String EMPLOYEE = "hr.employee";
    /** The facts whose values are given. */
    static final List<String> SHOWN = List.of("employment_status", "hire_date", "termination_date");
    /** The facts that are only named, when they change. */
    static final List<String> NAMED = List.of("display_name", "title");
    /** Any other fact that changed. Its name is not given. */
    static final String OTHER = "other";

    private static final String OBSERVED = "OBSERVED";
    private static final String ABSENT = "NOT_OBSERVED_IN_COMPLETE_RUN";
    private static final int FETCH = 1000;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /*
     * Three separate questions, each of which reads its rows once whatever the planner expects. As one join, a source that was
     * published a moment ago, and is not in the statistics yet, reached the statement limit at 10,000 runs: PostgreSQL searched
     * all the observations of the person again for every run.
     */
    private static final String RUNS = "SELECT run_id, mode, outcome, connector_instance, connector_type, boundary_digest, source_identity, "
            + "finished_at FROM observation_run WHERE source_system = ? AND status = 'PUBLISHED' ORDER BY closed_at, run_id";
    private static final String SIGHTINGS = "SELECT run_id, observation_id, observed_at, partition FROM object_observation "
            + "WHERE source_system = ? AND object_type = ? AND native_id = ?";
    private static final String COVERAGE = "SELECT run_id, partition, status, consistency, observed, rejected FROM observation_coverage "
            + "WHERE run_id = ANY (?) AND kind = 'object' AND observed_type = ? AND partition IS NOT NULL";

    public enum Change { FIRST_OBSERVED, CHANGED, NOT_OBSERVED, OBSERVED_AGAIN }

    /**
     * One step of the history.
     *
     * @param position   its place, counted from the oldest: it never changes
     * @param observedAt when the connector read the person; empty for an absence, which nobody observes
     * @param version    the version of the facts; empty for an absence
     * @param finishedAt the end of the run
     * @param changed    the facts that differ from the version before
     * @param values     of {@link #SHOWN}, those that the source gave
     */
    public record Entry(int position, Change change, Optional<Instant> observedAt, Optional<Integer> version, UUID run,
            Instant finishedAt, List<String> changed, Map<String, String> values) {
    }

    /** Newest first. {@code next} is the position of the last entry of the page, empty on the last page. */
    public record Page(String source, String presence, List<Entry> entries, Optional<Integer> next) {
    }

    /** The history cannot be read. The message has no personal data. */
    public static class HistoryUnavailableException extends RuntimeException {

        HistoryUnavailableException(SQLException cause) {
            super("the identity history cannot be read: SQL state " + cause.getSQLState(), cause);
        }

        HistoryUnavailableException(String why) {
            super("the identity history cannot be shown: " + why);
        }
    }

    /** The runs do not give what is recorded of the person: it is refused, because one of the two is wrong. */
    public static final class HistoryDisagreementException extends HistoryUnavailableException {

        HistoryDisagreementException(String why) {
            super(why);
        }
    }

    private record Person(long object, String nativeId, String presence, UUID presenceRun, int currentVersion) {
    }

    private record Version(int number, UUID observation, Map<String, String> facts) {
    }

    /** What a run saw of the person. */
    private record Sighting(UUID observation, Instant observedAt, String partition) {
    }

    /** A published run. */
    private record Run(UUID id, DiscoveryMode mode, RunOutcome outcome, String instance, String type, byte[] boundary, String sourceIdentity,
            Instant finishedAt) {
    }

    private final DataSource dataSource;

    public IdentityHistoryReader(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "data source");
    }

    /** Entries older than {@code before}, or the newest; empty if {@code source} has no person with this identifier. */
    public Optional<Page> read(String source, String identityId, Optional<Integer> before, int limit) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                try (Statement s = c.createStatement()) {
                    s.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
                }
                Optional<Person> person = person(c, source, identityId);
                return person.isEmpty() ? Optional.empty() : Optional.of(page(source, person.get(), entries(c, source, person.get()), before, limit));
            } finally {
                c.rollback();
                c.setAutoCommit(true);
            }
        } catch (SQLException e) {
            throw new HistoryUnavailableException(e);
        }
    }

    private static Page page(String source, Person person, List<Entry> oldestFirst, Optional<Integer> before, int limit) {
        int end = Math.min(oldestFirst.size(), before.map(b -> b - 1).orElse(oldestFirst.size()));
        int start = Math.max(0, end - limit);
        return new Page(source, person.presence(), oldestFirst.subList(start, end).reversed(),
                start > 0 ? Optional.of(start + 1) : Optional.empty());
    }

    /** The identifier is a digest of the source, the type and the employee number, so it is compared with each of them. */
    private static Optional<Person> person(Connection c, String source, String identityId) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("SELECT object_id, native_id, presence, presence_run_id, current_version "
                + "FROM source_object WHERE source_system = ? AND object_type = ?")) {
            s.setFetchSize(FETCH);
            s.setString(1, source);
            s.setString(2, EMPLOYEE);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    if (IdentityId.of(source, EMPLOYEE, r.getString(2)).equals(identityId)) {
                        return Optional.of(new Person(r.getLong(1), r.getString(2), r.getString(3), r.getObject(4, UUID.class), r.getInt(5)));
                    }
                }
            }
        }
        return Optional.empty();
    }

    private static Map<UUID, Version> versions(Connection c, long object) throws SQLException {
        Map<UUID, Version> versions = new HashMap<>();
        try (PreparedStatement s = c.prepareStatement("SELECT version, run_id, observation_id, facts::text FROM source_object_version "
                + "WHERE object_id = ?")) {
            s.setLong(1, object);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    Map<String, String> facts = new TreeMap<>();
                    JSON.readTree(r.getString(4)).properties().forEach(p -> facts.put(p.getKey(), text(p.getValue())));
                    versions.put(r.getObject(2, UUID.class), new Version(r.getInt(1), r.getObject(3, UUID.class), facts));
                }
            }
        }
        return versions;
    }

    private static String text(JsonNode value) {
        return value.isString() ? value.asString() : value.toString();
    }

    /** Every step, oldest first. */
    private static List<Entry> entries(Connection c, String source, Person person) throws SQLException {
        List<Run> runs = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement(RUNS)) {
            s.setFetchSize(FETCH);
            s.setString(1, source);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    runs.add(new Run(r.getObject("run_id", UUID.class), DiscoveryMode.valueOf(r.getString("mode")),
                            RunOutcome.valueOf(r.getString("outcome")), r.getString("connector_instance"), r.getString("connector_type"),
                            r.getBytes("boundary_digest"), r.getString("source_identity"), time(r, "finished_at")));
                }
            }
        }
        // Those of runs that were not published are here too, and are never looked up.
        Map<UUID, Sighting> sightings = new HashMap<>();
        try (PreparedStatement s = c.prepareStatement(SIGHTINGS)) {
            s.setFetchSize(FETCH);
            s.setString(1, source);
            s.setString(2, EMPLOYEE);
            s.setString(3, person.nativeId());
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    sightings.put(r.getObject("run_id", UUID.class),
                            new Sighting(r.getObject("observation_id", UUID.class), time(r, "observed_at"), r.getString("partition")));
                }
            }
        }
        UUID[] others = runs.stream().map(Run::id).filter(id -> !sightings.containsKey(id)).toArray(UUID[]::new);
        History history = new History(versions(c, person.object()), sightings, coverage(c, others));
        runs.forEach(history::add);
        history.mustEndAs(person);
        return history.entries;
    }

    /** What the runs covered of the type, for each partition. */
    private static Map<UUID, Map<String, Coverage>> coverage(Connection c, UUID[] runs) throws SQLException {
        Map<UUID, Map<String, Coverage>> coverage = new HashMap<>();
        try (PreparedStatement s = c.prepareStatement(COVERAGE)) {
            s.setFetchSize(FETCH);
            s.setArray(1, c.createArrayOf("uuid", runs));
            s.setString(2, EMPLOYEE);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    coverage.computeIfAbsent(r.getObject("run_id", UUID.class), k -> new HashMap<>()).put(r.getString("partition"),
                            new Coverage(new Partition(r.getString("partition")), new ObjectType(EMPLOYEE), CoverageStatus.valueOf(r.getString("status")),
                                    ConsistencyClass.valueOf(r.getString("consistency")), r.getLong("observed"), r.getLong("rejected")));
                }
            }
        }
        return coverage;
    }

    private static Instant time(ResultSet r, String column) throws SQLException {
        OffsetDateTime at = r.getObject(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant();
    }

    /** What the runs say of one person, one published run after the other. */
    private static final class History {

        private final Map<UUID, Version> versions;
        private final Map<UUID, Sighting> sightings;
        private final Map<UUID, Map<String, Coverage>> coverage;
        private final List<Entry> entries = new ArrayList<>();
        /** The last run that saw the person, partial ones included: the absence after it is measured against it. */
        private Run last;
        private String partition;
        private Version version;
        private boolean present;
        private UUID presenceRun;
        private int used;

        History(Map<UUID, Version> versions, Map<UUID, Sighting> sightings, Map<UUID, Map<String, Coverage>> coverage) {
            this.versions = versions;
            this.sightings = sightings;
            this.coverage = coverage;
        }

        void add(Run run) {
            Sighting sighting = sightings.get(run.id());
            if (sighting != null) {
                seen(run, sighting);
            } else if (present && notSeen(run)) {
                present = false;
                presenceRun = run.id();
                entries.add(new Entry(entries.size() + 1, Change.NOT_OBSERVED, Optional.empty(), Optional.empty(), run.id(), run.finishedAt(),
                        List.of(), Map.of()));
            }
        }

        private void seen(Run run, Sighting sighting) {
            Version next = versions.get(run.id());
            if (next == null && version == null || next != null && (next.number() != used + 1 || !next.observation().equals(sighting.observation()))) {
                throw new HistoryDisagreementException("the versions of a person do not follow the published runs");
            }
            List<String> changed = next == null || version == null ? List.of() : changed(version.facts(), next.facts());
            Change change = version == null ? Change.FIRST_OBSERVED : !present ? Change.OBSERVED_AGAIN : next != null ? Change.CHANGED : null;
            if (next != null) {
                version = next;
                used++;
            }
            if (change != null) {
                Map<String, String> values = new TreeMap<>(version.facts());
                values.keySet().retainAll(SHOWN);
                entries.add(new Entry(entries.size() + 1, change, Optional.of(sighting.observedAt()), Optional.of(version.number()), run.id(),
                        run.finishedAt(), changed, values));
            }
            last = run;
            partition = sighting.partition();
            present = true;
            presenceRun = run.id();
        }

        /** The conditions of {@code JdbcObservationStore.markAbsent}, for the partition in which the person was last seen. */
        private boolean notSeen(Run run) {
            // A partition was not always recorded: then nothing can be compared.
            Coverage entry = partition == null || !coverage.containsKey(run.id()) ? null : coverage.get(run.id()).get(partition);
            return entry != null && NegativeObservationPolicy.assess(run.mode(), run.outcome(), entry) == Eligibility.ELIGIBLE
                    && run.instance().equals(last.instance()) && run.type().equals(last.type())
                    && run.boundary() != null && Arrays.equals(run.boundary(), last.boundary())
                    && Objects.equals(run.sourceIdentity(), last.sourceIdentity());
        }

        void mustEndAs(Person person) {
            if (used != person.currentVersion() || used != versions.size() || !(present ? OBSERVED : ABSENT).equals(person.presence())
                    || !person.presenceRun().equals(presenceRun)) {
                throw new HistoryDisagreementException("the published runs do not give the recorded presence of a person");
            }
        }
    }

    private static List<String> changed(Map<String, String> before, Map<String, String> after) {
        TreeSet<String> names = new TreeSet<>(before.keySet());
        names.addAll(after.keySet());
        TreeSet<String> changed = new TreeSet<>();
        for (String name : names) {
            if (!Objects.equals(before.get(name), after.get(name))) {
                changed.add(SHOWN.contains(name) || NAMED.contains(name) ? name : OTHER);
            }
        }
        return List.copyOf(changed);
    }
}
