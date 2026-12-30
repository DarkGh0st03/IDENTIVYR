package io.identivyr.app.core.idp;

import io.identivyr.app.core.idp.IdpEvent.Kind;
import io.identivyr.app.core.idp.IdpEvent.UnreadableException;
import io.identivyr.app.core.idp.IdpEventReader.ReadException;
import io.identivyr.app.core.idp.IdpEventReader.Recording;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import javax.sql.DataSource;
import tools.jackson.databind.JsonNode;

/**
 * One collection of the identity provider's events into the ledger (ADR-062).
 *
 * <p>Each page of events is one transaction. A collection that stops half way leaves what it read; the next one starts from
 * the last that ended, and the ledger refuses an event that it has already. What the identity provider may have recorded and
 * this collection could not see is a gap, and the event that ends the collection names it.
 */
final class IdpEventCollection {

    static final String COLLECTED = "idp.events_collected";
    static final String FAILED = "idp.events_collection_failed";
    /** Read again before the last event: an event can be written by the identity provider after one with a later time. */
    static final Duration OVERLAP = Duration.ofMinutes(10);
    /** Held by the connection for the whole collection: "IDVIDPEV" in ASCII. */
    static final long COLLECTION_LOCK = 0x4944564944504556L;

    /** Why something may be missing. The names are in the ledger: do not change them. */
    enum Gap {
        ADMIN_EVENTS_NOT_RECORDED, ADMIN_EVENT_DETAILS_NOT_RECORDED, USER_EVENTS_NOT_RECORDED, RECORDING_CHANGED, ADMIN_EVENTS_MISSING, USER_EVENTS_MISSING,
        ADMIN_EVENTS_EXPIRED, USER_EVENTS_EXPIRED, EVENT_NOT_READABLE;

        String code() {
            return name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
        }
    }

    record Result(long sequence, long recorded, Set<Gap> gaps) {
    }

    /** Another collection is under way. */
    static final class RunningException extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private record Position(String id, Instant at) {
        static final Position NONE = new Position(null, null);
    }

    private record Last(long sequence, Instant collectedAt, Position admin, Position user) {
        static final Last NONE = new Last(0, null, Position.NONE, Position.NONE);
    }

    private final DataSource dataSource;
    private final IdpEventReader reader;
    private final Duration adminLifetime;
    private final Clock clock;
    private final JdbcLedger ledger;
    private final UUID id = UUID.randomUUID();

    IdpEventCollection(DataSource dataSource, IdpEventReader reader, Duration adminLifetime, Clock clock) {
        this.dataSource = dataSource;
        this.reader = reader;
        this.adminLifetime = adminLifetime;
        this.clock = clock;
        this.ledger = new JdbcLedger(dataSource);
    }

    Result collect() throws ReadException, SQLException, RunningException {
        try (Connection connection = dataSource.getConnection()) {
            if (!locked(connection)) {
                throw new RunningException();
            }
            connection.setAutoCommit(false);
            Instant started = clock.instant();
            Last last = last(connection);
            connection.commit();
            Set<Gap> gaps = new TreeSet<>();
            Recording recording = reader.recording();
            if (!recording.adminEvents()) {
                gaps.add(Gap.ADMIN_EVENTS_NOT_RECORDED);
            }
            if (!recording.adminEventDetails()) {
                gaps.add(Gap.ADMIN_EVENT_DETAILS_NOT_RECORDED);
            }
            if (!recording.userEvents() || !recording.userTypes().containsAll(IdpEvent.USER_TYPES)) {
                gaps.add(Gap.USER_EVENTS_NOT_RECORDED);
            }
            Stream admin = new Stream(connection, Kind.ADMIN, last, last.admin(), gaps);
            reader.events(Kind.ADMIN, admin.from(), admin::take);
            admin.finish(started, adminLifetime, Gap.ADMIN_EVENTS_MISSING, Gap.ADMIN_EVENTS_EXPIRED);
            Stream user = new Stream(connection, Kind.USER, last, last.user(), gaps);
            reader.events(Kind.USER, user.from(), user::take);
            user.finish(started, recording.userLifetime(), Gap.USER_EVENTS_MISSING, Gap.USER_EVENTS_EXPIRED);
            return ended(connection, last.sequence() + 1, started, admin, user, gaps);
        }
    }

    /** The reason is a code written in this program. */
    void failed(String reason) {
        ledger.append(event(FAILED).outcome(Outcome.FAILURE).payload(Payload.builder().put("reason", reason).build()).build());
    }

    private LedgerEventDraft.Builder event(String type) {
        return LedgerEventDraft.audit(type).actor(Actor.system("identivyr-core")).correlationId(id.toString()).provenance(IdpEvent.PROVENANCE)
                .target(new Target("idp_collection", id.toString()));
    }

    /** One kind of event, during one collection. */
    private final class Stream {
        private final Connection connection;
        private final Kind kind;
        private final Last last;
        private final Position before;
        private final Set<Gap> gaps;
        private Position newest = Position.NONE;
        private boolean lastSeen;
        private long recorded;

        Stream(Connection connection, Kind kind, Last last, Position before, Set<Gap> gaps) {
            this.connection = connection;
            this.kind = kind;
            this.last = last;
            this.before = before;
            this.gaps = gaps;
        }

        Instant from() {
            return before.at() == null ? Instant.EPOCH : before.at().minus(OVERLAP);
        }

        void take(List<JsonNode> page) throws SQLException {
            List<IdpEvent> events = new ArrayList<>();
            for (JsonNode node : page) {
                try {
                    events.add(IdpEvent.of(kind, node, id));
                } catch (UnreadableException e) {
                    gaps.add(Gap.EVENT_NOT_READABLE);
                }
            }
            try {
                Set<UUID> known = known(events);
                for (IdpEvent event : events) {
                    if (event.id().equals(before.id())) {
                        lastSeen = true;
                    }
                    newest = new Position(event.id(), event.occurredAt());
                    boolean isNew = !known.contains(event.ledgerId());
                    if (isNew) {
                        ledger.appendWithin(connection, event.draft());
                        recorded++;
                    }
                    // Also one that a collection recorded and then did not end: nobody has said it yet.
                    if (event.stopped() && (isNew || before.at() == null || event.occurredAt().isAfter(before.at()))) {
                        gaps.add(Gap.RECORDING_CHANGED);
                    }
                }
                connection.commit();
            } catch (SQLException | RuntimeException e) {
                connection.rollback();
                throw e;
            }
        }

        private Set<UUID> known(List<IdpEvent> events) throws SQLException {
            Set<UUID> known = new HashSet<>();
            try (PreparedStatement query = connection.prepareStatement("SELECT event_id FROM ledger_event WHERE event_id = ANY (?)")) {
                query.setArray(1, connection.createArrayOf("uuid", events.stream().map(IdpEvent::ledgerId).toArray()));
                try (ResultSet rows = query.executeQuery()) {
                    while (rows.next()) {
                        known.add(rows.getObject(1, UUID.class));
                    }
                }
            }
            return known;
        }

        /** @param lifetime how long the identity provider keeps an event; zero if for ever */
        void finish(Instant started, Duration lifetime, Gap missing, Gap expired) {
            boolean kept = lifetime.isZero();
            if (before.id() != null && !lastSeen && (kept || before.at().plus(lifetime).isAfter(started.plus(OVERLAP)))) {
                gaps.add(missing); // It cannot have expired: somebody deleted it, and what followed it with it.
            }
            if (last.collectedAt() != null && !kept && !last.collectedAt().plus(lifetime).isAfter(started)) {
                gaps.add(expired);
            }
        }
    }

    private Result ended(Connection connection, long sequence, Instant started, Stream admin, Stream user, Set<Gap> gaps) throws SQLException {
        try {
            long recorded = admin.recorded + user.recorded;
            LedgerEvent event = ledger.appendWithin(connection, event(COLLECTED).outcome(gaps.isEmpty() ? Outcome.SUCCESS : Outcome.FAILURE)
                    .payload(Payload.builder().put("collection", sequence).put("recorded", recorded)
                            .put("gaps", gaps.stream().map(Gap::code).toList()).build()).build());
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO idp_collection (collection_sequence, collected_at, "
                    + "admin_event_id, admin_event_at, user_event_id, user_event_at, ledger_event_id) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                insert.setLong(1, sequence);
                // When it began to read: what is recorded from here on, the next one has to find.
                insert.setObject(2, time(started));
                insert.setString(3, admin.newest.id());
                insert.setObject(4, time(admin.newest.at()));
                insert.setString(5, user.newest.id());
                insert.setObject(6, time(user.newest.at()));
                insert.setObject(7, event.eventId());
                insert.executeUpdate();
            }
            connection.commit();
            return new Result(sequence, recorded, gaps);
        } catch (SQLException | RuntimeException e) {
            connection.rollback();
            throw e;
        }
    }

    private static boolean locked(Connection connection) throws SQLException {
        try (PreparedStatement lock = connection.prepareStatement("SELECT pg_try_advisory_lock(?)")) {
            lock.setLong(1, COLLECTION_LOCK);
            try (ResultSet row = lock.executeQuery()) {
                row.next();
                return row.getBoolean(1);
            }
        }
    }

    private static Last last(Connection connection) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement("SELECT collection_sequence, collected_at, admin_event_id, admin_event_at, "
                + "user_event_id, user_event_at FROM idp_collection ORDER BY collection_sequence DESC LIMIT 1");
                ResultSet row = query.executeQuery()) {
            if (!row.next()) {
                return Last.NONE;
            }
            return new Last(row.getLong(1), instant(row, 2), new Position(row.getString(3), instant(row, 4)),
                    new Position(row.getString(5), instant(row, 6)));
        }
    }

    private static Instant instant(ResultSet row, int column) throws SQLException {
        OffsetDateTime value = row.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private static OffsetDateTime time(Instant value) {
        return value == null ? null : OffsetDateTime.ofInstant(value, ZoneOffset.UTC);
    }
}
