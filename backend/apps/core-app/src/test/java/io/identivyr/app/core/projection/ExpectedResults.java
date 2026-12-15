package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.CoveringEvidence;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.ItemEvidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * The hand-written expected-results matrix ({@code projection/expected-results.csv}) and the checks of one
 * scenario against it. The matrix is the reference; nothing in it is computed from the implementation.
 */
final class ExpectedResults {

    record Row(String scenario, String subject, String field, String expected, String rule) {
    }

    private static final List<Row> ROWS = load();

    private static List<Row> load() {
        try (InputStream in = ExpectedResults.class.getResourceAsStream("/projection/expected-results.csv")) {
            List<Row> rows = new ArrayList<>();
            for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n")) {
                String l = line.strip();
                if (l.isEmpty() || l.startsWith("#")) {
                    continue;
                }
                String[] p = l.split(";", -1);
                if (p.length != 5) {
                    throw new IllegalStateException("malformed matrix row: " + l);
                }
                rows.add(new Row(p[0], p[1], p[2], p[3], p[4]));
            }
            return List.copyOf(rows);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static List<Row> rows(String scenario) {
        List<Row> rows = ROWS.stream().filter(r -> r.scenario().equals(scenario)).toList();
        assertThat(rows).as("matrix rows of " + scenario).isNotEmpty();
        return rows;
    }

    static List<String> scenarios() {
        return ROWS.stream().map(Row::scenario).distinct().toList();
    }

    /** Checks every matrix row of {@code scenario} against the projection of {@code source}; returns the rows checked. */
    static int verify(String scenario, ProjectionLab lab, String source, Map<String, UUID> runs) {
        List<Row> rows = rows(scenario);
        SourceState state = lab.source(source);
        List<CoverageEntryState> coverage = lab.coverage(source);
        List<ObjectState> objects = lab.objects(source);
        List<RelationshipState> relationships = lab.relationships(source);
        List<String> failures = new ArrayList<>();
        for (Row row : rows) {
            String expected = row.expected().matches("R\\d+")
                    ? (row.field().endsWith("-anchor") ? receivedAt(lab, runs.get(row.expected())) : String.valueOf(runs.get(row.expected())))
                    : row.expected();
            Object actual;
            try {
                actual = actual(row, lab, state, coverage, objects, relationships, runs);
            } catch (AssertionError | RuntimeException e) {
                failures.add(row + " -> " + e.getMessage());
                continue;
            }
            boolean ok = switch (row.field()) {
                case "has", "has-limitation" -> ((List<?>) actual).contains(expected);
                case "lacks" -> !((List<?>) actual).contains(expected);
                case "findings" -> expected.equals("none") ? ((List<?>) actual).isEmpty() : actual.toString().equals(expected);
                default -> Objects.equals(String.valueOf(actual), expected);
            };
            if (!ok) {
                failures.add(row + " -> actual " + actual);
            }
        }
        assertThat(failures).as("matrix rows of " + scenario + " that do not hold").isEmpty();
        return rows.size();
    }

    private static Object actual(Row row, ProjectionLab lab, SourceState state, List<CoverageEntryState> coverage,
            List<ObjectState> objects, List<RelationshipState> relationships, Map<String, UUID> runs) {
        String subject = row.subject();
        String field = row.field();
        if (subject.equals("source")) {
            return switch (field) {
                case "health" -> state.health();
                case "freshness" -> state.freshness().state();
                case "identity" -> state.identityConfidence();
                case "has" -> Stream.concat(state.healthFindings().stream(), state.identityFindings().stream())
                        .map(Finding::code).toList();
                case "has-limitation" -> state.limitations();
                case "open-activity" -> state.openRun() == null ? "none" : state.openRun().activity();
                case "count" -> objects.size();
                case "unsuccessful-count" -> state.unsuccessfulSinceLatestPublishedCount();
                case "listed-unsuccessful" -> state.unsuccessfulSinceLatestPublished().size();
                case "confirmation" -> state.latestIdentityConfirmation() == null ? "none" : state.latestIdentityConfirmation().runId();
                case "freshness-anchor" -> String.valueOf(state.freshness().anchor());
                default -> throw new IllegalArgumentException("unknown source field " + field);
            };
        }
        if (subject.startsWith("run:")) {
            UUID run = runs.get(subject.substring(4));
            return runColumn(lab, run, switch (field) {
                case "status" -> "status";
                case "close-reason" -> "close_reason";
                case "basis" -> "rejection_basis";
                default -> throw new IllegalArgumentException("unknown run field " + field);
            });
        }
        if (subject.startsWith("entry:")) {
            String[] p = subject.substring(6).split("\\|");
            String partition = p[0].equals("legacy") ? null : p[0];
            CoverageEntryState e = coverage.stream()
                    .filter(c -> Objects.equals(c.entry().partition(), partition) && c.entry().type().equals(p[1]))
                    .findFirst().orElseThrow(() -> new AssertionError("no entry " + subject));
            return switch (field) {
                case "result" -> e.latestResult();
                case "in-scope" -> e.inConfiguredScope();
                case "freshness" -> e.freshness().state();
                case "has" -> e.findings().stream().map(Finding::code).toList();
                case "attempt" -> e.latestAttempt() == null ? "none" : e.latestAttempt().runId();
                default -> throw new IllegalArgumentException("unknown entry field " + field);
            };
        }
        if (subject.startsWith("object:")) {
            String[] p = subject.substring(7).split("\\|");
            ObjectState o = objects.stream().filter(x -> x.type().equals(p[0]) && x.nativeId().equals(p[1])).findFirst()
                    .orElseThrow(() -> new AssertionError("no object " + subject));
            return switch (field) {
                case "applicability" -> o.applicability();
                case "findings" -> o.findings().stream().map(Finding::code).toList();
                case "has", "lacks" -> o.findings().stream().map(Finding::code).toList();
                case "presence" -> o.presence();
                case "version" -> o.applicableVersion().version();
                case "version-run" -> o.applicableVersion().runId();
                case "latest-run" -> o.latestObservation().runId();
                case "first-run" -> o.firstRunId();
                default -> item(field, o.evidence(), o.coverage(), "object");
            };
        }
        if (subject.startsWith("rel:")) {
            String[] p = subject.substring(4).split("\\|");
            RelationshipState r = relationships.stream().filter(x -> x.type().equals(p[0])
                    && x.from().nativeId().equals(p[1]) && x.to().nativeId().equals(p[2])).findFirst()
                    .orElseThrow(() -> new AssertionError("no relationship " + subject));
            return switch (field) {
                case "applicability" -> r.applicability();
                case "has", "lacks" -> r.findings().stream().map(Finding::code).toList();
                case "snapshot" -> r.snapshot();
                case "presence" -> r.presence();
                case "latest-run" -> r.latestObservation().runId();
                default -> item(field, r.evidence(), r.coverage(), "relationship");
            };
        }
        throw new IllegalArgumentException("unknown subject " + subject);
    }

    /** The item's own evidence and the evidence of its entry's coverage, kept apart (R01). */
    private static Object item(String field, ItemEvidence own, CoveringEvidence covering, String kind) {
        return switch (field) {
            case "own-freshness" -> own.positiveFreshness().state();
            case "own-anchor" -> String.valueOf(own.positiveFreshness().anchor());
            case "own-status" -> own.positiveEntryStatus();
            case "own-consistency" -> own.positiveConsistency();
            case "negative-run" -> own.negativeObservationRun();
            case "negative-freshness" -> own.negativeFreshness() == null ? "none" : own.negativeFreshness().state();
            case "negative-anchor" -> own.negativeFreshness() == null ? "none" : String.valueOf(own.negativeFreshness().anchor());
            case "covering-result" -> covering.latestResult();
            case "covering-run" -> covering.latestPositiveRun();
            case "covering-freshness" -> covering.freshness() == null ? "none" : covering.freshness().state();
            case "covering-consistency" -> covering.consistency();
            case "covering-later" -> covering.laterThanItemEvidence();
            default -> throw new IllegalArgumentException("unknown " + kind + " field " + field);
        };
    }

    /** The core's receipt time of a run, as the projection reports instants. */
    private static String receivedAt(ProjectionLab lab, UUID run) {
        try (Connection c = lab.db.app();
                PreparedStatement s = c.prepareStatement("SELECT received_at FROM observation_run WHERE run_id = ?")) {
            s.setObject(1, run);
            try (ResultSet r = s.executeQuery()) {
                if (!r.next()) {
                    throw new AssertionError("no run " + run);
                }
                return String.valueOf(r.getObject(1, java.time.OffsetDateTime.class).toInstant());
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String runColumn(ProjectionLab lab, UUID run, String column) {
        try (Connection c = lab.db.app();
                PreparedStatement s = c.prepareStatement("SELECT " + column + " FROM observation_run WHERE run_id = ?")) {
            s.setObject(1, run);
            try (ResultSet r = s.executeQuery()) {
                if (!r.next()) {
                    throw new AssertionError("no run " + run);
                }
                return r.getString(1);
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The labels of a scenario's runs, in the order they were made. */
    static final class Runs extends LinkedHashMap<String, UUID> {

        void add(ProjectionLab.Run run) {
            put("R" + (size() + 1), run.id.value());
        }
    }
}
