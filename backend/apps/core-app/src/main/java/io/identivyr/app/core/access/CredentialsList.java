package io.identivyr.app.core.access;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.app.core.access.AccessRefusal.Kind;
import io.identivyr.app.core.access.CredentialsReport.Options;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.PagingContractException;
import io.identivyr.app.core.command.ReportNames;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection.ProjectionUnavailableException;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.SourceState;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * The credentials of {@link CredentialsReport}, a page at a time (UIR-004, ADR-066). It derives nothing: every page makes the
 * report of the command again, at the time of the first page, and gives a part of it. So a row says here what it says there, and
 * nothing is kept between two pages.
 *
 * <p>Every page begins with what was not read. What was not read of a whole source is always there; of single objects, which
 * can be thousands, there is the number by source and reason, and {@link Which#MISSING} lists them.
 */
public final class CredentialsList {

    /** Which list the pages go through. */
    public enum Which { CREDENTIALS, MISSING }

    /** An object as its source names it. */
    public record Subject(String type, String nativeId) {
    }

    /**
     * @param passwordExpiry the word of the closed set, without a date; so is {@code accountExpiry}
     * @param subject only with a source
     */
    public record Query(Optional<String> source, Optional<String> system, Optional<String> passwordExpiry, Optional<String> accountExpiry,
            Optional<String> persistent, Optional<Subject> subject, Which list) {
    }

    /**
     * @param epoch of the sources that were read: a page of another one belongs to another list
     * @param body empty if {@code epoch} is not the expected one
     * @param next where the next page begins, if there is one
     */
    public record Page(String epoch, Optional<Map<String, Object>> body, int returned, Optional<Integer> next) {
    }

    static final String FORMAT = "credentials/1";
    static final String TRACE = "each reading of this list is in the audit record";

    private static final ReportNames NAMES = new ReportNames(Map.ofEntries(Map.entry("run_in_progress", "runInProgress"),
            Map.entry("changed_at", "changedAt"), Map.entry("password_expiry", "passwordExpiry"), Map.entry("account_expiry", "accountExpiry"),
            Map.entry("observed_at", "observedAt"), Map.entry("can_enter", "canEnter"), Map.entry("token_automounted", "tokenAutomounted"),
            Map.entry("account_disabled", "accountDisabled"), Map.entry("last_sign_in", "lastSignIn")));

    private static final Map<String, List<String>> TYPES = Map.of("postgresql", List.of("pg.role"), "kubernetes", List.of("k8s.service-account"),
            "directory", List.of("ad.user", "ad.computer"));

    private final JdbcCurrentStateProjection projection;
    private final Bounds bounds;
    private final AccessEvaluationService access;

    CredentialsList(JdbcCurrentStateProjection projection, Bounds bounds, AccessEvaluationService access) {
        this.projection = projection;
        this.bounds = bounds;
        this.access = access;
    }

    /**
     * @param at the time of the first page
     * @param epoch of the first page, for a later one
     * @throws AccessRefusal if there is no list; never an empty or a shortened one instead
     */
    public Page page(Query query, Instant at, Optional<String> epoch, int from, int limit, Asker asker) {
        return access.inTurn(asker, () -> {
            try {
                return projection.read(at, session -> page(query, session, epoch, from, limit));
            } catch (EvaluationRefusedException e) {
                throw e.bound().equals("unknown-or-not-a-credential-source")
                        ? AccessRefusal.question(e.bound(), "no source with this key was read that this list covers")
                        : new AccessRefusal(Kind.BOUND, e.bound(), "the list exceeds a bound: ask about one source");
            } catch (ProjectionUnavailableException | PagingContractException e) {
                throw new AccessRefusal(Kind.NOT_LOADABLE, "source-not-loadable", "the sources could not be read: nothing is concluded");
            }
        });
    }

    private Page page(Query query, ProjectionSession session, Optional<String> expected, int from, int limit) {
        CurrentStateProjection same = new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                return reader.read(session);
            }
        };
        Map<String, Object> report = CredentialsReport.report(same, new SourceLoader(same, bounds),
                new Options(false, query.source(), query.system(), new String[0]));
        List<Map<String, Object>> sources = rows(report, "sources");
        String epoch = epoch(session, sources);
        if (expected.isPresent() && !expected.get().equals(epoch)) {
            return new Page(epoch, Optional.empty(), 0, Optional.empty());
        }
        List<Map<String, Object>> missing = rows(report, "missing");
        List<Map<String, Object>> objects = missing.stream().filter(m -> !aboutSource(m)).toList();
        List<Map<String, Object>> credentials = rows(report, "credentials");
        List<Map<String, Object>> ofSubject = credentials.stream().filter(of(query)).toList();
        List<Map<String, Object>> wanted = query.list() == Which.MISSING
                ? objects.stream().filter(m -> query.subject().isEmpty() || about(query.subject().get()).equals(m.get("about"))).toList()
                : ofSubject.stream().filter(valued(query)).toList();
        int to = Math.min(wanted.size(), from + limit);
        List<Map<String, Object>> shown = wanted.subList(Math.min(from, to), to).stream().map(NAMES::named).toList();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", FORMAT);
        out.put("evaluatedAt", session.context().evaluatedAt().toString());
        out.put("limits", Stream.concat(CredentialsReport.LIMITS.stream(), Stream.of(TRACE)).toList());
        // Before the list: whoever reads it has to know what it cannot contain.
        out.put("sources", sources.stream().map(NAMES::named).toList());
        Map<String, Object> unread = new LinkedHashMap<>();
        unread.put("sources", missing.stream().filter(CredentialsList::aboutSource).map(NAMES::named).toList());
        unread.put("objects", counted(objects));
        out.put("missing", unread);
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("credentials", credentials.size());
        counts.put("matching", wanted.size());
        out.put("counts", counts);
        out.put("whyNone", query.subject().filter(s -> query.list() == Which.CREDENTIALS && ofSubject.isEmpty())
                .map(s -> whyNone(s, sources.getFirst(), missing)).orElse(null));
        out.put("list", query.list() == Which.MISSING ? "missing" : "credentials");
        out.put("entries", shown);
        return new Page(epoch, Optional.of(out), shown.size(), to < wanted.size() ? Optional.of(to) : Optional.empty());
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> report, String name) {
        return (List<Map<String, Object>>) report.get(name);
    }

    private static boolean aboutSource(Map<String, Object> missing) {
        return missing.get("about") == null || missing.get("about").equals(missing.get("source"));
    }

    private static String about(Subject s) {
        return s.type() + "/" + s.nativeId();
    }

    private static Predicate<Map<String, Object>> of(Query query) {
        return row -> query.subject().isEmpty() || row.get("subject") instanceof Map<?, ?> s
                && s.get("kind").equals(query.subject().get().type()) && s.get("id").equals(query.subject().get().nativeId());
    }

    private static Predicate<Map<String, Object>> valued(Query query) {
        return row -> is(query.passwordExpiry(), row.get("password_expiry")) && is(query.accountExpiry(), row.get("account_expiry"))
                && is(query.persistent(), row.get("persistent"));
    }

    /** {@code expires} is asked for, and {@code expires:<time>} is what a row says. */
    private static boolean is(Optional<String> asked, Object value) {
        return asked.isEmpty() || asked.get().equals(String.valueOf(value).split(":", 2)[0]);
    }

    /** An object without a row: never "it has no credential". */
    private static String whyNone(Subject subject, Map<String, Object> source, List<Map<String, Object>> missing) {
        String system = String.valueOf(source.get("system"));
        if (!TYPES.get(system).contains(subject.type())) {
            return "no-row-for-this-type";
        }
        if (missing.stream().anyMatch(m -> about(subject).equals(m.get("about")))) {
            return "not-read";
        }
        if (missing.stream().anyMatch(m -> "ad-dates-not-collected".equals(m.get("reason")))) {
            return "dates-not-collected";
        }
        if (!"complete".equals(source.get("reading"))) {
            return "source-not-completely-read";
        }
        // Every role and account that was read has a row; a ServiceAccount has one only for each Secret that it names.
        return system.equals("kubernetes") ? "names-no-secret-or-not-observed" : "not-observed";
    }

    private static List<Map<String, Object>> counted(List<Map<String, Object>> objects) {
        Map<String, Map<String, Integer>> counts = new TreeMap<>();
        objects.forEach(m -> counts.computeIfAbsent(String.valueOf(m.get("source")), k -> new TreeMap<>())
                .merge(String.valueOf(m.get("reason")), 1, Integer::sum));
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

    /** Of the sources that were read alone: a discovery of another one changes no row. */
    private static String epoch(ProjectionSession session, List<Map<String, Object>> read) {
        Map<String, String> epochs = new TreeMap<>();
        read.forEach(s -> epochs.put(String.valueOf(s.get("source")), session.source(String.valueOf(s.get("source"))).map(SourceState::epoch).orElse("")));
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(epochs.toString().getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
