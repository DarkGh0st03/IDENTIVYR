package io.identivyr.app.core.access;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ItemEvidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The {@code trust-report} command (FR-043, ADR-061): whom each observed Keycloak realm trusts to say who somebody is, on
 * the evidence of the last discoveries: external identity providers, directories, and clients with an account of their
 * own. What was not asked for is said to be not read, never shown as none. It writes nothing to the database and exits.
 *
 * <p>Whether a directory of a realm is one that IDENTIVYR observes is said only on the proof of an identifier: the
 * {@code objectGUID} that Keycloak keeps of an imported account, found among the accounts of an observed domain. A server's
 * name or a base DN is configuration that anybody can write, and is never taken for it.
 *
 * <p>What was not read is said before the list: an empty list is not "trusts nobody". Options, as arguments:
 * {@code --identivyr.trust-report.format=json|text} and {@code .source=<key>}. The document goes to
 * {@code IDENTIVYR_TRUST_REPORT} or to standard output.
 *
 * <p>Exit codes: 0 written, even when no realm was read; 3 refused (invalid option, unknown source, a bound exceeded), with
 * the reason on standard error and no report; 1 failed.
 */
public final class TrustReport {

    private static final String PREFIX = "--identivyr.trust-report.";
    private static final String KEYCLOAK = "keycloak";
    private static final String DIRECTORY = "active-directory";
    private static final String OBSERVED = "OBSERVED";
    /** The entries this report rests on: one that was not read completely is named. All but the realm are read only if asked for. */
    private static final List<String> TRUSTS = List.of("keycloak.identity-provider", "keycloak.user-federation",
            "keycloak.trusts-identity-provider", "keycloak.trusts-directory");
    private static final String LINKED = "keycloak.linked-to-identity-provider";
    private static final String IMPORTED = "keycloak.from-directory";
    private static final List<String> ACCOUNTS = List.of("keycloak.user", LINKED, IMPORTED);
    private static final String CLIENTS = "keycloak.client";
    private static final String EFFECTS = "reading the accounts of this realm can have changed them in Keycloak: it corrects the place (DN) it keeps of an "
            + "account that was moved in its directory, and deletes an account whose directory is no longer in the realm";

    static final List<String> LIMITS = List.of(
            "configured trust, not use: nothing here says that somebody signed in through a provider or a directory",
            "accounts are counted, not named, and are not linked to people: IDENTIVYR has no proof of who an account of Keycloak belongs to",
            "a directory is said to be an observed domain only if the objectGUID of accounts imported from it are found there; a server's "
                    + "name or a base DN proves nothing. Whoever can write to Keycloak's database can write such an identifier too",
            "an account of a directory that never signed in is not in Keycloak yet, and can still enter: the count of imported accounts "
                    + "is not the count of those who may",
            "an identity provider's issuer and server are what the realm is configured with, not proof of who answers there; the "
                    + "configuration of a provider whose type the connector does not know is not read",
            "two readings of a realm that agree do not show a change made and undone between them");

    private TrustReport() {
    }

    record Options(boolean text, Optional<String> source, String[] rest) {

        /** An option not understood is refused; one plainly for Spring (another {@code --x.y}) is passed through in {@code rest}. */
        static Options of(String[] args) {
            Map<String, String> own = new TreeMap<>();
            List<String> rest = new ArrayList<>();
            for (String arg : args) {
                int end = arg.indexOf('=');
                String name = end < 0 ? arg : arg.substring(0, end);
                String letters = name.toLowerCase(Locale.ROOT).replaceAll("[-_]", "");
                if (name.equals(PREFIX + "format") || name.equals(PREFIX + "source")) {
                    if (end < 0 || arg.substring(end + 1).isBlank() || own.put(name, arg.substring(end + 1)) != null) {
                        throw new EvaluationRefusedException("option-not-valid");
                    }
                } else if (!name.startsWith("--") || !name.contains(".") || letters.startsWith("identivyr.trust") || letters.contains("trustreport")) {
                    throw new EvaluationRefusedException("option-not-valid");
                } else {
                    rest.add(arg);
                }
            }
            boolean text = switch (own.getOrDefault(PREFIX + "format", "json")) {
                case "json" -> false;
                case "text" -> true;
                default -> throw new EvaluationRefusedException("option-not-valid");
            };
            return new Options(text, Optional.ofNullable(own.get(PREFIX + "source")), rest.toArray(String[]::new));
        }
    }

    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, SourceLoadingProperties.class})
    static class ReportConfiguration {

        @Bean
        CurrentStateProjection reportProjection(Environment env, ObservationIngestProperties ingest, ProjectionProperties properties) {
            return new JdbcCurrentStateProjection(CommandDataSource.of(env), new ConnectorAuthorization(ingest), properties,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC());
        }
    }

    public static int run(String[] args, Map<String, String> environment) {
        return CommandEvent.record(TrustReport.class, "identivyr-core", "trust-report", WhenStopped.SAY_SO, System.err,
                event -> run(args, environment, event));
    }

    private static int run(String[] args, Map<String, String> environment, CommandEvent event) {
        try {
            Options options = Options.of(args);
            try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                    .web(WebApplicationType.NONE)
                    .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                    .run(options.rest())) {
                Map<String, Object> report = report(context.getBean(CurrentStateProjection.class),
                        context.getBean(SourceLoadingProperties.class).bounds(), System::nanoTime, options);
                byte[] out = options.text() ? text(report).getBytes(StandardCharsets.UTF_8)
                        : JsonMapper.builder().enable(JsonWriteFeature.ESCAPE_NON_ASCII).build().writeValueAsBytes(report);
                ReportOutput.write(out, environment.get("IDENTIVYR_TRUST_REPORT"));
                return 0;
            }
        } catch (EvaluationRefusedException e) {
            event.reason(e.bound());
            System.err.println("trust-report refused: " + e.bound());
            return 3;
        } catch (IOException | RuntimeException e) {
            System.err.println("trust-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    /** The whole report, from one snapshot of the database, or a refusal thrown as {@link EvaluationRefusedException}. */
    static Map<String, Object> report(CurrentStateProjection projection, Bounds bounds, LongSupplier nanoTime, Options options) {
        return projection.read(session -> new Reading(session, bounds, nanoTime).report(options));
    }

    /** What is kept of a federation while its accounts are counted. */
    private static final class Federation {
        final Map<String, Object> row;
        /** Why the imported accounts can't be counted, if they can't. */
        final Optional<String> uncounted;
        long accounts;
        final Set<String> guids = new HashSet<>();

        Federation(Map<String, Object> row, Optional<String> uncounted) {
            this.row = row;
            this.uncounted = uncounted;
        }
    }

    /** One observed account of a directory: which source has it, and in which domain. */
    private record Found(String source, String domain, boolean computer) {
    }

    private static final class Reading {
        private final ProjectionSession session;
        private final Bounds bounds;
        private final LongSupplier nanoTime;
        private final long start;
        private int kept;
        private final List<Map<String, Object>> rows = new ArrayList<>();
        private final List<Map<String, Object>> missing = new ArrayList<>();
        private final List<Federation> federations = new ArrayList<>();

        Reading(ProjectionSession session, Bounds bounds, LongSupplier nanoTime) {
            this.session = session;
            this.bounds = bounds;
            this.nanoTime = nanoTime;
            this.start = nanoTime.getAsLong();
        }

        Map<String, Object> report(Options options) {
            List<SourceState> all = session.sources();
            List<SourceState> realms = all.stream().filter(s -> KEYCLOAK.equals(s.connectorType()))
                    .filter(s -> options.source().isEmpty() || options.source().get().equals(s.source())).toList();
            if (options.source().isPresent() && realms.isEmpty()) {
                throw new EvaluationRefusedException("unknown-or-not-a-keycloak-source");
            }
            List<Map<String, Object>> sources = new ArrayList<>();
            for (SourceState s : realms) {
                sources.add(realm(s));
            }
            if (realms.isEmpty()) {
                miss(null, "no-realm-read", "no Keycloak realm was read");
            }
            // A directory that is configured and was never read cannot say that an identifier is not there.
            directories(all.stream().filter(s -> DIRECTORY.equals(s.connectorType()) && s.latestPublished() != null).toList());

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("report", "trust-report/1");
            options.source().ifPresent(v -> out.put("source_filter", v));
            out.put("evaluated_at", session.context().evaluatedAt().toString());
            out.put("limits", LIMITS);
            out.put("sources", sources);
            out.put("missing", missing);
            out.put("trusts", rows);
            return out;
        }

        private Map<String, Object> realm(SourceState state) {
            String source = state.source();
            Map<String, CoverageEntryState> coverage = new HashMap<>();
            session.coverage(source).stream().filter(CoverageEntryState::inConfiguredScope).forEach(c -> coverage.put(c.entry().type(), c));
            boolean trusts = TRUSTS.stream().anyMatch(t -> asked(coverage, t));
            boolean accounts = ACCOUNTS.stream().anyMatch(t -> asked(coverage, t));
            boolean clients = asked(coverage, CLIENTS);
            unread(state, coverage, trusts, accounts, clients);

            Map<String, Object> about = new LinkedHashMap<>();
            about.put("source", source);
            objects(source, "keycloak.realm", o -> {
                about.put("realm", o.applicableVersion().facts().get("name"));
                about.put("realm_id", o.nativeId());
                about.put("issuer", o.applicableVersion().facts().get("issuer"));
            });
            about.put("identity", state.boundIdentity());
            about.put("identity_confidence", String.valueOf(state.identityConfidence()));
            about.put("trusts_read", trusts);
            about.put("accounts_read", accounts);
            about.put("clients_read", clients);
            if (accounts) {
                about.put("effects", EFFECTS);
            }

            // Whom the realm trusts, by the link and with what is known of its other end.
            Map<String, Map<String, Object>> providers = new HashMap<>();
            Map<String, ObjectState> ends = new HashMap<>();
            objects(source, "keycloak.identity-provider", o -> keep(ends, o.nativeId(), o));
            relationships(source, "keycloak.trusts-identity-provider", r -> {
                Map<String, Object> row = row(source, "identity-provider", r, r.to().nativeId(), ends.get(r.to().nativeId()), coverage);
                // A number only if all were read: none would otherwise look like nobody.
                Optional<String> uncounted = uncounted(coverage, LINKED);
                if (uncounted.isEmpty()) {
                    row.put("linked_accounts", 0L);
                } else {
                    row.put("not_counted", uncounted.get());
                }
                providers.put(r.to().nativeId(), row);
                if (ends.containsKey(r.to().nativeId())
                        && "false".equals(ends.get(r.to().nativeId()).applicableVersion().facts().get("configuration_read"))) {
                    miss(source + "/" + r.to().nativeId(), "provider-configuration-not-read",
                            "the connector does not know this type of identity provider: its server and checks were not read");
                }
            });
            relationships(source, LINKED, r -> providers.computeIfPresent(r.to().nativeId(), (id, row) -> {
                row.computeIfPresent("linked_accounts", (k, n) -> (Long) n + 1);
                return row;
            }));
            ends.clear();

            Map<String, Federation> directories = new HashMap<>();
            objects(source, "keycloak.user-federation", o -> keep(ends, o.nativeId(), o));
            relationships(source, "keycloak.trusts-directory", r -> {
                Federation f = new Federation(row(source, "directory", r, r.to().nativeId(), ends.get(r.to().nativeId()), coverage), uncounted(coverage, IMPORTED));
                directories.put(r.to().nativeId(), f);
                federations.add(f);
            });
            ends.clear();
            Map<String, String> guids = new HashMap<>();
            long[] undetermined = {0};
            objects(source, "keycloak.user", o -> {
                String guid = o.applicableVersion().facts().get("directory_object_guid");
                if (guid != null && !directories.isEmpty()) {
                    keep(guids, o.nativeId(), guid);
                }
                undetermined[0] += "undetermined".equals(o.applicableVersion().facts().get("service_account")) ? 1 : 0;
            });
            relationships(source, IMPORTED, r -> {
                Federation f = directories.get(r.to().nativeId());
                if (f != null) {
                    f.accounts++;
                    Optional.ofNullable(guids.get(r.from().nativeId())).ifPresent(f.guids::add);
                }
            });
            if (undetermined[0] > 0) {
                miss(source, "service-accounts-undetermined", undetermined[0]
                        + " accounts have the name of a client's service account. Whether they are is not read: "
                        + "asked for the account of a client that has lost it, Keycloak would make it again");
            }

            if (clients) {
                objects(source, CLIENTS, o -> {
                    if ("true".equals(o.applicableVersion().facts().get("service_account"))) {
                        row(source, "client-with-service-account", CLIENTS, o.nativeId(), o, o.applicability(), o.latestObservation(), o.evidence(), coverage);
                    }
                });
            }
            return about;
        }

        /** Says what of the realm was not read, or not well enough for the absence of a line to mean something. */
        private void unread(SourceState state, Map<String, CoverageEntryState> coverage, boolean trusts, boolean accounts, boolean clients) {
            String source = state.source();
            if (coverage.isEmpty() || coverage.values().stream().allMatch(c -> c.latestResult() == EntryResult.NEVER_ATTEMPTED)) {
                miss(source, "source-never-read", "the realm was never read");
                return;
            }
            if (!trusts) {
                miss(source, "trusts-not-read", "the identity providers and the directories that the realm trusts are not read: this is off unless configured");
            }
            if (!accounts) {
                miss(source, "accounts-not-read", "the accounts of the realm are not read: this is off unless configured. How many are linked or imported, and which "
                        + "observed domain a directory is, are not known");
            }
            if (!clients) {
                miss(source, "clients-not-read", "the clients of the realm, their roles and their service accounts are not read: this is off unless configured");
            }
            List<String> asked = new ArrayList<>(List.of("keycloak.realm"));
            asked.addAll(trusts ? TRUSTS : List.of());
            asked.addAll(accounts ? ACCOUNTS : List.of());
            asked.addAll(clients ? List.of(CLIENTS) : List.of());
            for (String type : asked) {
                CoverageEntryState c = coverage.get(type);
                if (c == null) {
                    miss(source, "entry-not-covered", type + " is not in what this source is allowed to report");
                    continue;
                }
                if (c.latestResult() != EntryResult.COMPLETE_ELIGIBLE) {
                    miss(source, "entry-" + c.latestResult().name().toLowerCase(Locale.ROOT).replace('_', '-'),
                            type + " was not read well enough to conclude that something is not there");
                }
                if (c.freshness() != null && c.freshness().state() != FreshnessState.FRESH) {
                    miss(source, "entry-" + c.freshness().state().name().toLowerCase(Locale.ROOT).replace('_', '-'),
                            "what is known of " + type + " is not recent");
                }
            }
            if (state.openRun() != null) {
                miss(source, "run-in-progress", "the realm is being read now");
            }
        }

        /** Whether any run asked for the type: that the policy allows it says nothing of what the connector is told to read. */
        private static boolean asked(Map<String, CoverageEntryState> coverage, String type) {
            return coverage.containsKey(type) && coverage.get(type).latestResult() != EntryResult.NEVER_ATTEMPTED;
        }

        /** Why accounts can't be counted: nobody asked for them, or the last reading doesn't prove that it has them all. */
        private static Optional<String> uncounted(Map<String, CoverageEntryState> coverage, String type) {
            if (!asked(coverage, type)) {
                return Optional.of("accounts-not-read");
            }
            return coverage.get(type).latestResult() == EntryResult.COMPLETE_ELIGIBLE ? Optional.empty() : Optional.of("accounts-not-read-completely");
        }

        private Map<String, Object> row(String source, String kind, RelationshipState link, String id, ObjectState end,
                Map<String, CoverageEntryState> coverage) {
            return row(source, kind, link.type(), id, end, link.applicability(), link.latestObservation(), link.evidence(), coverage);
        }

        /** One trust, with what proves it: the observed relationship, or the observed object {@code end} itself. */
        private Map<String, Object> row(String source, String kind, String proof, String id, ObjectState end, Applicability applicability,
                LatestObservation o, ItemEvidence evidence, Map<String, CoverageEntryState> coverage) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("source", source);
            row.put("trusts", kind);
            row.put("id", id);
            if (end != null) {
                row.put("facts", new TreeMap<>(end.applicableVersion().facts()));
            }
            row.put("certainty", applicability == Applicability.CONTEMPORARY && end != null
                    && end.applicability() == Applicability.CONTEMPORARY ? "observed" : "uncertain");
            row.put("proof", proof);
            if (o != null) {
                row.put("run", String.valueOf(o.runId()));
                row.put("observed_at", String.valueOf(o.observedAtClaim()));
            }
            if (evidence != null) {
                row.put("consistency", evidence.positiveConsistency());
            }
            Optional.ofNullable(coverage.get(proof)).ifPresent(c -> row.put("coverage", c.latestResult().name()));
            rows.add(row);
            count();
            return row;
        }

        // --- Which directory it is --------------------------------------------------------------

        private void directories(List<SourceState> observed) {
            Set<String> wanted = new HashSet<>();
            federations.forEach(f -> wanted.addAll(f.guids));
            Map<String, List<Found>> found = new HashMap<>();
            if (!wanted.isEmpty()) {
                for (SourceState s : observed) {
                    // In Active Directory a computer is a user too, and the usual filter of a federation imports it.
                    for (String type : List.of("ad.user", "ad.computer")) {
                        objects(s.source(), type, o -> {
                            String sid = o.applicableVersion().facts().get("object_sid");
                            if (sid != null && sid.lastIndexOf('-') > 0 && wanted.contains(o.nativeId())) {
                                found.computeIfAbsent(o.nativeId(), k -> new ArrayList<>(1))
                                        .add(new Found(s.source(), sid.substring(0, sid.lastIndexOf('-')), type.equals("ad.computer")));
                                count();
                            }
                        });
                    }
                }
            }
            for (Federation f : federations) {
                if (f.uncounted.isEmpty()) {
                    f.row.put("imported_accounts", f.accounts);
                } else {
                    f.row.put("not_counted", f.uncounted.get());
                }
                f.row.put("observed_directory", link(f, found, !observed.isEmpty()));
            }
        }

        private static Map<String, Object> link(Federation f, Map<String, List<Found>> found, boolean observed) {
            Set<String> domains = new TreeSet<>();
            Set<String> sources = new TreeSet<>();
            long matched = 0;
            long computers = 0;
            for (String guid : f.guids) {
                List<Found> at = found.getOrDefault(guid, List.of());
                matched += at.isEmpty() ? 0 : 1;
                computers += at.stream().anyMatch(Found::computer) ? 1 : 0;
                at.forEach(a -> {
                    domains.add(a.domain());
                    sources.add(a.source());
                });
            }
            Map<String, Object> link = new LinkedHashMap<>();
            link.put("state", domains.isEmpty() ? "not-proven" : domains.size() == 1 ? "proven" : "contradictory");
            if (domains.isEmpty()) {
                link.put("reason", f.guids.isEmpty() ? f.uncounted.orElse("no-account-with-an-identifier")
                        : observed ? "no-identifier-found" : "no-directory-observed");
            } else {
                link.put("domains", List.copyOf(domains));
                link.put("sources", List.copyOf(sources));
            }
            link.put("identifiers_found", matched);
            link.put("identifiers", (long) f.guids.size());
            link.put("computers", computers);
            return link;
        }

        // --- Reading ----------------------------------------------------------------------------

        /** The objects of one type that the latest evidence still shows, one at a time: only what {@code each} keeps is kept. */
        private void objects(String source, String type, Consumer<ObjectState> each) {
            Optional<ObjectKey> after = Optional.of(new ObjectKey(type, ""));
            while (true) {
                List<ObjectState> page = session.objects(source, after, bounds.pageSize());
                time();
                for (ObjectState o : page) {
                    if (!o.type().equals(type)) {
                        return;
                    }
                    if (OBSERVED.equals(o.presence())) {
                        each.accept(o);
                    }
                }
                if (page.isEmpty()) {
                    return;
                }
                after = Optional.of(new ObjectKey(type, page.getLast().nativeId()));
            }
        }

        private void relationships(String source, String type, Consumer<RelationshipState> each) {
            Optional<RelationshipKey> after = Optional.of(new RelationshipKey(type, "", "", "", ""));
            while (true) {
                List<RelationshipState> page = session.relationships(source, after, bounds.pageSize());
                time();
                for (RelationshipState r : page) {
                    if (!r.type().equals(type)) {
                        return;
                    }
                    if (OBSERVED.equals(r.presence())) {
                        each.accept(r);
                    }
                }
                if (page.isEmpty()) {
                    return;
                }
                RelationshipState last = page.getLast();
                after = Optional.of(new RelationshipKey(type, last.from().type(), last.from().nativeId(), last.to().type(), last.to().nativeId()));
            }
        }

        private <T> void keep(Map<String, T> in, String id, T value) {
            in.put(id, value);
            count();
        }

        private void count() {
            if (++kept > bounds.maxItems()) {
                throw new EvaluationRefusedException("too-many-items-use-source-to-narrow");
            }
        }

        private void time() {
            if (nanoTime.getAsLong() - start > bounds.maxDuration().toNanos()) {
                throw new EvaluationRefusedException("time-limit");
            }
        }

        private void miss(String about, String reason, String detail) {
            Map<String, Object> m = new LinkedHashMap<>();
            if (about != null) {
                m.put("about", about);
            }
            m.put("reason", reason);
            m.put("detail", detail);
            missing.add(m);
            count();
        }
    }

    /** The report as lines: limits, realms, what was not read, then one line per trust. What comes from the data is escaped. */
    @SuppressWarnings("unchecked")
    static String text(Map<String, Object> report) {
        StringBuilder b = new StringBuilder();
        for (Object limit : (List<Object>) report.get("limits")) {
            b.append("LIMIT: ").append(limit).append('\n');
        }
        for (Map<String, Object> s : (List<Map<String, Object>>) report.get("sources")) {
            b.append("REALM: ").append(safe(s.get("realm"))).append(" (source ").append(safe(s.get("source"))).append(", issuer ")
                    .append(safe(s.get("issuer"))).append(", identity ").append(s.get("identity_confidence"));
            for (String what : List.of("trusts", "accounts", "clients")) {
                b.append(", ").append(what).append(Boolean.TRUE.equals(s.get(what + "_read")) ? " read" : " NOT READ");
            }
            b.append(")\n");
            if (s.containsKey("effects")) {
                b.append("EFFECTS: [").append(safe(s.get("source"))).append("] ").append(s.get("effects")).append('\n');
            }
        }
        for (Map<String, Object> m : (List<Map<String, Object>>) report.get("missing")) {
            b.append("NOT READ: ").append(m.get("reason")).append(m.get("about") == null ? "" : " [" + safe(m.get("about")) + "]")
                    .append(" - ").append(safe(m.get("detail"))).append('\n');
        }
        for (Map<String, Object> r : (List<Map<String, Object>>) report.get("trusts")) {
            b.append(safe(r.get("source"))).append(" trusts ").append(r.get("trusts")).append(" [").append(safe(r.get("id"))).append(']');
            if (r.get("facts") instanceof Map<?, ?> facts) {
                facts.forEach((name, value) -> b.append(' ').append(name).append('=').append(safe(value)));
            }
            if (r.containsKey("linked_accounts")) {
                b.append("; ").append(r.get("linked_accounts")).append(" linked accounts");
            }
            if (r.containsKey("imported_accounts")) {
                b.append("; ").append(r.get("imported_accounts")).append(" imported accounts");
            }
            if (r.containsKey("not_counted")) {
                b.append("; accounts not counted (").append(r.get("not_counted")).append(')');
            }
            if (r.get("observed_directory") instanceof Map<?, ?> link) {
                b.append("; observed directory: ").append(link.get("state"))
                        .append(link.get("reason") == null ? " " + safe(link.get("sources")) + " " + safe(link.get("domains")) : " (" + link.get("reason") + ")")
                        .append(", ").append(link.get("identifiers_found")).append(" of ").append(link.get("identifiers")).append(" identifiers found, ")
                        .append(link.get("computers")).append(" of computers");
            }
            b.append(" (").append(r.get("certainty")).append(", ").append(r.get("consistency")).append(", observed ").append(r.get("observed_at"))
                    .append(")\n");
        }
        return b.toString().stripTrailing();
    }

    private static String safe(Object value) {
        return value == null ? "?" : PrivilegedReport.safe(String.valueOf(value));
    }
}
