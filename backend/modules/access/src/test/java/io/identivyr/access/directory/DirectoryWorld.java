package io.identivyr.access.directory;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryCoverage;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.RunRef;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * A directory as the projection would give it, with the types, partitions and facts of the connector of M1.3. Tests name
 * objects; the evaluator sees GUIDs. Public for the adapter to the generic property kit, which is in another package.
 */
public final class DirectoryWorld {

    public static final String SOURCE = "ad";
    static final UUID RUN = new UUID(8, 8);
    /** The connector that observed everything here, unless a test says otherwise. */
    static final String CONNECTOR = "0.2.0";
    static final EvaluationContext CONTEXT = new EvaluationContext(Instant.parse("2026-12-23T00:00:00Z"), "cfg", Map.of(SOURCE, "e1"));
    static final List<String> OBJECTS = List.of("ad.user", "ad.computer", "ad.group", "ad.organizational-unit");
    static final List<String> RELATIONSHIPS = List.of("ad.member-of", "ad.primary-group");

    /** By {@code type name}. */
    final Map<String, ObjectState> objects = new TreeMap<>();
    /** By {@code type member>group}. */
    final Map<String, RelationshipState> relationships = new TreeMap<>();
    /** Given beside the others, so that one membership can arrive twice. */
    private final List<RelationshipState> repeated = new ArrayList<>();
    final Map<EntryKey, CoverageEntryState> coverage = new TreeMap<>();

    public static String guid(String name) {
        // A name that already is a GUID stands for itself.
        return name.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}") ? name : UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    public static EntityRef ref(String type, String name) {
        return new EntityRef(SOURCE, type, guid(name));
    }

    static EntryKey entry(String subtree, String type) {
        return new EntryKey(subtree, RELATIONSHIPS.contains(type) ? Kind.RELATIONSHIP : Kind.OBJECT, type);
    }

    /** Every entry of a subtree, with one result. */
    public DirectoryWorld cover(String subtree, EntryResult result) {
        OBJECTS.forEach(t -> cover(entry(subtree, t), result));
        RELATIONSHIPS.forEach(t -> cover(entry(subtree, t), result));
        return this;
    }

    /** One entry, read in the one consistency scope of the run. */
    public DirectoryWorld cover(EntryKey entry, EntryResult result) {
        return cover(entry, result, true, true, FreshnessState.FRESH, RUN);
    }

    DirectoryWorld cover(EntryKey entry, EntryResult result, boolean inScope, boolean requested, FreshnessState age, UUID run) {
        return cover(entry, result, inScope, requested, age, run, CONNECTOR);
    }

    /** @param connector its version, or {@code null} for an entry without a recorded coverage */
    DirectoryWorld cover(EntryKey entry, EntryResult result, boolean inScope, boolean requested, FreshnessState age, UUID run, String connector) {
        coverage.put(entry, new CoverageEntryState(entry, inScope, requested, result, null, connector == null ? null
                : new EntryCoverage(new RunRef(run, "PUBLISHED", null, null, null, "active-directory", null, null, null, null, null, null, null, null, null, null,
                        connector), null, null), null, null, null, new Freshness(age, null, null, null, Duration.ofHours(6)), List.of(), new EvidenceScope(run, "run")));
        return this;
    }

    /** The entry as another version of the connector left it. */
    DirectoryWorld readBy(String connector, EntryKey entry) {
        return cover(entry, coverage.get(entry).latestResult(), true, true, FreshnessState.FRESH, RUN, connector);
    }

    /** The membership as another version of the connector left it. */
    DirectoryWorld observedBy(String connector, String key) {
        relationships.computeIfPresent(key, (k, r) -> new RelationshipState(r.source(), r.type(), r.from(), r.to(), r.partition(), r.applicability(), r.findings(),
                r.presence(), new LatestObservation(r.latestObservation().runId(), r.latestObservation().observationId(), Instant.EPOCH, Instant.EPOCH, List.of(),
                        connector), r.firstRunId(), r.firstObservedAtClaim(), null, null, null, r.identityConfidence()));
        return this;
    }

    /** Everything as another version of the connector left it. */
    DirectoryWorld allBy(String connector) {
        List.copyOf(coverage.keySet()).forEach(e -> readBy(connector, e));
        List.copyOf(relationships.keySet()).forEach(r -> observedBy(connector, r));
        return this;
    }

    public DirectoryWorld memberLists(String subtree, EntryResult result) {
        return cover(entry(subtree, "ad.member-of"), result);
    }

    public DirectoryWorld account(String type, String name, String subtree) {
        return object(type, name, subtree, Applicability.CONTEMPORARY, Map.of("sam_account_name", name, "account_disabled", "false"));
    }

    DirectoryWorld disabled(String type, String name, String subtree) {
        return object(type, name, subtree, Applicability.CONTEMPORARY, Map.of("sam_account_name", name, "account_disabled", "true"));
    }

    public DirectoryWorld group(String name, String subtree, String scope, boolean security) {
        return object("ad.group", name, subtree, Applicability.CONTEMPORARY,
                Map.of("group_scope", scope, "security_enabled", String.valueOf(security)));
    }

    DirectoryWorld object(String type, String name, String subtree, Applicability a, Map<String, String> facts) {
        objects.put(type + " " + name, new ObjectState(SOURCE, type, guid(name), subtree, a, why(a), "OBSERVED",
                new FactVersion(1, RUN, observation(name), Instant.EPOCH, facts), seen(name, RUN), RUN, Instant.EPOCH, null, null,
                IdentityConfidence.CONFIRMED));
        return this;
    }

    public DirectoryWorld member(String type, String name, String group, String subtree, Applicability a) {
        return link("ad.member-of", type, name, group, subtree, a, RUN);
    }

    public DirectoryWorld primary(String type, String name, String group, String subtree, Applicability a) {
        return link("ad.primary-group", type, name, group, subtree, a, RUN);
    }

    DirectoryWorld link(String relationship, String type, String name, String group, String subtree, Applicability a, UUID run) {
        String key = relationship + " " + name + ">" + group;
        RelationshipState r = new RelationshipState(SOURCE, relationship, new EndpointState(type, guid(name), true, null, null, run),
                new EndpointState("ad.group", guid(group), true, null, null, run), subtree, a, why(a), "OBSERVED", seen(key, run), run,
                Instant.EPOCH, null, null, null, IdentityConfidence.CONFIRMED);
        RelationshipState before = relationships.putIfAbsent(key, r);
        if (before != null) {
            repeated.add(r);
        }
        return this;
    }

    /** As the projection does: a membership with an end that is not an observed object is UNCERTAIN at best. */
    DirectoryWorld unresolvedEnds() {
        List<String> seen = objects.values().stream().map(ObjectState::nativeId).toList();
        relationships.replaceAll((k, r) -> r.applicability() != Applicability.CONTEMPORARY
                || seen.contains(r.from().nativeId()) && seen.contains(r.to().nativeId()) ? r
                : with(r, Applicability.UNCERTAIN, Reason.ENDPOINT_UNRESOLVED));
        return this;
    }

    private static RelationshipState with(RelationshipState r, Applicability a, Reason why) {
        return new RelationshipState(r.source(), r.type(), r.from(), r.to(), r.partition(), a, why == null ? List.of() : List.of(Finding.of(why)),
                r.presence(), r.latestObservation(), r.firstRunId(), r.firstObservedAtClaim(), null, null, null, r.identityConfidence());
    }

    private static List<Finding> why(Applicability a) {
        return a == Applicability.CONTEMPORARY ? List.of() : List.of(Finding.of(Reason.EVIDENCE_STALE));
    }

    private static UUID observation(String key) {
        return UUID.nameUUIDFromBytes(("observation of " + key).getBytes(StandardCharsets.UTF_8));
    }

    private static LatestObservation seen(String key, UUID run) {
        return new LatestObservation(run, observation(key), Instant.EPOCH, Instant.EPOCH, List.of(), CONNECTOR);
    }

    /** Gives an object or a relationship another state. */
    DirectoryWorld state(String key, Applicability a) {
        objects.computeIfPresent(key, (k, o) -> new ObjectState(o.source(), o.type(), o.nativeId(), o.partition(), a, why(a), o.presence(),
                o.applicableVersion(), o.latestObservation(), o.firstRunId(), o.firstObservedAtClaim(), null, null, o.identityConfidence()));
        relationships.computeIfPresent(key, (k, r) -> with(r, a, a == Applicability.CONTEMPORARY ? null : Reason.EVIDENCE_STALE));
        return this;
    }

    DirectoryWorld copy() {
        DirectoryWorld c = new DirectoryWorld();
        c.objects.putAll(objects);
        c.relationships.putAll(relationships);
        c.repeated.addAll(repeated);
        c.coverage.putAll(coverage);
        return c;
    }

    static SourceState source(IdentityConfidence identity, Collection<EntryKey> boundary) {
        return new SourceState(SOURCE, true, null, "active-directory", List.copyOf(boundary), null, null, null, null, null, null, null, List.of(), 0,
                false, null, List.of(), identity, List.of(), null, null, List.of(), "e1");
    }

    public DirectoryFacts facts() {
        return facts(IdentityConfidence.CONFIRMED);
    }

    /** The same facts, arriving in the opposite order. */
    DirectoryFacts reversed() {
        List<RelationshipState> all = new ArrayList<>(relationships.values());
        return new DirectoryFacts(source(IdentityConfidence.CONFIRMED, coverage.keySet()), List.copyOf(objects.values()).reversed(), all.reversed(),
                List.copyOf(coverage.values()).reversed());
    }

    DirectoryFacts facts(IdentityConfidence identity) {
        List<RelationshipState> all = new ArrayList<>(relationships.values());
        all.addAll(repeated);
        return new DirectoryFacts(source(identity, coverage.keySet()), objects.values(), all, coverage.values());
    }

    DirectoryMembershipEvaluator evaluator() {
        return DirectoryMembershipEvaluator.of(source(IdentityConfidence.CONFIRMED, coverage.keySet()));
    }

    public AccessResult ask(DirectoryFacts facts, String type, String name, String group) {
        return ask(facts, evaluator(), type, name, group);
    }

    public static AccessResult ask(DirectoryFacts facts, DirectoryMembershipEvaluator evaluator, String type, String name, String group) {
        return evaluator.evaluate(DirectoryMembershipEvaluator.query(ref(type, name), ref("ad.group", group)), facts,
                DirectoryMembershipEvaluator.provenance(CONTEXT, SOURCE));
    }

    AccessResult ask(String type, String name, String group) {
        return ask(facts(), type, name, group);
    }
}
