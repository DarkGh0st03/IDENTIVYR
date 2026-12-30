package io.identivyr.app.readplane.connector.midpoint;

import static io.identivyr.app.readplane.connector.midpoint.MidpointConnector.*;

import io.identivyr.app.readplane.connector.midpoint.MidpointApi.Page;
import io.identivyr.app.readplane.connector.midpoint.Shape.Selected;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.Facts;
import io.identivyr.observation.InvalidObservationException;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.RelationshipType;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntFunction;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * One reading of a midPoint, from the start: who the reader is and what it may do, which midPoint this is, then its
 * accounts, groups, roles and people (ADR-063).
 *
 * <p><b>What the reader may do is proven before anything else is read, without trying.</b> It must have one assignment, to
 * one role; that role must contain no other role; and its authorizations must be exactly those expected. More would let it
 * write. Less would be as bad: midPoint answers a question about what the reader may not see with an empty list and status
 * 200, and an account would seem to be missing. midPoint's own list of the reader's roles is not enough: a role put inside
 * the reader's role works at once, and appears there only after midPoint computes the user again.
 */
final class MidpointReader {

    /** Receives what a reading finds, in the order it is read. */
    interface Findings {

        void identity(String identity) throws ConnectorException;

        void object(ObjectType type, String id, Facts facts) throws ConnectorException;

        void relationship(RelationshipType type, End from, End to) throws ConnectorException;

        /** A record, or a part of the entry, that could not be read or recorded. */
        void rejected(ObservedType type, ErrorClass errorClass, String code) throws ConnectorException;

        /** An object that came twice: the list moved while its pages were read. */
        void moved(ObservedType type);
    }

    /** One end of a relationship. */
    record End(ObjectType type, String id) {
    }

    /** What the reader's role allows: each authorization as actions, type, whether of that role only, and fields. */
    record Right(Set<String> actions, String type, boolean ownRole, Set<String> items) {
    }

    /** The role made with midPoint's database, whose creation is that of the database. */
    static final String FOUNDING_ROLE = "00000000-0000-0000-0000-000000000004";

    private static final String READ = "authorization-model-3#read";
    static final Set<Right> RIGHTS = Set.of(
            new Right(Set.of("authorization-rest-3#getSelf", "authorization-rest-3#searchObjects"), "", false, Set.of()),
            new Right(Set.of(READ), "UserType", false, Set.of("employeeNumber", "activation/administrativeStatus", "activation/effectiveStatus",
                    "assignment/targetRef", "assignment/activation/effectiveStatus", "assignment/@metadata/provenance",
                    "assignment/@metadata/storage/createTimestamp", "roleMembershipRef", "linkRef", "@metadata/storage/createTimestamp",
                    "@metadata/storage/modifyTimestamp")),
            new Right(Set.of(READ), "RoleType", false, Set.of("name", "activation/effectiveStatus", "linkRef", "@metadata/storage/createTimestamp",
                    "@metadata/storage/modifyTimestamp")),
            new Right(Set.of(READ), "RoleType", true, Set.of("authorization", "inducement", "assignment")),
            new Right(Set.of(READ), "ShadowType", false, Set.of("resourceRef", "kind", "intent", "primaryIdentifierValue", "exists", "dead",
                    "activation/administrativeStatus")));

    private static final String[] PERSON_FIELDS = {"oid", "-version", "employeeNumber", "activation.administrativeStatus", "activation.effectiveStatus",
            "@metadata.storage.createTimestamp", "@metadata.storage.modifyTimestamp", "roleMembershipRef.oid", "roleMembershipRef.type",
            "roleMembershipRef.relation", "roleMembershipRef.@metadata.provenance.assignmentPath.sourceRef.oid",
            "-roleMembershipRef.@metadata.provenance.assignmentPath.sourceRef.*", "roleMembershipRef.@metadata.provenance.assignmentPath.segment.segmentOrder",
            "roleMembershipRef.@metadata.provenance.assignmentPath.segment.assignmentId", "-roleMembershipRef.@metadata.provenance.assignmentPath.segment.*",
            "-roleMembershipRef.@metadata.provenance.assignmentPath.*", "-roleMembershipRef.@metadata.provenance.*", "-roleMembershipRef.@metadata.*",
            "linkRef.oid", "-linkRef.type", "-linkRef.relation", "-linkRef.@metadata",
            "assignment.@id", "assignment.targetRef.oid", "assignment.targetRef.type", "assignment.targetRef.relation",
            "assignment.activation.effectiveStatus", "assignment.@metadata.storage.createTimestamp",
            // Who gave it is a person: that somebody did is all that is wanted.
            "?assignment.@metadata.provenance.acquisition.actorRef", "assignment.@metadata.provenance.acquisition.channel",
            "?assignment.@metadata.provenance.acquisition.*", "assignment.@metadata.provenance.mappingSpecification.definitionObjectRef.oid",
            "assignment.@metadata.provenance.mappingSpecification.definitionObjectRef.type",
            "-assignment.@metadata.provenance.mappingSpecification.definitionObjectRef.relation", "-assignment.@metadata.provenance.mappingSpecification.*",
            "?assignment.@metadata.provenance.*"};
    private static final Shape PERSON_SHAPE = Shape.of(PERSON_FIELDS);
    private static final Shape ROLE_SHAPE = Shape.of("oid", "-version", "~name", "activation.effectiveStatus", "linkRef.oid", "-linkRef.type",
            "-linkRef.relation", "-linkRef.@metadata", "@metadata.storage.createTimestamp", "@metadata.storage.modifyTimestamp",
            // Only the reader's own role comes with these.
            "-authorization", "-inducement", "-assignment");
    private static final Shape OWN_ROLE_SHAPE = Shape.of("oid", "-version", "-name", "-activation", "-linkRef", "@metadata.storage.createTimestamp",
            "-@metadata.storage.modifyTimestamp", "?inducement", "?assignment", "-authorization.name", "-authorization.description",
            "authorization.action", "authorization.decision", "authorization.item", "authorization.object.type",
            "authorization.object.filter.inOid.value", "?authorization.object.filter.*", "?authorization.object.*", "?authorization.*");
    private static final Shape SHADOW_SHAPE = Shape.of("oid", "-version", "resourceRef.oid", "-resourceRef.type", "-resourceRef.relation", "kind", "intent",
            "primaryIdentifierValue", "exists", "dead", "activation.administrativeStatus");
    private static final Pattern GUID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,18}");

    private final MidpointApi api;
    private final String directory;
    private final Findings findings;
    /** The accounts and groups of the directory that this reading found. */
    private final Set<String> accounts = new HashSet<>();
    private final Set<String> groups = new HashSet<>();

    /** @param directory midPoint's identifier of the resource that is the directory */
    MidpointReader(MidpointApi api, String directory, Findings findings) {
        this.api = api;
        this.directory = directory;
        this.findings = findings;
    }

    void read() throws ConnectorException {
        rights();
        findings.identity(instance());
        shadows(ACCOUNT, accounts, "account", "default", (offset) -> Question.accounts(directory, offset, api.pageSize()));
        shadows(DIRECTORY_GROUP, groups, "entitlement", "group", (offset) -> Question.groups(directory, offset, api.pageSize()));
        list(List.of(ROLE, PROJECTS_TO), offset -> Question.roles(offset, api.pageSize()), ROLE_SHAPE, this::addRole);
        list(List.of(PERSON, ASSIGNMENT, HAS_ASSIGNMENT, GIVES, HAS_ROLE, HAS_ACCOUNT), offset -> Question.people(offset, api.pageSize()),
                PERSON_SHAPE, this::addPerson);
    }

    // --- The reader itself ----------------------------------------------------------------------

    private void rights() throws ConnectorException {
        Selected me = api.self(PERSON_SHAPE);
        List<Selected> assignments = me.objects("assignment");
        String role = assignments.size() == 1 ? role(assignments.getFirst().object("targetRef")).orElse("") : "";
        // Also what midPoint computed last: a role taken away a moment ago may still work.
        if (!Question.OID.matcher(role).matches() || !me.objects("roleMembershipRef").stream().allMatch(r -> role(r).filter(role::equals).isPresent())) {
            throw notAsExpected();
        }
        Selected own = only(role, OWN_ROLE_SHAPE);
        if (own.has("inducement") || own.has("assignment")) {
            throw notAsExpected();
        }
        List<Selected> authorizations = own.objects("authorization");
        Set<Right> rights = new HashSet<>();
        for (Selected a : authorizations) {
            rights.add(right(a, role));
        }
        if (!rights.equals(RIGHTS) || authorizations.size() != RIGHTS.size()) {
            throw notAsExpected();
        }
    }

    private static Right right(Selected a, String role) throws ConnectorException {
        Selected object = a.object("object");
        Selected filter = object.object("filter");
        List<String> of = filter.object("inOid").texts("value");
        // A field that is not known may widen the right, or narrow it.
        if (a.has("*") || object.has("*") || filter.has("*") || a.objects("object").size() > 1 || object.objects("filter").size() > 1
                || a.has("decision") && !a.texts("decision").equals(List.of("allow")) || object.has("filter") && !of.equals(List.of(role))) {
            throw notAsExpected();
        }
        return new Right(a.texts("action").stream().map(x -> x.substring(x.lastIndexOf('/') + 1)).collect(Collectors.toSet()),
                local(object.text("type").orElse("")), object.has("filter"), Set.copyOf(a.texts("item")));
    }

    static ConnectorException notAsExpected() {
        return new ConnectorException(ErrorClass.AUTHORIZATION, "midpoint.identity-not-as-expected");
    }

    /** The role that a reference gives, or empty if it is to something else or says something else, for example who manages it. */
    private static Optional<String> role(Selected reference) {
        return reference.text("oid").filter(o -> local(reference.text("type").orElse("")).equals("RoleType")
                && local(reference.text("relation").orElse("org:default")).equals("default"));
    }

    /** A qualified name without its prefix, which depends on who wrote it. */
    private static String local(String name) {
        return name.substring(Math.max(name.lastIndexOf('#'), name.lastIndexOf(':')) + 1);
    }

    private Selected only(String role, Shape shape) throws ConnectorException {
        Page page = api.search(Question.role(role), shape);
        // With a right to less, midPoint gives none and says no more.
        if (page.total() != 1 || page.objects().size() != 1 || !page.objects().getFirst().text("oid").equals(Optional.of(role))) {
            throw notAsExpected();
        }
        return page.objects().getFirst();
    }

    /** Which midPoint this is: when its database was made. A copy of the database cannot be told apart. */
    private String instance() throws ConnectorException {
        String made = only(FOUNDING_ROLE, ROLE_SHAPE).object("@metadata").object("storage").text("createTimestamp")
                .flatMap(MidpointReader::instant).orElseThrow(() -> new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "midpoint.identity-not-readable"));
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest((FOUNDING_ROLE + "|" + made).getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // --- Lists ----------------------------------------------------------------------------------

    /**
     * Reads a list to its end. An object that comes twice may hide one that did not come: the count alone would not show it.
     *
     * @param types what the list says something about
     */
    private void list(List<ObservedType> types, IntFunction<Question> page, Shape shape, MidpointApi.Entries entries) throws ConnectorException {
        Set<String> seen = new HashSet<>();
        long total = api.pages(page, shape, s -> {
            String id = s.text("oid").filter(o -> Question.OID.matcher(o).matches()).orElseThrow(MidpointApi::invalid);
            if (seen.add(id)) {
                entries.entry(s);
            } else {
                types.forEach(findings::moved);
            }
        });
        if (seen.size() != total) {
            for (ObservedType type : types) {
                findings.rejected(type, ErrorClass.INVALID_SOURCE_DATA, "midpoint.count-differs");
            }
        }
    }

    private void shadows(ObjectType type, Set<String> found, String kind, String intent, IntFunction<Question> page) throws ConnectorException {
        list(List.of(type), page, SHADOW_SHAPE, s -> {
            if (!s.object("resourceRef").text("oid").equals(Optional.of(directory)) || !s.text("kind").equals(Optional.of(kind))
                    || !s.text("intent").equals(Optional.of(intent))) {
                // Not what was asked for: the condition was not understood.
                throw MidpointApi.invalid();
            }
            FactsBuilder facts = new FactsBuilder().add("directory_object_guid", s.text("primaryIdentifierValue").map(g -> g.toLowerCase(Locale.ROOT))
                    .filter(g -> GUID.matcher(g).matches())).add("exists", s.text("exists")).add("dead", s.text("dead"))
                    .add("administrative_status", s.object("activation").text("administrativeStatus"));
            String id = s.text("oid").orElseThrow();
            if (object(type, id, facts)) {
                found.add(id);
            }
        });
    }

    private void addRole(Selected r) throws ConnectorException {
        String id = r.text("oid").orElseThrow();
        if (!object(ROLE, id, times(r, new FactsBuilder().add("name", r.text("name")).add("effective_status", r.object("activation").text("effectiveStatus"))))) {
            findings.rejected(PROJECTS_TO, ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-record");
            return;
        }
        for (String group : distinct(r.objects("linkRef").stream().flatMap(l -> l.text("oid").stream()))) {
            if (groups.contains(group)) {
                findings.relationship(PROJECTS_TO, new End(ROLE, id), new End(DIRECTORY_GROUP, group));
            }
        }
    }

    private void addPerson(Selected p) throws ConnectorException {
        String id = p.text("oid").orElseThrow();
        End person = new End(PERSON, id);
        Set<String> links = distinct(p.objects("linkRef").stream().flatMap(l -> l.text("oid").stream()));
        long elsewhere = links.stream().filter(l -> !accounts.contains(l)).count();
        List<Selected> assignments = p.objects("assignment");
        FactsBuilder facts = times(p, new FactsBuilder().add("employee_number", p.text("employeeNumber"))
                .add("administrative_status", p.object("activation").text("administrativeStatus"))
                .add("effective_status", p.object("activation").text("effectiveStatus"))
                .add("other_accounts", elsewhere == 0 ? Optional.empty() : Optional.of(Long.toString(elsewhere))));
        if (!object(PERSON, id, facts)) {
            for (ObservedType type : List.of(ASSIGNMENT, HAS_ASSIGNMENT, GIVES, HAS_ROLE, HAS_ACCOUNT)) {
                findings.rejected(type, ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-record");
            }
            return;
        }
        for (String account : links) {
            if (accounts.contains(account)) {
                findings.relationship(HAS_ACCOUNT, person, new End(ACCOUNT, account));
            }
        }
        Set<String> numbers = new HashSet<>();
        for (Selected a : assignments) {
            assignment(person, a).ifPresent(numbers::add);
        }
        Set<List<String>> given = new java.util.LinkedHashSet<>();
        for (Selected r : p.objects("roleMembershipRef")) {
            role(r).ifPresent(role -> by(r, id).filter(numbers::contains).forEach(number -> given.add(List.of(number, role))));
        }
        for (String role : distinct(p.objects("roleMembershipRef").stream().flatMap(r -> role(r).stream()))) {
            findings.relationship(HAS_ROLE, person, new End(ROLE, role));
        }
        for (List<String> g : given) {
            findings.relationship(GIVES, new End(ASSIGNMENT, id + "/" + g.getFirst()), new End(ROLE, g.getLast()));
        }
    }

    /**
     * The assignments of this person from which midPoint derived a role that they have: the first step of each path that it
     * recorded. The steps after it are roles inside other roles.
     */
    private static Stream<String> by(Selected membership, String person) {
        return membership.objects("@metadata").stream().flatMap(m -> m.objects("provenance").stream()).flatMap(v -> v.objects("assignmentPath").stream())
                .filter(path -> path.object("sourceRef").text("oid").equals(Optional.of(person)))
                .flatMap(path -> path.objects("segment").stream().filter(s -> s.text("segmentOrder").equals(Optional.of("1"))))
                .flatMap(s -> s.text("assignmentId").stream());
    }

    /** Records an assignment, to a role or to anything else. Its number, or empty if it could not be recorded. */
    private Optional<String> assignment(End person, Selected a) throws ConnectorException {
        // midPoint numbers the assignments of a person, and keeps the number while the assignment is there.
        Optional<String> number = a.text("@id").filter(n -> NUMBER.matcher(n).matches());
        End assignment = new End(ASSIGNMENT, person.id() + "/" + number.orElse(""));
        FactsBuilder facts = new FactsBuilder().add("origin", Optional.of(origin(a)))
                .add("to_role", Optional.of(Boolean.toString(role(a.object("targetRef")).isPresent())))
                .add("effective_status", a.object("activation").text("effectiveStatus"))
                .add("created_at", a.object("@metadata").object("storage").text("createTimestamp").flatMap(MidpointReader::instant));
        if (number.isEmpty() || !object(ASSIGNMENT, assignment.id(), facts)) {
            for (ObservedType type : List.of(ASSIGNMENT, HAS_ASSIGNMENT, GIVES)) {
                findings.rejected(type, ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-record");
            }
            return Optional.empty();
        }
        findings.relationship(HAS_ASSIGNMENT, person, assignment);
        return number;
    }

    /**
     * Where an assignment comes from, as midPoint recorded it: {@code given} by somebody, {@code by-rule} of midPoint's own,
     * {@code from-directory} if a rule copied it from the directory that midPoint governs, {@code initial}, or {@code unknown}
     * for everything else, also if midPoint names two sources that say different things.
     */
    private String origin(Selected assignment) {
        Set<String> origins = new HashSet<>();
        for (Selected metadata : assignment.objects("@metadata")) {
            for (Selected provenance : metadata.objects("provenance")) {
                if (provenance.has("*")) {
                    origins.add("unknown");
                }
                for (Selected given : provenance.objects("acquisition")) {
                    String channel = local(given.text("channel").orElse(""));
                    boolean somebody = given.has("actorRef");
                    origins.add(somebody && Set.of("rest", "user").contains(channel) ? "given" : !somebody && channel.equals("init") ? "initial" : "unknown");
                }
                for (Selected mapping : provenance.objects("mappingSpecification")) {
                    Selected definition = mapping.object("definitionObjectRef");
                    origins.add(switch (local(definition.text("type").orElse(""))) {
                        case "ObjectTemplateType" -> "by-rule";
                        case "ResourceType" -> definition.text("oid").filter(directory::equals).isPresent() ? "from-directory" : "by-rule";
                        default -> "unknown";
                    });
                }
            }
        }
        return origins.size() == 1 ? origins.iterator().next() : "unknown";
    }

    // --- Records --------------------------------------------------------------------------------

    private static Set<String> distinct(Stream<String> ids) {
        return ids.collect(Collectors.toCollection(java.util.LinkedHashSet::new));
    }

    private static FactsBuilder times(Selected s, FactsBuilder facts) {
        Selected storage = s.object("@metadata").object("storage");
        return facts.add("created_at", storage.text("createTimestamp").flatMap(MidpointReader::instant))
                .add("modified_at", storage.text("modifyTimestamp").flatMap(MidpointReader::instant));
    }

    private static Optional<String> instant(String text) {
        try {
            return Optional.of(java.time.OffsetDateTime.parse(text).toInstant().toString());
        } catch (DateTimeException e) {
            return Optional.empty();
        }
    }

    /** Records an object, or rejects it: a name with control characters, say, is not recorded in part. */
    private boolean object(ObjectType type, String id, FactsBuilder facts) throws ConnectorException {
        try {
            findings.object(type, id, Facts.of(facts.values));
            return true;
        } catch (InvalidObservationException e) {
            findings.rejected(type, ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-record");
            return false;
        }
    }

    private static final class FactsBuilder {
        private final Map<String, String> values = new LinkedHashMap<>();

        FactsBuilder add(String name, Optional<String> value) {
            value.filter(v -> !v.isEmpty()).ifPresent(v -> values.put(name, v));
            return this;
        }
    }
}
