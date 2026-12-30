package io.identivyr.app.core.idp;

import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * One event of the identity provider, as the ledger keeps it (ADR-062): who did what to whom, and when.
 *
 * <p>Everything kept is an identifier, a time, or a word that this class knows. Names, addresses, e-mail, the content of
 * what was changed and any path that it does not recognize are dropped here, and are never in a message.
 *
 * @param id the identity provider's own identifier
 * @param occurredAt the identity provider's own time
 * @param stopped whether the event says that the identity provider stopped recording events, of either kind
 */
record IdpEvent(Kind kind, String id, Instant occurredAt, boolean stopped, LedgerEventDraft draft) {

    /** The two lists that Keycloak keeps. */
    enum Kind {
        /** What an administrator changed. */
        ADMIN,
        /** What a person changed of their own sign-in. */
        USER
    }

    /** The events of a person about their own password and second factor. Not the sign-ins. */
    static final List<String> USER_TYPES = List.of("UPDATE_PASSWORD", "UPDATE_TOTP", "REMOVE_TOTP", "UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL",
            "RESET_PASSWORD");
    static final String ADMIN_EVENT = "idp.admin_event";
    static final String USER_EVENT = "idp.user_event";
    static final Provenance PROVENANCE = new Provenance("identivyr-core", "idp-events");

    /** Roles that say what a person can do here or to the realm itself. Any other is "other". */
    private static final Set<String> ROLES = Set.of("platform-viewer", "platform-operator", "platform-auditor", "platform-admin",
            "remediation-requester", "remediation-approver", "realm-admin", "manage-realm", "manage-users", "manage-clients", "manage-events",
            "view-events");
    private static final Set<String> CREDENTIALS = Set.of("password", "otp", "webauthn", "webauthn-passwordless", "recovery-authn-codes");
    private static final Set<String> OPERATIONS = Set.of("CREATE", "UPDATE", "DELETE", "ACTION");
    private static final Pattern RESOURCE = Pattern.compile("[A-Z][A-Z_]{0,63}");
    private static final String ID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}";
    private static final Pattern IDENTIFIER = Pattern.compile(ID);
    private static final Pattern PERSON = Pattern.compile("users/(" + ID + ")(?:/.*)?");
    private static final Pattern MAPPED_CLIENT = Pattern.compile("(?:users|groups)/" + ID + "/role-mappings/clients/(" + ID + ")");
    private static final Pattern JOINED = Pattern.compile("users/" + ID + "/groups/(" + ID + ")");
    private static final Pattern GROUP = Pattern.compile("(?:default-)?groups/(" + ID + ")(?:/.*)?");
    /** Roles put into another role, which is named by its identifier or by its name. */
    private static final Pattern INTO = Pattern.compile("(?:roles-by-id|(?:clients/" + ID + "/)?roles)/([^/]+)/composites");
    private static final Pattern CLIENT = Pattern.compile("clients/(" + ID + ")(?:/.*)?");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** The event cannot be read: nothing of it is repeated. */
    static final class UnreadableException extends Exception {
        private static final long serialVersionUID = 1L;

        UnreadableException() {
            super("an event of the identity provider is not readable");
        }
    }

    /** The identifier in the ledger, computed: the ledger refuses a second event with it, so none is kept twice. */
    static UUID ledgerId(Kind kind, String id) {
        return UUID.nameUUIDFromBytes(("idp-event:" + kind + ":" + id).getBytes(StandardCharsets.UTF_8));
    }

    UUID ledgerId() {
        return draft.eventId();
    }

    /** @param collection the collection that read it, for the correlation of its events */
    static IdpEvent of(Kind kind, JsonNode event, UUID collection) throws UnreadableException {
        String id = text(event, "id");
        JsonNode time = event.path("time");
        if (id == null || !IDENTIFIER.matcher(id).matches() || !time.isIntegralNumber() || !time.canConvertToLong()) {
            throw new UnreadableException();
        }
        Instant at = Instant.ofEpochMilli(time.asLong());
        LedgerEventDraft.Builder draft = LedgerEventDraft.audit(kind == Kind.ADMIN ? ADMIN_EVENT : USER_EVENT).eventId(ledgerId(kind, id))
                .occurredAt(at).correlationId(collection.toString()).provenance(PROVENANCE)
                .outcome(text(event, "error") == null ? Outcome.SUCCESS : Outcome.FAILURE);
        boolean stopped = kind == Kind.ADMIN ? admin(event, draft) : user(event, draft);
        try {
            return new IdpEvent(kind, id, at, stopped, draft.build());
        } catch (IllegalArgumentException e) {
            throw new UnreadableException();
        }
    }

    private static boolean user(JsonNode event, LedgerEventDraft.Builder draft) throws UnreadableException {
        String type = text(event, "type");
        if (type == null || !USER_TYPES.contains(type)) {
            throw new UnreadableException();
        }
        String person = identifier(event.path("userId"));
        Payload.Builder payload = Payload.builder().put("change", type);
        credential(event, payload);
        draft.actor(person == null ? Actor.system("keycloak") : Actor.human(person))
                .target(person == null ? realm() : new Target("idp_user", person)).payload(payload.build());
        return false;
    }

    private static boolean admin(JsonNode event, LedgerEventDraft.Builder draft) throws UnreadableException {
        String operation = text(event, "operationType");
        String resource = text(event, "resourceType");
        if (operation == null || !OPERATIONS.contains(operation) || resource == null || !RESOURCE.matcher(resource).matches()) {
            throw new UnreadableException();
        }
        String path = text(event, "resourcePath") == null ? "" : text(event, "resourcePath");
        Payload.Builder payload = Payload.builder().put("change", operation).put("resource", resource);
        String client = group(MAPPED_CLIENT, path);
        if (client != null) {
            payload.put("client", client);
        }
        JsonNode representation = representation(event);
        String into = group(INTO, path);
        if (resource.endsWith("ROLE_MAPPING") || into != null) {
            payload.put("roles", roles(representation));
        }
        if (into != null) {
            payload.put("into", into(into));
        }
        String joined = group(JOINED, path);
        if (joined != null) {
            payload.put("group", joined);
        }
        credential(event, payload);
        JsonNode details = event.path("details");
        String before = text(details, "previous_enabled");
        String after = text(details, "updated_enabled");
        if (after != null && !after.equals(before)) {
            payload.put("enabled", Boolean.parseBoolean(after));
        }
        boolean stopped = resource.equals("REALM") && stops(operation, representation);
        if (resource.equals("REALM") && path.equals("events/config")) {
            payload.put("about", "events-config");
        }
        if (stopped) {
            payload.put("recording", "stopped");
        }
        JsonNode author = event.path("authDetails");
        String person = identifier(author.path("userId"));
        String realm = identifier(author.path("realmId"));
        payload.put("actorRealm", realm == null ? "not-observed" : realm.equals(text(event, "realmId")) ? "same" : "other");
        String target = group(PERSON, path);
        String on = group(CLIENT, path);
        String members = group(GROUP, path);
        draft.actor(person == null ? Actor.system("keycloak") : Actor.human(person)).target(target != null ? new Target("idp_user", target)
                : members != null ? new Target("idp_group", members) : on != null ? new Target("idp_client", on) : realm()).payload(payload.build());
        return stopped;
    }

    /**
     * A change of the realm that ends the recording of events collected here or of their details, or that does not say what it
     * did: Keycloak leaves that out also of the very change that turns the details off.
     */
    private static boolean stops(String operation, JsonNode representation) {
        if (representation == null) {
            return !operation.equals("ACTION"); // An action changes no setting.
        }
        JsonNode types = representation.path("enabledEventTypes");
        Set<String> enabled = new TreeSet<>();
        types.forEach(t -> enabled.add(t.asString("")));
        // An empty list is Keycloak's way to say all of them.
        return off(representation.path("adminEventsEnabled")) || off(representation.path("adminEventsDetailsEnabled")) || off(representation.path("eventsEnabled"))
                || !enabled.isEmpty() && !enabled.containsAll(USER_TYPES);
    }

    private static boolean off(JsonNode value) {
        return value.isBoolean() && !value.asBoolean();
    }

    private static Target realm() {
        return new Target("idp_realm", "admin");
    }

    /** The names that are known; "other" for the rest; "not-observed" if the realm does not record the details. */
    private static List<String> roles(JsonNode representation) {
        if (representation == null || !representation.isArray() || representation.isEmpty()) {
            return List.of("not-observed");
        }
        Set<String> names = new TreeSet<>();
        for (JsonNode role : representation) {
            String name = text(role, "name");
            names.add(name != null && ROLES.contains(name) ? name : "other");
        }
        return new ArrayList<>(names);
    }

    /** The role that others were put into: its identifier, or its name if it is known. Everybody has the default ones. */
    private static String into(String role) {
        return IDENTIFIER.matcher(role).matches() || ROLES.contains(role) ? role : role.startsWith("default-roles-") ? "default-roles" : "other";
    }

    private static void credential(JsonNode event, Payload.Builder payload) {
        String type = text(event.path("details"), "credential_type");
        if (type != null) {
            payload.put("factor", CREDENTIALS.contains(type) ? type : "other");
        }
    }

    private static JsonNode representation(JsonNode event) {
        String text = text(event, "representation");
        if (text == null) {
            return null;
        }
        try {
            return JSON.readTree(text);
        } catch (JacksonException e) {
            return null;
        }
    }

    private static String group(Pattern pattern, String path) {
        Matcher m = pattern.matcher(path);
        return m.matches() ? m.group(1) : null;
    }

    private static String identifier(JsonNode node) {
        return node.isString() && IDENTIFIER.matcher(node.asString()).matches() ? node.asString() : null;
    }

    private static String text(JsonNode object, String name) {
        JsonNode value = object.path(name);
        return value.isString() ? value.asString() : null;
    }
}
