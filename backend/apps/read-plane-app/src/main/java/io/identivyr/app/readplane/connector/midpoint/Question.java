package io.identivyr.app.readplane.connector.midpoint;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * One request that the midPoint connector may send. The list is closed: what is not here cannot be asked for, whatever a
 * caller does. midPoint searches with {@code POST}, so what makes a request a reading is its address, and the body, which
 * only this class writes. Accounts are asked for with {@code noFetch}: midPoint answers from its own database and does not
 * turn to the directory (ADR-063).
 *
 * <p>There is nothing here for a resource or its configuration, the system configuration, a task, the audit trail, or one
 * object by its identifier, whose answer would hold more than a search.
 */
record Question(Kind kind, String method, String path, Optional<String> body) {

    enum Kind { SELF, ROLE, PEOPLE, ROLES, ACCOUNTS, GROUPS }

    /** The identifier of a midPoint object. */
    static final Pattern OID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");

    private static final String REST = "/midpoint/ws/rest/";
    private static final String COUNTED = "/search?returnTotalCount=true";

    /** Who is asking: midPoint answers with the user that signed in. */
    static Question self() {
        return new Question(Kind.SELF, "GET", REST + "self", Optional.empty());
    }

    static Question role(String oid) {
        return search(Kind.ROLE, "roles", "", Optional.of(". inOid (\"" + oid(oid) + "\")"), 0, 2);
    }

    static Question people(int offset, int max) {
        return search(Kind.PEOPLE, "users", "", Optional.empty(), offset, max);
    }

    static Question roles(int offset, int max) {
        return search(Kind.ROLES, "roles", "", Optional.empty(), offset, max);
    }

    static Question accounts(String resource, int offset, int max) {
        return search(Kind.ACCOUNTS, "shadows", "&options=noFetch", Optional.of(of(resource, "account", "default")), offset, max);
    }

    static Question groups(String resource, int offset, int max) {
        return search(Kind.GROUPS, "shadows", "&options=noFetch", Optional.of(of(resource, "entitlement", "group")), offset, max);
    }

    private static String of(String resource, String kind, String intent) {
        return "resourceRef matches (oid = \"" + oid(resource) + "\") and kind = \"" + kind + "\" and intent = \"" + intent + "\"";
    }

    /** In the order of names, which midPoint keeps unique for people and roles. The reader has no right to see a person's name, and need not. */
    private static Question search(Kind kind, String type, String options, Optional<String> filter, int offset, int max) {
        String body = "{\"query\":{" + filter.map(f -> "\"filter\":{\"text\":\"" + f.replace("\"", "\\\"") + "\"},").orElse("")
                + "\"paging\":{\"orderBy\":\"name\",\"offset\":" + offset + ",\"maxSize\":" + max + "}}}";
        return new Question(kind, "POST", REST + type + COUNTED + options, Optional.of(body));
    }

    private static String oid(String value) {
        if (!OID.matcher(value).matches()) {
            throw new IllegalArgumentException("not an identifier of midPoint");
        }
        return value;
    }
}
