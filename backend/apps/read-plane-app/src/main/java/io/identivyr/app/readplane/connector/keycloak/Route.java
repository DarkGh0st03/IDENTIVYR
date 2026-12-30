package io.identivyr.app.readplane.connector.keycloak;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/**
 * One request that the Keycloak connector may send: a {@code GET} of one of the addresses below, and of no other. The
 * list is closed because Keycloak answers some addresses with credentials, keys or sessions: what is not here cannot be
 * asked for, whatever a caller does. In particular there is no route to a user's credentials or sessions, to a client's
 * secret or certificates, to the keys, the events or the export of the realm, nor to the realm itself, whose answer
 * holds the settings of the mail server. Nor to a client's service account: asked for one that is gone, Keycloak makes it
 * again, for a reader without any right to write.
 *
 * <p>{@link #ownRegistration} and {@link #ownInstallation} exist for one use: the connector asks for its own client, to
 * learn whether this Keycloak would show the secret of a client to an identity that only reads (ADR-061).
 */
record Route(Kind kind, String path) {

    /** Which address it is, for the tests and for a reader of the list. */
    enum Kind {
        USERS, USER_GROUPS, USER_ROLES, GROUPS, SUBGROUPS, GROUP_MEMBERS, GROUP_ROLES, REALM_ROLES, REALM_ROLE_USERS, COMPOSITES,
        USER_COUNT, CLIENTS, CLIENT_ROLES, CLIENT_ROLE_USERS, PROVIDERS, PROVIDER, FEDERATIONS, FEDERATION_MAPPERS,
        NAMED_CLIENT, OWN_REGISTRATION, OWN_INSTALLATION
    }

    /**
     * Only the accounts that Keycloak already holds, service accounts included. Without a condition on the creation date
     * Keycloak asks the federated directories too, and copies every account they return into its own database.
     */
    private static final String STORED = "briefRepresentation=true&createdAfter=";

    static Route users(String realm, int first, int max) {
        return new Route(Kind.USERS, admin(realm) + "/users?" + STORED + "0" + page(first, max));
    }

    /** How many accounts {@link #users} should give. */
    static Route userCount(String realm) {
        return new Route(Kind.USER_COUNT, admin(realm) + "/users/count?createdAfter=0");
    }

    /** The accounts linked to one identity provider. */
    static Route linkedUsers(String realm, String alias, int first, int max) {
        return new Route(Kind.USERS, admin(realm) + "/users?" + STORED + "0&idpAlias=" + encode(alias) + page(first, max));
    }

    /** One account by its exact name, among those created from the given time (in milliseconds) on. */
    static Route userCreatedAfter(String realm, String username, long millis) {
        return new Route(Kind.USERS, admin(realm) + "/users?" + STORED + millis + "&exact=true&username=" + encode(username) + page(0, 2));
    }

    static Route userGroups(String realm, String user) {
        return new Route(Kind.USER_GROUPS, admin(realm) + "/users/" + encode(user) + "/groups?briefRepresentation=true" + page(0, 2));
    }

    static Route userRoles(String realm, String user) {
        return new Route(Kind.USER_ROLES, admin(realm) + "/users/" + encode(user) + "/role-mappings");
    }

    static Route groups(String realm, int first, int max) {
        return new Route(Kind.GROUPS, admin(realm) + "/groups?briefRepresentation=true" + page(first, max));
    }

    static Route subgroups(String realm, String group, int first, int max) {
        return new Route(Kind.SUBGROUPS, admin(realm) + "/groups/" + encode(group) + "/children?briefRepresentation=true" + page(first, max));
    }

    static Route groupMembers(String realm, String group, int first, int max) {
        return new Route(Kind.GROUP_MEMBERS, admin(realm) + "/groups/" + encode(group) + "/members?briefRepresentation=true" + page(first, max));
    }

    static Route groupRoles(String realm, String group) {
        return new Route(Kind.GROUP_ROLES, admin(realm) + "/groups/" + encode(group) + "/role-mappings");
    }

    static Route realmRoles(String realm, int first, int max) {
        return new Route(Kind.REALM_ROLES, admin(realm) + "/roles?briefRepresentation=true" + page(first, max));
    }

    static Route realmRoleUsers(String realm, String role, int first, int max) {
        return new Route(Kind.REALM_ROLE_USERS, admin(realm) + "/roles/" + encode(role) + "/users?briefRepresentation=true" + page(first, max));
    }

    static Route composites(String realm, String roleId) {
        return new Route(Kind.COMPOSITES, admin(realm) + "/roles-by-id/" + encode(roleId) + "/composites");
    }

    static Route clients(String realm, int first, int max) {
        return new Route(Kind.CLIENTS, admin(realm) + "/clients?" + page(first, max).substring(1));
    }

    static Route clientRoles(String realm, String client, int first, int max) {
        return new Route(Kind.CLIENT_ROLES, admin(realm) + "/clients/" + encode(client) + "/roles?briefRepresentation=true" + page(first, max));
    }

    static Route clientRoleUsers(String realm, String client, String role, int first, int max) {
        return new Route(Kind.CLIENT_ROLE_USERS, admin(realm) + "/clients/" + encode(client) + "/roles/" + encode(role)
                + "/users?briefRepresentation=true" + page(first, max));
    }

    /** The identity providers without their configuration. */
    static Route providers(String realm, int first, int max) {
        return new Route(Kind.PROVIDERS, admin(realm) + "/identity-provider/instances?briefRepresentation=true" + page(first, max));
    }

    /** One identity provider with its configuration; only for the types whose one secret field Keycloak masks. */
    static Route provider(String realm, String alias) {
        return new Route(Kind.PROVIDER, admin(realm) + "/identity-provider/instances/" + encode(alias));
    }

    static Route federations(String realm) {
        return new Route(Kind.FEDERATIONS, admin(realm) + "/components?type=org.keycloak.storage.UserStorageProvider");
    }

    static Route federationMappers(String realm, String federation) {
        return new Route(Kind.FEDERATION_MAPPERS, admin(realm) + "/components?type=org.keycloak.storage.ldap.mappers.LDAPStorageMapper&parent="
                + encode(federation));
    }

    static Route ownClient(String realm, String clientId) {
        return namedClient(realm, clientId);
    }

    /** The client that holds the administrative roles of the realm: its settings say whether version 1 of the fine-grained permissions is on. */
    static Route rolesClient(String realm) {
        return namedClient(realm, "realm-management");
    }

    /** The client that Keycloak makes when version 2 of the fine-grained permissions is first turned on. */
    static Route permissionsClient(String realm) {
        return namedClient(realm, "admin-permissions");
    }

    private static Route namedClient(String realm, String clientId) {
        return new Route(Kind.NAMED_CLIENT, admin(realm) + "/clients?clientId=" + encode(clientId));
    }

    static Route ownRegistration(String realm, String clientId) {
        return new Route(Kind.OWN_REGISTRATION, "/realms/" + encode(realm) + "/clients-registrations/default/" + encode(clientId));
    }

    static Route ownInstallation(String realm, String client) {
        return new Route(Kind.OWN_INSTALLATION, admin(realm) + "/clients/" + encode(client) + "/installation/providers/keycloak-oidc-keycloak-json");
    }

    private static String admin(String realm) {
        return "/admin/realms/" + encode(realm);
    }

    private static String page(int first, int max) {
        return "&first=" + first + "&max=" + max;
    }

    /** One path segment or one query value: nothing in a name can add a segment, a parameter or a step up. */
    static String encode(String value) {
        if (value.isEmpty() || value.equals(".") || value.equals("..")) {
            throw new IllegalArgumentException("not a name that an address can carry");
        }
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20").replace("*", "%2A");
    }
}
