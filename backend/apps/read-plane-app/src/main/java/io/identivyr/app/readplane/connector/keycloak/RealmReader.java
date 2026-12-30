package io.identivyr.app.readplane.connector.keycloak;

import static io.identivyr.app.readplane.connector.keycloak.KeycloakConnector.*;

import io.identivyr.app.readplane.connector.keycloak.Shape.Selected;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.Facts;
import io.identivyr.observation.InvalidObservationException;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.RelationshipType;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntFunction;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * One whole reading of a realm. The connector reads twice and compares, so a reading says what it found to a
 * {@link Findings} and keeps nothing for the next one.
 *
 * <p>Assignments are asked for by role and by group, not by account: the number of requests follows the roles and
 * groups of the realm and only the pages follow its accounts.
 */
final class RealmReader {

    /** What a reading finds. */
    interface Findings {

        /** Which realm it is, before any account, group or client is asked for. */
        void realm(Realm realm) throws ConnectorException;

        void object(ObjectType type, String id, Facts facts) throws ConnectorException;

        void relationship(RelationshipType type, End from, End to) throws ConnectorException;

        /** A record, or a part of the entry, that could not be read or recorded. */
        void rejected(ObservedType type, ErrorClass errorClass, String code) throws ConnectorException;
    }

    /** One end of a relationship. */
    record End(ObjectType type, String id) {
    }

    /** What a reading learned of the realm itself. */
    record Realm(String id, String issuer) {
    }

    /**
     * The only roles the reader may have. {@code view-clients} is needed also when clients are not read: without it Keycloak
     * leaves the roles of clients out of its answers without saying so, the reader's own among them.
     */
    static final Set<String> ALLOWED = Set.of("view-users", "view-realm", "view-clients", "view-identity-providers", "query-users",
            "query-groups", "query-clients");
    private static final Set<String> REQUIRED = Set.of("view-users", "view-realm", "view-clients");
    private static final String ROLES_CLIENT = "realm-management";
    /** The types of provider whose configuration has one secret field, which Keycloak masks. */
    private static final Set<String> READABLE_PROVIDERS = Set.of("oidc", "keycloak-oidc", "saml");
    /** Directory mappers that add nothing to groups or roles. */
    private static final Set<String> ATTRIBUTE_MAPPERS = Set.of("user-attribute-ldap-mapper", "full-name-ldap-mapper",
            "hardcoded-attribute-mapper", "hardcoded-ldap-attribute-mapper", "msad-user-account-control-mapper", "msad-lds-user-account-control-mapper",
            "certificate-ldap-mapper", "kerberos-principal-attribute-mapper");
    private static final Pattern GUID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    private static final String SERVICE_ACCOUNT_PREFIX = "service-account-";
    private static final Pattern MASKED = Pattern.compile("\\*{4,}|\\$\\{vault\\..+}");

    private static final Shape ID = Shape.of("id");
    private static final Shape USER_FIELDS = Shape.of("id", "username", "enabled", "createdTimestamp", "federationLink", "attributes.LDAP_ID",
            "access.manage");
    private static final Shape GROUP_FIELDS = Shape.of("id", "name", "path", "access.manage", "access.manageMembers", "access.manageMembership");
    private static final Shape ROLE_FIELDS = Shape.of("id", "name", "composite", "clientRole", "containerId");
    private static final Shape CLIENT_FIELDS = Shape.of("id", "clientId", "enabled", "publicClient", "bearerOnly", "protocol",
            "clientAuthenticatorType", "serviceAccountsEnabled", "standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled",
            "fullScopeAllowed", "access.manage", "access.configure");
    private static final Shape ROLES_CLIENT_FIELDS = Shape.of("clientId", "authorizationServicesEnabled");
    private static final Shape OWN_CLIENT_FIELDS = Shape.of("id", "clientId", "secret");
    private static final Shape PROVIDER_FIELDS = Shape.of("internalId", "alias", "providerId", "enabled");
    private static final Shape PROVIDER_DETAILS = Shape.of("trustEmail", "linkOnly", "config.issuer", "config.idpEntityId",
            "config.validateSignature", "config.authorizationUrl", "config.singleSignOnServiceUrl");
    private static final Shape FEDERATION_FIELDS = Shape.of("id", "name", "providerId", "config.enabled", "config.vendor", "config.editMode",
            "config.importEnabled", "config.removeInvalidUsersEnabled", "config.connectionUrl", "config.usersDn", "config.uuidLDAPAttribute", "config.trustEmail");
    private static final Shape STORE_FIELDS = Shape.of("id", "providerId", "config.enabled", "config.removeInvalidUsersEnabled");
    /** What is not read when the accounts are not. */
    private static final List<ObservedType> OF_ACCOUNTS = List.of(USER, FROM_DIRECTORY, LINKED_TO_PROVIDER, MEMBER_OF, HAS_REALM_ROLE, HAS_CLIENT_ROLE);
    private static final Shape MAPPER_FIELDS = Shape.of("providerId", "config.mode");

    private final KeycloakApi api;
    private final KeycloakTransport transport;
    private final String realm;
    private final String clientId;
    private final Set<ObservedType> types;
    private final Findings findings;

    private boolean accounts;
    private final Set<ObservedType> saidByDirectory = new HashSet<>();
    private final Set<String> adFederations = new HashSet<>();
    private boolean groupsFromDirectory;
    private boolean rolesFromDirectory;

    RealmReader(KeycloakApi api, KeycloakTransport transport, String realm, String clientId, Set<ObservedType> types, Findings findings) {
        this.api = api;
        this.transport = transport;
        this.realm = realm;
        this.clientId = clientId;
        this.types = types;
        this.findings = findings;
    }

    void read() throws ConnectorException {
        api.renew();
        Selected claims = api.claims();
        String issuer = claims.text("iss").orElseThrow(KeycloakApi::invalid);
        String self = claims.text("sub").orElseThrow(KeycloakApi::invalid);
        if (!issuer.endsWith("/realms/" + realm) || issuer.length() > 512) {
            throw new ConnectorException(ErrorClass.CONFIGURATION, "keycloak.other-issuer");
        }
        checkToken(claims);
        checkFilter(self);
        checkSecretsHidden();
        checkNoFineGrainedPermissions();
        List<Selected> realmRoles = new ArrayList<>();
        api.pages(first -> Route.realmRoles(realm, first, api.pageSize()), ROLE_FIELDS, realmRoles::add);
        String realmId = realmRoles.stream().findFirst().flatMap(r -> r.text("containerId")).orElseThrow(KeycloakApi::invalid);
        checkOwnRoles(self);
        findings.realm(new Realm(realmId, issuer));
        object(REALM, Optional.of(realmId), new FactsBuilder().add("name", Optional.of(realm)).add("issuer", Optional.of(issuer)));
        End realmEnd = new End(REALM, realmId);

        // What reading accounts does in Keycloak depends on the directories: looked at before the first and after the last.
        Set<Store> stores = types.contains(USER) ? stores() : Set.of();
        if (types.contains(USER)) {
            Optional<String> refusal = whyNotAccounts(stores);
            accounts = refusal.isEmpty();
            for (ObservedType t : refusal.isPresent() ? OF_ACCOUNTS : List.<ObservedType>of()) {
                rejected(t, ErrorClass.UNSUPPORTED, refusal.get());
            }
        }
        if (types.contains(USER_FEDERATION)) {
            federations(realmEnd);
            providers(realmEnd);
        }
        List<Selected> clientList = types.contains(CLIENT) ? clientList() : List.of();
        if (accounts) {
            users();
        }
        groups(null, first -> Route.groups(realm, first, api.pageSize()));
        for (Selected role : realmRoles) {
            role(role, REALM_ROLE);
        }
        for (Selected role : realmRoles) {
            String name = role.text("name").orElse("");
            roleEdges(role, REALM_ROLE, first -> Route.realmRoleUsers(realm, name, first, api.pageSize()));
        }
        for (Selected client : clientList) {
            client(client);
        }
        if (types.contains(USER) && !stores().equals(stores)) {
            // A directory turned on, or told to delete, while its accounts were read: what that changed is not known.
            throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "keycloak.directories-changed");
        }
    }

    /** What decides whether the accounts of a store can be read: any answer that holds one makes Keycloak ask its directory. */
    private record Store(Optional<String> id, Optional<String> provider, boolean on, boolean deletes) {
    }

    /** A set: Keycloak gives no order to them. */
    private Set<Store> stores() throws ConnectorException {
        return api.list(Route.federations(realm), STORE_FIELDS).orElseThrow(KeycloakApi::invalid).stream()
                .map(f -> new Store(f.text("id"), f.text("providerId"), !f.object("config").first("enabled").equals(Optional.of("false")),
                        !f.object("config").first("removeInvalidUsersEnabled").equals(Optional.of("false")))).collect(Collectors.toSet());
    }

    /**
     * Keycloak checks an account with its directory whenever it answers with it. It then deletes its copy of an account that is
     * gone, with the roles and credentials given in Keycloak, unless every directory in use tells it not to; another kind of
     * store may do anything. Neither is accepted. Two effects cannot be known before reading, and come with asking for
     * accounts at all: the place that Keycloak keeps of an account that was moved is corrected, and an account whose directory
     * is no longer in the realm is deleted.
     */
    private Optional<String> whyNotAccounts(Set<Store> stores) {
        List<Store> on = stores.stream().filter(Store::on).toList();
        if (!on.stream().allMatch(s -> s.provider().equals(Optional.of("ldap")))) {
            return Optional.of("keycloak.unknown-user-store");
        }
        return on.stream().anyMatch(Store::deletes) ? Optional.of("keycloak.directory-deletes-accounts") : Optional.empty();
    }

    /** Only what this instance reads is reported, so that what it does not read is never said to be partly read. */
    private void rejected(ObservedType type, ErrorClass errorClass, String code) throws ConnectorException {
        if (types.contains(type)) {
            findings.rejected(type, errorClass, code);
        }
    }

    private void relationship(RelationshipType type, End from, End to) throws ConnectorException {
        if (types.contains(type)) {
            findings.relationship(type, from, to);
        }
    }

    // --- The reader's own rights ----------------------------------------------------------------

    /**
     * What the token allows. Keycloak grants an administrative request what the account has and the client may use, and
     * the token names exactly that; so a right that is not in the token is not used, and one that should not be there
     * stops the run.
     */
    private void checkToken(Selected claims) throws ConnectorException {
        List<?> held = claims.object("resource_access").object(ROLES_CLIENT).values().get("roles") instanceof List<?> l ? l : List.of();
        if (!ALLOWED.containsAll(held) || claims.object("realm_access").values().get("roles") instanceof List<?> r && !r.isEmpty()) {
            throw canWrite();
        }
        if (!held.containsAll(REQUIRED)) {
            throw new ConnectorException(ErrorClass.AUTHORIZATION, "keycloak.rights-missing");
        }
    }

    /**
     * The roles of the reader's own account, wherever they come from. The token names only those its client may use now;
     * the account must not have others either.
     */
    private void checkOwnRoles(String self) throws ConnectorException {
        if (!api.list(Route.userGroups(realm, self), ID).orElseThrow(RealmReader::notProven).isEmpty()) {
            throw canWrite();
        }
        KeycloakApi.Answer answer = api.get(Route.userRoles(realm, self));
        if (!answer.ok()) {
            throw notProven();
        }
        Mappings mappings = Mappings.read(answer.body()).orElseThrow(KeycloakApi::invalid);
        if (!mappings.realm().isEmpty() || !Set.of(ROLES_CLIENT).containsAll(mappings.clients().keySet())) {
            throw canWrite();
        }
        List<Mappings.Role> next = new ArrayList<>(mappings.clients().getOrDefault(ROLES_CLIENT, List.of()));
        if (next.isEmpty()) {
            throw notProven();
        }
        Set<String> seen = new HashSet<>();
        while (!next.isEmpty()) {
            Mappings.Role role = next.removeLast();
            if (!ALLOWED.contains(role.name())) {
                throw canWrite();
            }
            if (seen.add(role.id())) {
                for (Selected inner : api.list(Route.composites(realm, role.id()), ROLE_FIELDS).orElseThrow(RealmReader::notProven)) {
                    // A role of another client can have the same name: only the container tells them apart.
                    if (!inner.text("containerId").equals(Optional.of(role.container()))) {
                        throw canWrite();
                    }
                    next.add(new Mappings.Role(inner.text("id").orElseThrow(KeycloakApi::invalid),
                            inner.text("name").orElseThrow(KeycloakApi::invalid), role.container()));
                }
            }
        }
    }

    /**
     * Whether this Keycloak knows the condition on the creation date. One that does not would ignore it, answer with
     * every account of the federated directories and copy them. The question names the reader's own account only.
     */
    private void checkFilter(String self) throws ConnectorException {
        String name = SERVICE_ACCOUNT_PREFIX + clientId.toLowerCase(Locale.ROOT);
        List<Selected> all = api.list(Route.userCreatedAfter(realm, name, 0), ID).orElseThrow(KeycloakApi::invalid);
        if (all.size() != 1 || !all.getFirst().text("id").equals(Optional.of(self))) {
            throw notProven();
        }
        if (!api.list(Route.userCreatedAfter(realm, name, 4_102_444_800_000L), ID).orElseThrow(KeycloakApi::invalid).isEmpty()) {
            throw new ConnectorException(ErrorClass.UNSUPPORTED, "keycloak.version-not-supported");
        }
    }

    /** Asks for the reader's own client, at the three addresses where Keycloak has shown secrets to those who only read. */
    private void checkSecretsHidden() throws ConnectorException {
        KeycloakApi.Answer own = api.get(Route.ownClient(realm, clientId));
        if (own.status() == 403) {
            throw KeycloakApi.forbidden();
        }
        refuseShown(own);
        List<Selected> found = OWN_CLIENT_FIELDS.list(own.body()).orElseThrow(KeycloakApi::invalid);
        if (found.size() != 1 || !found.getFirst().text("clientId").equals(Optional.of(clientId))
                || found.getFirst().text("secret").filter(s -> MASKED.matcher(s).matches()).isEmpty()) {
            // No secret where there is one: nothing says how this Keycloak treats the others.
            throw notProven();
        }
        refuseShown(api.get(Route.ownRegistration(realm, clientId)));
        refuseShown(api.get(Route.ownInstallation(realm, found.getFirst().text("id").orElseThrow(KeycloakApi::invalid))));
    }

    /**
     * Fine-grained permissions can let an account change something without any role, and a client it may manage comes with
     * its secret in the clear. Whether some policy does so cannot be seen with these rights, so either version of them
     * stops the run before any list of clients or accounts is asked for.
     */
    private void checkNoFineGrainedPermissions() throws ConnectorException {
        List<Selected> roles = api.list(Route.rolesClient(realm), ROLES_CLIENT_FIELDS).orElseThrow(KeycloakApi::invalid);
        if (roles.size() != 1 || !roles.getFirst().text("clientId").equals(Optional.of(ROLES_CLIENT))) {
            throw notProven();
        }
        if (roles.getFirst().isTrue("authorizationServicesEnabled")
                || !api.list(Route.permissionsClient(realm), Shape.of("clientId")).orElseThrow(KeycloakApi::invalid).isEmpty()) {
            throw new ConnectorException(ErrorClass.UNSUPPORTED, "keycloak.fine-grained-permissions");
        }
    }

    private void refuseShown(KeycloakApi.Answer answer) throws ConnectorException {
        if (answer.ok() && transport.showsOwnCredential(answer.body())) {
            throw new ConnectorException(ErrorClass.AUTHORIZATION, "keycloak.secrets-visible");
        }
    }

    private static ConnectorException canWrite() {
        return new ConnectorException(ErrorClass.AUTHORIZATION, "keycloak.identity-can-write");
    }

    private static ConnectorException notProven() {
        return new ConnectorException(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
    }

    /** Keycloak says of each account, group and client what the reader may do with it: anything but looking stops the run. */
    private static void refuseManaged(Selected s, String... permissions) throws ConnectorException {
        for (String permission : permissions) {
            Optional<String> may = s.object("access").text(permission);
            if (may.isEmpty()) {
                throw notProven();
            }
            if (!may.get().equals("false")) {
                throw canWrite();
            }
        }
    }

    // --- Whom the realm trusts ------------------------------------------------------------------

    private void federations(End realmEnd) throws ConnectorException {
        for (Selected f : api.list(Route.federations(realm), FEDERATION_FIELDS).orElseThrow(KeycloakApi::invalid)) {
            Selected c = f.object("config");
            String provider = f.text("providerId").orElse("");
            boolean on = !c.first("enabled").equals(Optional.of("false"));
            Optional<String> id = object(USER_FEDERATION, f.text("id"), new FactsBuilder().add("name", f.text("name")).add("provider", f.text("providerId"))
                    .add("enabled", Optional.of(Boolean.toString(on))).add("vendor", c.first("vendor")).add("edit_mode", c.first("editMode"))
                    .add("import_enabled", c.first("importEnabled"))
                    .add("deletes_missing_accounts", Optional.of(Boolean.toString(!c.first("removeInvalidUsersEnabled").equals(Optional.of("false"))))).add("servers", c.first("connectionUrl").flatMap(RealmReader::servers))
                    .add("users_dn", c.first("usersDn")).add("account_identifier", c.first("uuidLDAPAttribute"))
                    .add("trust_email", c.first("trustEmail")));
            if (id.isEmpty()) {
                rejected(TRUSTS_DIRECTORY, ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-record");
                continue;
            }
            relationship(TRUSTS_DIRECTORY, realmEnd, new End(USER_FEDERATION, id.get()));
            if (provider.equals("ldap")) {
                if (c.first("vendor").equals(Optional.of("ad")) && c.first("uuidLDAPAttribute").filter("objectGUID"::equalsIgnoreCase).isPresent()) {
                    adFederations.add(id.get());
                }
                if (on && accounts && c.first("importEnabled").equals(Optional.of("false"))) {
                    rejected(USER, ErrorClass.UNSUPPORTED, "keycloak.accounts-not-stored");
                }
                if (on && accounts) {
                    mappers(id.get());
                }
            }
        }
    }

    /**
     * Mappers that take groups or roles from the directory. In any mode but {@code IMPORT} Keycloak answers a question
     * about members by asking the directory, and copies the accounts it finds: that question is not asked.
     */
    private void mappers(String federation) throws ConnectorException {
        for (Selected m : api.list(Route.federationMappers(realm, federation), MAPPER_FIELDS).orElseThrow(KeycloakApi::invalid)) {
            boolean imported = m.object("config").first("mode").equals(Optional.of("IMPORT"));
            switch (m.text("providerId").orElse("")) {
                case "group-ldap-mapper" -> groupsFromDirectory |= !imported;
                case "role-ldap-mapper" -> rolesFromDirectory |= !imported;
                // Given to every account of the directory, and in no list of members.
                case "hardcoded-ldap-group-mapper" -> rejected(MEMBER_OF, ErrorClass.UNSUPPORTED, "keycloak.members-by-directory");
                case "hardcoded-ldap-role-mapper" -> {
                    rejected(HAS_REALM_ROLE, ErrorClass.UNSUPPORTED, "keycloak.roles-by-directory");
                    rejected(HAS_CLIENT_ROLE, ErrorClass.UNSUPPORTED, "keycloak.roles-by-directory");
                }
                case String other when ATTRIBUTE_MAPPERS.contains(other) -> { }
                default -> {
                    groupsFromDirectory = true;
                    rolesFromDirectory = true;
                }
            }
        }
    }

    /** The servers of a directory, without user information, path or query; empty if one of them is not plainly an address. */
    static Optional<String> servers(String connection) {
        List<String> out = new ArrayList<>();
        for (String one : connection.strip().split("\\s+")) {
            Optional<String> origin = origin(one);
            if (origin.isEmpty()) {
                return Optional.empty();
            }
            out.add(origin.get());
        }
        return Optional.of(String.join(" ", out));
    }

    private static Optional<String> origin(String address) {
        try {
            URI u = URI.create(address);
            return u.getScheme() == null || u.getHost() == null ? Optional.empty()
                    : Optional.of(u.getScheme() + "://" + u.getHost() + (u.getPort() < 0 ? "" : ":" + u.getPort()));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private void providers(End realmEnd) throws ConnectorException {
        List<Selected> found = new ArrayList<>();
        KeycloakApi.Answer first = api.get(Route.providers(realm, 0, api.pageSize()));
        if (first.status() == 403) {
            for (ObservedType t : List.of(IDENTITY_PROVIDER, TRUSTS_PROVIDER, LINKED_TO_PROVIDER)) {
                rejected(t, ErrorClass.AUTHORIZATION, "keycloak.unreadable.identity-providers");
            }
            return;
        }
        api.pages(from -> Route.providers(realm, from, api.pageSize()), PROVIDER_FIELDS, found::add);
        for (Selected p : found) {
            String alias = p.text("alias").orElseThrow(KeycloakApi::invalid);
            boolean readable = p.text("providerId").filter(READABLE_PROVIDERS::contains).isPresent();
            FactsBuilder facts = new FactsBuilder().add("alias", Optional.of(alias)).add("protocol", p.text("providerId")).add("enabled", p.text("enabled"))
                    .add("configuration_read", Optional.of(Boolean.toString(readable)));
            if (readable) {
                Optional<Selected> details = api.object(Route.provider(realm, alias), PROVIDER_DETAILS);
                if (details.isEmpty()) {
                    rejected(IDENTITY_PROVIDER, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.identity-provider");
                    continue;
                }
                Selected c = details.get().object("config");
                facts.add("trust_email", details.get().text("trustEmail")).add("link_only", details.get().text("linkOnly"))
                        .add("issuer", c.text("issuer").or(() -> c.text("idpEntityId"))).add("validate_signature", c.text("validateSignature"))
                        .add("sign_in_server", c.text("authorizationUrl").or(() -> c.text("singleSignOnServiceUrl")).flatMap(RealmReader::origin));
            }
            Optional<String> id = object(IDENTITY_PROVIDER, p.text("internalId"), facts);
            if (id.isEmpty()) {
                rejected(TRUSTS_PROVIDER, ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-record");
                continue;
            }
            End end = new End(IDENTITY_PROVIDER, id.get());
            relationship(TRUSTS_PROVIDER, realmEnd, end);
            if (!accounts) {
                continue;
            }
            api.pages(from -> Route.linkedUsers(realm, alias, from, api.pageSize()), ID, u -> member(LINKED_TO_PROVIDER, u, end));
        }
    }

    // --- Accounts, groups, roles, clients -------------------------------------------------------

    /**
     * The accounts, page by page up to the number Keycloak says it holds. Accounts that their directory no longer has are
     * counted and then left out of a page, which can so be short or empty before the last one: the entries that list
     * accounts are then partial, and nothing is concluded from what is not in them.
     */
    private void users() throws ConnectorException {
        KeycloakApi.Answer answer = api.get(Route.userCount(realm));
        String text = new String(answer.body(), StandardCharsets.US_ASCII).strip();
        if (!answer.ok() || !text.matches("[0-9]{1,9}")) {
            throw KeycloakApi.invalid();
        }
        int expected = Integer.parseInt(text);
        int read = 0;
        for (int first = 0; first < expected; first += api.pageSize()) {
            List<Selected> page = api.list(Route.users(realm, first, api.pageSize()), USER_FIELDS).orElseThrow(KeycloakApi::invalid);
            read += page.size();
            for (Selected u : page) {
                user(u);
            }
        }
        if (read != expected) {
            for (ObservedType t : OF_ACCOUNTS) {
                rejected(t, ErrorClass.INVALID_SOURCE_DATA, "keycloak.accounts-left-out");
            }
        }
    }

    private void user(Selected u) throws ConnectorException {
        refuseManaged(u, "manage");
        Optional<String> federation = u.text("federationLink");
        Optional<String> name = u.text("username");
        if (u.text("id").filter(i -> i.startsWith("f:")).isPresent()) {
            // An account that lives in another store: its identifier holds the name it has there.
            rejected(USER, ErrorClass.UNSUPPORTED, "keycloak.accounts-not-stored");
            return;
        }
        // Many realms use the email address as the name, and email addresses are not collected.
        boolean withheld = name.filter(n -> n.contains("@")).isPresent();
        FactsBuilder facts = new FactsBuilder().add("enabled", u.text("enabled")).add("created_at", u.text("createdTimestamp").map(RealmReader::time))
                .add("username", withheld ? Optional.empty() : name).add("username_withheld", withheld ? Optional.of("true") : Optional.empty())
                .add("service_account", name.filter(n -> n.startsWith(SERVICE_ACCOUNT_PREFIX)).map(n -> "undetermined"));
        if (federation.filter(adFederations::contains).isPresent()) {
            facts.add("directory_object_guid", u.object("attributes").first("LDAP_ID").map(g -> g.toLowerCase(Locale.ROOT))
                    .filter(g -> GUID.matcher(g).matches()));
        }
        Optional<String> id = object(USER, u.text("id"), facts);
        if (id.isPresent() && federation.isPresent()) {
            relationship(FROM_DIRECTORY, new End(USER, id.get()), new End(USER_FEDERATION, federation.get()));
        } else if (federation.isPresent()) {
            rejected(FROM_DIRECTORY, ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-record");
        }
    }

    private static String time(String millis) {
        try {
            return Instant.ofEpochMilli(Long.parseLong(millis)).toString();
        } catch (RuntimeException e) {
            return "";
        }
    }

    private void groups(End parent, IntFunction<Route> page) throws ConnectorException {
        List<End> found = new ArrayList<>();
        boolean there = api.pages(page, GROUP_FIELDS, g -> {
            refuseManaged(g, "manage", "manageMembers", "manageMembership");
            Optional<String> id = object(GROUP, g.text("id"), new FactsBuilder().add("name", g.text("name")).add("path", g.text("path")));
            if (id.isPresent()) {
                found.add(new End(GROUP, id.get()));
            } else if (parent != null) {
                rejected(SUBGROUP_OF, ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-record");
            }
        });
        if (!there) {
            rejected(GROUP, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.group");
            rejected(SUBGROUP_OF, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.group");
        }
        if (parent == null && groupsFromDirectory) {
            rejected(MEMBER_OF, ErrorClass.UNSUPPORTED, "keycloak.members-by-directory");
        }
        for (End group : found) {
            if (parent != null) {
                relationship(SUBGROUP_OF, group, parent);
            }
            if (accounts && !groupsFromDirectory && !api.pages(first -> Route.groupMembers(realm, group.id(), first, api.pageSize()), ID,
                    u -> member(MEMBER_OF, u, group))) {
                rejected(MEMBER_OF, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.group-members");
            }
            if (types.contains(HAS_REALM_ROLE)) {
                groupRoles(group);
            }
            groups(group, first -> Route.subgroups(realm, group.id(), first, api.pageSize()));
        }
    }

    private void groupRoles(End group) throws ConnectorException {
        KeycloakApi.Answer answer = api.get(Route.groupRoles(realm, group.id()));
        if (!answer.ok()) {
            rejected(HAS_REALM_ROLE, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.group-roles");
            rejected(HAS_CLIENT_ROLE, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.group-roles");
            return;
        }
        Mappings mappings = Mappings.read(answer.body()).orElseThrow(KeycloakApi::invalid);
        for (Mappings.Role r : mappings.realm()) {
            relationship(HAS_REALM_ROLE, group, new End(REALM_ROLE, r.id()));
        }
        for (List<Mappings.Role> of : mappings.clients().values()) {
            for (Mappings.Role r : of) {
                relationship(HAS_CLIENT_ROLE, group, new End(CLIENT_ROLE, r.id()));
            }
        }
    }

    private void role(Selected role, ObjectType type) throws ConnectorException {
        object(type, role.text("id"), new FactsBuilder().add("name", role.text("name")).add("composite", role.text("composite")));
    }

    /** What a role contains, and the accounts it is given to. */
    private void roleEdges(Selected role, ObjectType type, IntFunction<Route> users) throws ConnectorException {
        String id = role.text("id").orElseThrow(KeycloakApi::invalid);
        RelationshipType given = type.equals(REALM_ROLE) ? HAS_REALM_ROLE : HAS_CLIENT_ROLE;
        if (role.isTrue("composite")) {
            Optional<List<Selected>> inner = api.list(Route.composites(realm, id), ROLE_FIELDS);
            if (inner.isEmpty()) {
                rejected(INCLUDES_REALM_ROLE, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.composite");
                rejected(INCLUDES_CLIENT_ROLE, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.composite");
            }
            for (Selected r : inner.orElse(List.of())) {
                boolean ofClient = r.isTrue("clientRole");
                relationship(ofClient ? INCLUDES_CLIENT_ROLE : INCLUDES_REALM_ROLE, new End(type, id),
                        new End(ofClient ? CLIENT_ROLE : REALM_ROLE, r.text("id").orElseThrow(KeycloakApi::invalid)));
            }
        }
        if (!accounts) {
            return;
        }
        if (rolesFromDirectory) {
            if (saidByDirectory.add(given)) {
                rejected(given, ErrorClass.UNSUPPORTED, "keycloak.roles-by-directory");
            }
            return;
        }
        String name = role.text("name").orElse("");
        boolean read = !name.isEmpty() && !name.equals(".") && !name.equals("..")
                && api.pages(users, ID, u -> member(given, u, new End(type, id)));
        if (!read) {
            rejected(given, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.role-users");
        }
    }

    private void member(RelationshipType type, Selected user, End to) throws ConnectorException {
        String id = user.text("id").orElseThrow(KeycloakApi::invalid);
        if (id.startsWith("f:")) {
            // An account that lives in another store: its identifier holds the name it has there.
            rejected(type, ErrorClass.UNSUPPORTED, "keycloak.accounts-not-stored");
            return;
        }
        relationship(type, new End(USER, id), to);
    }

    private List<Selected> clientList() throws ConnectorException {
        List<Selected> found = new ArrayList<>();
        // Keycloak leaves out of a page the clients it cannot describe: only an empty page ends this list.
        api.pagesToEmpty(first -> Route.clients(realm, first, api.pageSize()), CLIENT_FIELDS, c -> {
            refuseManaged(c, "manage", "configure");
            found.add(c);
        });
        return found;
    }

    private void client(Selected c) throws ConnectorException {
        Optional<String> id = object(CLIENT, c.text("id"), new FactsBuilder().add("client_id", c.text("clientId")).add("enabled", c.text("enabled"))
                .add("public_client", c.text("publicClient")).add("bearer_only", c.text("bearerOnly")).add("protocol", c.text("protocol"))
                .add("authentication", c.text("clientAuthenticatorType")).add("service_account", c.text("serviceAccountsEnabled"))
                .add("standard_flow", c.text("standardFlowEnabled")).add("implicit_flow", c.text("implicitFlowEnabled"))
                .add("direct_grant", c.text("directAccessGrantsEnabled")).add("full_scope", c.text("fullScopeAllowed")));
        if (id.isEmpty()) {
            for (ObservedType t : List.of(CLIENT_ROLE, ROLE_OF_CLIENT, HAS_CLIENT_ROLE)) {
                rejected(t, ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-record");
            }
            return;
        }
        End end = new End(CLIENT, id.get());
        List<Selected> found = new ArrayList<>();
        if (!api.pages(first -> Route.clientRoles(realm, id.get(), first, api.pageSize()), ROLE_FIELDS, found::add)) {
            for (ObservedType t : List.of(CLIENT_ROLE, ROLE_OF_CLIENT, HAS_CLIENT_ROLE)) {
                rejected(t, ErrorClass.INVALID_SOURCE_DATA, "keycloak.unreadable.client-roles");
            }
            return;
        }
        for (Selected role : found) {
            String roleId = role.text("id").orElseThrow(KeycloakApi::invalid);
            role(role, CLIENT_ROLE);
            relationship(ROLE_OF_CLIENT, new End(CLIENT_ROLE, roleId), end);
            String name = role.text("name").orElse("");
            roleEdges(role, CLIENT_ROLE, first -> Route.clientRoleUsers(realm, id.get(), name, first, api.pageSize()));
        }
    }

    // --- Records --------------------------------------------------------------------------------

    /** Records an object and gives its identifier, or rejects it: a name with control characters, say, is not recorded in part. */
    private Optional<String> object(ObjectType type, Optional<String> id, FactsBuilder facts) throws ConnectorException {
        try {
            if (id.isPresent() && !id.get().startsWith("f:")) {
                findings.object(type, id.get(), Facts.of(facts.values));
                return id;
            }
        } catch (InvalidObservationException e) {
            // Rejected below.
        }
        rejected(type, ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-record");
        return Optional.empty();
    }

    private static final class FactsBuilder {
        private final Map<String, String> values = new LinkedHashMap<>();

        FactsBuilder add(String name, Optional<String> value) {
            value.filter(v -> !v.isEmpty()).ifPresent(v -> values.put(name, v));
            return this;
        }
    }

    /** The answer about the roles of an account or a group: realm roles, and roles of clients by client. */
    record Mappings(List<Role> realm, Map<String, List<Role>> clients) {

        record Role(String id, String name, String container) {
        }

        private static final Shape FIELDS = Shape.of("realmMappings.id", "realmMappings.name", "realmMappings.containerId",
                "clientMappings.*.mappings.id", "clientMappings.*.mappings.name", "clientMappings.*.mappings.containerId");

        static Optional<Mappings> read(byte[] body) {
            Optional<Selected> answer = FIELDS.object(body);
            if (answer.isEmpty()) {
                return Optional.empty();
            }
            Map<String, List<Role>> clients = new LinkedHashMap<>();
            Selected byClient = answer.get().object("clientMappings");
            byClient.values().keySet().forEach(name -> clients.put(name, roles(byClient.object(name).objects("mappings"))));
            return Optional.of(new Mappings(roles(answer.get().objects("realmMappings")), clients));
        }

        private static List<Role> roles(List<Selected> found) {
            return found.stream().map(r -> new Role(r.text("id").orElse(""), r.text("name").orElse(""), r.text("containerId").orElse(""))).toList();
        }
    }
}
