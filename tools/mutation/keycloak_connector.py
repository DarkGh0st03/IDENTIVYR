"""Deliberate faults in the Keycloak connector (apps/read-plane-app), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/read-plane-app tools/mutation/keycloak_connector.py

The sources are never modified on disk. Every fault must be KILLED. Not in the list, because nothing can tell it apart: the JDK's
HTTP client checks the server's name also when the connector's own parameter does not ask for it (KeycloakHttpsTest proves the check).
"""

P = "io.identivyr.app.readplane.connector.keycloak."
FAST = [P + "ShapeTest", P + "RouteTest", P + "KeycloakConnectorTest", P + "KeycloakHttpsTest"]
SLOW = []

R, C, A, T, S, U = ("RealmReader.java", "KeycloakConnector.java", "KeycloakApi.java", "KeycloakTransport.java", "keycloak/Shape.java", "Route.java")
K = "killed"

FAULTS = [
    # The reader's own rights
    ("rights: any administrative role in the token is accepted", R, "if (!ALLOWED.containsAll(held) || ", "if (", K),
    ("rights: a realm role in the token is accepted", R, 'claims.object("realm_access").values().get("roles") instanceof List<?> r && !r.isEmpty()', "false", K),
    ("rights: a missing right is not noticed", R, "if (!held.containsAll(REQUIRED)) {", "if (false) {", K),
    ("rights: being in a group is accepted", R, "if (!api.list(Route.userGroups(realm, self), ID).orElseThrow(RealmReader::notProven).isEmpty()) {", "if (false) {", K),
    ("rights: a realm role of the account is accepted", R, "if (!mappings.realm().isEmpty() || ", "if (", K),
    ("rights: a role of another client is accepted", R, " || !Set.of(ROLES_CLIENT).containsAll(mappings.clients().keySet())", "", K),
    ("rights: no role found counts as proof", R, "if (next.isEmpty()) {", "if (false) {", K),
    ("rights: a role that writes is accepted on the account", R, "if (!ALLOWED.contains(role.name())) {", "if (false) {", K),
    ("rights: a contained role of another client is accepted", R, 'if (!inner.text("containerId").equals(Optional.of(role.container()))) {', "if (false) {", K),
    ("rights: contained roles are not followed", R, "                    next.add(new Mappings.Role(", "                    seen.add(\"\" + new Mappings.Role(", K),
    ("rights: a version that ignores the date is accepted", R, "if (!api.list(Route.userCreatedAfter(realm, name, 4_102", "if (false && !api.list(Route.userCreatedAfter(realm, name, 4_102", K),
    ("rights: an account of another name passes as the reader's", R, 'if (all.size() != 1 || !all.getFirst().text("id").equals(Optional.of(self))) {', "if (all.isEmpty()) {", K),
    ("rights: an answer that allows a change is accepted", R, 'if (!may.get().equals("false")) {', "if (false) {", K),
    ("rights: an answer without permissions is accepted", R, "            if (may.isEmpty()) {\n                throw notProven();", "            if (may.isEmpty()) {\n                continue;", K),
    ("rights: a client that may be configured is accepted", R, 'refuseManaged(c, "manage", "configure");', 'refuseManaged(c, "manage");', K),
    ("rights: an account that may be changed is accepted", R, '        refuseManaged(u, "manage");\n', "", K),
    ("rights: a group whose members may be changed is accepted", R, 'refuseManaged(g, "manage", "manageMembers", "manageMembership");', 'refuseManaged(g, "manage");', K),
    # Secrets
    ("secrets: the reader's own secret in a client goes unnoticed", R, "        refuseShown(own);\n", "", K),
    ("secrets: at the registration address too", R, "        refuseShown(api.get(Route.ownRegistration(realm, clientId)));\n", "", K),
    ("secrets: at the installation address too", R, '        refuseShown(api.get(Route.ownInstallation(realm, found.getFirst().text("id").orElseThrow(KeycloakApi::invalid))));\n', "", K),
    ("secrets: a client without a masked secret passes", R, '\n                || found.getFirst().text("secret").filter(s -> MASKED.matcher(s).matches()).isEmpty()', "", K),
    ("secrets: version 1 of the fine-grained permissions passes", R, 'if (roles.getFirst().isTrue("authorizationServicesEnabled")\n                || ', "if (", K),
    ("secrets: version 2 passes", R, '\n                || !api.list(Route.permissionsClient(realm), Shape.of("clientId")).orElseThrow(KeycloakApi::invalid).isEmpty()', "", K),
    ("secrets: permissions checked after the clients", R, "        checkNoFineGrainedPermissions();\n        List<Selected> realmRoles", "        if (types.contains(CLIENT)) {\n            clientList();\n        }\n        checkNoFineGrainedPermissions();\n        List<Selected> realmRoles", K),
    ("secrets: the configuration of every provider is read", R, 'p.text("providerId").filter(READABLE_PROVIDERS::contains).isPresent()', "true", K),
    ("secrets: a server keeps user, path and query", R, 'Optional.of(u.getScheme() + "://" + u.getHost() + (u.getPort() < 0 ? "" : ":" + u.getPort()))', "Optional.of(address)", K),
    ("secrets: the plain list of accounts is asked for", U, 'private static final String STORED = "briefRepresentation=true&createdAfter=";', 'private static final String STORED = "briefRepresentation=true&enabled=";', K),
    ("secrets: every field becomes a value", S, "if (wanted == null) {\n                p.skipChildren();", "if (wanted == null) {\n                out.put(p.currentName(), p.getString());\n                p.skipChildren();", K),
    ("secrets: a short client secret is accepted", T, "-~]{16,512}", "-~]{1,512}", K),
    ("secrets: a client secret with a quote is accepted", T, "[!#-", "[!-", K),
    ("secrets: a client secret with a backslash is accepted", T, "\\\\[\\\\]-~]", "~]", K),
    ("secrets: the own secret is never recognised", T, "return contains(body, own);", "return false;", K),
    ("settings: a certificate that isn't there is accepted", C, "if (!ca.isAbsolute() || !Files.isRegularFile(ca)) {", "if (!ca.isAbsolute()) {", K),
    ("settings: a certificate relative to nothing is accepted", C, "if (!ca.isAbsolute() || !Files.isRegularFile(ca)) {", "if (false) {", K),
    ("transport: plain HTTP is accepted", T, 'if (!"https".equals(server.getScheme()) || ', "if (", K),
    ("transport: TLS 1.2 is accepted", T, 'new String[] {"TLSv1.3"}', 'new String[] {"TLSv1.2", "TLSv1.3"}', K),
    ("transport: redirects are followed", T, "HttpClient.Redirect.NEVER", "HttpClient.Redirect.ALWAYS", K),
    # What is read
    ("read: a page advances by what came", A, "for (int first = 0;; first += pageSize) {", "for (int first = 0;; first += 1) {", K),
    ("read: accounts stop at the first empty page", R, "            read += page.size();\n", "            read += page.size();\n            if (page.isEmpty()) {\n                break;\n            }\n", K),
    ("read: accounts left out are not noticed", R, "if (read != expected) {", "if (false) {", K),
    ("read: accounts left out leave memberships complete", R, "            for (ObservedType t : OF_ACCOUNTS) {\n                rejected(t, ErrorClass.INVALID_SOURCE_DATA, \"keycloak.accounts-left-out\");", "            for (ObservedType t : List.of(USER, FROM_DIRECTORY)) {\n                rejected(t, ErrorClass.INVALID_SOURCE_DATA, \"keycloak.accounts-left-out\");", K),
    ("read: clients stop at a short page", A, "return pages(page, shape, entries, 1);", "return pages(page, shape, entries, pageSize);", K),
    ("read: members asked for although the directory answers", R, "if (accounts && !groupsFromDirectory && !api.pages(", "if (accounts && !api.pages(", K),
    ("read: LDAP_ONLY groups are not said", R, "if (parent == null && groupsFromDirectory) {", "if (false) {", K),
    ("read: any mode counts as imported", R, '.first("mode").equals(Optional.of("IMPORT"))', '.first("mode").isPresent()', K),
    ("read: an unknown mapper is harmless", R, "                default -> {\n                    groupsFromDirectory = true;\n                    rolesFromDirectory = true;", "                default -> {", K),
    ("read: accounts not stored are not said", R, 'if (on && accounts && c.first("importEnabled").equals(Optional.of("false"))) {', "if (false) {", K),
    ("read: an email used as a name is recorded", R, 'name.filter(n -> n.contains("@")).isPresent()', "false", K),
    ("read: the look of a name makes a service account", R, '.map(n -> "undetermined")', '.map(n -> "true")', K),
    ("read: any federation gives a directory identifier", R, "if (federation.filter(adFederations::contains).isPresent()) {", "if (federation.isPresent()) {", K),
    ("read: an identifier that is no GUID is recorded", R, "\n                    .filter(g -> GUID.matcher(g).matches())", "", K),
    ("read: roles of clients in composites are not left out when off", R, "        if (types.contains(type)) {\n            findings.relationship(type, from, to);\n        }", "        findings.relationship(type, from, to);", K),
    ("read: providers not readable are silently none", R, "if (first.status() == 403) {\n            for (ObservedType t : List.of(IDENTITY_PROVIDER, TRUSTS_PROVIDER, LINKED_TO_PROVIDER)) {", "if (first.status() == 403) {\n            for (ObservedType t : List.<ObservedType>of()) {", K),
    ("read: a 403 is an empty list", A, "        if (a.status() == 403) {\n            throw forbidden();\n        }\n", "", K),
    # Consistency and identity
    ("claim: the realm is told apart only after its accounts", R, "        findings.realm(new Realm(realmId, issuer));\n        object(REALM", "        users();\n        findings.realm(new Realm(realmId, issuer));\n        object(REALM", K),
    ("claim: a difference between the readings is ignored", C, "if (second.differs(type)) {", "if (false) {", K),
    ("claim: only counts are compared", C, "return different.contains(type) || ", "return ", K),
    ("claim: only the records are compared", C, "\n                    || !first.counts.getOrDefault(type, 0L).equals(counts.getOrDefault(type, 0L))", "", K),
    ("claim: a record seen twice is ignored", C, " || first.moved.contains(type)", "", K),
    ("claim: a refusal in one reading only is ignored", C, "\n                    || !of(type, first.rejected).equals(of(type, rejected))", "", K),
    ("claim: another realm is accepted", C, "if (expectedIdentity.isPresent() && !expectedIdentity.get().equals(identity)) {", "if (false) {", K),
    ("claim: a realm made again between the readings is accepted", C, "if (!first.identity.equals(identity(realm))) {", "if (false) {", K),
    ("claim: the identity ignores the issuer", C, "digest(realm.issuer().getBytes(StandardCharsets.UTF_8))", "digest(new byte[0])", K),
    ("claim: the administrative realms are accepted", C, "if (REFUSED_REALMS.contains(realm.toLowerCase(Locale.ROOT))) {", "if (false) {", K),
    ("claim: everything is read unless told otherwise", C, 'c.setting(name).orElse("false")', 'c.setting(name).orElse("true")', K),
    ("claim: accounts are read without knowing the directories", C, "if (accounts && !trusts) {", "if (false) {", K),
    ("claim: a record that comes twice hides one that is missing", C, "if (!Boolean.FALSE.equals(first.records.replace(r, true))) {", "if (!first.records.containsKey(r)) {", K),
    # What reading accounts can change in Keycloak
    ("accounts: a directory that deletes accounts is read", R, 'return on.stream().anyMatch(Store::deletes) ? Optional.of("keycloak.directory-deletes-accounts") : Optional.empty();', "return Optional.empty();", K),
    ("accounts: a directory that doesn't say it is taken not to delete", R, '                        !f.object("config").first("removeInvalidUsersEnabled").equals(Optional.of("false")))).collect(Collectors.toSet());', '                        f.object("config").first("removeInvalidUsersEnabled").equals(Optional.of("true")))).collect(Collectors.toSet());', K),
    ("accounts: a directory that doesn't say it is taken to be off", R, 'f.text("providerId"), !f.object("config").first("enabled").equals(Optional.of("false")),', 'f.text("providerId"), f.object("config").first("enabled").equals(Optional.of("true")),', K),
    ("accounts: one safe directory is enough", R, "on.stream().anyMatch(Store::deletes)", "on.stream().allMatch(Store::deletes)", K),
    ("accounts: a store of an unknown kind is read", R, "if (!on.stream().allMatch(", "if (false && !on.stream().allMatch(", K),
    ("accounts: one known store is enough", R, "if (!on.stream().allMatch(", "if (!on.isEmpty() && !on.stream().anyMatch(", K),
    ("accounts: a directory that is off stops the reading", R, "stores.stream().filter(Store::on).toList()", "List.copyOf(stores)", K),
    ("accounts: a refusal is not said", R, "for (ObservedType t : refusal.isPresent() ? OF_ACCOUNTS : List.<ObservedType>of()) {", "for (ObservedType t : List.<ObservedType>of()) {", K),
    ("accounts: directories are not looked at again", R, "if (types.contains(USER) && !stores().equals(stores)) {", "if (false) {", K),
    ("accounts: the roles of groups are asked for all the same", R, "if (types.contains(HAS_REALM_ROLE)) {\n                groupRoles(group);", "if (true) {\n                groupRoles(group);", K),
    ("accounts: members of groups are asked for all the same", R, "if (accounts && !groupsFromDirectory", "if (!groupsFromDirectory", K),
    ("accounts: those with a role are asked for all the same", R, "        if (!accounts) {\n            return;\n        }\n", "", K),
    ("accounts: those of a provider are asked for all the same", R, "            if (!accounts) {\n                continue;\n            }\n", "", K),
    ("accounts: one that lives in another store is recorded", R, """if (u.text("id").filter(i -> i.startsWith("f:")).isPresent()) {""", "if (false) {", K),
    ("accounts: what was not asked for is said to be partial", R, "        if (types.contains(type)) {\n            findings.rejected(type, errorClass, code);\n        }", "        findings.rejected(type, errorClass, code);", K),
    ("accounts: a directory that deletes is not said to", R, 'Optional.of(Boolean.toString(!c.first("removeInvalidUsersEnabled").equals(Optional.of("false"))))', "Optional.empty()", K),
    ("session: a sign-in that leaves a session is accepted", A, "if (KeycloakTransport.contains(r.body(), REFRESH)) {", "if (false) {", K),
    ("limit: too many observations are accepted", C, "if (records.size() > maxObservations) {", "if (false) {", K),
    ("limit: too many requests are accepted", A, "if (++requests > maxRequests) {", "if (false) {", K),
    ("limit: a refusal of the moment is final", A, "static final int ATTEMPTS = 3;", "static final int ATTEMPTS = 1;", K),
]
