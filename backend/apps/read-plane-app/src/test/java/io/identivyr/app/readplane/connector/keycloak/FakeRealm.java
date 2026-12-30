package io.identivyr.app.readplane.connector.keycloak;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.json.JsonMapper;

/**
 * A Keycloak in memory, for unit tests. It answers by address, as the real one does (measured on 26.8.4), with whole
 * records: every field that a real answer has and the connector must not take holds a marker of its own. It records the
 * requests, and runs {@link #after} after each, so that a test can change the realm while it is read.
 */
final class FakeRealm implements KeycloakTransport {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    static final String ID = "0f0e0d0c-0000-4000-8000-000000000001";
    static final String ISSUER = "https://keycloak.test/realms/corp";
    static final String SECRET = "secret-of-the-reader-0123456789";
    static final String READER = "reader";
    /** In every field that is not collected. */
    static final String MARKER = "idvmarker";
    static final String MANAGEMENT = "realm-management";

    final Map<String, Map<String, Object>> users = new LinkedHashMap<>();
    final Map<String, Map<String, Object>> groups = new LinkedHashMap<>();
    final Map<String, String> parents = new HashMap<>();
    final Map<String, Map<String, Object>> roles = new LinkedHashMap<>();
    final Map<String, Map<String, Object>> clients = new LinkedHashMap<>();
    final Map<String, Map<String, Object>> providers = new LinkedHashMap<>();
    final Map<String, Map<String, Object>> federations = new LinkedHashMap<>();
    final Map<String, List<Map<String, Object>>> mappers = new HashMap<>();
    /** Users and groups by role, groups by user, roles by composite role, provider aliases by user, account by client. */
    final Map<String, Set<String>> roleOf = new HashMap<>();
    final Map<String, Set<String>> memberOf = new HashMap<>();
    final Map<String, Set<String>> includes = new HashMap<>();
    final Map<String, Set<String>> linked = new HashMap<>();
    final Map<String, String> accounts = new HashMap<>();
    /** Accounts gone from their directory: counted and paged, then left out of the page. */
    final Set<String> left = new LinkedHashSet<>();

    final List<String> requests = new ArrayList<>();
    /** Answers of their own for an address, by its beginning. */
    final Map<String, Integer> status = new LinkedHashMap<>();
    final Map<String, Object> bodies = new LinkedHashMap<>();
    /** The rights that the token shows; by default the ones that the account has. */
    List<String> tokenRoles;
    List<String> tokenRealmRoles = List.of();
    String issuer = ISSUER;
    long tokenSeconds = 300;
    int signIns;
    String realmId = ID;
    boolean knowsCreatedAfter = true;
    boolean showsSecret;
    boolean refreshToken;
    boolean masksOwnSecret = true;
    Runnable after = () -> { };
    private int next = 0x100;

    FakeRealm() {
        String reader = client(READER);
        clients.get(reader).put("serviceAccountsEnabled", true);
        String management = client(MANAGEMENT);
        user("service-account-" + READER);
        accounts.put(reader, id(users, "username", "service-account-" + READER));
        for (String r : List.of("view-users", "view-realm", "view-clients", "view-identity-providers", "query-users", "query-groups", "query-clients",
                "manage-users", "manage-clients")) {
            clientRole(MANAGEMENT, r);
        }
        include("view-users", "query-users", "query-groups");
        include("view-clients", "query-clients");
        for (String r : List.of("view-users", "view-realm", "view-clients", "view-identity-providers")) {
            grant("service-account-" + READER, r);
        }
        assert management != null;
    }

    // --- Making a realm -------------------------------------------------------------------------

    private String id() {
        return String.format("00000000-0000-4000-8000-%012x", next++);
    }

    static String id(Map<String, Map<String, Object>> in, String field, String value) {
        return in.values().stream().filter(o -> value.equals(o.get(field))).map(o -> (String) o.get("id")).findFirst().orElseThrow();
    }

    String user(String name) {
        String id = id();
        Map<String, Object> u = new LinkedHashMap<>();
        u.put("id", id);
        u.put("username", name);
        u.put("firstName", MARKER + "-first");
        u.put("lastName", MARKER + "-last");
        u.put("email", MARKER + "@example.test");
        u.put("enabled", true);
        u.put("createdTimestamp", 1_766_000_000_000L);
        u.put("attributes", new LinkedHashMap<>(Map.of("notes", List.of(MARKER))));
        u.put("access", new LinkedHashMap<>(Map.of("manage", false)));
        users.put(id, u);
        return id;
    }

    String group(String name, String parent) {
        String id = id();
        Map<String, Object> g = new LinkedHashMap<>();
        g.put("id", id);
        g.put("name", name);
        g.put("path", (parent == null ? "" : groups.get(parent).get("path")) + "/" + name);
        g.put("attributes", Map.of("notes", List.of(MARKER)));
        g.put("access", new LinkedHashMap<>(Map.of("view", true, "manage", false, "manageMembers", false, "manageMembership", false)));
        groups.put(id, g);
        if (parent != null) {
            parents.put(id, parent);
        }
        return id;
    }

    String realmRole(String name) {
        return role(name, false, null);
    }

    String clientRole(String client, String name) {
        return role(name, true, id(clients, "clientId", client));
    }

    private String role(String name, boolean ofClient, String container) {
        String id = id();
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("id", id);
        r.put("name", name);
        r.put("description", MARKER);
        r.put("composite", false);
        r.put("clientRole", ofClient);
        r.put("containerId", container);
        roles.put(id, r);
        return id;
    }

    String client(String clientId) {
        String id = id();
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("id", id);
        c.put("clientId", clientId);
        c.put("name", MARKER);
        c.put("enabled", true);
        c.put("secret", "**********");
        c.put("publicClient", false);
        c.put("bearerOnly", false);
        c.put("protocol", "openid-connect");
        c.put("clientAuthenticatorType", "client-secret");
        c.put("serviceAccountsEnabled", false);
        c.put("standardFlowEnabled", true);
        c.put("implicitFlowEnabled", false);
        c.put("directAccessGrantsEnabled", false);
        c.put("fullScopeAllowed", true);
        // Keycloak does not mask what somebody wrote in an attribute of a client.
        c.put("attributes", Map.of("notes", MARKER + "-attribute", "nested", Map.of("secret", List.of(MARKER))));
        c.put("access", new LinkedHashMap<>(Map.of("view", true, "manage", false, "configure", false)));
        clients.put(id, c);
        return id;
    }

    String provider(String alias, String type, Map<String, String> config) {
        String id = id();
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("internalId", id);
        p.put("id", id);
        p.put("alias", alias);
        p.put("displayName", MARKER);
        p.put("providerId", type);
        p.put("enabled", true);
        p.put("trustEmail", false);
        p.put("linkOnly", false);
        Map<String, String> all = new LinkedHashMap<>(config);
        all.put("clientSecret", MARKER + "-provider");
        p.put("config", all);
        providers.put(id, p);
        return id;
    }

    String federation(String name, String type, Map<String, String> config) {
        String id = id();
        Map<String, List<String>> c = new LinkedHashMap<>();
        config.forEach((k, v) -> c.put(k, List.of(v)));
        c.put("bindDn", List.of(MARKER + "-dn"));
        c.put("bindCredential", List.of(MARKER + "-credential"));
        federations.put(id, new LinkedHashMap<>(Map.of("id", id, "name", name, "providerId", type, "config", c)));
        return id;
    }

    void mapper(String federation, String type, String mode) {
        mappers.computeIfAbsent(federation, k -> new ArrayList<>()).add(Map.of("id", id(), "name", MARKER, "providerId", type, "config",
                mode == null ? Map.of() : Map.of("mode", List.of(mode))));
    }

    /** An account imported from an Active Directory. */
    String imported(String name, String federation, String guid) {
        String id = user(name);
        users.get(id).put("federationLink", federation);
        users.get(id).put("attributes", Map.of("LDAP_ID", List.of(guid), "LDAP_ENTRY_DN", List.of("CN=" + MARKER)));
        return id;
    }

    private String named(String name) {
        for (Map<String, Map<String, Object>> in : List.of(users, groups)) {
            for (Map<String, Object> o : in.values()) {
                if (name.equals(o.get("username")) || name.equals(o.get("path"))) {
                    return (String) o.get("id");
                }
            }
        }
        throw new AssertionError(name);
    }

    /** Gives a role to an account (by name) or a group (by path). */
    void grant(String who, String role) {
        roleOf.computeIfAbsent(named(who), k -> new LinkedHashSet<>()).add(id(roles, "name", role));
    }

    void join(String user, String path) {
        memberOf.computeIfAbsent(named(user), k -> new LinkedHashSet<>()).add(named(path));
    }

    void include(String role, String... inner) {
        String id = id(roles, "name", role);
        roles.get(id).put("composite", true);
        for (String r : inner) {
            includes.computeIfAbsent(id, k -> new LinkedHashSet<>()).add(id(roles, "name", r));
        }
    }

    // --- Answering ------------------------------------------------------------------------------

    @Override
    public Response signIn() {
        signIns++;
        requests.add("POST token");
        List<String> held = new ArrayList<>();
        if (tokenRoles != null) {
            held.addAll(tokenRoles);
        } else {
            List<String> todo = new ArrayList<>(roleOf.getOrDefault(accounts.get(id(clients, "clientId", READER)), Set.of()));
            while (!todo.isEmpty()) {
                String r = todo.removeLast();
                held.add((String) roles.get(r).get("name"));
                todo.addAll(includes.getOrDefault(r, Set.of()));
            }
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer);
        claims.put("sub", accounts.get(id(clients, "clientId", READER)));
        claims.put("preferred_username", MARKER);
        claims.put("resource_access", Map.of(MANAGEMENT, Map.of("roles", held)));
        claims.put("realm_access", Map.of("roles", tokenRealmRoles));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(JSON.writeValueAsBytes(claims));
        Map<String, Object> answer = new LinkedHashMap<>(Map.of("access_token", String.join(".", "header", payload, "signature"), "expires_in", tokenSeconds));
        if (refreshToken) {
            answer.put("refresh_token", MARKER);
        }
        return json(answer);
    }

    @Override
    public boolean showsOwnCredential(byte[] body) {
        return KeycloakTransport.contains(body, SECRET.getBytes(StandardCharsets.US_ASCII));
    }

    @Override
    public Response get(Route route, String accessToken) throws IOException {
        requests.add(route.path());
        try {
            for (Map.Entry<String, Integer> s : status.entrySet()) {
                if (route.path().startsWith(s.getKey())) {
                    return new Response(s.getValue(), ("{\"error\":\"" + MARKER + "\"}").getBytes(StandardCharsets.UTF_8), Duration.ZERO);
                }
            }
            for (Map.Entry<String, Object> b : bodies.entrySet()) {
                if (route.path().startsWith(b.getKey())) {
                    return b.getValue() instanceof byte[] raw ? new Response(200, raw, Duration.ZERO) : json(b.getValue());
                }
            }
            Object answer = answer(route.path());
            return answer == null ? new Response(404, "{\"error\":\"not found\"}".getBytes(StandardCharsets.UTF_8), Duration.ZERO) : json(answer);
        } finally {
            after.run();
        }
    }

    private static Response json(Object body) {
        return new Response(200, JSON.writeValueAsBytes(body), Duration.ZERO);
    }

    private Object answer(String address) {
        String path = address.replaceFirst("\\?.*", "").replaceFirst("^/admin/realms/corp", "");
        Map<String, String> q = new HashMap<>();
        if (address.contains("?")) {
            for (String p : address.substring(address.indexOf('?') + 1).split("&")) {
                q.put(p.substring(0, p.indexOf('=')), URLDecoder.decode(p.substring(p.indexOf('=') + 1), StandardCharsets.UTF_8));
            }
        }
        if (address.startsWith("/realms/corp/clients-registrations/default/")) {
            return ownClient();
        }
        Matcher m;
        if (path.equals("/users/count")) {
            if (!"0".equals(q.get("createdAfter"))) {
                throw new AssertionError("this would count the accounts of the directories too");
            }
            return users.size();
        } else if (path.equals("/users")) {
            return users(q);
        } else if ((m = match("/users/(.+)/groups", path)) != null) {
            return page(memberOf.getOrDefault(m.group(1), Set.of()).stream().map(groups::get).toList(), q);
        } else if ((m = match("/(?:users|groups)/(.+)/role-mappings", path)) != null) {
            return users.containsKey(m.group(1)) || groups.containsKey(m.group(1)) ? mappings(m.group(1)) : null;
        } else if (path.equals("/groups")) {
            return page(groups.values().stream().filter(g -> !parents.containsKey((String) g.get("id"))).toList(), q);
        } else if ((m = match("/groups/(.+)/children", path)) != null) {
            String of = m.group(1);
            return groups.containsKey(of) ? page(groups.values().stream().filter(g -> of.equals(parents.get((String) g.get("id")))).toList(), q) : null;
        } else if ((m = match("/groups/(.+)/members", path)) != null) {
            String of = m.group(1);
            return groups.containsKey(of) ? page(users.values().stream().filter(u -> memberOf.getOrDefault((String) u.get("id"), Set.of()).contains(of)).toList(), q)
                    : null;
        } else if (path.equals("/roles")) {
            return page(roles.values().stream().filter(r -> r.get("containerId") == null).map(this::realmRole).toList(), q);
        } else if ((m = match("/roles/([^/]+)/users", path)) != null) {
            return holders(null, m.group(1), q);
        } else if ((m = match("/roles-by-id/(.+)/composites", path)) != null) {
            return roles.containsKey(m.group(1)) ? includes.getOrDefault(m.group(1), Set.of()).stream().map(roles::get).map(this::realmRole).toList() : null;
        } else if (path.equals("/clients")) {
            if (!q.containsKey("clientId")) {
                return page(List.copyOf(clients.values()), q);
            }
            return clients.values().stream().filter(c -> q.get("clientId").equals(c.get("clientId"))).map(c -> READER.equals(c.get("clientId")) ? ownClient() : c)
                    .toList();
        } else if ((m = match("/clients/([^/]+)/roles", path)) != null) {
            String of = m.group(1);
            return clients.containsKey(of) ? page(roles.values().stream().filter(r -> of.equals(r.get("containerId"))).toList(), q) : null;
        } else if ((m = match("/clients/([^/]+)/roles/([^/]+)/users", path)) != null) {
            return holders(m.group(1), m.group(2), q);
        } else if (path.matches("/clients/[^/]+/installation/providers/keycloak-oidc-keycloak-json")) {
            return Map.of("credentials", Map.of("secret", showsSecret ? SECRET : "**********"));
        } else if (path.equals("/identity-provider/instances")) {
            return page(providers.values().stream().map(p -> {
                Map<String, Object> brief = new LinkedHashMap<>(p);
                brief.put("config", Map.of());
                return brief;
            }).toList(), q);
        } else if ((m = match("/identity-provider/instances/(.+)", path)) != null) {
            String alias = URLDecoder.decode(m.group(1), StandardCharsets.UTF_8);
            return providers.values().stream().filter(p -> alias.equals(p.get("alias"))).findFirst().orElse(null);
        } else if (path.equals("/components")) {
            return q.containsKey("parent") ? mappers.getOrDefault(q.get("parent"), List.of()) : List.copyOf(federations.values());
        }
        throw new AssertionError("an address that no test expects: " + address);
    }

    private Map<String, Object> ownClient() {
        Map<String, Object> own = new LinkedHashMap<>(clients.get(id(clients, "clientId", READER)));
        if (showsSecret) {
            own.put("secret", SECRET);
        } else if (!masksOwnSecret) {
            own.remove("secret");
        }
        return own;
    }

    private Map<String, Object> realmRole(Map<String, Object> role) {
        if (role.get("containerId") != null) {
            return role;
        }
        Map<String, Object> out = new LinkedHashMap<>(role);
        out.put("containerId", realmId);
        return out;
    }

    private List<Map<String, Object>> users(Map<String, String> q) {
        if (!q.containsKey("createdAfter")) {
            throw new AssertionError("this would copy every account of the directories into Keycloak");
        }
        boolean none = knowsCreatedAfter && !q.get("createdAfter").equals("0");
        return page(users.values().stream().filter(u -> !none)
                .filter(u -> !q.containsKey("username") || q.get("username").equals(u.get("username")))
                .filter(u -> !q.containsKey("idpAlias") || linked.getOrDefault((String) u.get("id"), Set.of()).contains(q.get("idpAlias"))).toList(), q);
    }

    private Object holders(String client, String encoded, Map<String, String> q) {
        String name = URLDecoder.decode(encoded.replace("+", "%2B"), StandardCharsets.UTF_8);
        return roles.values().stream().filter(r -> name.equals(r.get("name")) && java.util.Objects.equals(client, r.get("containerId"))).findFirst()
                .map(r -> page(users.values().stream().filter(u -> roleOf.getOrDefault((String) u.get("id"), Set.of()).contains((String) r.get("id"))).toList(), q))
                .orElse(null);
    }

    private Map<String, Object> mappings(String of) {
        List<Map<String, Object>> realm = new ArrayList<>();
        Map<String, Object> byClient = new LinkedHashMap<>();
        for (String r : roleOf.getOrDefault(of, Set.of())) {
            Map<String, Object> role = roles.get(r);
            if (role.get("containerId") == null) {
                realm.add(realmRole(role));
                continue;
            }
            Map<String, Object> client = clients.get((String) role.get("containerId"));
            @SuppressWarnings("unchecked")
            Map<String, Object> entry = (Map<String, Object>) byClient.computeIfAbsent((String) client.get("clientId"),
                    k -> new LinkedHashMap<>(Map.of("id", client.get("id"), "client", k, "mappings", new ArrayList<>())));
            @SuppressWarnings("unchecked")
            List<Object> list = (List<Object>) entry.get("mappings");
            list.add(role);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        if (!realm.isEmpty()) {
            out.put("realmMappings", realm);
        }
        if (!byClient.isEmpty()) {
            out.put("clientMappings", byClient);
        }
        return out;
    }

    private List<Map<String, Object>> page(List<Map<String, Object>> all, Map<String, String> q) {
        int first = Integer.parseInt(q.get("first"));
        int max = Integer.parseInt(q.get("max"));
        return all.stream().skip(first).limit(max).filter(o -> !left.contains(o.get("id"))).toList();
    }

    private static Matcher match(String pattern, String path) {
        Matcher m = Pattern.compile(pattern).matcher(path);
        return m.matches() ? m : null;
    }

    long asked(String part) {
        return requests.stream().filter(r -> r.contains(part)).count();
    }

    static byte[] raw(String json) {
        return Arrays.copyOf(json.getBytes(StandardCharsets.UTF_8), json.getBytes(StandardCharsets.UTF_8).length);
    }
}
