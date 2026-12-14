package io.identivyr.app.readplane.connector.activedirectory;

import io.identivyr.observation.ErrorClass;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * An in-memory domain for the connector's unit tests: a root DSE, the DC's NTDS settings object, the
 * domain object and entries with their attributes. It answers base reads (by DN or {@code <SID=..>},
 * with {@code member;range=} windows) and subtree searches (the scan filter, or a
 * {@code userPrincipalName} equality), and records every attribute it was asked for.
 */
final class FakeDirectory implements Directory, Directory.Factory {

    static final String DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330";
    static final String NAMING_CONTEXT = "DC=lab,DC=identivyr,DC=test";
    static final String DS_SERVICE = "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration," + NAMING_CONTEXT;
    private static final Pattern RANGE = Pattern.compile("member;range=([0-9]+)-([0-9]+|\\*)", Pattern.CASE_INSENSITIVE);

    long usn = 4100;
    byte[] invocation = guidBytes(0xdc1);
    final Map<String, Map<String, List<Object>>> entries = new LinkedHashMap<>();
    final Set<String> requested = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
    Runnable duringSearch = () -> { };
    DirectoryException searchFailure;
    String failingBase;
    int opened;

    FakeDirectory() {
        put(NAMING_CONTEXT, Map.of("objectClass", List.of("top", "domain", "domainDNS"), "objectSid", List.of(sidBytes(DOMAIN_SID))));
    }

    // --- Fixture builders -----------------------------------------------------------------------

    void put(String dn, Map<String, List<Object>> attributes) {
        Map<String, List<Object>> a = new LinkedHashMap<>();
        attributes.forEach((k, v) -> a.put(k.toLowerCase(Locale.ROOT), new ArrayList<>(v)));
        entries.put(norm(dn), a);
        a.put("distinguishedname", List.of(dn));
    }

    void ou(String dn, int guid) {
        put(dn, Map.of("objectClass", List.of("top", "organizationalUnit"), "objectGUID", List.of(guidBytes(guid)),
                "ou", List.of(dn.substring(3, dn.indexOf(',')))));
    }

    void user(String dn, int guid, int rid, String sam, long uac, Map<String, String> extra) {
        Map<String, List<Object>> a = new LinkedHashMap<>();
        a.put("objectClass", List.of("top", "person", "organizationalPerson", "user"));
        a.put("objectGUID", List.of(guidBytes(guid)));
        a.put("objectSid", List.of(sidBytes(DOMAIN_SID + "-" + rid)));
        a.put("sAMAccountName", List.of(sam));
        a.put("userAccountControl", List.of(Long.toString(uac)));
        a.put("primaryGroupID", List.of("513"));
        extra.forEach((k, v) -> a.put(k, List.of(v)));
        put(dn, a);
    }

    void computer(String dn, int guid, int rid, String sam) {
        put(dn, Map.of("objectClass", List.of("top", "person", "organizationalPerson", "user", "computer"),
                "objectGUID", List.of(guidBytes(guid)), "objectSid", List.of(sidBytes(DOMAIN_SID + "-" + rid)),
                "sAMAccountName", List.of(sam), "userAccountControl", List.of("4096"), "primaryGroupID", List.of("515"),
                "dNSHostName", List.of(sam.replace("$", "").toLowerCase(Locale.ROOT) + ".lab.identivyr.test")));
    }

    void group(String dn, int guid, int rid, String sam, long groupType, List<String> members) {
        Map<String, List<Object>> a = new LinkedHashMap<>();
        a.put("objectClass", List.of("top", "group"));
        a.put("objectGUID", List.of(guidBytes(guid)));
        a.put("objectSid", List.of(sidBytes(rid < 0 ? "S-1-5-32-" + -rid : DOMAIN_SID + "-" + rid)));
        a.put("sAMAccountName", List.of(sam));
        a.put("groupType", List.of(Long.toString((int) groupType)));
        a.put("member", new ArrayList<>(members));
        put(dn, a);
    }

    void tokenGroups(String dn, String... sids) {
        List<Object> v = new ArrayList<>();
        for (String s : sids) {
            v.add(sidBytes(s));
        }
        entries.get(norm(dn)).put("tokengroups", v);
    }

    // --- Directory --------------------------------------------------------------------------------

    @Override
    public Directory open() {
        opened++;
        return this;
    }

    @Override
    public Optional<Entry> read(String dn, Collection<String> attributes) {
        requested.addAll(attributes);
        if (dn.isEmpty()) {
            return Optional.of(new Entry("", Map.of("highestcommittedusn", List.of(Long.toString(usn)),
                    "dsservicename", List.of(DS_SERVICE), "defaultnamingcontext", List.of(NAMING_CONTEXT))));
        }
        if (norm(dn).equals(norm(DS_SERVICE))) {
            return Optional.of(new Entry(DS_SERVICE, Map.of("invocationid", List.of(invocation.clone()))));
        }
        String key = norm(dn);
        if (dn.startsWith("<SID=")) {
            String sid = dn.substring(5, dn.length() - 1);
            key = entries.entrySet().stream()
                    .filter(e -> e.getValue().getOrDefault("objectsid", List.of()).stream().anyMatch(v -> AdValues.sid((byte[]) v).equals(sid)))
                    .map(Map.Entry::getKey).findFirst().orElse(null);
        }
        Map<String, List<Object>> a = key == null ? null : entries.get(key);
        if (a == null) {
            return Optional.empty();
        }
        return Optional.of(project(a, attributes));
    }

    @Override
    public void search(String base, String filter, Collection<String> attributes, int pageSize, EntryHandler each)
            throws DirectoryException {
        requested.addAll(attributes);
        if (searchFailure != null && norm(base).equals(failingBase)) {
            throw searchFailure;
        }
        duringSearch.run();
        Matcher upn = Pattern.compile("userPrincipalName=([^)]*)").matcher(filter);
        for (Map<String, List<Object>> a : List.copyOf(entries.values())) {
            String dn = (String) a.get("distinguishedname").get(0);
            String n = norm(dn);
            if (!n.equals(norm(base)) && !n.endsWith("," + norm(base))) {
                continue;
            }
            List<String> classes = a.getOrDefault("objectclass", List.of()).stream().map(o -> o.toString().toLowerCase(Locale.ROOT)).toList();
            boolean match = upn.find(0)
                    ? a.getOrDefault("userprincipalname", List.of()).contains(upn.group(1)) && classes.contains("user")
                    : classes.contains("user") || classes.contains("group") || classes.contains("organizationalunit");
            if (match) {
                each.entry(project(a, attributes));
            }
        }
    }

    @Override
    public void searchDomain(String namingContext, String filter, Collection<String> attributes, EntryHandler each)
            throws DirectoryException {
        search(namingContext, filter, attributes, 2, each);
    }

    private Entry project(Map<String, List<Object>> a, Collection<String> attributes) {
        String dn = (String) a.get("distinguishedname").get(0);
        Map<String, List<Object>> out = new LinkedHashMap<>();
        for (String name : attributes) {
            Matcher m = RANGE.matcher(name);
            if (m.matches()) {
                List<Object> members = a.getOrDefault("member", List.of());
                int from = Integer.parseInt(m.group(1));
                int to = m.group(2).equals("*") ? Integer.MAX_VALUE : Integer.parseInt(m.group(2));
                if (members.isEmpty() && from == 0) {
                    continue;
                }
                int end = Math.min(members.size() - 1, to);
                String key = "member;range=" + from + "-" + (end >= members.size() - 1 ? "*" : Integer.toString(end));
                out.put(key, List.copyOf(members.subList(Math.min(from, members.size()), end + 1)));
                continue;
            }
            List<Object> v = a.get(name.toLowerCase(Locale.ROOT));
            if (v != null) {
                out.put(name.toLowerCase(Locale.ROOT), v);
            }
        }
        return new Entry(dn, out);
    }

    @Override
    public void close() {
    }

    static DirectoryException failure(ErrorClass errorClass, String code) {
        return new DirectoryException(errorClass, code);
    }

    // --- Encodings ------------------------------------------------------------------------------

    static String norm(String dn) {
        return dn.toLowerCase(Locale.ROOT).replace(", ", ",");
    }

    static byte[] guidBytes(int n) {
        byte[] b = new byte[16];
        ByteBuffer.wrap(b).putInt(12, n);
        b[0] = 0x11;
        return b;
    }

    static byte[] sidBytes(String sid) {
        String[] p = sid.split("-");
        int subs = p.length - 3;
        ByteBuffer b = ByteBuffer.allocate(8 + 4 * subs);
        b.put((byte) 1).put((byte) subs);
        long authority = Long.parseLong(p[2]);
        for (int i = 5; i >= 0; i--) {
            b.put((byte) (authority >>> (8 * i)));
        }
        b.order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 3; i < p.length; i++) {
            b.putInt((int) Long.parseLong(p[i]));
        }
        return b.array();
    }
}
