package io.identivyr.app.readplane.connector.activedirectory;

import io.identivyr.app.readplane.connector.Attempts;
import io.identivyr.observation.ErrorClass;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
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
 *
 * <p>Every entry lets authenticated users read and list it, until {@link #deny} or {@link #denyList} says
 * otherwise. As a real domain controller does, it answers a denied read as if the value did not exist.
 */
final class FakeDirectory implements Directory, Directory.Factory {

    static final String DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330";
    static final String NAMING_CONTEXT = "DC=lab,DC=identivyr,DC=test";
    static final String SCHEMA = "CN=Schema,CN=Configuration," + NAMING_CONTEXT;
    static final String AUTHENTICATED_USERS = "S-1-5-11";
    static final String READER_SID = DOMAIN_SID + "-1100";
    static final int LIST = 0x4;
    static final int READ = 0x10;
    static final int CONTROL = 0x100;
    static final int READ_ALL = 0x20094;
    static final String DS_SERVICE = "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration," + NAMING_CONTEXT;
    private static final Pattern RANGE = Pattern.compile("member;range=([0-9]+)-([0-9]+|\\*)", Pattern.CASE_INSENSITIVE);

    long usn = 4100;
    byte[] invocation = guidBytes(0xdc1);
    final Map<String, Map<String, List<Object>>> entries = new LinkedHashMap<>();
    final Set<String> requested = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
    /** Every subtree search, as (filter, attributes asked for): the tests prove which filter carries which attribute. */
    final List<SearchCall> searches = new ArrayList<>();

    record SearchCall(String filter, List<String> attributes) {
    }
    Runnable duringSearch = () -> { };
    DirectoryException searchFailure;
    String failingBase;
    /** What the server answers instead of an entry, by the name that is read. */
    final Map<String, DirectoryException> readFailures = new HashMap<>();
    int opened;
    /** What the connector allowed for the last connection it opened. */
    Attempts attempts;
    /** What the directory withholds, by normalized DN: attribute names, or {@code *} for all of them. */
    final Map<String, Set<String>> withheld = new LinkedHashMap<>();
    /** The containers whose children are invisible, by normalized DN. */
    final Set<String> closed = new TreeSet<>();
    List<String> token = List.of(READER_SID, DOMAIN_SID + "-513", "S-1-1-0", "S-1-5-2", AUTHENTICATED_USERS, "S-1-5-32-545");
    final Map<String, Map<String, List<Object>>> schema = new LinkedHashMap<>();
    DirectoryException schemaFailure;
    /** An attribute the scan returns and the later base reads do not. */
    String withheldFromReads;

    FakeDirectory() {
        int n = 0x5000;
        for (String c : List.of("domainDNS", "organizationalUnit", "container", "user", "computer", "group", "foreignSecurityPrincipal",
                "contact")) {
            schema.put(c, Map.of("ldapdisplayname", List.of(c), "objectclass", List.of("top", "classSchema"), "schemaidguid", List.of(guidBytes(n++))));
        }
        List<String> attributes = new ArrayList<>(ActiveDirectoryConnector.ENTRY_ATTRIBUTES);
        attributes.add("member");
        attributes.addAll(ActiveDirectoryConnector.DATE_ATTRIBUTES);
        attributes.add(ActiveDirectoryConnector.LAST_LOGON);
        for (String a : attributes) {
            schema.put(a, new LinkedHashMap<>(Map.of("ldapdisplayname", List.of(a), "objectclass", List.of("top", "attributeSchema"),
                    "schemaidguid", List.of(guidBytes(n++)), "searchflags", List.of("0"))));
        }
        put(NAMING_CONTEXT, Map.of("objectClass", List.of("top", "domain", "domainDNS"), "objectSid", List.of(sidBytes(DOMAIN_SID))));
    }

    // --- Fixture builders -----------------------------------------------------------------------

    void put(String dn, Map<String, List<Object>> attributes) {
        Map<String, List<Object>> a = new LinkedHashMap<>();
        attributes.forEach((k, v) -> a.put(k.toLowerCase(Locale.ROOT), new ArrayList<>(v)));
        entries.put(norm(dn), a);
        a.put("distinguishedname", List.of(dn));
        a.put("ntsecuritydescriptor", List.of(descriptor(null, ace(0, 0, READ_ALL, null, AUTHENTICATED_USERS))));
    }

    /** The reader may not read one attribute of the entry. */
    void deny(String dn, String attribute) {
        withheld.computeIfAbsent(norm(dn), k -> new TreeSet<>()).add(attribute.toLowerCase(Locale.ROOT));
        prepend(dn, ace(6, 0, READ, schemaGuid(attribute), READER_SID));
    }

    /** The reader may read nothing of the entry: it is still visible below a container it may list. */
    void denyAll(String dn) {
        withheld.computeIfAbsent(norm(dn), k -> new TreeSet<>()).add("*");
    }

    /** The reader may not list the children of the entry. */
    void denyList(String dn) {
        closed.add(norm(dn));
        prepend(dn, ace(1, 0, LIST, null, READER_SID));
    }

    byte[] schemaGuid(String name) {
        return (byte[]) schema.get(name).get("schemaidguid").get(0);
    }

    private void prepend(String dn, byte[] ace) {
        Map<String, List<Object>> a = entries.get(norm(dn));
        a.put("ntsecuritydescriptor", List.of(descriptor(null, ace, ace(0, 0, READ_ALL, null, AUTHENTICATED_USERS))));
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
    public Directory open(Attempts attempts) {
        opened++;
        this.attempts = attempts;
        return this;
    }

    @Override
    public Optional<Entry> read(String dn, Collection<String> attributes) throws DirectoryException {
        requested.addAll(attributes);
        if (readFailures.containsKey(dn)) {
            throw readFailures.get(dn);
        }
        if (dn.isEmpty()) {
            return Optional.of(new Entry("", Map.of("highestcommittedusn", List.of(Long.toString(usn)),
                    "dsservicename", List.of(DS_SERVICE), "defaultnamingcontext", List.of(NAMING_CONTEXT),
                    "schemanamingcontext", List.of(SCHEMA), "tokengroups", token.stream().map(s -> (Object) sidBytes(s)).toList())));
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
        return Optional.of(project(a, attributes.stream().filter(n -> withheldFromReads == null || !n.startsWith(withheldFromReads)).toList()));
    }

    @Override
    public void search(String base, String filter, Collection<String> attributes, int pageSize, EntryHandler each)
            throws DirectoryException {
        requested.addAll(attributes);
        if (!base.equals(SCHEMA)) {
            searches.add(new SearchCall(filter, List.copyOf(attributes)));
        }
        if (searchFailure != null && norm(base).equals(failingBase)) {
            throw searchFailure;
        }
        if (base.equals(SCHEMA)) {
            if (schemaFailure != null) {
                throw schemaFailure;
            }
            for (var e : schema.entrySet()) {
                each.entry(new Entry("CN=" + e.getKey() + "," + SCHEMA, e.getValue()));
            }
            return;
        }
        duringSearch.run();
        Matcher upn = Pattern.compile("userPrincipalName=([^)]*)").matcher(filter);
        for (Map<String, List<Object>> a : List.copyOf(entries.values())) {
            String dn = (String) a.get("distinguishedname").get(0);
            String n = norm(dn);
            if (!n.equals(norm(base)) && !n.endsWith("," + norm(base))) {
                continue;
            }
            if (closed.stream().anyMatch(c -> n.endsWith("," + c))) {
                continue;
            }
            List<String> classes = a.getOrDefault("objectclass", List.of()).stream().map(o -> o.toString().toLowerCase(Locale.ROOT)).toList();
            boolean match = upn.find(0)
                    ? a.getOrDefault("userprincipalname", List.of()).contains(upn.group(1)) && classes.contains("user")
                    : filter.equals("(objectClass=computer)") ? classes.contains("computer")
                    : filter.equals(ActiveDirectoryConnector.SCAN_FILTER);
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
        Set<String> hidden = withheld.getOrDefault(norm(dn), Set.of());
        for (String name : attributes) {
            if (hidden.contains("*") || hidden.contains(name.toLowerCase(Locale.ROOT).replaceAll(";.*", ""))) {
                continue;
            }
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

    /** A self-relative security descriptor with an owner (or none) and a discretionary list. */
    static byte[] descriptor(String owner, byte[]... aces) {
        byte[] o = owner == null ? new byte[0] : sidBytes(owner);
        int size = 8;
        for (byte[] a : aces) {
            size += a.length;
        }
        ByteBuffer b = ByteBuffer.allocate(20 + o.length + size).order(ByteOrder.LITTLE_ENDIAN);
        b.put((byte) 1).put((byte) 0).putShort((short) 0x8004).putInt(owner == null ? 0 : 20).putInt(0).putInt(0).putInt(20 + o.length);
        b.put(o).put((byte) 4).put((byte) 0).putShort((short) size).putShort((short) aces.length).putShort((short) 0);
        for (byte[] a : aces) {
            b.put(a);
        }
        return b.array();
    }

    /** One access control entry; types 5, 6, 11 and 12 carry an object type (or none). */
    static byte[] ace(int type, int flags, int mask, byte[] objectType, String sid) {
        byte[] s = sidBytes(sid);
        boolean object = type == 5 || type == 6 || type == 11 || type == 12;
        int size = 8 + (object ? 4 : 0) + (objectType == null ? 0 : 16) + s.length;
        ByteBuffer b = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        b.put((byte) type).put((byte) flags).putShort((short) size).putInt(mask);
        if (object) {
            b.putInt(objectType == null ? 0 : 1);
        }
        if (objectType != null) {
            b.put(objectType);
        }
        return b.put(s).array();
    }

    /** The directory's own comparison: only ASCII letters are folded, so names the connector folds together stay apart. */
    static String norm(String dn) {
        StringBuilder s = new StringBuilder(dn);
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) >= 'A' && s.charAt(i) <= 'Z') {
                s.setCharAt(i, (char) (s.charAt(i) + 32));
            }
        }
        return s.toString();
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
