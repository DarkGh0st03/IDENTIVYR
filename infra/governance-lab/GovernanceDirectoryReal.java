package io.identivyr.access.directory;

import io.identivyr.app.core.projection.PublishedGovernance;
import io.identivyr.app.readplane.connector.activedirectory.ActiveDirectoryConnector;
import io.identivyr.app.readplane.connector.activedirectory.JndiDirectory;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Rule;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The approved members of a privileged group against a real Samba domain controller (ADR-051 point 20). Driven by
 * governance-directory.sh. The real connector discovers one subtree over LDAPS as the discovery identity; the real store,
 * projection and rules answer about a group whose members are all listed. Every answer is compared with the controller's own:
 * the token groups it computes for the account, which hold the nested and the primary ones. An approved member that the discovery
 * cannot see must not be called missing, whatever the controller knows about it.
 *
 * <p>args: the container of the controller, connector.properties, the password file, the number of random rounds, the seed
 */
public final class GovernanceDirectoryReal {

    private static final String SAM = "/var/lib/samba/private/sam.ldb";
    private static final String GROUP = "PrivAdmins";
    private static final List<String> GROUPS = List.of(GROUP, "Operators", "Deep", "Others", "FarGroup");
    private static final List<String> USERS = List.of("alice", "bob", "carol", "dave", "eve", "frank", "gina", "olga", "otto");
    /** Outside the subtree that the discovery reads. */
    private static final Set<String> FAR = Set.of("olga", "otto", "FarGroup");

    private final String container;
    private final Properties connector;
    private final Path password;
    private final String base;
    private final PublishedGovernance core = new PublishedGovernance("ad");
    private final Map<String, String> ids = new LinkedHashMap<>();
    private final Map<String, String> sids = new TreeMap<>();
    /** Members that the discovery cannot see. */
    private long hidden;
    private int compared;
    private int findings;
    private int differences;

    private GovernanceDirectoryReal(String[] args) throws IOException {
        container = args[0];
        connector = new Properties();
        try (var in = Files.newBufferedReader(Path.of(args[1]))) {
            connector.load(in);
        }
        password = Path.of(args[2]);
        String domain = connector.getProperty("base-dns");
        base = "ou=idv-governance," + domain.substring(domain.indexOf("dc="));
    }

    /** Runs a tool in the container of the controller, as its local administrator. */
    private String dc(String input, String... command) throws IOException, InterruptedException {
        List<String> all = new ArrayList<>(List.of("docker", "exec", "-i", container));
        all.addAll(List.of(command));
        Process p = new ProcessBuilder(all).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try (OutputStream out = p.getOutputStream()) {
            out.write(input.getBytes(StandardCharsets.UTF_8));
        }
        String said = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IllegalStateException("the controller refused " + List.of(command) + " " + input);
        }
        return said;
    }

    private String domain() {
        return base.substring(base.indexOf("dc="));
    }

    private String far() {
        return "ou=idv-governance-outside," + domain();
    }

    private String dn(String name) {
        return "cn=" + name + "," + (FAR.contains(name) ? far() : base);
    }

    private List<String> values(String where, String scope, String filter, String attribute) throws Exception {
        return dc("", "ldbsearch", "-H", SAM, "-b", where, "-s", scope, filter, attribute).lines()
                .filter(l -> l.startsWith(attribute + ": ")).map(l -> l.substring(attribute.length() + 2)).toList();
    }

    private void modify(String dn, String how, String attribute, String value) throws Exception {
        dc("dn: " + dn + "\nchangetype: modify\n" + how + ": " + attribute + "\n" + attribute + ": " + value + "\n", "ldbmodify", "-H", SAM);
    }

    private void add(String name) throws Exception {
        boolean group = GROUPS.contains(name);
        dc("dn: " + dn(name) + "\nobjectClass: " + (group ? "group" : "user") + "\nsAMAccountName: " + name + "\n"
                + (group ? "groupType: -2147483646\n" : ""), "ldbadd", "-H", SAM);
    }

    private void member(String group, String who, boolean in) throws Exception {
        modify(dn(group), in ? "add" : "delete", "member", dn(who));
    }

    private void primary(String who, String group) throws Exception {
        String sid = group == null ? "-513" : sids.get(group);
        modify(dn(who), "replace", "primaryGroupID", sid.substring(sid.lastIndexOf('-') + 1));
    }

    private void setup() throws Exception {
        for (String ou : List.of(base, far())) {
            if (!values(domain(), "sub", "(&(objectClass=organizationalUnit)(" + ou.substring(0, ou.indexOf(',')) + "))", "ou").isEmpty()) {
                dc("", "ldbdel", "-r", "-H", SAM, ou); // of an earlier run
            }
            dc("dn: " + ou + "\nobjectClass: organizationalUnit\n", "ldbadd", "-H", SAM);
        }
        for (String name : GROUPS) {
            add(name);
            sids.put(name, values(dn(name), "base", "(objectClass=*)", "objectSid").getFirst());
        }
        for (String name : USERS) {
            add(name);
            remember(name);
        }
        for (String who : List.of("alice", "bob", "Operators", "olga")) {
            member(GROUP, who, true);
        }
        member("Operators", "carol", true);
        member("Operators", "Deep", true);
        member("Deep", "dave", true);
        // The controller accepts a primary group only for a member, and then drops the account from the list.
        member(GROUP, "frank", true);
        primary("frank", GROUP);
        member("Operators", "gina", true);
        primary("gina", "Operators");
    }

    private void remember(String name) throws Exception {
        ids.put(name, values(dn(name), "base", "(objectClass=*)", "objectGUID").getFirst().toLowerCase(Locale.ROOT));
    }

    /**
     * What the controller says of every account ever created, wherever it is: whether the discovery can read it, and whether its token
     * groups hold the group. One that is no longer there is neither. While a group that cannot be read is in the group, whoever is
     * not a member through the others may be one through it, and nothing can be said.
     */
    private Map<String, Outcome> expected() throws Exception {
        String said = dc("""
                from samba.auth import system_session
                from samba.dcerpc import security
                from samba.ndr import ndr_unpack
                from samba.param import LoadParm
                from samba.samdb import SamDB
                lp = LoadParm()
                lp.load_default()
                db = SamDB(url=%s, session_info=system_session(), lp=lp)
                priv, far = %s, %s
                def through(sid, avoid):
                    # The groups that lead to the group, without passing through one that the discovery cannot see.
                    names, todo = {}, [db.search(base="<SID=%%s>" %% sid, scope=0, attrs=["objectSid"])[0]]
                    while todo:
                        g = todo.pop()
                        gsid = str(ndr_unpack(security.dom_sid, g["objectSid"][0]))
                        if gsid not in names and gsid != avoid:
                            names[gsid] = str(g.dn)
                            todo += db.search(base=%s, scope=2, expression="(&(objectClass=group)(memberOf=%%s))" %% g.dn, attrs=["objectSid"])
                    return names
                seen = through(priv, far)
                blind = far in through(priv, None)
                for id in %s:
                    found = db.search(base=%s, scope=2, expression="(objectGUID=%%s)" %% id, attrs=["cn"])
                    read = found and str(found[0].dn).lower().endswith("," + %s)
                    token = db.search(base=found[0].dn, scope=0, attrs=["tokenGroups"])[0]["tokenGroups"] if found else []
                    token = [str(ndr_unpack(security.dom_sid, t)) for t in token]
                    member = priv in token
                    direct = set()
                    if found:
                        e = db.search(base=found[0].dn, scope=0, attrs=["memberOf", "primaryGroupID"])[0]
                        direct = {str(m).lower() for m in e.get("memberOf", [])}
                        rid = str(e["primaryGroupID"][0])
                        direct |= {n.lower() for sid, n in seen.items() if sid.split("-")[-1] == rid}
                    shown = any(n.lower() in direct for n in seen.values())
                    assert not found or member == shown or blind and member
                    print(id, "NOT_EVALUABLE" if not read or blind and not shown else "COMPLIANT" if member else "VIOLATION", member)
                """.formatted(text(SAM), text(sids.get(GROUP)), text(sids.get("FarGroup")), text(domain()), "[" + ids.values().stream().map(GovernanceDirectoryReal::text).collect(Collectors.joining(",")) + "]",
                text(domain()), text(base)), "python3", "-");
        hidden = said.lines().filter(l -> l.endsWith("NOT_EVALUABLE True")).count();
        Map<String, Outcome> out = new TreeMap<>();
        said.lines().map(l -> l.split(" ")).forEach(l -> out.put(l[0], Outcome.valueOf(l[1])));
        return out;
    }

    private static String text(String plain) {
        return '"' + plain + '"';
    }

    private void discover() throws Exception {
        ConnectorConfiguration config = new ConnectorConfiguration(new ConnectorInstanceId("ad-lab"), new SourceSystemKey(core.source()),
                Map.of("host", connector.getProperty("host"), "user", connector.getProperty("user"), "ca-file", connector.getProperty("ca-file"),
                        "base-dns", base, "domain-sid", connector.getProperty("domain-sid"), "max-objects", "200000"));
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = new ActiveDirectoryConnector(config, Clock.systemUTC(), JndiDirectory.factory(config, password))
                .discoverFull(new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)), new ObservationSink() {
                    @Override
                    public void object(ObjectObservation o) {
                        objects.add(o);
                    }

                    @Override
                    public void relationship(RelationshipObservation r) {
                        relationships.add(r);
                    }
                });
        core.publish("active-directory", objects, relationships, result);
    }

    /** Everybody who was ever created is approved, so each of them must be found a member, missing, or not decidable. */
    private void compare(String step) throws Exception {
        discover();
        Map<String, Object> group = Map.of("source", core.source(), "name", GROUP.toLowerCase(Locale.ROOT), "complete", true,
                "members", ids.entrySet().stream().map(e -> Map.of("type", "ad.user", "name", e.getKey(), "id", e.getValue())).toList());
        Map<String, String> said = new TreeMap<>();
        for (Assessment a : core.directory(group).assessments()) {
            if (a.rule() == Rule.G04 && a.object().type().equals("governance.approved-member") && a.object().source().equals(core.source())) {
                String id = a.object().nativeId();
                said.put(id.substring(id.lastIndexOf('/') + 1), a.outcome().name());
            }
        }
        Map<String, Outcome> truth = expected();
        Set<String> wrong = new TreeSet<>();
        Map<String, Integer> outcomes = new TreeMap<>();
        for (var e : ids.entrySet()) {
            Outcome expected = truth.get(e.getValue());
            outcomes.merge(expected.name(), 1, Integer::sum);
            if (!expected.name().equals(said.get(e.getValue()))) {
                wrong.add(e.getKey() + ": expected " + expected + ", said " + said.get(e.getValue()));
            }
        }
        compared++;
        findings += outcomes.getOrDefault("VIOLATION", 0);
        differences += wrong.size();
        System.out.printf("%-72s %s, unseen members %d  %s%n", step, outcomes, hidden, wrong.isEmpty() ? "MATCH" : "MISMATCH " + wrong);
    }

    private void everyKind() throws Exception {
        compare("direct, nested twice, by primary group, by primary group of a nested one");
        member(GROUP, "alice", false);
        compare("a direct member taken away");
        member("Operators", "Deep", false);
        compare("a nested group taken out of the middle");
        primary("frank", null);
        member(GROUP, "frank", false);
        compare("another primary group, and out of the list");
        member("Others", "alice", true);
        compare("a member of an unrelated group");
        member(GROUP, "alice", true);
        member("Operators", "Deep", true);
        compare("both back");
        dc("", "ldbrename", "-H", SAM, dn("bob"), "cn=robert," + base);
        modify("cn=robert," + base, "replace", "sAMAccountName", "robert");
        compare("a member with another name");
        dc("", "ldbrename", "-H", SAM, "cn=robert," + base, dn("bob"));
        modify(dn("bob"), "replace", "sAMAccountName", "bob");
        modify(dn("bob"), "replace", "userAccountControl", "514");
        compare("a disabled member");
        dc("", "ldbdel", "-H", SAM, dn("bob"));
        compare("a member deleted");
        String before = ids.remove("bob");
        ids.put("bob#deleted", before);
        add("bob");
        remember("bob");
        member(GROUP, "bob", true);
        compare("deleted and made again with the same name");
        // What the discovery cannot see. The controller knows that both are members.
        member(GROUP, "otto", true);
        primary("otto", GROUP);
        compare("an account outside the subtree, a member by its primary group only");
        primary("otto", null);
        member(GROUP, "otto", false);
        member(GROUP, "FarGroup", true);
        member("FarGroup", "otto", true);
        compare("an account outside the subtree, a member through a group outside it");
        member(GROUP, "FarGroup", false);
        compare("that group taken away");
    }

    private void atRandom(int rounds, long seed) throws Exception {
        Random r = new Random(seed);
        List<String> names = Stream.concat(USERS.stream(), GROUPS.stream()).toList();
        for (int i = 1; i <= rounds; i++) {
            int changes = 0;
            for (int k = 0; k < 4; k++) {
                String who = names.get(r.nextInt(names.size()));
                String group = GROUPS.get(r.nextInt(GROUPS.size()));
                if (who.equals(group)) {
                    continue; // Samba accepts it, and the connector then refuses the whole discovery
                }
                try {
                    switch (r.nextInt(5)) {
                        case 0, 1 -> member(group, who, true);
                        case 2, 3 -> member(group, who, false);
                        default -> primary(who, r.nextBoolean() ? group : null);
                    }
                    changes++;
                } catch (IllegalStateException refused) {
                    // For example a member that is already there, or a primary group of an account that is not a member of it.
                }
            }
            compare("round " + i + ", " + changes + " change(s)");
        }
    }

    public static void main(String[] args) throws Exception {
        var lab = new GovernanceDirectoryReal(args);
        System.out.println("# G04, approved members, vs " + lab.dc("", "samba", "--version").strip());
        lab.setup();
        lab.everyKind();
        lab.atRandom(Integer.parseInt(args[3]), Long.parseLong(args[4]));
        System.out.println("RESULT: " + lab.compared + " comparisons, " + lab.findings + " findings, " + lab.differences + " difference(s)");
        System.exit(lab.differences == 0 ? 0 : 1);
    }
}
