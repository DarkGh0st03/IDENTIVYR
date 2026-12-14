package io.identivyr.app.readplane.connector.activedirectory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.connector.spi.Capability;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorConformance;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The Active Directory connector against an in-memory domain (M1.3b); the Samba lab runs it end to end. */
class ActiveDirectoryConnectorTest {

    static final String ROOT = "OU=IDV-Sample-Bank," + FakeDirectory.NAMING_CONTEXT;
    static final String PEOPLE = "OU=People," + ROOT;
    static final String GROUPS = "OU=Groups," + ROOT;
    static final String SERVICES = "OU=Services," + ROOT;
    static final String READER = "CN=svc-idv-read," + SERVICES;
    static final String DOMAIN_USERS = "CN=Domain Users,CN=Users," + FakeDirectory.NAMING_CONTEXT;
    static final String DOMAIN_COMPUTERS = "CN=Domain Computers,CN=Users," + FakeDirectory.NAMING_CONTEXT;
    static final String ALICE = "CN=Alice Rossi," + PEOPLE;
    static final String BOB = "CN=Bob Bianchi," + PEOPLE;
    static final String CAROL = "CN=Carol Verdi," + PEOPLE;
    static final String TELLERS = "CN=grp-tellers," + GROUPS;
    static final String BRANCH = "CN=grp-branch-staff," + GROUPS;
    static final String ORPHAN = "CN=grp-orphan," + GROUPS;
    static final String WS = "CN=WS-0001,OU=Computers," + ROOT;
    static final String FSP = "CN=S-1-5-21-9-9-9-1105,CN=ForeignSecurityPrincipals," + FakeDirectory.NAMING_CONTEXT;
    static final long GLOBAL_SECURITY = 0x80000002L;
    static final long UNIVERSAL_DISTRIBUTION = 0x8L;

    FakeDirectory domain;

    @BeforeEach
    void domain() {
        domain = new FakeDirectory();
        domain.group(DOMAIN_USERS, 513, 513, "Domain Users", GLOBAL_SECURITY, List.of());
        domain.group(DOMAIN_COMPUTERS, 515, 515, "Domain Computers", GLOBAL_SECURITY, List.of());
        domain.ou(ROOT, 1);
        domain.ou(PEOPLE, 2);
        domain.ou(GROUPS, 3);
        domain.ou(SERVICES, 4);
        domain.ou("OU=Computers," + ROOT, 5);
        domain.user(READER, 100, 1100, "svc-idv-read", 0x10200, Map.of("userPrincipalName", "svc-idv-read@lab.identivyr.test",
                "servicePrincipalName", "HTTP/idv-read"));
        domain.tokenGroups(READER, FakeDirectory.DOMAIN_SID + "-513", "S-1-5-32-545");
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of("employeeID", "E-0001", "userPrincipalName", "alice.rossi@lab.identivyr.test"));
        domain.user(BOB, 102, 1102, "bob.bianchi", 0x202, Map.of("employeeID", "E-0002"));
        domain.user(CAROL, 103, 1103, "carol.verdi", 0x200, Map.of());
        domain.computer(WS, 104, 1104, "WS-0001$");
        domain.group(TELLERS, 200, 1200, "grp-tellers", GLOBAL_SECURITY, List.of(ALICE, BOB));
        domain.group(BRANCH, 201, 1201, "grp-branch-staff", UNIVERSAL_DISTRIBUTION, List.of(TELLERS, CAROL, WS));
        domain.group(ORPHAN, 202, 1202, "grp-orphan", GLOBAL_SECURITY, List.of());
    }

    ConnectorConfiguration configuration(Map<String, String> extra) {
        Map<String, String> settings = new HashMap<>(Map.of("host", "dc1.lab.identivyr.test", "user", "svc-idv-read@lab.identivyr.test",
                "ca-file", "/etc/identivyr/active-directory-ca.pem", "base-dns", FakeDirectory.norm(ROOT)));
        settings.putAll(extra);
        return new ConnectorConfiguration(new ConnectorInstanceId("ad-test"), new SourceSystemKey("corp-ad"), settings);
    }

    ActiveDirectoryConnector connector(Map<String, String> extra) throws ConnectorException {
        return new ActiveDirectoryConnector(configuration(extra), Clock.systemUTC(), domain);
    }

    record Run(DiscoveryResult result, List<ObjectObservation> objects, List<RelationshipObservation> relationships) {

        ObjectObservation byName(String sam) {
            return objects.stream().filter(o -> sam.equals(o.facts().values().get("sam_account_name"))).findFirst()
                    .orElseThrow(() -> new AssertionError(sam));
        }

        String id(String sam) {
            return byName(sam).object().nativeId().value();
        }

        List<String> members(String group) {
            String g = id(group);
            return relationships.stream().filter(r -> r.type().value().equals("ad.member-of") && r.to().nativeId().value().equals(g))
                    .map(r -> objects.stream().filter(o -> o.object().equals(r.from())).findFirst()
                            .map(o -> o.facts().values().get("sam_account_name")).orElse("?" + r.from().nativeId().value()))
                    .sorted().toList();
        }
    }

    Run run(ActiveDirectoryConnector connector) throws ConnectorException {
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector.discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)),
                new ObservationSink() {
                    @Override
                    public void object(ObjectObservation o) {
                        objects.add(o);
                    }

                    @Override
                    public void relationship(RelationshipObservation r) {
                        relationships.add(r);
                    }
                });
        return new Run(result, objects, relationships);
    }

    @Test
    @DisplayName("a quiet directory gives a complete bracketed run, identified by the domain SID and stamped with the DC's invocation id")
    void bracketedRun() throws Exception {
        assertThat(ConnectorConformance.check(connector(Map.of()), configuration(Map.of()))).isEmpty();
        Run run = run(connector(Map.of()));
        assertThat(run.result().coverage()).isNotEmpty().allSatisfy(c -> {
            assertThat(c.status()).as(c.type().value()).isEqualTo(CoverageStatus.COMPLETE);
            assertThat(c.consistency()).isEqualTo(ConsistencyClass.BRACKETED);
            assertThat(c.partition()).isEqualTo(Partition.subtree("ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test"));
        });
        assertThat(run.result().problems()).isEmpty();
        assertThat(run.result().sourceIdentity()).contains(FakeDirectory.DOMAIN_SID);
        assertThat(run.result().sourceVersion()).contains("invocation=" + AdValues.guid(FakeDirectory.guidBytes(0xdc1)) + ";usn=4100-4100");
        assertThat(run.objects()).allSatisfy(o -> assertThat(o.uncertainties()).isEmpty());
        assertThat(run.result().nextCursor()).isEmpty();
    }

    @Test
    @DisplayName("users, computers, groups and OUs are keyed by objectGUID with their identifiers, flags and group type as facts")
    void objects() throws Exception {
        Run run = run(connector(Map.of()));
        assertThat(run.objects()).extracting(o -> o.object().type().value()).containsOnly("ad.user", "ad.computer", "ad.group",
                "ad.organizational-unit");
        ObjectObservation alice = run.byName("alice.rossi");
        assertThat(alice.object().nativeId().value()).isEqualTo(AdValues.guid(FakeDirectory.guidBytes(101)));
        assertThat(alice.facts().values()).containsEntry("object_sid", FakeDirectory.DOMAIN_SID + "-1101")
                .containsEntry("distinguished_name", ALICE).containsEntry("employee_id", "E-0001")
                .containsEntry("account_disabled", "false").containsEntry("primary_group_id", "513")
                .containsEntry("user_principal_name", "alice.rossi@lab.identivyr.test");
        assertThat(run.byName("bob.bianchi").facts().values()).containsEntry("account_disabled", "true")
                .containsEntry("user_account_control", "514");
        assertThat(run.byName("svc-idv-read").facts().values()).containsEntry("has_service_principal_name", "true");
        assertThat(run.byName("WS-0001$").object().type().value()).isEqualTo("ad.computer");
        assertThat(run.byName("WS-0001$").facts().values()).containsEntry("dns_host_name", "ws-0001.lab.identivyr.test");
        assertThat(run.byName("grp-tellers").facts().values()).containsEntry("group_scope", "global")
                .containsEntry("security_enabled", "true").containsEntry("group_type", Long.toString(GLOBAL_SECURITY));
        assertThat(run.byName("grp-branch-staff").facts().values()).containsEntry("group_scope", "universal")
                .containsEntry("security_enabled", "false");
        assertThat(run.objects()).noneSatisfy(o -> assertThat(o.facts().values().get("sam_account_name")).isEqualTo("Domain Users"));
    }

    @Test
    @DisplayName("memberships are the direct member values, nested groups unexpanded, primary groups separate; an empty group has none")
    void memberships() throws Exception {
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-tellers")).containsExactly("alice.rossi", "bob.bianchi");
        assertThat(run.members("grp-branch-staff")).containsExactly("WS-0001$", "carol.verdi", "grp-tellers");
        assertThat(run.members("grp-orphan")).isEmpty();
        String domainUsers = AdValues.guid(FakeDirectory.guidBytes(513));
        String domainComputers = AdValues.guid(FakeDirectory.guidBytes(515));
        assertThat(run.relationships().stream().filter(r -> r.type().value().equals("ad.primary-group")))
                .hasSize(5)
                .allSatisfy(r -> assertThat(r.to().nativeId().value()).isIn(domainUsers, domainComputers))
                .anySatisfy(r -> assertThat(r.to().nativeId().value()).isEqualTo(domainComputers));
        assertThat(run.relationships()).noneSatisfy(r -> assertThat(r.type().value()).isEqualTo("ad.member-of")
                .satisfies(t -> assertThat(r.to().nativeId().value()).isEqualTo(domainUsers)));
    }

    @Test
    @DisplayName("a large group's members are read in every range window, none lost and none duplicated")
    void rangedMembers() throws Exception {
        List<String> many = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            String dn = "CN=User " + i + "," + PEOPLE;
            domain.user(dn, 300 + i, 1300 + i, "user" + i, 0x200, Map.of());
            many.add(dn);
        }
        domain.group("CN=grp-large," + GROUPS, 210, 1210, "grp-large", GLOBAL_SECURITY, many);
        Run run = run(connector(Map.of("member-range", "3")));
        assertThat(run.members("grp-large")).containsExactly("user0", "user1", "user2", "user3", "user4", "user5", "user6");
        assertThat(run.members("grp-tellers")).containsExactly("alice.rossi", "bob.bianchi");
        assertThat(run.result().coverage()).allSatisfy(c -> assertThat(c.status()).isEqualTo(CoverageStatus.COMPLETE));
    }

    @Test
    @DisplayName("a change committed during the scan makes the whole run fuzzy, with concurrent change possible on every observation")
    void changeDuringScan() throws Exception {
        domain.duringSearch = () -> domain.usn++;
        Run run = run(connector(Map.of()));
        assertThat(run.result().coverage()).allSatisfy(c -> assertThat(c.consistency()).isEqualTo(ConsistencyClass.FUZZY));
        assertThat(run.objects()).allSatisfy(o -> assertThat(o.uncertainties()).contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        assertThat(run.relationships()).allSatisfy(r -> assertThat(r.uncertainties()).contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
    }

    @Test
    @DisplayName("another invocation id after the scan (a restored DC database) also makes the run fuzzy, even with an equal USN")
    void invocationChange() throws Exception {
        domain.duringSearch = () -> domain.invocation = FakeDirectory.guidBytes(0xdc2);
        Run run = run(connector(Map.of()));
        assertThat(run.result().coverage()).allSatisfy(c -> assertThat(c.consistency()).isEqualTo(ConsistencyClass.FUZZY));
    }

    @Test
    @DisplayName("a member that is not a user, computer or group is rejected, never dropped: the membership type is partial")
    void unsupportedMember() throws Exception {
        domain.put(FSP, Map.of("objectClass", List.of("top", "foreignSecurityPrincipal"), "objectGUID", List.of(FakeDirectory.guidBytes(400))));
        domain.group("CN=grp-external," + GROUPS, 211, 1211, "grp-external", GLOBAL_SECURITY, List.of(FSP, CAROL));
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-external")).containsExactly("carol.verdi");
        assertThat(run.result().coverage()).filteredOn(c -> c.type().value().equals("ad.member-of")).singleElement()
                .satisfies(c -> {
                    assertThat(c.status()).isEqualTo(CoverageStatus.PARTIAL);
                    assertThat(c.rejected()).isEqualTo(1);
                });
        assertThat(run.result().problems()).anySatisfy(p -> assertThat(p.code()).isEqualTo("active-directory.unsupported-member"));
    }

    @Test
    @DisplayName("an identity holding a privileged group, the built-in administrator or adminCount is refused before any scan")
    void overPrivileged() {
        for (String sid : List.of(FakeDirectory.DOMAIN_SID + "-512", FakeDirectory.DOMAIN_SID + "-519", "S-1-5-32-544", "S-1-5-32-551")) {
            domain.tokenGroups(READER, FakeDirectory.DOMAIN_SID + "-513", sid);
            assertThatThrownBy(() -> run(connector(Map.of()))).as(sid).isInstanceOfSatisfying(ConnectorException.class, e -> {
                assertThat(e.errorClass()).isEqualTo(ErrorClass.CONFIGURATION);
                assertThat(e.code()).isEqualTo("active-directory.over-privileged-identity");
            });
        }
        domain.tokenGroups(READER, FakeDirectory.DOMAIN_SID + "-513");
        domain.entries.get(FakeDirectory.norm(READER)).put("admincount", List.of("1"));
        assertThatThrownBy(() -> run(connector(Map.of()))).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.code()).isEqualTo("active-directory.over-privileged-identity"));
    }

    @Test
    @DisplayName("no credential or free-text attribute is ever requested")
    void minimalAttributes() throws Exception {
        run(connector(Map.of()));
        assertThat(domain.requested).doesNotContain("unicodePwd", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "supplementalCredentials",
                "msDS-ManagedPassword", "msDS-KeyCredentialLink", "userPassword", "description", "info", "comment", "*", "+");
    }

    @Test
    @DisplayName("another domain, a base outside the domain and malformed or overlapping bases are refused")
    void boundaries() {
        assertThatThrownBy(() -> run(connector(Map.of("domain-sid", "S-1-5-21-1-2-3")))).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.code()).isEqualTo("active-directory.domain-mismatch"));
        assertThatThrownBy(() -> run(connector(Map.of("base-dns", "ou=people,dc=other,dc=test"))))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.code()).isEqualTo("active-directory.base-outside-domain"));
        for (String bad : List.of("OU=People,DC=lab,DC=identivyr,DC=test", "ou=people, dc=lab", "ou=a,dc=x;dc=x", "ou=a,dc=x;ou=a,dc=x",
                "ou=(x),dc=lab", "")) {
            assertThatThrownBy(() -> connector(Map.of("base-dns", bad))).as(bad).isInstanceOfSatisfying(ConnectorException.class,
                    e -> assertThat(e.code()).isEqualTo("setting.invalid-base-dns"));
        }
    }

    @Test
    @DisplayName("two disjoint subtrees are two partitions; one failing leaves the other complete")
    void partitions() throws Exception {
        String bases = FakeDirectory.norm(PEOPLE) + ";" + FakeDirectory.norm(GROUPS);
        domain.searchFailure = FakeDirectory.failure(ErrorClass.AUTHORIZATION, "active-directory.permission-denied");
        domain.failingBase = FakeDirectory.norm(GROUPS);
        Run run = run(connector(Map.of("base-dns", bases)));
        assertThat(run.result().coverage()).filteredOn(c -> c.partition().equals(Partition.subtree(FakeDirectory.norm(GROUPS))))
                .isNotEmpty().allSatisfy(c -> assertThat(c.status()).isEqualTo(CoverageStatus.FAILED));
        assertThat(run.result().coverage()).filteredOn(c -> c.partition().equals(Partition.subtree(FakeDirectory.norm(PEOPLE))))
                .isNotEmpty().allSatisfy(c -> assertThat(c.status()).isEqualTo(CoverageStatus.COMPLETE));
        assertThat(run.objects()).noneSatisfy(o -> assertThat(o.object().type().value()).isEqualTo("ad.group"));
        assertThat(run.result().problems()).anySatisfy(p -> assertThat(p.code()).isEqualTo("active-directory.permission-denied"));
    }

    @Test
    @DisplayName("the object limit makes the subtree partial and says so")
    void limit() throws Exception {
        Run run = run(connector(Map.of("max-objects", "3")));
        assertThat(run.result().coverage()).allSatisfy(c -> assertThat(c.status()).isEqualTo(CoverageStatus.PARTIAL));
        assertThat(run.result().problems()).anySatisfy(p -> assertThat(p.code()).isEqualTo("active-directory.limit-reached"));
    }

    @Test
    @DisplayName("incremental discovery, deletion events, transitive membership and point-in-time reads are declared unsupported")
    void declarations() throws Exception {
        var caps = connector(Map.of()).capabilities();
        assertThat(caps.usable(Capability.FULL_DISCOVERY)).isTrue();
        assertThat(caps.usable(Capability.CHANGE_BRACKETING)).isTrue();
        for (Capability c : List.of(Capability.INCREMENTAL_DISCOVERY, Capability.DELETION_DETECTION, Capability.TRANSITIVE_MEMBERSHIP,
                Capability.POINT_IN_TIME_READ)) {
            assertThat(caps.usable(c)).as(c.name()).isFalse();
        }
        assertThatThrownBy(() -> connector(Map.of()).discoverIncremental(null, null, null)).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.errorClass()).isEqualTo(ErrorClass.UNSUPPORTED));
        assertThat(domain.opened).isZero();
    }

    @Test
    @DisplayName("SIDs and GUIDs decode to their standard string forms")
    void encodings() {
        assertThat(AdValues.sid(FakeDirectory.sidBytes("S-1-5-21-1004336348-1177238915-682003330-512")))
                .isEqualTo("S-1-5-21-1004336348-1177238915-682003330-512");
        assertThat(AdValues.sid(FakeDirectory.sidBytes("S-1-5-32-544"))).isEqualTo("S-1-5-32-544");
        byte[] guid = {0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, (byte) 0x88, (byte) 0x99, (byte) 0xaa, (byte) 0xbb, (byte) 0xcc,
            (byte) 0xdd, (byte) 0xee, (byte) 0xff};
        assertThat(AdValues.guid(guid)).isEqualTo("00112233-4455-6677-8899-aabbccddeeff");
        assertThat(AdValues.number("-2147483646")).contains(GLOBAL_SECURITY);
        assertThat(AdValues.escapeFilter("a*(b)\\")).isEqualTo("a\\2a\\28b\\29\\5c");
        assertThatThrownBy(() -> AdValues.sid(new byte[] {1, 2, 0, 0})).isInstanceOf(IllegalArgumentException.class);
    }
}
