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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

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
    @DisplayName("a foreign security principal and a contact are members with a type of their own, and no objects of the source")
    void foreignMembers() throws Exception {
        String contact = "CN=card," + PEOPLE;
        domain.put(FSP, Map.of("objectClass", List.of("top", "foreignSecurityPrincipal"), "objectGUID", List.of(FakeDirectory.guidBytes(400))));
        domain.put(contact, Map.of("objectClass", List.of("top", "person", "organizationalPerson", "contact"), "objectGUID", List.of(FakeDirectory.guidBytes(401))));
        domain.group("CN=grp-external," + GROUPS, 211, 1211, "grp-external", GLOBAL_SECURITY, List.of(FSP, CAROL, contact));
        Run run = run(connector(Map.of()));
        assertThat(run.relationships()).filteredOn(r -> r.to().nativeId().value().equals(run.id("grp-external")))
                .extracting(r -> r.from().type().value() + " " + r.from().nativeId().value()).containsExactlyInAnyOrder(
                        "ad.user " + run.id("carol.verdi"), "ad.foreign-security-principal " + AdValues.guid(FakeDirectory.guidBytes(400)),
                        "ad.contact " + AdValues.guid(FakeDirectory.guidBytes(401)));
        assertThat(run.objects()).extracting(o -> o.object().type().value()).doesNotContain("ad.foreign-security-principal", "ad.contact");
        assertThat(run.result().coverage()).allSatisfy(c -> assertThat(c.status()).isEqualTo(CoverageStatus.COMPLETE));
    }

    @Test
    @DisplayName("a member of another class, one that cannot be read and one beyond the lookups are rejected, each with its own problem")
    void unsupportedMember() throws Exception {
        String shadow = "CN=shadow," + PEOPLE;
        String noClass = "CN=no-class," + PEOPLE;
        String noGuid = "CN=no-guid," + PEOPLE;
        domain.put(shadow, Map.of("objectClass", List.of("top", "msDS-ShadowPrincipal"), "objectGUID", List.of(FakeDirectory.guidBytes(402))));
        domain.put(noClass, Map.of("objectGUID", List.of(FakeDirectory.guidBytes(403))));
        domain.put(noGuid, Map.of("objectClass", List.of("top", "contact")));
        for (String[] c : new String[][] {{shadow, "active-directory.unsupported-member"}, {noClass, "active-directory.unreadable.member"},
                {noGuid, "active-directory.unreadable.member"}, {"CN=gone," + PEOPLE, "active-directory.unreadable.member"}}) {
            domain.group("CN=grp-external," + GROUPS, 211, 1211, "grp-external", GLOBAL_SECURITY, List.of(c[0], CAROL));
            Run run = run(connector(Map.of()));
            assertThat(run.members("grp-external")).as(c[0]).containsExactly("carol.verdi");
            assertThat(status(run, "ad.member-of")).as(c[0]).isEqualTo(CoverageStatus.PARTIAL);
            assertThat(run.result().problems()).as(c[0]).anySatisfy(p -> assertThat(p.code()).isEqualTo(c[1]));
        }
        Run spent = run(connector(Map.of("max-lookups", "0")));
        assertThat(spent.result().problems()).filteredOn(p -> p.locator().filter(l -> l.value().endsWith(spent.id("grp-external"))).isPresent())
                .extracting(p -> p.code()).containsExactly("active-directory.lookup-limit");
    }

    @Test
    @DisplayName("a group that is a member of itself: the membership is left out and said, and the list is still whole")
    void aGroupThatIsAMemberOfItself() throws Exception {
        String loop = "CN=grp-loop," + GROUPS;
        String back = "CN=grp-back," + GROUPS;
        domain.group(loop, 211, 1211, "grp-loop", GLOBAL_SECURITY, List.of(loop, CAROL, back));
        domain.group(back, 212, 1212, "grp-back", GLOBAL_SECURITY, List.of(loop));
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-loop")).containsExactly("carol.verdi", "grp-back");
        assertThat(run.members("grp-back")).as("two groups in each other are two memberships").containsExactly("grp-loop");
        assertThat(run.result().coverage()).allSatisfy(c -> {
            assertThat(c.status()).isEqualTo(CoverageStatus.COMPLETE);
            assertThat(c.consistency()).isEqualTo(ConsistencyClass.BRACKETED);
        });
        assertThat(run.result().problems()).singleElement().satisfies(p -> {
            assertThat(p.code()).isEqualTo("active-directory.member-of-itself");
            assertThat(p.errorClass()).isEqualTo(ErrorClass.INVALID_SOURCE_DATA);
            assertThat(p.locator().orElseThrow().value()).endsWith(run.id("grp-loop"));
        });
    }

    @ParameterizedTest(name = "{0} {1}")
    @DisplayName("a member that the server refuses to read is one member less; a server that fails still stops the discovery")
    @CsvSource({"INVALID_SOURCE_DATA, active-directory.referral, true", "AUTHORIZATION, active-directory.permission-denied, true",
            "UNAVAILABLE, active-directory.unavailable, false", "AUTHENTICATION, active-directory.authentication-failed, false"})
    void aMemberThatTheServerRefuses(ErrorClass errorClass, String code, boolean goesOn) throws Exception {
        String elsewhere = "CN=x,DC=other,DC=test";
        domain.readFailures.put(elsewhere, new Directory.DirectoryException(errorClass, code));
        domain.group("CN=grp-external," + GROUPS, 211, 1211, "grp-external", GLOBAL_SECURITY, List.of(elsewhere, CAROL));
        if (!goesOn) {
            assertThatThrownBy(() -> run(connector(Map.of()))).isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.code()).isEqualTo(code));
            return;
        }
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-external")).containsExactly("carol.verdi");
        assertPartial(run, "member", 1, "ad.member-of");
    }

    @Test
    @DisplayName("a rejected member is counted, and the others are recorded")
    void rejectedMemberIsCounted() throws Exception {
        domain.put(FSP, Map.of("objectClass", List.of("top", "msDS-ShadowPrincipal"), "objectGUID", List.of(FakeDirectory.guidBytes(400))));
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
    @DisplayName("two accounts whose names differ by one space are two accounts: only the member is a member")
    void namesThatDifferByASpace() throws Exception {
        String spaced = "CN=Rossi\\, Mario," + PEOPLE;
        String plain = "CN=Rossi\\,Mario," + PEOPLE;
        domain.user(spaced, 501, 1501, "rossi.spaced", 0x200, Map.of());
        domain.user(plain, 502, 1502, "rossi.plain", 0x200, Map.of());
        domain.group("CN=grp-spaced," + GROUPS, 511, 1511, "grp-spaced", GLOBAL_SECURITY, List.of(spaced));
        domain.group("CN=grp-plain," + GROUPS, 512, 1512, "grp-plain", GLOBAL_SECURITY, List.of(plain));
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-spaced")).containsExactly("rossi.spaced");
        assertThat(run.members("grp-plain")).containsExactly("rossi.plain");
        assertThat(run.result().coverage()).allSatisfy(c -> assertThat(c.status()).isEqualTo(CoverageStatus.COMPLETE));
        // The names alone are enough: the directory need not be asked.
        assertThat(run(connector(Map.of("max-lookups", "0"))).members("grp-spaced")).containsExactly("rossi.spaced");
    }

    @Test
    @DisplayName("names that case folding cannot tell apart are two names")
    void namesThatFoldTogether() throws Exception {
        String kelvin = "CN=\u212Aarl," + PEOPLE;
        String latin = "CN=karl," + PEOPLE;
        domain.user(kelvin, 501, 1501, "karl.kelvin", 0x200, Map.of());
        domain.user(latin, 502, 1502, "karl.latin", 0x200, Map.of());
        domain.group("CN=grp-kelvin," + GROUPS, 511, 1511, "grp-kelvin", GLOBAL_SECURITY, List.of(kelvin));
        domain.group("CN=grp-latin," + GROUPS, 512, 1512, "grp-latin", GLOBAL_SECURITY, List.of(latin));
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-kelvin")).containsExactly("karl.kelvin");
        assertThat(run.members("grp-latin")).containsExactly("karl.latin");
        // The names alone are enough: the directory need not be asked.
        run = run(connector(Map.of("max-lookups", "0")));
        assertThat(run.members("grp-kelvin")).containsExactly("karl.kelvin");
        assertThat(run.members("grp-latin")).containsExactly("karl.latin");
        assertThat(status(run, "ad.member-of")).isEqualTo(CoverageStatus.COMPLETE);
    }

    @Test
    @DisplayName("a contact whose name folds onto that of a user is not that user: the contact is the member, not the account")
    void contactThatFoldsOntoAUser() throws Exception {
        String contact = "CN=\u212Aarl," + PEOPLE;
        domain.put(contact, Map.of("objectClass", List.of("top", "contact"), "objectGUID", List.of(FakeDirectory.guidBytes(501))));
        domain.user("CN=karl," + PEOPLE, 502, 1502, "karl.latin", 0x200, Map.of());
        domain.group("CN=grp-contact," + GROUPS, 511, 1511, "grp-contact", GLOBAL_SECURITY, List.of(contact));
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-contact")).as("no observed object").containsExactly("?" + AdValues.guid(FakeDirectory.guidBytes(501)));
        assertThat(status(run, "ad.member-of")).isEqualTo(CoverageStatus.COMPLETE);
        // A value written in another case names the account all the same: that is for the directory to say.
        domain.group("CN=grp-upper," + GROUPS, 512, 1512, "grp-upper", GLOBAL_SECURITY, List.of("CN=KARL," + PEOPLE));
        assertThat(run(connector(Map.of())).members("grp-upper")).containsExactly("karl.latin");
    }

    // --- Denied reads: the directory answers them as absences ------------------------------------

    static CoverageStatus status(Run run, String type) {
        return run.result().coverage().stream().filter(c -> c.type().value().equals(type)).findFirst().orElseThrow().status();
    }

    /** Asserts which types lost completeness, all the others keeping it, and the problem that says why. */
    static void assertPartial(Run run, String code, long occurrences, String... types) {
        assertThat(run.result().coverage()).allSatisfy(c -> assertThat(c.status()).as(c.type().value())
                .isEqualTo(List.of(types).contains(c.type().value()) ? CoverageStatus.PARTIAL : CoverageStatus.COMPLETE));
        assertThat(run.result().problems()).anySatisfy(p -> {
            assertThat(p.code()).isEqualTo("active-directory.unreadable." + code);
            assertThat(p.errorClass()).isEqualTo(ErrorClass.AUTHORIZATION);
            assertThat(p.occurrences()).isEqualTo(occurrences);
        });
    }

    static final String[] ALL_TYPES = {"ad.user", "ad.computer", "ad.group", "ad.organizational-unit", "ad.member-of", "ad.primary-group"};

    @Test
    @DisplayName("a group whose members may not be read is not an empty group: the membership type is partial and the group is named")
    void unreadableMembers() throws Exception {
        domain.deny(TELLERS, "member");
        Run run = run(connector(Map.of()));
        assertThat(run.members("grp-tellers")).isEmpty();
        assertThat(run.members("grp-branch-staff")).hasSize(3);
        assertPartial(run, "members", 1, "ad.member-of");
        assertThat(run.result().problems()).singleElement().satisfies(p -> assertThat(p.locator().orElseThrow().value())
                .isEqualTo("ldap:objectGUID=" + run.id("grp-tellers")));
    }

    @Test
    @DisplayName("an empty group whose members may not be read is just as unknown: the directory answers both alike")
    void unreadableEmptyGroup() throws Exception {
        domain.deny(ORPHAN, "member");
        assertPartial(run(connector(Map.of())), "members", 1, "ad.member-of");
    }

    @Test
    @DisplayName("without a descriptor, a token or a schema nothing absent is proven; a returned list needs no proof")
    void noProof() throws Exception {
        domain.entries.get(FakeDirectory.norm(ORPHAN)).remove("ntsecuritydescriptor");
        Run run = run(connector(Map.of()));
        assertPartial(run, "members", 1, "ad.member-of", "ad.group");
        assertThat(run.members("grp-tellers")).hasSize(2);

        domain();
        domain.entries.get(FakeDirectory.norm(TELLERS)).remove("ntsecuritydescriptor");
        run = run(connector(Map.of()));
        assertPartial(run, "admin-count", 1, "ad.group");
        assertThat(run.members("grp-tellers")).hasSize(2);

        domain();
        domain.token = List.of();
        assertThat(status(run(connector(Map.of())), "ad.member-of")).isEqualTo(CoverageStatus.PARTIAL);

        domain();
        domain.schemaFailure = FakeDirectory.failure(ErrorClass.AUTHORIZATION, "active-directory.permission-denied");
        assertThat(status(run(connector(Map.of())), "ad.member-of")).isEqualTo(CoverageStatus.PARTIAL);

        domain();
        domain.schemaFailure = FakeDirectory.failure(ErrorClass.UNAVAILABLE, "active-directory.unavailable");
        assertThatThrownBy(() -> run(connector(Map.of()))).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.errorClass()).isEqualTo(ErrorClass.UNAVAILABLE));
    }

    @Test
    @DisplayName("an account whose primary group may not be read makes the accounts and the primary groups partial")
    void unreadablePrimaryGroup() throws Exception {
        domain.deny(ALICE, "primaryGroupID");
        Run run = run(connector(Map.of()));
        assertPartial(run, "primary-group", 1, "ad.user", "ad.primary-group");
        assertThat(run.byName("alice.rossi").facts().values()).doesNotContainKey("primary_group_id");
    }

    @Test
    @DisplayName("facts every object has, or proven readable, decide completeness: a missing one is reported, never invented")
    void unreadableAttributes() throws Exception {
        for (var c : Map.of("userAccountControl", "user-account-control", "sAMAccountName", "sam-account-name",
                "employeeID", "employee-id", "employeeNumber", "employee-number", "userPrincipalName", "user-principal-name",
                "adminCount", "admin-count", "objectSid", "object-sid").entrySet()) {
            domain();
            domain.deny(BOB, c.getKey());
            domain.deny(CAROL, c.getKey());
            assertPartial(run(connector(Map.of())), c.getValue(), 2, "ad.user");
        }
        domain();
        domain.deny(BOB, "userAccountControl");
        assertThat(run(connector(Map.of())).byName("bob.bianchi").facts().values()).doesNotContainKeys("account_disabled", "user_account_control");
        domain();
        domain.deny(TELLERS, "groupType");
        assertPartial(run(connector(Map.of())), "group-type", 1, "ad.group");
        domain();
        domain.deny(WS, "dNSHostName");
        assertPartial(run(connector(Map.of())), "dns-host-name", 1, "ad.computer");
    }

    @Test
    @DisplayName("a service principal name that may not be read is unknown, not false")
    void unreadableServicePrincipalName() throws Exception {
        domain.deny(READER, "servicePrincipalName");
        Run run = run(connector(Map.of()));
        assertPartial(run, "service-principal-name", 1, "ad.user");
        assertThat(run.byName("svc-idv-read").facts().values()).doesNotContainKey("has_service_principal_name");
        assertThat(run.byName("alice.rossi").facts().values()).containsEntry("has_service_principal_name", "false");
    }

    @Test
    @DisplayName("an object of which nothing may be read could be anything: every type of the subtree is partial")
    void unreadableObject() throws Exception {
        domain.denyAll(CAROL);
        domain.group(BRANCH, 201, 1201, "grp-branch-staff", UNIVERSAL_DISTRIBUTION, List.of(TELLERS, WS));
        Run run = run(connector(Map.of()));
        assertPartial(run, "object", 1, ALL_TYPES);
        assertThat(run.objects()).noneSatisfy(o -> assertThat(o.object().nativeId().value()).isEqualTo(AdValues.guid(FakeDirectory.guidBytes(103))));
    }

    @Test
    @DisplayName("a container whose children may not be listed may hold anything: every type of the subtree is partial")
    void unlistableContainer() throws Exception {
        domain.denyList("OU=Computers," + ROOT);
        domain.group(BRANCH, 201, 1201, "grp-branch-staff", UNIVERSAL_DISTRIBUTION, List.of(TELLERS, CAROL));
        assertPartial(run(connector(Map.of())), "children", 1, ALL_TYPES);

        domain();
        String container = "CN=Shared," + ROOT;
        domain.put(container, Map.of("objectClass", List.of("top", "container"), "objectGUID", List.of(FakeDirectory.guidBytes(6))));
        assertThat(run(connector(Map.of())).result().coverage()).allSatisfy(c -> assertThat(c.status()).isEqualTo(CoverageStatus.COMPLETE));
        domain.denyList(container);
        assertPartial(run(connector(Map.of())), "children", 1, ALL_TYPES);
    }

    @Test
    @DisplayName("a member range that stops being returned is a broken read, not the end of the list")
    void vanishingRange() throws Exception {
        domain.group(BRANCH, 201, 1201, "grp-branch-staff", UNIVERSAL_DISTRIBUTION, List.of(TELLERS, CAROL, WS));
        domain.withheldFromReads = "member";
        Run run = run(connector(Map.of("member-range", "2")));
        assertThat(status(run, "ad.member-of")).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(run.result().problems()).anySatisfy(p -> assertThat(p.code()).isEqualTo("active-directory.invalid-range"));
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
    @DisplayName("A discovery may ask a busy directory again, within its deadline; a health check may not")
    void attempts() throws Exception {
        run(connector(Map.of()));
        assertThat(domain.attempts.again()).as("a minute is left").isTrue();
        connector(Map.of()).health();
        assertThat(domain.attempts.again()).isFalse();
        connector(Map.of()).discoverFull(new DiscoveryRequest(RunId.random(), Instant.now()), new ObservationSink() {
            @Override
            public void object(ObjectObservation o) {
            }

            @Override
            public void relationship(RelationshipObservation r) {
            }
        });
        assertThat(domain.attempts.again()).as("no time is left").isFalse();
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
