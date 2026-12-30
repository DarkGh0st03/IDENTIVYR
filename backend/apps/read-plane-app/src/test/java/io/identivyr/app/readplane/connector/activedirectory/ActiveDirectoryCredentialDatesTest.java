package io.identivyr.app.readplane.connector.activedirectory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The credential-date collection of the Active Directory connector (M7-c, FR-005/066/067/069, FR-033): off by default,
 * and when on it reads the password and account dates as metadata and the last sign-in only of computers, through a
 * separate {@code objectClass=computer} search. Every behaviour is pinned with its opposite, and a negated attribute is
 * told apart from an absent one (the {@code has_service_principal_name} rule).
 */
class ActiveDirectoryCredentialDatesTest {

    static final String ROOT = "OU=IDV-Sample-Bank," + FakeDirectory.NAMING_CONTEXT;
    static final String PEOPLE = "OU=People," + ROOT;
    static final String COMPUTERS = "OU=Computers," + ROOT;
    static final String ALICE = "CN=Alice Rossi," + PEOPLE;
    static final String BOB = "CN=Bob Bianchi," + PEOPLE;
    static final String WS = "CN=WS-0001," + COMPUTERS;
    /** 2025-01-01T00:00:00Z as a Windows FILETIME (100-ns ticks since 1601). */
    static final long FT_DATE = 133801632000000000L;

    FakeDirectory domain;

    @BeforeEach
    void domain() {
        domain = new FakeDirectory();
        domain.ou(ROOT, 1);
        domain.ou(PEOPLE, 2);
        domain.ou(COMPUTERS, 5);
        domain.user("CN=svc-idv-read,OU=Services," + ROOT, 100, 1100, "svc-idv-read", 0x10200,
                Map.of("userPrincipalName", "svc-idv-read@lab.identivyr.test"));
        domain.ou("OU=Services," + ROOT, 4);
        domain.tokenGroups("CN=svc-idv-read,OU=Services," + ROOT, FakeDirectory.DOMAIN_SID + "-513", "S-1-5-32-545");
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

    List<ObjectObservation> run(Map<String, String> settings) throws ConnectorException {
        List<ObjectObservation> objects = new ArrayList<>();
        connector(settings).discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)), new ObservationSink() {
            @Override public void object(ObjectObservation o) {
                objects.add(o);
            }

            @Override public void relationship(RelationshipObservation r) {
            }
        });
        return objects;
    }

    static Map<String, String> facts(List<ObjectObservation> objects, String sam) {
        return objects.stream().filter(o -> sam.equals(o.facts().values().get("sam_account_name"))).findFirst()
                .orElseThrow(() -> new AssertionError(sam)).facts().values();
    }

    void dates(String dn, String pwdLastSet, String accountExpires, String computedExpiry) {
        Map<String, List<Object>> a = domain.entries.get(FakeDirectory.norm(dn));
        if (pwdLastSet != null) {
            a.put("pwdlastset", List.of(pwdLastSet));
        }
        if (accountExpires != null) {
            a.put("accountexpires", List.of(accountExpires));
        }
        if (computedExpiry != null) {
            a.put("msds-userpasswordexpirytimecomputed", List.of(computedExpiry));
        }
    }

    // --- Off by default -------------------------------------------------------------------------

    @Test
    void offByDefaultTheDatesAreNotReadAndNoFactIsEmitted() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, Long.toString(FT_DATE), "0", Long.toString(FT_DATE));
        domain.computer(WS, 104, 1104, "WS-0001$");
        List<ObjectObservation> objects = run(Map.of());
        assertThat(facts(objects, "alice.rossi")).doesNotContainKeys("sign_in_key_changed_at", "sign_in_key_expires_at", "account_expires_at");
        assertThat(facts(objects, "WS-0001$")).doesNotContainKey("last_sign_in_at");
        // The off setting stops the reading too, not only the saving (R6): neither the date attributes nor the computer search.
        assertThat(domain.requested).doesNotContain("pwdLastSet", "accountExpires", "msDS-UserPasswordExpiryTimeComputed", "lastLogonTimestamp");
        assertThat(domain.searches).noneMatch(s -> s.filter().equals("(objectClass=computer)"));
    }

    @Test
    void anInvalidSettingIsRefused() {
        assertThatThrownBy(() -> connector(Map.of("collect-account-dates", "yes")))
                .isInstanceOf(ConnectorException.class)
                .hasMessageContaining("setting.invalid-collect-account-dates");
    }

    // --- Password and account dates -------------------------------------------------------------

    @Test
    void onTheUserPasswordAndAccountDatesAreMetadata() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, Long.toString(FT_DATE), Long.toString(FT_DATE), Long.toString(FT_DATE));
        Map<String, String> f = facts(run(Map.of("collect-account-dates", "true")), "alice.rossi");
        assertThat(f).containsEntry("sign_in_key_changed_at", AdValues.fileTimeIso(FT_DATE).orElseThrow())
                .containsEntry("account_expires_at", AdValues.fileTimeIso(FT_DATE).orElseThrow())
                .containsEntry("sign_in_key_expires_at", AdValues.fileTimeIso(FT_DATE).orElseThrow());
        assertThat(domain.requested).contains("pwdLastSet", "accountExpires", "msDS-UserPasswordExpiryTimeComputed");
    }

    @Test
    void theComputedPasswordExpiryHasItsClosedTokens() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of()); // never expires
        dates(ALICE, Long.toString(FT_DATE), "0", Long.toString(AdValues.FILETIME_NEVER));
        domain.user(BOB, 102, 1102, "bob.bianchi", 0x200, Map.of()); // must change at next sign-in
        dates(BOB, "0", "0", "0");
        List<ObjectObservation> objects = run(Map.of("collect-account-dates", "true"));
        assertThat(facts(objects, "alice.rossi")).containsEntry("sign_in_key_expires_at", "no-expiry")
                .containsEntry("account_expires_at", "no-expiry")
                .containsEntry("sign_in_key_changed_at", AdValues.fileTimeIso(FT_DATE).orElseThrow());
        assertThat(facts(objects, "bob.bianchi")).containsEntry("sign_in_key_expires_at", "change-at-next-sign-in")
                .containsEntry("sign_in_key_changed_at", "change-at-next-sign-in");
    }

    @Test
    void accountExpiresNeverSentinelAndZeroAreBothNoExpiry() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, Long.toString(FT_DATE), Long.toString(AdValues.FILETIME_NEVER), Long.toString(FT_DATE));
        assertThat(facts(run(Map.of("collect-account-dates", "true")), "alice.rossi")).containsEntry("account_expires_at", "no-expiry");
    }

    // --- Negated vs absent (R1) -----------------------------------------------------------------

    @Test
    void anUnreadableDateLeavesTheFactOutSoItReadsAsNotRead() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, Long.toString(FT_DATE), Long.toString(FT_DATE), Long.toString(FT_DATE));
        domain.deny(ALICE, "pwdLastSet");
        Map<String, String> f = facts(run(Map.of("collect-account-dates", "true")), "alice.rossi");
        assertThat(f).doesNotContainKey("sign_in_key_changed_at"); // not readable -> left out, never a false "no change"
        assertThat(f).containsKey("account_expires_at"); // the readable ones are still there
    }

    // --- Last sign-in: computers only, separate search (C4/R6) ----------------------------------

    @Test
    void lastSignInIsReadOnlyForComputersThroughASeparateSearch() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        domain.entries.get(FakeDirectory.norm(ALICE)).put("lastlogontimestamp", List.of(Long.toString(FT_DATE)));
        domain.computer(WS, 104, 1104, "WS-0001$");
        domain.entries.get(FakeDirectory.norm(WS)).put("lastlogontimestamp", List.of(Long.toString(FT_DATE)));
        List<ObjectObservation> objects = run(Map.of("collect-account-dates", "true"));
        assertThat(facts(objects, "WS-0001$")).containsEntry("last_sign_in_at", AdValues.fileTimeIso(FT_DATE).orElseThrow());
        // A person's last sign-in is never read, even when the attribute has a value: the main scan does not ask for it.
        assertThat(facts(objects, "alice.rossi")).doesNotContainKey("last_sign_in_at");
        assertThat(domain.searches).anyMatch(s -> s.filter().equals("(objectClass=computer)") && s.attributes().contains("lastLogonTimestamp"));
        assertThat(domain.searches).noneMatch(s -> s.filter().equals(ActiveDirectoryConnector.SCAN_FILTER)
                && s.attributes().contains("lastLogonTimestamp"));
    }

    @Test
    void aComputerThatNeverSignedInSaysNever() throws Exception {
        domain.computer(WS, 104, 1104, "WS-0001$");
        domain.entries.get(FakeDirectory.norm(WS)).put("lastlogontimestamp", List.of("0"));
        assertThat(facts(run(Map.of("collect-account-dates", "true")), "WS-0001$")).containsEntry("last_sign_in_at", "never");
    }

    @Test
    void aComputerWithNoLastLogonAttributeSaysNever() throws Exception {
        domain.computer(WS, 104, 1104, "WS-0001$"); // the attribute is readable and absent: never signed in
        assertThat(facts(run(Map.of("collect-account-dates", "true")), "WS-0001$")).containsEntry("last_sign_in_at", "never");
    }

    @Test
    void aComputerWithADeniedLastLogonLeavesTheFactOut() throws Exception {
        domain.computer(WS, 104, 1104, "WS-0001$");
        domain.entries.get(FakeDirectory.norm(WS)).put("lastlogontimestamp", List.of("5"));
        domain.deny(WS, "lastLogonTimestamp");
        assertThat(facts(run(Map.of("collect-account-dates", "true")), "WS-0001$")).doesNotContainKey("last_sign_in_at");
    }

    @Test
    void coverageIsUnchangedWhenTheDatesAreDenied() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, Long.toString(FT_DATE), Long.toString(FT_DATE), Long.toString(FT_DATE));
        DiscoveryOutcome off = all(Map.of());
        for (String a : ActiveDirectoryConnector.DATE_ATTRIBUTES) {
            domain.deny(ALICE, a);
        }
        DiscoveryOutcome on = all(Map.of("collect-account-dates", "true"));
        assertThat(on.coverage()).isEqualTo(off.coverage());
        assertThat(on.problems()).isEqualTo(off.problems());
    }

    @Test
    void aReadableButAbsentStoredDateIsNotSet() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, null, null, Long.toString(FT_DATE)); // pwdLastSet and accountExpires left out, readable (not denied)
        Map<String, String> f = facts(run(Map.of("collect-account-dates", "true")), "alice.rossi");
        assertThat(f).containsEntry("sign_in_key_changed_at", "not-set").containsEntry("account_expires_at", "not-set");
    }

    @Test
    void anAbsentComputedExpiryIsNotObservedNotNotSet() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, Long.toString(FT_DATE), Long.toString(FT_DATE), null); // computed expiry not returned by the server
        assertThat(facts(run(Map.of("collect-account-dates", "true")), "alice.rossi"))
                .containsEntry("sign_in_key_expires_at", "not-observed"); // never not-set: persistence cannot be told
    }

    @Test
    void aPresentButUnreadableDateIsNotObservedNeverNotSetOrNever() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        dates(ALICE, "garbage", "garbage", "garbage");
        domain.computer(WS, 104, 1104, "WS-0001$");
        domain.entries.get(FakeDirectory.norm(WS)).put("lastlogontimestamp", List.of("garbage"));
        List<ObjectObservation> objects = run(Map.of("collect-account-dates", "true"));
        assertThat(facts(objects, "alice.rossi")).containsEntry("sign_in_key_changed_at", "not-observed")
                .containsEntry("sign_in_key_expires_at", "not-observed").containsEntry("account_expires_at", "not-observed");
        assertThat(facts(objects, "WS-0001$")).containsEntry("last_sign_in_at", "not-observed"); // present, not a number: not "never"
    }

    @Test
    void aFailingSeparateSearchDoesNotAbortTheCollection() throws Exception {
        domain.user(ALICE, 101, 1101, "alice.rossi", 0x200, Map.of());
        domain.computer(WS, 104, 1104, "WS-0001$");
        String[] off = go(domain, Map.of());
        String[] on = go(onlySeparateFails(ErrorClass.AUTHORIZATION), Map.of("collect-account-dates", "true"));
        assertThat(on[0]).as("coverage unchanged").isEqualTo(off[0]);
        assertThat(on[1]).as("a Problem is recorded").contains("active-directory.x");
        assertThat(on[2]).contains("WS-0001$").doesNotContain("last_sign_in_at");
        assertThatThrownBy(() -> go(onlySeparateFails(ErrorClass.UNAVAILABLE), Map.of("collect-account-dates", "true")))
                .as("UNAVAILABLE is still fatal, as on the main scan").isInstanceOf(ConnectorException.class);
    }

    // --- helpers for the two review probes above ------------------------------------------------

    DiscoveryOutcome all(Map<String, String> settings) throws ConnectorException {
        List<ObjectObservation> objects = new ArrayList<>();
        DiscoveryResult r = connector(settings).discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)), new ObservationSink() {
            @Override public void object(ObjectObservation o) {
                objects.add(o);
            }

            @Override public void relationship(RelationshipObservation x) {
            }
        });
        return new DiscoveryOutcome(objects, r.coverage().toString(), r.problems().toString());
    }

    record DiscoveryOutcome(List<ObjectObservation> objects, String coverage, String problems) {
    }

    /** A directory that fails only the separate {@code objectClass=computer} search, to isolate defect 3. */
    Directory.Factory onlySeparateFails(ErrorClass c) {
        return attempts -> {
            Directory d = domain.open(attempts);
            return (Directory) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {Directory.class}, (p, m, a) -> {
                if (m.getName().equals("search") && "(objectClass=computer)".equals(a[1])) {
                    throw FakeDirectory.failure(c, "active-directory.x");
                }
                try {
                    return m.invoke(d, a);
                } catch (java.lang.reflect.InvocationTargetException e) {
                    throw e.getCause();
                }
            });
        };
    }

    String[] go(Directory.Factory f, Map<String, String> s) throws ConnectorException {
        List<ObjectObservation> objects = new ArrayList<>();
        DiscoveryResult r = new ActiveDirectoryConnector(configuration(s), Clock.systemUTC(), f).discoverFull(
                new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)), new ObservationSink() {
                    @Override public void object(ObjectObservation o) {
                        objects.add(o);
                    }

                    @Override public void relationship(RelationshipObservation x) {
                    }
                });
        return new String[] {r.coverage().toString(), r.problems().toString(),
                objects.stream().map(o -> o.facts().values().toString()).toList().toString()};
    }
}
