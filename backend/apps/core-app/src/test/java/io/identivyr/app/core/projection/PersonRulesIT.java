package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.OU;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.divergent;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.guid;
import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Privileged;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Finding.AccountProblem;
import io.identivyr.governance.Finding.AccountWithoutPerson;
import io.identivyr.governance.Finding.IncompatibleMembership;
import io.identivyr.governance.FindingKey;
import io.identivyr.governance.Rule;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** G06 and G07 (ADR-051 points 17 and 18) on evidence that went through the real store, projection and correlation. */
class PersonRulesIT {

    private static Enterprise listed(Enterprise x) {
        x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()));
        return x;
    }

    /** The outcome of G06 on an account, with its problem or its reasons. */
    private static String orphan(Enterprise x, Evaluation e, String id) {
        Assessment a = x.assessment(e, Rule.G06, x.ad, "ad.user", id);
        return a.outcome() + " " + (a.outcome() == Outcome.VIOLATION
                ? e.findings().stream().filter(f -> f.key().equals(a.key())).map(f -> ((AccountWithoutPerson) f.detail()).problem().name()).findFirst().orElseThrow()
                : String.join(",", codes(a)));
    }

    private static Set<String> codes(Assessment a) {
        return a.reasons().stream().map(Reason::code).collect(Collectors.toCollection(TreeSet::new));
    }

    private static Change change(Evaluation before, Evaluation now, FindingKey key) {
        return Comparison.compare(before.evaluatedAt(), before.findings().stream().map(Open::of).toList(), now).stream()
                .filter(t -> t.key().equals(key)).findFirst().orElseThrow().change();
    }

    private static Enterprise people() {
        Enterprise x = listed(new Enterprise());
        x.employees.put("E8", "active");
        return x.user("known", "E1").user("left", "E2").user("off", "-", "account_disabled", "true").user("none", "-").user("strange", "E99")
                .user("gone", "E8").user("two", "E3", "employee_number", "E6").user("twin1", "E6").user("twin2", "E6")
                .user("svc", "-", "has_service_principal_name", "true").discover();
    }

    @Test
    @DisplayName("G06: every association that the correlation can give, with a trusted rule and with a candidate one")
    void everyAssociation() {
        Enterprise x = people();
        x.employees.remove("E8");
        x.discover();
        for (boolean trusted : List.of(true, false)) {
            x.ruleTrusted = trusted;
            Evaluation e = x.evaluate();
            String person = trusted ? "COMPLIANT held-by-a-person" : "COMPLIANT leads-to-a-person-unconfirmed";
            assertThat(orphan(x, e, "known")).isEqualTo(person);
            assertThat(orphan(x, e, "left")).isEqualTo(person);
            assertThat(orphan(x, e, "off")).isEqualTo("COMPLIANT account-disabled");
            assertThat(orphan(x, e, "none")).isEqualTo("VIOLATION NO_IDENTIFIER");
            assertThat(orphan(x, e, "strange")).isEqualTo("VIOLATION UNKNOWN_PERSON");
            assertThat(orphan(x, e, "gone")).isEqualTo("VIOLATION PERSON_NO_LONGER_IN_HR");
            assertThat(orphan(x, e, "two")).startsWith("NOT_EVALUABLE").contains("association-not-settled", "identifiers-disagree");
            assertThat(orphan(x, e, "twin1")).as("two accounts, one number, one person").isEqualTo("COMPLIANT leads-to-a-person-unconfirmed");
            assertThat(orphan(x, e, "twin2")).isEqualTo("COMPLIANT leads-to-a-person-unconfirmed");
            assertThat(orphan(x, e, "svc")).isEqualTo("VIOLATION NO_IDENTIFIER");
            assertThat(e.findings().stream().filter(f -> f.rule() == Rule.G02).map(f -> f.object().nativeId())).as("it says another thing").containsExactly("svc");
        }
        x.ruleTrusted = true;
        // Without a rule nothing is known about any account: nobody is accused.
        x.ruleEnabled = false;
        Evaluation none = x.evaluate();
        assertThat(orphan(x, none, "none")).startsWith("NOT_EVALUABLE").contains("no-rule-enabled");
        assertThat(none.findings()).noneMatch(f -> f.rule() == Rule.G06);
    }

    @Test
    @DisplayName("G06: the finding closes when the number is written, also without a trusted rule, and opens again as the same one")
    void theLifeOfAnOrphan() {
        Enterprise x = people();
        x.ruleTrusted = false;
        Evaluation first = x.evaluate();
        FindingKey key = FindingKey.of(Rule.G06, new EntityRef(x.ad, "ad.user", "none"), null);
        x.user("none", "E1").discover();
        Evaluation second = x.evaluate();
        assertThat(change(first, second, key)).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(x.assessment(second, Rule.G06, x.ad, "ad.user", "none").evidence()).singleElement().satisfies(p -> {
            assertThat(p.observed().observationId()).isEqualTo(x.lab.object(x.ad, "ad.user", "none").latestObservation().observationId());
            assertThat(p.object().type()).as("no person in the proof").isEqualTo("ad.user");
        });
        x.user("none", "-").discover();
        assertThat(change(second, x.evaluate(), key)).isEqualTo(Change.NEW);
        x.users.remove("none");
        x.discover();
        assertThat(change(first, x.evaluate(), key)).isEqualTo(Change.CLOSED_ABSENT);
        // Declared: with an owner, or as an account that nobody holds.
        x.user("none", "-").discover().owner(x.ad, "ad.user", "", "login-none", "E1");
        assertThat(change(first, x.evaluate(), key)).isEqualTo(Change.CLOSED_COMPLIANT);
        x.owners.clear();
        x.owner(x.ad, "ad.user", "", "login-none", "E2");
        Evaluation left = x.evaluate();
        assertThat(change(first, left, key)).isEqualTo(Change.CHANGED);
        assertThat(left.findings()).filteredOn(f -> f.key().equals(key)).singleElement().satisfies(f -> assertThat(f.detail())
                .isEqualTo(new AccountWithoutPerson(AccountProblem.OWNER_TERMINATED, Optional.of(new EntityRef(x.hr, "hr.employee", "E2")))));
    }

    @Test
    @DisplayName("G06: HR or a directory that is partial, failed, old or another one makes no orphan and closes none")
    void weakEvidence() {
        for (String how : List.of("hr partial", "hr failed", "ad partial", "ad failed", "old", "another HR", "another domain", "HR of someone else", "domain of someone else")) {
            Enterprise x = people();
            if (how.equals("HR of someone else")) {
                x.lab.configure(x.hr, "hr-1", "hr-csv", "hr-file", grant("source", List.of("hr.employee"), List.of()));
                x.discover();
            }
            Evaluation before = x.evaluate();
            assertThat(orphan(x, before, "strange")).isEqualTo("VIOLATION UNKNOWN_PERSON");
            // Somebody who is missing from a reading that is not whole has not left.
            x.employees.remove("E8");
            Run hr = x.hrRun();
            Run ad = x.adRun();
            switch (how) {
                case "hr partial" -> hr.status("source", "hr.employee", CoverageStatus.PARTIAL).publish();
                case "hr failed" -> hr.fail();
                case "ad partial" -> {
                    hr.publish();
                    ad.status(OU, "ad.user", CoverageStatus.PARTIAL).publish();
                }
                case "ad failed" -> {
                    hr.publish();
                    ad.fail();
                }
                case "old" -> x.lab.advance(Duration.ofDays(30));
                case "another HR" -> x.lab.configure(x.hr, "hr-2", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
                case "HR of someone else" -> refused(x, hr, x.hr);
                case "domain of someone else" -> refused(x, ad, x.ad);
                default -> x.lab.configure(x.ad, "ad-2", "active-directory", "dom-2", grant(OU, List.of("ad.user", "ad.computer", "ad.group"), List.of()));
            }
            x.lab.advance(Duration.ofMinutes(5));
            Evaluation now = x.evaluate();
            for (String id : List.of("none", "strange", "gone")) {
                assertThat(orphan(x, now, id)).as(how + " " + id).startsWith("NOT_EVALUABLE");
            }
            if (how.startsWith("hr")) {
                assertThat(orphan(x, now, "strange")).as("the number may be of somebody who was not read").contains("association-not-settled");
            }
            assertThat(change(before, now, FindingKey.of(Rule.G06, new EntityRef(x.ad, "ad.user", "none"), null))).as(how).isEqualTo(Change.NOT_VERIFIABLE);
            assertThat(now.findings()).as(how).noneMatch(f -> f.rule() == Rule.G06).anyMatch(f -> f.rule() == Rule.G05 && f.object().nativeId().equals("G06"));
        }
    }

    /** The source answers with another identity than the configured one: nothing it said before can be trusted now. */
    private static void refused(Enterprise x, Run run, String source) {
        run.identity = "another-one";
        assertThat(run.publish()).isEqualTo("REJECTED");
        assertThat(x.lab.source(source).identityConfidence()).isEqualTo(IdentityConfidence.CONFLICTS_WITH_CONFIGURATION);
    }

    // --- G07 --------------------------------------------------------------------------------------------------------------

    /** {@code admins} has ann, and team, which has eve; {@code everybody} is the primary group. Ann is E1, bob E2, eve E3. */
    static final class Company {
        final Privileged p;
        final Map<String, String> numbers = new TreeMap<>(Map.of("ann", "E1", "bob", "E2", "eve", "E3"));
        String disabled = "";

        Company() {
            this(new Enterprise());
        }

        Company(Enterprise x) {
            p = new Privileged(x);
            p.x.incompatibleGroups = List.of(pair("sod", "admins", "team"));
        }

        Map<String, Object> pair(String id, String one, String other) {
            return Map.of("id", id, "groups", List.of(Map.of("source", p.x.ad, "name", one), Map.of("source", p.x.ad, "name", other)), "reason", "r", "approvedBy", "a");
        }

        Run run() {
            Run run = p.run("0.2.0");
            // The run holds the accounts without a number: here they have one.
            run.objects.removeIf(o -> o.object().type().value().equals("ad.user"));
            numbers.forEach((name, number) -> run.observed(OU, "ad.user", guid(name), Enterprise.with(Map.of("sam_account_name", name,
                    "account_disabled", Boolean.toString(name.equals(disabled)), "has_service_principal_name", "false"), "employee_id", number)));
            run.observed(OU, "ad.group", guid("everybody"), Map.of("sam_account_name", "Everybody"));
            return run;
        }

        Evaluation read(Run run) {
            run.publish();
            p.x.lab.advance(Duration.ofMinutes(5));
            return p.x.evaluate();
        }

        Assessment of(Evaluation e, String employee) {
            return p.x.assessment(e, Rule.G07, p.x.hr, "hr.employee", employee);
        }

        List<String> found(Evaluation e) {
            return e.findings().stream().filter(f -> f.rule() == Rule.G07).map(f -> f.object().nativeId()).toList();
        }
    }

    @Test
    @DisplayName("G07: nested groups and the primary group count, and the finding names the person, the groups and the accounts")
    void nestedAndPrimary() {
        Company c = new Company();
        Evaluation e = c.read(c.run());
        assertThat(c.found(e)).containsExactly("E3");
        Finding f = e.findings().stream().filter(x -> x.rule() == Rule.G07).findFirst().orElseThrow();
        assertThat(((IncompatibleMembership) f.detail()).memberships()).extracting(m -> m.group().nativeId() + " " + m.account().nativeId())
                .containsExactly(guid("admins") + " " + guid("eve"), guid("team") + " " + guid("eve"));
        assertThat(codes(c.of(e, "E1"))).containsExactly("not-in-both-groups");
        assertThat(c.of(e, "E2").outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(e.findings()).noneMatch(x -> x.rule() == Rule.G05 && x.object().nativeId().equals("G07"));

        c.p.x.incompatibleGroups = List.of(c.pair("sod", "admins", "team"), c.pair("wide", "ADMINS", "Everybody"));
        e = c.p.x.evaluate();
        assertThat(c.found(e)).containsExactlyInAnyOrder("E1", "E3", "E3");
        // Whoever left and still has the account is in both groups too.
        assertThat(c.of(e, "E2").outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    @Test
    @DisplayName("G07: removed, disabled, moved, hidden, unconfirmed: each closes the finding only if it is proved")
    void theLifeOfAConflict() {
        Company c = new Company();
        Evaluation first = c.read(c.run());
        FindingKey key = first.findings().stream().filter(f -> f.rule() == Rule.G07).findFirst().orElseThrow().key();
        assertThat(change(first, c.read(c.run().status(OU, "ad.member-of", CoverageStatus.PARTIAL)), key)).as("a list was not read whole").isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(change(first, c.read(c.run().status(OU, "ad.user", CoverageStatus.PARTIAL)), key)).as("accounts not read whole").isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(change(first, c.read(c.run()), key)).isEqualTo(Change.UNCHANGED);
        c.p.x.ruleTrusted = false;
        Evaluation candidate = c.p.x.evaluate();
        assertThat(change(first, candidate, key)).as("no association is confirmed").isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(codes(c.of(candidate, "E3"))).containsExactly("association-not-settled");
        assertThat(c.of(candidate, "E2").outcome()).as("in no group with any account that may be theirs").isEqualTo(Outcome.COMPLIANT);
        c.p.x.ruleTrusted = true;
        // Another account with the same number: neither is definitive any more, and nothing closes.
        c.numbers.put("eve2", "E3");
        assertThat(change(first, c.read(c.run()), key)).isEqualTo(Change.NOT_VERIFIABLE);
        c.numbers.remove("eve2");
        // Without its number, or with one of nobody, the account may be anybody's. It is still in both groups.
        for (String number : List.of("-", "E99")) {
            c.numbers.put("eve", number);
            Evaluation whose = c.read(c.run());
            assertThat(change(first, whose, key)).as(number).isEqualTo(Change.NOT_VERIFIABLE);
            assertThat(codes(c.of(whose, "E3"))).containsExactly("association-not-settled");
            c.p.x.owner(c.p.x.ad, "ad.user", "", "eve", "E1");
            assertThat(change(first, c.p.x.evaluate(), key)).as("somebody answers for it").isEqualTo(Change.CLOSED_COMPLIANT);
            c.p.x.owners.clear();
        }
        // Moved to where nobody reads: the group still names the account.
        c.numbers.remove("eve");
        Evaluation moved = c.read(c.run());
        assertThat(change(first, moved, key)).isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(codes(c.of(moved, "E3"))).containsExactly("member-not-observed");
        c.numbers.put("eve", "E3");
        c.disabled = "eve";
        assertThat(change(first, c.read(c.run()), key)).isEqualTo(Change.CLOSED_COMPLIANT);
        c.disabled = "";
        Run left = c.run();
        left.relationships.removeIf(r -> r.from().nativeId().value().equals(guid("eve")) && r.type().value().equals("ad.member-of"));
        Evaluation out = c.read(left);
        assertThat(change(first, out, key)).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(change(out, c.read(c.run()), key)).isEqualTo(Change.NEW);
    }

    @Test
    @DisplayName("G07: an account about which nothing can be concluded may be anybody's, also of who has no account")
    void anybodysAccounts() {
        Company c = new Company();
        Enterprise x = c.p.x;
        assertThat(codes(c.of(c.read(c.run()), "E6"))).containsExactly("not-in-both-groups");
        x.ruleEnabled = false;
        assertThat(codes(c.of(x.evaluate(), "E6"))).containsExactly("association-not-settled");
        // Nothing was concluded from their numbers, so who answers for them does not say whose they are.
        c.numbers.keySet().forEach(name -> x.owner(x.ad, "ad.user", "", name, "E1"));
        assertThat(codes(c.of(x.evaluate(), "E6"))).containsExactly("association-not-settled");
    }

    @Test
    @DisplayName("The other rules answer the same with and without the two parts, down to the digests of the memberships")
    void theOtherRulesDoNotChange() {
        Enterprise x = divergent().user("none", "-").discover();
        Evaluation without = x.evaluate();
        Evaluation with = listed(x).evaluate();
        assertThat(older(with)).isEqualTo(older(without));
        assertThat(without.assessments()).noneMatch(a -> a.rule().compareTo(Rule.G05) > 0 || a.object().nativeId().matches("G0[67]"));

        Company c = new Company();
        List<Object> pairs = c.p.x.incompatibleGroups;
        c.p.x.incompatibleGroups = null;
        c.run().publish();
        c.p.x.lab.advance(Duration.ofMinutes(5));
        Evaluation before = c.p.evaluate();
        c.p.x.incompatibleGroups = pairs;
        Evaluation after = c.p.evaluate();
        assertThat(older(after)).isEqualTo(older(before));
        assertThat(Privileged.outcomes(after)).containsValue("VIOLATION");
    }

    private static List<Object> older(Evaluation e) {
        return List.of(e.findings().stream().filter(f -> f.rule().compareTo(Rule.G05) <= 0 && !f.object().nativeId().matches("G0[67]")).toList(),
                e.assessments().stream().filter(a -> a.rule().compareTo(Rule.G05) <= 0 && !a.object().nativeId().matches("G0[67]")).toList());
    }
}
