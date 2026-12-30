package io.identivyr.app.core.governance;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.app.core.governance.GovernanceEvaluator.RunInProgress;
import io.identivyr.app.core.governance.OwnersReport.NotDeclared;
import io.identivyr.app.core.governance.OwnersReport.Report;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding.OwnerProblem;
import io.identivyr.governance.Finding.PersonProblem;
import io.identivyr.governance.Observed;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.governance.OwnerRegister;
import io.identivyr.governance.OwnerRegister.Declared;
import io.identivyr.governance.OwnerRegister.Entry;
import io.identivyr.governance.OwnerRegister.Nature;
import io.identivyr.governance.OwnerRegister.Reading;
import io.identivyr.governance.OwnerRegister.SourceReading;
import io.identivyr.governance.OwnerRegister.Unmatched;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** A value of a source cannot be taken for the text around it, whatever the store or the declarations let through. */
class OwnersTextTest {

    @ParameterizedTest
    @ValueSource(strings = {"\n", "\r", "\t", "\u0000", "\u001b", "\u007f", "\u0085", "\u200b", "\u202e", "\u2066", "\u2028", "\u2029", "\u00a0", "\u3000", "\ud800", "\ue000"})
    void whatCannotBeSeenIsShownAsItsCode(String hidden) {
        assertThat(OwnersText.safe("a" + hidden + "b")).isEqualTo("\"a\\u{" + Integer.toHexString(hidden.codePointAt(0)) + "}b\"");
    }

    @Test
    void anOrdinaryNameStaysAsItIsAndAnyOtherIsQuoted() {
        for (String plain : new String[] {"svc-backup", "pc$", "system:kube", "Größe", "日本", "E1042", "a.b_c"}) {
            assertThat(OwnersText.safe(plain)).isEqualTo(plain);
        }
        assertThat(OwnersText.safe("a b")).isEqualTo("\"a b\"");
        assertThat(OwnersText.safe("-")).as("the sign of no owner").isEqualTo("\"-\"");
        assertThat(OwnersText.safe("")).isEqualTo("\"\"");
        assertThat(OwnersText.safe("a/b")).as("not a namespace").isEqualTo("\"a/b\"");
        assertThat(OwnersText.safe("(name not observed)")).isEqualTo("\"(name not observed)\"");
        assertThat(OwnersText.safe("a\"b")).isEqualTo("\"a\\\"b\"");
        assertThat(OwnersText.safe("a\\u{a}b")).as("a name that writes a code itself").isEqualTo("\"a\\\\u{a}b\"");
    }

    // --- The whole text ---------------------------------------------------------------------------------------

    private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");
    private static final EntityRef ANNA = new EntityRef("hr", "hr.employee", "E1");

    private static Reason reason(String code, String detail) {
        return new Reason(code, detail);
    }

    private static Entry entry(String source, String type, String id, String namespace, String name, Nature nature, Standing standing, Outcome outcome,
            OwnerProblem problem, String acceptedUntil, EntityRef owner, Reason... reasons) {
        return entry(source, type, id, namespace, name, nature, standing, outcome, problem, acceptedUntil, owner, null, reasons);
    }

    private static Entry entry(String source, String type, String id, String namespace, String name, Nature nature, Standing standing, Outcome outcome,
            Enum<?> problem, String acceptedUntil, EntityRef owner, EntityRef person, Reason... reasons) {
        Observed observed = new Observed("p", standing, Set.of(), new UUID(0, 1), new UUID(0, 2), NOW.minusSeconds(60),
                standing == Standing.CURRENT ? Age.FRESH : Age.STALE);
        return new Entry(new EntityRef(source, type, id), namespace, name, nature, observed, Optional.ofNullable(outcome), Set.of(reasons),
                Optional.ofNullable(problem), Optional.ofNullable(acceptedUntil).map(Instant::parse), Optional.ofNullable(owner), Optional.ofNullable(person));
    }

    /** Every state of a source, every outcome and every reason for a declaration without an identity, once. */
    private static Report report() {
        String sa = "k8s.service-account";
        List<Entry> entries = List.of(
                entry("k8s", sa, "u1", "a", "good", Nature.NON_HUMAN, Standing.CURRENT, Outcome.COMPLIANT, null, null, ANNA, reason("owner-employed", "")),
                entry("k8s", sa, "u2", "a", "nobody", Nature.NON_HUMAN, Standing.CURRENT, Outcome.VIOLATION, OwnerProblem.NOT_DECLARED, null, null),
                entry("k8s", sa, "u3", "a", "left", Nature.NON_HUMAN, Standing.CURRENT, Outcome.VIOLATION, OwnerProblem.OWNER_TERMINATED,
                        "2027-01-01T00:00:00Z", ANNA),
                entry("k8s", sa, "u4", "a", "unsure", Nature.NON_HUMAN, Standing.UNKNOWN, Outcome.NOT_EVALUABLE, null, null, ANNA,
                        reason("observation-not-current", ""), reason("fact-not-observed", "x")),
                entry("k8s", sa, "u5", "a", "gone", Nature.NON_HUMAN, Standing.NOT_OBSERVED, Outcome.ABSENT, null, null, ANNA, reason("not-observed", "")),
                entry("ad", "ad.computer", "c1", "", "pc$", Nature.NON_HUMAN, Standing.CURRENT, Outcome.NOT_APPLICABLE, null, null, null,
                        reason("no-owner-required", "")),
                entry("pg", "pg.role", "1", "", "readers", Nature.NOT_KNOWN, Standing.CURRENT, Outcome.COMPLIANT, null, null, null,
                        reason("login-not-allowed", "")),
                entry("pg", "pg.role", "2", "", "", Nature.NOT_KNOWN, Standing.CURRENT, null, null, null, null, reason("rule-disabled", "")));
        List<SourceReading> sources = List.of(
                new SourceReading("ad", List.of("ad.user", "ad.computer"), Reading.NEVER_READ, Set.of(reason("coverage-not-reported", "ad/ad.user")), new TreeMap<>()),
                new SourceReading("hr", List.of("hr.employee"), Reading.COMPLETE, Set.of(), new TreeMap<>()),
                new SourceReading("k8s", List.of(sa), Reading.NOT_COMPLETE, Set.of(reason("coverage-partial", "")), new TreeMap<>(Map.of("observation-not-current", 1))));
        List<Declared> without = List.of(
                new Declared("ad", "ad.user", "", "bob", Optional.of(ANNA), Optional.empty(), Unmatched.ACCOUNT_WITHOUT_SERVICE_INDICATION, Optional.of(Standing.QUALIFIED)),
                new Declared("ad", "ad.user", "", "eve", Optional.of(ANNA), Optional.empty(), Unmatched.NAME_NOT_OBSERVED, Optional.empty()),
                new Declared("k8s", sa, "a", "typo", Optional.of(ANNA), Optional.empty(), Unmatched.SOURCE_NOT_COMPLETELY_READ, Optional.empty()),
                new Declared("pg", "pg.role", "", "ann", Optional.empty(), Optional.empty(), Unmatched.NOT_IN_THE_PERIMETER_READ, Optional.empty()));
        OwnerRegister register = new OwnerRegister(sources, entries, without);
        return new Report(new Evaluation(NOW, "r1", "acme", 7, "d1", "c1", Map.of(), List.of(), List.of()), register, register, Optional.empty(),
                List.of(new RunInProgress("hr", new UUID(0, 3), "COMPLETING")), List.of(new NotDeclared("k8s-old", "kubernetes")));
    }

    @Test
    void theTextSaysNeitherMoreNorLessThanTheRegister() {
        String text = OwnersText.of(report());
        assertThat(text.substring(text.indexOf("\nSOURCES"))).isEqualTo("""

                SOURCES
                ad       NEVER READ               coverage-not-reported ad/ad.user
                hr       read completely          a discovery is received and not published yet
                k8s      NOT READ COMPLETELY      coverage-partial; 1 not evaluable: observation-not-current
                k8s-old  NOT IN THE DECLARATIONS  its identities are not in this register (kubernetes)

                ALL IDENTITIES, BY TYPE AND OUTCOME
                ad.computer          not-applicable 1
                k8s.service-account  absent 1, compliant 1, not-evaluable 1, violation 2
                pg.role              compliant 1, not-judged 1

                COUNTED AND NOT LISTED HERE; the JSON format lists them all
                - 1 no longer in the perimeter that is read (absent)
                - 1 ordinary computers, for which nobody has to answer (no-owner-required)
                - 1 PostgreSQL roles that cannot log in (login-not-allowed)

                IDENTITIES: 5
                SOURCE  TYPE                 IDENTITY             ID  ANSWERS  OUTCOME                                           OBSERVATION  LAST OBSERVED
                k8s     k8s.service-account  a/good               u1  E1       owner-employed                                    current      2026-12-24T09:59:00Z fresh
                k8s     k8s.service-account  a/nobody             u2  -        NO VALID OWNER: NOT_DECLARED                      current      2026-12-24T09:59:00Z fresh
                k8s     k8s.service-account  a/left               u3  E1       NO VALID OWNER: OWNER_TERMINATED (accepted until 2027-01-01T00:00:00Z)  current      2026-12-24T09:59:00Z fresh
                k8s     k8s.service-account  a/unsure             u4  E1       NOT EVALUABLE: fact-not-observed x, observation-not-current  unknown      2026-12-24T09:59:00Z stale
                pg      pg.role              (name not observed)  2   -        NOT JUDGED: rule-disabled                         current      2026-12-24T09:59:00Z fresh

                DECLARED, WITH NO IDENTITY ABOVE: 4
                ad   ad.user              bob     E1               the account has no service principal name, so the rule does not look at it (observation: qualified)
                ad   ad.user              eve     E1               not found; an object was observed without its name, and may be this one
                k8s  k8s.service-account  a/typo  E1               not found, and the source was not read completely: it may exist
                pg   pg.role              ann     a person's role  not in the perimeter that is read
                """);
        assertThat(text).startsWith("Who is declared to answer for each identity (owners-report/1)\n"
                + "Evaluated at 2026-12-24T10:00:00Z, declarations acme version 7\n\n- " + String.join("\n- ", OwnersReport.LIMITS) + "\n- "
                + OwnersReport.NO_TRACE + "\n\nSOURCES\n");
    }

    @Test
    void absentObjectsAreListedWithTheirLabelOnlyWithAPerson() {
        // The whole report collapses the absent objects into the counts, so the text never shows the "ABSENT: " label.
        assertThat(OwnersText.of(report())).doesNotContain("ABSENT: ");

        // With a person the list is not collapsed: an absent object that person answers for is shown, with "ABSENT: ".
        Entry absent = entry("k8s", "k8s.service-account", "u5", "a", "gone", Nature.NON_HUMAN, Standing.NOT_OBSERVED,
                Outcome.ABSENT, null, null, ANNA, reason("not-observed", ""));
        OwnerRegister whole = report().whole();
        OwnerRegister shown = new OwnerRegister(whole.sources(), List.of(absent), List.of());
        Report forAnna = new Report(new Evaluation(NOW, "r1", "acme", 7, "d1", "c1", Map.of(), List.of(), List.of()),
                whole, shown, Optional.of("E1"), List.of(), List.of());

        String text = OwnersText.of(forAnna);
        assertThat(text).contains("Only what E1 is declared to answer for");
        assertThat(text).contains("IDENTITIES: 1");
        assertThat(text).contains("ABSENT: not-observed");
        assertThat(text).doesNotContain("COUNTED AND NOT LISTED HERE");
    }

    @Test
    void aRoleThatIsDeclaredToBeAPersonsIsToldApartFromOneThatSomebodyAnswersFor() {
        EntityRef left = new EntityRef("hr", "hr.employee", "E 2");
        List<Entry> entries = List.of(
                entry("pg", "pg.role", "3", "", "anna", Nature.NOT_KNOWN, Standing.CURRENT, Outcome.COMPLIANT, null, null, null, ANNA,
                        reason("declared-person-employed", "")),
                entry("pg", "pg.role", "4", "", "left", Nature.NOT_KNOWN, Standing.CURRENT, Outcome.VIOLATION, PersonProblem.PERSON_TERMINATED,
                        null, null, left),
                entry("pg", "pg.role", "5", "", "app", Nature.NOT_KNOWN, Standing.CURRENT, Outcome.COMPLIANT, null, null, ANNA,
                        reason("owner-employed", "")));
        List<Declared> without = List.of(new Declared("pg", "pg.role", "", "typo", Optional.empty(), Optional.of(left),
                Unmatched.NOT_IN_THE_PERIMETER_READ, Optional.empty()));
        OwnerRegister whole = report().whole();
        Report report = new Report(new Evaluation(NOW, "r1", "acme", 7, "d1", "c1", Map.of(), List.of(), List.of()), whole,
                new OwnerRegister(whole.sources(), entries, without), Optional.of("E1"), List.of(), List.of());
        String text = OwnersText.of(report);
        assertThat(text).contains("Only what E1 is declared to answer for, and the login roles declared to be theirs\n");
        assertThat(text).contains("""
                - a PostgreSQL role is this person's only because the declarations say so; nobody verified it, and it is not a correlation
                - a PostgreSQL role that the declarations call personal without saying whose it is is not here
                - the directory accounts that this person holds are not here, unless the declarations name the person as their owner
                """);
        assertThat(OwnersText.of(report())).doesNotContain(OwnersReport.PERSONAL_ROLES.getFirst());
        assertThat(text.substring(text.indexOf("IDENTITIES: 3")).replaceAll("2026\\S+", "T")).isEqualTo("""
                IDENTITIES: 3
                SOURCE  TYPE     IDENTITY  ID  ANSWERS                    OUTCOME                                OBSERVATION  LAST OBSERVED
                pg      pg.role  anna      3   E1 (declared personal)     declared-person-employed               current      T fresh
                pg      pg.role  left      4   "E 2" (declared personal)  NO SUCH PERSON NOW: PERSON_TERMINATED  current      T fresh
                pg      pg.role  app       5   E1                         owner-employed                         current      T fresh

                DECLARED, WITH NO IDENTITY ABOVE: 1
                pg  pg.role  typo  "E 2" (declared personal)  not in the perimeter that is read
                """);
        Map<String, Object> document = OwnersReport.document(report);
        assertThat(rows(document, "identities", "name", "problem", "declared_owner", "declared_person")).containsExactly("anna null null E1",
                "left PERSON_TERMINATED null E 2", "app null E1 null");
        assertThat(rows(document, "declarations_without_identity", "name", "declared_as", "declared_owner", "declared_person"))
                .containsExactly("typo personal null E 2");
    }

    @Test
    void theJsonSaysTheSame() {
        Map<String, Object> document = OwnersReport.document(report());
        assertThat(rows(document, "sources", "source", "reading", "run_not_published_yet"))
                .containsExactly("ad never-read null", "hr complete completing", "k8s not-complete null");
        assertThat(rows(document, "sources_not_declared", "source", "connector_type")).containsExactly("k8s-old kubernetes");
        assertThat(rows(document, "identities", "id", "nature", "outcome", "problem", "accepted_until", "declared_owner", "observation", "reasons"))
                .containsExactly("u1 non-human compliant null null E1 current [owner-employed]",
                        "u2 non-human violation NOT_DECLARED null null current []",
                        "u3 non-human violation OWNER_TERMINATED 2027-01-01T00:00:00Z E1 current []",
                        "u4 non-human not-evaluable null null E1 unknown [fact-not-observed x, observation-not-current]",
                        "u5 non-human absent null null E1 not-observed [not-observed]",
                        "c1 non-human not-applicable null null null current [no-owner-required]",
                        "1 not-known compliant null null null current [login-not-allowed]",
                        "2 not-known null null null null current [rule-disabled]");
        assertThat(rows(document, "declarations_without_identity", "name", "declared_as", "declared_owner", "reason", "observation"))
                .containsExactly("bob owned E1 account-without-service-indication qualified", "eve owned E1 name-not-observed null",
                        "typo owned E1 source-not-completely-read null", "ann personal null not-in-the-perimeter-read null");
    }

    private static List<String> rows(Map<String, Object> document, String part, String... fields) {
        return ((List<?>) document.get(part)).stream()
                .map(r -> String.join(" ", Stream.of(fields).map(f -> String.valueOf(((Map<?, ?>) r).get(f))).toList())).toList();
    }
}
