package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Finding.NoValidOwner;
import io.identivyr.governance.Finding.PersonalRoleWithoutPerson;
import io.identivyr.governance.Observed.Standing;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Who is declared to answer for every identity that G02 looks at (FR-028). It joins an evaluation, its facts and its
 * declarations, and judges nothing: every outcome is the one of the evaluation. A declaration says who answers, and
 * nobody verified it.
 *
 * @param entries one for every object of G02, in the order of the facts
 * @param withoutIdentity what is declared about an identity that no entry has
 */
public record OwnerRegister(List<SourceReading> sources, List<Entry> entries, List<Declared> withoutIdentity) {

    /** What the observation says about who uses an identity. It never says that a person does not. */
    public enum Nature {
        /** By its native type: a service account of Kubernetes, a computer. */
        NON_HUMAN,
        /** A directory user with a service principal name. */
        SERVICE_INDICATED,
        /** A directory user of which it was not observed whether it has one. */
        SERVICE_NOT_KNOWN,
        /** A PostgreSQL role: a person or a program may use it. */
        NOT_KNOWN
    }

    /**
     * @param name as observed; empty if it was not
     * @param outcome of G02, unchanged; empty if the declarations disable the rule
     * @param reasons of G02, unchanged, and none for a violation: {@code problem} says what is wrong
     * @param acceptedUntil the end of the exception that covers the violation now: it is still one
     * @param owner the declared one, whatever the outcome
     * @param person whose login role the declarations say this is, whatever the outcome; never together with {@code owner}
     */
    public record Entry(EntityRef ref, String namespace, String name, Nature nature, Observed observed, Optional<Outcome> outcome,
            Set<Reason> reasons, Optional<Enum<?>> problem, Optional<Instant> acceptedUntil, Optional<EntityRef> owner,
            Optional<EntityRef> person) {
        public Entry {
            reasons = Collections.unmodifiableSet(new TreeSet<>(reasons));
        }
    }

    public enum Reading {
        /** Every partition read for these types is complete, eligible and fresh. It says nothing about what is outside them. */
        COMPLETE,
        NOT_COMPLETE,
        /** No run ever covered these types. */
        NEVER_READ
    }

    /**
     * How a source was read for this register.
     *
     * @param problems why the reading is not complete; the same that G05 reports for G02, also if the rule is disabled
     * @param notEvaluable how many entries could not be evaluated, by reason code; an entry counts once per reason
     */
    public record SourceReading(String source, List<String> types, Reading reading, Set<Reason> problems,
            SortedMap<String, Integer> notEvaluable) {
        public SourceReading {
            types = List.copyOf(types);
            problems = Collections.unmodifiableSet(new TreeSet<>(problems));
            notEvaluable = Collections.unmodifiableSortedMap(new TreeMap<>(notEvaluable));
        }
    }

    public enum Unmatched {
        /** A directory user with this name has no service principal name, so G02 does not look at it. */
        ACCOUNT_WITHOUT_SERVICE_INDICATION,
        /** No object is known to have the name, but one was observed without its name: it may be this one. */
        NAME_NOT_OBSERVED,
        /** No object has the name, and what is read was not read completely: it may exist. */
        SOURCE_NOT_COMPLETELY_READ,
        /** No object has the name in what is read, which was read completely. It may exist outside it. */
        NOT_IN_THE_PERIMETER_READ
    }

    /**
     * @param owner empty for a name in {@code personalRoles}
     * @param person whose role a name in {@code personalRoles} is, if the document says it
     * @param standing of the account that has the name, if there is one
     */
    public record Declared(String source, String type, String namespace, String name, Optional<EntityRef> owner, Optional<EntityRef> person, Unmatched why,
            Optional<Standing> standing) {
    }

    /** Whether a person can be asked about. */
    public enum PersonKnown {
        /** HR has or had a record, or the declarations name the person. */
        YES,
        /** Neither, and the HR records were read completely. */
        NO,
        /** Neither, and the HR records were not read completely: nothing says that the person does not exist. */
        NOT_ESTABLISHED
    }

    public OwnerRegister {
        sources = List.copyOf(sources);
        entries = List.copyOf(entries);
        withoutIdentity = List.copyOf(withoutIdentity);
    }

    /**
     * @param evaluation of these declarations and these facts
     * @throws IllegalArgumentException if it is of others
     */
    public static OwnerRegister of(Declarations declared, Facts facts, Evaluation evaluation) {
        if (!evaluation.declarationsDigest().equals(declared.digest()) || !evaluation.evaluatedAt().equals(facts.evaluatedAt())
                || !evaluation.epochs().equals(facts.epochs())) {
            throw new IllegalArgumentException("the evaluation is not of these declarations and facts");
        }
        List<Entry> entries = entries(declared, facts, evaluation);
        return new OwnerRegister(sources(declared, facts, entries), entries, withoutIdentity(declared, facts, entries));
    }

    /** The part a person is declared to answer for, with the login roles that are declared to be theirs. The sources stay: they say what may be missing from it. */
    public OwnerRegister answeredBy(String person) {
        return new OwnerRegister(sources, entries.stream().filter(e -> is(e.owner(), person) || is(e.person(), person)).toList(),
                withoutIdentity.stream().filter(d -> is(d.owner(), person) || is(d.person(), person)).toList());
    }

    private static boolean is(Optional<EntityRef> owner, String person) {
        return owner.filter(o -> o.nativeId().equals(person)).isPresent();
    }

    public static PersonKnown known(Declarations declared, Facts facts, String person) {
        if (facts.people().stream().anyMatch(p -> p.ref().nativeId().equals(person))
                || declared.owners().values().stream().anyMatch(o -> o.nativeId().equals(person))
                || declared.databaseServers().stream().flatMap(s -> declared.personalRoles(s).values().stream()).anyMatch(p -> is(p, person))) {
            return PersonKnown.YES;
        }
        return reading(facts, declared.people(), List.of(Declarations.PERSON), List.of()).reading() == Reading.COMPLETE
                ? PersonKnown.NO : PersonKnown.NOT_ESTABLISHED;
    }

    // --- Entries ------------------------------------------------------------------------------------------

    private static List<Entry> entries(Declarations declared, Facts facts, Evaluation evaluation) {
        Map<EntityRef, Assessment> assessments = new HashMap<>();
        evaluation.assessments().stream().filter(a -> a.rule() == Rule.G02).forEach(a -> assessments.put(a.object(), a));
        Map<EntityRef, Finding> findings = new HashMap<>();
        evaluation.findings().stream().filter(f -> f.rule() == Rule.G02).forEach(f -> findings.put(f.object(), f));
        boolean enabled = declared.enabled(Rule.G02);
        List<Entry> out = new ArrayList<>();
        for (NonHuman n : facts.nonHumans()) {
            out.add(entry(n.ref(), n.namespace(), n.name(), nature(n), n.observed(), declared.owner(n.ref(), n.namespace(), n.name()), Optional.empty(),
                    enabled, assessments.remove(n.ref()), findings.get(n.ref())));
        }
        for (LoginRole r : facts.loginRoles()) {
            out.add(entry(r.ref(), "", r.name(), Nature.NOT_KNOWN, r.observed(), declared.owner(r.ref(), "", r.name()),
                    declared.personOf(r.ref(), r.name()), enabled, assessments.remove(r.ref()), findings.get(r.ref())));
        }
        if (!assessments.isEmpty()) {
            throw new IllegalArgumentException("G02 judged an object that is not in the facts");
        }
        return out;
    }

    private static Entry entry(EntityRef ref, String namespace, String name, Nature nature, Observed observed, EntityRef owner,
            Optional<EntityRef> person, boolean enabled, Assessment a, Finding f) {
        if (enabled != (a != null)) {
            throw new IllegalArgumentException("an object of the facts has no answer of G02, or one that nobody asked for");
        }
        Set<Reason> reasons = enabled ? a.reasons() : Set.of(Reason.of(GovernanceRules.DISABLED));
        Optional<Finding> finding = Optional.ofNullable(f);
        return new Entry(ref, namespace, name, nature, observed, Optional.ofNullable(a).map(Assessment::outcome), reasons,
                finding.map(OwnerRegister::problem),
                finding.flatMap(Finding::acceptance).map(Declarations.Acceptance::expiresAt), Optional.ofNullable(owner), person);
    }

    private static Enum<?> problem(Finding f) {
        return f.detail() instanceof PersonalRoleWithoutPerson d ? d.problem() : ((NoValidOwner) f.detail()).problem();
    }

    private static Nature nature(NonHuman n) {
        if (!n.ref().type().equals(Declarations.USER)) {
            return Nature.NON_HUMAN;
        }
        // The core names the value it did not find; an account that says "true" has no such reason.
        return n.observed().reasons().contains(new Reason("fact-not-observed", "has_service_principal_name"))
                ? Nature.SERVICE_NOT_KNOWN : Nature.SERVICE_INDICATED;
    }

    // --- Sources ------------------------------------------------------------------------------------------

    private static List<SourceReading> sources(Declarations declared, Facts facts, List<Entry> entries) {
        SortedMap<String, List<String>> types = new TreeMap<>();
        types.put(declared.people(), List.of(Declarations.PERSON));
        declared.directories().forEach(d -> types.put(d, List.of(Declarations.USER, Declarations.COMPUTER)));
        declared.clusters().forEach(c -> types.put(c, List.of(Declarations.SERVICE_ACCOUNT)));
        declared.databaseServers().forEach(s -> types.put(s, List.of(Declarations.DATABASE_ROLE)));
        List<SourceReading> out = new ArrayList<>();
        types.forEach((source, t) -> out.add(reading(facts, source, t, entries)));
        return out;
    }

    /** The same demand as the control of G02: every type in every partition that has the first one. */
    private static SourceReading reading(Facts facts, String source, List<String> types, Collection<Entry> entries) {
        List<Coverage> covered = facts.coverage().stream().filter(c -> c.source().equals(source) && types.contains(c.type())).toList();
        Set<String> partitions = new TreeSet<>();
        covered.stream().filter(c -> c.type().equals(types.getFirst())).forEach(c -> partitions.add(c.partition()));
        Set<Reason> problems = new TreeSet<>();
        if (partitions.isEmpty()) {
            problems.add(new Reason("coverage-not-reported", source + "/" + types.getFirst()));
        }
        for (String partition : partitions) {
            for (String type : types) {
                List<Coverage> one = covered.stream().filter(c -> c.partition().equals(partition) && c.type().equals(type)).toList();
                if (one.isEmpty()) {
                    problems.add(new Reason("coverage-not-reported", source + "/" + partition + "/" + type));
                }
                one.forEach(c -> {
                    problems.addAll(c.blocking());
                    problems.addAll(c.qualifying());
                });
            }
        }
        SortedMap<String, Integer> notEvaluable = new TreeMap<>();
        entries.stream().filter(e -> e.ref().source().equals(source) && e.outcome().equals(Optional.of(Outcome.NOT_EVALUABLE)))
                .forEach(e -> e.reasons().stream().map(Reason::code).distinct().forEach(code -> notEvaluable.merge(code, 1, Integer::sum)));
        Reading reading = covered.stream().allMatch(c -> c.runId() == null) ? Reading.NEVER_READ
                : problems.isEmpty() ? Reading.COMPLETE : Reading.NOT_COMPLETE;
        return new SourceReading(source, types, reading, problems, notEvaluable);
    }

    // --- Declarations -------------------------------------------------------------------------------------

    private static List<Declared> withoutIdentity(Declarations declared, Facts facts, List<Entry> entries) {
        // By the name the declarations would use for it.
        Set<Declarations.Name> listed = new HashSet<>();
        Set<List<String>> unnamed = new HashSet<>();
        for (Entry e : entries) {
            listed.add(name(declared, e.ref(), e.namespace(), e.name()));
            if (e.name().isEmpty() || e.ref().type().equals(Declarations.SERVICE_ACCOUNT) && e.namespace().isEmpty()) {
                unnamed.add(List.of(e.ref().source(), e.ref().type()));
            }
        }
        Map<Declarations.Name, Standing> accounts = new HashMap<>();
        for (Facts.Account a : facts.accounts()) {
            // Of two accounts with one name, the one that is there now.
            accounts.merge(name(declared, a.ref(), "", a.name()), a.observed().standing(), (x, y) -> x.compareTo(y) <= 0 ? x : y);
            if (a.name().isEmpty()) {
                unnamed.add(List.of(a.ref().source(), a.ref().type()));
            }
        }
        Map<Declarations.Name, Optional<EntityRef>> all = new HashMap<>();
        declared.owners().forEach((n, owner) -> all.put(n, Optional.of(owner)));
        // A name is never in both: the document would be refused.
        Map<Declarations.Name, Optional<EntityRef>> personal = new HashMap<>();
        for (String server : declared.databaseServers()) {
            declared.personalRoles(server).forEach((r, person) -> personal.put(new Declarations.Name(server, Declarations.DATABASE_ROLE, "", r), person));
        }
        personal.keySet().forEach(n -> all.put(n, Optional.empty()));
        Map<List<String>, Reading> readings = new HashMap<>();
        List<Declared> out = new ArrayList<>();
        all.forEach((n, owner) -> {
            if (!listed.contains(n)) {
                Reading reading = readings.computeIfAbsent(List.of(n.source(), n.type()),
                        k -> reading(facts, n.source(), List.of(n.type()), List.of()).reading());
                Unmatched why = accounts.containsKey(n) ? Unmatched.ACCOUNT_WITHOUT_SERVICE_INDICATION
                        : unnamed.contains(List.of(n.source(), n.type())) ? Unmatched.NAME_NOT_OBSERVED
                        : reading != Reading.COMPLETE ? Unmatched.SOURCE_NOT_COMPLETELY_READ
                        : Unmatched.NOT_IN_THE_PERIMETER_READ;
                out.add(new Declared(n.source(), n.type(), n.namespace(), n.name(), owner,
                        personal.getOrDefault(n, Optional.empty()), why, Optional.ofNullable(accounts.get(n))));
            }
        });
        out.sort(Comparator.comparing(Declared::source).thenComparing(Declared::type).thenComparing(Declared::namespace)
                .thenComparing(Declared::name));
        return out;
    }

    private static Declarations.Name name(Declarations declared, EntityRef ref, String namespace, String name) {
        return new Declarations.Name(ref.source(), ref.type(), namespace, declared.fold(ref.source(), name));
    }
}
