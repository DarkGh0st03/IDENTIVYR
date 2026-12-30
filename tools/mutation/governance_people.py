"""Deliberate faults in G06 and G07 (ADR-051 points 17 and 18), for mutate_module.py: module governance."""

FAST = ["io.identivyr.governance.AccountsWithoutPersonTest", "io.identivyr.governance.IncompatibleMembershipsTest",
        "io.identivyr.governance.PersonPartsTest", "io.identivyr.governance.GovernanceRulesTest"]
SLOW = ["io.identivyr.governance.GeneratedPeopleTest", "io.identivyr.governance.GovernancePropertyTest"]

A = "AccountsWithoutPerson.java"
M = "IncompatibleMemberships.java"
P = "PersonPartsDecoder.java"
D = "DeclarationDecoder.java"
S = "Declarations.java"
F = "Facts.java"
R = "GovernanceRules.java"
N = "Finding.java"


def k(name, file, old, new):
    return (name, file, old, new, "killed")


FAULTS = [
    # --- G06: which accounts, and when nobody can say
    k("G06: a directory leads to people through a person nobody observes any more", A, "return p != null && p.observed().current();", "return p != null;"),
    k("G06: an account that cannot say whose it is makes the directory lead to people", A, ".anyMatch(a -> a.association().lead().persons().stream().anyMatch(this::current))", ".anyMatch(a -> true)"),
    k("G06: accounts that are no longer read say that the directory leads to people", A, "accounts.stream().filter(a -> a.observed().current())", "accounts.stream()"),
    k("G06: every directory is judged as one", A, ".filter(a -> a.ref().source().equals(directory)).toList()", ".toList()"),
    k("G06: an old account is judged", A, "if (!rules.present(s, a.ref(), a.observed())) {", "if (!rules.present(s, a.ref(), a.observed()) && false) {"),
    k("G06: an unknown state counts as enabled", A, 's.notEvaluable("account-state-not-observed");', 'violation(s, AccountProblem.NO_IDENTIFIER, Optional.empty(), List.of());'),
    k("G06: a disabled account is an orphan", A, "if (!a.enabled().get()) {", "if (false) {"),
    k("G06: an enabled account is never one", A, "if (!a.enabled().get()) {", "if (true) {"),
    k("G06: the declared list has no effect", A, "} else if (rules.declared.withoutPerson(a.ref(), a.name())) {", "} else if (false) {"),
    k("G06: a declared owner has no effect", A, '} else if (rules.declared.owner(a.ref(), "", a.name()) != null) {', "} else if (false) {"),
    # --- G06 beside G02
    k("G06: it answers for G02 while the service use is not observed", A, "if (!n.observed().current()) {", "if (false) {"),
    k("G06: an account that G02 looks at is judged twice", A, "if (n != null) {", "if (false) {"),
    k("G06: an owner that nobody reads any more is trusted", A, "if (p == null || !p.observed().current()) {", "if (p == null) {"),
    k("G06: an owner who is unknown is a crash", A, "if (p == null || !p.observed().current()) {", "if (!p.observed().current()) {"),
    k("G06: an owner who left is fine", A, "case TERMINATED -> violation(s, AccountProblem.OWNER_TERMINATED, Optional.of(owner), evidence);", 'case TERMINATED -> s.compliant("owner-employed", evidence);'),
    k("G06: an owner on leave has left", A, "case ACTIVE, LEAVE -> s.compliant(\"owner-employed\", evidence);\n            case UNRECOGNIZED -> s.notEvaluable(\"employment-status-not-recognized\");\n            case TERMINATED ->", "case ACTIVE -> s.compliant(\"owner-employed\", evidence);\n            case UNRECOGNIZED -> s.notEvaluable(\"employment-status-not-recognized\");\n            case LEAVE, TERMINATED ->"),
    k("G06: an unknown employment is fine", A, 'case UNRECOGNIZED -> s.notEvaluable("employment-status-not-recognized");', 'case UNRECOGNIZED -> s.compliant("owner-employed", evidence);'),
    # --- G06: where the identifiers lead
    k("G06: no number is an association to settle", A, "if (a.association().link() == Link.NO_IDENTIFIER) {", "if (false) {"),
    k("G06: two persons are one", A, "(lead.unknownNumber() ? 1 : 0) != 1", "(lead.unknownNumber() ? 1 : 0) < 1"),
    k("G06: a person and an unknown number are one person", A, "lead.persons().size() + (lead.unknownNumber() ? 1 : 0) != 1", "lead.persons().size() > 1"),
    k("G06: a candidate is said to be confirmed", A, 'a.association().link() == Link.DEFINITIVE ? "held-by-a-person" : "leads-to-a-person-unconfirmed"', '"held-by-a-person"'),
    k("G06: a candidate is an orphan", A, "if (p != null && p.observed().current()) {\n                s.compliant(", "if (p != null && p.observed().current() && a.association().link() == Link.DEFINITIVE) {\n                s.compliant("),
    k("G06: a person who is only not read now has gone", A, "if (p == null || p.observed().standing() != Standing.NOT_OBSERVED) {", "if (p == null) {"),
    k("G06: people read in part are all", A, "if (!rules.clean(rules.declared.people(), Declarations.PERSON)) {", "if (false) {"),
    k("G06: accounts read in part are all", A, "if (!rules.clean(a.ref().source(), a.observed().partition(), Declarations.USER)) {", "if (false) {"),
    k("G06: a directory that leads to nobody accuses everybody", A, "if (!directoryLeadsToPeople) {", "if (false) {"),
    k("G06: the reasons of the association are lost", A, "Set<Reason> why = new TreeSet<>(a.association().reasons());", "Set<Reason> why = new TreeSet<>();"),
    k("G06: another owner who left is the same condition", A, "owner.ifPresent(o -> condition.add(o.nativeId()));", ""),
    k("G06: the proof does not say how the people were read", A, "rules.declared.people(), Set.of(Declarations.PERSON)));\n        s.violation(Severity.MEDIUM", "rules.declared.people(), Set.of()));\n        s.violation(Severity.MEDIUM"),
    k("G06: graver than decided", A, "s.violation(Severity.MEDIUM", "s.violation(Severity.HIGH"),
    # --- G07: in, out, not known
    k("G07: an account that may be anybody's is nobody's", M, "if (mayBeAnybodys(a)) {", "if (false) {"),
    k("G07: an account of which nothing was concluded is nobody's", M, "if (!lead.determined()) {\n            return true;", "if (!lead.determined()) {\n            return false;"),
    k("G07: an account without a number is nobody's", M, "(lead.persons().isEmpty() || lead.unknownNumber())", "lead.unknownNumber()"),
    k("G07: an account with a number of nobody is nobody's", M, "(lead.persons().isEmpty() || lead.unknownNumber())", "lead.persons().isEmpty()"),
    k("G07: a declared owner explains nothing", M, 'rules.declared.owner(a.ref(), "", a.name()) == null', "true"),
    k("G07: an allowed account may still be anybody's", M, "!rules.declared.withoutPerson(a.ref(), a.name())", "true"),
    k("G07: the accounts that lead to a person are not theirs", M, "for (EntityRef p : a.association().lead().persons()) {", "for (EntityRef p : a.association().person().stream().toList()) {"),
    k("G07: a pair without its group says nothing", M, "if (!missing.isEmpty()) {", "if (false) {"),
    k("G07: one old group of two with the name is enough to complain", M, "if (side.stream().noneMatch(g -> g.observed().current())) {", "if (!side.stream().allMatch(g -> g.observed().current())) {"),
    k("G07: a member that nobody observed is not said", M, "if (groups.contains(g.ref())) {", "if (false) {"),
    k("G07: members of every group are said", M, "if (groups.contains(g.ref())) {", "if (true) {"),
    k("G07: a group of another directory with the same name", M, "g.ref().source().equals(name.source())\n                && rules", "rules"),
    k("G07: the name of a group as it is written", M, "rules.declared.fold(name.source(), g.name()).equals(name.name())", "g.name().equals(name.name())"),
    k("G07: a person that is not current is judged", M, "if (!rules.present(s, p.ref(), p.observed())) {", "if (!rules.present(s, p.ref(), p.observed()) && false) {"),
    k("G07: one group of two is enough", M, "if (first.in().isPresent() && second.in().isPresent()) {", "if (first.in().isPresent()) {"),
    k("G07: not known is out", M, "return s.in().isEmpty() && s.doubts().isEmpty();", "return s.in().isEmpty();"),
    k("G07: both have to be out", M, "} else if (out(first) || out(second)) {", "} else if (out(first) && out(second)) {"),
    k("G07: the doubts of the second group are lost", M, "why.addAll(second.doubts());", ""),
    k("G07: the condition does not name the group", M, "condition.addAll(List.of(m.group().ref().source(), m.group().ref().nativeId()));", ""),
    k("G07: the qualifications of the association are lost", M, "qualifications.addAll(m.account().association().reasons());", ""),
    k("G07: the proof does not say how the people were read", M, "out.put(rules.declared.people(), Set.of(Declarations.PERSON));", ""),
    k("G07: no group with that name is nobody in it", M, "if (groups.isEmpty()) {", "if (false) {"),
    k("G07: accounts read in part are all", M, "if (!rules.clean(name.source(), Declarations.USER)) {", "if (false) {"),
    k("G07: a group that was deleted keeps the doubt", M, "if (rules.absent(g.ref(), g.observed())) {", "if (false) {"),
    k("G07: an old group is empty", M, 'doubts.add(Reason.of("incompatible-group-not-current"));\n                continue;', "continue;"),
    k("G07: a candidate accuses", M, "if (a.association().link() == Link.DEFINITIVE) {", "if (true) {"),
    k("G07: a candidate that is a member closes", M, 'doubts.add(Reason.of("association-not-settled"));\n                }\n            }\n            doubts.addAll(', '}\n            }\n            doubts.addAll('),
    k("G07: the accounts of nobody known are not looked at", M, "doubts.addAll(ofAnybody.computeIfAbsent(g.ref(), k -> ofAnybody(g)));", ""),
    k("G07: the accounts that may be anybody's are named to everybody", M, "r.detail().contains(a.ref().nativeId()) ? Reason.of(r.code()) : r", "r"),
    k("G07: a doubt that names no account loses what it says", M, "r.detail().contains(a.ref().nativeId()) ? Reason.of(r.code()) : r", "Reason.of(r.code())"),
    k("G07: how many accounts may be anybody's is not said", M, "if (open.contains(g.ref()) && !accounts.isEmpty()) {", "if (false) {"),
    k("G07: it is said also if everybody could be judged", M, "if (open.contains(g.ref()) && !accounts.isEmpty()) {", "if (!accounts.isEmpty()) {"),
    k("G07: a doubt counts once for all the accounts", M, "counts.merge(c, 1, Integer::sum)", "counts.put(c, 1)"),
    k("G07: a member that may be anybody's is not counted", M, 'its.add(Reason.of("association-not-settled"));', 'doubts.add(Reason.of("association-not-settled"));'),
    k("G07: an account that moved away closes", M, "if (rules.memberships.isPresent() && namedBy(g).contains(a.ref())) {", "if (false) {"),
    k("G07: every account that went away keeps the doubt", M, "if (rules.memberships.isPresent() && namedBy(g).contains(a.ref())) {", "if (true) {"),
    k("G07: an old account is no member", M, 'doubts.add(Reason.of("account-not-current"));', ""),
    k("G07: a disabled account is a member", M, "if (a.enabled().equals(Optional.of(false))) {", "if (false) {"),
    k("G07: an unknown state is enabled", M, "if (a.enabled().isEmpty()) {", "if (false) {"),
    k("G07: an answer that is not established is no", M, "if (!answer.definitive()) {\n            doubts.addAll(answer.reasons());\n            doubts.add(Reason.of(\"membership-not-established\"));", "if (!answer.definitive()) {"),
    k("G07: no is yes", M, "if (answer.outcome() == AccessResult.Outcome.DENIED) {", "if (false) {"),
    k("G07: without the evaluator nobody is a member", M, 'doubts.add(Reason.of("no-membership-evaluator"));', ""),
    k("G07: less grave than decided", M, "s.violation(Severity.HIGH", "s.violation(Severity.MEDIUM"),
    # --- The declarations
    k("parts: an account with an owner may also have no person", P, "if (owners.containsKey(new Name(source, Declarations.USER, \"\", name))) {", "if (false) {"),
    k("parts: the identifier of the account is ignored", P, "allowed.add(new Member(Declarations.USER, name, id));", "allowed.add(new Member(Declarations.USER, name, null));"),
    k("parts: the same account twice", P, "DeclarationDecoder.once(names.add(name) ? null : name, where);", "names.add(name);"),
    k("parts: the same identifier twice", P, "DeclarationDecoder.once(id == null || ids.add(id) ? null : id, where);", ""),
    k("parts: the same directory twice", P, "DeclarationDecoder.once(out.put(source, Set.copyOf(allowed)), at);", "out.put(source, Set.copyOf(allowed));"),
    k("parts: a group incompatible with itself", P, "DeclarationDecoder.once(groups.contains(name) ? name : null, where);", ""),
    k("parts: three groups", P, "if (groups.size() != 2) {", "if (groups.size() < 2) {"),
    k("parts: two pairs with one name", P, "DeclarationDecoder.once(ids.add(id) ? null : id, at);", ""),
    k("parts: one pair with two names", P, "DeclarationDecoder.once(pairs.add(Set.copyOf(groups)) ? null : id, at);", ""),
    k("parts: one pair too many", P, "if (out.size() == MAX_PAIRS) {", "if (out.size() > MAX_PAIRS) {"),
    k("parts: no reason", P, '            DeclarationDecoder.text(o, "reason", at);\n', ""),
    k("parts: nobody approved the account", P, '                DeclarationDecoder.text(f, "approvedBy", where);\n', ""),
    k("parts: the exception of a rule that is not on", D, "if (!switchedOn(new FindingKey(key).rule(), personParts, listed, entrusted, !credentials.isEmpty())) {", "if (false) {"),
    k("parts: the setting of a rule that is not on", D, "if (!switchedOn(rule, personParts, listed, entrusted, !credentials.isEmpty())) {", "if (false) {"),
    k("parts: the order of the two groups counts", S, "order.compare(one, other) <= 0 ?", "true ?"),
    # --- What the rest of the rules shares
    k("G06 has no control", R, "control(Rule.G06, d, Declarations.USER);", ""),
    k("G06 does not control the people", R, "control(Rule.G06, declared.people(), Declarations.PERSON);", ""),
    # --- G07: a pair that is no longer declared
    k("withdrawn: the finding of a pair that is gone stays open", R, "if (f.key().rule() == Rule.G07 && declared.enabled(Rule.G07) && declared.pairWithdrawn(f)) {", "if (false) {"),
    k("withdrawn: a finding of another rule", R, "f.key().rule() == Rule.G07 && declared.enabled(Rule.G07)", "declared.enabled(Rule.G07)"),
    k("withdrawn: a disabled rule closes", R, "f.key().rule() == Rule.G07 && declared.enabled(Rule.G07)", "f.key().rule() == Rule.G07"),
    k("withdrawn: a document without pairs closes", S, "personParts.incompatibleGroups().isPresent() && f.object()", "f.object()"),
    k("withdrawn: people of another source", S, " && f.object().source().equals(people)\n", "\n"),
    k("withdrawn: a pair that is declared", S, "incompatibleGroups().stream().noneMatch(p -> FindingKey", "incompatibleGroups().stream().allMatch(p -> FindingKey"),
    k("withdrawn: only when no pair is left", S, "&& incompatibleGroups().stream().noneMatch(p -> FindingKey.of(Rule.G07, f.object(), p.ref(people)).equals(f.key()))", "&& incompatibleGroups().isEmpty()"),
    k("withdrawn: the reason is that of an approval", R, "withdrawn(f, PAIR_WITHDRAWN)", "withdrawn(f, WITHDRAWN)"),
    k("G07 does not control the memberships", R, 'control(Rule.G07, d, Declarations.GROUP, Declarations.USER, "ad.member-of", "ad.primary-group");', "control(Rule.G07, d, Declarations.GROUP, Declarations.USER);"),
    k("G07 does not control the people", R, "control(Rule.G07, declared.people(), Declarations.PERSON);", ""),
    k("G07 is evaluable without the evaluator", R, "rule == Rule.G04 || rule == Rule.G07 && !source.equals(declared.people())\n", "rule == Rule.G04\n"),
    k("G06 runs when it is disabled", R, "if (declared.enabled(Rule.G06)) {", "if (true) {"),
    k("G07 runs when it is disabled", R, "if (declared.enabled(Rule.G07)) {", "if (true) {"),
    k("one clean partition is enough", R, "return !entries.isEmpty() && entries.stream().allMatch(Coverage::clean);", "return entries.stream().anyMatch(Coverage::clean);"),
    k("another partition is as good", R, "c.partition().equals(partition) && c.clean()", "c.clean()"),
    k("an answer to another question", R, "if (!answer.query().subject().ref().equals(principal) || ", "if ("),
    k("what is not determined leads to somebody", F, "if (!determined && (unknownNumber || !persons.isEmpty())) {", "if (false) {"),
    k("a definitive association leads elsewhere", F, "if (link == Link.DEFINITIVE && !lead.equals(Lead.to(List.of(person.get()), false))\n                    || ", "if ("),
    k("an owner is named with any problem", N, "if (declaredOwner.isPresent() != (problem == AccountProblem.OWNER_TERMINATED)) {", "if (false) {"),
    k("three groups in one finding", N, "if (memberships.size() != 2) {", "if (memberships.size() < 2) {"),
]
