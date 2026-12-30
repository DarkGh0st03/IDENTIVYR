"""Deliberate faults around G09 in the rules and the declarations (ADR-051 point 23), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py governance tools/mutation/midpoint_rule.py
"""

P = "io.identivyr.governance."
FAST = [P + "EntrustedGroupsTest", P + "DeclarationsTest"]
SLOW = [P + "ComparisonTest", P + "GovernanceRulesTest"]

E, G, D, M, L = ("EntrustedGroups.java", "GovernanceRules.java", "Declarations.java", "MidpointPartDecoder.java", "DeclarationDecoder.java")
K = "killed"

FAULTS = [
    # When an answer is possible
    ("time: midPoint read first is good enough", E, "} else if (!o.since().isAfter(read.last())) {", "} else if (false) {", K),
    ("time: at the same instant is after", E, "!o.since().isAfter(read.last())", "o.since().isBefore(read.last())", K),
    ("time: a change after the directory was read goes unnoticed", E, "} else if (!changedAt.get().isBefore(read.first().minus(MARGIN))) {", "} else if (false) {", K),
    ("time: no margin", E, "read.first().minus(MARGIN)", "read.first()", K),
    ("time: no time of change is good enough", E, "} else if (changedAt.isEmpty()) {\n            out.add(Reason.of(\"midpoint-change-time-not-observed\"));", "} else if (changedAt.isEmpty()) {\n            return out;", K),
    ("time: the later of the directory's two readings counts for changes", E, "first = o.since().isBefore(first) ? o.since() : first;", "", K),
    ("time: the earlier of them counts for the order", E, "last = o.since().isAfter(last) ? o.since() : last;", "", K),
    ("time: a role of the person that changed goes unnoticed", E, "                out.addAll(late(role, read));\n", "", K),
    ("time: a person who had the account does not count", E, "                    doubts.addAll(late(p, read));\n", "", K),
    ("time: something gone since is no doubt", E, "        if (seen.since().isBefore(read.first())) {", "        if (true) {", K),
    ("evidence: an incomplete midPoint is good enough", E, "if (!READ.stream().allMatch(type -> rules.clean(midpoint, type))) {", "if (false) {", K),
    ("evidence: only the people must be complete", E, "READ.stream().allMatch(type -> rules.clean(midpoint, type))", "rules.clean(midpoint, PERSON)", K),
    ("evidence: an old observation is good enough", E, "if (!o.current()) {\n            out.addAll(o.reasons());\n            out.add(Reason.of(\"midpoint-observation-not-current\"));", "if (!o.current()) {\n            return out;", K),
    ("evidence: a doubtful membership is an answer", E, "        if (!answer.definitive()) {\n            why.addAll(answer.reasons());\n            why.add(Reason.of(\"membership-not-established\"));\n        }\n", "", K),
    # The role and the group
    ("role: any role will do", E, "        } else if (role.groups().stream().noneMatch(", "        } else if (false && role.groups().stream().noneMatch(", K),
    ("role: a group that midPoint believes deleted will do", E, "o.observed().current() && o.there()).flatMap", "o.observed().current()).flatMap", K),
    ("role: one not read is no doubt", E, 'problems.add(Reason.of("midpoint-role-not-current"));', "", K),
    ("group: one that is not there is not said", E, 'rules.new Case(Rule.G09, e.ref(), null).notEvaluable("entrusted-group-not-current");\n', "", K),
    ("group: members outside the reading are not said", E, '        unseen.forEach(m -> rules.new Case(Rule.G09, m, e.ref()).notEvaluable("member-not-observed"));\n', "", K),
    # Members
    ("member: a copied assignment counts as a decision", E, "origins.contains(Origin.GIVEN) || origins.contains(Origin.BY_RULE)", "!origins.isEmpty()", K),
    ("member: a rule is no decision", E, "origins.contains(Origin.GIVEN) || origins.contains(Origin.BY_RULE)", "origins.contains(Origin.GIVEN)", K),
    ("member: a copy beside something unknown is a copy", E, "origins.equals(Set.of(Origin.FROM_DIRECTORY))", "origins.contains(Origin.FROM_DIRECTORY)", K),
    ("member: an assignment of another role counts", E, "if (g.role().equals(e.roleRef()) && ", "if (", K),
    ("member: an assignment that is gone counts", E, "g.role().equals(e.roleRef()) && g.link().standing() != Standing.NOT_OBSERVED", "g.role().equals(e.roleRef())", K),
    ("member: an old origin counts", E, "g.current() ? g.origin() : Origin.UNKNOWN", "g.origin()", K),
    ("member: a disabled account is accused", E, "} else if (state.isPresent() && !state.get().enabled().get()) {", "} else if (false) {", K),
    ("member: a state that is not known is enabled", E, "} else if (state.isPresent() && state.get().enabled().isEmpty()) {\n            s.notEvaluable(\"account-state-not-observed\");\n        } else if (state.isPresent() && !state.get().enabled().get()) {", "} else if (state.isPresent() && state.get().enabled().isPresent() && !state.get().enabled().get()) {", K),
    ("member: G04 and G09 say the same", E, "} else if (rules.violated(Rule.G04, p.ref(), group.ref())) {", "} else if (false) {", K),
    ("missing: somebody who is not active is missed", E, "} else if (!p.enabled().get()) {", "} else if (false) {", K),
    ("missing: a state that is not known is active", E, 'if (p.enabled().isEmpty()) {\n            s.notEvaluable("midpoint-person-state-not-observed");\n        } else if (!p.enabled().get()) {', "if (p.enabled().isPresent() && !p.enabled().get()) {", K),
    ("missing: it is as grave as too much", E, "problem == EntrustedProblem.GIVEN_BUT_MISSING ? Severity.MEDIUM : Severity.HIGH", "Severity.HIGH", K),
    ("missing: accounts read in part are enough", E, 'if (!rules.clean(group.ref().source(), Declarations.USER)) {', "if (false) {", K),
    ("missing: an account nobody read is none", E, 'why.add(Reason.of("directory-account-not-observed"));', "", K),
    ("missing: said of the person and of the account", E, "        } else if (judged) {", "        } else if (false) {", K),
    # Whose an account is
    ("holder: the first of two people", E, "if (now.size() > 1) {", "if (false) {", K),
    ("holder: an account that midPoint believes deleted is no doubt", E, 'doubts.add(Reason.of("midpoint-account-not-there"));', "", K),
    ("holder: the account of another midPoint counts", E, "byDirectoryId.getOrDefault(List.of(midpoint, account.nativeId()), List.of())", "byDirectoryId.entrySet().stream().filter(x -> x.getKey().getLast().equals(account.nativeId())).flatMap(x -> x.getValue().stream()).toList()", K),
    # The state of an account
    ("state: compared for every account", E, "        } else if (!members.getOrDefault(midpoint, Set.of()).contains(a.ref()) && ", "        } else if (false && !members.getOrDefault(midpoint, Set.of()).contains(a.ref()) && ", K),
    ("state: a member without the role is left out", E, "            members.computeIfAbsent(e.midpoint(), k -> new HashSet<>()).add(p.ref());\n", "", K),
    ("state: the reverse", E, "decided ? EntrustedProblem.DISABLED_AGAINST_MIDPOINT : EntrustedProblem.ENABLED_AGAINST_MIDPOINT", "decided ? EntrustedProblem.ENABLED_AGAINST_MIDPOINT : EntrustedProblem.DISABLED_AGAINST_MIDPOINT", K),
    ("state: G01 and G09 say the same", E, "} else if (rules.violated(Rule.G01, a.ref(), null)) {", "} else if (false) {", K),
    ("state: what midPoint does not say is enabled", E, '} else if (h.account().get().enabled().isEmpty()) {\n            s.notEvaluable("midpoint-account-state-not-observed");\n        } else {\n            boolean decided = h.account().get().enabled().get();', "} else {\n            boolean decided = h.account().get().enabled().orElse(true);", K),
    # The document
    ("withdrawn: nothing closes", G, "f.key().rule() == Rule.G09 && declared.enabled(Rule.G09) && declared.entrustmentWithdrawn(f)", "false && declared.entrustmentWithdrawn(f)", K),
    ("withdrawn: a document without the part closes all", D, "entrustedGroups.isPresent() && EntrustedGroups.withdrawn", "EntrustedGroups.withdrawn", K),
    ("withdrawn: a disabled rule closes", G, "f.key().rule() == Rule.G09 && declared.enabled(Rule.G09) && ", "f.key().rule() == Rule.G09 && ", K),
    ("person: an account that midPoint takes for deleted is missing", E, '                why.add(Reason.of("midpoint-account-not-there"));\n', "", K),
    ("person: an account gone on both sides is in doubt", E, "\n                    .filter(seen -> !rules.absent(seen.ref(), seen.observed())).isPresent()", ".isPresent()", K),
    ("control: midPoint is not among what must be seen", G, "            control(Rule.G09, m, EntrustedGroups.READ.toArray(String[]::new));\n", "", K),
    ("control: the directory is not among what must be seen", G, '            control(Rule.G09, d, Declarations.GROUP, Declarations.USER, "ad.member-of", "ad.primary-group");\n', "", K),
    ("facts: of a midPoint that nobody declared", G, "\n                || !declared.midpoints().containsAll(facts.midpoints().sources())", "", K),
    ("part: the directory is its own midPoint", M, "if (otherSources.contains(midpoint)) {", "if (false) {", K),
    ("part: a group twice", M, "DeclarationDecoder.once(names.add(group) ? null : group, at);", "names.add(group);", K),
    ("part: any number of groups", M, "if (out.size() == MAX_GROUPS) {", "if (false) {", K),
    ("part: any text is a role", M, 'DeclarationDecoder.guid(o, "role", at)', 'DeclarationDecoder.text(o, "role", at)', K),
    ("part: a reason is not needed", M, '            DeclarationDecoder.text(o, "reason", at);\n', "", K),
    ("part: HR can be a midPoint", L, "        others.add(people);\n", "", K),
    ("part: a server can be a midPoint", L, "        others.addAll(servers.keySet());\n", "", K),
    ("part: the rule can be set without it", L, "case G09 -> midpointPart;", "case G09 -> true;", K),
]
