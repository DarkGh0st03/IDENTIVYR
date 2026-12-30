"""Faults for the PostgreSQL roles that are declared to be a person's (ADR-051 point 21), in the rules, the declarations and the
register of the owners. Run: mutate_module.py governance tools/mutation/personal_roles.py"""

P = "io.identivyr.governance."
FAST = [P + "PersonalRolesTest", P + "OwnerRegisterTest"]
SLOW = [P + "LoginRolesTest", P + "DeclarationsTest"]

R, F, D, X, O = "GovernanceRules.java", "Finding.java", "Declarations.java", "DeclarationDecoder.java", "OwnerRegister.java"


def k(name, file, old, new):
    return (name, file, old, new, "killed")


THERE = "        if (p != null && p.observed().standing() != Standing.NOT_OBSERVED) {\n            if (!p"
CLEAN = "        if (!clean(person.source(), Declarations.PERSON)) {\n"
SEVERITY = "s.violation(left ? Severity.HIGH : Severity.MEDIUM,\n                new Finding.Per"
COVERAGE = "coverage(Map.of(s.object().source(), Set.of(s.object().type()), person.source(), Set.of(Declarations.PERSON)))"
WHY = "problem = p.observed().current() ? PersonProblem.PERSON_TERMINATED : PersonProblem.PERSON_NO_LONGER_IN_HR;"
READ = """once(personal.put(name, named == null ? Optional.empty()
                            : Optional.of(new EntityRef(people, Declarations.PERSON, text(named, "person", where)))), where);"""
KNOWN = "|| declared.databaseServers().stream().flatMap(s -> declared.personalRoles(s).values().stream()).anyMatch(p -> is(p, person))"
GUARD = "            if (people.isEmpty() || !people.stream().allMatch(Facts.Coverage::clean)) {"

FAULTS = [
    # --- Whom it asks about
    k("the person is not asked about", R, "declared.personOf(r.ref(), r.name()).ifPresentOrElse(", "Optional.<EntityRef>empty().ifPresentOrElse("),
    k("a role without login is asked for its person", R, "if (!r.canLogin()) {", "if (!r.canLogin() && declared.personOf(r.ref(), r.name()).isEmpty()) {"),
    k("nobody is known to HR", R, "        Person p = people.get(person);\n        if (p != null && p.observed().standing() != Standing.NOT_OBSERVED) {\n            if (!p",
      "        Person p = null;\n        if (p != null && p.observed().standing() != Standing.NOT_OBSERVED) {\n            if (!p"),
    # --- What HR says of the person
    k("a record that is gone is judged as if it were there", R, THERE, "        if (p != null) {\n            if (!p"),
    k("a record in doubt is as good as a current one", R, "            if (!p.observed().current()) {\n                s.notEvaluable(\"person-not-current\");", "            if (false) {\n                s.notEvaluable(\"person-not-current\");"),
    k("a record in doubt is nobody", R, THERE, "        if (p != null && p.observed().current()) {\n            if (!p"),
    k("a record in doubt has the reason of another case", R, "                s.notEvaluable(\"person-not-current\");", "                s.notEvaluable(\"people-not-completely-read\");"),
    k("a status that is not known is employed", R, "            if (p.employment() == Facts.Employment.UNRECOGNIZED) {\n                s.notEvaluable(\"employment-status-not-recognized\");\n                return;\n            }\n            if (p.employment() != Facts.Employment.TERMINATED) {\n                s.compliant(\"declared-person",
      "            if (p.employment() != Facts.Employment.TERMINATED) {\n                s.compliant(\"declared-person"),
    k("who left is employed", R, "            if (p.employment() != Facts.Employment.TERMINATED) {\n                s.compliant(\"declared-person", "            if (true) {\n                s.compliant(\"declared-person"),
    k("who is on leave has left", R, "            if (p.employment() != Facts.Employment.TERMINATED) {\n                s.compliant(\"declared-person", "            if (p.employment() == Facts.Employment.ACTIVE) {\n                s.compliant(\"declared-person"),
    k("who is there closes nothing", R, "s.compliant(\"declared-person-employed\", List.of(own, employment(\"declared-person\", p)));", "s.notApplicable(\"declared-person-employed\");"),
    k("the answer without a person and with one are the same", R, "s.compliant(\"declared-person-employed\"", "s.compliant(\"declared-personal\""),
    k("the proof does not show the person who is there", R, "List.of(own, employment(\"declared-person\", p))", "List.of(own)"),
    k("the proof does not show the role", R, "List.of(own, employment(\"declared-person\", p))", "List.of(employment(\"declared-person\", p))"),
    # --- How HR was read
    k("a reading of HR of any quality accuses", R, CLEAN, "        if (false) {\n"),
    k("only who was never seen needs a whole reading", R, CLEAN, "        if (p == null && !clean(person.source(), Declarations.PERSON)) {\n"),
    k("only a record that went needs a whole reading", R, CLEAN, "        if (p != null && !clean(person.source(), Declarations.PERSON)) {\n"),
    k("the reading of the server stands for that of HR", R, CLEAN, "        if (!clean(s.object().source(), Declarations.DATABASE_ROLE)) {\n"),
    k("a reading that is not whole hides who is there", R, "        Person p = people.get(person);\n        if (p != null && p.observed().standing() != Standing.NOT_OBSERVED) {\n            if (!p",
      "        Person p = people.get(person);\n        if (clean(person.source(), Declarations.PERSON) && p != null && p.observed().standing() != Standing.NOT_OBSERVED) {\n            if (!p"),
    k("a reading that is not whole says something else", R, "            s.notEvaluable(\"people-not-completely-read\");\n            return;\n        }\n        if (!somebodyInHr) {\n            s.notEvaluable(\"no-person-in-hr\");\n            return;\n        }\n        List<Evidence> evidence",
      "            s.notEvaluable(\"no-person-in-hr\");\n            return;\n        }\n        if (!somebodyInHr) {\n            s.notEvaluable(\"no-person-in-hr\");\n            return;\n        }\n        List<Evidence> evidence"),
    k("an empty delivery accuses everybody", R, "        if (!somebodyInHr) {\n            s.notEvaluable(\"no-person-in-hr\");\n            return;\n        }\n        List<Evidence> evidence", "        List<Evidence> evidence"),
    k("an empty delivery accuses if somebody was ever seen", R, "        if (!somebodyInHr) {\n            s.notEvaluable(\"no-person-in-hr\");\n            return;\n        }\n        List<Evidence> evidence", "        if (facts.people().isEmpty()) {\n            s.notEvaluable(\"no-person-in-hr\");\n            return;\n        }\n        List<Evidence> evidence"),
    # --- The finding
    k("who left is called unknown", R, WHY, ""),
    k("a record that went is called terminated", R, WHY, "problem = PersonProblem.PERSON_TERMINATED;"),
    k("who left is called gone from HR", R, WHY, "problem = PersonProblem.PERSON_NO_LONGER_IN_HR;"),
    k("who was never there is called gone from HR", R, "PersonProblem problem = PersonProblem.UNKNOWN_PERSON;", "PersonProblem problem = PersonProblem.PERSON_NO_LONGER_IN_HR;"),
    k("who left weighs like a wrong number", R, SEVERITY, "s.violation(Severity.MEDIUM,\n                new Finding.Per"),
    k("a wrong number weighs like who left", R, SEVERITY, "s.violation(Severity.HIGH,\n                new Finding.Per"),
    k("HR deletes who left, and it weighs less", R, SEVERITY, "s.violation(problem == PersonProblem.PERSON_TERMINATED ? Severity.HIGH : Severity.MEDIUM,\n                new Finding.Per"),
    k("whoever is no longer in HR weighs like who left", R, SEVERITY, "s.violation(p != null ? Severity.HIGH : Severity.MEDIUM,\n                new Finding.Per"),
    k("the condition does not say the problem", R, "List.of(problem, person.nativeId(), left), evidence", "List.of(person.nativeId(), left), evidence"),
    k("the condition does not say the person", R, "List.of(problem, person.nativeId(), left), evidence", "List.of(problem, left), evidence"),
    k("an exception for a missing record covers somebody who left", R, "List.of(problem, person.nativeId(), left), evidence", "List.of(problem, person.nativeId()), evidence"),
    k("the finding does not show what HR last said", R, "            evidence.add(employment(\"declared-person\", p));\n            problem", "            problem"),
    k("the person comes first, and the role is not the proof", R, "            evidence.add(employment(\"declared-person\", p));\n            problem", "            evidence.addFirst(employment(\"declared-person\", p));\n            problem"),
    k("the person is shown as an owner", R, "            evidence.add(employment(\"declared-person\", p));\n            problem", "            evidence.add(employment(\"declared-owner\", p));\n            problem"),
    k("the finding does not show how the server was read", R, COVERAGE, "coverage(Map.of(person.source(), Set.of(Declarations.PERSON)))"),
    # --- The finding protects itself
    k("a finding without a reading of HR", F, GUARD, "            if (!people.stream().allMatch(Facts.Coverage::clean)) {"),
    k("a finding with a reading of HR that is not whole", F, GUARD, "            if (people.isEmpty()) {"),
    k("a finding with one whole reading among others", F, GUARD, "            if (people.stream().noneMatch(Facts.Coverage::clean)) {"),
    k("a finding with any whole reading", F, "coverage.stream().filter(c -> c.source().equals(d.declaredPerson().source())).toList()", "coverage"),
    # --- The document
    k("the person is not kept", X, READ, READ.replace("named == null ? Optional.empty()", "true ? Optional.empty()")),
    k("the person is of the server", X, "new EntityRef(people, Declarations.PERSON, text(named", "new EntityRef(source, Declarations.PERSON, text(named"),
    k("the name is taken for the person", X, "text(named, \"person\", where)", "text(named, \"name\", where)"),
    k("the second statement about a role wins", X, READ, READ.replace("once(personal.put(", "personal.put(").replace("where)))), where);", "where))));")),
    k("only the same statement twice is refused", X, READ, READ.replace("once(personal.put(name,", "Object was = personal.get(name);\n                    Object now = personal.put(name,").replace("where)))), where);", "where))));\n                    once(now != null && was != null && was.equals(personal.get(name)) ? was : null, where);")),
    k("a role with a person may have an owner", X, "servers.get(source).containsKey(name.name())", "servers.get(source).getOrDefault(name.name(), Optional.of(new EntityRef(people, Declarations.PERSON, \"x\"))).isEmpty()"),
    k("another key of the entry is ignored", X, "Map<String, Object> named = role instanceof Map ? object(role, where, \"name\", \"person\") : null;", "@SuppressWarnings(\"unchecked\")\n                    Map<String, Object> named = role instanceof Map ? (Map<String, Object>) role : null;"),
    k("the person of a role of another server", D, "return databaseServers.get(role.source()).getOrDefault(name, Optional.empty());", "return databaseServers.values().stream().flatMap(m -> m.entrySet().stream()).filter(e -> e.getKey().equals(name)).map(Map.Entry::getValue).findFirst().orElse(Optional.empty());"),
    k("the name of a role loses its case", D, "return databaseServers.get(role.source()).getOrDefault(name, Optional.empty());", "return databaseServers.get(role.source()).getOrDefault(name.toLowerCase(Locale.ROOT), Optional.empty());"),
    # --- The register of the owners
    k("register: the person is not in the row", O, "                    declared.personOf(r.ref(), r.name()), enabled,", "                    Optional.empty(), enabled,"),
    k("register: the problem is lost", O, "return f.detail() instanceof PersonalRoleWithoutPerson d ? d.problem() :", "return f.detail() instanceof PersonalRoleWithoutPerson d ? Finding.OwnerProblem.OWNER_TERMINATED :"),
    k("register: a person's roles are not theirs", O, "e -> is(e.owner(), person) || is(e.person(), person)", "e -> is(e.owner(), person)"),
    k("register: only the roles", O, "e -> is(e.owner(), person) || is(e.person(), person)", "e -> is(e.person(), person)"),
    k("register: a declared role that is not there is not said to its person", O, "d -> is(d.owner(), person) || is(d.person(), person)", "d -> is(d.owner(), person)"),
    k("register: the person of a role that is not there is lost", O, "personal.getOrDefault(n, Optional.empty())", "Optional.empty()"),
    k("register: a person whom only a role names is unknown", O, KNOWN, ""),
    k("register: any person is known if a role names one", O, "anyMatch(p -> is(p, person))", "anyMatch(p -> p.isPresent())"),
    k("register: the person of a role is its owner", O, "personal.keySet().forEach(n -> all.put(n, Optional.empty()));", "personal.forEach((n, person) -> all.put(n, person));"),
]
