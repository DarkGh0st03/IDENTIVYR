"""Deliberate faults in the join of G02 and the declarations (FR-028). See mutate_module.py.

  mutate_module.py governance tools/mutation/owner_register.py
"""

R = "OwnerRegister.java"
FAST = ["io.identivyr.governance.OwnerRegisterTest"]
SLOW = []

FAULTS = [
    ("an evaluation of other declarations", R, "if (!evaluation.declarationsDigest().equals(declared.digest()) || ", "if (", "killed"),
    ("an answer without an object is ignored", R, "if (!assessments.isEmpty()) {", "if (false) {", "killed"),
    ("login roles are left out", R, "for (LoginRole r : facts.loginRoles()) {", "for (LoginRole r : List.<LoginRole>of()) {", "killed"),
    ("the owner only where the rule accepts it", R, "acceptedUntil, Optional<EntityRef> owner,\n            Optional<EntityRef> person) {\n        public Entry {",
     "acceptedUntil, Optional<EntityRef> owner,\n            Optional<EntityRef> person) {\n        public Entry {\n            owner = outcome.equals(Optional.of(Outcome.COMPLIANT)) ? owner : Optional.empty();", "killed"),
    ("a violation has no problem", R, "finding.map(OwnerRegister::problem)", "Optional.empty()", "killed"),
    ("an exception is not said", R, "finding.flatMap(Finding::acceptance).map(Declarations.Acceptance::expiresAt)", "Optional.empty()", "killed"),
    ("a PostgreSQL role is called non-human", R, 'r.name(), Nature.NOT_KNOWN,', 'r.name(), Nature.NON_HUMAN,', "killed"),
    ("a computer is called a service account of a directory", R, "if (!n.ref().type().equals(Declarations.USER)) {", "if (n.ref().type().equals(Declarations.SERVICE_ACCOUNT)) {", "killed"),
    ("an indication that was not observed is taken for one", R, "? Nature.SERVICE_NOT_KNOWN : Nature.SERVICE_INDICATED", "? Nature.SERVICE_INDICATED : Nature.SERVICE_INDICATED", "killed"),
    ("any missing value hides the indication", R, 'contains(new Reason("fact-not-observed", "has_service_principal_name"))', 'stream().anyMatch(x -> x.code().equals("fact-not-observed"))', "killed"),
    ("a disabled rule looks compliant", R, "Optional.ofNullable(a).map(Assessment::outcome)", "Optional.of(a == null ? Outcome.COMPLIANT : a.outcome())", "killed"),
    ("a disabled rule is not named", R, "Set.of(Reason.of(GovernanceRules.DISABLED))", "Set.of()", "killed"),
    ("what blocks a reading is not looked at", R, "                    problems.addAll(c.blocking());\n", "", "killed"),
    ("an old reading looks complete", R, "                    problems.addAll(c.qualifying());\n", "", "killed"),
    ("computers may be missing from the coverage", R, "                if (one.isEmpty()) {", "                if (false) {", "killed"),
    ("a source without coverage looks complete", R, "        if (partitions.isEmpty()) {", "        if (false) {", "killed"),
    ("computers do not matter", R, "List.of(Declarations.USER, Declarations.COMPUTER)", "List.of(Declarations.USER)", "killed"),
    ("a source never read is only incomplete", R, "covered.stream().allMatch(c -> c.runId() == null) ?", "false ?", "killed"),
    ("a source with one entry never read was never read", R, "covered.stream().allMatch(c -> c.runId() == null)", "covered.stream().anyMatch(c -> c.runId() == null)", "killed"),
    ("the HR source is not listed", R, "        types.put(declared.people(), List.of(Declarations.PERSON));\n", "", "killed"),
    ("violations are counted as not evaluable", R, "e.outcome().equals(Optional.of(Outcome.NOT_EVALUABLE))", "!e.outcome().equals(Optional.of(Outcome.COMPLIANT))", "killed"),
    ("reasons are counted, not objects", R, ".map(Reason::code).distinct().forEach(code -> notEvaluable", ".map(Reason::toString).distinct().forEach(code -> notEvaluable", "killed"),
    ("the case of a directory name matters", R, "namespace, declared.fold(ref.source(), name))", "namespace, name)", "killed"),
    ("the namespace does not matter", R, "listed.add(name(declared, e.ref(), e.namespace(), e.name()));", 'listed.add(name(declared, e.ref(), "a", e.name()));', "killed"),
    ("an account without an SPN is not found", R, "accounts.containsKey(n) ?", "false ?", "killed"),
    ("the account that is gone hides the one that is there", R, "x.compareTo(y) <= 0 ? x : y", "x.compareTo(y) <= 0 ? y : x", "killed"),
    ("an object without a name is not thought of", R, "unnamed.contains(List.of(n.source(), n.type())) ?", "false ?", "killed"),
    ("a service account without a namespace is not thought of", R, " || e.ref().type().equals(Declarations.SERVICE_ACCOUNT) && e.namespace().isEmpty()", "", "killed"),
    ("a nameless account is not thought of", R, "            if (a.name().isEmpty()) {", "            if (false) {", "killed"),
    ("absence from a partial reading is certain", R, "reading != Reading.COMPLETE ?", "false ?", "killed"),
    ("personal roles without a role are not said", R, "            declared.personalRoles(server).forEach(", "            Map.<String, Optional<EntityRef>>of().forEach(", "killed"),
    ("what a person answers for includes nobody's", R, "return owner.filter(o -> o.nativeId().equals(person)).isPresent();", "return owner.map(o -> o.nativeId().equals(person)).orElse(true);", "killed"),
    ("a person's lost declarations are not said", R, "withoutIdentity.stream().filter(d -> is(d.owner(), person) || is(d.person(), person)).toList()", "List.of()", "killed"),
    ("the sources of one person", R, "return new OwnerRegister(sources, entries.stream()", "return new OwnerRegister(List.of(), entries.stream()", "killed"),
    ("a declared person HR does not know is unknown", R, "                || declared.owners().values().stream().anyMatch(o -> o.nativeId().equals(person))", "", "killed"),
    ("a person is denied although HR was not read", R, "? PersonKnown.NO : PersonKnown.NOT_ESTABLISHED", "? PersonKnown.NO : PersonKnown.NO", "killed"),
    ("an evaluation of another instant", R, "|| !evaluation.evaluatedAt().equals(facts.evaluatedAt())", "", "killed"),
    ("an evaluation of another state of the sources", R, "\n                || !evaluation.epochs().equals(facts.epochs())", "", "killed"),
    ("an answer of a disabled rule is taken", R, "if (enabled != (a != null)) {", "if (enabled && a == null) {", "killed"),
]
