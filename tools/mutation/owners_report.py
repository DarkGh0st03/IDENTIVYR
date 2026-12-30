"""Deliberate faults in the owners-report command (FR-028). See mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 mutate_module.py apps/core-app tools/mutation/owners_report.py   # two PostgreSQL per fault
"""

O, X, G = "OwnersReport.java", "OwnersText.java", "GovernanceEvaluator.java"
FAST = ["io.identivyr.app.core.governance.OwnersTextTest"]
SLOW = ["io.identivyr.app.core.projection.OwnersReportIT"]

FAULTS = [
    ("an unknown option is ignored", O, '|| meantForThis(name)', "", "killed"),
    ("an option without its prefix is ignored", O, '|| !name.contains(".")', "", "killed"),
    ("an option given twice", O, " || own.put(name, arg.substring(end + 1)) != null)", " | own.put(name, arg.substring(end + 1)) == name)", "killed"),
    ("an unknown format is JSON", O, 'default -> throw new RefusedException("option-not-valid");', "default -> false;", "killed"),
    ("a refusal ends with 0", O, "        return 3;", "        return 0;", "killed"),
    ("a failure says its message", O, "e.getClass().getSimpleName()", "e + \" password\"", "killed"),
    ("an unknown person has an empty list", O, 'case NO -> throw new RefusedException("person-not-found");', "case NO -> { }", "killed"),
    ("a person is denied although HR was not read", O, '"person-not-found-and-hr-not-completely-read"', '"person-not-found"', "killed"),
    ("the person is not looked for", O, "person.map(whole::answeredBy).orElse(whole)", "whole", "killed"),
    ("the counts are only of what is shown", O, 'counts(report.whole().entries())', 'counts(report.shown().entries())', "killed"),
    ("undeclared sources are not said", O, "!declared.contains(s.source())", "false", "killed"),
    ("a declared source is called undeclared", O, "known.filter(s -> !declared.contains(s.source()))", "known", "killed"),
    ("a waiting run is not said", O, "r -> r.status().toLowerCase(Locale.ROOT)", "r -> (String) null", "killed"),
    ("nobody says that nothing was verified", O, '            "the declarations say who answers for an identity; nobody verified it",\n', "", "killed"),
    ("personal roles are not mentioned to who asks about a person", O, "report.person().ifPresent(p -> out.addAll(PERSONAL_ROLES));", "", "killed"),
    ("JSON with characters of the source", O, ".enable(JsonWriteFeature.ESCAPE_NON_ASCII)", "", "killed"),
    ("the state of the observation is not said", O, "code(e.observed().standing())", '"current"', "killed"),
    ("the time is that of the evaluation", O, "e.observed().since().toString()", "java.time.Instant.EPOCH.toString()", "killed"),
    ("the bounds of the evaluation are not kept", G, "new SourceLoader(same(session), bounds).load(sources", "new SourceLoader(same(session), new Bounds(10, 1000000, 1000000, 500, java.time.Duration.ofHours(1))).load(sources", "killed"),
    ("the text forgets what it does not list", X, "if (!left.isEmpty()) {", "if (false) {", "killed"),
    ("the text hides part of what a person answers for", X, "if (report.person().isEmpty()) {", "if (true) {", "killed"),
    ("the text shows a line break", X, "case Character.CONTROL, ", "case ", "killed"),
    ("the text turns around", X, "Character.FORMAT, ", "", "killed"),
    ("a backslash is not doubled", X, "c == '\\\\' ? \"\\\\\\\\\" : ", "", "killed"),
    ("a value with spaces is two values", X, '[^\\\\s\\"()/]+', '[^\\"()/]+', "killed"),
    ("a violation is not said in the text", X, 'case VIOLATION -> (e.person().isPresent() ? "NO SUCH PERSON NOW: " : "NO VALID OWNER: ") + ', 'case VIOLATION -> ""  + ', "killed"),
    ("the text says that an incomplete source was read", X, 'case NOT_COMPLETE -> "NOT READ COMPLETELY";', 'case NOT_COMPLETE -> "read completely";', "killed"),
    ("the text says that a source never read was read", X, 'case NEVER_READ -> "NEVER READ";', 'case NEVER_READ -> "read completely";', "killed"),
    ("the text calls what is not evaluable a violation", X, 'case NOT_EVALUABLE -> "NOT EVALUABLE: " + why;', 'case NOT_EVALUABLE -> "NO VALID OWNER: " + why;', "killed"),
    ("the text forgets undeclared sources", X, "for (NotDeclared s : report.notDeclared()) {", "for (NotDeclared s : List.<NotDeclared>of()) {", "killed"),
    ("the text says that what may exist is not there", X, '"not found, and the source was not read completely: it may exist"', '"not in the perimeter that is read"', "killed"),
    ("the text forgets the end of an exception", X, '.map(t -> " (accepted until " + t + ")")', '.map(t -> "")', "killed"),
    ("the text does not say that the rule judged nothing", X, 'return "NOT JUDGED: " + why;', "return why;", "killed"),
    ("the text forgets a waiting run", X, 'forEach(r -> why.add("a discovery is received and not published yet"))', "forEach(r -> { })", "killed"),
    ("the JSON forgets the end of an exception", O, "e.acceptedUntil().map(Object::toString).orElse(null)", "null", "killed"),
    ("part of a report ends with 0", O, 'ReportOutput.write(out, environment.get("IDENTIVYR_OWNERS_REPORT"));', "System.out.writeBytes(out);", "killed"),
    ("an option in other letters is ignored", O, 'name.toLowerCase(Locale.ROOT).replaceAll("[-_]", "")', 'name.replaceAll("[-_]", "")', "killed"),
    ("an option with another prefix is ignored", O, ' || letters.contains("ownersreport")', "", "killed"),
]
