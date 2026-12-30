#!/usr/bin/env python3
"""Deliberate faults in what the console says of a PostgreSQL server's privileges (G08) and of approved members (G04), run by
the runner of the access page (M2-12).

    tools/mutation/governance_database_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/governance/"
API, TEXT, UI, LIST = "governance-api.ts", "governance-text.ts", "governance-ui.ts", "findings.page.ts"
DETAIL, PAGE, PAST, EVENTS = "finding-detail.page.ts", "evaluation.page.ts", "history-api.ts", "recorded-events.ts"

runner.FAULTS = [
    # Where the findings are.
    ("a finding without an address", API, "/^G(?!00)\\d{2}:", "/^G(0[1-79]|10):"),
    ("not among the filters", API, ", 'G08', 'G09', 'G10'] as const", ", 'G09', 'G10'] as const"),
    ("the name of an approval twice", UI, "(rule === 'G08' && name === object.nativeId)", "false"),
    ("every name of G08 hidden", UI, "rule === 'G08' && name === object.nativeId", "rule === 'G08'"),
    ("the name of an approval of a binding hidden", UI, "rule === 'G08' && name === object.nativeId", "name === object.nativeId"),
    ("an approved member shown as in the group", TEXT, " || isApproval(object.type) ? 'for'", " ? 'for'"),
    ("an approved member taken for an observed object", TEXT, "  'governance.approved-member': APPROVAL_TEXT,\n", ""),
    ("an approved membership taken for an observed object", TEXT, "  'governance.approved-database-membership': APPROVAL_TEXT,\n", ""),
    ("an approved grant taken for an observed object", TEXT, "  'governance.approved-database-grant': APPROVAL_TEXT,\n", ""),
    ("a pair of groups taken for an approval", TEXT, "return declaredText(type) === APPROVAL_TEXT", "return declaredText(type) !== null"),
    ("too much worded as too little", TEXT, "it gives more than was approved", "what is there does not cover all that was approved"),
    ("a part worded as missing", TEXT, "PARTIAL: 'what is there does not cover all that was approved'", "PARTIAL: 'a complete reading does not have it'"),
    ("the privileges of an owner as a grant", TEXT, "so these are its own privileges and not a grant. Whether it should own the object is not judged.", "so this is as approved."),
    # What was found and what was approved.
    ("role and member exchanged", DETAIL, "{{ show(d.role) }}", "{{ show(d.member) }}"),
    ("the member hidden", DETAIL, "<bdi class=\"ref-id\">{{ show(d.member) }}</bdi>", ""),
    ("everybody shown as a role", DETAIL, "@if (d.grantee.public)", "@if (false)"),
    ("a role shown as everybody", DETAIL, "@if (d.grantee.public)", "@if (!d.grantee.public)"),
    ("the schema hidden", DETAIL, "@if (d.on.schema)", "@if (d.on.schema === '?')"),
    ("the database hidden", DETAIL, "@if (d.on.database)", "@if (d.on.database === '?')"),
    ("a database inside no database", DETAIL, "@if (d.on.database)", "@if (true)"),
    ("the kind of the object hidden", DETAIL, "<dd>{{ show(d.on.kind) }} ", "<dd>"),
    ("the approved state as the observed one", DETAIL, "[rights]=\"d.observed\"", "[rights]=\"d.approved ?? d.observed\""),
    ("the observed state as the approved one", DETAIL, "[rights]=\"a\"", "[rights]=\"d.observed\""),
    ("nothing approved unsaid", DETAIL, "<p>Nothing: no approval names it.</p>", ""),
    ("ADMIN read as INHERIT", DETAIL, "yes(r.admin)", "yes(r.inherit)"),
    ("INHERIT read as SET", DETAIL, "yes(r.inherit)", "yes(r.set)"),
    ("SET read as INHERIT", DETAIL, "yes(r.set)", "yes(r.inherit)"),
    ("what can be given to others hidden", DETAIL, "list(r.grantable)", "list([])"),
    ("privileges with invisible characters", DETAIL, "names.map(visible).join", "names.join"),
    ("a role with invisible characters", DETAIL, "{{ show(d.grantee.role ?? '') }}", "{{ d.grantee.role }}"),
    ("an object with invisible characters", DETAIL, "{{ show(d.on.name) }}", "{{ d.on.name }}"),
    ("other grantors unsaid", DETAIL, "@if (!approval(f.object.type)) {", "@if (false) {"),
    ("an approval as a row of the server", DETAIL, "@if (!approval(f.object.type)) {", "@if (true) {"),
    # Absence.
    ("missing without a complete reading", DETAIL, "@if (absenceShown(f.shown.coverage)) {\n                  <p>Nothing", "@if (true) {\n                  <p>Nothing"),
    ("no warning that the absence is not shown", DETAIL, "@if (approval(f.object.type) && !absenceShown(f.shown.coverage))", "@if (false)"),
    ("a warning on what is there", DETAIL, "@if (approval(f.object.type) && !absenceShown", "@if (approval(f.object.type) || !absenceShown"),
    ("a missing one with an observed state", DETAIL, "@if (d.problem === 'MISSING') {", "@if (false) {"),
    ("a part as nothing", DETAIL, "@if (d.problem === 'MISSING') {", "@if (approval(f.object.type)) {"),
    ("a member missing without a complete reading", DETAIL, "@if (absenceShown(f.shown.coverage)) {\n            <p>", "@if (absenceShown(f.shown.coverage) || f) {\n            <p>"),
    ("member and group exchanged", DETAIL, "<idv-object-ref [ref]=\"d.member\" /> is approved for the group <idv-object-ref [ref]=\"d.group\" />",
     "<idv-object-ref [ref]=\"d.group\" /> is approved for the group <idv-object-ref [ref]=\"d.member\" />"),
    ("a missing member shown as raw data", DETAIL, "this.as<ApprovedMemberMissing>('approved-member-missing')", "null as ApprovedMemberMissing | null"),
    ("an approved grant shown as raw data", DETAIL, " ?? this.as<DatabaseGrant>('approved-database-grant-missing')", ""),
    ("a correction offered", DETAIL, "@if (f.rule === 'G03')", "@if (f.rule === 'G03' || f.rule === 'G08' || f.rule === 'G04')"),
    # What could not be judged.
    ("how many an entry stands for hidden", PAGE, "@if (n.count; as count)", "@if (null; as count)"),
    ("one too many", PAGE, "{{ count - 1 }}", "{{ count }}"),
    ("every entry as one object", TEXT, "=> n.count ?? 1", "=> 1"),
    ("a complete folded list as incomplete", TEXT, "return listed === total\n", "return listed < 0\n"),
    ("an incomplete folded list as complete", TEXT, "return listed === total\n", "return listed > 0\n"),
    ("a folded list as a list of single objects", TEXT, "if (listed === entries)", "if (listed >= entries)"),
    ("beside G07, how many stand for others unsaid", TEXT, "${listed > entries ? `, which stand for at least ${listed}` : ''}", ""),
    ("more objects than counted accepted", TEXT, "listedObjects(d) > e.objectsNotEvaluable", "false"),
    ("a count below two accepted", TEXT, "n.count !== undefined && n.count < 2", "false"),
    ("a withdrawn approval counted as not read", TEXT, "ABSENT: 'No longer read, or withdrawn'", "ABSENT: 'Not in the reading'"),
    ("the limits of the rule unsaid", PAGE, "@if (databases(doc))", "@if (false)"),
    ("the limits said where the rule did not run", PAGE, "@if (databases(doc))", "@if (true)"),
    ("columns left out of the limits", PAGE, "SELECT given on every column of a table\n              gives no finding.", ""),
    ("types and default privileges left out of the limits", PAGE, "or on types, default privileges, who", "who"),
    ("an empty list of G08 without its limits", LIST, "@if (filter().rule === 'G08')", "@if (false)"),
    ("the limits of G08 for every rule", LIST, "@if (filter().rule === 'G08')", "@if (true)"),
    ("counted approvals unsaid", PAGE, "So does G04 for a group whose members are listed in\n            full, and G08.", ""),
    # An evaluation of before.
    ("the name of what was granted hidden", EVENTS, "@if (e.detail?.name; as name)", "@if (null; as name)"),
    ("the name of an approval twice in the history", EVENTS, "@if (name !== e.object.nativeId)", "@if (true)"),
    ("an approval blamed for not naming its group", EVENTS, "@else if (!approval(e.object.type))", "@else"),
    ("a missing member that names no group accepted", PAST, "'member-not-admitted', 'approved-member-missing', ", "'member-not-admitted', "),
    ("a name that is no text accepted", PAST, " && isOptionalText(value['name'])", ""),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
