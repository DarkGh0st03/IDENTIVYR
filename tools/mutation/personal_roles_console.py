#!/usr/bin/env python3
"""Deliberate faults in what the console says of a PostgreSQL role that the declarations give to a person who is not there (G02),
run by the runner of the access page (M2-12).

    tools/mutation/personal_roles_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/governance/"
TEXT, LIST, DETAIL, EVENTS = "governance-text.ts", "findings.page.ts", "finding-detail.page.ts", "recorded-events.ts"
SCHEMA = "../../testing/contract-schema.ts"

runner.FAULTS = [
    # The title and the words.
    ("the title of the rule for a role of a person", TEXT, "kind === 'personal-role-without-person' ? 'Role of", "kind === '?' ? 'Role of"),
    ("the title of a role of a person for every kind", TEXT, "kind === 'personal-role-without-person' ? 'Role of", "kind !== undefined ? 'Role of"),
    ("the kind without words", TEXT, "  'personal-role-without-person': 'A PostgreSQL role is declared to be of a person who is not there',\n", ""),
    ("the role said to be the person's", TEXT, "A PostgreSQL role is declared to be of a person who is not there", "The PostgreSQL role of a person who is not there"),
    ("the words of an account for a role", TEXT, "return kind === 'personal-role-without-person' ? textOf(ROLE_PROBLEM_TEXT", "return kind === '?' ? textOf(ROLE_PROBLEM_TEXT"),
    ("the words of a role for an account", TEXT, "return kind === 'personal-role-without-person' ? textOf(ROLE_PROBLEM_TEXT", "return kind !== '?' ? textOf(ROLE_PROBLEM_TEXT"),
    ("a problem that a role never has in the words of an owner", TEXT, "textOf(ROLE_PROBLEM_TEXT, problem)", "textOf({ ...PROBLEM_TEXT, ...ROLE_PROBLEM_TEXT }, problem)"),
    ("the login of the role unsaid", TEXT, "the person left, and the role can still log in", "the person left"),
    ("a person gone from HR as one who left", TEXT, "PERSON_NO_LONGER_IN_HR: 'the person is no longer in the HR data',", "PERSON_NO_LONGER_IN_HR: 'the person left, and the role can still log in',"),
    ("an unknown number as a person gone from HR", TEXT, "UNKNOWN_PERSON: 'the HR data never had this employee number'", "UNKNOWN_PERSON: 'the person is no longer in the HR data'"),
    ("no words when the person is employed", TEXT, "  'declared-person-employed': 'The person whom the declarations name now for the role is employed.',\n", ""),
    ("no words when HR holds nobody", TEXT, "  'no-person-in-hr': 'The HR data were read and hold nobody, so nobody is called missing.',\n", ""),
    # The list and the history.
    ("the list with the title of the rule", LIST, "{{ titleOf(f.rule, f.kind) }}", "{{ titleOf(f.rule, undefined) }}"),
    ("the list with the words of an account", LIST, "{{ problemOf(f.kind, f.problem) }}", "{{ problemOf('', f.problem) }}"),
    ("the history with the title of the rule", EVENTS, "titleOf(e.rule, e.detail?.kind)", "titleOf(e.rule, undefined)"),
    ("the history with the words of an account", EVENTS, "problemOf(d.kind, d.problem)", "problemOf('', d.problem)"),
    # The page of the finding.
    ("the page with the title of the rule", DETAIL, "titleText(finding.rule, finding.kind)", "titleText(finding.rule, undefined)"),
    ("the page with the words of an account", DETAIL, "problemOf(f.kind, f.problem)", "problemOf('', f.problem)"),
    ("the person hidden", DETAIL, "The declarations say that this role is of <idv-object-ref [ref]=\"d.declaredPerson\" />.", "The declarations say that this role is of a person."),
    ("the ownership as a fact", DETAIL, "The declarations say that this role is of", "This role is of"),
    ("not verified, unsaid", DETAIL, " Nobody verified it. The role is allowed", " The role is allowed"),
    ("not tried, unsaid", DETAIL, "The role is allowed to log in: that\n            somebody can enter was not tried.", "The person can still enter."),
    ("the block never shown", DETAIL, "@else if (personalRole(); as d)", "@else if (f.id === '' && personalRole(); as d)"),
    ("the block for another kind", DETAIL, "this.as<PersonalRoleWithoutPerson>('personal-role-without-person')", "this.as<NoValidOwner>('no-valid-owner') as unknown as PersonalRoleWithoutPerson | null"),
    ("what to do said of a closed one", DETAIL, "@if (f.state === 'OPEN') {\n            <p data-testid=\"what-to-do\">", "@if (true) {\n            <p data-testid=\"what-to-do\">"),
    ("what to do never said", DETAIL, "@if (f.state === 'OPEN') {\n            <p data-testid=\"what-to-do\">", "@if (f.id === '') {\n            <p data-testid=\"what-to-do\">"),
    ("a person who left as one missing from HR", DETAIL, "@if (d.problem === 'PERSON_TERMINATED' || leftBeforeRecordWent())", "@if (leftBeforeRecordWent())"),
    ("one whose last record said that they left as one who may be there", DETAIL, "@if (d.problem === 'PERSON_TERMINATED' || leftBeforeRecordWent())", "@if (d.problem === 'PERSON_TERMINATED')"),
    ("one whose last record said that they were there as one who left", DETAIL, " && e.values['employment'] === 'terminated'", ""),
    ("the last record of a person who left unsaid", DETAIL, "@if (leftBeforeRecordWent()) {", "@if (f.id === '') {"),
    ("a record that is there called gone", DETAIL, "this.personalRole()?.problem === 'PERSON_NO_LONGER_IN_HR' &&", "this.personalRole() !== null &&"),
    ("the employment read from any object", DETAIL, "e.role === 'declared-person' && ", ""),
    ("an unknown person as one who left", DETAIL, "@else if (d.problem === 'PERSON_NO_LONGER_IN_HR')", "@else if (d.problem !== '?')"),
    ("a person missing from HR as an unknown one", DETAIL, "@else if (d.problem === 'PERSON_NO_LONGER_IN_HR')", "@else if (d.problem === '?')"),
    ("wrong declarations not thought of", DETAIL, " If the declarations name the wrong person, they are to be corrected.", ""),
    ("a person missing from HR surely left", DETAIL, "The person may have left: then whoever administers the server", "The person left: whoever administers the server"),
    ("wrong HR data not thought of", DETAIL, " If the person is still there, the HR\n                data are to be corrected.", ""),
    ("a right number missing from HR not thought of", DETAIL, " If it is right, the person is missing from the HR data.", ""),
    ("the way that only closes the finding unsaid", DETAIL, "To declare the role without a person would close the finding, and nobody would lose the access.", ""),
    # Closed because the declarations changed.
    ("closed by the declarations, unsaid", DETAIL, "@if (personNoLongerNamed())", "@if (false)"),
    ("every closure put on the declarations", DETAIL, "r.code === 'declared-personal')", "r.code !== '')"),
    ("an open one called closed by the declarations", DETAIL, "finding?.state === 'CLOSED' && finding.kind === 'personal-role-without-person'", "finding?.kind === 'personal-role-without-person'"),
    ("another kind called closed by the declarations", DETAIL, "finding?.state === 'CLOSED' && finding.kind === 'personal-role-without-person'", "finding?.state === 'CLOSED'"),
    ("closed taken for access removed", DETAIL, " This does not say that anybody lost the access.", ""),
    # The shape of the answers.
    ("a finding without the person accepted", SCHEMA, "'UNKNOWN_PERSON'), declaredPerson: ref })", "'UNKNOWN_PERSON'), declaredPerson: nul(ref) })"),
    ("any problem accepted", SCHEMA, "problem: oneOf('PERSON_TERMINATED', 'PERSON_NO_LONGER_IN_HR', 'UNKNOWN_PERSON'), declaredPerson", "problem: str, declaredPerson"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
