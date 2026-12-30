#!/usr/bin/env python3
"""Deliberate faults in what a role reaches, which groups a principal is in and whom an identity could become (FR-048, FR-049, UIR-006), run by the
runner of the access page.

    tools/mutation/lists_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.SPECS = "lists.spec.ts"
API, PAGE, WORDS, PREPARE, OVER, ASK = "lists-api.ts", "access.page.ts", "lists-text.ts", "lists-prepare.ts", "access-handover.ts", "ask-about.ts"
ROLE, GROUPS, STEPS, FORM, PARTS, REFUSAL = "role-answer.ts", "membership-answer.ts", "steps-answer.ts", "identity-question.ts", "list-parts.ts", "reach-text.ts"
PG, AD, REACH, PRINCIPAL = "postgresql-question.ts", "directory-question.ts", "reach-question.ts", "../identity/principal-detail.page.ts"
runner.FAULTS = [
    # An answer that does not hold together
    ("answer about another identity", API, "about.every(([key, v]) => subject[key] === v) &&", ""),
    ("complete with a reason", API, "value['complete'] === true ? !some(why)", "value['complete'] === true ? true"),
    ("answer without its limits", API, "isSome(value['limits'], isText) &&", ""),
    ("answer within another part", API, "(value['question'] as Rec)['within'] !== asked.within ||", ""),
    ("complete role without a boundary", API, "asked.within !== null &&", ""),
    ("unread part unsaid", API, "((value['unreadable'] === 0 && value['notEvaluated'] === 0) || some(value['why']))", "true"),
    ("numbers that the lines contradict", API, "p.listed === (listed.get(p.partition)?.size ?? 0) &&", ""),
    ("groups said to be complete", API, "|| value['complete'] !== false ||", "||"),
    ("open groups that are not as many as said", API, "undecidedGroups.length === (onlyCounted ? 0 : undecided) &&", ""),
    ("group confirmed and open", API, "lines.every((l) => onlyCounted || named.has(l.group.nativeId) === (l.outcome === 'UNKNOWN'))", "lines.length >= 0"),
    ("chain that starts further on", API, "l.before < i && l.length === lines[l.before].length + 1", "l.length >= 1"),
    ("step taken by somebody else", API, "lines.every((l) => sameRef(l.by, l.before === null ? subject : lines[l.before].role)) &&", ""),
    ("account of another namespace", API, "l.by.startsWith(start)", "l.by !== start"),
    ("superuser reached and unsaid", API, "value['reachesSuperuser'] === reaches &&", ""),
    ("step called confirmed", API, "isObject(value) && value['outcome'] === 'POTENTIAL' &&", "isObject(value) &&"),
    ("step that needs nothing", API, "&& isSome(value['residualConditions'], isCoded)", "&& isListOf(value['residualConditions'], isCoded)"),
    ("complete with a doubt", API, "|| (value['complete'] === true && some(value['undecided']))", ""),
    # What a role reaches
    ("superuser unsaid", ROLE, "@if (a.superuser === true) {\n        <p class", "@if (false) {\n        <p class"),
    ("superuser unknown unsaid", ROLE, "@else if (a.superuser === null) {", "@else if (false) {"),
    ("incomplete role called complete", ROLE, "@if (a.complete) {", "@if (true) {"),
    ("complete although not determinable", ROLE, "@if (undetermined(); as n) {", "@if (0; as n) {"),
    ("role not observed unsaid", ROLE, "@if (!a.subjectObserved) {", "@if (false) {"),
    ("doubt among what it has", ROLE, ".privileges.filter((p) => p.outcome === outcome)", ".privileges.filter((p) => outcome === 'CONFIRMED' || p.outcome === outcome)"),
    ("different privileges written together", ROLE, "JSON.stringify({ ...held, privilege: null })", "held.outcome"),
    ("column as the whole table", ROLE, "@if (l.column !== null) {, <strong", "@if (false) {, <strong"),
    ("owner in doubt or not alike", ROLE, "<strong>It owns the object</strong>", "<strong>It may own the object</strong>"),
    ("rule in doubt as certain", ROLE, "@if (e.outcome === 'UNKNOWN') {", "@if (false) {"),
    ("not examined unsaid", ROLE, "sum + p.notEvaluated", "sum"),
    ("left open unsaid", ROLE, "@if (p.why.length > 0) {", "@if (false) {"),
    ("empty as nothing", ROLE, "...(complete ? [] : ['The list", "...(true ? [] : ['The list"),
    ("unknown role to switch to as none", ROLE, "return subjectObserved && superuser !== null &&", "return true || superuser !== null &&"),
    ("other roles as its own", ROLE, "<strong>What these roles have is not in the list above.</strong>", "<strong>What these roles have is above.</strong>"),
    ("override in a hidden label", ROLE, "h.names.map(show).join(', ')", "h.names.join(', ')"),
    ("potential not said beforehand", ROLE, "@if (open()) {", "@if (false) {"),
    # Groups
    ("groups as permissions", GROUPS, "<strong>These are groups, not permissions.</strong>", ""),
    ("why there can be other groups hidden", GROUPS, '[items]="a.why"', '[items]="[]"'),
    ("group in doubt as confirmed", GROUPS, "lines: this.answer().lines.filter((l) => l.outcome === 'UNKNOWN')", "lines: []"),
    ("in none although open", GROUPS, "@else if (g.undecided > 0 || !a.subjectObserved) {", "@else if (false) {"),
    ("only counted unsaid", GROUPS, "@if (g.onlyCounted) {", "@if (false) {"),
    ("ways between groups hidden", GROUPS, "@if (l.through.length > 0) {", "@if (false) {"),
    # Whom it could become
    ("superuser already unsaid", STEPS, "@if (r?.superuser === true) {", "@if (false) {"),
    ("superuser among them unsaid", STEPS, "@if (r?.reachesSuperuser) {", "@if (false) {"),
    ("incomplete chains called complete", STEPS, "@if (a.complete) {", "@if (true) {"),
    ("other ways hidden", STEPS, '[codes]="a.notSought"', '[codes]="[]"'),
    ("possible as certain", STEPS, '<span class="tag tag-candidate">Possible, not tried</span>', ""),
    ("example as the one who acts", STEPS, "from.account === null ? visible(from.namespace) : null", "from.account === null ? visible('') : null"),
    ("conditions of the last step only", STEPS, "chain.forEach((at, n) =>", "chain.slice(-1).forEach((at, n) =>"),
    ("condition repeated for each step", STEPS, "JSON.stringify([condition.code, condition.detail])", "JSON.stringify([condition.code, condition.detail, n])"),
    ("chain without its middle", STEPS, "...chain.map((at) => target(lines[at]))", "target(line)"),
    ("impersonation as a token", STEPS, "@if (k.as === 'TOKEN') {", "@if (true) {"),
    ("accounts of a namespace not counted", STEPS, "and {{ k.onlyNamed }} more that", "and others that"),
    ("steps in doubt hidden", STEPS, "@if (a.undecided.length > 0) {", "@if (false) {"),
    ("nobody although open", STEPS, "@else if (r?.superuser !== true && stillOpen().length > 0) {", "@else if (false) {"),
    ("not observed as nobody", STEPS, "...(subjectObserved ? [] :", "...(true ? [] :"),
    ("cannot log in unsaid", STEPS, "@if (r?.canLogin === false) {", "@if (false) {"),
    ("login unknown unsaid", STEPS, "@else if (r?.canLogin === null) {", "@else if (false) {"),
    ("answer to expect unsaid", STEPS, "@if (l.step === 'admin-self-grant') {", "@if (false) {"),
    ("unknown step as a known one", STEPS, "const question = this.step(line.step) === null ? null : roleStepQuestion(line);", "const question = roleStepQuestion(line);"),
    ("jump to another line", STEPS, "go(l.before + 1)", "go(l.before)"),
    ("unknown code not shown", PARTS, ' <span class="code">{{ show(c) }}</span>', ""),
    ("unknown way without a word", PARTS, "?? 'The console has no explanation of this code.'", "?? ''"),
    ("inherited name as a step", WORDS, "Object.hasOwn(STEP_NAME, step) ?", "step in STEP_NAME ?"),
    # Questions that are prepared
    ("column asked as a table", PREPARE, "return line.column === null ?", "return line.column !== 0 ?"),
    ("database asked with its part", PREPARE, "type === 'pg.database' ? nativeId :", "type === 'pg.none' ? nativeId :"),
    ("question that the core refuses", PREPARE, "return line.role.nativeId === DATABASE_OWNER", "return line.role.nativeId === ''"),
    ("step asked of the subject", PREPARE, "role: line.by.nativeId, privilege: 'SET'", "role: '20001', privilege: 'SET'"),
    ("impersonation asked of every account", PREPARE, "resource: 'serviceaccounts', name: line.account", "resource: 'serviceaccounts', name: null"),
    ("group asked of another type", GROUPS, "type: subject.type, account", "type: 'ad.computer', account"),
    ("prepared question sent", PAGE, "this.form()?.focusAsk(); // the control", "(this.form() as unknown as { askButton(): { nativeElement: HTMLElement } }).askButton().nativeElement.click(); // the control"),
    ("old part kept in the form", FORM, "...EMPTY, namespace", "...this.text(), namespace"),
    ("steps offered for a directory", PAGE, "KUBERNETES_DOMAIN, POSTGRESQL_DOMAIN);\n  });\n  protected readonly steppable", "KUBERNETES_DOMAIN, POSTGRESQL_DOMAIN)?.concat(DIRECTORY_DOMAIN) ?? null;\n  });\n  protected readonly steppable"),
    ("list of another format", PAGE, "list.evaluationFormat === evaluation ?", "list.evaluationFormat !== '' ?"),
    ("advice of an account given for a role", REFUSAL, "[`${domain} ${code}`, `${code}`]", "[`${code}`]"),
    ("incompleteness not heard", PAGE, "role.complete ? '' : '. The list is not complete: the role may have more'", "true ? '' : ''"),
    # From another page
    ("handed over twice", OVER, "const handover = this.over() ? null : this.held();\n    this.held.set(null);", "const handover = this.over() ? null : this.held();"),
    ("kept after the session", OVER, "      if (this.over()) {\n        this.held.set(null);", "      if (this.over()) {\n        // kept"),
    ("given to a refused session", OVER, "|| this.access.refusal() !== null", ""),
    ("kept while another page opens", OVER, "if (elsewhere ||", "if ("),
    ("in the state of the navigation", OVER, "navigateByUrl('/access')", "navigateByUrl('/access', { state: { handover } })"),
    ("in the address", OVER, "navigateByUrl('/access')", "navigateByUrl(`/access?about=${JSON.stringify(handover)}`)"),
    ("nothing said when it cannot be asked", PAGE, ": 'The question about the identity of the page you came from cannot be asked: the core does not offer it for that source. This says nothing about the identity.'", ": ''"),
    ("source that the core does not have", PAGE, "|| !domain.sources.includes(prepared.question.source)", ""),
    ("whom a member could become", ASK, "@if (q.domain !== directory) {", "@if (true) {"),
    ("account named by its UID", PRINCIPAL, "return identityQuestion(ref);", "return identityQuestion(ref) ?? accountQuestion(ref.source, ref.nativeId);"),
    ("binding without a namespace", PRINCIPAL, "&& reference.namespace ? accountQuestion(ref.source, accountName(reference.namespace,", "? accountQuestion(ref.source, accountName(reference.namespace ?? '',"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
