#!/usr/bin/env python3
"""Deliberate faults in the console's access page (M2-12), one at a time, in temporary copies of frontend/.

    tools/mutation/m2_12_access_console.py [TEXT ...]    only the faults whose name contains one of the texts

A fault counts as detected only if a test fails: a copy that does not compile is reported as broken. Needs
`npm ci` in frontend/. Exit status 0 only if every fault was detected.
"""
import concurrent.futures
import os
import pathlib
import queue
import shutil
import signal
import subprocess
import sys
import tempfile

FRONTEND = pathlib.Path(__file__).resolve().parents[2] / "frontend"
ACCESS = "src/app/access/"
SPECS = "**/*.spec.ts"
COPIES = 3

# name, file under src/app/access, text, replacement (first occurrence)
FAULTS = [
    ('UNKNOWN worded as denied','access-text.ts',"title: 'Not determinable'","title: 'Denied'"),
    ('UNKNOWN styled as denied','access-text.ts',"tone: 'unknown',\n","tone: 'denied',\n"),
    ('UNKNOWN explained as no access','access-text.ts',"The evaluator cannot tell whether this request is allowed. The access may exist or not.","There is no access."),
    ('CONFIRMED uncertain loses its words','access-text.ts',"title: 'Confirmed, with uncertain evidence'","title: 'Confirmed'"),
    ('DENIED uncertain loses its words','access-text.ts',"title: 'Denied, with uncertain evidence'","title: 'Denied'"),
    ('POTENTIAL worded as access','access-text.ts',"title: `Potential: ${NOT_CONFIRMED}`","title: 'Confirmed'"),
    ('reported currency omitted','access-answer.ts',"show('' + a.currency)","''"),
    ('limits hidden','access-answer.ts',"@for (l of a.limits; track","@for (l of a.limits.slice(1); track"),
    ('unmodelled paths hidden','access.page.ts','[unmodelledPaths]="unmodelledPaths()"',''),
    ('reasons hidden','access-answer.ts','[items]="a.reasons"','[items]="[]"'),
    ('definitive computed','access-answer.ts',"@if (a.definitive) {","@if (a.outcome !== 'UNKNOWN') {"),
    ('contradiction accepted','access-text.ts',"known === undefined || contradictory","known === undefined"),
    ('hypothesis left out of the title','access-text.ts',"answer.conditionalOn.length > 0 ?","answer.conditionalOn.length > 9 ?"),
    ('hypothesis notice hidden','access-answer.ts',"@if (a.conditionalOn.length > 0)","@if (a.conditionalOn.length > 9)"),
    ('unknown code dropped','access-text.ts',"Object.hasOwn(CODE_TEXT, code) ? CODE_TEXT[code] : null","CODE_TEXT[code] ?? null"),
    ('incomplete answer shown','access.page.ts',"this.askedList() === null && isEvaluation(value) ? value","this.askedList() === null ? value as AccessEvaluation"),
    ('missing path silent','access-answer.ts','data-testid="missing-path"',''),
    ('refusal 422 guessed','access-api.ts',"QUESTION_CODES.has(refusal.code) ? 'question' : 'other'","'question'"),
    ('429 without wait','../identity/identity-api.ts',"error.headers.get('Retry-After')","null"),
    ('refusal code hidden','access-refusal.ts',"{{ show(r.code) }}",""),
    ('refusal without disclaimer','access-refusal.ts',"this is neither a denial nor","this is"),
    ('body of a 403 trusted','access-refusal.ts',"['unauthenticated', 'forbidden', 'network', ","['unauthenticated', 'network', "),
    ('question in the URL','access-api.ts',"{ url: URLS[question.format], method: 'POST'","{ url: URLS[question.format] + '?u=' + JSON.stringify(question), method: 'POST'"),
    ('question logged','access.page.ts',"this.cancelled.set(false);","this.cancelled.set(false); console.debug(JSON.stringify(question));"),
    ('question stored','access.page.ts',"this.cancelled.set(false);","this.cancelled.set(false); sessionStorage.setItem('q', JSON.stringify(question));"),
    ('field autocompletes','kubernetes-question.ts','<input id="access-user" class="wide" type="text" required autocomplete="off"','<input id="access-user" class="wide" type="text" required autocomplete="on"'),
    ('empty hypothesis as none','kubernetes-question.ts',"this.supposing() ? this.groups() : null","this.supposing() && this.groups().length ? this.groups() : null"),
    ('text trimmed','kubernetes-question.ts',"filter((line) => line !== '')","map((l) => l.trim()).filter((line) => line !== '')"),
    ('core group omitted','kubernetes-question.ts',"apiGroup: resource ? t.apiGroup : null","apiGroup: optional(t.apiGroup)"),
    ('second question while busy','kubernetes-question.ts',"if (this.busy())","if (false)"),
    ('cancel keeps the request','access.page.ts',"this.question.set(null);\n",""),
    ('stale form unnoticed','access.page.ts',"this.edited.set(false);","this.edited.set(false); this.edited.set = () => {};"),
    ('invisible characters hidden','access-text.ts',"return text.replace(","return text; text.replace("),
    ('related way hidden','access-text.ts',"answer.outcome === 'DENIED' && answer.reasons","answer.outcome === 'POTENTIAL' && answer.reasons"),
    ('one related way forgotten','access-text.ts',"  'granted-on-columns',\n",""),
    ('PostgreSQL privilege kept across types','postgresql-question.ts',"previous && privileges.includes(previous.value)","previous"),
    ('PostgreSQL role trimmed','postgresql-question.ts',"nativeId: this.role()","nativeId: this.role().trim()"),
    ('PostgreSQL role and object swapped','postgresql-question.ts',"nativeId: this.object()","nativeId: this.role()"),
    ('PostgreSQL second question while busy','postgresql-question.ts',"if (this.busy())","if (false)"),
    ('PostgreSQL field autocompletes','postgresql-question.ts','<input id="access-object" class="wide" type="text" required autocomplete="off"','<input id="access-object" class="wide" type="text" required autocomplete="on"'),
    ('PostgreSQL hypothesis sent','postgresql-question.ts',"hypotheses: {} }","hypotheses: { declaredGroups: null } }"),
    ('PostgreSQL step limit read as a fault','access-api.ts',", 'postgresql-max-steps'",""),
    ('PostgreSQL shown with the Kubernetes form','access.page.ts',"d.domain === postgresql","d.domain === ''"),
    ('opens on a domain without sources','access.page.ts',"forms.find((d) => d.sources.length > 0) ?? ",""),
    ('repeated spaces hidden','access-text.ts',"| {2,}/gu","/gu"),
    ('outer spaces hidden','access-text.ts',"|^ +| +$",""),
    ('blank letters hidden','access-text.ts',"\\p{Default_Ignorable_Code_Point}",""),
    ('blank Braille hidden','access-text.ts',"\\u2800]","]"),
    ('groups joined','access-answer.ts',"value.map(visible)","value.map(visible).join(', ')"),
    ('time of the answer hidden','access-answer.ts',"Evaluated at {{ show(a.provenance.evaluatedAt) }}.",""),
    ('focus lost on cancel','access.page.ts',"    this.cancelled.set(true);\n    this.form()?.focusAsk();","    this.cancelled.set(true);"),
    ('focus lost on ask again','access.page.ts',"    this.evaluationPage.retry();\n    this.form()?.focusAsk();","    this.evaluationPage.retry();"),
    ('malformed reason accepted','access-api.ts',"isListOf(value['reasons'], isCoded)","Array.isArray(value['reasons'])"),
    ('PostgreSQL focus lost on cancel','access.page.ts',"?? this.postgresqlForm() ",""),
    ('directory subject and group swapped','directory-question.ts',"nativeId: this.group()","nativeId: this.account()"),
    ('person sent as an account','directory-question.ts',"? { kind: 'person', identityId: this.person() }","? { kind: 'account', type: this.type(), nativeId: this.person() }"),
    ('undeclared kind of subject offered','directory-question.ts',".filter((k) => k === 'account' || k === 'person')",""),
    ('account of the person hidden','access-answer.ts',"@if (a.association; as link) {\n            <div","@if (a.limits.length > 999 && a.association; as link) {\n            <div"),
    ('reservations of the link hidden','access-answer.ts','[items]="coded(link.qualifications)"','[items]="[]"'),
    ('person without an account shown','access-api.ts',"isAssociated(value['question'], value['association']) &&",""),
    ('membership worded as a grant','access-text.ts',"answer.question.domain === 'active-directory-membership'","Object.hasOwn({}, key)"),
    ('limit of the identities as unknown','access-api.ts',"|| code.startsWith('identity-')",""),
    ('directory focus lost on cancel','access.page.ts'," ?? this.directoryForm()",""),
    ('code of the projection without a meaning','access-text.ts',"'endpoint-unresolved':","'endpoint-resolved':"),
    ('link of another person accepted', 'access-api.ts', "association['identityId'] === subject['identityId']", "isText(association['identityId'])"),
    ('candidate link accepted', 'access-api.ts', "association['outcome'] === 'CONFIRMED'", "isText(association['outcome'])"),
    ('uncertain link accepted', 'access-api.ts', "association['currency'] === 'CONTEMPORARY'", "isText(association['currency'])"),
    ('malformed rule of the link accepted', 'access-api.ts', "['basis', 'qualifications'].every", "['qualifications'].every"),
    ('missing rule of the link unsaid', 'access-answer.ts', "names.length === 0 ? 'a rule it does not name'", "false ? ''"),
    ('certainty of the link hidden', 'access-answer.ts', '{{ show(link.currency) }}', ''),
    ('digest of the link hidden', 'access-answer.ts', "{{ show('' + link.contextDigest) }}", ''),
    ('account of the directory trimmed', 'directory-question.ts', 'nativeId: this.account() }', 'nativeId: this.account().trim() }'),
    ('account of the directory in lower case', 'directory-question.ts', 'nativeId: this.account() }', 'nativeId: this.account().toLowerCase() }'),
    ('person trimmed', 'directory-question.ts', 'identityId: this.person() }', 'identityId: this.person().trim() }'),
    ('person in lower case', 'directory-question.ts', 'identityId: this.person() }', 'identityId: this.person().toLowerCase() }'),
    ('group trimmed', 'directory-question.ts', 'nativeId: this.group() }', 'nativeId: this.group().trim() }'),
    ('type of the object fixed', 'postgresql-question.ts', 'type: this.type(), nativeId: this.object()', "type: 'pg.relation', nativeId: this.object()"),
    ('PostgreSQL source chosen among several', 'postgresql-question.ts', 'sources.length === 1 ? sources[0]', 'sources.length > 0 ? sources[0]'),
    ('directory source chosen among several', 'directory-question.ts', 'sources.length === 1 ? sources[0]', 'sources.length > 0 ? sources[0]'),
    ('change of the PostgreSQL form unsaid', 'access.page.ts', '(ask)="ask($event)" (edited)="change()" />\n              } @else if (d.domain === directory)', '(ask)="ask($event)" />\n              } @else if (d.domain === directory)'),
    ('change of the directory form unsaid', 'access.page.ts', '(ask)="ask($event)" (edited)="change()" />\n              } @else {\n', '(ask)="ask($event)" />\n              } @else {\n'),
    ('change of the domain unsaid', 'access.page.ts', '=== name));\n    this.change();', '=== name));'),
    ('membership without its reservations', 'access-text.ts', "'The directory stores this membership, but the evidence has reservations: the reasons below say which.'", "'The directory stores this membership.'"),
    ('non-membership without its reservations', 'access-text.ts', "'The evaluated data do not contain this membership, but the evidence has reservations: the reasons below say which.'", "'The evaluated data do not contain this membership.'"),
    ('another way beside any answer', 'access-text.ts', "answer.outcome === 'DENIED' && answer.reasons.some", 'answer.reasons.some'),
    ('domain without forward questions offered', 'access.page.ts', " && d.questions.includes('forward')", ''),
    ('example the core refuses', 'postgresql-question.ts', "example: 'schema:app.sales/16384.17000'", "example: 'app.sales/16384.17000'"),
    ('another way not announced', 'access.page.ts', "namesRelatedWay(answer) ? '", "false ? '"),
    ('account of the person not announced', 'access.page.ts', "answer.association ? '", "false ? '"),
    ('refused session keeps the page','access.page.ts',"@if (capabilitiesPage.error(); as error)","@if (capabilities.error(); as error)"),
]


def tests(copy):
    # A session of its own, so that a run that never ends is stopped with its children.
    with subprocess.Popen(["npx", "ng", "test", "--watch=false", f"--include={ACCESS}{SPECS}"], cwd=copy,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True) as run:
        try:
            output, _ = run.communicate(timeout=180)
        except subprocess.TimeoutExpired:
            os.killpg(run.pid, signal.SIGKILL)
            return None, ""
    return run.returncode, output


def attempt(fault, copies):
    name, file, text, replacement = fault
    copy = copies.get()
    path = copy / ACCESS / file
    original = path.read_text(encoding="utf-8")
    try:
        if text not in original:
            return name, "NOT APPLIED"
        path.write_text(original.replace(text, replacement, 1), encoding="utf-8")
        code, output = tests(copy)
        if code is None:
            return name, "NEVER ENDED"
        if code == 0:
            return name, "SURVIVED"
        return name, "detected" if "Failed Tests" in output else "BROKEN"
    finally:
        path.write_text(original, encoding="utf-8")
        copies.put(copy)


def main(wanted):
    faults = [f for f in FAULTS if not wanted or any(w in f[0] for w in wanted)]
    with tempfile.TemporaryDirectory() as root:
        copies = queue.Queue()
        for i in range(COPIES):
            copy = pathlib.Path(root) / str(i)
            shutil.copytree(FRONTEND, copy, symlinks=True,
                            ignore=lambda d, _: {"dist", ".angular"} if pathlib.Path(d) == FRONTEND else set())
            copies.put(copy)
        if tests(copy)[0] != 0:
            print("the tests fail without any fault: nothing can be told from them")
            return 1
        with concurrent.futures.ThreadPoolExecutor(COPIES) as pool:
            results = list(pool.map(lambda f: attempt(f, copies), faults))
    for name, result in results:
        print(f"{result:12} {name}")
    detected = sum(result == "detected" for _, result in results)
    print(f"{detected} of {len(results)} detected")
    return 0 if results and detected == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
