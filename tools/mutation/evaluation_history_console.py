#!/usr/bin/env python3
"""Deliberate faults in the console's history of the evaluations (FR-103, UIR-012), run by the runner of the access page (M2-12).

    tools/mutation/evaluation_history_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/governance/"
API, TEXT, UI = "history-api.ts", "history-text.ts", "history-ui.ts"
ATTEMPTS, EVALUATIONS, EVALUATION, EVENTS = "attempts.page.ts", "evaluations.page.ts", "evaluation.page.ts", "recorded-events.ts"
runner.FAULTS = [
    # How an attempt ended
    ("latest: outcome not recorded looks like a success", UI, "[class.notice]=\"a.state !== 'RECORDED'\"", "[class.notice]=\"a.state === 'FAILED' || a.state === 'REFUSED'\""),
    ("attempts: outcome not recorded looks like a success", ATTEMPTS, "[class.tag-candidate]=\"a.state !== 'RECORDED'\"", "[class.tag-candidate]=\"a.reason !== null\""),
    ("outcome not recorded said as a failure", TEXT, "OUTCOME_NOT_RECORDED: 'Outcome not recorded'", "OUTCOME_NOT_RECORDED: 'Failed'"),
    ("outcome not recorded said as running", TEXT, "It is still running, it was stopped, or it failed and that could not be written: the ledger cannot tell which.", "It is still running."),
    ("a failed attempt left out of the page", ATTEMPTS, "@for (a of list.attempts; track a.id)", "@for (a of list.attempts.slice(1); track a.id)"),
    ("a failed attempt left out of the latest evaluation", UI, "@if (attempt(); as a) {", "@if (attempt()?.state !== 'FAILED' && attempt(); as a) {"),
    ("the reason of a failure left out", ATTEMPTS, "@if (a.reason; as code) {", "@if (a.state === 'REFUSED' && a.reason; as code) {"),
    ("failures not counted for a screen reader", ATTEMPTS, "(a) => a.state !== 'RECORDED').length", "(a) => a.state === 'FAILED').length"),
    ("an unknown state passes unnoticed", UI, "} @else if (!known(a.state)) {", "} @else if (false) {"),
    # Corrections asked for by the review of the form
    ("1: a refusal says only that it was refused", TEXT, "'Refused: no evaluation was recorded'", "'Refused'"),
    ("2: what leaves no attempt is not said beside the latest one", UI, '<p class="hint">{{ noTrace }}', '<p class="hint">'),
    ("2: what leaves no attempt is not said on the page of the attempts", ATTEMPTS, "how it ended, as the ledger has it. {{ noTrace }}", "how it ended, as the ledger has it."),
    ("2: the end of the attempts says that nothing came before", ATTEMPTS, "or whose start could not be written, ", ""),
    ("3: a lower number asks to read again", UI, "newer = computed(() => this.distance() > 0)", "newer = computed(() => this.distance() !== 0)"),
    ("3: a higher number passes unnoticed", UI, "newer = computed(() => this.distance() > 0)", "newer = computed(() => this.distance() > 9)"),
    ("3: an evaluation that could not be read is said to be older", UI, "recorded === null || shown === undefined", "recorded === null"),
    ("4: a past evaluation is called out of date", EVALUATION, "[past]=\"recorded() !== null && !recorded()!.evaluation.latest\"", ""),
    ("5: the latest one is said not to be the latest", EVALUATION, "@if (r.evaluation.latest) {", "@if (false) {"),
    ("5: a past one is not said to be past", EVALUATION, "} @else {\n          <p class=\"notice\" data-testid=\"not-latest\">", "} @else if (r.evaluation.sequence < 1) {\n          <p class=\"notice\" data-testid=\"not-latest\">"),
    ("6: a past one has the title of the latest", EVALUATION, "past() ? 'Evaluation ' + (number() ?? '') : 'Latest evaluation'", "'Latest evaluation'"),
    ("7: the current view does not say so", UI, " ariaCurrentWhenActive=\"page\">Every attempt", ">Every attempt"),
    # What could not be judged, and what is not known
    ("what an evaluation could not judge does not stand out", EVALUATIONS, "[class.notice]=\"unseen.blind\"", ""),
    ("what an evaluation could not judge is left out", EVALUATIONS, "{{ unseen.text }}", ""),
    ("an unreadable evaluation has all of its controls", TEXT, "'Recorded by an older version: how much it could not judge is not known, and it cannot be opened.', blind: true", "'Each of its controls could be evaluated.', blind: false"),
    ("a failure that could not be written is not named", TEXT, "it was stopped, or it failed and that could not be written:", "or it was stopped:"),
    ("the reservations of that time left out", EVENTS, "@if (e.qualifications?.length) {", "@if (false) {"),
    ("the group of a member left out", EVENTS, "@if (e.rule === 'G04') {", "@if (e.rule === 'G99') {"),
    ("the group only in the evidence left out", EVENTS, "x.role === 'group' || (x.role", "(x.role"),
    ("a group that is no longer read left out", EVENTS, " || (x.role === 'last-seen' && !sameObject(x.object, e.object))", ""),
    ("a member that is no longer read taken for its group", EVENTS, " && !sameObject(x.object, e.object)", ""),
    ("a member without its group accepted", API, "(NAMES_GROUP.includes(value['kind']) ? isRef(value['group']) : value['group'] === undefined)", "true"),
    ("the pair of groups left out", EVENTS, "@if (e.detail?.policy; as pair) {", "@if (e.change === 'NONE' && e.detail?.policy; as pair) {"),
    ("the counts say of every rule what is true of some", EVALUATION, "change: CHANGE_COUNT_TEXT", "change: { ...CHANGE_COUNT_TEXT, CLOSED_ABSENT: 'It may still exist' }"),
    ("another page of findings starts above the controls", EVALUATION, "          events.focus({ preventScroll: true });\n", ""),
    ("the focus is taken from where the reader moved it", EVALUATION, "document.activeElement === this.results().nativeElement", "true"),
    ("only the page before is counted", UI, "before: this.before() + shown", "before: shown"),
    ("something wrong without its reservations accepted", API, "isDetail(detail, value['rule']) && isReasons(qualifications)", "isDetail(detail, value['rule'])"),
    ("no finding, and not what could not be judged", EVENTS, " What it could not judge is above.", ""),
    ("an unreadable attempt said as no attempt", UI, "@if (page.error() || malformed()) {", "@if (malformed()) {"),
    ("an attempt of an unknown form accepted", UI, "@if (page.error() || malformed()) {", "@if (page.error()) {"),
    ("an empty part said as the end", ATTEMPTS, "} @else if (list.next !== null) {", "} @else if (false) {"),
    ("an empty part said as no attempt at all", UI, "reading.value().next === null ?", "true ?"),
    ("never evaluated shown as an empty table", EVALUATIONS, "@if (list.latestSequence === null) {", "@if (false) {"),
    # Answers that contradict themselves
    ("a recorded attempt without its number accepted", API, "return evaluation !== null && endedAt !== null", "return endedAt !== null"),
    ("a refused attempt with a number accepted", API, "return evaluation === null && endedAt !== null && reason !== null", "return endedAt !== null && reason !== null"),
    ("an outcome not recorded with an end accepted", API, "return evaluation === null && endedAt === null &&", "return evaluation === null &&"),
    ("the order between two pages not checked", API, ": (last ?? Infinity)", ": Infinity"),
    ("two latest accepted", API, "e.latest === (e.sequence === latest) &&", ""),
    ("another evaluation accepted", API, "shown !== sequence || ", ""),
    ("a missing finding accepted", API, "value['next'] === null ? reached === events : ", "value['next'] === null || "),
    # Reading on
    ("the cursor is not sent", API, "cursor === null ? params : params.set('cursor', cursor)", "params"),
    ("an expired listing shown as a failure", ATTEMPTS, "@if (expired()) {", "@if (false) {"),
    ("the focus is lost with the button", ATTEMPTS, "this.results().nativeElement.focus();\n", ""),
    ("the pages of one evaluation go on with another", UI, "source: about, computation", "source: () => null, computation"),
    ("an invalid number is asked for", API, "/^[1-9]\\d{0,15}$/", "/^\\d{1,16}$/"),
    # "Read again"
    ("the attempts are not read again", ATTEMPTS, '(again)="readAgain()"', ""),
    ("the evaluations are not read again", EVALUATIONS, '(again)="readAgain()"', ""),
    ("the attempts are not read again after a refusal", ATTEMPTS, "    this.restart();\n    this.again();", "    this.restart();"),
    ("the evaluations are not read again after a refusal", EVALUATIONS, "    this.restart();\n    this.again();", "    this.restart();"),
    ("a later page of the attempts is read again", ATTEMPTS, "    this.restart();\n    this.again();", "    this.again();"),
    ("a later page of the evaluations is read again", EVALUATIONS, "    this.restart();\n    this.again();", "    this.again();"),
    ("the evaluation is not read again", EVALUATION, "    this.again();\n    this.attempt()", "    this.attempt()"),
    ("the attempt is not read again with the evaluation", EVALUATION, "    this.attempt()?.readAgain();\n", ""),
    ("a new reading of the evaluation passes in silence", EVALUATION, "return 'Loading the evaluation';", "return '';"),
    ("the evaluation that was read is not said", EVALUATION, "`Evaluation ${evaluation.sequence} shown`", "''"),
    ("a later page of the findings is read again", EVALUATION, "    this.restart();\n    this.again();", "    this.again();"),
    ("a refused answer announced as shown", EVALUATION, "this.page.error() || this.malformed()", "this.page.error()"),
    ("the evaluation is announced by nobody", EVALUATION, ' role="status" data-testid="announcement"', ' data-testid="announcement"'),
    ("a failed reading said as an evaluation", EVALUATION, "    if (this.page.error() || this.malformed()) {\n      return '';", "    if (this.page.error() || this.malformed()) {\n      return 'Never evaluated';"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
