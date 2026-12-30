#!/usr/bin/env python3
"""Deliberate faults in the console's posture page (UIR-001), run by the runner of the access page (M2-12).

    tools/mutation/posture_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/posture/"
PAGE, LOGIC = "posture.page.ts", "posture.ts"
runner.FAULTS = [
    # A number that is not the one it says.
    ("number of another rule", PAGE, "({ rule: f.rule, page: this.understood(f.resource, isFindingPage) })", "({ rule: f.rule, page: this.understood((f.rule === 'G01' ? this.findings[1] : f).resource, isFindingPage) })"),
    ("another rule asked for", PAGE, "openFindingsRequest(rule)", "openFindingsRequest(rule === 'G04' ? 'G01' : rule)"),
    ("high counts every severity", LOGIC, "filter((f) => f.severity === 'HIGH').length", "filter((f) => f.severity !== ('' as string)).length"),
    ("open and high swapped", PAGE, "{{ findingNumber(r, r.high) }}", "{{ findingNumber(r, r.open) }}"),
    ("total is what was read", PAGE, "<strong>{{ e.openFindings }}</strong> open", "<strong>{{ doc.rules.length }}</strong> open"),
    ("objects of a blind control from all of them", LOGIC, "objects: notJudged([c])", "objects: notJudged(doc.controls)"),
    ("coverage of every rule under each", LOGIC, "doc.controls.filter((c) => c.rule === rule)", "doc.controls.filter(() => rule !== '')"),
    ("blind and able controls swapped", LOGIC, ".filter((c) => !c.evaluable)\n", ".filter((c) => c.evaluable)\n"),
    # A part shown as the whole.
    ("partial list taken for the whole", LOGIC, "count(page.findings.length, page.next === null)", "count(page.findings.length, true)"),
    ("high of a partial list taken for all", LOGIC, "page.next === null || (first && page.findings.length > highs)", "true"),
    ("high known from the list and not said", LOGIC, "page.next === null || (first && page.findings.length > highs)", "page.next === null"),
    ("order of the severities not checked", LOGIC, "(first && page.findings.length > highs)", "(first !== null && page.findings.length > highs)"),
    ("unknown severity taken for lower", LOGIC, "return count(highs, false);", "return count(highs, true);"),
    ("nothing known shown as zero", LOGIC, "number: exact || number > 0 ? number : null", "number"),
    ("partial list unsaid", PAGE, "@if (cut().length > 0)", "@if (cut().length > 9)"),
    ("at least unsaid", PAGE, "`At least ${count.number}`", "`${count.number}`"),
    ("older corrections unsaid", PAGE, "@if (list.length >= mostCorrections)", "@if (list.length > 9 * mostCorrections)"),
    ("older corrections counted as all", PAGE, "exact: list.length < mostCorrections", "exact: true"),
    ("objects named only in part taken for all", LOGIC, "notJudged(doc.controls) === (doc.evaluation?.objectsNotEvaluable ?? 0)", "true"),
    ("limit not asked for", LOGIC, "limit: MOST_FINDINGS", "limit: 50"),
    ("closed findings asked for", LOGIC, "params: { rule, state: 'open'", "params: { rule, state: 'all'"),
    # What could not be evaluated.
    ("non-evaluables hidden", PAGE, "@if (judged(); as e)", "@if (apart() ? judged() : null; as e)"),
    ("blind controls hidden", PAGE, "@if (unseen().length > 0)", "@if (false)"),
    ("judged objects said as everything", PAGE, "'Judged every object of its controls'", "'Saw everything'"),
    ("sight of the rule hidden", PAGE, "{{ r.sight }}", ""),
    ("no finding without what was not seen", PAGE, "{{ blind(e) ? 'What could not be evaluated is not counted here.' : '' }}", ""),
    ("evaluation line of the findings missing", PAGE, '<idv-evaluation-line [evaluation]="doc.evaluation" />', ""),
    ("no control ran said as all judged", PAGE, "if (controls === 0)", "if (controls < 0)"),
    ("blind control said as all judged", PAGE, "if (blind === 0 && objects.number === 0)", "if (objects.number === 0)"),
    ("objects not judged said as all judged", PAGE, "if (blind === 0 && objects.number === 0)", "if (blind === 0)"),
    ("switched off said as blind", PAGE, "@if (c.switchedOff)", "@if (false)"),
    ("switched off uncounted", PAGE, "@if (e.controlsDisabled)", "@if (e.controlsDisabled === 99)"),
    ("coverage that contradicts itself used", LOGIC, "&& !evaluationContradictsItself(doc)", ""),
    # A failed reading.
    ("error of the findings hidden", PAGE, "@if (unread().length > 0)", "@if (unread().length > 9)"),
    ("rule not read shown as zero", PAGE, "rule.read ? this.number(count) : 'Not read'", "rule.read ? this.number(count) : '0'"),
    ("rule not read shown as not known", PAGE, "rule.read ? this.number(count) : 'Not read'", "this.number(count)"),
    ("rule not read unsaid", PAGE, "@if (found() !== null) {", "@if (apart()) {"),
    ("rule not read unsaid in the announcement", PAGE, "${rules}${found}`", "${found}`"),
    ("one rule not read hides the others", LOGIC, "if (read.length === 0)", "if (read.length < readings.length)"),
    ("numbers before every answer is there", PAGE, "this.findingsSettled() ? tally(this.rulePages()) : null", "tally(this.rulePages())"),
    ("retry reads the first rule only", PAGE, "this.asked().filter((f) => unread.includes(f.rule))", "this.asked().filter((f) => unread.includes(f.rule) && f.rule === 'G01')"),
    ("missing findings of a rule not read said as unknown rules", LOGIC, "const whole = !cut && read.length === readings.length;", "const whole = !cut;"),
    ("findings of a list cut short said as unknown rules", LOGIC, "const whole = !cut && read.length === readings.length;", "const whole = read.length === readings.length;"),
    ("error shown as zero", LOGIC, "    (value['evaluation'] === null || isSummary(value['evaluation'])) &&\n    (value['next']", "    (value['next']"),
    ("unknown form shown as nothing found", LOGIC, "    Array.isArray(value['findings']) &&\n    value['findings'].every(", "    ((value['findings'] ?? []) as unknown[]).every("),
    ("unknown form of the sources accepted", LOGIC, "isObject(s) && ['source', 'health', 'identityConfidence', 'epoch']", "isObject(s) && ['source']"),
    ("unread parts unsaid", PAGE, "${unread > 0 ? ` ${unread} of 4 parts could not be read.` : ''}", ""),
    ("one failure hides the page", PAGE, "@if (access.refusal(); as refusal)", "@if (access.refusal() ?? findingsError(); as refusal)"),
    ("retry reads nothing", PAGE, "coverageHeading.focus(); evaluation.retry()", "coverageHeading.focus()"),
    ("focus lost on retry", PAGE, "agesHeading.focus(); sources.retry()", "sources.retry()"),
    ("corrections not enabled said as a failure", PAGE, "error.status === 404", "error.status === 499"),
    ("any failure said as not enabled", PAGE, "error.status === 404", "error.status >= 400"),
    ("corrections not enabled counted as unread", PAGE, "this.notOffered() ? [] : this.correctionList()", "this.correctionList()"),
    # Different evaluations.
    ("two evaluations put together", LOGIC, "return same.every((key) => a[key] === b[key]);", "return true;"),
    ("two evaluations unsaid", PAGE, "@if (apart())", "@if (false)"),
    ("coverage of another evaluation beside the findings", PAGE, "usable(doc) && !this.apart()", "usable(doc)"),
    ("never evaluated beside evaluated unnoticed", LOGIC, "return a === b;", "return true;"),
    ("answer that disagrees counted", LOGIC, "cut ? listed >= counted : listed > counted", "listed < 0"),
    ("more than the whole accepted from a part", LOGIC, "cut ? listed >= counted : listed > counted", "listed > counted"),
    ("rules of two evaluations put together", LOGIC, "!read.every((r) => together(r.page.evaluation, evaluation))", "read.length > 9"),
    ("findings not asked for counted", LOGIC, "!read.every((r) => r.page.findings.every((f) => answersFilter(f, openOf(r.rule))))", "read.length > 9"),
    ("unknown rule unsaid", PAGE, "@else if (doc.others > 0)", "@else if (doc.others > 99)"),
    # Links.
    ("link of a rule without its filter", PAGE, '[queryParams]="{ rule: r.rule }"', '[queryParams]="{}"'),
    ("link of high without the severity", PAGE, "{ rule: r.rule, severity: 'HIGH' }", "{ rule: r.rule }"),
    ("link with the filter of another rule", PAGE, "{ rule: r.rule, severity: 'HIGH' }", "{ rule: 'G01', severity: 'HIGH' }"),
    ("link of high reads as open", PAGE, "r.rule + ', open with high severity: '", "r.rule + ', open: '"),
    ("link to the wrong correction", PAGE, "{ id: r.operation }", "{ id: r.finding }"),
    ("reason of a blind control without its link", PAGE, "{ id: c.finding }", "{ id: c.rule }"),
    # Ages.
    ("age of the data hidden", PAGE, "<br />{{ s.age }}", ""),
    ("limit of the age hidden", PAGE, "`, limit ${limit}`", "''"),
    ("unknown age shown as new", PAGE, "'Age not known'", "'less than 1 min old'"),
    ("changed source said as the same", LOGIC, "evaluation.epochs[s.source] === s.epoch &&", ""),
    ("reported change ignored", LOGIC, " && !evaluation.sourcesChangedSince.includes(s.source)", ""),
    ("source that no rule looks at said as judged", LOGIC, "return 'not-judged';", "return 'same';"),
    ("control of another source taken for one of this", LOGIC, "c.source === s.source && c.enabled !== false", "c.enabled !== false"),
    ("rule that is switched off taken for one that judged", LOGIC, "c.source === s.source && c.enabled !== false", "c.source === s.source"),
    ("source not used said as judged", LOGIC, "return 'not-used';", "return 'same';"),
    ("source no longer configured unsaid", PAGE, "@if (!s.configured)", "@if (false)"),
    ("age of the evaluation hidden", PAGE, "@if (evaluatedBefore(); as time)", "@if (null; as time)"),
    ("negative time accepted", LOGIC, "return ms >= 0 ?", "return ms > -1e12 ?"),
    ("hours read as minutes", LOGIC, "hours * 60 + minutes", "hours + minutes"),
    # Corrections.
    ("what went wrong last", LOGIC, "TONES.indexOf(a.standing.tone) - TONES.indexOf(b.standing.tone)", "TONES.indexOf(b.standing.tone) - TONES.indexOf(a.standing.tone)"),
    ("every correction in one group", LOGIC, "groups.get(s.title) ??", "[...groups.values()][0] ??"),
    ("no correction said as no problem", PAGE, "No correction was proposed. This says nothing about the findings.", "Nothing to correct."),
    # Text.
    ("invisible characters hidden", PAGE, "{{ show(s.source) }}", "{{ s.source }}"),
    ("announcement without what was not seen", PAGE, "open in all. ${blindSpots(evaluation)}`", "open in all.`"),
    ("announced while still reading", PAGE, "this.readings.some((r) => r.resource.isLoading())", "false"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
