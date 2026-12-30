import { HttpResourceRequest } from '@angular/common/http';
import { FindingFilter, SEVERITIES, answersFilter, findingsRequest, isKnownRule, isRule } from '../governance/governance-api';
import { ControlResult, EvaluationDocument, EvaluationSummary, FindingPage } from '../governance/governance.models';
import { evaluationContradictsItself } from '../governance/governance-text';
import { ProjectionSource, ProjectionSourcesDocument } from '../identity/identity.models';
import { RemediationSummary } from '../remediation/remediation.models';
import { Standing, standing } from '../remediation/remediation-text';

/*
 * What the posture page counts, and when it may not count (UIR-001). It only counts what the core lists: no score, no
 * percentage and no overall judgement (ADR-051). A number that is not known is null, never 0.
 */

/** The most the core gives in one answer. */
export const MOST_FINDINGS = 200;
export const MOST_CORRECTIONS = 100;

const openOf = (rule: string): FindingFilter => ({ rule, severity: '', state: 'open', source: '' });

/** The open findings of one rule in one answer, the most severe first. The findings of one rule then hide no other rule. */
export function openFindingsRequest(rule: string): HttpResourceRequest {
  return { ...findingsRequest(openOf(rule), null), params: { rule, state: 'open', limit: MOST_FINDINGS } };
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string';
const isCount = (value: unknown): value is number => Number.isInteger(value) && (value as number) >= 0;
const isTime = (value: unknown): value is string => isText(value) && !Number.isNaN(Date.parse(value));

function isSummary(value: unknown): value is EvaluationSummary {
  return (
    isObject(value) &&
    ['sequence', 'controls', 'controlsNotEvaluable', 'objectsNotEvaluable', 'openFindings'].every((key) => isCount(value[key])) &&
    (value['controlsDisabled'] === undefined || isCount(value['controlsDisabled'])) &&
    isTime(value['evaluatedAt']) &&
    Array.isArray(value['sourcesChangedSince']) && value['sourcesChangedSince'].every(isText)
  );
}

/** Whether an answer has every part the page counts: one that has not must not look like an answer without findings. */
export function isFindingPage(value: unknown): value is FindingPage {
  return (
    isObject(value) &&
    (value['evaluation'] === null || isSummary(value['evaluation'])) &&
    (value['next'] === null || isText(value['next'])) &&
    Array.isArray(value['findings']) &&
    value['findings'].every((f) => isObject(f) && ['id', 'rule', 'severity', 'state'].every((key) => isText(f[key])) && isObject(f['object']))
  );
}

export function isEvaluationDocument(value: unknown): value is EvaluationDocument {
  return (
    isObject(value) &&
    (value['evaluation'] === null || (isSummary(value['evaluation']) && isObject((value['evaluation'] as unknown as Record<string, unknown>)['epochs']))) &&
    Array.isArray(value['controls']) &&
    value['controls'].every(
      (c) =>
        isObject(c) && isText(c['rule']) && isText(c['source']) && typeof c['evaluable'] === 'boolean' &&
        (c['finding'] === null || isText(c['finding'])) && isObject(c['outcomes']) && Object.values(c['outcomes']).every(isCount),
    ) &&
    Array.isArray(value['notEvaluable']) &&
    typeof value['notEvaluableComplete'] === 'boolean'
  );
}

export function isSourcesDocument(value: unknown): value is ProjectionSourcesDocument {
  return (
    isObject(value) &&
    isObject(value['context']) && isTime(value['context']['evaluatedAt']) &&
    Array.isArray(value['sources']) &&
    value['sources'].every(
      (s) =>
        isObject(s) && ['source', 'health', 'identityConfidence', 'epoch'].every((key) => isText(s[key])) && typeof s['configured'] === 'boolean' &&
        (s['freshness'] === null || (isObject(s['freshness']) && isText(s['freshness']['state']))) &&
        (s['latestComplete'] === null || isObject(s['latestComplete'])),
    )
  );
}

/** A number of findings, or of something else that a list may give only in part. null: nothing is known, not even a part. */
export interface Count {
  number: number | null;
  /** false: there are at least that many. */
  exact: boolean;
}

/** None in a list that is only a part is no number at all: the rest was not read. */
const count = (number: number, exact: boolean): Count => ({ number: exact || number > 0 ? number : null, exact });

export interface RuleReading {
  rule: string;
  /** null: it failed, or came in a form that is not known. */
  page: FindingPage | null;
}

export interface RuleCount {
  rule: string;
  /** false: this rule was not read, and has no number. The others have theirs. */
  read: boolean;
  open: Count;
  high: Count;
}

/**
 * `unasked`, `disagrees`: the answers cannot be counted. `apart`: they are not of one evaluation. `others`: the findings that no
 * answer has; null when an answer is a part or missing, so that nobody knows whose they are.
 */
export type Tally =
  | { problem: 'unasked' | 'disagrees' | 'apart' }
  | { problem: null; evaluation: EvaluationSummary | null; rules: RuleCount[]; others: number | null };

const UNREAD: Count = { number: null, exact: false };

/** The most severe come first: once a lower severity was met, every finding with high severity was in the list, whatever follows. */
function high(page: FindingPage): Count {
  const highs = page.findings.filter((f) => f.severity === 'HIGH').length;
  if (page.findings.some((f) => !(SEVERITIES as readonly string[]).includes(f.severity))) {
    return count(highs, false); // How severe that one is, nobody here knows.
  }
  const first = page.findings.slice(0, highs).every((f) => f.severity === 'HIGH');
  return count(highs, page.next === null || (first && page.findings.length > highs));
}

/** How many rules that this console does not know the page asks for. More than these are said to be there, and not counted one by one. */
export const MOST_UNKNOWN = 8;

/** The rules that the evaluation names and this console does not know. The core has them: their findings are asked for like the others. */
export function unknownRules(doc: EvaluationDocument | null): string[] {
  const named = (doc?.controls ?? []).map((c) => c.rule as string);
  return [...new Set(named.filter((rule) => isRule(rule) && !isKnownRule(rule)))].sort();
}

/** The answers about the single rules put together, if they are of one evaluation and agree with what it counts. null: none was read. */
export function tally(readings: readonly RuleReading[]): Tally | null {
  const read = readings.flatMap((r) => (r.page === null ? [] : [{ rule: r.rule, page: r.page }]));
  if (read.length === 0) {
    return null;
  }
  const { evaluation } = read[0].page;
  if (!read.every((r) => together(r.page.evaluation, evaluation))) {
    return { problem: 'apart' };
  }
  if (!read.every((r) => r.page.findings.every((f) => answersFilter(f, openOf(r.rule))))) {
    return { problem: 'unasked' };
  }
  const listed = read.reduce((n, r) => n + r.page.findings.length, 0);
  const cut = read.some((r) => r.page.next !== null);
  const counted = evaluation?.openFindings ?? 0;
  if (cut ? listed >= counted : listed > counted) {
    return { problem: 'disagrees' };
  }
  const whole = !cut && read.length === readings.length;
  return {
    problem: null,
    evaluation,
    rules: readings.map(({ rule, page }) =>
      page === null ? { rule, read: false, open: UNREAD, high: UNREAD } : { rule, read: true, open: count(page.findings.length, page.next === null), high: high(page) },
    ),
    others: whole || listed === counted ? counted - listed : null,
  };
}

/**
 * Whether two answers speak of the same evaluation, so that they can be read side by side. The sources that changed since
 * are not compared: a source can change between two readings.
 */
export function together(a: EvaluationSummary | null, b: EvaluationSummary | null): boolean {
  if (a === null || b === null) {
    return a === b;
  }
  const same: (keyof EvaluationSummary)[] = ['sequence', 'evaluatedAt', 'controls', 'controlsNotEvaluable', 'objectsNotEvaluable', 'openFindings'];
  return same.every((key) => a[key] === b[key]);
}

export interface Coverage {
  controls: number;
  blind: number;
  /** Objects of this rule that were not judged. */
  objects: Count;
}

const notJudged = (controls: readonly ControlResult[]) => controls.reduce((n, c) => n + (c.outcomes['NOT_EVALUABLE'] ?? 0), 0);

/** What a rule could not see. The controls may name fewer objects than the evaluation counts: then the number is a part. */
export function coverageOf(rule: string, doc: EvaluationDocument): Coverage {
  const controls = doc.controls.filter((c) => c.rule === rule);
  const exact = notJudged(doc.controls) === (doc.evaluation?.objectsNotEvaluable ?? 0);
  return { controls: controls.length, blind: controls.filter((c) => !c.evaluable).length, objects: count(notJudged(controls), exact) };
}

export interface BlindControl {
  rule: string;
  source: string;
  switchedOff: boolean;
  finding: string | null;
  objects: number;
}

export function blindControls(doc: EvaluationDocument): BlindControl[] {
  return doc.controls
    .filter((c) => !c.evaluable)
    .map((c) => ({ rule: c.rule, source: c.source, switchedOff: c.enabled === false, finding: c.finding, objects: notJudged([c]) }));
}

/** An evaluation whose coverage can be used: neither missing nor in contradiction with itself. */
export function usable(doc: EvaluationDocument | null): doc is EvaluationDocument & { evaluation: NonNullable<EvaluationDocument['evaluation']> } {
  return doc !== null && doc.evaluation !== null && !evaluationContradictsItself(doc);
}

/**
 * How the data of a source, as they are now, stand to the latest evaluation. The epoch changes whenever the data do. The
 * core names the epoch of every source it read, also of one that no rule looks at: only a control says that it was judged.
 */
export function sinceEvaluation(s: ProjectionSource, doc: EvaluationDocument): 'same' | 'changed' | 'not-judged' | 'not-used' {
  const evaluation = doc.evaluation;
  if (evaluation === null || !Object.hasOwn(evaluation.epochs, s.source)) {
    return 'not-used';
  }
  if (!doc.controls.some((c) => c.source === s.source && c.enabled !== false)) {
    return 'not-judged';
  }
  return evaluation.epochs[s.source] === s.epoch && !evaluation.sourcesChangedSince.includes(s.source) ? 'same' : 'changed';
}

const SPAN = /^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.\d+)?S)?$/;

/** The core's durations (PT49H3M2.5S) for people, rounded down. null: not one of them. */
export function spanText(value: string | null | undefined): string | null {
  const parts = SPAN.exec(value ?? '');
  if (parts === null || value === 'PT') {
    return null;
  }
  const [hours, minutes, seconds] = parts.slice(1).map((p) => Number(p ?? 0));
  return minutesText(hours * 60 + minutes + Math.floor(seconds / 60));
}

function minutesText(minutes: number): string {
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  const rest = minutes % 60;
  const parts = days > 0 ? [[days, days === 1 ? 'day' : 'days'], [hours, 'h']] : [[hours, 'h'], [rest, 'min']];
  return parts.filter(([n]) => n !== 0).map(([n, unit]) => `${n} ${unit}`).join(' ') || 'less than 1 min';
}

/** The time between two instants of the core. Its own clock on both sides: that of this computer may be wrong. */
export function between(earlier: string, later: string): string | null {
  const ms = Date.parse(later) - Date.parse(earlier);
  return ms >= 0 ? minutesText(Math.floor(ms / 60_000)) : null;
}

export interface CorrectionGroup {
  standing: Standing;
  corrections: RemediationSummary[];
}

/** What is wrong or not known comes before what is waiting, and that before what is proved. */
const TONES: readonly Standing['tone'][] = ['unrecognised', 'denied', 'unknown', 'potential', 'confirmed'];

/** The corrections by how they stand, in the words of their own page. */
export function byStanding(corrections: readonly RemediationSummary[]): CorrectionGroup[] {
  const groups = new Map<string, CorrectionGroup>();
  for (const correction of corrections) {
    const s = standing(correction);
    const group = groups.get(s.title) ?? { standing: s, corrections: [] };
    group.corrections.push(correction);
    groups.set(s.title, group);
  }
  return [...groups.values()].sort((a, b) => TONES.indexOf(a.standing.tone) - TONES.indexOf(b.standing.tone));
}
