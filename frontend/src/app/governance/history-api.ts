import { HttpParams, HttpResourceRequest } from '@angular/common/http';
import { STRICT_CODEC } from '../identity/identity-api';
import { isKnownRule } from './governance-api';
import { AttemptPage, EvaluationAttempt, EvaluationPageDocument, PastEvaluation, PastEvaluationDocument, RecordedEvent } from './history.models';

/** The history of the evaluations (FR-103). Every call is a GET, and the core records each one as an event. */
export const ATTEMPTS_URL = '/api/v1/admin/governance/attempts';
export const EVALUATIONS_URL = '/api/v1/admin/governance/evaluations';
export const PAGE_SIZE = 50;

/** The number of an evaluation as the address carries it, or null. Nothing beyond what a number holds exactly. */
export function evaluationNumber(value: string | undefined): number | null {
  const parsed = value !== undefined && /^[1-9]\d{0,15}$/.test(value) ? Number(value) : NaN;
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function pageRequest(url: string, cursor: string | null, limit = PAGE_SIZE): HttpResourceRequest {
  const params = new HttpParams({ encoder: STRICT_CODEC }).set('limit', limit);
  return { url, method: 'GET', params: cursor === null ? params : params.set('cursor', cursor) };
}

type Fields = Record<string, unknown>;
const isObject = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value !== '';
const isTime = (value: unknown) => isText(value) && /^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z$/.test(value);
const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const isNumber = (value: unknown): value is number => isCount(value) && value > 0;
const isNext = (value: unknown) => value === null || isText(value);
const isDeclarations = (value: unknown) => isObject(value) && isNumber(value['version']) && isText(value['digest']);

/** An end that does not go with its state would be shown as another one: the answer is refused instead. */
function isAttempt(value: unknown): value is EvaluationAttempt {
  if (!isObject(value) || !['id', 'state'].every((key) => isText(value[key])) || !isTime(value['startedAt'])) {
    return false;
  }
  const { state, endedAt, reason, declarations, evaluation } = value;
  if (!(endedAt === null || isTime(endedAt)) || !(reason === null || isText(reason)) || !(declarations === null || isDeclarations(declarations))) {
    return false;
  }
  if (!(evaluation === null || isNumber(evaluation))) {
    return false;
  }
  switch (state) {
    case 'RECORDED':
      return evaluation !== null && endedAt !== null && declarations !== null && reason === null;
    case 'REFUSED':
    case 'FAILED':
      return evaluation === null && endedAt !== null && reason !== null;
    case 'OUTCOME_NOT_RECORDED':
      return evaluation === null && endedAt === null && reason === null && declarations === null;
    default:
      return true;
  }
}

/** Whether a value is a page of attempts, none of them twice. */
export function isAttemptPage(value: unknown, limit = PAGE_SIZE): value is AttemptPage {
  if (!isObject(value) || !Array.isArray(value['attempts']) || !value['attempts'].every(isAttempt) || !isNext(value['next'])) {
    return false;
  }
  const attempts = value['attempts'];
  return attempts.length <= limit && new Set(attempts.map((a) => a.id)).size === attempts.length;
}

const COUNTS = ['controls', 'controlsNotEvaluable', 'controlsDisabled', 'objectsNotEvaluable'] as const;

function isPastEvaluation(value: unknown): value is PastEvaluation {
  if (
    !isObject(value) || !isNumber(value['sequence']) || !['id', 'rulesVersion'].every((key) => isText(value[key])) ||
    !['evaluatedAt', 'recordedAt'].every((key) => isTime(value[key])) || !['openFindings', 'events'].every((key) => isCount(value[key])) ||
    !['latest', 'readable'].every((key) => typeof value[key] === 'boolean') ||
    !isDeclarations(value['declarations']) || !isText((value['declarations'] as Fields)['id'])
  ) {
    return false;
  }
  return COUNTS.every((key) => (value['readable'] ? isCount(value[key]) : value[key] === null));
}

/**
 * Whether a value is a page of evaluations, newest first, that agrees with itself on which one is the latest. `last` is the
 * number that ended the page before: which is the latest can change between two pages, and the order cannot.
 */
export function isEvaluationPage(value: unknown, last: number | null = null): value is EvaluationPageDocument {
  if (
    !isObject(value) || !Array.isArray(value['evaluations']) || value['evaluations'].length > PAGE_SIZE ||
    !value['evaluations'].every(isPastEvaluation) || !isNext(value['next'])
  ) {
    return false;
  }
  const { latestSequence: latest, evaluations } = value;
  if (latest === null) {
    return evaluations.length === 0 && value['next'] === null;
  }
  return (
    isNumber(latest) &&
    evaluations.every((e, i) => e.latest === (e.sequence === latest) && e.sequence <= latest && e.sequence < (i > 0 ? evaluations[i - 1].sequence : (last ?? Infinity)))
  );
}

const isReason = (value: unknown) => isObject(value) && isText(value['code']) && typeof value['detail'] === 'string';

const isReasons = (value: unknown) => Array.isArray(value) && value.every(isReason);
const isRef = (value: unknown) => isObject(value) && ['source', 'type', 'nativeId'].every((key) => isText(value[key]));
const isOptionalText = (value: unknown) => value === undefined || value === null || typeof value === 'string';
const NAMES_GROUP = ['member-not-admitted', 'approved-member-missing', 'entrusted-membership'];
/** What a rule that this console does not know says besides is not judged: it is not shown, and the evaluation can still be read. */
const isDetail = (value: unknown, rule: unknown) =>
  isObject(value) && isText(value['kind']) && isOptionalText(value['problem']) && isOptionalText(value['name']) &&
  (!isKnownRule(String(rule)) ||
    ((NAMES_GROUP.includes(value['kind']) ? isRef(value['group']) : value['group'] === undefined) &&
      (value['kind'] === 'incompatible-membership' ? isText(value['policy']) : value['policy'] === undefined))) &&
  (value['observed'] === undefined || (isObject(value['observed']) && ['namespace', 'name'].every((key) => isOptionalText((value['observed'] as Fields)[key]))));

function isRecordedEvent(value: unknown): value is RecordedEvent {
  if (!isObject(value) || !['finding', 'rule', 'severity', 'change'].every((key) => isText(value[key]))) {
    return false;
  }
  const { object, detail, evidence, qualifications, reasons, exception } = value;
  return (
    isRef(object) && Array.isArray(evidence) && evidence.every((e) => isObject(e) && isText(e['role']) && isRef(e['object'])) &&
    (detail === undefined ? qualifications === undefined : isDetail(detail, value['rule']) && isReasons(qualifications)) &&
    (reasons === undefined || isReasons(reasons)) &&
    (exception === undefined || exception === null || (isObject(exception) && ['reason', 'approvedBy', 'expiresAt'].every((key) => isText(exception[key]))))
  );
}

/**
 * Whether a value is the evaluation that was asked for, with the events after the first `before`. The number of events is
 * in the header, so one that is missing, or one too many, shows.
 */
export function isPastEvaluationDocument(value: unknown, sequence: number, before: number): value is PastEvaluationDocument {
  if (!isObject(value) || !isObject(value['evaluation']) || !['controls', 'notEvaluable', 'events'].every((key) => Array.isArray(value[key]))) {
    return false;
  }
  const { sequence: shown, latest, latestSequence, events } = value['evaluation'];
  const page = value['events'] as unknown[];
  if (shown !== sequence || !isNumber(latestSequence) || latestSequence < sequence || latest !== (latestSequence === sequence) || !isCount(events)) {
    return false;
  }
  const reached = before + page.length;
  return page.length <= PAGE_SIZE && page.every(isRecordedEvent) && isNext(value['next']) && (value['next'] === null ? reached === events : page.length > 0 && reached < events);
}
