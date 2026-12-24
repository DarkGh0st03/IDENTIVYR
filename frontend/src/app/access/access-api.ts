import { HttpErrorResponse, HttpResourceRequest } from '@angular/common/http';
import { AccessCapabilities, AccessEvaluation, AccessQuestion, AccessRefusal, InverseAccessEvaluation, InverseAccessQuestion } from './access.models';

export const ACCESS_CAPABILITIES_URL = '/api/v1/admin/access/capabilities';
export const ACCESS_EVALUATIONS_URL = '/api/v1/admin/access/evaluations';
export const INVERSE_EVALUATIONS_URL = '/api/v1/admin/access/inverse-evaluations';

/**
 * One question, about one subject or about who has an access. It is a read, sent as a POST so that the names it holds stay in the body: they reach no
 * address, history or access log (ADR-056 §2). The console puts it nowhere else.
 */
export function evaluationRequest(question: AccessQuestion | InverseAccessQuestion): HttpResourceRequest {
  const url = question.format === 'inverse-access-question/1' ? INVERSE_EVALUATIONS_URL : ACCESS_EVALUATIONS_URL;
  return { url, method: 'POST', body: question };
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isText = (value: unknown): value is string => typeof value === 'string';
const isListOf = (value: unknown, item: (v: unknown) => boolean) => Array.isArray(value) && value.every(item);
const isCoded = (value: unknown) => isObject(value) && isText(value['code']) && isText(value['detail']);
const isRef = (value: unknown) => isObject(value) && ['source', 'type', 'nativeId'].every((key) => isText(value[key]));
const isStep = (value: unknown) =>
  isObject(value) && isText(value['kind']) && isText(value['name']) && isRef(value['from']) && isRef(value['to']) && isListOf(value['findings'], isText);

/**
 * An answer about a person names the account it speaks of, and no other answer has one. The link has to be of the person asked
 * about, and established now: the core answers through no other (ADR-056 §5).
 */
const isAssociated = (question: unknown, association: unknown) => {
  const subject = isObject(question) ? question['subject'] : undefined;
  return isObject(subject) && subject['kind'] === 'person'
    ? isObject(association) && isText(subject['identityId']) && association['identityId'] === subject['identityId'] &&
        isRef(association['account']) && association['outcome'] === 'CONFIRMED' && association['currency'] === 'CONTEMPORARY' &&
        ['basis', 'qualifications'].every((key) => isListOf(association[key], isText))
    : association === undefined;
};

/** The access without the step: with a POTENTIAL only, and never more certain than the format allows. If it is missing, the page says so. */
const isDirect = (outcome: unknown, direct: unknown) =>
  direct === undefined ||
  (outcome === 'POTENTIAL' && isObject(direct) && isListOf(direct['conditionalOn'], isText) && isListOf(direct['reasons'], isCoded) &&
    ['evaluator', 'evaluatorVersion', 'contentDigest'].every((key) => isText(direct[key])) &&
    (direct['outcome'] === 'DENIED'
      ? (direct['currency'] === 'CONTEMPORARY' && typeof direct['definitive'] === 'boolean') ||
        (direct['currency'] === 'UNCERTAIN' && direct['definitive'] === false && (direct['reasons'] as unknown[]).length > 0)
      : direct['outcome'] === 'UNKNOWN' && direct['currency'] === null && direct['definitive'] === false &&
        (direct['reasons'] as unknown[]).length > 0 && (direct['conditionalOn'] as unknown[]).length === 0));

/**
 * Whether an answer has the format the console knows and every part it always shows. One without its reasons, limits or
 * provenance is not shown at all: an outcome alone would look surer than it is.
 */
export function isEvaluation(value: unknown): value is AccessEvaluation {
  return (
    isObject(value) &&
    value['format'] === 'access-evaluation/1' &&
    typeof value['layer'] === 'string' &&
    ['conditionalOn', 'limits'].every((key) => isListOf(value[key], isText)) &&
    isListOf(value['reasons'], isCoded) &&
    (value['residualConditions'] === undefined || isListOf(value['residualConditions'], isCoded)) &&
    (value['path'] === undefined || isListOf(value['path'], isStep)) &&
    (value['coverage'] === undefined || isListOf(value['coverage'], isObject)) &&
    ['question', 'digests'].every((key) => isObject(value[key])) &&
    isAssociated(value['question'], value['association']) &&
    isDirect(value['outcome'], value['directAccess']) &&
    isObject(value['provenance']) &&
    isText(value['provenance']['evaluatedAt']) &&
    ['epochs', 'domain', 'assumptions'].every((key) => isObject((value['provenance'] as Record<string, unknown>)[key]))
  );
}

const COUNTS = ['CONFIRMED', 'POTENTIAL', 'UNKNOWN', 'DENIED', 'NOT_EVALUATED'] as const;
const LISTS = [['confirmed', 'CONFIRMED'], ['potential', 'POTENTIAL'], ['unknown', 'UNKNOWN']] as const;
const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

/** A line whose certainty the format allows in its list: only a confirmed one on current evidence can be definitive. */
const isLine = (list: string) => (value: unknown) =>
  isObject(value) && isRef(value['subject']) && (value['askedAs'] === null || isRef(value['askedAs'])) &&
  ['notes', 'reasons', 'residualConditions'].every((key) => isListOf(value[key], isCoded)) &&
  isListOf(value['conditionalOn'], isText) &&
  (list === 'unknown' ? value['currency'] === null : value['currency'] === 'CONTEMPORARY' || value['currency'] === 'UNCERTAIN') &&
  (value['definitive'] === false || (value['definitive'] === true && list === 'confirmed' && value['currency'] === 'CONTEMPORARY'));

/**
 * Whether an answer about who has an access can be shown. Its numbers have to agree with its lists, and it may count
 * nothing the console does not know: a list that lacks somebody looks like one that does not.
 */
export function isInverseEvaluation(value: unknown): value is InverseAccessEvaluation {
  if (!isObject(value) || value['format'] !== 'inverse-access-evaluation/1') {
    return false;
  }
  const { counts, subjectSet, deniedReasons, provenance } = value;
  return (
    isObject(counts) && Object.keys(counts).length === COUNTS.length + 1 && COUNTS.every((key) => isCount(counts[key])) &&
    COUNTS.reduce((sum, key) => sum + (counts[key] as number), 0) === counts['candidates'] &&
    LISTS.every(([list, count]) => isListOf(value[list], isLine(list)) && (value[list] as unknown[]).length === counts[count]) &&
    isListOf(value['notEvaluated'], isRef) && (value['notEvaluated'] as unknown[]).length === counts['NOT_EVALUATED'] &&
    isObject(subjectSet) && !(subjectSet['enumerable'] === true && counts['NOT_EVALUATED'] > 0) && isListOf(subjectSet['reasons'], isCoded) &&
    (subjectSet['enumerable'] === true ? (subjectSet['reasons'] as unknown[]).length === 0 : subjectSet['enumerable'] === false) &&
    isObject(deniedReasons) && Object.values(deniedReasons).every(isCount) &&
    isText(value['layer']) && isListOf(value['limits'], isText) &&
    ['question', 'digests'].every((key) => isObject(value[key])) &&
    isObject(provenance) && isText(provenance['evaluatedAt']) && ['epochs', 'domain', 'assumptions'].every((key) => isObject(provenance[key]))
  );
}

export function isCapabilities(value: unknown): value is AccessCapabilities {
  return isObject(value) && value['format'] === 'access-capabilities/1' && Array.isArray(value['domains']);
}

/** The refusal document of an error, if the error carries one. A 401 or 403 never does. */
export function refusalOf(error: unknown): AccessRefusal | null {
  if (!(error instanceof HttpErrorResponse) || error.status === 401 || error.status === 403) {
    return null;
  }
  const body: unknown = error.error;
  if (typeof body !== 'object' || body === null) {
    return null;
  }
  const { format, code, why } = body as Partial<AccessRefusal>;
  return format === 'access-refusal/1' && typeof code === 'string' && typeof why === 'string' ? (body as AccessRefusal) : null;
}

export type AccessProblem = 'question' | 'limit' | 'busy' | 'source' | 'failed' | 'unavailable' | 'other';

/** The bounds of a load or of an evaluation (ADR-056 §3): a 422 that says nothing against the question. */
const BOUNDS: ReadonlySet<string> = new Set(['work-limit', 'too-many-items', 'too-many-coverage-entries', 'time-limit', 'inverse-max-candidates', 'kubernetes-max-steps', 'kubernetes-max-accounts', 'postgresql-max-steps', 'postgresql-max-roles', 'directory-max-steps']);
/** The bounds of the evaluation that links people to accounts begin with this. */
const isBound = (code: string) => BOUNDS.has(code) || code.startsWith('identity-');

/** What kind of non-answer this is. A 422 with a code the console does not know stays "other": it is not guessed. */
export function classifyAccessError(error: unknown): AccessProblem {
  if (!(error instanceof HttpErrorResponse)) {
    return 'other';
  }
  const refusal = refusalOf(error);
  switch (error.status) {
    case 400:
    case 413:
    case 415:
      return 'question';
    case 422:
      return refusal === null ? 'other' : isBound(refusal.code) ? 'limit' : QUESTION_CODES.has(refusal.code) ? 'question' : 'other';
    case 429:
      return 'busy';
    case 500:
      return 'failed';
    case 503:
      return refusal?.code === 'source-not-loadable' ? 'source' : 'unavailable';
    default:
      return 'other';
  }
}

const QUESTION_CODES: ReadonlySet<string> = new Set([
  'unknown-format',
  'unknown-domain',
  'unknown-field',
  'question-in-url',
  'invalid-question',
  'person-not-supported',
  'person-not-associated',
  'unknown-source',
  'source-of-another-domain',
  'source-not-configured',
]);

export const ACCESS_PROBLEM_TEXT: Record<AccessProblem, { title: string; detail: string; retryable: boolean }> = {
  question: {
    title: 'Question not accepted',
    detail: 'The core did not evaluate this question. Change it and ask again.',
    retryable: false,
  },
  limit: {
    title: 'Stopped at a limit',
    detail: 'The evaluation would exceed a configured bound, so the core refused it as a whole. There is no partial answer.',
    retryable: false,
  },
  busy: {
    title: 'Another evaluation is running',
    detail: 'The core runs one evaluation at a time and did not start this one.',
    retryable: true,
  },
  source: {
    title: 'Source not readable',
    detail: 'The core could not read the observations of this source.',
    retryable: true,
  },
  failed: {
    title: 'The evaluation failed',
    detail: 'The core reported a defect while evaluating.',
    retryable: true,
  },
  unavailable: {
    title: 'Access evaluation unavailable',
    detail: 'The core could not serve the request. It also gives no answer when it cannot record the request in its audit ledger.',
    retryable: true,
  },
  other: {
    title: 'Unexpected response',
    detail: 'The console does not know this response.',
    retryable: true,
  },
};

/** The seconds of a Retry-After header, or null if there is none in that form. */
export function retryAfterSeconds(error: unknown): number | null {
  const value = error instanceof HttpErrorResponse ? error.headers.get('Retry-After') : null;
  return value !== null && /^\d{1,5}$/.test(value) ? Number(value) : null;
}
