import { HttpErrorResponse, HttpResourceRequest } from '@angular/common/http';
import { AccessCapabilities, AccessEvaluation, AccessQuestion, AccessRefusal, InverseAccessEvaluation, InverseAccessQuestion, ReachEvaluation, ReachQuestion, RowAccessEvaluation } from './access.models';
import { ListQuestion } from './lists.models';
import { ROWS_DOMAIN, ROWS_FORMAT, loginText } from './rows-text';

export const ACCESS_CAPABILITIES_URL = '/api/v1/admin/access/capabilities';
export const ACCESS_EVALUATIONS_URL = '/api/v1/admin/access/evaluations';
export const INVERSE_EVALUATIONS_URL = '/api/v1/admin/access/inverse-evaluations';
export const REACH_EVALUATIONS_URL = '/api/v1/admin/access/reach-evaluations';
export const STEPS_URL = '/api/v1/admin/access/step-chains';

/**
 * One question: about one subject, about who has an access, about what an identity reaches, or about whom it could become. It is a read, sent as a POST so that the names it holds stay in the body: they reach no
 * address, history or access log (ADR-056 §2). The console puts it nowhere else.
 */
export function evaluationRequest(question: AccessQuestion | InverseAccessQuestion | ReachQuestion | ListQuestion): HttpResourceRequest {
  return { url: URLS[question.format], method: 'POST', body: question };
}

const URLS = {
  'access-question/1': ACCESS_EVALUATIONS_URL,
  'inverse-access-question/1': INVERSE_EVALUATIONS_URL,
  'access-reach-question/1': REACH_EVALUATIONS_URL,
  'access-steps-question/1': STEPS_URL,
} as const;

export const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export const isText = (value: unknown): value is string => typeof value === 'string';
export const isListOf = (value: unknown, item: (v: unknown) => boolean) => Array.isArray(value) && value.every(item);
export const isCoded = (value: unknown) => isObject(value) && isText(value['code']) && isText(value['detail']);
export const isRef = (value: unknown) => isObject(value) && ['source', 'type', 'nativeId'].every((key) => isText(value[key]));
export const isStep = (value: unknown) =>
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

export const isMap = (value: unknown) => isObject(value) && Object.values(value).every(isText);
const isCertainty = (value: Record<string, unknown>) =>
  ['CONFIRMED', 'DENIED', 'UNKNOWN'].includes(value['outcome'] as string) && [null, 'CONTEMPORARY', 'UNCERTAIN'].includes(value['currency'] as string | null) &&
  typeof value['definitive'] === 'boolean' && isListOf(value['conditionalOn'], isText);

/** One part of an answer about rows, with what its outcome has to rest on and nothing that belongs to another outcome. */
const isRowPart = (layer: string) => (value: unknown) => {
  if (!isObject(value) || value['layer'] !== layer || !isCertainty(value) || !isListOf(value['reasons'], isCoded)) {
    return false;
  }
  const { outcome, path, coverage, residualConditions, provenance, digests } = value;
  return (
    (outcome === 'CONFIRMED' ? isListOf(path, isStep) && (path as unknown[]).length > 0 : path === undefined) &&
    (outcome === 'DENIED' ? isListOf(coverage, isObject) && (coverage as unknown[]).length > 0 : coverage === undefined) &&
    (outcome === 'UNKNOWN' ? isListOf(residualConditions, isCoded) && (value['reasons'] as unknown[]).length > 0 : residualConditions === undefined) &&
    isObject(provenance) && ['evaluatedAt', 'configurationDigest', 'evaluator', 'evaluatorVersion'].every((key) => isText(provenance[key])) &&
    ['epochs', 'domain', 'assumptions'].every((key) => isMap(provenance[key])) &&
    isObject(digests) && ['semantic', 'content', 'context'].every((key) => isText(digests[key]))
  );
};

/** The three privileges, in the order in which the server asks for them. */
const PRIVILEGES = ['CONNECT', 'USAGE'] as const;

/**
 * Whether an answer about rows has every part the page shows. Parts that disagree with each other are another matter: such
 * an answer is shown, and said to contradict itself.
 */
export function isRowEvaluation(value: unknown): value is RowAccessEvaluation {
  if (!isObject(value) || value['format'] !== ROWS_FORMAT || !isCertainty(value)) {
    return false;
  }
  const { question, layers, privileges, digests } = value;
  return (
    isObject(question) && question['domain'] === ROWS_DOMAIN && isText(question['source']) && isObject(question['subject']) && isObject(question['request']) &&
    isObject(question['hypotheses']) && (question['hypotheses']['login'] === null || loginText(question['hypotheses']['login']) !== null) &&
    isListOf(value['causes'], isCoded) && isListOf(value['limits'], isText) &&
    isObject(layers) && isRowPart('L1')(layers['privileges']) && isRowPart('L2')(layers['rowSecurity']) && isRowPart('L3')(layers['login']) &&
    Array.isArray(privileges) && privileges.length === 3 && privileges.every((p) => isRowPart('L1')(p) && isText(p['privilege']) && isRef(p['on'])) &&
    PRIVILEGES.every((name, i) => privileges[i]['privilege'] === name) &&
    isObject(digests) && isText(digests['question'])
  );
}

const COUNTS = ['CONFIRMED', 'POTENTIAL', 'UNKNOWN', 'DENIED', 'NOT_EVALUATED'] as const;
const LISTS = [['confirmed', 'CONFIRMED'], ['potential', 'POTENTIAL'], ['unknown', 'UNKNOWN']] as const;
export const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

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

const isPart = (value: unknown) =>
  isObject(value) && isText(value['reason']) && ['verbs', 'names', 'urls'].every((key) => isListOf(value[key], isText)) && (value['verbs'] as unknown[]).length > 0 &&
  isListOf(value['resources'], (r) => isObject(r) && isText(r['apiGroup']) && isText(r['resource']));
const isWay = (value: unknown) => isObject(value) && isText(value['kind']) && isText(value['name']) && isRef(value['subject']) && typeof value['usable'] === 'boolean';

/** A rule that gives something has a way that is established and a certainty. One that nobody can tell about has neither a certainty nor silence about why. */
const isReachLine = (within: unknown) => (value: unknown) =>
  isObject(value) && (value['namespace'] === null || (isText(value['namespace']) && (within === null || value['namespace'] === within))) &&
  isText(value['roleName']) && ['binding', 'role', 'rule'].every((key) => isRef(value[key])) &&
  ['verbs', 'apiGroups', 'resources', 'names', 'urls'].every((key) => isListOf(value[key], isText)) && (value['verbs'] as unknown[]).length > 0 &&
  ['notGranted', 'undecided', 'uncertain'].every((key) => isListOf(value[key], isPart)) &&
  isListOf(value['reasons'], isCoded) && isListOf(value['ways'], isWay) && (value['ways'] as unknown[]).length > 0 &&
  (value['outcome'] === 'CONFIRMED'
    ? (value['ways'] as { usable: boolean }[]).some((w) => w.usable) &&
      (value['currency'] === 'UNCERTAIN' || (value['currency'] === 'CONTEMPORARY' && (value['uncertain'] as unknown[]).length === 0))
    : value['outcome'] === 'UNKNOWN' && value['currency'] === null && (value['reasons'] as unknown[]).length > 0);

const REACH_COUNTS = ['CONFIRMED', 'UNKNOWN', 'WITHOUT_EFFECT', 'NOT_EVALUATED'] as const;

/**
 * Whether an answer about what an account reaches can be shown: it is about the account, the source and the namespace asked about,
 * its numbers agree with its lists, and it does not call itself complete while it says what is missing.
 */
export function isReachEvaluation(value: unknown, asked: ReachQuestion): value is ReachEvaluation {
  if (!isObject(value) || value['format'] !== 'access-reach-evaluation/1' || !isObject(value['question'])) {
    return false;
  }
  const { question, counts, withoutEffectReasons, notEvaluated, lines, why, provenance, digests } = value;
  const subject = question['subject'];
  if (
    !isObject(subject) || subject['kind'] !== 'user' || subject['name'] !== asked.subject.name || question['domain'] !== asked.domain ||
    question['source'] !== asked.source || question['within'] !== asked.within ||
    !isListOf(lines, isReachLine(asked.within)) || !isListOf(why, isCoded) || !isObject(notEvaluated) || typeof notEvaluated['onlyCounted'] !== 'boolean' ||
    !isListOf(notEvaluated['bindings'], isRef) ||
    !isListOf(notEvaluated['count'], (c) => isObject(c) && (c['namespace'] === null || isText(c['namespace'])) && isCount(c['bindings']) && c['bindings'] > 0)
  ) {
    return false;
  }
  const left = (notEvaluated['count'] as { bindings: number }[]).reduce((sum, c) => sum + c.bindings, 0);
  const ofOutcome = (outcome: string) => (lines as { outcome: string }[]).filter((l) => l.outcome === outcome).length;
  return (
    isObject(counts) && Object.keys(counts).length === REACH_COUNTS.length && REACH_COUNTS.every((key) => isCount(counts[key])) &&
    counts['CONFIRMED'] === ofOutcome('CONFIRMED') && counts['UNKNOWN'] === ofOutcome('UNKNOWN') && counts['NOT_EVALUATED'] === left &&
    (notEvaluated['bindings'] as unknown[]).length === (notEvaluated['onlyCounted'] ? 0 : left) && !(notEvaluated['onlyCounted'] && left === 0) &&
    (value['complete'] === true ? (why as unknown[]).length === 0 && left === 0 : value['complete'] === false && (why as unknown[]).length > 0) &&
    typeof value['subjectObserved'] === 'boolean' && isObject(withoutEffectReasons) && Object.values(withoutEffectReasons).every(isCount) &&
    isText(value['layer']) && isListOf(value['limits'], isText) && isObject(digests) && isText(digests['question']) &&
    isObject(provenance) && ['evaluatedAt', 'configurationDigest', 'evaluator', 'evaluatorVersion'].every((key) => isText(provenance[key])) &&
    ['epochs', 'domain', 'assumptions'].every((key) => isMap(provenance[key]))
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
const BOUNDS: ReadonlySet<string> = new Set(['work-limit', 'too-many-items', 'too-many-items-use-source-to-narrow', 'too-many-rows-use-source-to-narrow', 'too-many-coverage-entries', 'time-limit', 'inverse-max-candidates', 'reach-max-lines', 'reach-max-values', 'steps-max-lines', 'kubernetes-max-steps', 'kubernetes-max-accounts', 'postgresql-max-steps', 'postgresql-max-roles', 'directory-max-steps']);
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
  'unknown-or-not-a-credential-source',
  'source-of-another-domain',
  'source-not-configured',
  'inverse-not-supported',
  'reach-not-supported',
  'steps-not-supported',
  'subject-not-supported',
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
