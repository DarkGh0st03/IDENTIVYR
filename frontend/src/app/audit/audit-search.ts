import { HttpParams, HttpResourceRequest } from '@angular/common/http';
import { ParamMap, Params } from '@angular/router';
import { isIdentityId, isPrincipalRef } from '../identity/identity-api';
import { repeatedParameters } from '../identity/url-state';
import { AUDIT_EVENTS_URL, PAGE_SIZE, eventNumber, isEventPage } from './audit-api';
import { FIELD_TEXT } from './audit-text';
import { AuditEvent, AuditSearchPage } from './audit.models';

/** What a search looks for, by the names of the API. An empty field is not looked at. */
export interface Criteria {
  recordClass: string;
  eventType: string;
  outcome: string;
  actorId: string;
  targetType: string;
  targetId: string;
  correlationId: string;
  occurredFrom: string;
  occurredBefore: string;
  /** Who looked at one object of a source: the three go together. */
  objectSource: string;
  objectType: string;
  objectNativeId: string;
  /** Who looked at one person, or other identity. */
  objectIdentity: string;
}
export type Field = keyof Criteria;

export interface Search {
  criteria: Criteria;
  /** The search looks after this number. */
  after: number;
  /** Of a search for who looked at something, what its earlier parts found: only the sum says something. */
  before?: Looked;
}

/** What the parts of a search for who looked at something have found, and what they could not tell. */
export interface Looked {
  /** The number after which the first part began. */
  from: number;
  found: number;
  otherKeys: number;
  unnamed: number;
}

export const NO_CRITERIA: Criteria = {
  recordClass: 'AUDIT', eventType: '', outcome: '', actorId: '', targetType: '', targetId: '', correlationId: '', occurredFrom: '', occurredBefore: '',
  objectSource: '', objectType: '', objectNativeId: '', objectIdentity: '',
};
export const FIELDS = Object.keys(NO_CRITERIA) as Field[];
const OBJECT = ['objectSource', 'objectType', 'objectNativeId'] as const;
/** What somebody looked at. The ledger has it only as a name made with a key, and the core does the comparison. */
const VIEWED: readonly Field[] = [...OBJECT, 'objectIdentity'];

/** What the core records today, for suggestions. A search can name any other, but only these are put in the address. */
export const KNOWN_ACTIONS: readonly string[] = [
  'admin.access.capabilities.read', 'admin.access.denied', 'admin.access.evaluated', 'admin.access.inverse.evaluated', 'admin.access.reach.evaluated', 'admin.access.steps.evaluated',
  'admin.audit.read', 'admin.credentials.read', 'admin.governance.read', 'admin.identity.read', 'admin.ledger.verify', 'admin.observation_run.abandon', 'admin.projection.read', 'admin.remediation.propose',
  'admin.session.read', 'governance.evaluation_failed', 'governance.evaluation_recorded', 'governance.evaluation_refused', 'governance.evaluation_started',
  'idp.admin_event', 'idp.events_collected', 'idp.events_collection_failed', 'idp.user_event', 'ledger.compared',
  'remediation.access_reviewed', 'remediation.advanced', 'remediation.concluded',
];
export const KNOWN_TARGET_TYPES: readonly string[] = [
  'access', 'admin_api_endpoint', 'admin_session', 'finding', 'governance', 'governance_evaluation', 'governance_finding', 'identity', 'idp_client', 'idp_group', 'idp_collection',
  'idp_realm', 'idp_user', 'ledger',
  'observation_run', 'observed_identity', 'observed_object', 'projection', 'remediation', 'source_system',
];

/** They can identify a person or an object, and never go in the address of the page. */
const PRIVATE: readonly Field[] = ['actorId', 'targetId', 'correlationId', ...VIEWED];

/** The form of the ledger's own fields: nothing else can be in it. A length is counted as the core does. */
const text = (value: string) => value.length <= 256 && !/[\u0000-\u001f\u007f]/.test(value) && !/\p{Cs}/u.test(value);
const time = (value: string) => /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value) && new Date(value).toJSON()?.slice(0, 19) === value.slice(0, 19);
const VALID: Readonly<Record<Field, (value: string) => boolean>> = {
  recordClass: (v) => v === 'AUDIT' || v === 'EVIDENCE',
  eventType: (v) => /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(v),
  outcome: (v) => ['SUCCESS', 'DENIED', 'FAILURE'].includes(v),
  actorId: text,
  targetType: (v) => /^[a-z][a-z0-9_]{0,63}$/.test(v),
  targetId: text,
  correlationId: (v) => /^[A-Za-z0-9._:-]{1,64}$/.test(v),
  occurredFrom: time,
  occurredBefore: time,
  objectSource: (v) => isPrincipalRef({ source: v, type: 'x', nativeId: 'x' }),
  objectType: (v) => isPrincipalRef({ source: 'x', type: v, nativeId: 'x' }),
  objectNativeId: (v) => isPrincipalRef({ source: 'x', type: 'x', nativeId: v }) && !/\p{Cs}/u.test(v),
  objectIdentity: isIdentityId,
};

export const isSearch = (c: Criteria) => c.recordClass !== 'AUDIT' || FIELDS.some((f) => f !== 'recordClass' && c[f] !== '');

/** The fields that no event can match, and both times of an empty period. */
export function problems(c: Criteria): Field[] {
  const wrong = FIELDS.filter((f) => (f === 'recordClass' || c[f] !== '') && !VALID[f](c[f]));
  return wrong.length === 0 && c.occurredFrom !== '' && c.occurredBefore !== '' && c.occurredFrom >= c.occurredBefore ? ['occurredFrom', 'occurredBefore'] : wrong;
}

export const isViewed = (c: Criteria) => VIEWED.some((f) => c[f] !== '');

/** Whether what somebody looked at is asked for whole and alone. The evidence has no reading: no result there would say nothing. */
export const isWhole = (c: Criteria) =>
  !isViewed(c) || (OBJECT.every((f) => (c[f] === '') === (c.objectIdentity !== '')) && c.targetType === '' && c.targetId === '' && c.recordClass === 'AUDIT');

/** Whether the address may hold the search: nothing that a person typed freely. */
export const isPublic = (c: Criteria) =>
  PRIVATE.every((f) => c[f] === '') && ['', ...KNOWN_ACTIONS].includes(c.eventType) && ['', ...KNOWN_TARGET_TYPES].includes(c.targetType);

/** The address of a search that may be there. */
export function toAddress({ criteria, after }: Search): Params {
  const set = FIELDS.filter((f) => criteria[f] !== '').map((f) => [f, criteria[f]]);
  return Object.fromEntries([...set, ...(after > 0 ? [['after', after]] : [])]);
}

/**
 * The search in the address: null when there is none, 'invalid' when it is not one that this page would have written. A
 * parameter that is left out would make a wider search that looks like the one asked for.
 */
export function fromAddress(params: ParamMap): Search | null | 'invalid' {
  if (!FIELDS.some((f) => params.has(f))) {
    return null;
  }
  const after = params.has('after') ? eventNumber(params.get('after')!) : 0;
  const criteria = { ...NO_CRITERIA, ...Object.fromEntries(FIELDS.filter((f) => params.has(f)).map((f) => [f, params.get(f)!])) };
  const empty = FIELDS.some((f) => params.get(f) === '');
  return after === null || empty || repeatedParameters(params, params.keys).length > 0 || problems(criteria).length > 0 || !isPublic(criteria)
    ? 'invalid'
    : { criteria, after };
}

export function searchRequest({ criteria, after }: Search): HttpResourceRequest {
  const params = FIELDS.filter((f) => criteria[f] !== '').reduce((p, f) => p.set(f, criteria[f]), new HttpParams());
  return { url: AUDIT_EVENTS_URL, method: 'GET', params: params.set('after', after).set('limit', PAGE_SIZE) };
}

/** The second of a recorded time, which two compare by as text: a search names whole seconds. */
const second = (value: string) => /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,6})?Z$/.exec(value)?.[1] ?? null;

/** Of which object a reading is, only the core can tell. That it is the reading of one, its name shows. */
function isReading(e: AuditEvent, c: Criteria): boolean {
  const named = /^v1\.[0-9a-f]{16}\.[0-9a-f]{64}$/.test(e.targetId ?? '');
  return c.objectIdentity === ''
    ? e.targetType === 'observed_object' && named
    : (e.targetType === 'observed_identity' && named) || (e.targetType === 'identity' && e.targetId === c.objectIdentity);
}

function matches(e: AuditEvent, c: Criteria): boolean {
  const at = second(e.occurredAt);
  return (
    (!isViewed(c) || isReading(e, c)) &&
    (['eventType', 'outcome', 'actorId', 'targetType', 'targetId', 'correlationId'] as const).every((f) => c[f] === '' || e[f] === c[f]) &&
    (c.occurredFrom === '' || (at !== null && at >= second(c.occurredFrom)!)) &&
    (c.occurredBefore === '' || (at !== null && at < second(c.occurredBefore)!))
  );
}

/** Whether a value answers this search: the filters that were asked for, events that match, and one account of how far it looked. */
export function isSearchPage(value: unknown, { criteria, after }: Search): value is AuditSearchPage {
  if (!isEventPage(value, criteria.recordClass) || !value.events.every((e) => matches(e, criteria))) {
    return false;
  }
  const s = (value as { search?: Record<string, unknown> }).search;
  if (typeof s !== 'object' || s === null || !Array.isArray(s['filters'])) {
    return false;
  }
  const asked = FIELDS.filter((f) => f !== 'recordClass' && criteria[f] !== '');
  const [through, last] = [s['through'], s['lastSequence']];
  if (!Number.isSafeInteger(through) || !Number.isSafeInteger(last) || through !== value.nextAfter) {
    return false;
  }
  // Without the two counts "no event" would read as "nobody looked". They are of other records than those listed.
  const counts = [s['otherKeys'], s['unnamed']];
  const counted = isViewed(criteria)
    ? counts.every((n) => Number.isSafeInteger(n) && (n as number) >= 0) &&
      (counts as number[]).reduce((sum, n) => sum + n, value.events.length) <= (through as number) - after
    : counts.every((n) => n === undefined);
  if (!counted) {
    return false;
  }
  const numbers = [after, ...value.events.map((e) => e.sequence)];
  const [end, ledger] = [through as number, last as number];
  return (
    s['recordClass'] === criteria.recordClass &&
    s['filters'].length === asked.length && asked.every((f) => (s['filters'] as unknown[]).includes(f)) &&
    numbers.every((n, i) => i === 0 || n > numbers[i - 1]) && numbers.at(-1)! <= end && end <= Math.max(after, ledger) &&
    s['complete'] === end >= ledger && (end > after || s['complete'] === true)
  );
}

/** What the search for who looked at something has found up to here, with the parts before this one. */
export function lookedSoFar({ after, before }: Search, page: AuditSearchPage): Looked {
  return {
    from: before?.from ?? after,
    found: (before?.found ?? 0) + page.events.length,
    otherKeys: (before?.otherKeys ?? 0) + (page.search.otherKeys ?? 0),
    unnamed: (before?.unnamed ?? 0) + (page.search.unnamed ?? 0),
  };
}

const readings = (n: number) => `${n} ${n === 1 ? 'reading' : 'readings'}`;

/** What a search for who looked at something lets the reader say, or null for another search. */
export function conclusion(search: Search, page: AuditSearchPage): { found: string; doubt: string } | null {
  const c = search.criteria;
  if (!isViewed(c) || page.search.lastSequence <= search.after) {
    return null; // after the end nothing was searched, and that is said already
  }
  const { from, found, otherKeys, unnamed } = lookedSoFar(search, page);
  const { through, complete } = page.search;
  const doubts = otherKeys + unnamed;
  const what = c.objectIdentity === '' ? 'this object' : 'this person';
  const others = FIELDS.filter((f) => f !== 'recordClass' && !VIEWED.includes(f) && c[f] !== '').map((f) => FIELD_TEXT[f]);
  // The counts follow the other fields too: a sentence without them would say more than was asked.
  const only = others.length === 0 ? '' : ` that also matches the other fields (${others.join(', ')})`;
  const where = `${complete && from === 0 ? '' : ` in numbers ${from + 1} to ${Math.max(through, from)}`}`;
  return {
    found:
      found > 0
        ? `${readings(found)} of ${what} found${where}.${others.length === 0 ? '' : ` The other fields limit this search (${others.join(', ')}): there can be more.`}`
        : complete && doubts === 0
          ? `No reading of ${what}${only} is recorded${where}.`
          : `No reading of ${what}${only} found${where}${complete ? ', but there can be one' : '. This is not a result yet'}.`,
    doubt:
      doubts === 0
        ? ''
        : `${readings(doubts)} ${c.objectIdentity === '' ? 'of the same source' : 'of a person'}, not in the list, ${doubts === 1 ? 'does' : 'do'} not say of which one, and can be of ${what}: ` +
          `${otherKeys} named with a key that this core does not have, ${unnamed} from a version that did not record it.`,
  };
}

/** How far the search looked, which an empty answer never leaves out. */
export function reach({ criteria, after }: Search, page: AuditSearchPage): { found: string; rest: string } {
  const evidence = criteria.recordClass === 'EVIDENCE';
  const { through, lastSequence, complete } = page.search;
  if (lastSequence <= after) {
    return { found: `The ledger ended at number ${lastSequence} when this was read.`, rest: `Nothing was searched after number ${after}.` };
  }
  const n = page.events.length;
  const what = n === 0 ? `No ${evidence ? 'evidence record' : 'audit event'} matches` : `${n} ${evidence ? 'evidence record' : 'audit event'}${n === 1 ? ' matches' : 's match'}`;
  return {
    found: `${what} in numbers ${after + 1} to ${through}.`,
    rest: complete ? 'That was the end of the ledger when this was read.' : `The rest, up to number ${lastSequence}, was not searched yet.`,
  };
}
