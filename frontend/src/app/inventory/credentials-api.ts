import { HttpParams, HttpResourceRequest } from '@angular/common/http';
import { isListOf, isObject, isText } from '../access/access-api';
import { STRICT_CODEC, isSourceKey } from '../identity/identity-api';
import { PrincipalRef } from '../identity/identity.models';
import { Credential, CredentialPage, CredentialSource, NotRead } from './credentials.models';
import { PAGE_SIZE, Place, endsWhereItSays } from './list-place';

export const CREDENTIALS_URL = '/api/v1/admin/access/credentials';

export const SYSTEMS = ['directory', 'kubernetes', 'postgresql'] as const;
export const EXPIRIES = ['expires', 'expired', 'expired-no-date', 'change-at-next-sign-in', 'no-expiry', 'no-expiry-set', 'not-set', 'not-observed'] as const;
export const PERSISTENT = ['yes', 'no', 'rotation-delegated', 'not-observed'] as const;

export interface CredentialFilter {
  source: string;
  system: string;
  passwordExpiry: string;
  accountExpiry: string;
  persistent: string;
  list: string;
}

export const NO_FILTER: CredentialFilter = { source: '', system: '', passwordExpiry: '', accountExpiry: '', persistent: '', list: '' };
/** Of an object that was not read there is no value to compare: these do not go with that list. */
export const VALUE_FILTERS = ['passwordExpiry', 'accountExpiry', 'persistent'] as const;

export const sameFilter = (a: CredentialFilter, b: CredentialFilter) => (Object.keys(NO_FILTER) as (keyof CredentialFilter)[]).every((k) => a[k] === b[k]);

/** The filters whose value the core would refuse, or would leave unused without a word: the address was edited. */
export function invalidCredentialFilters(f: CredentialFilter): string[] {
  const known = (list: readonly string[], value: string) => value === '' || list.includes(value);
  return [
    ...(f.source === '' || isSourceKey(f.source) ? [] : ['source']),
    ...(known(SYSTEMS, f.system) ? [] : ['system']),
    ...(known(EXPIRIES, f.passwordExpiry) ? [] : ['passwordExpiry']),
    ...(known(EXPIRIES, f.accountExpiry) ? [] : ['accountExpiry']),
    ...(known(PERSISTENT, f.persistent) ? [] : ['persistent']),
    ...(known(['missing'], f.list) ? [] : ['list']),
    ...(f.list === 'missing' && VALUE_FILTERS.some((k) => f[k] !== '') ? ['list with a filter on values'] : []),
  ];
}

/** One page. A cursor belongs to its filters, so they are always sent with it. `subject` is one object, and only that. */
export function credentialsRequest(filter: CredentialFilter, cursor: string | null, subject: PrincipalRef | null = null): HttpResourceRequest {
  let params = new HttpParams({ encoder: STRICT_CODEC }).set('limit', PAGE_SIZE);
  for (const [name, value] of Object.entries(filter)) {
    if (value !== '') {
      params = params.set(name, value);
    }
  }
  if (subject !== null) {
    params = params.set('source', subject.source).set('type', subject.type).set('nativeId', subject.nativeId);
  }
  return { url: CREDENTIALS_URL, method: 'GET', params: cursor === null ? params : params.set('cursor', cursor) };
}

/** Java writes a year after 9999 with a sign: the end of an account can be in the year 30828. */
const TIME = /^[+-]?\d{4,}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z$/;
export const isTime = (value: unknown): value is string => isText(value) && TIME.test(value);
/** The instant of a time of the core. A Date reads a year with a sign only with six digits. */
export const instantOf = (time: string) => Date.parse(time.replace(/^([+-])(\d+)/, (_, sign: string, year: string) => sign + year.padStart(6, '0')));
export const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
/** A word of a closed set, also one that this console does not know. */
export const isWord = (value: unknown): value is string => isText(value) && /^[a-z][a-z0-9-]*$/.test(value);
const isKey = (value: unknown) => isText(value) && isSourceKey(value);
export const unique = (values: readonly unknown[]) => new Set(values).size === values.length;

const isSource = (value: unknown): value is CredentialSource =>
  isObject(value) && isKey(value['source']) && ['system', 'reading', 'age'].every((k) => isWord(value[k])) &&
  (value['runInProgress'] === undefined || value['runInProgress'] === true);

const isNotRead = (value: unknown): value is NotRead =>
  isObject(value) && isWord(value['reason']) && isText(value['detail']) &&
  (value['source'] === undefined ? value['about'] === undefined : isKey(value['source']) && isText(value['about']) && value['about'] !== '');

const aboutSource = (m: NotRead) => m.about === m.source;

/** The word of an expiry, and its date where it has one. */
export function expiryOf(value: string): { word: string; at: string | null } {
  const end = value.indexOf(':');
  return end < 0 ? { word: value, at: null } : { word: value.slice(0, end), at: value.slice(end + 1) };
}

/** A date is only with the two words that need one, and on the side of the time of the list that the word says. */
function isExpiry(value: unknown, evaluatedAt: string): value is string {
  if (!isText(value)) {
    return false;
  }
  const { word, at } = expiryOf(value);
  if (word !== 'expires' && word !== 'expired') {
    return at === null && isWord(word);
  }
  // Milliseconds are what a Date keeps: within the same one, either word can be right.
  const apart = isTime(at) ? instantOf(at) - instantOf(evaluatedAt) : NaN;
  return isTime(at) && !(word === 'expires' ? apart < 0 : apart > 0);
}

const isSubject = (value: unknown) =>
  isObject(value) && ['kind', 'id'].every((k) => isText(value[k]) && value[k] !== '') && isText(value['name']) &&
  (value['namespace'] === undefined || isText(value['namespace']));

const isSecret = (value: unknown) => isObject(value) && isText(value['name']) && isText(value['field']) && value['type'] === 'not-observed';

const isContext = (value: unknown) =>
  isObject(value) && ['canEnter', 'tokenAutomounted', 'accountDisabled'].every((k) => value[k] === undefined || typeof value[k] === 'boolean') &&
  (value['note'] === undefined || isText(value['note'])) &&
  (value['lastSignIn'] === undefined || isTime(value['lastSignIn']) || isWord(value['lastSignIn']));

/** A Secret is named, not read: a value that only a reading gives would be of something else. */
const isUnread = (c: Record<string, unknown>) => ['changedAt', 'passwordExpiry', 'accountExpiry', 'persistent', 'existence'].every((k) => c[k] === 'not-observed');

function isCredential(value: unknown, evaluatedAt: string): value is Credential {
  return (
    isObject(value) && isKey(value['source']) && ['system', 'type', 'persistent', 'existence'].every((k) => isWord(value[k])) &&
    isSubject(value['subject']) && isTime(value['observedAt']) && (isTime(value['changedAt']) || isWord(value['changedAt'])) &&
    ['passwordExpiry', 'accountExpiry'].every((k) => isExpiry(value[k], evaluatedAt)) &&
    (value['type'] === 'referenced-secret' ? isSecret(value['secret']) && isUnread(value) : value['secret'] === undefined) &&
    (value['context'] === undefined || isContext(value['context']))
  );
}

/** Whether an entry is one of those asked for. */
function answers(entry: Credential, f: CredentialFilter, subject: PrincipalRef | null): boolean {
  const asks = (wanted: string, value: string) => wanted === '' || wanted === value;
  return (
    asks(f.system, entry.system) && asks(f.passwordExpiry, expiryOf(entry.passwordExpiry).word) &&
    asks(f.accountExpiry, expiryOf(entry.accountExpiry).word) && asks(f.persistent, entry.persistent) &&
    (subject === null || (entry.subject.kind === subject.type && entry.subject.id === subject.nativeId))
  );
}

/** What every page of one list says as the first did. */
export function sameOnEveryPage(d: CredentialPage): string {
  return JSON.stringify([d.evaluatedAt, d.sources, d.missing, d.counts]);
}

/**
 * Whether a value is the page that was asked for, and agrees with itself. What was not read is on every page, before the list: an
 * answer that calls a source incomplete and does not list it, or counts other entries than it has, is not shown at all.
 */
export function isCredentialPage(value: unknown, filter: CredentialFilter, place: Place, subject: PrincipalRef | null = null): value is CredentialPage {
  if (
    !isObject(value) || value['format'] !== 'credentials/1' || !isTime(value['evaluatedAt']) || !isListOf(value['limits'], isText) ||
    (value['limits'] as unknown[]).length === 0 || !isListOf(value['sources'], isSource) || !isObject(value['missing']) || !isObject(value['counts']) ||
    !Array.isArray(value['entries']) || value['list'] !== (filter.list || 'credentials') || !(value['whyNone'] === null || isWord(value['whyNone']))
  ) {
    return false;
  }
  const { evaluatedAt, missing, counts, entries, next, whyNone } = value as unknown as CredentialPage;
  const sources = value['sources'] as CredentialSource[];
  if (!isListOf(missing.sources, isNotRead) || !isListOf(missing.objects, (o) => isObject(o) && isKey(o['source']) && isWord(o['reason']) && isCount(o['count']) && o['count'] > 0)) {
    return false;
  }
  const systems = new Map(sources.map((s) => [s.source, s.system]));
  const asked = subject?.source ?? filter.source;
  const everything = asked === '' && filter.system === '';
  // A source that the list does not cover is only named, and only when everything was asked for.
  const whole = (m: NotRead) =>
    m.source === undefined ? sources.length === 0 : aboutSource(m) && (m.reason === 'source-not-covered' ? everything && !systems.has(m.source) : systems.has(m.source));
  if (
    systems.size !== sources.length || !sources.every((s) => (asked === '' || s.source === asked) && (filter.system === '' || s.system === filter.system)) ||
    !missing.sources.every(whole) || !missing.objects.every((o) => systems.has(o.source)) ||
    !unique(missing.sources.map((m) => `${m.source} ${m.reason}`)) || !unique(missing.objects.map((o) => `${o.source} ${o.reason}`)) ||
    (sources.length === 0) !== missing.sources.some((m) => m.source === undefined) ||
    // The word about the reading of a source is the same in both places, and a source that was read completely has none.
    !sources.every((s) => ['not-complete', 'never-read'].every((r) => (s.reading === r) === missing.sources.some((m) => m.source === s.source && m.reason === `source-${r}`)))
  ) {
    return false;
  }
  if (!isCount(counts.credentials) || !isCount(counts.matching) || !endsWhereItSays(place, entries.length, counts.matching, next)) {
    return false;
  }
  if (place.same !== null && place.same !== sameOnEveryPage(value as unknown as CredentialPage)) {
    return false;
  }
  if (filter.list === 'missing') {
    return (
      whyNone === null && entries.every((e) => isNotRead(e) && e.source !== undefined && !aboutSource(e) && systems.has(e.source)) &&
      counts.matching === missing.objects.reduce((n, o) => n + o.count, 0)
    );
  }
  const narrowed = subject !== null || VALUE_FILTERS.some((k) => filter[k] !== '');
  return (
    entries.every((e) => isCredential(e, evaluatedAt) && systems.get(e.source) === e.system && answers(e, filter, subject)) &&
    (narrowed ? counts.matching <= counts.credentials : counts.matching === counts.credentials) &&
    (whyNone !== null) === (subject !== null && counts.matching === 0)
  );
}
