import { HttpParams, HttpResourceRequest } from '@angular/common/http';
import { isListOf, isObject, isText } from '../access/access-api';
import { isAttemptPage } from '../governance/history-api';
import { STRICT_CODEC, isSourceKey } from '../identity/identity-api';
import { isCount, isTime, isWord, unique } from './credentials-api';
import { PAGE_SIZE, Place, endsWhereItSays } from './list-place';
import { OwnedIdentity, OwnerRegister, OwnersPageDocument } from './owners.models';

export const OWNERS_URL = '/api/v1/admin/governance/non-human-identities';

export const TYPES = ['ad.computer', 'ad.user', 'k8s.service-account', 'pg.role'] as const;
export const OUTCOMES = ['violation', 'compliant', 'absent', 'not-applicable', 'not-evaluable', 'not-judged'] as const;
export const OWNER = ['declared', 'not-declared'] as const;
const NOT_JUDGED = 'not-judged';
export const MAX_NAME = 256;

/** What is in the address. The name that is searched is not among it: it can be the name of a person. */
export interface OwnersFilter {
  source: string;
  type: string;
  outcome: string;
  owner: string;
}

export const isTypeKey = (value: string) => /^[a-z0-9][a-z0-9.-]{0,62}$/.test(value);

/** The filters whose value the core would refuse: the address was edited. A type that no list has is a question like another. */
export function invalidOwnersFilters(f: OwnersFilter): string[] {
  const known = (list: readonly string[], value: string) => value === '' || list.includes(value);
  return [
    ...(f.source === '' || isSourceKey(f.source) ? [] : ['source']),
    ...(f.type === '' || isTypeKey(f.type) ? [] : ['type']),
    ...(known(OUTCOMES, f.outcome) ? [] : ['outcome']),
    ...(known(OWNER, f.owner) ? [] : ['owner']),
  ];
}

export function ownersRequest(filter: OwnersFilter, name: string, cursor: string | null): HttpResourceRequest {
  let params = new HttpParams({ encoder: STRICT_CODEC }).set('limit', PAGE_SIZE);
  for (const [key, value] of Object.entries({ ...filter, name })) {
    if (value !== '') {
      params = params.set(key, value);
    }
  }
  return { url: OWNERS_URL, method: 'GET', params: cursor === null ? params : params.set('cursor', cursor) };
}

const isKey = (value: unknown) => isText(value) && isSourceKey(value);
const isNumber = (value: unknown): value is number => isCount(value) && value > 0;
/** A code, and where or what after a space. */
const isReasonText = (value: unknown) => isText(value) && isWord(value.split(' ', 1)[0]);
const isMapOf = (value: unknown, item: (v: unknown) => boolean) => isObject(value) && Object.values(value).every(item);
const isIdOrNull = (value: unknown) => value === null || (isText(value) && value !== '');

const isDeclarations = (value: unknown) => isObject(value) && isText(value['id']) && isNumber(value['version']) && isText(value['digest']);

const isSource = (value: unknown) =>
  isObject(value) && isKey(value['source']) && isListOf(value['types'], isText) && isWord(value['reading']) && isListOf(value['reasons'], isReasonText) &&
  isMapOf(value['notEvaluable'], isNumber) && (value['runNotPublishedYet'] === null || isWord(value['runNotPublishedYet']));

/** Each word of the standing has its own fact in the same document. One without the other says two things at once. */
function standsAsItSays(r: OwnerRegister, latest: number): boolean {
  const says = (word: string) => r.standing.includes(word);
  return (
    r.standing.length > 0 && unique(r.standing) && (!says('current') || r.standing.length === 1) && r.evaluation <= latest &&
    says('not-of-the-last-evaluation') === (r.evaluation !== latest) &&
    says('sources-changed-since') === r.sourcesChangedSince.length > 0 &&
    says('later-attempt-not-recorded') === (r.laterAttempt !== null) &&
    !(says('later-attempt-not-recorded') && says('later-attempts-not-known'))
  );
}

function isRegister(value: unknown, latest: number): value is OwnerRegister {
  return (
    isObject(value) && isNumber(value['evaluation']) && isTime(value['evaluatedAt']) && isDeclarations(value['declarations']) &&
    isListOf(value['standing'], isWord) && isListOf(value['sourcesChangedSince'], isKey) &&
    // An attempt after the evaluation that was recorded would be the last evaluation itself.
    (value['laterAttempt'] === null || (isAttemptPage({ attempts: [value['laterAttempt']], next: null }) && (value['laterAttempt'] as Record<string, unknown>)['state'] !== 'RECORDED')) &&
    isListOf(value['sources'], isSource) && isListOf(value['sourcesNotDeclared'], (s) => isObject(s) && isKey(s['source']) && isText(s['connectorType'])) &&
    isMapOf(value['counts'], (c) => isMapOf(c, isNumber)) &&
    isListOf(value['declarationsWithoutIdentity'], (d) => isObject(d) && isKey(d['source']) && isWord(d['reason']) && isNumber(d['count'])) &&
    standsAsItSays(value as unknown as OwnerRegister, latest)
  );
}

function isIdentity(value: unknown): value is OwnedIdentity {
  return (
    isObject(value) && isKey(value['source']) && ['type', 'id'].every((k) => isText(value[k]) && value[k] !== '') &&
    ['namespace', 'name'].every((k) => isText(value[k])) && ['nature', 'observation', 'age'].every((k) => isWord(value[k])) &&
    (value['outcome'] === null || isWord(value['outcome'])) && isListOf(value['reasons'], isReasonText) &&
    (value['problem'] === null || (isText(value['problem']) && /^[A-Z][A-Z_]*$/.test(value['problem']))) &&
    (value['acceptedUntil'] === null || isTime(value['acceptedUntil'])) && isIdOrNull(value['declaredOwner']) && isIdOrNull(value['declaredPerson']) &&
    isTime(value['lastObserved']) &&
    // What only a violation has. An exception accepts one, and does not take it away.
    (value['outcome'] === 'violation') === (value['problem'] !== null) && (value['acceptedUntil'] === null || value['outcome'] === 'violation') &&
    !(value['declaredOwner'] !== null && value['declaredPerson'] !== null)
  );
}

function answers(i: OwnedIdentity, f: OwnersFilter, name: string): boolean {
  const asks = (wanted: string, value: string) => wanted === '' || wanted === value;
  const declared = i.declaredOwner !== null || i.declaredPerson !== null;
  return (
    asks(f.source, i.source) && asks(f.type, i.type) && asks(f.outcome, i.outcome ?? NOT_JUDGED) && asks(f.owner, declared ? 'declared' : 'not-declared') &&
    (name === '' || i.name.toLowerCase().includes(name.toLowerCase()))
  );
}

/** How many identities the register counts, of a type and an outcome or of all. */
export function countOf(counts: OwnerRegister['counts'], type: string, outcome: string): number {
  return Object.entries(counts).filter(([t]) => type === '' || t === type)
    .flatMap(([, c]) => Object.entries(c)).filter(([o]) => outcome === '' || o === outcome).reduce((sum, [, n]) => sum + n, 0);
}

/** What every page of one list says as the first did. The time passes for the sources and the attempts, and not for the register. */
export function sameRegister(d: OwnersPageDocument): string {
  return JSON.stringify([d.register?.evaluation, d.register?.counts, d.matching]);
}

/** Whether a value is the page that was asked for, and agrees with itself. */
export function isOwnersPage(value: unknown, filter: OwnersFilter, name: string, place: Place): value is OwnersPageDocument {
  if (!isObject(value) || !isListOf(value['limits'], isText) || (value['limits'] as unknown[]).length === 0) {
    return false;
  }
  const { evaluation, register, matching, identities, next } = value;
  if (
    !(evaluation === null || (isObject(evaluation) && isNumber(evaluation['sequence']) && isTime(evaluation['evaluatedAt']) &&
      ['controls', 'controlsNotEvaluable', 'objectsNotEvaluable', 'openFindings'].every((k) => isCount(evaluation[k])) &&
      isListOf(evaluation['sourcesChangedSince'], isKey)))
  ) {
    return false;
  }
  if (register === null) {
    return [matching, identities, next].every((v) => v === null) && place.cursor === null;
  }
  if (evaluation === null || !isRegister(register, evaluation['sequence'] as number) || !isListOf(identities, isIdentity) || !isCount(matching)) {
    return false;
  }
  const shown = identities as OwnedIdentity[];
  const counted = countOf(register.counts, filter.type, filter.outcome);
  return (
    endsWhereItSays(place, shown.length, matching, next) && shown.every((i) => answers(i, filter, name)) &&
    unique(shown.map((i) => JSON.stringify([i.source, i.type, i.id]))) &&
    (filter.source === '' && filter.owner === '' && name === '' ? matching === counted : matching <= counted) &&
    (place.same === null || place.same === sameRegister(value as unknown as OwnersPageDocument))
  );
}
