import { HttpParams, HttpResourceRequest } from '@angular/common/http';
import { PROJECTION_SOURCES_URL, STRICT_CODEC, isIdentityId, isPrincipalRef } from '../identity/identity-api';
import { IdentityDetailDocument, PrincipalDetailDocument, PrincipalRef } from '../identity/identity.models';
import { Direction, Group, GraphObject, Neighbour, NeighboursDocument, ObservedRelation, RelationCount, Step } from './graph.models';

/** What one reading may bring, what the view may hold, and how much of it an address may say. */
export const PAGE = 20;
export const MAX_NODES = 60;
export const MAX_OPENINGS = 12;
export const MAX_ADDRESS = 4000;

const MAX_NATIVE_ID = 256;
const DIRECTIONS: readonly Direction[] = ['out', 'in'];
const RELATION_TYPE = /^[a-z0-9][a-z0-9.-]{0,62}$/;

export function neighboursRequest(ref: PrincipalRef, group: Group | null, limit: number, cursor: string | null): HttpResourceRequest {
  let params = new HttpParams({ encoder: STRICT_CODEC }).set('type', ref.type).set('nativeId', ref.nativeId);
  if (group !== null) {
    params = params.set('direction', group.direction).set('relationshipType', group.relationshipType);
  }
  params = params.set('limit', limit);
  return {
    url: `${PROJECTION_SOURCES_URL}/${encodeURIComponent(ref.source)}/neighbours`,
    method: 'GET',
    params: cursor === null ? params : params.set('cursor', cursor),
  };
}

/* The address. */

export const isGraphRef = (ref: Partial<PrincipalRef>): ref is PrincipalRef => isPrincipalRef(ref) && ref.nativeId.length <= MAX_NATIVE_ID;

/** A step as one value of the address. The native identifier is last, because it alone can hold a slash. */
export function stepKey(step: Step): string {
  switch (step.kind) {
    case 'identity':
      return `~identity/${step.id}`;
    case 'object':
      return `${step.ref.source}/${step.ref.type}/~/~/${step.ref.nativeId}`;
    case 'group':
      return `${step.ref.source}/${step.ref.type}/${step.group.direction}/${step.group.relationshipType}/${step.ref.nativeId}`;
  }
}

function split(value: string): string[] | null {
  const pieces = value.split('/');
  return pieces.length < 5 ? null : [...pieces.slice(0, 4), pieces.slice(4).join('/')];
}

export function parseStep(value: string): Step | null {
  if (value.startsWith('~identity/')) {
    const id = value.slice('~identity/'.length);
    return isIdentityId(id) ? { kind: 'identity', id } : null;
  }
  const [source, type, direction, relationshipType, nativeId] = split(value) ?? [];
  const ref = { source, type, nativeId };
  if (!isGraphRef(ref)) {
    return null;
  }
  if (direction === '~' && relationshipType === '~') {
    return { kind: 'object', ref };
  }
  return isDirection(direction) && RELATION_TYPE.test(relationshipType) ? { kind: 'group', ref, group: { direction, relationshipType } } : null;
}

/** The key of what a step belongs to: an object or an identity. */
export const objectKey = (ref: PrincipalRef): string => `${ref.source}/${ref.type}/${ref.nativeId}`;
export const identityKey = (id: string): string => `~identity/${id}`;
export const ownerKey = (step: Step): string => (step.kind === 'identity' ? identityKey(step.id) : objectKey(step.ref));

/**
 * The steps of an address, or null if it is not one that the page writes: a part that is malformed or repeated, a group of
 * something that was not opened before it, or more openings than the page allows.
 */
export function stepsOf(start: Step, opened: readonly string[]): Step[] | null {
  const steps = [start];
  const keys = new Set([stepKey(start)]);
  if (opened.length > MAX_OPENINGS) {
    return null;
  }
  for (const value of opened) {
    const step = parseStep(value);
    if (step === null || keys.has(value)) {
      return null;
    }
    if (step.kind === 'group' && !keys.has(stepKey({ kind: 'object', ref: step.ref }))) {
      return null;
    }
    keys.add(value);
    steps.push(step);
  }
  return addressLength(steps) > MAX_ADDRESS ? null : steps;
}

/** The query of the page for these steps. */
export function addressOf(steps: readonly Step[]): Record<string, string | string[]> {
  const [start, ...rest] = steps;
  const from: Record<string, string> = start.kind === 'identity' ? { identity: start.id } : { source: start.ref.source, type: start.ref.type, nativeId: start.ref.nativeId };
  return rest.length === 0 ? from : { ...from, open: rest.map(stepKey) };
}

export function addressLength(steps: readonly Step[]): number {
  return Object.entries(addressOf(steps))
    .flatMap(([key, value]) => [value].flat().map((v) => `${key}=${encodeURIComponent(v)}`))
    .join('&').length;
}

/* The answers. One that contradicts itself, or the question, is refused whole: a part of it would look like the truth. */

type Fields = Record<string, unknown>;
const isObject = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value !== '';
const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const isDirection = (value: unknown): value is Direction => (DIRECTIONS as readonly unknown[]).includes(value);
const isApplicability = (value: unknown) =>
  ['CONTEMPORARY', 'UNCERTAIN', 'UNKNOWN', 'NOT_OBSERVED_IN_COMPLETE_RUN', 'HISTORICAL_ONLY'].includes(value as string);
const isListOf = (value: unknown, is: (item: unknown) => boolean): value is unknown[] => Array.isArray(value) && value.every(is);
const isObjectKey = (value: unknown): value is Fields => isObject(value) && isText(value['type']) && isText(value['nativeId']);
const same = (a: { type: unknown; nativeId: unknown }, b: { type: unknown; nativeId: unknown }) => a.type === b.type && a.nativeId === b.nativeId;

function isGraphObject(value: unknown): value is GraphObject {
  if (!isObjectKey(value) || typeof value['observed'] !== 'boolean') {
    return false;
  }
  const { observed, applicability, identityId } = value;
  return observed
    ? isApplicability(applicability) && (identityId === null || isIdentityId(identityId as string))
    : applicability === null && identityId === null;
}

const isFreshness = (value: unknown) =>
  value === null || (isObject(value) && isText(value['state']) && ['age', 'threshold'].every((key) => value[key] === null || isText(value[key])));

const isEnd = (value: unknown) =>
  isObjectKey(value) && typeof value['resolved'] === 'boolean' && (value['applicability'] === null || isApplicability(value['applicability']));

function isRelation(value: unknown, source: string): value is ObservedRelation {
  return (
    isObject(value) && value['source'] === source && isText(value['type']) && isEnd(value['from']) && isEnd(value['to']) &&
    isApplicability(value['applicability']) && isListOf(value['findings'], (f) => isObject(f) && isText(f['code'])) &&
    isObject(value['evidence']) && isFreshness(value['evidence']['positiveFreshness'])
  );
}

/** The object is at the end that the direction says, and the neighbour is what is at the other one. */
function isNeighbour(value: unknown, ref: PrincipalRef): value is Neighbour {
  if (!isObject(value) || !isDirection(value['direction']) || !isGraphObject(value['neighbour']) || !isRelation(value['relationship'], ref.source)) {
    return false;
  }
  const { from, to } = value['relationship'];
  const [own, other] = value['direction'] === 'out' ? [from, to] : [to, from];
  return same(own, ref) && !same(other, ref) && same(value['neighbour'], other);
}

const isReason = (value: unknown) =>
  isObject(value) && isText(value['code']) && (value['detail'] === null || typeof value['detail'] === 'string') && isCount(value['partitions']) &&
  isListOf(value['examples'], (e) => typeof e === 'string');

function isReading(value: unknown): boolean {
  if (!isObject(value) || typeof value['complete'] !== 'boolean' || !isListOf(value['reasons'], isText) || !Array.isArray(value['types'])) {
    return false;
  }
  const types = value['types'] as unknown[];
  const well = types.every(
    (t) =>
      isObject(t) && isText(t['relationshipType']) && typeof t['complete'] === 'boolean' && isCount(t['partitions']) &&
      isListOf(t['reasons'], isReason) && t['complete'] === (t['reasons'].length === 0),
  );
  const named = new Set(types.map((t) => (t as Fields)?.['relationshipType']));
  // "Complete" is what lets the page say that nothing was observed: it has to follow from what it is made of.
  const whole = types.length > 0 && value['reasons'].length === 0 && types.every((t) => (t as Fields)['complete'] === true);
  return well && named.size === types.length && value['complete'] === whole;
}

function isRelationCount(value: unknown): value is RelationCount {
  return (
    isObject(value) && isDirection(value['direction']) && isText(value['relationshipType']) && isCount(value['total']) && value['total'] > 0 &&
    isCount(value['notObserved']) && value['notObserved'] <= value['total']
  );
}

const groupName = (group: { direction: string; relationshipType: string }) => `${group.direction}/${group.relationshipType}`;

/** Whether a value answers this question: the object, the group and the place in the list, with numbers that add up. */
export function isNeighboursDocument(value: unknown, ref: PrincipalRef, group: Group | null, limit: number, before: number): value is NeighboursDocument {
  if (
    !isObject(value) || value['source'] !== ref.source || !isText(value['epoch']) || !isGraphObject(value['node']) || !same(value['node'], ref) ||
    !isObject(value['context']) || !isText(value['context']['evaluatedAt']) || !isReading(value['reading']) || !isListOf(value['limitations'], isText) ||
    !(value['next'] === null || isText(value['next'])) || !isListOf(value['counts'], isRelationCount) || !Array.isArray(value['neighbours']) ||
    !(value['neighbours'] as unknown[]).every((n) => isNeighbour(n, ref))
  ) {
    return false;
  }
  const { matching, returned, remaining, next } = value;
  const counts = value['counts'] as RelationCount[];
  const neighbours = value['neighbours'] as Neighbour[];
  const asked = group === null ? counts : counts.filter((c) => groupName(c) === groupName(group));
  const seen = new Map<string, number>();
  for (const n of neighbours) {
    const name = groupName({ direction: n.direction, relationshipType: n.relationship.type });
    seen.set(name, (seen.get(name) ?? 0) + 1);
  }
  const ends = neighbours.map((n) => JSON.stringify([n.direction, n.relationship.type, n.neighbour.type, n.neighbour.nativeId]));
  return (
    new Set(counts.map(groupName)).size === counts.length &&
    [matching, returned, remaining].every(isCount) &&
    value['before'] === before &&
    returned === neighbours.length &&
    neighbours.length <= limit &&
    before + neighbours.length + (remaining as number) === matching &&
    asked.reduce((sum, c) => sum + c.total, 0) === matching &&
    (next === null) === (remaining === 0) &&
    (remaining === 0 || neighbours.length > 0) &&
    [...seen].every(([name, number]) => number <= (asked.find((c) => groupName(c) === name)?.total ?? 0)) &&
    new Set(ends).size === ends.length
  );
}

const isOutcome = (value: unknown) => isObject(value) && isText(value['outcome']) && isText(value['currency']);

/** What the view needs of the answer about an identity: the rest is on its own page. */
export function isIdentityAnswer(value: unknown, id: string): value is IdentityDetailDocument {
  return (
    isObject(value) && isObject(value['context']) && isText(value['context']['evaluatedAt']) && isObject(value['identity']) &&
    value['identity']['identityId'] === id && isPrincipalRef(value['identity']['anchor'] as PrincipalRef) &&
    isObject(value['identity']['anchorEvidence']) && isApplicability(value['identity']['anchorEvidence']['applicability']) &&
    isListOf(value['identity']['associations'], (a) => isOutcome(a) && isPrincipalRef((a as Fields)['principal'] as PrincipalRef))
  );
}

/** What the view needs of the answer about a principal: how it is associated, and with whom. */
export function isPrincipalAnswer(value: unknown, ref: PrincipalRef): value is PrincipalDetailDocument {
  if (!isObject(value) || !isObject(value['context']) || !isText(value['context']['evaluatedAt']) || !isObject(value['principal'])) {
    return false;
  }
  const { ref: shown, association } = value['principal'];
  if (!isPrincipalRef(shown as PrincipalRef) || objectKey(shown as PrincipalRef) !== objectKey(ref) || !isObject(association) || !isOutcome(association)) {
    return false;
  }
  const { identityId, outcome, candidates } = association;
  return (
    (identityId === null || isIdentityId(identityId as string)) &&
    isListOf(candidates, (c) => isObject(c) && isIdentityId(c['identityId'] as string)) &&
    (outcome !== 'CONFIRMED' || identityId !== null)
  );
}
