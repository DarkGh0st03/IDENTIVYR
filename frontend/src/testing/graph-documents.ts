import { Applicability, IdentityDetailDocument, PrincipalDetailDocument, PrincipalRef } from '../app/identity/identity.models';
import { Direction, NeighboursDocument, TypeReading } from '../app/graph/graph.models';

/*
 * A small source that answers as the core does, for what no laboratory has at hand: sixty objects, a page that does not
 * fit, a source that changes between two pages. The recorded answers of the real core are in graph-recorded-documents.ts.
 */

export interface Relation {
  type: string;
  from: string;
  to: string;
  applicability?: Applicability;
}

export interface World {
  source: string;
  epoch?: string;
  relations: Relation[];
  /** `type nativeId` of what relations name and nothing published. */
  unobserved?: string[];
  applicability?: Record<string, Applicability>;
  identities?: Record<string, string>;
  types?: TypeReading[];
  reasons?: string[];
}

const split = (key: string) => ({ type: key.slice(0, key.indexOf(' ')), nativeId: key.slice(key.indexOf(' ') + 1) });
const ORDER: Direction[] = ['out', 'in'];

export function typeRead(relationshipType: string, ...codes: string[]): TypeReading {
  return { relationshipType, complete: codes.length === 0, partitions: 1, reasons: codes.map((code) => ({ code, detail: null, partitions: 1, examples: ['part-1'] })) };
}

/** What the core answers for a request of the page, or null if it does not know the object. */
export function answer(world: World, params: URLSearchParams): NeighboursDocument | null {
  const key = `${params.get('type')} ${params.get('nativeId')}`;
  const object = (k: string) => {
    const observed = !(world.unobserved ?? []).includes(k);
    return { ...split(k), observed, applicability: observed ? (world.applicability?.[k] ?? ('CONTEMPORARY' as const)) : null, identityId: observed ? (world.identities?.[k] ?? null) : null };
  };
  const end = (k: string) => {
    const o = object(k);
    return { type: o.type, nativeId: o.nativeId, resolved: o.observed, applicability: o.applicability };
  };
  const all = world.relations
    .filter((r) => r.from === key || r.to === key)
    .map((r) => ({ r, direction: (r.from === key ? 'out' : 'in') as Direction, other: r.from === key ? r.to : r.from }))
    .sort((a, b) => ORDER.indexOf(a.direction) - ORDER.indexOf(b.direction) || a.r.type.localeCompare(b.r.type));
  if (all.length === 0 && (world.unobserved ?? []).includes(key)) {
    return null;
  }
  const counts = new Map<string, NeighboursDocument['counts'][number]>();
  for (const { r, direction } of all) {
    const name = `${direction} ${r.type}`;
    const c = counts.get(name) ?? { direction, relationshipType: r.type, total: 0, notObserved: 0 };
    counts.set(name, { ...c, total: c.total + 1, notObserved: c.notObserved + (r.applicability === 'NOT_OBSERVED_IN_COMPLETE_RUN' ? 1 : 0) });
  }
  const [direction, type] = [params.get('direction'), params.get('relationshipType')];
  const matching = all.filter((n) => (direction === null || n.direction === direction) && (type === null || n.r.type === type));
  const before = Number(params.get('cursor')?.slice('after-'.length) ?? 0);
  const page = matching.slice(before, before + Number(params.get('limit')));
  const remaining = matching.length - before - page.length;
  const types = world.types ?? [...new Set(world.relations.map((r) => r.type))].map((t) => typeRead(t));
  const epoch = world.epoch ?? 'epoch-1';
  return {
    context: { evaluatedAt: '2026-12-27T09:00:00Z', configurationDigest: 'sha256:0', epochs: { [world.source]: epoch } },
    source: world.source,
    epoch,
    node: object(key),
    counts: [...counts.values()],
    matching: matching.length,
    before,
    returned: page.length,
    remaining,
    neighbours: page.map(({ r, direction: d, other }) => ({
      direction: d,
      neighbour: object(other),
      relationship: {
        source: world.source, type: r.type, from: end(r.from), to: end(r.to), applicability: r.applicability ?? 'CONTEMPORARY',
        findings: r.applicability === undefined ? [] : [{ code: 'entry-partial', run: null, detail: null }],
        evidence: { positiveFreshness: { state: r.applicability === undefined ? 'FRESH' : 'STALE', anchor: null, intervalEnd: null, age: 'PT2H5M', threshold: 'PT24H' } },
      },
    })),
    reading: { complete: types.length > 0 && types.every((t) => t.complete) && !world.reasons?.length, types, reasons: world.reasons ?? [] },
    limitations: ['snapshot-per-database'],
    next: remaining === 0 ? null : `after-${before + page.length}`,
  };
}

export const GROUP = 'ad.group g-big';
export const ANN = 'ad.user u-001';
export const user = (n: number) => `ad.user u-${String(n).padStart(3, '0')}`;
export const refOf = (key: string, source = 'corp-ad'): PrincipalRef => ({ source, ...split(key) });
export const members = (count: number, group = GROUP): Relation[] => Array.from({ length: count }, (_, i) => ({ type: 'ad.member-of', from: user(i + 1), to: group }));

export const IDENTITY = `idv-identity:v1:${'a'.repeat(32)}`;
export const OTHER_IDENTITY = `idv-identity:v1:${'b'.repeat(32)}`;

/** Only the fields that the view reads: the whole documents are in lab-documents.ts. */
export function principalAnswer(ref: PrincipalRef, association: Partial<PrincipalDetailDocument['principal']['association']>): PrincipalDetailDocument {
  return {
    context: { evaluatedAt: '2026-12-27T09:00:01Z' },
    principal: { ref, association: { outcome: 'CONFIRMED', currency: 'CONTEMPORARY', identityId: null, candidates: [], ...association } },
    claimantGroups: [],
  } as unknown as PrincipalDetailDocument;
}

export function identityAnswer(principals: PrincipalRef[], outcome = 'CONFIRMED', id = IDENTITY): IdentityDetailDocument {
  return {
    context: { evaluatedAt: '2026-12-27T09:00:02Z' },
    identity: {
      identityId: id,
      anchor: { source: 'hr', type: 'hr.employee', nativeId: 'E-1' },
      anchorEvidence: { applicability: 'CONTEMPORARY', findings: [], latestRun: null },
      employment: { title: 'Secret title' },
      associations: principals.map((principal) => ({ principal, outcome, currency: 'CONTEMPORARY' })),
      findings: [],
    },
    principals: [],
    claimantGroups: [],
  } as unknown as IdentityDetailDocument;
}
