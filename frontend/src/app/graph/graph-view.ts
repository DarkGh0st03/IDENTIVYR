import { Applicability, CorrelationOutcome, EvidenceCurrency, IdentityDetailDocument, PrincipalDetailDocument, PrincipalRef } from '../identity/identity.models';
import { MAX_NODES, PAGE, identityKey, objectKey, ownerKey, stepKey } from './graph-api';
import { GraphObject, Group, NeighboursDocument, ObservedRelation, RelationCount, Step } from './graph.models';

/*
 * What the list and the drawing show. Both come from this one structure, so that they cannot say different things.
 */

/** The types that the identity API answers about: only these can have a derived identity, and a page of their own. */
export const CORRELATED_TYPES: ReadonlySet<string> = new Set(['ad.user', 'ad.computer', 'ad.group', 'pg.role', 'k8s.service-account', 'k8s.binding-subject']);

/** One reading: what it brought, or why it brought nothing. */
export type Reading<T> =
  | { state: 'waiting' | 'loading' | 'inconsistent' | 'no-room' | 'skipped' }
  | { state: 'failed'; error: unknown }
  | { state: 'ready'; answer: T; /** The page began again, because the source changed between two pages. */ restarted?: boolean };

export interface Answers {
  steps: ReadonlyMap<string, Reading<NeighboursDocument | IdentityDetailDocument>>;
  /** By the key of the object: asked for one at a time, and never by an address. */
  associated: ReadonlyMap<string, Reading<PrincipalDetailDocument>>;
}

export interface GraphNode {
  key: string;
  number: number;
  /** null: an identity. */
  ref: PrincipalRef | null;
  identityId: string | null;
  /** null: nothing was said of it, as of an object that only the address names. */
  observed: boolean | null;
  applicability: Applicability | null;
  opened: boolean;
}

export type Line =
  | { kind: 'observed'; id: string; from: string; to: string; relationshipType: string; applicability: Applicability }
  | { kind: 'derived'; id: string; from: string; to: string; what: 'record' | 'association'; outcome: CorrelationOutcome | null; currency: EvidenceCurrency | null };

export interface Item {
  node: GraphNode;
  line: Line;
  /** Of an observed relation. */
  relation: ObservedRelation | null;
}

export interface GroupView {
  key: string;
  group: Group;
  count: RelationCount;
  /** What was asked for this group alone. null: it was not, and `items` came with the object, or the group is closed. */
  step: Step | null;
  reading: Reading<NeighboursDocument> | null;
  open: boolean;
  items: Item[];
}

export interface Section {
  node: GraphNode;
  step: Step;
  start: boolean;
  /** Whether the relations in the view lead from the start to this object. */
  linked: boolean;
  reading: Reading<NeighboursDocument | IdentityDetailDocument>;
  /** Of an object whose relations are all few enough to be listed at once. */
  whole: boolean;
  groups: GroupView[];
  /** The identities or the principals that are derived, and how many the answer has. */
  derived: Item[];
  derivedTotal: number;
  associated: Reading<PrincipalDetailDocument> | null;
}

export interface GraphView {
  nodes: GraphNode[];
  lines: Line[];
  sections: Section[];
  /** Sources read at two different states: the source, and nothing else is said of it. */
  mixed: string[];
}

export const isNeighbours = (answer: NeighboursDocument | IdentityDetailDocument): answer is NeighboursDocument => 'neighbours' in answer;

/** Numbers are given in the order of appearance and never used again while the page is open. */
export class Numbers {
  private readonly given = new Map<string, number>();
  of(key: string): number {
    const number = this.given.get(key) ?? this.given.size + 1;
    this.given.set(key, number);
    return number;
  }
}

export function buildView(steps: readonly Step[], answers: Answers, numbers: Numbers): GraphView {
  const nodes = new Map<string, GraphNode>();
  const lines = new Map<string, Line>();
  const openedKeys = new Set(steps.filter((s) => s.kind !== 'group').map(ownerKey));
  const epochs = new Map<string, Set<string>>();

  const node = (key: string, about: Partial<GraphNode>): GraphNode => {
    let found = nodes.get(key);
    if (found === undefined) {
      found = { key, number: numbers.of(key), ref: null, identityId: null, observed: null, applicability: null, opened: openedKeys.has(key) };
      nodes.set(key, found);
    }
    // The first reading that says something of an object is the one that is shown: the two agree unless the source changed.
    if (found.observed === null && about.observed !== undefined) {
      Object.assign(found, about);
    }
    return Object.assign(found, { ref: found.ref ?? about.ref ?? null, identityId: found.identityId ?? about.identityId ?? null });
  };
  const object = (source: string, o: GraphObject): GraphNode => {
    const ref = { source, type: o.type, nativeId: o.nativeId };
    return node(objectKey(ref), { ref, observed: o.observed, applicability: o.applicability, identityId: o.identityId });
  };
  const line = (l: Line): Line => {
    const found = lines.get(l.id) ?? l;
    lines.set(l.id, found);
    return found;
  };
  const items = (doc: NeighboursDocument, group: Group | null): Item[] =>
    doc.neighbours
      .filter((n) => group === null || (n.direction === group.direction && n.relationship.type === group.relationshipType))
      .map((n) => {
        const r = n.relationship;
        const [from, to] = [r.from, r.to].map((end) => objectKey({ source: doc.source, type: end.type, nativeId: end.nativeId }));
        return {
          node: object(doc.source, n.neighbour),
          line: line({ kind: 'observed', id: JSON.stringify([r.type, from, to]), from, to, relationshipType: r.type, applicability: r.applicability }),
          relation: r,
        };
      });
  const derivedLine = (principal: string, identity: string, outcome: CorrelationOutcome | null, currency: EvidenceCurrency | null): Line =>
    line({ kind: 'derived', id: JSON.stringify(['~derived', principal, identity]), from: principal, to: identity, what: outcome === null ? 'record' : 'association', outcome, currency });

  const sections: Section[] = [];
  for (const [index, step] of steps.entries()) {
    if (step.kind === 'group') {
      continue;
    }
    const reading = answers.steps.get(stepKey(step)) ?? { state: 'waiting' };
    const key = ownerKey(step);
    const own = node(key, step.kind === 'identity' ? { identityId: step.id } : { ref: step.ref });
    const section: Section = {
      node: own, step, start: index === 0, linked: true, reading, whole: false, groups: [], derived: [], derivedTotal: 0, associated: null,
    };
    sections.push(section);
    if (reading.state !== 'ready') {
      continue;
    }
    const answer = reading.answer;
    if (!isNeighbours(answer)) {
      continue;
    }
    object(answer.source, answer.node);
    const note = (doc: NeighboursDocument) => epochs.set(doc.source, (epochs.get(doc.source) ?? new Set()).add(doc.epoch));
    note(answer);
    // By how many there are, not by how many came: with little room left, fewer than asked can come of a short list.
    section.whole = answer.matching <= PAGE;
    section.groups = answer.counts.map((count) => {
      const group = { direction: count.direction, relationshipType: count.relationshipType };
      const asked = steps.find((s) => s.kind === 'group' && ownerKey(s) === key && s.group.direction === group.direction && s.group.relationshipType === group.relationshipType) ?? null;
      const its = asked === null ? null : ((answers.steps.get(stepKey(asked)) ?? { state: 'waiting' }) as Reading<NeighboursDocument>);
      if (its?.state === 'ready') {
        note(its.answer);
      }
      return {
        key: `${count.direction}/${count.relationshipType}`, group, count, step: asked, reading: its, open: section.whole || asked !== null,
        items: section.whole ? items(answer, group) : its?.state === 'ready' ? items(its.answer, null) : [],
      };
    });
    section.associated = answers.associated.get(key) ?? null;
  }
  // Last, when every other place is known: what is derived takes only those that are left, so the view never holds too many.
  for (const s of sections) {
    const key = s.node.key;
    if (s.reading.state === 'ready' && !isNeighbours(s.reading.answer)) {
      const all = identityLinks(s.reading.answer);
      s.derivedTotal = all.length;
      s.derived = all.slice(0, room(nodes, all.map((a) => objectKey(a.ref)))).map((a) => ({
        node: node(objectKey(a.ref), { ref: a.ref }), line: derivedLine(objectKey(a.ref), key, a.outcome, a.currency), relation: null,
      }));
    } else if (s.associated?.state === 'ready') {
      const all = principalLinks(s.associated.answer);
      s.derivedTotal = all.length;
      s.derived = all.slice(0, room(nodes, all.map((a) => identityKey(a.id)))).map((a) => ({
        node: node(identityKey(a.id), { identityId: a.id }), line: derivedLine(key, identityKey(a.id), a.outcome, a.currency), relation: null,
      }));
    }
  }
  const reached = new Set(sections.slice(0, 1).map((s) => s.node.key));
  for (let size = 0; size !== reached.size; ) {
    size = reached.size;
    for (const { from, to } of lines.values()) {
      if (reached.has(from) || reached.has(to)) {
        reached.add(from).add(to);
      }
    }
  }
  for (const s of sections) {
    s.linked = reached.has(s.node.key);
  }
  return { nodes: [...nodes.values()], lines: [...lines.values()], sections, mixed: [...epochs].filter(([, e]) => e.size > 1).map(([source]) => source) };
}

/** How many of these, in their order, fit in the view: those that are already in it take no place. */
function room(nodes: ReadonlyMap<string, GraphNode>, keys: readonly string[]): number {
  let free = MAX_NODES - nodes.size;
  let fit = 0;
  for (const key of keys) {
    if (fit === PAGE || (!nodes.has(key) && free-- <= 0)) {
      break;
    }
    fit++;
  }
  return fit;
}

interface Link {
  outcome: CorrelationOutcome | null;
  currency: EvidenceCurrency | null;
}

/** The HR record that the identity is computed from comes first, and then the principals. */
function identityLinks(doc: IdentityDetailDocument): (Link & { ref: PrincipalRef })[] {
  return [
    { ref: doc.identity.anchor, outcome: null, currency: null },
    ...doc.identity.associations.map((a) => ({ ref: a.principal, outcome: a.outcome, currency: a.currency })),
  ];
}

/** None is chosen among several candidates: all of them are links, each with the outcome that they share. */
export function principalLinks(doc: PrincipalDetailDocument): (Link & { id: string })[] {
  const { identityId, outcome, currency, candidates } = doc.principal.association;
  const ids = identityId === null ? candidates.map((c) => c.identityId) : [identityId];
  return [...new Set(ids)].map((id) => ({ id, outcome, currency }));
}

/** Places left for a reading. One that is waiting shows nothing, so the page that it takes the place of is not counted. */
export function freePlaces(steps: readonly Step[], answers: Answers): number {
  return Math.max(0, MAX_NODES - buildView(steps, answers, new Numbers()).nodes.length);
}
