import { Applicability, Freshness, PrincipalRef, ProjectionContext, ProjectionFinding } from '../identity/identity.models';

/*
 * The neighbours of one object, as the core sends them (UIR-005): only relations that a source reported. The core computes
 * no access here, and neither does the console.
 */

/** Which end of the relation the object is: `out` the `from`, `in` the `to`. No observed relation has the same object at both. */
export type Direction = 'out' | 'in';

export interface ObjectKey {
  type: string;
  nativeId: string;
}

export interface GraphObject extends ObjectKey {
  /** false: a relation names it, and no reading ever published it. */
  observed: boolean;
  applicability: Applicability | null;
  /** Of an observed record of the HR source only: the identity that is computed from it. */
  identityId: string | null;
}

export interface RelationEnd extends ObjectKey {
  resolved: boolean;
  applicability: Applicability | null;
}

export interface ObservedRelation {
  source: string;
  type: string;
  from: RelationEnd;
  to: RelationEnd;
  applicability: Applicability;
  findings: ProjectionFinding[];
  evidence: { positiveFreshness: Freshness | null };
}

export interface RelationCount {
  direction: Direction;
  relationshipType: string;
  total: number;
  /** Of these, those that the latest complete reading did not see. */
  notObserved: number;
}

export interface Neighbour {
  direction: Direction;
  neighbour: GraphObject;
  relationship: ObservedRelation;
}

export interface ReadingReason {
  code: string;
  detail: string | null;
  partitions: number;
  examples: string[];
}

export interface TypeReading {
  relationshipType: string;
  complete: boolean;
  partitions: number;
  reasons: ReadingReason[];
}

export interface NeighboursDocument {
  context: ProjectionContext;
  source: string;
  epoch: string;
  node: GraphObject;
  /** Of the whole object, whatever was asked for. */
  counts: RelationCount[];
  matching: number;
  before: number;
  returned: number;
  remaining: number;
  neighbours: Neighbour[];
  reading: { complete: boolean; types: TypeReading[]; /** Codes of what holds for the whole source, or for the object. */ reasons: string[] };
  limitations: string[];
  next: string | null;
}

/** One relation group of an object: the only filter the page uses. */
export interface Group {
  direction: Direction;
  relationshipType: string;
}

/**
 * One opening of the view. The address holds them in the order they were opened; the first is where it starts.
 * `identity` asks for the principals of an identity, which are derived.
 */
export type Step =
  | { kind: 'object'; ref: PrincipalRef }
  | { kind: 'group'; ref: PrincipalRef; group: Group }
  | { kind: 'identity'; id: string };

