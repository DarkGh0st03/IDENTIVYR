import { EvaluationSummary } from '../governance/governance.models';
import { EvaluationAttempt } from '../governance/history.models';

/*
 * The register of the declared owners as the core sends it (UIR-003, ADR-066): what one evaluation saw. Nothing here is derived. The
 * words of a closed set are typed as text: one that the console does not know can arrive, and is shown as it is.
 */

export interface OwnersSource {
  source: string;
  types: string[];
  reading: string;
  /** A code, and sometimes where, after a space. */
  reasons: string[];
  notEvaluable: Record<string, number>;
  runNotPublishedYet: string | null;
}

export interface OwnerRegister {
  evaluation: number;
  evaluatedAt: string;
  declarations: { id: string; version: number; digest: string };
  /** Whether it is still the present. Never empty, and `current` is always alone. */
  standing: string[];
  sourcesChangedSince: string[];
  laterAttempt: EvaluationAttempt | null;
  sources: OwnersSource[];
  sourcesNotDeclared: { source: string; connectorType: string }[];
  /** By type, and then by outcome. */
  counts: Record<string, Record<string, number>>;
  declarationsWithoutIdentity: { source: string; reason: string; count: number }[];
}

export interface OwnedIdentity {
  source: string;
  type: string;
  id: string;
  /** Empty where there is none. */
  namespace: string;
  /** Empty if it was not observed. */
  name: string;
  nature: string;
  /** The answer of G02. null: the declarations switch the rule off. */
  outcome: string | null;
  reasons: string[];
  problem: string | null;
  acceptedUntil: string | null;
  declaredOwner: string | null;
  declaredPerson: string | null;
  observation: string;
  lastObserved: string;
  age: string;
}

export interface OwnersPageDocument {
  evaluation: EvaluationSummary | null;
  limits: string[];
  /** null: no evaluation has saved one. Then nothing is known, which is not "nobody answers". */
  register: OwnerRegister | null;
  matching: number | null;
  identities: OwnedIdentity[] | null;
  next: string | null;
}
