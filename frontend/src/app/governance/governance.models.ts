/*
 * The documents of the governance API as the core sends them (M3-C, on the history of M3-B). Nothing here is derived.
 * A value the console does not know can arrive in any of these unions: it is shown as it is.
 */

export type Rule = 'G01' | 'G02' | 'G03' | 'G04' | 'G05';
export type Severity = 'HIGH' | 'MEDIUM' | 'LOW';
export type FindingState = 'OPEN' | 'CLOSED';
export type Change = 'OPENED' | 'UNCHANGED' | 'CHANGED' | 'NOT_VERIFIABLE' | 'CLOSED_COMPLIANT' | 'CLOSED_ABSENT';

export interface ObjectRef {
  source: string;
  type: string;
  nativeId: string;
}

export interface Reason {
  code: string;
  /** Where or what, or empty. */
  detail: string;
}

export interface Moment {
  sequence: number;
  evaluatedAt: string;
}

/** The latest evaluation, in every answer. null in its place: there has never been one. */
export interface EvaluationSummary extends Moment {
  controls: number;
  controlsNotEvaluable: number;
  /** Of those, the ones whose rule the declarations switch off (FR-078). Absent from an older core: none is reported. */
  controlsDisabled?: number;
  objectsNotEvaluable: number;
  openFindings: number;
  /** Sources that changed after the evaluation: it is older than what is observed. */
  sourcesChangedSince: string[];
}

export interface FindingException {
  reason: string;
  approvedBy: string;
  expiresAt: string;
  expired: boolean;
}

export interface Finding {
  id: string;
  rule: Rule;
  severity: Severity;
  state: FindingState;
  change: Change;
  reopened: boolean;
  object: ObjectRef;
  /** The group, for G04 only. */
  related: ObjectRef | null;
  kind: string;
  problem: string | null;
  /** For G03 only: no name of an account is stored (ADR-043). */
  namespace: string | null;
  name: string | null;
  openedAt: string;
  lastShownAt: string;
  changedAt: string;
  exception: FindingException | null;
}

export interface FindingPage {
  evaluation: EvaluationSummary | null;
  findings: Finding[];
  next: string | null;
}

export interface RoleRef {
  kind: string;
  name: string;
}

export interface BindingSubject {
  kind: string;
  namespace: string | null;
  name: string;
  occurrences?: number;
}

export interface FindingEvidence {
  role: string;
  object: ObjectRef;
  observed: {
    partition: string;
    standing: string;
    reasons: Reason[];
    runId: string;
    observationId: string;
    since: string;
    age: string;
  };
  values: Record<string, string>;
}

export interface FindingCoverage {
  source: string;
  partition: string;
  type: string;
  runId: string | null;
  blocking: Reason[];
  qualifying: Reason[];
}

export interface LeaverAccount {
  kind: 'leaver-account';
  person: ObjectRef;
}
export interface NoValidOwner {
  kind: 'no-valid-owner';
  problem: string;
  declaredOwner: ObjectRef | null;
}
export interface BindingDivergence {
  kind: 'binding-divergence';
  problem: string;
  observed: {
    source: string;
    uid: string;
    namespace: string;
    name: string;
    roleRef: RoleRef;
    subjects: BindingSubject[];
    runId: string;
    observationId: string;
  };
  /** null: nobody approved it. */
  approved: { roleRef: RoleRef; subjects: BindingSubject[] } | null;
}
export interface MemberNotAdmitted {
  kind: 'member-not-admitted';
  group: ObjectRef;
  outcome: string;
  answerDigest: string;
}
export interface ControlNotEvaluable {
  kind: 'control-not-evaluable';
  control: string;
  coverageProblems: Reason[];
  objects: Record<string, number>;
}
export type FindingDetail = LeaverAccount | NoValidOwner | BindingDivergence | MemberNotAdmitted | ControlNotEvaluable;

export interface ShownFinding extends Moment {
  detail: FindingDetail;
  evidence: FindingEvidence[];
  coverage: FindingCoverage[];
  qualifications: Reason[];
}

export interface LatestEvent extends Moment {
  change: Change;
  reasons: Reason[];
  evidence: FindingEvidence[];
  coverage: FindingCoverage[];
}

export interface HistoryEntry {
  change: Change;
  severity: Severity;
  exception: Omit<FindingException, 'expired'> | null;
  /** How many consecutive evaluations said the same. */
  evaluations: number;
  from: Moment;
  to: Moment;
}

export interface FindingDocument {
  evaluation: EvaluationSummary | null;
  finding: Finding & {
    condition: string;
    /** What was wrong, from the latest evaluation that saw it. */
    shown: ShownFinding;
    /** null if `shown` is the latest. Otherwise why it cannot be verified, or what proves the closing. */
    latest: LatestEvent | null;
  };
  history: HistoryEntry[];
  historyComplete: boolean;
}

export interface ControlResult {
  rule: Rule;
  source: string;
  evaluable: boolean;
  /** false: the rule is switched off. Absent from an older core. */
  enabled?: boolean;
  /** The G05 finding that explains a control that could not see. */
  finding: string | null;
  outcomes: Record<string, number>;
}

export interface NotEvaluableObject {
  rule: Rule;
  object: ObjectRef;
  related: ObjectRef | null;
  reasons: Reason[];
}

export interface EvaluationDocument {
  evaluation:
    | (EvaluationSummary & {
        id: string;
        recordedAt: string;
        rulesVersion: string;
        declarations: { id: string; version: number; digest: string };
        epochs: Record<string, string>;
        ledgerEventId: string;
        runsInProgress: { source: string; runId: string; status: string }[];
        changes: Record<string, number>;
      })
    | null;
  controls: ControlResult[];
  notEvaluable: NotEvaluableObject[];
  notEvaluableComplete: boolean;
}
