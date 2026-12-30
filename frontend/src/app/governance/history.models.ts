import { EvaluationDocument, ObjectRef, Reason } from './governance.models';

/*
 * The history of the evaluations as the core sends it (FR-103). An attempt is one run of the evaluation; an evaluation is
 * what a successful one recorded. A value the console does not know can arrive in any of the codes: it is shown as it is.
 */

export interface DeclarationsRef {
  version: number;
  digest: string;
}

export interface EvaluationAttempt {
  id: string;
  startedAt: string;
  state: string;
  endedAt: string | null;
  /** Of REFUSED and FAILED. */
  reason: string | null;
  /** null: not recorded, which is not the same as not read. */
  declarations: DeclarationsRef | null;
  /** The number of the evaluation it recorded. */
  evaluation: number | null;
}

export interface AttemptPage {
  attempts: EvaluationAttempt[];
  /** Only null ends the list: a page can be short, or empty, and have a next one. */
  next: string | null;
}

export interface PastEvaluation {
  sequence: number;
  latest: boolean;
  id: string;
  evaluatedAt: string;
  recordedAt: string;
  rulesVersion: string;
  declarations: DeclarationsRef & { id: string };
  openFindings: number;
  events: number;
  /** false: an older build recorded it, and the four counts below are null because nobody knows them. */
  readable: boolean;
  controls: number | null;
  controlsNotEvaluable: number | null;
  controlsDisabled: number | null;
  objectsNotEvaluable: number | null;
}

export interface EvaluationPageDocument {
  /** null: nothing was ever evaluated. */
  latestSequence: number | null;
  evaluations: PastEvaluation[];
  next: string | null;
}

/** What one evaluation said of one finding. The other fields of the record are not shown here. */
export interface RecordedEvent {
  finding: string;
  rule: string;
  severity: string;
  change: string;
  object: ObjectRef;
  /** What was wrong. Absent if the finding could not be verified, or was closed. */
  detail?: { kind: string; problem?: string | null; name?: string; observed?: { namespace?: string; name?: string }; group?: ObjectRef; policy?: string; axis?: string; state?: string };
  evidence: { role: string; object: ObjectRef }[];
  /** What to hold against what was wrong. With `detail`, also if there is none. */
  qualifications?: Reason[];
  /** Of a finding that could not be verified, or was closed. */
  reasons?: Reason[];
  /** As it was recorded: it was valid then, and says nothing about today. */
  exception?: { reason: string; approvedBy: string; expiresAt: string } | null;
}

export interface PastEvaluationDocument extends EvaluationDocument {
  evaluation: NonNullable<EvaluationDocument['evaluation']> & { latest: boolean; latestSequence: number; events: number };
  events: RecordedEvent[];
  next: string | null;
}
