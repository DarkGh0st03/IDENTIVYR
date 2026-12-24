/*
 * The documents of the remediation API as the core sends them (M4-C, ADR-054). Nothing here is derived. `outcome` is what
 * the executor reported; `conclusion` is the result. A value the console does not know can arrive in any of the unions.
 */

export type RemediationState = 'PROPOSED' | 'SUBMITTED' | 'VERIFYING' | 'CLOSED';
export type Conclusion = 'NOT_ACCEPTED' | 'NOT_CHANGED' | 'VERIFIED' | 'NOT_SATISFIED' | 'PARTIALLY_VERIFIED' | 'UNKNOWN';
export type ConditionStatus = 'SATISFIED' | 'VIOLATED' | 'UNDETERMINED';

export interface RemediationSummary {
  operation: string;
  finding: string;
  condition: string;
  source: string;
  namespace: string;
  binding: string;
  state: RemediationState;
  /** null while the remediation is open. */
  conclusion: Conclusion | null;
  authorityState: string | null;
  outcome: string | null;
  proposedAt: string;
  closedAt: string | null;
}

export interface RemediationList {
  remediations: RemediationSummary[];
  authority: string;
}

/** What the conclusion rests on. */
export interface Verification {
  conditions: { bindingAbsent: ConditionStatus; notRecreated: ConditionStatus; accessRemoved: ConditionStatus };
  /** Nothing that began earlier was used. */
  countsFrom: string;
  questions: number;
  gaps: string[];
  /** Absent if no new discovery could be used. */
  observationRun?: string;
  observationStartedAt?: string;
  observationComplete?: boolean;
  /** The UID of the binding that now has the name. */
  bindingOfThatName?: string;
  /** Absent if the cluster was not asked. */
  reviewAskedAt?: string;
  reviewFinishedAt?: string;
  allowed?: number;
  denied?: number;
  unanswered?: number;
  /** The bindings that still give the access, if the cluster still allows some of it. Possibly empty. */
  stillGivenBy?: string[];
}

export interface RemediationEvent {
  number: number;
  state: RemediationState;
  conclusion: Conclusion | null;
  authorityState: string | null;
  attempt: number | null;
  outcome: string | null;
  reportedAt: string | null;
  detail: string | null;
  verification: Verification | null;
  occurredAt: string;
  ledgerEventId: string;
}

export interface PermissionQuestion {
  apiGroup: string;
  resource: string;
  subresource: string;
  verb: string;
  name: string;
  /** The cluster's answer after the deletion; null if it was not asked. */
  allowed: string | null;
}

export interface RemediationDetail {
  summary: RemediationSummary;
  /** The exact text whose SHA-256 is `digest`. The authority must show the same digest. */
  document: string;
  digest: string;
  impact: string;
  requester: string;
  observationRun: string;
  questions: PermissionQuestion[];
  questionGaps: string[];
  events: RemediationEvent[];
  authority: string;
}
