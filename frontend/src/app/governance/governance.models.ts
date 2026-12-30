/*
 * The documents of the governance API as the core sends them (M3-C, on the history of M3-B). Nothing here is derived.
 * A value the console does not know can arrive in any of these unions: it is shown as it is.
 */

export type Rule = 'G01' | 'G02' | 'G03' | 'G04' | 'G05' | 'G06' | 'G07' | 'G08' | 'G09' | 'G10';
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
  /** The group for G04 and for a membership of G09, also of somebody who is not in it; the declared pair for G07. */
  related: ObjectRef | null;
  kind: string;
  problem: string | null;
  /**
   * For G03 and G08 only: no name of an account of a directory is stored (ADR-043). The namespace of a ClusterRoleBinding is empty.
   * Of G08 the name is what was granted and to whom, and the namespace is null.
   */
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
/** G02, of a login role that the declarations give to a person. Nothing proves that it is theirs. */
export interface PersonalRoleWithoutPerson {
  kind: 'personal-role-without-person';
  problem: string;
  declaredPerson: ObjectRef;
}
export interface BindingDivergence {
  /** The second is a ClusterRoleBinding: same fields, and an empty namespace. No correction is ever offered for it (FR-094). */
  kind: 'binding-divergence' | 'cluster-binding-divergence';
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
/** The object of the finding is the approval: the source has no binding to name (FR-094). */
export interface ApprovedBindingMissing {
  kind: 'approved-binding-missing';
  problem: string;
  /** What should be there. The namespace is empty for a ClusterRoleBinding. */
  expected: { type: string; namespace: string; name: string };
  approved: { roleRef: RoleRef; subjects: BindingSubject[] };
}
export interface MemberNotAdmitted {
  kind: 'member-not-admitted';
  group: ObjectRef;
  outcome: string;
  answerDigest: string;
}
/** G04, for a group whose members are listed in full. The object of the finding is the approval. */
export interface ApprovedMemberMissing {
  kind: 'approved-member-missing';
  problem: string;
  group: ObjectRef;
  member: ObjectRef;
  answerDigest: string;
}
/** What a membership of a PostgreSQL role lets the member do with the role. */
export interface RoleOptions {
  admin: boolean;
  inherit: boolean;
  set: boolean;
}
/** Privileges on a PostgreSQL object, and those of them that the grantee may give to others. */
export interface DatabasePrivileges {
  privileges: string[];
  grantable: string[];
}
/** G08. In a divergence the object of the finding is a row of the server, and in a missing one the approval. */
export interface DatabaseMembership {
  kind: 'database-membership-divergence' | 'approved-database-membership-missing';
  problem: string;
  name: string;
  role: string;
  member: string;
  observed: RoleOptions;
  /** null: nobody approved it. Never null for an approval. */
  approved: RoleOptions | null;
}
export interface DatabaseGrant {
  kind: 'database-grant-divergence' | 'approved-database-grant-missing';
  problem: string;
  name: string;
  /** Empty where it does not apply: a database is in no other, and a schema in no schema. */
  on: { kind: string; database: string; schema: string; name: string };
  /** The role is null if it is given to everybody. */
  grantee: { public: boolean; role: string | null };
  observed: DatabasePrivileges;
  approved: DatabasePrivileges | null;
}
/** G06. It asks who answers for an account, not who holds it. */
export interface AccountWithoutPerson {
  kind: 'account-without-person';
  problem: string;
  /** Only with OWNER_TERMINATED. No other problem names anybody. */
  declaredOwner: ObjectRef | null;
}
/** G07. The object of the finding is the person. */
export interface IncompatibleMembership {
  kind: 'incompatible-membership';
  /** The identifier of the pair in the declarations. */
  policy: string;
  /** Always two, one for each group. */
  memberships: { group: ObjectRef; account: ObjectRef; outcome: string; answerDigest: string }[];
}
/** G09. The object of the finding is the account in the directory, or the person in midPoint if they have none. */
export interface EntrustedMembership {
  kind: 'entrusted-membership';
  problem: string;
  group: ObjectRef;
  /** The role of midPoint whose decisions the members of the group follow. */
  role: ObjectRef;
  account: ObjectRef | null;
  /** null: midPoint does not say whose the account is. */
  person: ObjectRef | null;
  answerDigest: string | null;
}
/** G09. The account is the object of the finding, and midPoint keeps one of its own for it. */
export interface EntrustedAccount {
  kind: 'entrusted-account';
  problem: string;
  midpointAccount: ObjectRef;
  person: ObjectRef;
}
/** G10. The object of the finding is the account. It has no date: whoever keeps the history would keep it for ever. */
export interface CredentialOutOfPolicy {
  kind: 'credential-out-of-policy';
  axis: string;
  state: string;
  maxAgeDays: number | null;
  expiryRequired: boolean;
  warnBeforeDays: number | null;
}
export interface ControlNotEvaluable {
  kind: 'control-not-evaluable';
  control: string;
  coverageProblems: Reason[];
  objects: Record<string, number>;
}
export type FindingDetail = LeaverAccount | NoValidOwner | PersonalRoleWithoutPerson | BindingDivergence | ApprovedBindingMissing | MemberNotAdmitted | ApprovedMemberMissing | AccountWithoutPerson
  | IncompatibleMembership | DatabaseMembership | DatabaseGrant | EntrustedMembership | EntrustedAccount | CredentialOutOfPolicy | ControlNotEvaluable;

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
  /** The group for G04; for G07 the declared pair, or the group if nobody observed the member. */
  related: ObjectRef | null;
  reasons: Reason[];
  /** Of G08, G09 and G10, and from 2: it stands for so many objects of that source with the same type and reasons, and names the first. */
  count?: number;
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
