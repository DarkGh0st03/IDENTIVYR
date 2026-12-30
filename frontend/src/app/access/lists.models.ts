import { AccessCurrency, AccessLayer, AccessProvenance, CodedDetail, EntityRef, PathStep } from './access.models';

/*
 * The lists that came after the one of a Kubernetes account (ADR-056 §13 and §14): role-reach-evaluation/1,
 * membership-reach-evaluation/1 and access-steps-evaluation/1, as the core sends them. Nothing here is derived.
 */

export interface RoleSubject {
  kind: 'role';
  nativeId: string;
}
export interface DirectorySubject {
  kind: 'account';
  type: string;
  nativeId: string;
}
export interface AccountSubject {
  kind: 'user';
  name: string;
}

export interface RoleReachQuestion {
  format: 'access-reach-question/1';
  domain: string;
  source: string;
  subject: RoleSubject;
  /** `database:<name>` or `schema:<database>.<name>`. null: everything that is read. */
  within: string | null;
}

export interface MembershipReachQuestion {
  format: 'access-reach-question/1';
  domain: string;
  source: string;
  subject: DirectorySubject;
  within: null;
}

export interface StepsQuestion {
  format: 'access-steps-question/1';
  domain: string;
  source: string;
  subject: AccountSubject | RoleSubject;
}

export type ListQuestion = RoleReachQuestion | MembershipReachQuestion | StepsQuestion;

/** What every list has, whatever it is about. */
export interface ListParts {
  layer: AccessLayer;
  subjectObserved: boolean;
  why: CodedDetail[];
  provenance: AccessProvenance;
  digests: { question: string };
  limits: string[];
}

export type Certainty = 'CONFIRMED' | 'UNKNOWN';

/** One privilege on one object, as the question about it alone answers it. */
export interface HeldPrivilege {
  privilege: string;
  outcome: Certainty;
  /** null for an UNKNOWN only. */
  currency: AccessCurrency | null;
  reasons: CodedDetail[];
  /** null: not known. */
  by: string | null;
  /** The roles whose privileges it inherits, in order. Empty: its own, or everybody's. */
  through: EntityRef[];
  grant: EntityRef | null;
}

export interface RoleLine {
  object: EntityRef;
  /** null: the object itself. */
  column: number | null;
  partition: string;
  kind: string | null;
  ownedAs: { role: EntityRef; doubt: CodedDetail | null } | null;
  privileges: HeldPrivilege[];
}

/** What a rule of the server gives on every object of a type, or could give. */
export interface Everywhere {
  rule: string;
  outcome: Certainty;
  /** null: every privilege that an object of the type has. */
  privilege: string | null;
  type: string;
  doubt: CodedDetail | null;
  through: EntityRef[];
  objects: { partition: string; objects: number; contemporary: number; uncertain: number; otherwise: number }[];
}

export interface RolePartition {
  partition: string;
  type: string;
  objects: number;
  listed: number;
  unreadable: number;
  notEvaluated: number;
  /** No privileges: every one. */
  why: { reason: CodedDetail; privileges: string[] }[];
}

export interface OtherRole {
  /** null: it could be any. */
  role: EntityRef | null;
  superuser: boolean | null;
  doubt: CodedDetail | null;
}

export interface RoleReachEvaluation extends ListParts {
  format: 'role-reach-evaluation/1';
  question: RoleReachQuestion;
  superuser: boolean | null;
  complete: boolean;
  everywhere: Everywhere[];
  partitions: RolePartition[];
  lines: RoleLine[];
  otherRoles: OtherRole[];
}

export interface GroupLine {
  group: EntityRef;
  how: string;
  outcome: Certainty;
  currency: AccessCurrency | null;
  reasons: CodedDetail[];
  through: EntityRef[];
}

export interface MembershipReachEvaluation extends ListParts {
  format: 'membership-reach-evaluation/1';
  question: MembershipReachQuestion;
  elsewhere: 'not-observed';
  complete: false;
  groups: {
    known: number;
    undecided: number;
    /** Too many to be named. */
    onlyCounted: boolean;
    undecidedGroups: EntityRef[];
    causes: { reason: CodedDetail; groups: number }[];
  };
  lines: GroupLine[];
}

interface StepLine {
  outcome: 'POTENTIAL';
  /** The place, from 0, of the line it starts from; null: the subject itself. */
  before: number | null;
  /** How many steps the chain has, this one included. */
  length: number;
  step: string;
  path: PathStep[];
  /** Of this step alone. Those of the lines before count too. */
  residualConditions: CodedDetail[];
}

export interface AccountStep extends StepLine {
  by: string;
  as: 'TOKEN' | 'IMPERSONATION';
  namespace: string;
  /** null: every account of the namespace. */
  account: string | null;
  observed: number;
  onlyNamed: number;
  gaps: CodedDetail[];
}

export interface RoleStep extends StepLine {
  by: EntityRef;
  role: EntityRef;
  superuser: boolean | null;
}

interface StepsParts extends ListParts {
  format: 'access-steps-evaluation/1';
  complete: boolean;
  maxLength: number;
  /** Other ways to another identity, that nobody looked for, whatever `complete` says. */
  notSought: string[];
}

export interface AccountStepsEvaluation extends StepsParts {
  question: StepsQuestion & { subject: AccountSubject };
  lines: AccountStep[];
  undecided: { step: string; namespace: string; account: string | null; by: number; reasons: CodedDetail[] }[];
}

export interface RoleStepsEvaluation extends StepsParts {
  question: StepsQuestion & { subject: RoleSubject };
  superuser: boolean | null;
  canLogin: boolean | null;
  reachesSuperuser: boolean;
  /** What nobody gains by becoming a role that has it. */
  ofTheSession: string[];
  lines: RoleStep[];
  undecided: { step: string; role: EntityRef | null; by: number; reasons: CodedDetail[] }[];
}

export type StepsEvaluation = AccountStepsEvaluation | RoleStepsEvaluation;
