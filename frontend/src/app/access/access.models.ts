/*
 * The documents of the access API as the core sends them (M2-11, ADR-056): access-capabilities/1,
 * access-evaluation/1 and access-refusal/1, and the question the console sends. Nothing here is derived.
 */

export type AccessOutcome = 'CONFIRMED' | 'DENIED' | 'POTENTIAL' | 'UNKNOWN';
export type AccessCurrency = 'CONTEMPORARY' | 'UNCERTAIN';
export type AccessLayer = 'L1' | 'L2' | 'L3' | 'L4';
export type StepKind = 'DECLARATION' | 'MEMBERSHIP' | 'IDENTITY_SWITCH' | 'RULE' | 'ASSUMPTION';

/** What can be asked now. `actions` and `subjects` are described by each domain in its own way. */
export interface AccessDomain {
  domain: string;
  evaluator: string;
  evaluatorVersion: string;
  layer: AccessLayer;
  questions: string[];
  outcomes: AccessOutcome[];
  /** The steps the forward question looks for. This and the next three are absent from a core without potential access. */
  steps?: string[];
  inverseEvaluator?: string;
  inverseEvaluatorVersion?: string;
  inverseOutcomes?: AccessOutcome[];
  /** `accountTypes`: for a domain whose accounts have a type. */
  subjects: { kinds: string[]; person: string; accountTypes?: string[] };
  actions: { [kind: string]: string[] | string };
  hypotheses: string[];
  assumptions: Record<string, string>;
  unmodelledPaths: string[];
  limits: string[];
  sources: string[];
}

export interface AccessCapabilities {
  format: 'access-capabilities/1';
  questionFormat: string;
  evaluationFormat: string;
  /** Absent from a core without inverse questions. */
  inverseQuestionFormat?: string;
  inverseEvaluationFormat?: string;
  maxInverseCandidates?: number;
  maxInverseWork?: number;
  /** Of a question about one subject. */
  maxWork?: number;
  concurrentEvaluations: number;
  maxQuestionBytes: number;
  domains: AccessDomain[];
}

/** One value of a question. null means not given, which differs from an empty name and from an empty list. */
export type QuestionValue = string | string[] | null;

export interface AccessQuestion {
  format: 'access-question/1';
  domain: string;
  source: string;
  subject: Record<string, QuestionValue>;
  request: Record<string, QuestionValue>;
  hypotheses: Record<string, QuestionValue>;
}

/** "Who has this access?" (ADR-056 §8): the same request, without a subject and without hypotheses about one. */
export interface InverseAccessQuestion {
  format: 'inverse-access-question/1';
  domain: string;
  source: string;
  request: Record<string, QuestionValue>;
}

export interface EntityRef {
  source: string;
  type: string;
  nativeId: string;
}

/** A reason of a result, or a condition left open: a stable code and what it is about (text from the source). */
export interface CodedDetail {
  code: string;
  detail: string;
}

export interface PathStep {
  kind: StepKind;
  name: string;
  from: EntityRef;
  to: EntityRef;
  applicability: AccessCurrency | null;
  findings: string[];
  run: string | null;
  observation: string | null;
}

export interface CoverageEntry {
  source: string;
  partition: string;
  kind: 'OBJECT' | 'RELATIONSHIP';
  type: string;
  latestResult: string;
  freshness: string;
}

export interface AccessProvenance {
  evaluatedAt: string;
  configurationDigest: string;
  epochs: Record<string, string>;
  evaluator: string;
  evaluatorVersion: string;
  domain: Record<string, string>;
  assumptions: Record<string, string>;
}

/** The link between a person and the one account an answer speaks of, with everything the link takes as given. */
export interface AccessAssociation {
  identityId: string;
  account: EntityRef;
  outcome: string;
  currency: string;
  basis: string[];
  qualifications: string[];
  contextDigest: string;
}

/** What is known of the access without the step of a POTENTIAL. UNKNOWN: the subject may have it already. */
export interface DirectAccess {
  outcome: 'DENIED' | 'UNKNOWN';
  currency: AccessCurrency | null;
  definitive: boolean;
  conditionalOn: string[];
  reasons: CodedDetail[];
  evaluator: string;
  evaluatorVersion: string;
  contentDigest: string;
}

export interface AccessEvaluation {
  format: 'access-evaluation/1';
  question: AccessQuestion;
  /** Only for a question about a person. */
  association?: AccessAssociation;
  layer: AccessLayer;
  outcome: AccessOutcome;
  /** null for UNKNOWN only. */
  currency: AccessCurrency | null;
  /** The only field that allows using the outcome as an established fact. Never computed here. */
  definitive: boolean;
  conditionalOn: string[];
  reasons: CodedDetail[];
  /** CONFIRMED: the derivation. POTENTIAL: the enabling steps. Absent otherwise. */
  path?: PathStep[];
  /** DENIED only: what the absence rests on. */
  coverage?: CoverageEntry[];
  /** POTENTIAL: what must still hold. UNKNOWN: what would decide, possibly empty. Absent otherwise. */
  residualConditions?: CodedDetail[];
  /** POTENTIAL only. */
  directAccess?: DirectAccess;
  provenance: AccessProvenance;
  digests: { question: string; semantic: string; content: string; context: string };
  limits: string[];
}

/** One subject of an inverse answer. There is no path: the forward question about the subject gives it. */
export interface InverseLine {
  subject: EntityRef;
  /** Who the evaluator was asked about, if not the subject: a Kubernetes group is asked for as an invented member of it alone. */
  askedAs: EntityRef | null;
  notes: CodedDetail[];
  /** null in the list of the unknown only. */
  currency: AccessCurrency | null;
  definitive: boolean;
  conditionalOn: string[];
  reasons: CodedDetail[];
  residualConditions: CodedDetail[];
}

export interface InverseAccessEvaluation {
  format: 'inverse-access-evaluation/1';
  question: InverseAccessQuestion;
  layer: AccessLayer;
  /** Not enumerable: somebody who is in no list could have the access. */
  subjectSet: { enumerable: boolean; notice: string | null; reasons: CodedDetail[] };
  /** The denied are a number only. */
  counts: { candidates: number; CONFIRMED: number; POTENTIAL: number; UNKNOWN: number; DENIED: number; NOT_EVALUATED: number };
  /** How many of the denied have each reason. */
  deniedReasons: Record<string, number>;
  confirmed: InverseLine[];
  potential: InverseLine[];
  unknown: InverseLine[];
  /** The work of one question ran out before them: nothing is known, not even that nobody can tell. */
  notEvaluated: EntityRef[];
  provenance: AccessProvenance;
  digests: { question: string };
  limits: string[];
}

/** No answer about access was given. Never an outcome. */
export interface AccessRefusal {
  format: 'access-refusal/1';
  code: string;
  why: string;
  meaning: string;
}
