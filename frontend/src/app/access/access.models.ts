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
  /** This and the next two are absent from a domain whose answers have several layers: it has `evaluators`. */
  evaluator?: string;
  evaluatorVersion?: string;
  layer?: AccessLayer;
  /** The format of this domain's answers, if it is not the general one. */
  evaluationFormat?: string;
  layers?: AccessLayer[];
  evaluators?: { layer: AccessLayer; evaluator: string; evaluatorVersion: string }[];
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
  /** The values a hypothesis can have, by its name. */
  hypothesisValues?: Record<string, string[]>;
  assumptions: Record<string, string>;
  unmodelledPaths: string[];
  limits: string[];
  sources: string[];
}

export interface ListCapability {
  questionFormat: string;
  evaluationFormat: string;
  domains: string[];
  maxLines: number;
  maxValues?: number;
  /** How many steps a chain has at most. */
  maxLength?: number;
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
  /** "What does this account reach?" Absent from a core without it. */
  reach?: { questionFormat: string; evaluationFormat: string; domains: string[]; maxLines: number; maxValues: number; maxNotEvaluated: number };
  /** The same question about a PostgreSQL role and about a principal of a directory, and "whom could this identity become?". Absent from a core without them. */
  roleReach?: ListCapability;
  membershipReach?: ListCapability;
  steps?: ListCapability;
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

/** What one evaluator says of its part of a question about rows. The fields are those of a single answer. */
export interface RowPart {
  layer: AccessLayer;
  outcome: AccessOutcome;
  currency: AccessCurrency | null;
  definitive: boolean;
  conditionalOn: string[];
  reasons: CodedDetail[];
  path?: PathStep[];
  coverage?: CoverageEntry[];
  residualConditions?: CodedDetail[];
  provenance: AccessProvenance;
  digests: { semantic: string; content: string; context: string };
}

/** One of the three privileges a statement needs, and what it is on. */
export interface RowPrivilege extends RowPart {
  privilege: string;
  on: EntityRef;
}

/** "Can this role, logged in as itself, do this to the rows of this relation?" (M2-7, ADR-049 §10). */
export interface RowAccessEvaluation {
  format: 'row-access-evaluation/1';
  question: AccessQuestion;
  /** Never more than the weakest layer. */
  outcome: AccessOutcome;
  currency: AccessCurrency | null;
  definitive: boolean;
  conditionalOn: string[];
  /** Why it is DENIED. Empty otherwise. */
  causes: CodedDetail[];
  layers: { privileges: RowPart; rowSecurity: RowPart; login: RowPart };
  privileges: RowPrivilege[];
  digests: { question: string };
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

/** What does this account reach? The domains that answer it are in the capabilities. */
export interface ReachQuestion {
  format: 'access-reach-question/1';
  domain: string;
  source: string;
  subject: { kind: 'user'; name: string };
  /** One namespace, besides the whole cluster. null: every namespace that is read. */
  within: string | null;
}

/** Every one of these verbs, on every one of these resources or URLs, for every one of these names; no name: whatever the name. */
export interface RulePart {
  reason: string;
  verbs: string[];
  resources: { apiGroup: string; resource: string }[];
  names: string[];
  urls: string[];
}

/** One rule through one binding, as it is written. */
export interface ReachLine {
  outcome: 'CONFIRMED' | 'UNKNOWN';
  /** null for an UNKNOWN only. */
  currency: AccessCurrency | null;
  reasons: CodedDetail[];
  /** Where the rule holds; null: in the whole cluster. */
  namespace: string | null;
  binding: EntityRef;
  ways: { kind: string; name: string; subject: EntityRef; usable: boolean }[];
  role: EntityRef;
  roleName: string;
  rule: EntityRef;
  verbs: string[];
  apiGroups: string[];
  resources: string[];
  /** Empty: whatever the name. The empty text is a name that a rule can have. */
  names: string[];
  urls: string[];
  /** What of the rule the account does not get through this binding. */
  notGranted: RulePart[];
  /** What nobody can tell: neither given nor denied. */
  undecided: RulePart[];
  /** What is given, but rests on something that nobody observed. */
  uncertain: RulePart[];
}

export interface ReachEvaluation {
  format: 'access-reach-evaluation/1';
  question: ReachQuestion;
  layer: AccessLayer;
  subjectObserved: boolean;
  /** Whether no direct grant is missing within what was asked about. */
  complete: boolean;
  why: CodedDetail[];
  /** Lines by outcome, rules that give nothing where they are bound, bindings not examined. */
  counts: { CONFIRMED: number; UNKNOWN: number; WITHOUT_EFFECT: number; NOT_EVALUATED: number };
  /** A rule can have several reasons. */
  withoutEffectReasons: Record<string, number>;
  /** `onlyCounted`: more than an answer names. */
  notEvaluated: { onlyCounted: boolean; bindings: EntityRef[]; count: { namespace: string | null; bindings: number }[] };
  lines: ReachLine[];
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
