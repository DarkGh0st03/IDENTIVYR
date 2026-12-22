/**
 * Types of the read-only identity API documents (M1.4c, ADR-043 §10; built by the core's
 * IdentityDocuments). They describe what the API returns and nothing more: the console derives no
 * outcome, classification or ownership of its own.
 */

export type CorrelationOutcome =
  | 'CONFIRMED'
  | 'CANDIDATE'
  | 'AMBIGUOUS'
  | 'UNRESOLVED'
  | 'UNSUPPORTED'
  | 'NOT_APPLICABLE';

export type EvidenceCurrency = 'CONTEMPORARY' | 'UNCERTAIN' | 'UNKNOWN' | 'HISTORICAL';

export type EntityKind = 'PRINCIPAL' | 'PRINCIPAL_REFERENCE';

export type TechnicalClass = 'ACCOUNT' | 'WORKLOAD_TYPE' | 'GROUP' | 'REFERENCE';

export type OperatorIndication =
  | 'HUMAN_ASSOCIATED'
  | 'NON_HUMAN_BY_NATIVE_TYPE'
  | 'SERVICE_INDICATED'
  | 'UNDETERMINED'
  | 'NOT_APPLICABLE';

export type ClassificationBasis = 'ASSOCIATION' | 'NATIVE_TYPE' | 'ATTRIBUTE_INDICATOR' | 'NONE';

export type NativeKind =
  | 'AD_USER'
  | 'AD_COMPUTER'
  | 'AD_MANAGED_SERVICE_ACCOUNT'
  | 'AD_GROUP'
  | 'PG_LOGIN_ROLE'
  | 'PG_NOLOGIN_ROLE'
  | 'PG_PREDEFINED_ROLE'
  | 'K8S_SERVICE_ACCOUNT'
  | 'K8S_USER_REFERENCE'
  | 'K8S_GROUP_REFERENCE'
  | 'K8S_SERVICE_ACCOUNT_REFERENCE'
  | 'K8S_OTHER_REFERENCE';

/** Projection applicability (ADR-042): how a consumer may use an object or relationship now. */
export type Applicability =
  | 'CONTEMPORARY'
  | 'UNCERTAIN'
  | 'UNKNOWN'
  | 'NOT_OBSERVED_IN_COMPLETE_RUN'
  | 'HISTORICAL_ONLY';

export type ServiceAccountLinkState = 'CURRENT' | 'UNCERTAIN' | 'HISTORICAL' | 'UNRESOLVED';

/** A principal, reference or anchor: source, native type and native identifier. */
export interface PrincipalRef {
  source: string;
  type: string;
  nativeId: string;
}

export interface Evidence {
  applicability: Applicability;
  findings: string[];
  latestRun: string | null;
}

export interface RuleBinding {
  id: string;
  trusted: boolean;
  source: string;
  principalType: string;
  attributes: string[];
  authoritativeSource: string;
  approval: string | null;
  approvalScope: string | null;
}

export interface EvaluationContext {
  evaluatorVersion: string;
  evaluatedAt: string;
  projectionConfigurationDigest: string;
  /** Opaque per-source epoch tokens, as the core emits them. */
  epochs: Record<string, string>;
  identityConfigurationDigest: string;
  authoritativeSource: string | null;
  laboratory: boolean;
  enabledRules: string[];
  rules: RuleBinding[];
  evaluationContextDigest: string;
}

export interface AuthoritativeSourceState {
  configured: boolean;
  source: string | null;
  health: string | null;
  identityConfidence: string | null;
  incomplete: boolean;
}

export interface SourceResult {
  source: string;
  connectorType: string | null;
  evaluated: boolean;
  reason: string | null;
  objectsScanned: number;
  principals: number;
  references: number;
  anchors: number;
}

export interface ScanCounts {
  objectsScanned: number;
  relationshipsScanned: number;
  anchors: number;
  principals: number;
  claims: number;
}

export interface IdentitySummaryCounts {
  identities: number;
  principals: number;
  references: number;
  claimantGroups: number;
  outcomeByCurrency: Record<string, Record<string, number>>;
  outcomeBySource: Record<string, Record<string, number>>;
  nativeKinds: Record<string, number>;
  operatorIndications: Record<string, number>;
  definitiveCurrentAssociations: number;
  ownershipUndetermined: number;
  identityFindings: Record<string, number>;
}

/** Header shared by the summary and the inventory. */
export interface EvaluationHeader {
  context: EvaluationContext;
  contentDigest: string;
  semanticDigest: string;
  authoritativeSource: AuthoritativeSourceState;
  sources: SourceResult[];
  scan: ScanCounts;
  limitations: string[];
}

export interface IdentitySummaryDocument extends EvaluationHeader {
  summary: IdentitySummaryCounts;
}

export interface IdentityAssociation {
  principal: PrincipalRef;
  outcome: CorrelationOutcome;
  currency: EvidenceCurrency;
}

export interface IdentityRecord {
  identityId: string;
  anchor: PrincipalRef;
  anchorEvidence: Evidence;
  /** HR facts as the authoritative source reported them (verbatim). */
  employment: Record<string, string | null>;
  associations: IdentityAssociation[];
  findings: string[];
}

export interface Classification {
  nativeKind: NativeKind;
  technicalClass: TechnicalClass;
  operator: OperatorIndication;
  basis: ClassificationBasis;
  currency: EvidenceCurrency;
  reasons: string[];
}

export interface Candidate {
  identityId: string;
  anchor: PrincipalRef;
  value: string;
}

export interface Association {
  outcome: CorrelationOutcome;
  currency: EvidenceCurrency;
  definitiveCurrent: boolean;
  identityId: string | null;
  anchor: PrincipalRef | null;
  basis: string[];
  identifierValues: string[];
  candidates: Candidate[];
  unresolvedValues: string[];
  claimantGroups: string[];
  reasons: string[];
  qualifications: string[];
  anchorEvidence: Evidence | null;
}

export interface Ownership {
  state: 'UNDETERMINED';
  reasons: string[];
}

export interface BindingOccurrence {
  binding: PrincipalRef;
  applicability: Applicability;
}

export interface ServiceAccountLink {
  serviceAccount: PrincipalRef;
  state: ServiceAccountLinkState;
  applicability: Applicability;
  endpointResolved: boolean;
  endpointApplicability: Applicability | null;
}

/** A Kubernetes binding subject, as the binding states it: not a resolved principal. */
export interface ReferenceDetail {
  kind: string;
  name: string;
  namespace: string | null;
  apiGroup: string | null;
  bindings: BindingOccurrence[];
  serviceAccounts: ServiceAccountLink[];
}

export interface PrincipalRecord {
  ref: PrincipalRef;
  entityKind: EntityKind;
  classification: Classification;
  association: Association;
  ownership: Ownership;
  evidence: Evidence;
  /** Present for principal references only. */
  reference?: ReferenceDetail;
}

export interface ClaimantGroup {
  key: string;
  source: string;
  identityId: string | null;
  value: string;
  claimants: PrincipalRef[];
}

export interface IdentityInventoryDocument extends IdentitySummaryDocument {
  identities: IdentityRecord[];
  principals: PrincipalRecord[];
  references: PrincipalRecord[];
  claimantGroups: ClaimantGroup[];
}

export interface IdentityDetailDocument {
  context: EvaluationContext;
  identity: IdentityRecord;
  principals: PrincipalRecord[];
  claimantGroups: ClaimantGroup[];
}

export interface PrincipalDetailDocument {
  context: EvaluationContext;
  principal: PrincipalRecord;
  claimantGroups: ClaimantGroup[];
}

/* Projection API (M1.4b, ADR-042): sources and coverage, read-only. */

export interface ProjectionFinding {
  code: string;
  run: string | null;
  detail: string | null;
}

export interface RunSummary {
  runId: string | null;
  status: string | null;
  outcome: string | null;
  consistency: string | null;
  connectorInstance: string | null;
  connectorType: string | null;
  receivedAt: string | null;
  lastActivityAt: string | null;
  closedAt: string | null;
  closeReason: string | null;
  rejectionBasis: string | null;
  expectedSourceIdentity: string | null;
  sourceIdentity: string | null;
  /** What the connector claimed about the run; claims, not observations of the core. */
  claims: RunClaims;
}

export interface RunClaims {
  startedAt: string | null;
  finishedAt: string | null;
  sourceIdentity: string | null;
}

export interface Freshness {
  state: string;
  anchor: string | null;
  intervalEnd: string | null;
  age: string | null;
  threshold: string | null;
}

export interface OpenRun {
  run: RunSummary | null;
  activity: string;
  idleFor: string | null;
  idleLimit: string | null;
}

export interface EntryKey {
  partition: string;
  kind: string;
  type: string;
  legacy: boolean;
}

export interface EntryCoverage {
  runId: string | null;
  runStatus: string | null;
  runOutcome: string | null;
  receivedAt: string | null;
  status: string | null;
  consistency: string | null;
}

export interface ProjectionContext {
  evaluatedAt: string;
  configurationDigest: string;
  /** Opaque per-source epoch tokens, as the core emits them. */
  epochs: Record<string, string>;
}

export interface ProjectionSource {
  source: string;
  configured: boolean;
  connectorInstance: string | null;
  connectorType: string | null;
  configuredBoundary: EntryKey[];
  configuredIdentity: string | null;
  boundIdentity: string | null;
  health: string;
  healthFindings: ProjectionFinding[];
  identityConfidence: string;
  identityFindings: ProjectionFinding[];
  latestIdentityConfirmation: RunSummary | null;
  freshness: Freshness | null;
  latestAttempt: RunSummary | null;
  latestClosedAttempt: RunSummary | null;
  latestPublished: RunSummary | null;
  latestComplete: RunSummary | null;
  openRun: OpenRun | null;
  unsuccessfulSinceLatestPublished: RunSummary[];
  unsuccessfulSinceLatestPublishedCount: number;
  runHistoryTruncated: boolean;
  limitations: string[];
  epoch: string;
}

export interface ProjectionSourcesDocument {
  context: ProjectionContext;
  sources: ProjectionSource[];
}

export interface CoverageEntry extends EntryKey {
  inConfiguredScope: boolean;
  requestedByLatestAttempt: boolean;
  latestResult: string;
  latestAttempt: RunSummary | null;
  latestCoverage: EntryCoverage | null;
  latestPositive: EntryCoverage | null;
  latestEligibleForAbsence: EntryCoverage | null;
  latestPositiveEligibility: string | null;
  freshness: Freshness | null;
  findings: ProjectionFinding[];
}

export interface ProjectionSourceDocument {
  context: ProjectionContext;
  source: ProjectionSource;
  coverage: CoverageEntry[];
}
