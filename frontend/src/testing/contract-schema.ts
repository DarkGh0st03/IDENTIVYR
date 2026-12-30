/*
 * The console's contract with the core, as a RUNTIME schema for tests (M1.5 review, item C.4).
 *
 * TypeScript checks shapes at compile time only: the typed constants of lab-documents.ts prove that the captured
 * documents fit the models when they were captured, and nothing about a document the core sends later. The
 * console itself does not validate documents at runtime (it renders unknown enum values verbatim and missing
 * values as "not reported"); this schema is a test instrument that states what the console relies on, so that
 * a drift between the core and the console is caught by the contract tests, with negative controls proving
 * that each kind of drift is caught.
 *
 * Field kinds: required (the default), optional (`opt`: the key may be absent, as the core omits null fields
 * such as a principal's `reference`), nullable (`nul`: present, possibly null). Maps keyed by data (counts,
 * epochs, source-reported employment facts) accept any key. Objects are strict: an unexpected field is
 * reported. Rules state structures that depend on a type field (Results.Association in the core).
 */
import type { AccessCurrency, AccessLayer, AccessOutcome, StepKind } from '../app/access/access.models';
import type { Direction } from '../app/graph/graph.models';
import type { Change, FindingState, Rule, Severity } from '../app/governance/governance.models';
import type { Conclusion, ConditionStatus, RemediationState } from '../app/remediation/remediation.models';
import type {
  Applicability,
  ClassificationBasis,
  CorrelationOutcome,
  EntityKind,
  EvidenceCurrency,
  NativeKind,
  OperatorIndication,
  ServiceAccountLinkState,
  TechnicalClass,
} from '../app/identity/identity.models';

export type Schema =
  | { readonly kind: 'string' | 'number' | 'integer' | 'boolean' }
  | { readonly kind: 'enum'; readonly values: readonly string[] }
  | { readonly kind: 'nullable'; readonly of: Schema }
  | { readonly kind: 'tagged'; readonly tag: string; readonly by: Readonly<Record<string, Schema>> }
  | { readonly kind: 'array'; readonly of: Schema }
  | { readonly kind: 'map'; readonly values: Schema }
  | {
      readonly kind: 'object';
      readonly fields: Readonly<Record<string, Field>>;
      readonly rules?: (value: Record<string, unknown>) => string[];
    };

interface Field {
  readonly schema: Schema;
  readonly optional: boolean;
}

const str: Schema = { kind: 'string' };
const int: Schema = { kind: 'integer' };
const bool: Schema = { kind: 'boolean' };
const nul = (of: Schema): Schema => ({ kind: 'nullable', of });
const arr = (of: Schema): Schema => ({ kind: 'array', of });
const map = (values: Schema): Schema => ({ kind: 'map', values });
const opt = (schema: Schema): Field => ({ schema, optional: true });
const obj = (
  fields: Record<string, Schema | Field>,
  rules?: (value: Record<string, unknown>) => string[],
): Schema => ({
  kind: 'object',
  fields: Object.fromEntries(
    Object.entries(fields).map(([k, v]) => [k, 'optional' in v ? v : { schema: v, optional: false }]),
  ),
  rules,
});

/** Closed value sets, each checked at compile time to list exactly its model type. */
function values<T extends string>() {
  return <const V extends readonly T[]>(list: V & ([Exclude<T, V[number]>] extends [never] ? unknown : never)) =>
    ({ kind: 'enum', values: list }) as Schema;
}
const outcome = values<CorrelationOutcome>()([
  'CONFIRMED', 'CANDIDATE', 'AMBIGUOUS', 'UNRESOLVED', 'UNSUPPORTED', 'NOT_APPLICABLE',
]);
const currency = values<EvidenceCurrency>()(['CONTEMPORARY', 'UNCERTAIN', 'UNKNOWN', 'HISTORICAL']);
const entityKind = values<EntityKind>()(['PRINCIPAL', 'PRINCIPAL_REFERENCE']);
const technicalClass = values<TechnicalClass>()(['ACCOUNT', 'WORKLOAD_TYPE', 'GROUP', 'REFERENCE']);
const operator = values<OperatorIndication>()([
  'HUMAN_ASSOCIATED', 'NON_HUMAN_BY_NATIVE_TYPE', 'SERVICE_INDICATED', 'UNDETERMINED', 'NOT_APPLICABLE',
]);
const basis = values<ClassificationBasis>()(['ASSOCIATION', 'NATIVE_TYPE', 'ATTRIBUTE_INDICATOR', 'NONE']);
const nativeKind = values<NativeKind>()([
  'AD_USER', 'AD_COMPUTER', 'AD_MANAGED_SERVICE_ACCOUNT', 'AD_GROUP', 'PG_LOGIN_ROLE', 'PG_NOLOGIN_ROLE',
  'PG_PREDEFINED_ROLE', 'K8S_SERVICE_ACCOUNT', 'K8S_USER_REFERENCE', 'K8S_GROUP_REFERENCE',
  'K8S_SERVICE_ACCOUNT_REFERENCE', 'K8S_OTHER_REFERENCE',
]);
const applicability = values<Applicability>()([
  'CONTEMPORARY', 'UNCERTAIN', 'UNKNOWN', 'NOT_OBSERVED_IN_COMPLETE_RUN', 'HISTORICAL_ONLY',
]);
const linkState = values<ServiceAccountLinkState>()(['CURRENT', 'UNCERTAIN', 'HISTORICAL', 'UNRESOLVED']);

const ref = obj({ source: str, type: str, nativeId: str });
const evidence = obj({ applicability, findings: arr(str), latestRun: nul(str) });
const ruleBinding = obj({
  id: str, trusted: bool, source: str, principalType: str, attributes: arr(str), authoritativeSource: str,
  approval: nul(str), approvalScope: nul(str),
});
const context = obj({
  evaluatorVersion: str, evaluatedAt: str, projectionConfigurationDigest: str, epochs: map(str),
  identityConfigurationDigest: str, authoritativeSource: nul(str), laboratory: bool, enabledRules: arr(str),
  rules: arr(ruleBinding), evaluationContextDigest: str,
});
const authoritative = obj({
  configured: bool, source: nul(str), health: nul(str), identityConfidence: nul(str), incomplete: bool,
});
const sourceResult = obj({
  source: str, connectorType: nul(str), evaluated: bool, reason: nul(str), objectsScanned: int, principals: int,
  references: int, anchors: int,
});
const scan = obj({ objectsScanned: int, relationshipsScanned: int, anchors: int, principals: int, claims: int });
const counts = obj({
  identities: int, principals: int, references: int, claimantGroups: int,
  outcomeByCurrency: map(map(int)), outcomeBySource: map(map(int)), nativeKinds: map(int),
  operatorIndications: map(int), definitiveCurrentAssociations: int, ownershipUndetermined: int,
  identityFindings: map(int),
});
const header = {
  context, contentDigest: str, semanticDigest: str, authoritativeSource: authoritative, sources: arr(sourceResult),
  scan, limitations: arr(str),
};
const candidate = obj({ identityId: str, anchor: ref, value: str });

/**
 * Results.Association as the core builds it (CorrelationRules): identity and anchor for CONFIRMED and CANDIDATE
 * only; candidates for AMBIGUOUS only; anchor evidence for CONFIRMED and CANDIDATE, and also for an AMBIGUOUS
 * association with exactly ONE candidate (the shared-identifier case, where it is that candidate's anchor
 * evidence). The core's Javadoc names CONFIRMED and CANDIDATE only: the captured documents show the third case.
 */
const association = obj(
  {
    outcome, currency, definitiveCurrent: bool, identityId: nul(str), anchor: nul(ref), basis: arr(str),
    identifierValues: arr(str), candidates: arr(candidate), unresolvedValues: arr(str), claimantGroups: arr(str),
    reasons: arr(str), qualifications: arr(str), anchorEvidence: nul(evidence),
  },
  (a) => {
    const issues: string[] = [];
    const associated = a['outcome'] === 'CONFIRMED' || a['outcome'] === 'CANDIDATE';
    const candidates = Array.isArray(a['candidates']) ? a['candidates'].length : 0;
    for (const key of ['identityId', 'anchor', 'anchorEvidence']) {
      const allowed = associated || (key === 'anchorEvidence' && a['outcome'] === 'AMBIGUOUS' && candidates === 1);
      if (associated && a[key] === null) issues.push(`${key} is null for ${String(a['outcome'])}`);
      if (!allowed && a[key] !== null) issues.push(`${key} is set for ${String(a['outcome'])}`);
    }
    if (a['outcome'] === 'AMBIGUOUS' && candidates === 0) issues.push('AMBIGUOUS without candidates');
    if (a['outcome'] !== 'AMBIGUOUS' && candidates > 0) issues.push(`candidates for ${String(a['outcome'])}`);
    const definitive = a['outcome'] === 'CONFIRMED' && a['currency'] === 'CONTEMPORARY';
    if (a['definitiveCurrent'] !== definitive) issues.push('definitiveCurrent disagrees with outcome and currency');
    return issues;
  },
);
const reference = obj({
  kind: str, name: str, namespace: nul(str), apiGroup: nul(str),
  bindings: arr(obj({ binding: ref, applicability })),
  serviceAccounts: arr(
    obj({
      serviceAccount: ref, state: linkState, applicability, endpointResolved: bool,
      endpointApplicability: nul(applicability),
    }),
  ),
});
const principal = obj(
  {
    ref, entityKind,
    classification: obj({ nativeKind, technicalClass, operator, basis, currency, reasons: arr(str) }),
    association,
    ownership: obj({ state: { kind: 'enum', values: ['UNDETERMINED'] }, reasons: arr(str) }),
    evidence,
    reference: opt(reference),
  },
  (p) => {
    const isReference = p['entityKind'] === 'PRINCIPAL_REFERENCE';
    if (isReference && p['reference'] === undefined) return ['PRINCIPAL_REFERENCE without reference detail'];
    if (!isReference && p['reference'] !== undefined) return ['reference detail on a PRINCIPAL'];
    return [];
  },
);
const identity = obj({
  identityId: str, anchor: ref, anchorEvidence: evidence, employment: map(nul(str)),
  associations: arr(obj({ principal: ref, outcome, currency })), findings: arr(str),
});
const claimantGroup = obj({ key: str, source: str, identityId: nul(str), value: str, claimants: arr(ref) });

export const SUMMARY = obj({ ...header, summary: counts });
export const INVENTORY = obj({
  ...header, summary: counts, identities: arr(identity), principals: arr(principal), references: arr(principal),
  claimantGroups: arr(claimantGroup),
});
export const IDENTITY_DETAIL = obj({ context, identity, principals: arr(principal), claimantGroups: arr(claimantGroup) });
export const PRINCIPAL_DETAIL = obj({ context, principal, claimantGroups: arr(claimantGroup) });

const finding = obj({ code: str, run: nul(str), detail: nul(str) });
const run = obj({
  runId: nul(str), status: nul(str), outcome: nul(str), consistency: nul(str), connectorInstance: nul(str),
  connectorType: nul(str), receivedAt: nul(str), lastActivityAt: nul(str), closedAt: nul(str),
  closeReason: nul(str), rejectionBasis: nul(str), expectedSourceIdentity: nul(str), sourceIdentity: nul(str),
  claims: obj({ startedAt: nul(str), finishedAt: nul(str), sourceIdentity: nul(str) }),
});
const freshness = obj({ state: str, anchor: nul(str), intervalEnd: nul(str), age: nul(str), threshold: nul(str) });
const entryKeyFields = { partition: str, kind: str, type: str, legacy: bool };
const coverage = obj({
  runId: nul(str), runStatus: nul(str), runOutcome: nul(str), receivedAt: nul(str), status: nul(str),
  consistency: nul(str),
});
const projectionContext = obj({ evaluatedAt: str, configurationDigest: str, epochs: map(str) });
const projectionSource = obj({
  source: str, configured: bool, connectorInstance: nul(str), connectorType: nul(str),
  configuredBoundary: arr(obj(entryKeyFields)), configuredIdentity: nul(str), boundIdentity: nul(str), health: str,
  healthFindings: arr(finding), identityConfidence: str, identityFindings: arr(finding),
  latestIdentityConfirmation: nul(run), freshness: nul(freshness), latestAttempt: nul(run),
  latestClosedAttempt: nul(run), latestPublished: nul(run), latestComplete: nul(run),
  openRun: nul(obj({ run: nul(run), activity: str, idleFor: nul(str), idleLimit: nul(str) })),
  unsuccessfulSinceLatestPublished: arr(run), unsuccessfulSinceLatestPublishedCount: int,
  runHistoryTruncated: bool, limitations: arr(str), epoch: str,
});
/* The neighbours of an object (UIR-005). */
const itemEvidence = obj({
  positiveFreshness: nul(freshness), positiveEntryStatus: nul(str), positiveConsistency: nul(str), negativeObservationRun: nul(str), negativeFreshness: nul(freshness),
});
const covering = obj({ latestResult: str, latestPositiveRun: nul(str), freshness: nul(freshness), consistency: nul(str), laterThanItemEvidence: bool });
const relationEnd = obj({ type: str, nativeId: str, resolved: bool, applicability: nul(applicability), partition: nul(str), lastRunId: nul(str) });
const graphObject = { type: str, nativeId: str, observed: bool, applicability: nul(applicability), identityId: nul(str) };
const direction = values<Direction>()(['out', 'in']);
const relation = obj({
  source: str, type: str, from: relationEnd, to: relationEnd, partition: str, applicability, findings: arr(finding), presence: str, snapshot: str,
  latestObservation: obj({ runId: str, observationId: str, runReceivedAt: str, uncertainties: arr(str), claims: obj({ observedAt: nul(str) }) }),
  firstRunId: str, claims: obj({ firstObservedAt: nul(str) }), evidence: itemEvidence, coverage: covering, identityConfidence: str,
});
export const NEIGHBOURS = obj({
  context: projectionContext, source: str, epoch: str,
  node: obj({ ...graphObject, partition: nul(str), findings: arr(finding), evidence: nul(itemEvidence), coverage: nul(covering), identityConfidence: nul(str) }),
  counts: arr(obj({ direction, relationshipType: str, total: int, notObserved: int })),
  matching: int, before: int, returned: int, remaining: int,
  neighbours: arr(obj({ direction, neighbour: obj(graphObject), relationship: relation })),
  reading: obj({
    complete: bool, reasons: arr(str),
    types: arr(obj({ relationshipType: str, complete: bool, partitions: int, reasons: arr(obj({ code: str, detail: nul(str), partitions: int, examples: arr(str) })) })),
  }),
  limitations: arr(str), next: nul(str),
});
export const SOURCES = obj({ context: projectionContext, sources: arr(projectionSource) });
export const SOURCE_DETAIL = obj({
  context: projectionContext,
  source: projectionSource,
  coverage: arr(
    obj({
      ...entryKeyFields, inConfiguredScope: bool, requestedByLatestAttempt: bool, latestResult: str,
      latestAttempt: nul(run), latestCoverage: nul(coverage), latestPositive: nul(coverage),
      latestEligibleForAbsence: nul(coverage), latestPositiveEligibility: nul(str), freshness: nul(freshness),
      findings: arr(finding),
    }),
  ),
});
export const SESSION = obj({
  subject: str, username: nul(str), roles: arr(str), authenticationLevel: str, authenticatedAt: nul(str),
  expiresAt: str,
});

/* The access API (M2-11): the same constraints as the core's schemas/access-evaluation-1.schema.json. */
const oneOf = (...list: string[]): Schema => ({ kind: 'enum', values: list });
const accessCurrency = values<AccessCurrency>()(['CONTEMPORARY', 'UNCERTAIN']);
const accessLayer = values<AccessLayer>()(['L1', 'L2', 'L3', 'L4']);
const accessOutcome = values<AccessOutcome>()(['CONFIRMED', 'DENIED', 'POTENTIAL', 'UNKNOWN']);
const stepKind = values<StepKind>()(['DECLARATION', 'MEMBERSHIP', 'IDENTITY_SWITCH', 'RULE', 'ASSUMPTION']);
const coded = obj({ code: str, detail: str });

const domainWith = (actions: Schema, subjects: Record<string, Schema> = {}) =>
  obj({
    domain: str, evaluator: str, evaluatorVersion: str, layer: accessLayer, questions: arr(str), outcomes: arr(accessOutcome),
    steps: opt(arr(str)), inverseEvaluator: opt(str), inverseEvaluatorVersion: opt(str), inverseOutcomes: opt(arr(accessOutcome)),
    subjects: obj({ kinds: arr(str), person: str, ...subjects }), actions,
    hypotheses: arr(str), assumptions: map(str), unmodelledPaths: arr(str), limits: arr(str), sources: arr(str),
  });
export const ACCESS_CAPABILITIES = obj({
  format: oneOf('access-capabilities/1'), questionFormat: str, evaluationFormat: str, concurrentEvaluations: int,
  maxQuestionBytes: int, inverseQuestionFormat: opt(str), inverseEvaluationFormat: opt(str), maxInverseCandidates: opt(int), maxInverseWork: opt(int), maxWork: opt(int),
  reach: opt(obj({
    questionFormat: str, evaluationFormat: str, domains: arr(str), maxLines: int, maxValues: int, maxNotEvaluated: int,
  })),
  roleReach: opt(obj({ questionFormat: str, evaluationFormat: str, domains: arr(str), maxLines: int, maxValues: int })),
  membershipReach: opt(obj({ questionFormat: str, evaluationFormat: str, domains: arr(str), maxLines: int, maxValues: int })),
  steps: opt(obj({ questionFormat: str, evaluationFormat: str, domains: arr(str), maxLength: int, maxLines: int })),
  domains: arr({
    kind: 'tagged', tag: 'domain',
    by: {
      'kubernetes-rbac': domainWith(obj({ resource: arr(str), url: arr(str), others: str })),
      'postgresql-privileges': domainWith(
        obj({ 'pg.role': arr(str), 'pg.database': arr(str), 'pg.schema': arr(str), 'pg.relation': arr(str), 'pg.column': arr(str) }),
      ),
      'active-directory-membership': domainWith(obj({ 'ad.group': arr(oneOf('member')) }), { accountTypes: arr(str) }),
      'postgresql-rows': obj({
        domain: str, evaluationFormat: oneOf('row-access-evaluation/1'), layers: arr(accessLayer),
        evaluators: arr(obj({ layer: accessLayer, evaluator: str, evaluatorVersion: str })), questions: arr(oneOf('forward')),
        outcomes: arr(oneOf('CONFIRMED', 'DENIED', 'UNKNOWN')), subjects: obj({ kinds: arr(str), person: str }),
        actions: obj({ 'pg.relation': arr(oneOf('READ_ROWS', 'INSERT_ROWS', 'UPDATE_ROWS', 'DELETE_ROWS')) }),
        hypotheses: arr(oneOf('login')), hypothesisValues: obj({ login: arr(oneOf('admitted-with-password', 'admitted-without-password')) }),
        assumptions: map(str), unmodelledPaths: arr(str), limits: arr(str), sources: arr(str),
      }),
    },
  }),
});
const KUBERNETES_REQUEST = obj({
  verb: str, apiGroup: nul(str), resource: nul(str), subresource: nul(str), namespace: nul(str), name: nul(str), url: nul(str),
});
const KUBERNETES_QUESTION = obj({
  format: oneOf('access-question/1'), domain: oneOf('kubernetes-rbac'), source: str,
  subject: obj({ kind: oneOf('user'), name: str }),
  request: KUBERNETES_REQUEST,
  hypotheses: obj({ declaredGroups: nul(arr(str)) }),
});
const POSTGRESQL_REQUEST = obj({ privilege: str, type: oneOf('pg.role', 'pg.database', 'pg.schema', 'pg.relation', 'pg.column'), nativeId: str });
const POSTGRESQL_QUESTION = obj({
  format: oneOf('access-question/1'), domain: oneOf('postgresql-privileges'), source: str,
  subject: obj({ kind: oneOf('role'), nativeId: str }),
  request: POSTGRESQL_REQUEST,
  hypotheses: obj({}),
});
const DIRECTORY_REQUEST = obj({ action: oneOf('member'), type: oneOf('ad.group'), nativeId: str });
const DIRECTORY_QUESTION = obj({
  format: oneOf('access-question/1'), domain: oneOf('active-directory-membership'), source: str,
  subject: {
    kind: 'tagged', tag: 'kind',
    by: {
      account: obj({
        kind: str, nativeId: str, type: oneOf('ad.user', 'ad.computer', 'ad.group', 'ad.foreign-security-principal', 'ad.contact'),
      }),
      person: obj({ kind: str, identityId: str }),
    },
  },
  request: DIRECTORY_REQUEST,
  hypotheses: obj({}),
});
const ROWS_QUESTION = obj({
  format: oneOf('access-question/1'), domain: oneOf('postgresql-rows'), source: str, subject: obj({ kind: oneOf('role'), nativeId: str }),
  request: obj({ command: oneOf('READ_ROWS', 'INSERT_ROWS', 'UPDATE_ROWS', 'DELETE_ROWS'), type: oneOf('pg.relation'), nativeId: str }),
  hypotheses: obj({ login: nul(oneOf('admitted-with-password', 'admitted-without-password')) }),
});
/** A question as the console sends it, and as the core gives it back. */
export const ACCESS_QUESTION: Schema = {
  kind: 'tagged', tag: 'domain',
  by: {
    'kubernetes-rbac': KUBERNETES_QUESTION, 'postgresql-privileges': POSTGRESQL_QUESTION, 'active-directory-membership': DIRECTORY_QUESTION,
    'postgresql-rows': ROWS_QUESTION,
  },
};
/** The same request, without a subject and without hypotheses. */
const inverseOf = (domain: string, request: Schema) =>
  obj({ format: oneOf('inverse-access-question/1'), domain: oneOf(domain), source: str, request });
export const INVERSE_QUESTION: Schema = {
  kind: 'tagged', tag: 'domain',
  by: {
    'kubernetes-rbac': inverseOf('kubernetes-rbac', KUBERNETES_REQUEST),
    'postgresql-privileges': inverseOf('postgresql-privileges', POSTGRESQL_REQUEST),
    'active-directory-membership': inverseOf('active-directory-membership', DIRECTORY_REQUEST),
  },
};
const inverseLine = (currency: Schema) =>
  obj({
    subject: ref, askedAs: nul(ref), notes: arr(coded), currency, definitive: bool, conditionalOn: arr(str), reasons: arr(coded),
    residualConditions: arr(coded),
  });
/** The same constraints as the core's schemas/inverse-access-evaluation-1.schema.json. */
export const INVERSE_EVALUATION = obj({
  format: oneOf('inverse-access-evaluation/1'), question: INVERSE_QUESTION, layer: accessLayer,
  subjectSet: obj({ enumerable: bool, notice: nul(oneOf('subject-set-not-enumerable')), reasons: arr(coded) }),
  counts: obj({ candidates: int, CONFIRMED: int, POTENTIAL: int, UNKNOWN: int, DENIED: int, NOT_EVALUATED: int }), deniedReasons: map(int),
  confirmed: arr(inverseLine(accessCurrency)), potential: arr(inverseLine(accessCurrency)), unknown: arr(inverseLine(nul(oneOf()))),
  notEvaluated: arr(ref),
  provenance: obj({
    evaluatedAt: str, configurationDigest: str, epochs: map(str), evaluator: str, evaluatorVersion: str, domain: map(str), assumptions: map(str),
  }),
  digests: obj({ question: str }), limits: arr(str),
}, (e) => {
  const counts = e['counts'] as Record<string, number>;
  const set = e['subjectSet'] as { enumerable: boolean; notice: string | null; reasons: unknown[] };
  const issues: string[] = [];
  if (counts['CONFIRMED'] + counts['POTENTIAL'] + counts['UNKNOWN'] + counts['DENIED'] + counts['NOT_EVALUATED'] !== counts['candidates']) issues.push('counts disagree');
  if (set.enumerable !== (set.reasons.length === 0) || set.enumerable !== (set.notice === null)) issues.push('subjectSet disagrees with itself');
  return issues;
});
export const REACH_QUESTION = obj({
  format: oneOf('access-reach-question/1'), domain: oneOf('kubernetes-rbac'), source: str, subject: obj({ kind: oneOf('user'), name: str }), within: nul(str),
});
const rulePart = obj(
  { reason: str, verbs: arr(str), resources: arr(obj({ apiGroup: str, resource: str })), names: arr(str), urls: arr(str) },
  (p) => ((p['verbs'] as unknown[]).length === 0 ? ['a part without verbs'] : []),
);
const reachLine = obj(
  {
    outcome: oneOf('CONFIRMED', 'UNKNOWN'), currency: nul(accessCurrency), reasons: arr(coded), namespace: nul(str), binding: ref,
    ways: arr(obj({ kind: oneOf('ServiceAccount', 'User', 'Group'), name: str, subject: ref, usable: bool })), role: ref, roleName: str, rule: ref,
    verbs: arr(str), apiGroups: arr(str), resources: arr(str), names: arr(str), urls: arr(str),
    notGranted: arr(rulePart), undecided: arr(rulePart), uncertain: arr(rulePart),
  },
  (l) => {
    const confirmed = l['outcome'] === 'CONFIRMED';
    return [
      ...((l['currency'] !== null) === confirmed ? [] : ['currency and outcome disagree']),
      ...(confirmed && !(l['ways'] as { usable: boolean }[]).some((w) => w.usable) ? ['confirmed by no way'] : []),
      ...(!confirmed && (l['reasons'] as unknown[]).length === 0 ? ['unknown without a reason'] : []),
    ];
  },
);
/** The same constraints as the core's schemas/access-reach-evaluation-1.schema.json. */
export const REACH_EVALUATION = obj(
  {
    format: oneOf('access-reach-evaluation/1'), question: REACH_QUESTION, layer: oneOf('L1'), subjectObserved: bool, complete: bool, why: arr(coded),
    counts: obj({ CONFIRMED: int, UNKNOWN: int, WITHOUT_EFFECT: int, NOT_EVALUATED: int }), withoutEffectReasons: map(int),
    notEvaluated: obj({ onlyCounted: bool, bindings: arr(ref), count: arr(obj({ namespace: nul(str), bindings: int })) }), lines: arr(reachLine),
    provenance: obj({
      evaluatedAt: str, configurationDigest: str, epochs: map(str), evaluator: str, evaluatorVersion: str, domain: map(str), assumptions: map(str),
    }),
    digests: obj({ question: str }), limits: arr(str),
  },
  (e) => {
    const left = e['notEvaluated'] as { onlyCounted: boolean; bindings: unknown[]; count: unknown[] };
    const missing = (e['why'] as unknown[]).length > 0;
    return [
      ...(e['complete'] === missing || (e['complete'] === true && left.count.length > 0) ? ['complete and why disagree'] : []),
      ...((left.bindings.length > 0) === (left.count.length > 0 && !left.onlyCounted) ? [] : ['bindings and count disagree']),
      ...((e['limits'] as unknown[]).length === 0 ? ['no limits'] : []),
    ];
  },
);

const roleSubject = obj({ kind: oneOf('role'), nativeId: str });
const listProvenance = obj({
  evaluatedAt: str, configurationDigest: str, epochs: map(str), evaluator: str, evaluatorVersion: str, domain: map(str), assumptions: map(str),
});
const listEnd = { provenance: listProvenance, digests: obj({ question: str }), limits: arr(str) };
const listRules = (e: Record<string, unknown>): string[] => [
  ...(e['complete'] === (e['why'] as unknown[]).length > 0 ? ['complete and why disagree'] : []),
  ...((e['limits'] as unknown[]).length === 0 ? ['no limits'] : []),
];
/** CONFIRMED has a currency, and UNKNOWN has none. */
const certain = (l: Record<string, unknown>) => ((l['outcome'] === 'CONFIRMED') === (l['currency'] !== null) ? [] : ['currency and outcome disagree']);
const DATABASE_PRIVILEGES = ['CREATE', 'CONNECT', 'TEMPORARY', 'USAGE', 'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'];
const objectType = oneOf('pg.database', 'pg.schema', 'pg.relation');

/** The same constraints as the core's schemas/role-reach-evaluation-1.schema.json. */
export const ROLE_REACH = obj(
  {
    format: oneOf('role-reach-evaluation/1'),
    question: obj({ format: oneOf('access-reach-question/1'), domain: oneOf('postgresql-privileges'), source: str, subject: roleSubject, within: nul(str) }),
    layer: oneOf('L1'), subjectObserved: bool, superuser: nul(bool), complete: bool, why: arr(coded),
    everywhere: arr(obj({
      rule: oneOf('superuser', 'pg-read-all-data', 'pg-write-all-data', 'pg-maintain'), outcome: oneOf('CONFIRMED', 'UNKNOWN'), privilege: nul(oneOf(...DATABASE_PRIVILEGES)),
      type: objectType, doubt: nul(coded), through: arr(ref), objects: arr(obj({ partition: str, objects: int, contemporary: int, uncertain: int, otherwise: int })),
    }, (e) => ((e['outcome'] === 'CONFIRMED') === (e['doubt'] === null) ? [] : ['outcome and doubt disagree']))),
    partitions: arr(obj({
      partition: str, type: objectType, objects: int, listed: int, unreadable: int, notEvaluated: int,
      why: arr(obj({ reason: coded, privileges: arr(oneOf(...DATABASE_PRIVILEGES)) })),
    })),
    lines: arr(obj({
      object: ref, column: nul(int), partition: str, kind: nul(str), ownedAs: nul(obj({ role: ref, doubt: nul(coded) })),
      privileges: arr(obj({
        privilege: oneOf(...DATABASE_PRIVILEGES), outcome: oneOf('CONFIRMED', 'UNKNOWN'), currency: nul(accessCurrency), reasons: arr(coded),
        by: nul(oneOf('granted', 'granted-to-public', 'owner-has-the-default-privileges', 'public-has-the-default-privileges')), through: arr(ref), grant: nul(ref),
      }, certain)),
    })),
    otherRoles: arr(obj({ role: nul(ref), superuser: nul(bool), doubt: nul(coded) })), ...listEnd,
  },
  listRules,
);

/** The same constraints as the core's schemas/membership-reach-evaluation-1.schema.json. */
export const MEMBERSHIP_REACH = obj(
  {
    format: oneOf('membership-reach-evaluation/1'),
    question: obj({
      format: oneOf('access-reach-question/1'), domain: oneOf('active-directory-membership'), source: str,
      subject: obj({ kind: oneOf('account'), type: oneOf('ad.user', 'ad.computer', 'ad.group'), nativeId: str }), within: nul(oneOf()),
    }),
    elsewhere: oneOf('not-observed'), layer: oneOf('L1'), subjectObserved: bool, complete: bool, why: arr(coded),
    groups: obj({ known: int, undecided: int, onlyCounted: bool, undecidedGroups: arr(ref), causes: arr(obj({ reason: coded, groups: int })) }),
    lines: arr(obj({
      group: ref, how: oneOf('direct', 'primary-group', 'nested'), outcome: oneOf('CONFIRMED', 'UNKNOWN'), currency: nul(accessCurrency), reasons: arr(coded), through: arr(ref),
    }, (l) => [...certain(l), ...((l['how'] === 'nested') === (l['through'] as unknown[]).length > 0 ? [] : ['how and through disagree'])])),
    ...listEnd,
  },
  (e) => [...listRules(e), ...(e['complete'] === false ? [] : ['never complete'])],
);

const chainStep = {
  outcome: oneOf('POTENTIAL'), before: nul(int), length: int, residualConditions: arr(coded),
  path: arr(obj({ kind: stepKind, name: str, from: ref, to: ref, applicability: nul(accessCurrency), findings: arr(str), run: nul(str), observation: nul(str) })),
};
const chainRules = (l: Record<string, unknown>) => [
  ...((l['before'] === null) === (l['length'] === 1) ? [] : ['before and length disagree']),
  ...((l['path'] as unknown[]).length > 0 && (l['residualConditions'] as unknown[]).length > 0 ? [] : ['a step on nothing, or that needs nothing']),
];
const stepsHead = { format: oneOf('access-steps-evaluation/1'), layer: oneOf('L1'), subjectObserved: bool, complete: bool, why: arr(coded), maxLength: int, notSought: arr(str), ...listEnd };
const doubted = { by: int, reasons: arr(coded) };

/** The same constraints as the two parts of the core's schemas/access-steps-evaluation-1.schema.json. */
export const ACCOUNT_STEPS = obj(
  {
    ...stepsHead,
    question: obj({ format: oneOf('access-steps-question/1'), domain: oneOf('kubernetes-rbac'), source: str, subject: obj({ kind: oneOf('user'), name: str }) }),
    lines: arr(obj({
      ...chainStep, step: oneOf('create-pod-as', 'impersonate-service-account'), by: str, as: oneOf('TOKEN', 'IMPERSONATION'), namespace: str, account: nul(str),
      observed: int, onlyNamed: int, gaps: arr(coded),
    }, (l) => [...chainRules(l), ...((l['step'] === 'create-pod-as') === (l['as'] === 'TOKEN') ? [] : ['step and as disagree'])])),
    undecided: arr(obj({ step: oneOf('create-pod-as', 'impersonate-service-account'), namespace: str, account: nul(str), ...doubted })),
  },
  listRules,
);
export const ROLE_STEPS = obj(
  {
    ...stepsHead,
    question: obj({ format: oneOf('access-steps-question/1'), domain: oneOf('postgresql-privileges'), source: str, subject: roleSubject }),
    superuser: nul(bool), canLogin: nul(bool), reachesSuperuser: bool, ofTheSession: arr(str),
    lines: arr(obj({ ...chainStep, step: oneOf('set-role', 'admin-self-grant'), by: ref, role: ref, superuser: nul(bool) }, chainRules)),
    undecided: arr(obj({ step: oneOf('set-role', 'admin-self-grant'), role: nul(ref), ...doubted })),
  },
  listRules,
);

export const ACCESS_EVALUATION = obj(
  {
    format: oneOf('access-evaluation/1'), question: ACCESS_QUESTION, layer: accessLayer,
    association: opt(
      obj({
        identityId: str, account: ref, outcome: oneOf('CONFIRMED'), currency: oneOf('CONTEMPORARY'), basis: arr(str), qualifications: arr(str),
        contextDigest: str,
      }),
    ), outcome: accessOutcome,
    currency: nul(accessCurrency), definitive: bool, conditionalOn: arr(str), reasons: arr(coded),
    path: opt(
      arr(
        obj({
          kind: stepKind, name: str, from: ref, to: ref, applicability: nul(accessCurrency), findings: arr(str), run: nul(str),
          observation: nul(str),
        }),
      ),
    ),
    coverage: opt(
      arr(obj({ source: str, partition: str, kind: oneOf('OBJECT', 'RELATIONSHIP'), type: str, latestResult: str, freshness: str })),
    ),
    residualConditions: opt(arr(coded)),
    directAccess: opt(
      obj({
        outcome: oneOf('DENIED', 'UNKNOWN'), currency: nul(accessCurrency), definitive: bool, conditionalOn: arr(str), reasons: arr(coded),
        evaluator: str, evaluatorVersion: str, contentDigest: str,
      }),
    ),
    provenance: obj({
      evaluatedAt: str, configurationDigest: str, epochs: map(str), evaluator: str, evaluatorVersion: str, domain: map(str),
      assumptions: map(str),
    }),
    digests: obj({ question: str, semantic: str, content: str, context: str }), limits: arr(str),
  },
  (e) => {
    const issues: string[] = [];
    const person = (e['question'] as { subject: { kind: string } }).subject.kind === 'person';
    if (person !== 'association' in e) issues.push('association disagrees with the subject');
    const parts: Record<string, readonly string[]> = {
      CONFIRMED: ['path'], DENIED: ['coverage'], POTENTIAL: ['path', 'residualConditions', 'directAccess'], UNKNOWN: ['residualConditions'],
    };
    for (const part of ['path', 'coverage', 'residualConditions', 'directAccess']) {
      if (part in e !== parts[String(e['outcome'])].includes(part)) issues.push(`${part} disagrees with ${String(e['outcome'])}`);
    }
    if ((e['currency'] === null) !== (e['outcome'] === 'UNKNOWN')) issues.push('currency disagrees with outcome');
    const decided = e['outcome'] === 'CONFIRMED' || e['outcome'] === 'DENIED';
    if (e['definitive'] === true && !(decided && e['currency'] === 'CONTEMPORARY')) issues.push('definitive is not possible');
    return issues;
  },
);

/* An answer about rows (FR-046): what a single answer says, once for each layer and once for each of the three privileges. */
const pathStep = obj({
  kind: stepKind, name: str, from: ref, to: ref, applicability: nul(accessCurrency), findings: arr(str), run: nul(str), observation: nul(str),
});
const coverageEntry = obj({ source: str, partition: str, kind: oneOf('OBJECT', 'RELATIONSHIP'), type: str, latestResult: str, freshness: str });
const decided = oneOf('CONFIRMED', 'DENIED', 'UNKNOWN');
const rowPart = (layer: string, more: Record<string, Schema> = {}) =>
  obj({
    layer: oneOf(layer), outcome: decided, currency: nul(accessCurrency), definitive: bool, conditionalOn: arr(oneOf('postgresql-login')), reasons: arr(coded),
    path: opt(arr(pathStep)), coverage: opt(arr(coverageEntry)), residualConditions: opt(arr(coded)),
    provenance: obj({
      evaluatedAt: str, configurationDigest: str, epochs: map(str), evaluator: str, evaluatorVersion: str, domain: map(str), assumptions: map(str),
    }),
    digests: obj({ semantic: str, content: str, context: str }), ...more,
  }, (p) => {
    const parts: Record<string, string> = { CONFIRMED: 'path', DENIED: 'coverage', UNKNOWN: 'residualConditions' };
    const issues = Object.entries(parts).filter(([outcome, part]) => part in p !== (outcome === p['outcome'])).map(([, part]) => `${part} disagrees with ${String(p['outcome'])}`);
    if ((p['currency'] === null) !== (p['outcome'] === 'UNKNOWN')) issues.push('currency disagrees with outcome');
    return issues;
  });
export const ROW_EVALUATION = obj({
  format: oneOf('row-access-evaluation/1'), question: ROWS_QUESTION, outcome: decided, currency: nul(accessCurrency), definitive: bool,
  conditionalOn: arr(oneOf('postgresql-login')), causes: arr(coded),
  layers: obj({ privileges: rowPart('L1'), rowSecurity: rowPart('L2'), login: rowPart('L3') }), privileges: arr(rowPart('L1', { privilege: str, on: ref })),
  digests: obj({ question: str }), limits: arr(str),
});
export const ACCESS_REFUSAL = obj({ format: oneOf('access-refusal/1'), code: str, why: str, meaning: str });

/* The governance API (M3-C). Read-only documents of the history of M3-B. */
const rule = values<Rule>()(['G01', 'G02', 'G03', 'G04', 'G05', 'G06', 'G07', 'G08', 'G09', 'G10']);
const severity = values<Severity>()(['HIGH', 'MEDIUM', 'LOW']);
const findingState = values<FindingState>()(['OPEN', 'CLOSED']);
const change = values<Change>()(['OPENED', 'UNCHANGED', 'CHANGED', 'NOT_VERIFIABLE', 'CLOSED_COMPLIANT', 'CLOSED_ABSENT']);
const moment = { sequence: int, evaluatedAt: str };
const evaluationFields = {
  ...moment, controls: int, controlsNotEvaluable: int, controlsDisabled: opt(int), objectsNotEvaluable: int, openFindings: int, sourcesChangedSince: arr(str),
};
const reason = obj({ code: str, detail: str });
const recordedException = { reason: str, approvedBy: str, expiresAt: str };
const findingFields = {
  id: str, rule, severity, state: findingState, change, reopened: bool, object: ref, related: nul(ref), kind: str,
  problem: nul(str), namespace: nul(str), name: nul(str), openedAt: str, lastShownAt: str, changedAt: str,
  exception: nul(obj({ ...recordedException, expired: bool })),
};
/** A change that closes goes with a closed state, and no other does: the page puts the two side by side. */
const closing = (f: Record<string, unknown>): string[] =>
  String(f['change']).startsWith('CLOSED_') === (f['state'] === 'CLOSED') ? [] : ['state disagrees with change'];
export const FINDING_PAGE = obj({ evaluation: nul(obj(evaluationFields)), findings: arr(obj(findingFields, closing)), next: nul(str) });

const proof = {
  evidence: arr(
    obj({
      role: str, object: ref, values: map(str),
      observed: obj({ partition: str, standing: str, reasons: arr(reason), runId: str, observationId: str, since: str, age: str }),
    }),
  ),
  coverage: arr(obj({ source: str, partition: str, type: str, runId: nul(str), blocking: arr(reason), qualifying: arr(reason) })),
};
const roleRef = obj({ kind: str, name: str });
const approvedBinding = { roleRef, subjects: arr(obj({ kind: str, namespace: str, name: str })) };
const observedBinding = {
  source: str, uid: str, namespace: str, name: str, roleRef, runId: str, observationId: str,
  subjects: arr(obj({ kind: str, namespace: str, name: str, occurrences: int })),
};
/** Only a binding of the whole cluster has no namespace: without this the page would show one for the other. */
const placed = (wide: boolean) => (b: Record<string, unknown>): string[] => ((b['namespace'] === '') === wide ? [] : ['namespace disagrees with kind']);
const roleOptions = obj({ admin: bool, inherit: bool, set: bool });
const databasePrivileges = obj({ privileges: arr(str), grantable: arr(str) }, (p) =>
  (p['grantable'] as string[]).every((g) => (p['privileges'] as string[]).includes(g)) ? [] : ['grantable is not among the privileges'],
);
/** The approved state is null only of something that nobody approved. */
const unapproved = (d: Record<string, unknown>): string[] =>
  (d['approved'] === null) === (d['problem'] === 'NOT_APPROVED') ? [] : ['approved disagrees with problem'];
const tooMuch = oneOf('NOT_APPROVED', 'MORE_THAN_APPROVED');
const tooLittle = oneOf('MISSING', 'PARTIAL');
const databaseMembership = { kind: str, name: str, role: str, member: str, observed: roleOptions };
const databaseGrant = {
  kind: str, name: str, on: obj({ kind: oneOf('database', 'schema', 'relation'), database: str, schema: str, name: str }),
  grantee: obj({ public: bool, role: nul(str) }, (g) => ((g['role'] === null) === g['public'] ? [] : ['role disagrees with public'])),
  observed: databasePrivileges,
};
const detail: Schema = {
  kind: 'tagged', tag: 'kind',
  by: {
    'leaver-account': obj({ kind: str, person: ref }),
    'no-valid-owner': obj({ kind: str, problem: str, declaredOwner: nul(ref) }),
    'personal-role-without-person': obj({ kind: str, problem: oneOf('PERSON_TERMINATED', 'PERSON_NO_LONGER_IN_HR', 'UNKNOWN_PERSON'), declaredPerson: ref }),
    'binding-divergence': obj({ kind: str, problem: str, observed: obj(observedBinding, placed(false)), approved: nul(obj(approvedBinding)) }),
    'cluster-binding-divergence': obj({ kind: str, problem: str, observed: obj(observedBinding, placed(true)), approved: nul(obj(approvedBinding)) }),
    'approved-binding-missing': obj({
      kind: str, problem: oneOf('MISSING'), approved: obj(approvedBinding),
      expected: obj({ type: oneOf('k8s.role-binding', 'k8s.cluster-role-binding'), namespace: str, name: str }, (e) =>
        placed(e['type'] === 'k8s.cluster-role-binding')(e),
      ),
    }),
    'member-not-admitted': obj({ kind: str, group: ref, outcome: str, answerDigest: str }),
    'approved-member-missing': obj({ kind: str, problem: oneOf('MISSING'), group: ref, member: ref, answerDigest: str }),
    'database-membership-divergence': obj({ ...databaseMembership, problem: tooMuch, approved: nul(roleOptions) }, unapproved),
    'database-grant-divergence': obj({ ...databaseGrant, problem: tooMuch, approved: nul(databasePrivileges) }, unapproved),
    'approved-database-membership-missing': obj({ ...databaseMembership, problem: tooLittle, approved: roleOptions }),
    'approved-database-grant-missing': obj({ ...databaseGrant, problem: tooLittle, approved: databasePrivileges }),
    'account-without-person': obj(
      { kind: str, problem: oneOf('NO_IDENTIFIER', 'UNKNOWN_PERSON', 'PERSON_NO_LONGER_IN_HR', 'OWNER_TERMINATED'), declaredOwner: nul(ref) },
      (d) => ((d['declaredOwner'] !== null) === (d['problem'] === 'OWNER_TERMINATED') ? [] : ['declaredOwner disagrees with problem']),
    ),
    'incompatible-membership': obj(
      { kind: str, policy: str, memberships: arr(obj({ group: ref, account: ref, outcome: oneOf('CONFIRMED'), answerDigest: str })) },
      (d) => ((d['memberships'] as unknown[]).length === 2 ? [] : ['not two memberships']),
    ),
    'entrusted-membership': obj(
      {
        kind: str, problem: oneOf('NOT_GIVEN_BY_MIDPOINT', 'COPIED_FROM_DIRECTORY', 'GIVEN_BUT_MISSING'), group: ref, role: ref, account: nul(ref), person: nul(ref),
        answerDigest: nul(str),
      },
      (d) => ((d['account'] === null) === (d['answerDigest'] === null) ? [] : ['answerDigest disagrees with account']),
    ),
    'entrusted-account': obj({ kind: str, problem: oneOf('ENABLED_AGAINST_MIDPOINT', 'DISABLED_AGAINST_MIDPOINT'), midpointAccount: ref, person: ref }),
    'credential-out-of-policy': obj(
      {
        kind: str, axis: oneOf('ACCOUNT_EXPIRY', 'PASSWORD_EXPIRY', 'PASSWORD_AGE'), state: oneOf('EXPIRED', 'EXPIRING', 'EXPIRY_REQUIRED_BUT_NONE', 'OLDER_THAN_MAX_AGE'),
        maxAgeDays: nul(int), expiryRequired: bool, warnBeforeDays: nul(int),
      },
      (d) => ((d['axis'] === 'PASSWORD_AGE') === (d['state'] === 'OLDER_THAN_MAX_AGE') ? [] : ['state disagrees with axis']),
    ),
    'control-not-evaluable': obj({ kind: str, control: str, coverageProblems: arr(reason), objects: map(int) }),
  },
};
export const FINDING_DOCUMENT = obj({
  evaluation: nul(obj(evaluationFields)),
  finding: obj(
    {
      ...findingFields, condition: str, shown: obj({ ...moment, detail, qualifications: arr(reason), ...proof }),
      latest: nul(obj({ ...moment, change, reasons: arr(reason), ...proof })),
    },
    (f) => {
      const seen = f['change'] === 'OPENED' || f['change'] === 'UNCHANGED' || f['change'] === 'CHANGED';
      return [...closing(f), ...((f['latest'] === null) === seen ? [] : ['latest disagrees with change'])];
    },
  ),
  history: arr(obj({ change, severity, exception: nul(obj(recordedException)), evaluations: int, from: obj(moment), to: obj(moment) })),
  historyComplete: bool,
});
const declarations = obj({ id: str, version: int, digest: str });
const evaluationHeader = {
  ...evaluationFields, id: str, recordedAt: str, rulesVersion: str, declarations, epochs: map(str), ledgerEventId: str,
  runsInProgress: arr(obj({ source: str, runId: str, status: str })), changes: map(int),
};
/** Only an entry of G08, G09 or G10 stands for more than one object, and only then it says so. */
const folded = (n: Record<string, unknown>): string[] =>
  n['count'] === undefined || (['G08', 'G09', 'G10'].includes(n['rule'] as string) && (n['count'] as number) > 1) ? [] : ['count out of place'];
const evaluationBody = {
  controls: arr(obj({ rule, source: str, evaluable: bool, enabled: opt(bool), finding: nul(str), outcomes: map(int) })),
  notEvaluable: arr(obj({ rule, object: ref, related: nul(ref), reasons: arr(reason), count: opt(int) }, folded)),
  notEvaluableComplete: bool,
};
export const EVALUATION_DOCUMENT = obj({ evaluation: nul(obj(evaluationHeader)), ...evaluationBody });

/* The history of the evaluations (FR-103). */
export const ATTEMPT_PAGE = obj({
  attempts: arr(
    obj({
      id: str, startedAt: str, state: oneOf('RECORDED', 'REFUSED', 'FAILED', 'OUTCOME_NOT_RECORDED'), endedAt: nul(str), reason: nul(str),
      declarations: nul(obj({ version: int, digest: str })), evaluation: nul(int),
    }),
  ),
  next: nul(str),
});

/* The credentials, and the declared owners of the non-human identities (UIR-003, UIR-004, ADR-066). */
const notReadObject = obj({ source: opt(str), about: opt(str), reason: str, detail: str });
const system = oneOf('kubernetes', 'postgresql', 'directory');
const credential = obj({
  source: str, system, type: oneOf('password', 'referenced-secret'), subject: obj({ kind: str, name: str, id: str, namespace: opt(str) }), observedAt: str,
  secret: opt(obj({ name: str, field: oneOf('secrets', 'imagePullSecrets'), type: oneOf('not-observed') })), changedAt: str, passwordExpiry: str, accountExpiry: str,
  persistent: oneOf('yes', 'no', 'rotation-delegated', 'not-observed'), existence: oneOf('yes', 'not-observed'),
  context: opt(obj({ canEnter: opt(bool), tokenAutomounted: opt(bool), accountDisabled: opt(bool), note: opt(str), lastSignIn: opt(str) })),
});
export const CREDENTIAL_PAGE: Schema = {
  kind: 'tagged', tag: 'list',
  by: Object.fromEntries(
    [['credentials', credential], ['missing', notReadObject]].map(([list, entry]) => [list as string, obj({
      format: oneOf('credentials/1'), evaluatedAt: str, limits: arr(str),
      sources: arr(obj({
        source: str, system, reading: oneOf('complete', 'not-complete', 'never-read'), age: oneOf('fresh', 'stale', 'never-observed', 'undetermined'), runInProgress: opt(bool),
      })),
      missing: obj({ sources: arr(notReadObject), objects: arr(obj({ source: str, reason: str, count: int })) }),
      counts: obj({ credentials: int, matching: int }), whyNone: nul(str), list: str, entries: arr(entry as Schema), next: nul(str),
    })]),
  ),
};
export const OWNERS_PAGE = obj({
  evaluation: nul(obj(evaluationFields)), limits: arr(str),
  register: nul(obj({
    evaluation: int, evaluatedAt: str, declarations,
    standing: arr(oneOf('current', 'not-of-the-last-evaluation', 'sources-changed-since', 'later-attempt-not-recorded', 'later-attempts-not-known')),
    sourcesChangedSince: arr(str),
    laterAttempt: nul(obj({
      id: str, startedAt: str, state: oneOf('REFUSED', 'FAILED', 'OUTCOME_NOT_RECORDED'), endedAt: nul(str), reason: nul(str),
      declarations: nul(obj({ version: int, digest: str })), evaluation: nul(int),
    })),
    sources: arr(obj({
      source: str, types: arr(str), reading: oneOf('complete', 'not-complete', 'never-read'), reasons: arr(str), notEvaluable: map(int),
      runNotPublishedYet: nul(oneOf('open', 'completing')),
    })),
    sourcesNotDeclared: arr(obj({ source: str, connectorType: str })), counts: map(map(int)),
    declarationsWithoutIdentity: arr(obj({ source: str, reason: str, count: int })),
  })),
  matching: nul(int),
  identities: nul(arr(obj({
    source: str, type: str, id: str, namespace: str, name: str, nature: oneOf('non-human', 'service-indicated', 'service-not-known', 'not-known'),
    outcome: nul(oneOf('violation', 'compliant', 'absent', 'not-applicable', 'not-evaluable')), reasons: arr(str), problem: nul(str), acceptedUntil: nul(str),
    declaredOwner: nul(str), declaredPerson: nul(str), observation: oneOf('current', 'qualified', 'unknown', 'not-observed', 'out-of-scope'), lastObserved: str,
    age: oneOf('fresh', 'stale', 'undetermined'),
  }))),
  next: nul(str),
});
export const EVALUATION_PAGE = obj({
  latestSequence: nul(int),
  evaluations: arr(
    obj({
      sequence: int, latest: bool, id: str, evaluatedAt: str, recordedAt: str, rulesVersion: str, declarations, openFindings: int, events: int,
      readable: bool, controls: nul(int), controlsNotEvaluable: nul(int), controlsDisabled: nul(int), objectsNotEvaluable: nul(int),
    }),
  ),
  next: nul(str),
});
export const PAST_EVALUATION = obj({
  evaluation: obj({ ...evaluationHeader, latest: bool, latestSequence: int, events: int }),
  ...evaluationBody,
  events: arr(
    obj(
      {
        finding: str, rule, severity, change, openedSequence: int, object: ref, condition: str, ...proof,
        detail: opt(detail), qualifications: opt(arr(reason)), reasons: opt(arr(reason)), exception: opt(nul(obj(recordedException))),
      },
      (e) => (('detail' in e) !== ('reasons' in e) && ('detail' in e) === ('qualifications' in e) ? [] : ['either what was wrong with its reservations, or why it is not said']),
    ),
  ),
  next: nul(str),
});

/* The remediation API (M4-C). */
const remediationState = values<RemediationState>()(['PROPOSED', 'SUBMITTED', 'VERIFYING', 'CLOSED']);
const conclusion = values<Conclusion>()(['NOT_ACCEPTED', 'NOT_CHANGED', 'VERIFIED', 'NOT_SATISFIED', 'PARTIALLY_VERIFIED', 'UNKNOWN']);
const conditionStatus = values<ConditionStatus>()(['SATISFIED', 'VIOLATED', 'UNDETERMINED']);
const remediationSummary = obj(
  {
    operation: str, finding: str, condition: str, source: str, namespace: str, binding: str, state: remediationState,
    conclusion: nul(conclusion), authorityState: nul(str), outcome: nul(str), proposedAt: str, closedAt: nul(str),
  },
  (s) => ((s['state'] === 'CLOSED') === (s['conclusion'] !== null) ? [] : ['conclusion disagrees with state']),
);
const verification = obj({
  conditions: obj({ bindingAbsent: conditionStatus, notRecreated: conditionStatus, accessRemoved: conditionStatus }),
  countsFrom: str, questions: int, gaps: arr(str), observationRun: opt(str), observationStartedAt: opt(str), observationComplete: opt(bool),
  bindingOfThatName: opt(str), reviewAskedAt: opt(str), reviewFinishedAt: opt(str), allowed: opt(int), denied: opt(int),
  unanswered: opt(int), stillGivenBy: opt(arr(str)),
});
export const REMEDIATION_LIST = obj({ remediations: arr(remediationSummary), authority: str });
export const REMEDIATION_DETAIL = obj({
  summary: remediationSummary, document: str, digest: str, impact: str, requester: str, observationRun: str,
  questions: arr(obj({ apiGroup: str, resource: str, subresource: str, verb: str, name: str, allowed: nul(oneOf('ALLOWED', 'DENIED', 'UNKNOWN')) })),
  questionGaps: arr(str),
  events: arr(
    obj({
      number: int, state: remediationState, conclusion: nul(conclusion), authorityState: nul(str), attempt: nul(int), outcome: nul(str),
      reportedAt: nul(str), detail: nul(str), verification: nul(verification), occurredAt: str, ledgerEventId: str,
    }),
  ),
  authority: str,
});

/* The ledger API (M0.3), as the audit page reads it (UIR-013). */
const AUDIT_EVENT = obj({
  sequence: int, eventId: str, recordClass: str, eventType: str, schemaVersion: int, occurredAt: str, actorType: str, actorId: str,
  correlationId: str, sourceComponent: str, sourceChannel: str, targetType: nul(str), targetId: nul(str), outcome: str, payload: str,
  relatedEventIds: arr(str), hashVersion: int, prevHash: str, hash: str,
});
export const AUDIT_PAGE = obj({ events: arr(AUDIT_EVENT), nextAfter: int });
export const AUDIT_SEARCH_PAGE = obj({
  events: arr(AUDIT_EVENT), nextAfter: int, search: obj({ filters: arr(str), recordClass: oneOf('AUDIT', 'EVIDENCE'), through: int, lastSequence: int, complete: bool, otherKeys: opt(int), unnamed: opt(int) }),
});
export const LEDGER_VERIFICATION = obj({
  status: oneOf('VERIFIED', 'FAILED'), hashVersion: int, verifiedAt: str, eventCount: int, lastSequence: int, lastHash: nul(str), headSequence: int,
  headHash: str, checkpoint: oneOf('NOT_PROVIDED', 'MATCHED', 'FAILED'), findings: arr(obj({ kind: str, sequence: int, detail: str })),
  totalFindings: int, limitations: arr(str),
});

/** Every way `value` departs from `schema`, by JSON path; empty when it conforms. */
export function violations(value: unknown, schema: Schema, path = '$'): string[] {
  switch (schema.kind) {
    case 'string':
      return typeof value === 'string' ? [] : [`${path}: expected string, got ${describe(value)}`];
    case 'number':
      return typeof value === 'number' ? [] : [`${path}: expected number, got ${describe(value)}`];
    case 'integer':
      return Number.isInteger(value) ? [] : [`${path}: expected integer, got ${describe(value)}`];
    case 'boolean':
      return typeof value === 'boolean' ? [] : [`${path}: expected boolean, got ${describe(value)}`];
    case 'enum':
      return typeof value === 'string' && schema.values.includes(value)
        ? []
        : [`${path}: ${describe(value)} is not one of ${schema.values.join('|')}`];
    case 'nullable':
      return value === null ? [] : violations(value, schema.of, path);
    case 'tagged': {
      const tag = isRecord(value) ? value[schema.tag] : undefined;
      return typeof tag === 'string' && Object.hasOwn(schema.by, tag)
        ? violations(value, schema.by[tag], path)
        : [`${path}.${schema.tag}: ${describe(tag)} is not one of ${Object.keys(schema.by).join('|')}`];
    }
    case 'array':
      return Array.isArray(value)
        ? value.flatMap((item, i) => violations(item, schema.of, `${path}[${i}]`))
        : [`${path}: expected array, got ${describe(value)}`];
    case 'map':
      return isRecord(value)
        ? Object.entries(value).flatMap(([k, v]) => violations(v, schema.values, `${path}.${k}`))
        : [`${path}: expected object, got ${describe(value)}`];
    case 'object': {
      if (!isRecord(value)) {
        return [`${path}: expected object, got ${describe(value)}`];
      }
      const issues: string[] = [];
      for (const [key, field] of Object.entries(schema.fields)) {
        if (!(key in value)) {
          if (!field.optional) issues.push(`${path}.${key}: missing`);
        } else {
          issues.push(...violations(value[key], field.schema, `${path}.${key}`));
        }
      }
      for (const key of Object.keys(value)) {
        if (!(key in schema.fields)) issues.push(`${path}.${key}: unexpected field`);
      }
      if (issues.length === 0 && schema.rules) {
        issues.push(...schema.rules(value).map((issue) => `${path}: ${issue}`));
      }
      return issues;
    }
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function describe(value: unknown): string {
  return value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value === 'string' ? `"${value}"` : typeof value;
}
