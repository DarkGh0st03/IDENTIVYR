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
  domains: arr({
    kind: 'tagged', tag: 'domain',
    by: {
      'kubernetes-rbac': domainWith(obj({ resource: arr(str), url: arr(str), others: str })),
      'postgresql-privileges': domainWith(
        obj({ 'pg.role': arr(str), 'pg.database': arr(str), 'pg.schema': arr(str), 'pg.relation': arr(str), 'pg.column': arr(str) }),
      ),
      'active-directory-membership': domainWith(obj({ 'ad.group': arr(oneOf('member')) }), { accountTypes: arr(str) }),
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
/** A question as the console sends it, and as the core gives it back. */
export const ACCESS_QUESTION: Schema = {
  kind: 'tagged', tag: 'domain',
  by: {
    'kubernetes-rbac': KUBERNETES_QUESTION, 'postgresql-privileges': POSTGRESQL_QUESTION, 'active-directory-membership': DIRECTORY_QUESTION,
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
export const ACCESS_REFUSAL = obj({ format: oneOf('access-refusal/1'), code: str, why: str, meaning: str });

/* The governance API (M3-C). Read-only documents of the history of M3-B. */
const rule = values<Rule>()(['G01', 'G02', 'G03', 'G04', 'G05']);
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
const detail: Schema = {
  kind: 'tagged', tag: 'kind',
  by: {
    'leaver-account': obj({ kind: str, person: ref }),
    'no-valid-owner': obj({ kind: str, problem: str, declaredOwner: nul(ref) }),
    'binding-divergence': obj({
      kind: str, problem: str,
      observed: obj({
        source: str, uid: str, namespace: str, name: str, roleRef, runId: str, observationId: str,
        subjects: arr(obj({ kind: str, namespace: str, name: str, occurrences: int })),
      }),
      approved: nul(obj({ roleRef, subjects: arr(obj({ kind: str, namespace: str, name: str })) })),
    }),
    'member-not-admitted': obj({ kind: str, group: ref, outcome: str, answerDigest: str }),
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
export const EVALUATION_DOCUMENT = obj({
  evaluation: nul(
    obj({
      ...evaluationFields, id: str, recordedAt: str, rulesVersion: str, declarations: obj({ id: str, version: int, digest: str }),
      epochs: map(str), ledgerEventId: str, runsInProgress: arr(obj({ source: str, runId: str, status: str })), changes: map(int),
    }),
  ),
  controls: arr(obj({ rule, source: str, evaluable: bool, enabled: opt(bool), finding: nul(str), outcomes: map(int) })),
  notEvaluable: arr(obj({ rule, object: ref, related: nul(ref), reasons: arr(reason) })),
  notEvaluableComplete: bool,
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
export const AUDIT_PAGE = obj({
  events: arr(
    obj({
      sequence: int, eventId: str, recordClass: str, eventType: str, schemaVersion: int, occurredAt: str, actorType: str, actorId: str,
      correlationId: str, sourceComponent: str, sourceChannel: str, targetType: nul(str), targetId: nul(str), outcome: str, payload: str,
      relatedEventIds: arr(str), hashVersion: int, prevHash: str, hash: str,
    }),
  ),
  nextAfter: int,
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
