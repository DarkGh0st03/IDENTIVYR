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
