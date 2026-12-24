/*
 * Synthetic identity API documents for unit and component tests. Shapes follow the core's
 * IdentityDocuments; values are invented and refer to no real person or system. The contract test
 * checks the same shapes against documents captured from the HR-AD laboratory.
 */
import {
  ClaimantGroup,
  EvaluationContext,
  EvaluationHeader,
  IdentityDetailDocument,
  IdentityInventoryDocument,
  IdentityRecord,
  IdentitySummaryDocument,
  PrincipalDetailDocument,
  PrincipalRecord,
  PrincipalRef,
} from '../app/identity/identity.models';

export const ID_ALICE = 'idv-identity:v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
export const ID_BOB = 'idv-identity:v1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

export function context(): EvaluationContext {
  return {
    evaluatorVersion: 'identity-evaluator/1',
    evaluatedAt: '2026-12-21T10:00:00Z',
    projectionConfigurationDigest: 'sha256:p',
    epochs: { 'hr-lab': '3f1c9a0d', 'ad-lab': '7b2e4c11' },
    identityConfigurationDigest: 'sha256:i',
    authoritativeSource: 'hr-lab',
    laboratory: true,
    enabledRules: ['ad-employee-id'],
    rules: [
      {
        id: 'ad-employee-id',
        trusted: true,
        source: 'ad-lab',
        principalType: 'ad.user',
        attributes: ['employeeID'],
        authoritativeSource: 'hr-lab',
        approval: 'lab',
        approvalScope: 'laboratory',
      },
    ],
    evaluationContextDigest: 'sha256:c',
  };
}

/*
 * Shared by every document below, and by every test file: `ng test` runs them in one place, in no fixed order. Frozen, so a test
 * that changes one fails itself, always, instead of another test now and then.
 */
const evidence = Object.freeze({ applicability: 'CONTEMPORARY' as const, findings: Object.freeze([]) as unknown as [], latestRun: 'run-1' });

export const ref = (source: string, type: string, nativeId: string): PrincipalRef => Object.freeze({ source, type, nativeId });

export function principal(
  r: PrincipalRef,
  overrides: {
    kind?: PrincipalRecord['classification']['nativeKind'];
    operator?: PrincipalRecord['classification']['operator'];
    outcome?: PrincipalRecord['association']['outcome'];
    currency?: PrincipalRecord['association']['currency'];
    identityId?: string | null;
    definitive?: boolean;
    reasons?: string[];
    candidates?: PrincipalRecord['association']['candidates'];
    entityKind?: PrincipalRecord['entityKind'];
    reference?: PrincipalRecord['reference'];
  } = {},
): PrincipalRecord {
  const record: PrincipalRecord = {
    ref: r,
    entityKind: overrides.entityKind ?? 'PRINCIPAL',
    classification: {
      nativeKind: overrides.kind ?? 'AD_USER',
      technicalClass: overrides.entityKind === 'PRINCIPAL_REFERENCE' ? 'REFERENCE' : 'ACCOUNT',
      operator: overrides.operator ?? 'UNDETERMINED',
      basis: 'NONE',
      currency: overrides.currency ?? 'CONTEMPORARY',
      reasons: [],
    },
    association: {
      outcome: overrides.outcome ?? 'UNSUPPORTED',
      currency: overrides.currency ?? 'CONTEMPORARY',
      definitiveCurrent: overrides.definitive ?? false,
      identityId: overrides.identityId ?? null,
      anchor: overrides.identityId ? ref('hr-lab', 'hr.employee', overrides.identityId === ID_BOB ? 'E-2' : 'E-1') : null,
      basis: overrides.identityId ? ['ad-employee-id'] : [],
      identifierValues: overrides.identityId ? ['E-1'] : [],
      candidates: overrides.candidates ?? [],
      unresolvedValues: [],
      claimantGroups: [],
      reasons: overrides.reasons ?? ['no-rule-enabled'],
      qualifications: [],
      anchorEvidence: overrides.identityId ? evidence : null,
    },
    ownership: { state: 'UNDETERMINED', reasons: ['no-ownership-evidence-source'] },
    evidence,
  };
  if (overrides.reference) {
    record.reference = overrides.reference;
  }
  return record;
}

export const ALICE_AD = ref('ad-lab', 'ad.user', 'S-1-5-21-1-1001');
export const BOB_AD = ref('ad-lab', 'ad.user', 'S-1-5-21-1-1002');
export const SHARED_AD = ref('ad-lab', 'ad.user', 'S-1-5-21-1-1003');
export const PG_ROLE = ref('pg-lab', 'pg.role', 'app_reader');
export const K8S_REF = ref('k8s-lab', 'k8s.subject', 'User//alice');

export function principals(): PrincipalRecord[] {
  return [
    principal(ALICE_AD, {
      outcome: 'CONFIRMED',
      operator: 'HUMAN_ASSOCIATED',
      identityId: ID_ALICE,
      definitive: true,
      reasons: ['trusted-binding'],
    }),
    // A CANDIDATE names its identity, anchor and anchor evidence, as the core's Results.Association does.
    principal(BOB_AD, { outcome: 'CANDIDATE', identityId: ID_BOB, reasons: ['candidate-rule'] }),
    principal(SHARED_AD, {
      outcome: 'AMBIGUOUS',
      reasons: ['shared-identifier'],
      candidates: [
        { identityId: ID_ALICE, anchor: ref('hr-lab', 'hr.employee', 'E-1'), value: 'E-1' },
        { identityId: ID_BOB, anchor: ref('hr-lab', 'hr.employee', 'E-2'), value: 'E-1' },
      ],
    }),
    principal(PG_ROLE, { kind: 'PG_LOGIN_ROLE', outcome: 'UNSUPPORTED', currency: 'UNKNOWN' }),
  ];
}

export function references(): PrincipalRecord[] {
  return [
    principal(K8S_REF, {
      entityKind: 'PRINCIPAL_REFERENCE',
      kind: 'K8S_USER_REFERENCE',
      outcome: 'UNSUPPORTED',
      operator: 'UNDETERMINED',
      reasons: ['reference-occurrence-only'],
      reference: {
        kind: 'User',
        name: 'alice',
        namespace: null,
        apiGroup: 'rbac.authorization.k8s.io',
        bindings: [{ binding: ref('k8s-lab', 'rbac.authorization.k8s.io/clusterrolebinding', 'view-alice'), applicability: 'CONTEMPORARY' }],
        serviceAccounts: [],
      },
    }),
  ];
}

export function identities(): IdentityRecord[] {
  return [
    {
      identityId: ID_ALICE,
      anchor: ref('hr-lab', 'hr.employee', 'E-1'),
      anchorEvidence: evidence,
      employment: { status: 'active', employeeNumber: 'E-1' },
      associations: [{ principal: ALICE_AD, outcome: 'CONFIRMED', currency: 'CONTEMPORARY' }],
      findings: [],
    },
    {
      identityId: ID_BOB,
      anchor: ref('hr-lab', 'hr.employee', 'E-2'),
      anchorEvidence: evidence,
      employment: { status: 'terminated', employeeNumber: 'E-2' },
      associations: [],
      findings: ['anchor-historical'],
    },
  ];
}

export function claimantGroups(): ClaimantGroup[] {
  return [{ key: 'ad-lab|E-1', source: 'ad-lab', identityId: ID_ALICE, value: 'E-1', claimants: [ALICE_AD, SHARED_AD] }];
}

export function header(): EvaluationHeader {
  return {
    context: context(),
    contentDigest: 'sha256:content',
    semanticDigest: 'sha256:semantic',
    authoritativeSource: { configured: true, source: 'hr-lab', health: 'HEALTHY', identityConfidence: 'CONFIRMED', incomplete: false },
    sources: [
      { source: 'ad-lab', connectorType: 'active-directory', evaluated: true, reason: null, objectsScanned: 10, principals: 3, references: 0, anchors: 0 },
      { source: 'k8s-lab', connectorType: 'kubernetes', evaluated: false, reason: 'source-not-published', objectsScanned: 0, principals: 0, references: 0, anchors: 0 },
    ],
    scan: { objectsScanned: 20, relationshipsScanned: 5, anchors: 2, principals: 4, claims: 3 },
    limitations: ['ownership-not-derived'],
  };
}

export function summary(): IdentitySummaryDocument {
  return {
    ...header(),
    summary: {
      identities: 2,
      principals: 4,
      references: 1,
      claimantGroups: 1,
      outcomeByCurrency: { CONFIRMED: { CONTEMPORARY: 1 }, UNSUPPORTED: { UNKNOWN: 1, CONTEMPORARY: 1 } },
      outcomeBySource: { 'ad-lab': { CONFIRMED: 1, CANDIDATE: 1, AMBIGUOUS: 1 } },
      nativeKinds: { AD_USER: 3, PG_LOGIN_ROLE: 1 },
      operatorIndications: { HUMAN_ASSOCIATED: 1, UNDETERMINED: 3 },
      definitiveCurrentAssociations: 1,
      ownershipUndetermined: 5,
      identityFindings: { 'anchor-historical': 1 },
    },
  };
}

export function inventory(): IdentityInventoryDocument {
  return { ...summary(), identities: identities(), principals: principals(), references: references(), claimantGroups: claimantGroups() };
}

export function identityDetail(): IdentityDetailDocument {
  return { context: context(), identity: identities()[0], principals: [principals()[0]], claimantGroups: claimantGroups() };
}

export function principalDetail(index = 0): PrincipalDetailDocument {
  return { context: context(), principal: principals()[index], claimantGroups: [] };
}
