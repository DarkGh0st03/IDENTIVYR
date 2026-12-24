/*
 * Answers of the governance API, written by hand from its contract (M3-C, version 1), for what the laboratory did not
 * produce: exceptions, a history cut short, no evaluation at all, and a small document to vary in each test. The
 * recorded answers are in governance-lab-documents.ts; the same runtime schema checks both.
 */
import {
  EvaluationDocument,
  EvaluationSummary,
  Finding,
  FindingDocument,
  FindingEvidence,
  FindingPage,
} from '../app/governance/governance.models';

const key = (rule: string, digit: string) => `${rule}:${digit.repeat(64)}`;
export const RUN = '0b5c4f0e-6d1c-4c3e-9d2f-0a1b2c3d4e5f';
const OBSERVATION = '1c6d5f1f-7e2d-4d4f-8e30-1b2c3d4e5f60';

export const EVALUATION: EvaluationSummary = {
  sequence: 5,
  evaluatedAt: '2026-12-23T11:59:41.104Z',
  controls: 6,
  controlsNotEvaluable: 2,
  objectsNotEvaluable: 21,
  openFindings: 13,
  sourcesChangedSince: [],
};
export const CLEAR: EvaluationSummary = { ...EVALUATION, controlsNotEvaluable: 0, objectsNotEvaluable: 0, openFindings: 0 };

const base: Omit<Finding, 'id' | 'rule' | 'severity' | 'object' | 'kind' | 'problem'> = {
  state: 'OPEN',
  change: 'UNCHANGED',
  reopened: false,
  related: null,
  namespace: null,
  name: null,
  openedAt: '2026-12-20T08:00:00Z',
  lastShownAt: EVALUATION.evaluatedAt,
  changedAt: EVALUATION.evaluatedAt,
  exception: null,
};
export const LEAVER: Finding = {
  ...base, id: key('G01', 'a'), rule: 'G01', severity: 'HIGH', kind: 'leaver-account', problem: null,
  object: { source: 'corp-ad', type: 'ad.user', nativeId: 'S-1-5-21-1' },
};
export const NO_OWNER: Finding = {
  ...base, id: key('G02', 'b'), rule: 'G02', severity: 'MEDIUM', kind: 'no-valid-owner', problem: 'OWNER_TERMINATED', reopened: true,
  object: { source: 'finance-db', type: 'pg.role', nativeId: '16390' },
};
export const BINDING: Finding = {
  ...base, id: key('G03', 'c'), rule: 'G03', severity: 'HIGH', kind: 'binding-divergence', problem: 'SUBJECT_ADDED',
  object: { source: 'k8s-lab', type: 'k8s.role-binding', nativeId: 'uid-1' }, namespace: 'idv-ns-2', name: 'idv-hotfix',
  exception: { reason: 'migration', approvedBy: 'risk-board', expiresAt: '2027-01-10T00:00:00Z', expired: false },
};
export const MEMBER: Finding = {
  ...base, id: key('G04', 'd'), rule: 'G04', severity: 'HIGH', kind: 'member-not-admitted', problem: null,
  object: { source: 'corp-ad', type: 'ad.user', nativeId: 'S-1-5-21-2' }, related: { source: 'corp-ad', type: 'ad.group', nativeId: 'S-1-5-21-512' },
};
export const BLIND: Finding = {
  ...base, id: key('G05', 'e'), rule: 'G05', severity: 'MEDIUM', kind: 'control-not-evaluable', problem: null,
  object: { source: 'corp-ad', type: 'governance.control', nativeId: 'G04' },
};
export const page = (findings: Finding[], evaluation: EvaluationSummary | null = EVALUATION, next: string | null = null): FindingPage => ({
  evaluation, findings, next,
});
export const NEVER: FindingPage = page([], null);

const evidence = (role: string, finding: Finding, values: Record<string, string>): FindingEvidence => ({
  role, object: finding.object, values,
  observed: {
    partition: 'all', standing: 'CURRENT', reasons: [], runId: RUN, observationId: OBSERVATION, since: '2026-12-20T07:00:00Z', age: 'FRESH',
  },
});
const document = (f: Finding, detail: FindingDocument['finding']['shown']['detail'], more: Partial<FindingDocument['finding']> = {}): FindingDocument => ({
  evaluation: EVALUATION,
  finding: {
    ...f,
    condition: 'f'.repeat(64),
    shown: {
      sequence: 5, evaluatedAt: EVALUATION.evaluatedAt, detail, evidence: f.rule === 'G05' ? [] : [evidence('object', f, { 'used-value': 'seen' })],
      coverage: [{ source: f.object.source, partition: 'all', type: f.object.type, runId: RUN, blocking: [], qualifying: [] }],
      qualifications: [],
    },
    latest: null,
    ...more,
  },
  history: [
    {
      change: f.change, severity: f.severity, exception: null, evaluations: 3,
      from: { sequence: 3, evaluatedAt: '2026-12-21T08:00:00Z' }, to: { sequence: 5, evaluatedAt: EVALUATION.evaluatedAt },
    },
    {
      change: 'OPENED', severity: f.severity, exception: null, evaluations: 1,
      from: { sequence: 2, evaluatedAt: '2026-12-20T08:00:00Z' }, to: { sequence: 2, evaluatedAt: '2026-12-20T08:00:00Z' },
    },
  ],
  historyComplete: true,
});
export const LEAVER_DOCUMENT = document(LEAVER, { kind: 'leaver-account', person: { source: 'hr', type: 'hr.employee', nativeId: 'E-7' } });
export const NO_OWNER_DOCUMENT = document(NO_OWNER, {
  kind: 'no-valid-owner', problem: 'OWNER_TERMINATED', declaredOwner: { source: 'hr', type: 'hr.employee', nativeId: 'E-8' },
});
export const BINDING_DOCUMENT = document(BINDING, {
  kind: 'binding-divergence', problem: 'SUBJECT_ADDED',
  observed: {
    source: 'k8s-lab', uid: 'uid-1', namespace: 'idv-ns-2', name: 'idv-hotfix', roleRef: { kind: 'Role', name: 'view' },
    subjects: [
      { kind: 'ServiceAccount', namespace: 'idv-ns-2', name: 'builder', occurrences: 1 },
      { kind: 'ServiceAccount', namespace: 'idv-ns-2', name: 'intruder', occurrences: 2 },
    ],
    runId: RUN, observationId: OBSERVATION,
  },
  approved: { roleRef: { kind: 'Role', name: 'view' }, subjects: [{ kind: 'ServiceAccount', namespace: 'idv-ns-2', name: 'builder' }] },
});
export const BLIND_DOCUMENT = document(BLIND, {
  kind: 'control-not-evaluable', control: 'G04', coverageProblems: [{ code: 'no-membership-evaluator', detail: '' }],
  objects: { 'member-not-observed': 4 },
});
/** Seen by evaluation 4; evaluation 5 could not tell. */
export const NOT_VERIFIABLE_DOCUMENT = document({ ...BINDING, change: 'NOT_VERIFIABLE', lastShownAt: '2026-12-22T08:00:00Z' }, BINDING_DOCUMENT.finding.shown.detail, {
  shown: { ...BINDING_DOCUMENT.finding.shown, sequence: 4, evaluatedAt: '2026-12-22T08:00:00Z' },
  latest: {
    sequence: 5, evaluatedAt: EVALUATION.evaluatedAt, change: 'NOT_VERIFIABLE', reasons: [{ code: 'subjects-not-all-observed', detail: '' }],
    evidence: [], coverage: [],
  },
});
export const ABSENT_DOCUMENT = document({ ...BINDING, state: 'CLOSED', change: 'CLOSED_ABSENT' }, BINDING_DOCUMENT.finding.shown.detail, {
  shown: NOT_VERIFIABLE_DOCUMENT.finding.shown,
  latest: {
    sequence: 5, evaluatedAt: EVALUATION.evaluatedAt, change: 'CLOSED_ABSENT', reasons: [{ code: 'not-in-complete-reading', detail: '' }],
    evidence: [], coverage: BINDING_DOCUMENT.finding.shown.coverage,
  },
});

export const LATEST: EvaluationDocument = {
  evaluation: {
    ...EVALUATION, controls: 2, controlsNotEvaluable: 1, id: RUN, recordedAt: '2026-12-23T11:59:42Z', rulesVersion: 'governance-rules/1',
    declarations: { id: 'idv-lab', version: 1, digest: '2'.repeat(64) }, epochs: { hr: 'e1', 'k8s-lab': 'e2' }, ledgerEventId: OBSERVATION,
    runsInProgress: [{ source: 'k8s-lab', runId: RUN, status: 'COMPLETING' }], changes: { OPENED: 2, UNCHANGED: 11 },
  },
  controls: [
    { rule: 'G01', source: 'corp-ad', evaluable: true, finding: null, outcomes: { COMPLIANT: 40, VIOLATION: 2, NOT_EVALUABLE: 21 } },
    { rule: 'G04', source: 'corp-ad', evaluable: false, finding: BLIND.id, outcomes: {} },
  ],
  notEvaluable: [{ rule: 'G01', object: LEAVER.object, related: null, reasons: [{ code: 'association-not-settled', detail: '' }] }],
  notEvaluableComplete: false,
};
export const NEVER_EVALUATED: EvaluationDocument = { evaluation: null, controls: [], notEvaluable: [], notEvaluableComplete: true };
