/*
 * Answers of the remediation API (M4-C), written by hand from its code (RemediationController, RemediationService and
 * V10__remediation.sql), for every state and for the combinations the laboratory did not reach. Its real answers are in
 * remediation-lab-documents.ts.
 */
import { RemediationDetail, RemediationEvent, RemediationList, RemediationSummary, Verification } from '../app/remediation/remediation.models';

const OPERATION = '3f0c1d52-7a34-4c0e-9a51-0d7f5b0a2c11';
export const AUTHORITY = 'http://approval.localhost:8083/approval';
const at = (minute: number) => `2026-12-23T12:${String(minute).padStart(2, '0')}:00Z`;

const event = (number: number, state: RemediationEvent['state'], more: Partial<RemediationEvent> = {}): RemediationEvent => ({
  number, state, conclusion: null, authorityState: null, attempt: null, outcome: null, reportedAt: null, detail: null, verification: null,
  occurredAt: at(number), ledgerEventId: `00000000-0000-4000-8000-00000000000${number}`, ...more,
});
const detail = (events: RemediationEvent[], answers: [string | null, string | null] = [null, null]): RemediationDetail => {
  const last = events[events.length - 1];
  const summary: RemediationSummary = {
    operation: OPERATION, finding: `G03:${'c'.repeat(64)}`, condition: 'NOT_APPROVED', source: 'k8s-lab', namespace: 'payments', binding: 'deploy',
    state: last.state, conclusion: last.conclusion, authorityState: last.authorityState, outcome: last.outcome, proposedAt: at(0),
    closedAt: last.state === 'CLOSED' ? last.occurredAt : null,
  };
  const question = { apiGroup: '', resource: 'secrets', subresource: '', verb: 'get', name: 'db' };
  return {
    summary, document: `{"format":"rolebinding-deletion/1","name":"deploy","namespace":"payments","operationId":"${OPERATION}"}`, digest: 'd'.repeat(64),
    impact: 'Deleting this RoleBinding takes from ServiceAccount ci/robot what Role deployer gives it.', requester: '8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10',
    observationRun: 'b264eb90-7c00-43e5-a1c4-693964ac8070',
    questions: [
      { ...question, allowed: answers[0] },
      { ...question, apiGroup: 'apps', resource: 'deployments', subresource: 'scale', name: '', allowed: answers[1] },
    ],
    questionGaps: [], events, authority: AUTHORITY,
  };
};

const verification = (more: Partial<Verification> = {}): Verification => ({
  conditions: { bindingAbsent: 'SATISFIED', notRecreated: 'SATISFIED', accessRemoved: 'SATISFIED' }, countsFrom: at(5), questions: 2, gaps: [],
  observationRun: 'c364eb90-7c00-43e5-a1c4-693964ac8071', observationStartedAt: at(6), observationComplete: true,
  reviewAskedAt: at(6), reviewFinishedAt: at(6), allowed: 0, denied: 2, unanswered: 0, ...more,
});
const proposed = event(1, 'PROPOSED');
const submitted = event(2, 'SUBMITTED');
const waiting = event(3, 'SUBMITTED', { authorityState: 'PENDING_APPROVAL' });
const reported = (outcome: string) => ({ authorityState: 'CONCLUDED', attempt: 1, outcome, reportedAt: at(4) });
const verifying = event(4, 'VERIFYING', reported('APPLIED'));
const closed = (conclusion: RemediationEvent['conclusion'], more: Partial<RemediationEvent>) => event(5, 'CLOSED', { conclusion, ...more });

export const PROPOSED = detail([proposed]);
export const SUBMITTED = detail([proposed, submitted]);
export const WAITING = detail([proposed, submitted, waiting]);
export const EXECUTING = detail([proposed, submitted, event(3, 'SUBMITTED', { authorityState: 'EXECUTING', attempt: 1 })]);
export const CONTRADICTED = detail([proposed, submitted, event(3, 'SUBMITTED', { detail: 'other-document' })]);
export const VERIFYING = detail([proposed, submitted, waiting, verifying]);
export const FOUND_ABSENT = detail([proposed, submitted, waiting, event(4, 'VERIFYING', reported('FOUND_ABSENT'))]);
export const VERIFIED = detail(
  [proposed, submitted, waiting, verifying, closed('VERIFIED', { ...reported('APPLIED'), verification: verification() })],
  ['DENIED', 'DENIED'],
);
export const NOT_SATISFIED = detail(
  [
    proposed, submitted, waiting, verifying,
    closed('NOT_SATISFIED', {
      ...reported('APPLIED'),
      verification: verification({
        conditions: { bindingAbsent: 'SATISFIED', notRecreated: 'SATISFIED', accessRemoved: 'VIOLATED' }, allowed: 1, denied: 1,
        stillGivenBy: ['ClusterRoleBinding everything'],
      }),
    }),
  ],
  ['ALLOWED', 'DENIED'],
);
export const PARTIAL = detail([
  proposed, submitted, waiting, verifying,
  closed('PARTIALLY_VERIFIED', {
    ...reported('APPLIED'),
    verification: {
      conditions: { bindingAbsent: 'SATISFIED', notRecreated: 'SATISFIED', accessRemoved: 'UNDETERMINED' }, countsFrom: at(5), questions: 2,
      gaps: ['WILDCARD'], observationRun: 'c364eb90-7c00-43e5-a1c4-693964ac8071', observationStartedAt: at(6), observationComplete: true,
    },
  }),
]);
export const UNKNOWN = detail([
  proposed, submitted, waiting, verifying,
  closed('UNKNOWN', {
    ...reported('APPLIED'), detail: 'timed-out',
    verification: {
      conditions: { bindingAbsent: 'UNDETERMINED', notRecreated: 'UNDETERMINED', accessRemoved: 'UNDETERMINED' }, countsFrom: at(5), questions: 2, gaps: [],
    },
  }),
]);
export const REJECTED = detail([proposed, submitted, waiting, closed('NOT_CHANGED', { authorityState: 'REJECTED' })]);
export const NOT_ACCEPTED = detail([proposed, closed('NOT_ACCEPTED', { detail: 'not_covered' })]);

export const ALL: Readonly<Record<string, RemediationDetail>> = {
  PROPOSED, SUBMITTED, WAITING, EXECUTING, CONTRADICTED, VERIFYING, FOUND_ABSENT, VERIFIED, NOT_SATISFIED, PARTIAL, UNKNOWN, REJECTED, NOT_ACCEPTED,
};
export const LIST: RemediationList = { remediations: Object.values(ALL).map((d, i) => ({ ...d.summary, operation: OPERATION.slice(0, -2) + String(i).padStart(2, '0') })), authority: AUTHORITY };
