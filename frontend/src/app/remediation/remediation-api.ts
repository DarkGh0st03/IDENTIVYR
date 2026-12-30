import { HttpErrorResponse } from '@angular/common/http';
import { isStepUpRequired } from '../auth/step-up';
import { BindingDivergence, FindingDocument } from '../governance/governance.models';
import { RemediationDetail, RemediationList } from './remediation.models';

/** The corrections of the core (M4-C). The POST proposes one; nothing here approves or executes it. */
export const REMEDIATIONS_URL = '/api/v1/admin/remediations';

const OPERATION = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

export function isOperationId(value: string | null | undefined): value is string {
  return typeof value === 'string' && OPERATION.test(value);
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Whether a detail has every part the page always shows: a state without its course would look surer than it is. */
export function isRemediation(value: unknown): value is RemediationDetail {
  return (
    isObject(value) &&
    isObject(value['summary']) &&
    isOperationId(value['summary']['operation'] as string) &&
    ['document', 'digest', 'impact', 'authority'].every((key) => typeof value[key] === 'string') &&
    ['questions', 'questionGaps', 'events'].every((key) => Array.isArray(value[key])) &&
    (value['events'] as unknown[]).every((e) => isObject(e) && (e['verification'] === null || (isObject(e['verification']) && isObject(e['verification']['conditions']) && Array.isArray(e['verification']['gaps']))))
  );
}

/** Whether a list can be shown: one that is not there must not look like a list without corrections. */
export function isRemediationList(value: unknown): value is RemediationList {
  return isObject(value) && Array.isArray(value['remediations']) && value['remediations'].every((r) => isObject(r) && isOperationId(r['operation'] as string));
}

/** The authority's page, only if it is an address of the web. */
export function webAddress(value: string): string | null {
  return /^https?:\/\/[^\s]+$/.test(value) ? value : null;
}

/**
 * G03 is about more than the bindings that a correction can delete: for the rest none is ever offered, now or later (FR-094).
 * The text speaks of today only if the latest evaluation confirmed the finding. `doubtful`: its parts disagree about its state.
 */
export function neverProposable({ state, change, shown: { detail } }: FindingDocument['finding'], doubtful: boolean): string | null {
  if (detail.kind === 'binding-divergence') {
    return null;
  }
  if (state === 'CLOSED' && !doubtful) {
    return 'The finding is closed.';
  }
  switch (detail.kind) {
    case 'cluster-binding-divergence':
      return 'Only a binding of a single namespace can be corrected from here. One of the whole cluster is corrected by hand.';
    case 'approved-binding-missing':
      return doubtful || change === 'NOT_VERIFIABLE'
        ? 'This finding is about a binding that was not found, and a correction from here only deletes one.'
        : 'The binding was not found, so there is nothing to delete. If it was removed on purpose, its approval has to leave the declarations.';
    default:
      return 'The console knows no correction for this kind of finding.';
  }
}

/**
 * Why the core would not take a correction for this finding (ADR-054), as far as the finding itself shows it. null: it can be
 * proposed, and the core decides.
 */
export function notProposable(finding: FindingDocument['finding']): string | null {
  const never = neverProposable(finding, false);
  if (never !== null) {
    return never;
  }
  if (finding.state !== 'OPEN') {
    return 'The finding is closed.';
  }
  if (finding.latest?.reasons.some((r) => r.code === 'rule-disabled')) {
    return 'The rule is switched off in the declarations, so the finding is no longer evaluated.';
  }
  if (finding.change === 'NOT_VERIFIABLE') {
    return 'The latest evaluation could not verify the finding. A new discovery and a new evaluation come first.';
  }
  if (finding.exception !== null) {
    return 'The finding has an exception.';
  }
  const detail = finding.shown.detail as BindingDivergence;
  if (detail.problem === 'SUBJECT_MISSING') {
    return 'The binding gives less than was approved: deleting it would not correct that.';
  }
  const subjects = detail.observed.subjects;
  return subjects.length === 1 && subjects[0].kind === 'ServiceAccount'
    ? null
    : 'Only a binding whose single subject is a service account can be corrected from here. This one is corrected by hand.';
}

export interface ProposalFailure {
  kind: 'step-up' | 'refused' | 'uncertain' | 'other';
  code: string | null;
  title: string;
  detail: string;
}

/** The refusals of the core, each with the only status it comes with. */
const REFUSED: Readonly<Record<string, readonly [number, string]>> = {
  'no-remediable-finding': [404, 'The latest evaluation has no such open finding that deleting a binding would correct. Look at the finding again.'],
  'source-not-configured': [409, 'Corrections are not configured for this cluster.'],
  'binding-not-current': [409, 'The binding is not in the latest complete and recent discovery. Run a discovery first.'],
  'not-one-service-account': [409, 'The binding has another subject than one service account. It is corrected by hand.'],
  'finding-outdated': [409, 'The binding has changed since it was judged. A new evaluation is needed.'],
  'not-expressible': [409, 'A name in the binding cannot be written in a proposal. It is corrected by hand.'],
  'already-open': [409, 'This binding already has an open correction. Follow that one.'],
  'request-limit': [429, 'More requests came in a short time than the core takes. Wait a moment, then propose again.'],
  'decision-expired': [503, 'The authorization of the request ran out before it was recorded. Try again.'],
};

/**
 * What a failed proposal means. Only a refusal with its code says that nothing was recorded. After a lost or unexplained
 * answer the proposal may exist, and the page must not say otherwise.
 */
export function proposalFailure(error: unknown): ProposalFailure {
  const status = error instanceof HttpErrorResponse ? error.status : -1;
  const body: unknown = error instanceof HttpErrorResponse ? error.error : null;
  const code = isObject(body) && typeof body['error'] === 'string' ? body['error'] : null;
  if (isStepUpRequired(error)) {
    return {
      kind: 'step-up', code: null, title: 'Sign in again to propose',
      detail: 'A proposal needs a sign-in of the last few minutes. Nothing was recorded. After signing in you come back here and propose again.',
    };
  }
  // The general error body of a server has a field of this name too. A 409 is a refusal whatever its code; any other status only with its own.
  const known = code !== null && Object.hasOwn(REFUSED, code) && REFUSED[code][0] === status ? REFUSED[code][1] : null;
  if (known !== null || (code !== null && status === 409)) {
    return { kind: 'refused', code, title: 'Not proposed', detail: `${known ?? 'The core gave a reason this console does not know.'} Nothing was recorded.` };
  }
  switch (status) {
    case 404:
      return { kind: 'other', code: null, title: 'Corrections are not available', detail: 'This core does not offer them. Nothing was recorded.' };
    case 400:
    case 401:
    case 403:
      return { kind: 'other', code: null, title: `Not accepted (${status})`, detail: 'The core did not accept the request. Nothing was recorded.' };
    default:
      return {
        kind: 'uncertain', code: null, title: 'It is not known whether the proposal was recorded',
        detail: 'The answer was lost or not understood. Look at the list of corrections before proposing again.',
      };
  }
}
