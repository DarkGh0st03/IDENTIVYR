import { HttpErrorResponse, HttpParams, HttpResourceRequest } from '@angular/common/http';
import { Finding } from './governance.models';
import { STRICT_CODEC, isSourceKey } from '../identity/identity-api';

/** Read-only endpoints of the core (M3-C). Every call is a GET. */
export const FINDINGS_URL = '/api/v1/admin/governance/findings';
export const LATEST_EVALUATION_URL = '/api/v1/admin/governance/evaluations/latest';

export const RULES = ['G01', 'G02', 'G03', 'G04', 'G05', 'G06', 'G07', 'G08', 'G09', 'G10'] as const;
export const SEVERITIES = ['HIGH', 'MEDIUM', 'LOW'] as const;
export const STATES = ['open', 'closed', 'all'] as const;

/** The form of a rule, also of one that a later core has and this console does not know: it is asked for and shown, never left out. */
const RULE = /^G(?!00)\d{2}$/;
const FINDING_ID = /^G(?!00)\d{2}:[0-9a-f]{64}$/;

export interface FindingFilter {
  rule: string;
  severity: string;
  state: string;
  source: string;
}

export function isFindingId(value: string | null | undefined): value is string {
  return typeof value === 'string' && FINDING_ID.test(value);
}

export const isRule = (value: string) => RULE.test(value);
export const isKnownRule = (value: string) => (RULES as readonly string[]).includes(value);

/** The filters whose value the core would refuse: the address was edited, and the page says so instead of asking. */
export function invalidFilters(f: FindingFilter): string[] {
  const known = (list: readonly string[], value: string) => value === '' || list.includes(value);
  return [
    ...(f.rule === '' || isRule(f.rule) ? [] : ['rule']),
    ...(known(SEVERITIES, f.severity) ? [] : ['severity']),
    ...(known(STATES, f.state) ? [] : ['state']),
    ...(f.source === '' || isSourceKey(f.source) ? [] : ['source']),
  ];
}

/** Whether a finding is one of those asked for. A state the console does not know is of neither kind. */
export function answersFilter(f: Finding, filter: FindingFilter): boolean {
  const asks = (wanted: string, value: string) => wanted === '' || wanted === value;
  const state = filter.state === '' ? 'open' : filter.state;
  return (
    asks(filter.rule, f.rule) && asks(filter.severity, f.severity) && asks(filter.source, f.object.source) &&
    (state === 'all' || f.state === state.toUpperCase())
  );
}

/** One page of findings. A cursor belongs to its filters, so they are always sent with it. */
export function findingsRequest(filter: FindingFilter, cursor: string | null): HttpResourceRequest {
  let params = new HttpParams({ encoder: STRICT_CODEC });
  for (const [name, value] of Object.entries(filter)) {
    if (value !== '') {
      params = params.set(name, value);
    }
  }
  return { url: FINDINGS_URL, method: 'GET', params: cursor === null ? params : params.set('cursor', cursor) };
}

export function findingRequest(id: string): HttpResourceRequest {
  return { url: `${FINDINGS_URL}/${encodeURIComponent(id)}`, method: 'GET' };
}

/**
 * Whether a later page was refused because the listing moved on: 409, another evaluation was recorded; 400, the cursor
 * expired. The remedy is the first page, not a retry.
 */
export function listingMoved(error: unknown, cursor: string | null): 'new-evaluation' | 'expired' | null {
  if (cursor === null || !(error instanceof HttpErrorResponse)) {
    return null;
  }
  return error.status === 409 ? 'new-evaluation' : error.status === 400 ? 'expired' : null;
}
