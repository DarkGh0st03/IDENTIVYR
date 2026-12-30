import { HttpErrorResponse, HttpHeaders } from '@angular/common/http';
import { ID_ALICE } from '../../testing/identity-fixtures';
import {
  IDENTITY_DETAIL_URL,
  PRINCIPAL_DETAIL_URL,
  PROBLEM_TEXT,
  classifyError,
  identityRequest,
  isIdentityId,
  isPrincipalRef,
  isRequestLimit,
  isSourceKey,
  principalRequest,
  retryAfterSeconds,
  sourceRequest,
} from './identity-api';

const error = (status: number) => new HttpErrorResponse({ status });

describe('identity API requests', () => {
  it('validates keys with the core controller rules', () => {
    expect(isIdentityId(ID_ALICE)).toBe(true);
    expect(isIdentityId('idv-identity:v1:short')).toBe(false);
    expect(isIdentityId('idv-identity:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')).toBe(false);
    expect(isSourceKey('ad-lab')).toBe(true);
    expect(isSourceKey('../x')).toBe(false);
    expect(isPrincipalRef({ source: 'ad-lab', type: 'ad.user', nativeId: 'S-1' })).toBe(true);
    expect(isPrincipalRef({ source: 'ad-lab', type: 'AD USER', nativeId: 'S-1' })).toBe(false);
    expect(isPrincipalRef({ source: 'ad-lab', type: 'ad.user', nativeId: '' })).toBe(false);
    expect(isPrincipalRef({ source: 'ad-lab', type: 'ad.user', nativeId: 'x'.repeat(513) })).toBe(false);
  });

  it('builds GET requests with encoded parameters', () => {
    const p = principalRequest({ source: 'k8s-lab', type: 'k8s.subject', nativeId: 'User//a&b=c+d e' });
    expect(p.url).toBe(PRINCIPAL_DETAIL_URL);
    expect(p.method).toBe('GET');
    expect(String(p.params)).toBe('source=k8s-lab&type=k8s.subject&nativeId=User%2F%2Fa%26b%3Dc%2Bd%20e');
    const i = identityRequest(ID_ALICE);
    expect(i.url).toBe(IDENTITY_DETAIL_URL);
    expect(String(i.params)).toBe(`id=${encodeURIComponent(ID_ALICE)}`);
    expect(sourceRequest('ad-lab').url).toBe('/api/v1/admin/projection/sources/ad-lab');
  });
});

describe('error classification', () => {
  it.each([
    [0, 'network'],
    [502, 'network'],
    [504, 'network'],
    [400, 'invalid-request'],
    [401, 'unauthenticated'],
    [403, 'forbidden'],
    [404, 'not-found'],
    [422, 'evaluation-refused'],
    [429, 'busy'],
    [503, 'unavailable'],
    [500, 'unexpected'],
  ])('maps %i to %s', (status, problem) => {
    expect(classifyError(error(status))).toBe(problem);
  });

  it('tells the limit on requests from the capacity to evaluate by its body alone', () => {
    const answer = (body: unknown, status = 429) => new HttpErrorResponse({ status, error: body });
    expect(classifyError(answer({ error: 'request-limit' }))).toBe('too-many-requests');
    for (const other of [null, 'request-limit', { error: 'busy' }, {}, [], { format: 'access-refusal/1', code: 'evaluation-running' }]) {
      expect(classifyError(answer(other))).toBe('busy');
    }
    expect(classifyError(answer({ error: 'request-limit' }, 503))).toBe('unavailable');
    expect(isRequestLimit(answer({ error: 'request-limit' }, 503))).toBe(false);
    expect(PROBLEM_TEXT['too-many-requests'].retryable).toBe(true);
    expect(PROBLEM_TEXT['too-many-requests'].detail).toContain('did not read this one');
  });

  it('takes a wait only from a number of seconds', () => {
    const wait = (value: string) => retryAfterSeconds(new HttpErrorResponse({ status: 429, headers: new HttpHeaders({ 'Retry-After': value }) }));
    expect([wait('12'), wait('0')]).toEqual([12, 0]);
    expect(['Tue, 29 Dec 2026 07:00:00 GMT', '-1', '1.5', '1e3', ' ', '123456'].map(wait)).toEqual([null, null, null, null, null, null]);
    expect(retryAfterSeconds(error(429))).toBeNull();
  });

  it('never presents a refused evaluation as an empty result', () => {
    expect(PROBLEM_TEXT['evaluation-refused'].detail).toContain('not an empty inventory');
    expect(PROBLEM_TEXT['evaluation-refused'].retryable).toBe(false);
    expect(PROBLEM_TEXT['not-found'].detail).toContain('does not mean that it was deleted');
    expect(PROBLEM_TEXT.busy.retryable).toBe(true);
  });

  it('treats anything else as unexpected', () => {
    expect(classifyError(new Error('x'))).toBe('unexpected');
  });
});
