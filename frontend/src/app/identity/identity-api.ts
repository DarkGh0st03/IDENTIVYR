import { HttpErrorResponse, HttpParameterCodec, HttpParams, HttpResourceRequest } from '@angular/common/http';
import { PrincipalRef } from './identity.models';

/** Read-only endpoints of the core (M1.4b projection, M1.4c identity). Every call is a GET. */
export const IDENTITY_SUMMARY_URL = '/api/v1/admin/identity/summary';
export const IDENTITY_INVENTORY_URL = '/api/v1/admin/identity/inventory';
export const IDENTITY_DETAIL_URL = '/api/v1/admin/identity/identity';
export const PRINCIPAL_DETAIL_URL = '/api/v1/admin/identity/principal';
export const PROJECTION_SOURCES_URL = '/api/v1/admin/projection/sources';

/* The same input rules as the core's IdentityController, so a malformed URL never reaches the API. */
const SOURCE = /^[a-z][a-z0-9-]{0,62}$/;
const TYPE = /^[a-z0-9][a-z0-9.-]{0,62}$/;
const MAX_NATIVE_ID = 512;
const IDENTITY_ID = /^idv-identity:v1:[a-z2-7]{32}$/;

export function isSourceKey(value: string | null | undefined): value is string {
  return typeof value === 'string' && SOURCE.test(value);
}

export function isPrincipalRef(ref: Partial<PrincipalRef> | null | undefined): ref is PrincipalRef {
  return (
    !!ref &&
    isSourceKey(ref.source) &&
    typeof ref.type === 'string' &&
    TYPE.test(ref.type) &&
    typeof ref.nativeId === 'string' &&
    ref.nativeId.length > 0 &&
    ref.nativeId.length <= MAX_NATIVE_ID
  );
}

export function isIdentityId(value: string | null | undefined): value is string {
  return typeof value === 'string' && IDENTITY_ID.test(value);
}

/**
 * Encodes every reserved character. Angular's default codec leaves "+" and "=" as they are, and a
 * server decodes "+" in a query as a space, so a native identifier containing "+" would name a
 * different principal.
 */
export const STRICT_CODEC: HttpParameterCodec = {
  encodeKey: (key) => encodeURIComponent(key),
  encodeValue: (value) => encodeURIComponent(value),
  decodeKey: (key) => decodeURIComponent(key),
  decodeValue: (value) => decodeURIComponent(value),
};

const params = () => new HttpParams({ encoder: STRICT_CODEC });

/** Request for one identity; parameters are encoded by HttpParams, never concatenated. */
export function identityRequest(id: string): HttpResourceRequest {
  return { url: IDENTITY_DETAIL_URL, method: 'GET', params: params().set('id', id) };
}

export function principalRequest(ref: PrincipalRef): HttpResourceRequest {
  return {
    url: PRINCIPAL_DETAIL_URL,
    method: 'GET',
    params: params().set('source', ref.source).set('type', ref.type).set('nativeId', ref.nativeId),
  };
}

export function sourceRequest(source: string): HttpResourceRequest {
  return { url: `${PROJECTION_SOURCES_URL}/${encodeURIComponent(source)}`, method: 'GET' };
}

/** What a failed request means for the reader. Admin API errors carry a status only. */
export type ApiProblem =
  | 'unauthenticated'
  | 'forbidden'
  | 'not-found'
  | 'invalid-request'
  | 'evaluation-refused'
  | 'busy'
  | 'too-many-requests'
  | 'unavailable'
  | 'network'
  | 'unexpected';

export function classifyError(error: unknown): ApiProblem {
  if (!(error instanceof HttpErrorResponse)) {
    return 'unexpected';
  }
  switch (error.status) {
    case 0:
    case 502:
    case 504:
      // No answer from the core: the request did not leave the browser (0), or a gateway in front of the core
      // (the dev server's proxy, a reverse proxy) received no valid answer from it (502, 504).
      return 'network';
    case 400:
      return 'invalid-request';
    case 401:
      return 'unauthenticated';
    case 403:
      return 'forbidden';
    case 404:
      return 'not-found';
    case 422:
      return 'evaluation-refused';
    case 429:
      return isRequestLimit(error) ? 'too-many-requests' : 'busy';
    case 503:
      return 'unavailable';
    default:
      return 'unexpected';
  }
}

/** A 429 of the limit on requests, and not of the capacity to evaluate: only the first has this body. */
export function isRequestLimit(error: unknown): boolean {
  const body: unknown = error instanceof HttpErrorResponse && error.status === 429 ? error.error : null;
  return typeof body === 'object' && body !== null && 'error' in body && body.error === 'request-limit';
}

/** The seconds of a Retry-After header, or null if there is none in that form. */
export function retryAfterSeconds(error: unknown): number | null {
  const value = error instanceof HttpErrorResponse ? error.headers.get('Retry-After') : null;
  return value !== null && /^\d{1,5}$/.test(value) ? Number(value) : null;
}

export interface ProblemText {
  title: string;
  detail: string;
  /** Whether asking again can help; retries are always manual. */
  retryable: boolean;
}

/** For an account with no role in the core: no page would show it anything, not even its session. */
export const NO_ROLE_TEXT: ProblemText = {
  title: 'No role in the core (403)',
  detail: 'This account is signed in, but it has no role in the core. Who administers the accounts can give it one: then sign out and in again.',
  retryable: false,
};

export const PROBLEM_TEXT: Record<ApiProblem, ProblemText> = {
  unauthenticated: {
    title: 'Session not accepted (401)',
    detail: 'The core API rejected the access token. Sign in again.',
    retryable: false,
  },
  forbidden: {
    title: 'Not permitted (403)',
    detail: 'This account is signed in, but its roles do not give it this page. The page Session shows them.',
    retryable: false,
  },
  'not-found': {
    title: 'Not in the current evaluation (404)',
    detail:
      'The current evaluation has no such item. This does not mean that it was deleted: it may be outside the evaluated sources or no longer observed.',
    retryable: false,
  },
  'invalid-request': {
    title: 'Invalid request (400)',
    detail: 'The address does not identify a valid item.',
    retryable: false,
  },
  'evaluation-refused': {
    title: 'Evaluation refused: limit reached (422)',
    detail:
      'The evaluation would exceed a configured bound (for example the listing limit), so the core refused it as a whole. Nothing is missing from a partial result: no result was produced. This is not an empty inventory.',
    retryable: false,
  },
  busy: {
    title: 'Evaluation capacity in use (429)',
    detail: 'Other evaluations are running. Wait a moment, then retry.',
    retryable: true,
  },
  'too-many-requests': {
    title: 'Too many requests (429)',
    detail:
      'More requests came from this account or this address than the core takes in a short time, so it did not read this one. Nothing was concluded, and you are still signed in.',
    retryable: true,
  },
  unavailable: {
    title: 'Evaluation unavailable (503)',
    detail:
      'The projection could not be read, or the identity configuration does not match the projected sources. Nothing was concluded.',
    retryable: true,
  },
  network: {
    title: 'Core API not reachable',
    detail:
      'The request did not reach the core API, or a gateway in front of it received no answer from the core. Nothing was concluded.',
    retryable: true,
  },
  unexpected: {
    title: 'Unexpected error',
    detail: 'The response had a status the console does not expect. Nothing was concluded.',
    retryable: true,
  },
};
