import { HttpParams, HttpResourceRequest } from '@angular/common/http';
import { AuditEvent, AuditEventPage, Checkpoint, LedgerVerification } from './audit.models';

/** The ledger's read API (M0.3). Every call is a GET, and the core records each one as an event. */
export const AUDIT_EVENTS_URL = '/api/v1/admin/audit-events';
export const LEDGER_VERIFICATION_URL = '/api/v1/admin/ledger/verification';
export const PAGE_SIZE = 50;

/** An event number as the address carries it, or null. Nothing beyond what a number holds exactly. */
export function eventNumber(value: string): number | null {
  const parsed = /^\d{1,16}$/.test(value) ? Number(value) : NaN;
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function auditRequest(after: number): HttpResourceRequest {
  return { url: AUDIT_EVENTS_URL, method: 'GET', params: new HttpParams().set('after', after).set('limit', PAGE_SIZE) };
}

export function verificationRequest(checkpoint: Checkpoint | null): HttpResourceRequest {
  const params = new HttpParams();
  return {
    url: LEDGER_VERIFICATION_URL,
    method: 'GET',
    params: checkpoint === null ? params : params.set('checkpointSequence', checkpoint.sequence).set('checkpointHash', checkpoint.hash),
  };
}

/** The two parts of a checkpoint as typed: both empty means none. */
export function readCheckpoint(sequence: string, hash: string): Checkpoint | null | 'invalid' {
  const [n, h] = [sequence.trim(), hash.trim()];
  if (n === '' && h === '') {
    return null;
  }
  const number = eventNumber(n);
  return number !== null && number > 0 && /^[0-9a-f]{64}$/.test(h) ? { sequence: number, hash: h } : 'invalid';
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

const TEXTS = [
  'eventId', 'eventType', 'occurredAt', 'actorType', 'actorId', 'correlationId', 'sourceComponent', 'sourceChannel', 'outcome', 'payload', 'prevHash', 'hash',
];
const isText = (value: unknown): value is string => typeof value === 'string';

function isEvent(value: unknown, recordClass: string): value is AuditEvent {
  return (
    isObject(value) && value['recordClass'] === recordClass && ['sequence', 'schemaVersion', 'hashVersion'].every((key) => Number.isSafeInteger(value[key])) &&
    TEXTS.every((key) => isText(value[key])) &&
    ['targetType', 'targetId'].every((key) => value[key] === null || isText(value[key])) &&
    Array.isArray(value['relatedEventIds']) && value['relatedEventIds'].every(isText)
  );
}

/** Whether a value has the form of a page with complete events of one class. What they answer is for the caller to check. */
export function isEventPage(value: unknown, recordClass: string): value is AuditEventPage {
  return (
    isObject(value) && Array.isArray(value['events']) && value['events'].length <= PAGE_SIZE && value['events'].every((e) => isEvent(e, recordClass)) &&
    Number.isSafeInteger(value['nextAfter'])
  );
}

/** Whether a value is the page that was asked for: complete events, each later than the one before and than `after`, up to `nextAfter`. */
export function isAuditPage(value: unknown, after: number): value is AuditEventPage {
  if (!isEventPage(value, 'AUDIT') || 'search' in value) {
    return false;
  }
  const numbers = [after, ...value.events.map((e) => e.sequence)];
  return numbers.every((n, i) => i === 0 || n > numbers[i - 1]) && value.nextAfter === numbers.at(-1);
}

export function isVerification(value: unknown): value is LedgerVerification {
  return (
    isObject(value) &&
    ['status', 'checkpoint', 'verifiedAt', 'headHash'].every((key) => isText(value[key])) && (value['lastHash'] === null || isText(value['lastHash'])) &&
    ['eventCount', 'lastSequence', 'headSequence', 'totalFindings'].every((key) => Number.isSafeInteger(value[key])) &&
    Array.isArray(value['findings']) && value['findings'].every((f) => isObject(f) && Number.isSafeInteger(f['sequence']) && isText(f['kind']) && isText(f['detail'])) &&
    Array.isArray(value['limitations']) && value['limitations'].every(isText)
  );
}
