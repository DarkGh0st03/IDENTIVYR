/** One audit event of the ledger, every field as hashed (LedgerController). */
export interface AuditEvent {
  sequence: number;
  eventId: string;
  recordClass: string;
  eventType: string;
  schemaVersion: number;
  occurredAt: string;
  actorType: string;
  actorId: string;
  correlationId: string;
  sourceComponent: string;
  sourceChannel: string;
  targetType: string | null;
  targetId: string | null;
  outcome: string;
  /** Canonical JSON text. */
  payload: string;
  relatedEventIds: string[];
  hashVersion: number;
  prevHash: string;
  hash: string;
}

export interface AuditEventPage {
  events: AuditEvent[];
  nextAfter: number;
}

export interface LedgerVerification {
  status: string;
  hashVersion: number;
  verifiedAt: string;
  eventCount: number;
  lastSequence: number;
  /** null when the last record is malformed. */
  lastHash: string | null;
  headSequence: number;
  headHash: string;
  checkpoint: string;
  /** At most 100; totalFindings counts them all. */
  findings: { kind: string; sequence: number; detail: string }[];
  totalFindings: number;
  limitations: string[];
}

/** A position of the chain that someone wrote down outside the database. */
export interface Checkpoint {
  sequence: number;
  hash: string;
}
