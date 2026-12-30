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

/** The answer to a search: also which part of the ledger was examined. */
export interface AuditSearchPage extends AuditEventPage {
  search: {
    /** The parameters that the core applied, without the record class. */
    filters: string[];
    recordClass: string;
    /** The last number examined, the same as nextAfter. */
    through: number;
    lastSequence: number;
    /** Whether that was the end of the ledger. */
    complete: boolean;
    /** Only of a search for who looked at something: the readings that can be of it, named with a key that the core does not have. */
    otherKeys?: number;
    /** The same: the readings of one object that do not say which one. */
    unnamed?: number;
  };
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
