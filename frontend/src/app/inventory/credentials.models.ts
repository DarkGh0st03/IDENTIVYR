/*
 * The list of the credentials as the core sends it (UIR-004, ADR-066). Nothing here is derived. The words of a closed set are
 * typed as text: one that the console does not know can arrive, and is shown as it is.
 */

export interface CredentialSource {
  source: string;
  system: string;
  reading: string;
  age: string;
  runInProgress?: true;
}

/** What was not read. Without a source and `about`, no source was read at all. */
export interface NotRead {
  source?: string;
  /** The source itself, or the type and the identifier of an object. */
  about?: string;
  reason: string;
  detail: string;
}

export interface NotReadCount {
  source: string;
  reason: string;
  count: number;
}

export interface Credential {
  source: string;
  system: string;
  type: string;
  subject: { kind: string; name: string; id: string; namespace?: string };
  observedAt: string;
  /** Only of a referenced Secret: it was not read, and may not exist. */
  secret?: { name: string; field: string; type: string };
  changedAt: string;
  passwordExpiry: string;
  accountExpiry: string;
  persistent: string;
  existence: string;
  context?: { canEnter?: boolean; tokenAutomounted?: boolean; accountDisabled?: boolean; note?: string; lastSignIn?: string };
}

export interface CredentialPage {
  format: string;
  /** Of the first page, on every page. */
  evaluatedAt: string;
  limits: string[];
  sources: CredentialSource[];
  missing: { sources: NotRead[]; objects: NotReadCount[] };
  counts: { credentials: number; matching: number };
  whyNone: string | null;
  list: string;
  entries: (Credential | NotRead)[];
  next: string | null;
}
