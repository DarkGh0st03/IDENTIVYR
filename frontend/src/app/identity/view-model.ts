import {
  CorrelationOutcome,
  EvidenceCurrency,
  IdentityRecord,
  NativeKind,
  OperatorIndication,
  PrincipalRecord,
  PrincipalRef,
} from './identity.models';

/**
 * Presentation of the identity API's vocabulary. Each label names the API's own value; the
 * explanations never turn an outcome into a stronger one, and never present an unknown or
 * unsupported state as a negative fact.
 */
export const OUTCOME_TEXT: Record<CorrelationOutcome, { label: string; explanation: string }> = {
  CONFIRMED: {
    label: 'Confirmed',
    explanation: 'A trusted, approved binding associates this principal with exactly one identity.',
  },
  CANDIDATE: {
    label: 'Candidate (not confirmed)',
    explanation: 'Only a candidate rule matches. The association is a suggestion, not a confirmation.',
  },
  AMBIGUOUS: {
    label: 'Ambiguous (not resolved)',
    explanation: 'The evidence points to more than one identity, or the identifiers disagree. Nothing is chosen.',
  },
  UNRESOLVED: {
    label: 'Unresolved',
    explanation: 'A rule applies, but its identifier evidence does not resolve to an identity.',
  },
  UNSUPPORTED: {
    label: 'Unsupported (no rule applies)',
    explanation: 'No enabled correlation rule covers this principal type. This is not a negative finding.',
  },
  NOT_APPLICABLE: {
    label: 'Not applicable',
    explanation: 'This kind of principal (for example a group) is never associated with a person.',
  },
};

export const CURRENCY_TEXT: Record<EvidenceCurrency, { label: string; explanation: string }> = {
  CONTEMPORARY: { label: 'Contemporary', explanation: 'Based on the latest complete, fresh evidence.' },
  UNCERTAIN: { label: 'Uncertain', explanation: 'Based on the latest evidence, which is qualified (see findings).' },
  UNKNOWN: {
    label: 'Current state unknown',
    explanation: 'Observed earlier; the latest evidence neither confirmed nor eligibly refuted it.',
  },
  HISTORICAL: { label: 'Historical', explanation: 'Evidence outside the current configuration: history only.' },
};

export const APPLICABILITY_TEXT: Record<string, string> = {
  CONTEMPORARY: 'Contemporary',
  UNCERTAIN: 'Uncertain',
  UNKNOWN: 'Current state unknown',
  NOT_OBSERVED_IN_COMPLETE_RUN: 'Not observed in a complete run (not proof of deletion)',
  HISTORICAL_ONLY: 'Historical only',
};

export const NATIVE_KIND_TEXT: Record<NativeKind, string> = {
  AD_USER: 'AD user account',
  AD_COMPUTER: 'AD computer account',
  AD_MANAGED_SERVICE_ACCOUNT: 'AD managed service account',
  AD_GROUP: 'AD group',
  PG_LOGIN_ROLE: 'PostgreSQL login role',
  PG_NOLOGIN_ROLE: 'PostgreSQL role without login',
  PG_PREDEFINED_ROLE: 'PostgreSQL predefined role',
  K8S_SERVICE_ACCOUNT: 'Kubernetes service account',
  K8S_USER_REFERENCE: 'Kubernetes user reference (named by a binding)',
  K8S_GROUP_REFERENCE: 'Kubernetes group reference (named by a binding)',
  K8S_SERVICE_ACCOUNT_REFERENCE: 'Kubernetes service account reference (named by a binding)',
  K8S_OTHER_REFERENCE: 'Kubernetes subject reference (named by a binding)',
};

export const OPERATOR_TEXT: Record<OperatorIndication, string> = {
  HUMAN_ASSOCIATED: 'Associated with a person',
  NON_HUMAN_BY_NATIVE_TYPE: 'Non-human by native type',
  SERVICE_INDICATED: 'Service indicated by an attribute',
  UNDETERMINED: 'Undetermined',
  NOT_APPLICABLE: 'Not applicable',
};

export function label<T extends string>(table: Record<T, string | { label: string }>, value: T | null | undefined): string {
  if (value === null || value === undefined) {
    return 'Not reported';
  }
  const entry = table[value];
  if (entry === undefined) {
    return value;
  }
  return typeof entry === 'string' ? entry : entry.label;
}

/** Reason and finding codes are shown verbatim, made readable: "no-rule-enabled" → "no rule enabled". */
export function codeText(code: string): string {
  return code.replace(/-/g, ' ');
}

export function refText(ref: PrincipalRef | null | undefined): string {
  return ref ? `${ref.source} / ${ref.type} / ${ref.nativeId}` : 'Not reported';
}

/** Route query parameters of a principal detail. */
export function principalQuery(ref: PrincipalRef): Record<string, string> {
  return { source: ref.source, type: ref.type, nativeId: ref.nativeId };
}

/* Search, filters and sorting: client-side over the bounded listing, without new requests. */

/**
 * The choices of a filter, plus the current value when the evaluation has none of it: a filter from the URL
 * stays visible as selected (with no match) instead of the field falling back to "Any" while the filter applies.
 */
export function withCurrent(choices: readonly string[], current: string): readonly string[] {
  return current === '' || choices.includes(current) ? choices : [...choices, current];
}

export function normalize(text: string | null | undefined): string {
  // NFC first: the same text typed precomposed or decomposed (é, e + U+0301) must match.
  return (text ?? '').normalize('NFC').trim().toLocaleLowerCase('en');
}

function includes(haystack: Array<string | null | undefined>, needle: string): boolean {
  return haystack.some((value) => normalize(value).includes(needle));
}

export interface IdentityFilter {
  q: string;
  outcome: string;
  finding: string;
}

/** Outcomes of an identity's associations, for filtering; "none" when it has none. */
export function identityOutcomes(identity: IdentityRecord): string[] {
  return identity.associations.length === 0 ? ['NONE'] : [...new Set(identity.associations.map((a) => a.outcome))];
}

export function filterIdentities(identities: readonly IdentityRecord[], filter: IdentityFilter): IdentityRecord[] {
  const needle = normalize(filter.q);
  return identities.filter(
    (i) =>
      (needle === '' ||
        includes([i.identityId, i.anchor.nativeId, ...i.associations.map((a) => a.principal.nativeId)], needle)) &&
      (filter.outcome === '' || identityOutcomes(i).includes(filter.outcome)) &&
      (filter.finding === '' || i.findings.includes(filter.finding)),
  );
}

export interface PrincipalFilter {
  q: string;
  source: string;
  kind: string;
  technicalClass: string;
  operator: string;
  outcome: string;
  currency: string;
  entity: string;
}

export const EMPTY_PRINCIPAL_FILTER: PrincipalFilter = {
  q: '',
  source: '',
  kind: '',
  technicalClass: '',
  operator: '',
  outcome: '',
  currency: '',
  entity: '',
};

export function filterPrincipals(principals: readonly PrincipalRecord[], filter: PrincipalFilter): PrincipalRecord[] {
  const needle = normalize(filter.q);
  return principals.filter(
    (p) =>
      (needle === '' ||
        includes(
          [
            p.ref.nativeId,
            p.ref.source,
            p.ref.type,
            p.association.identityId,
            ...p.association.identifierValues,
            p.reference?.name,
            p.reference?.namespace,
          ],
          needle,
        )) &&
      (filter.source === '' || p.ref.source === filter.source) &&
      (filter.kind === '' || p.classification.nativeKind === filter.kind) &&
      (filter.technicalClass === '' || p.classification.technicalClass === filter.technicalClass) &&
      (filter.operator === '' || p.classification.operator === filter.operator) &&
      (filter.outcome === '' || p.association.outcome === filter.outcome) &&
      (filter.currency === '' || p.association.currency === filter.currency) &&
      (filter.entity === '' || p.entityKind === filter.entity),
  );
}

export type PrincipalSort = 'api' | 'source' | 'kind' | 'outcome' | 'nativeId';

/** A stable sort: equal keys keep the API order. */
export function sortPrincipals(principals: readonly PrincipalRecord[], sort: PrincipalSort): PrincipalRecord[] {
  if (sort === 'api') {
    return [...principals];
  }
  const key = (p: PrincipalRecord): string => {
    switch (sort) {
      case 'source':
        return p.ref.source;
      case 'kind':
        return p.classification.nativeKind;
      case 'outcome':
        return p.association.outcome;
      case 'nativeId':
        return p.ref.nativeId;
    }
  };
  return principals
    .map((p, index) => ({ p, index, k: key(p) }))
    .sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : a.index - b.index))
    .map((x) => x.p);
}

/** Distinct values present in the listing, for filter choices (never a fixed list of guesses). */
export function distinct(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

/* Presentation paging over data already loaded (not server paging). */

export const PAGE_SIZE = 200;

export interface Page<T> {
  items: T[];
  page: number;
  pages: number;
  total: number;
}

export function pageOf<T>(items: readonly T[], requested: number): Page<T> {
  const pages = Math.max(1, Math.ceil(items.length / PAGE_SIZE));
  const page = Number.isInteger(requested) ? Math.min(Math.max(requested, 1), pages) : 1;
  return { items: items.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE), page, pages, total: items.length };
}

/** A query parameter as a page number; anything else is page 1. */
export function pageParam(value: string | null | undefined): number {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : 1;
}

/** The value of the input or select that raised an event (typed; no template casts). */
export function eventValue(event: Event): string {
  const target = event.target;
  return target instanceof HTMLInputElement || target instanceof HTMLSelectElement ? target.value : '';
}
