import { visible } from '../access/access-text';
import { textOf } from '../governance/governance-text';
import { Credential, CredentialPage, NotRead } from './credentials.models';
import { CredentialFilter, expiryOf } from './credentials-api';

export const SYSTEM_TEXT: Readonly<Record<string, string>> = { directory: 'Active Directory', kubernetes: 'Kubernetes', postgresql: 'PostgreSQL' };

/** Short enough for a cell and for a filter. What each means is in WORD_MEANING. */
export const EXPIRY_TEXT: Readonly<Record<string, string>> = {
  expires: 'Expires',
  expired: 'Expired',
  'expired-no-date': 'Expired, no date given',
  'change-at-next-sign-in': 'To be changed at the next sign-in',
  'no-expiry': 'Does not expire',
  'no-expiry-set': 'No expiry is set',
  'not-set': 'No date is recorded',
  'not-observed': 'Not observed',
};

export const PERSISTENT_TEXT: Readonly<Record<string, string>> = {
  yes: 'Stays the same',
  no: 'Has to change',
  'rotation-delegated': 'The account changes it by itself',
  'not-observed': 'Not observed',
};

/** The explanation of a word, in the order in which they are read. Those of the entries on the page are shown with it. */
export const WORD_MEANING: Readonly<Record<string, string>> = {
  Expires: 'The date was after the time of this list.',
  Expired: 'The date was before the time of this list. The password can have been changed after the source was read.',
  'Expired, no date given': 'The source says that it has always been expired.',
  'To be changed at the next sign-in': 'Who signs in has to choose another password. That is not the same as expired.',
  'Does not expire': 'The source says so. That is a fact about its setting, not a judgement.',
  'No expiry is set': 'The source has no date for it. A password, if there is one, does not expire: whether there is one is not known.',
  'No date is recorded': 'The source was read and has no date. This does not mean that there is no password.',
  'Not observed': 'It was not read, or it cannot be read in this system. Nothing is known: it does not mean "no".',
  'Stays the same': 'As far as the source says, nothing makes this password change. That is a fact, not a judgement.',
  'Has to change': 'The password has an end. This does not prove that it was ever changed.',
  'The account changes it by itself': 'A computer or a managed account renews its own password. How often is not observed.',
};

export function expiryText(value: string): string {
  const { word, at } = expiryOf(value);
  return at === null ? textOf(EXPIRY_TEXT, word) : `${textOf(EXPIRY_TEXT, word)} ${at}`;
}

/** Why the end of an account is not observed, where no reading can give one. */
export function accountExpiryText(c: Credential): string {
  return c.accountExpiry === 'not-observed' && c.system === 'postgresql' ? 'PostgreSQL has none' : expiryText(c.accountExpiry);
}

export function changedText(value: string): string {
  return /^\d/.test(value) ? value : textOf(EXPIRY_TEXT, value);
}

/** Whether the credential exists. Never that it does not: no source says so. */
export function existenceText(value: string): string {
  return value === 'yes' ? 'It exists' : value === 'not-observed' ? 'Whether it exists is not known' : visible(value);
}

const FIELD_TEXT: Readonly<Record<string, string>> = { secrets: 'secrets', imagePullSecrets: 'to pull images' };
export const secretField = (field: string) => visible(textOf(FIELD_TEXT, field));

/** What else was read of the account, one line each. */
export function contextLines(c: Credential): string[] {
  const { canEnter, tokenAutomounted, accountDisabled, lastSignIn, note } = c.context ?? {};
  return [
    ...(canEnter === undefined ? [] : [canEnter ? 'The role can log in' : 'The role cannot log in']),
    ...(accountDisabled === undefined ? [] : [accountDisabled ? 'The account is disabled' : 'The account is enabled']),
    ...(tokenAutomounted === undefined ? [] : [tokenAutomounted ? 'Its pods get a token unless they refuse it' : 'Its pods get no token unless they ask for it']),
    ...(lastSignIn === undefined ? [] : [
      lastSignIn === 'never' ? 'No sign-in is recorded' : lastSignIn === 'not-observed' ? 'The last sign-in was not observed' : `Last sign-in about ${visible(lastSignIn)}`,
    ]),
    ...(note === undefined ? [] : [`The core says: ${visible(note)}`]),
  ];
}

/** The words of the entries of a page that have an explanation. */
export function wordsOf(entries: readonly Credential[]): [string, string][] {
  const said = new Set(entries.flatMap((c) => c.type === 'referenced-secret' ? ['Not observed'] : [
    ...[c.passwordExpiry, c.accountExpiry, c.changedAt].map((v) => EXPIRY_TEXT[expiryOf(v).word]), PERSISTENT_TEXT[c.persistent],
  ]));
  return Object.entries(WORD_MEANING).filter(([word]) => said.has(word));
}

const NOT_READ_TEXT: Readonly<Record<string, string>> = {
  'no-source-read': 'No source that this list covers was read.',
  'source-not-complete': 'It was not read completely. Credentials can be missing from the list.',
  'source-never-read': 'It was never read. None of its credentials is in the list.',
  'source-not-covered': 'This list does not cover systems of this kind. Whatever credentials it holds are not in the list.',
  'ad-dates-not-collected':
    'No date of its accounts was read, so none of them is in the list. The collection of the dates is off, the reading is from an older connector, or the account of the connector may not read them.',
  'pg-role-not-read': 'Roles that something names, and that were not read themselves.',
  'k8s-service-account-not-read': 'Service accounts that something names, and that were not read themselves.',
  'k8s-references-unreadable': 'Service accounts whose list of Secrets could not be read.',
  'ad-account-not-read': 'Accounts that something names, and that were not read themselves.',
};

export function notReadMeaning(reason: string): string | null {
  return Object.hasOwn(NOT_READ_TEXT, reason) ? NOT_READ_TEXT[reason] : null;
}

export const READING_TEXT: Readonly<Record<string, string>> = { complete: 'Read completely', 'not-complete': 'Not read completely', 'never-read': 'Never read' };
export const AGE_TEXT: Readonly<Record<string, string>> = {
  fresh: 'recent',
  stale: 'older than its freshness threshold',
  'never-observed': 'some of it was never observed',
  undetermined: 'it is not known how old',
};

/** Why an object has no entry. Never that it has no credential. */
const WHY_NONE_TEXT: Readonly<Record<string, string>> = {
  'no-row-for-this-type': 'This list has no entry for objects of this type.',
  'not-read': 'The object was not read, or what it refers to could not be read.',
  'dates-not-collected': 'No date was read for the accounts of this directory, and without dates none of them has an entry.',
  'source-not-completely-read': 'Its source was not read completely, and the object is not in what was read.',
  'names-no-secret-or-not-observed':
    'The service account names no Secret, or the last reading did not have it. A token that is asked for when it is needed is never in this list.',
  'not-observed': 'The last reading of its source did not have this object.',
};

export function whyNoneText(code: string): string {
  return Object.hasOwn(WHY_NONE_TEXT, code) ? WHY_NONE_TEXT[code] : `The core gives a reason that this console does not know: ${visible(code)}.`;
}

/** Whether something can be missing from the list, or is old. */
export function isPartial(d: CredentialPage): boolean {
  return d.missing.sources.length > 0 || d.missing.objects.length > 0 || d.sources.some((s) => s.reading !== 'complete' || s.age !== 'fresh');
}

/** For which filters a list is, in words. */
export function filterText(f: CredentialFilter): string {
  const said = [
    f.source && `source ${visible(f.source)}`,
    f.system && `system ${textOf(SYSTEM_TEXT, f.system)}`,
    f.passwordExpiry && `password: ${textOf(EXPIRY_TEXT, f.passwordExpiry)}`,
    f.accountExpiry && `account: ${textOf(EXPIRY_TEXT, f.accountExpiry)}`,
    f.persistent && `persistence: ${textOf(PERSISTENT_TEXT, f.persistent)}`,
  ].filter((t) => t !== '');
  return said.length === 0 ? 'every source, no filter' : said.join('; ');
}

/** An object of the list of what was not read: its type and identifier, which can hold a slash itself. */
export function aboutRef(m: NotRead): { source: string; type: string; nativeId: string } | null {
  const slash = (m.about ?? '').indexOf('/');
  return m.source !== undefined && m.about !== undefined && slash > 0 ? { source: m.source, type: m.about.slice(0, slash), nativeId: m.about.slice(slash + 1) } : null;
}
