import { visible } from '../access/access-text';
import { problemText, reasonMeaning, textOf } from '../governance/governance-text';
import { countOf } from './owners-api';
import { OwnedIdentity, OwnerRegister } from './owners.models';

export const TYPE_TEXT: Readonly<Record<string, string>> = {
  'ad.computer': 'Directory computer or managed account',
  'ad.user': 'Directory user',
  'k8s.service-account': 'Kubernetes service account',
  'pg.role': 'PostgreSQL role',
};

export const NATURE_TEXT: Readonly<Record<string, string>> = {
  'non-human': 'Not a person, by its type',
  'service-indicated': 'A service name on the account indicates a program',
  'service-not-known': 'Whether a program uses it was not observed',
  'not-known': 'A person or a program can use it: which is not known',
};

export const OUTCOME_TEXT: Readonly<Record<string, string>> = {
  violation: 'Violation',
  compliant: 'Compliant',
  absent: 'Not observed',
  'not-applicable': 'Rule does not apply',
  'not-evaluable': 'Not evaluable',
  'not-judged': 'Not judged',
};

export const OWNER_TEXT: Readonly<Record<string, string>> = { declared: 'Somebody is declared', 'not-declared': 'Nobody is declared' };

/** What an outcome does not say by itself. */
const OUTCOME_NOTE: Readonly<Record<string, string>> = {
  'not-evaluable': 'It is not known whether it has a valid owner.',
  'not-judged': 'The declarations switch the rule off.',
};
export const outcomeNote = (outcome: string) => (Object.hasOwn(OUTCOME_NOTE, outcome) ? OUTCOME_NOTE[outcome] : '');

export const outcomeOf = (i: OwnedIdentity) => i.outcome ?? 'not-judged';

/** What is wrong, in the words of the finding of the same violation. */
export function violationText(i: OwnedIdentity): string {
  return i.problem === null ? '' : visible(problemText(i.declaredPerson === null ? 'no-valid-owner' : 'personal-role-without-person', i.problem));
}

/** Of a list of reasons, each a code and sometimes where: its meaning, the code and the place. */
export function reasonParts(reason: string): { meaning: string | null; code: string; place: string } {
  const end = reason.indexOf(' ');
  const code = end < 0 ? reason : reason.slice(0, end);
  return { meaning: reasonMeaning(code), code: visible(code), place: end < 0 ? '' : visible(reason.slice(end + 1)) };
}

const OBSERVATION_TEXT: Readonly<Record<string, string>> = {
  current: 'Observed',
  qualified: 'Observed, with reservations',
  unknown: 'Observed once: whether it is still there is not known',
  'not-observed': 'A later complete reading did not have it',
  'out-of-scope': 'No longer in what is read',
};
const AGE_TEXT: Readonly<Record<string, string>> = { fresh: '', stale: 'old', undetermined: 'it is not known how old' };

export function observationText(i: OwnedIdentity): string {
  const age = textOf(AGE_TEXT, i.age);
  return `${textOf(OBSERVATION_TEXT, i.observation)}. Last seen at ${i.lastObserved}${age === '' ? '' : ` (${age})`}`;
}

/** The standing, what weighs most first. A word that is not here is not good news. */
const STANDING_ORDER = ['not-of-the-last-evaluation', 'later-attempt-not-recorded', 'later-attempts-not-known', 'sources-changed-since', 'current'];

export function standingsOf(r: OwnerRegister): string[] {
  const known = STANDING_ORDER.filter((s) => r.standing.includes(s));
  return [...r.standing.filter((s) => !STANDING_ORDER.includes(s)), ...known];
}

export const isPresent = (r: OwnerRegister) => r.standing.length === 1 && r.standing[0] === 'current';

const WITHOUT_TEXT: Readonly<Record<string, string>> = {
  'account-without-service-indication': 'the directory user is there without a service name, so the rule does not look at it',
  'name-not-observed': 'not found, but an object of that type was observed without its name and can be this one',
  'source-not-completely-read': 'not found, and the source was not read completely',
  'not-in-the-perimeter-read': 'not in what is read. It can exist outside it, or the name can be misspelt',
};
export const withoutText = (reason: string) => textOf(WITHOUT_TEXT, reason);

/** The whole register, by type: one line each, with the outcomes that it has. */
export function countLines(counts: OwnerRegister['counts']): { type: string; total: number; outcomes: string }[] {
  return Object.keys(counts).sort().map((type) => ({
    type,
    total: countOf(counts, type, ''),
    outcomes: Object.entries(counts[type]).map(([o, n]) => `${visible(textOf(OUTCOME_TEXT, o))}: ${n}`).join(', '),
  }));
}
