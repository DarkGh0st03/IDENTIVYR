import { AccessCurrency, AccessOutcome, RowAccessEvaluation, RowPart } from './access.models';
import { VerdictText } from './access-text';

export const ROWS_DOMAIN = 'postgresql-rows';
export const ROWS_FORMAT = 'row-access-evaluation/1';
/** The name under which an answer says that it rests on what the question supposed about the login. */
export const LOGIN_KEY = 'postgresql-login';

/** The statements that can be asked about, in words, and the privilege on the relation each needs. */
export const COMMANDS: Readonly<Record<string, { label: string; does: string; privilege: string }>> = {
  READ_ROWS: { label: 'Read rows', does: 'read every row of this relation', privilege: 'SELECT' },
  INSERT_ROWS: { label: 'Insert rows', does: 'insert rows into this relation', privilege: 'INSERT' },
  UPDATE_ROWS: { label: 'Update rows', does: 'update every row of this relation', privilege: 'UPDATE' },
  DELETE_ROWS: { label: 'Delete rows', does: 'delete every row of this relation', privilege: 'DELETE' },
};

/** What a question may suppose about the login: `choice` in the form, `if` beside an answer. */
export const LOGINS: Readonly<Record<string, { choice: string; if: string }>> = {
  'admitted-with-password': { choice: 'The server admits the login, with a password', if: 'the server admits the login with a password' },
  'admitted-without-password': {
    choice: 'The server admits the login, without a password (a certificate, for example)',
    if: 'the server admits the login without a password',
  },
};

const known = <T>(texts: Readonly<Record<string, T>>, key: unknown): T | null => (typeof key === 'string' && Object.hasOwn(texts, key) ? texts[key] : null);

export const commandText = (command: unknown) => known(COMMANDS, command);
export const loginText = (login: unknown) => known(LOGINS, login);

export type LayerName = keyof RowAccessEvaluation['layers'];

/** The layers in the order in which they are shown, each as the question it answers. */
export const ROW_LAYERS: readonly { name: LayerName; title: string }[] = [
  { name: 'privileges', title: 'Privileges: may the role run the statement on this relation?' },
  { name: 'rowSecurity', title: 'Row security: does it leave the rows to the role?' },
  { name: 'login', title: 'Login: can the role log in to the database?' },
];

/** Which layer a cause of a denial speaks of. A cause that is not here is shown, and compared with nothing. */
export function layerOfCause(code: string): LayerName | null {
  if (code === 'privilege-not-held') {
    return 'privileges';
  }
  return code === 'no-policy-lets-a-row-through' ? 'rowSecurity' : LOGIN_CAUSES.has(code) ? 'login' : null;
}

/**
 * Whether a cause denies whatever is supposed about the login. The core names the hypothesis on every denial made under one,
 * also where the login has nothing to do with it. Only an expired password depends on it: a login without one is not refused for that.
 */
const holdsAnyway = (code: string) => layerOfCause(code) !== null && code !== 'password-expired';

const LOGIN_CAUSES: ReadonlySet<string> = new Set([
  'role-cannot-log-in',
  'role-connection-limit-is-zero',
  'password-expired',
  'database-takes-no-connection',
  'database-is-invalid',
  'database-connection-limit-is-zero',
]);

/** An outcome with its currency, in words and with a sign: never by colour alone. null: not a combination of the format. */
export function outcomeText(outcome: AccessOutcome, currency: AccessCurrency | null): Pick<VerdictText, 'tone' | 'symbol' | 'title'> | null {
  switch (`${outcome}/${currency}`) {
    case 'CONFIRMED/CONTEMPORARY':
      return { tone: 'confirmed', symbol: '✓', title: 'Confirmed' };
    case 'CONFIRMED/UNCERTAIN':
      return { tone: 'confirmed', symbol: '✓?', title: 'Confirmed, with reservations' };
    case 'DENIED/CONTEMPORARY':
      return { tone: 'denied', symbol: '✕', title: 'Denied' };
    case 'DENIED/UNCERTAIN':
      return { tone: 'denied', symbol: '✕?', title: 'Denied, with reservations' };
    case 'UNKNOWN/null':
      return { tone: 'unknown', symbol: '?', title: 'Not determinable' };
    default:
      return null;
  }
}

const sameList = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((v) => b.includes(v));
const sameWhereShared = (a: Record<string, string>, b: Record<string, string>) => Object.entries(a).every(([k, v]) => !Object.hasOwn(b, k) || b[k] === v);

/** What follows from the three layers: all are needed, so one denial is enough and nothing but three confirmations is (ADR-049 §10). */
function composed(layers: readonly RowPart[]): Pick<RowPart, 'outcome' | 'currency' | 'definitive' | 'conditionalOn'> {
  const denied = layers.filter((l) => l.outcome === 'DENIED');
  if (denied.length === 0 && layers.some((l) => l.outcome !== 'CONFIRMED')) {
    return { outcome: 'UNKNOWN', currency: null, definitive: false, conditionalOn: [] };
  }
  const deciding = denied.length > 0 ? denied : layers;
  const now = denied.length > 0 ? denied.some((l) => l.definitive) : layers.every((l) => l.currency === 'CONTEMPORARY');
  return {
    outcome: denied.length > 0 ? 'DENIED' : 'CONFIRMED',
    currency: now ? 'CONTEMPORARY' : 'UNCERTAIN',
    definitive: now,
    conditionalOn: [...new Set(deciding.flatMap((l) => l.conditionalOn))],
  };
}

/**
 * Where the parts of an answer disagree. The page shows no verdict then: nobody could tell which part is right. It compares
 * what the answer itself says and judges no access: a core that is wrong everywhere in the same way is not found.
 */
export function contradictions(a: RowAccessEvaluation): string[] {
  const out: string[] = [];
  const layers = ROW_LAYERS.map((l) => a.layers[l.name]);
  const { login } = a.question.hypotheses;
  const whole = composed(layers);
  if (a.outcome !== whole.outcome || a.currency !== whole.currency || a.definitive !== whole.definitive || !sameList(a.conditionalOn, whole.conditionalOn)) {
    out.push('The outcome is not the one that follows from the three layers.');
  }
  if ([...layers, ...a.privileges].some((p) => outcomeText(p.outcome, p.currency) === null || (p.definitive && p.currency !== 'CONTEMPORARY'))) {
    out.push('A part has an outcome that does not go with its currency.');
  }
  if (a.layers.login.outcome === 'CONFIRMED' && (login === null || !a.layers.login.conditionalOn.includes(LOGIN_KEY))) {
    out.push('The login is confirmed, although nobody can observe that: it can only be supposed.');
  }
  if (layers.some((l) => (l.provenance.assumptions[LOGIN_KEY] ?? null) !== login)) {
    out.push('A layer was evaluated with another hypothesis about the login than the question.');
  }
  const [first, ...others] = layers.map((l) => l.provenance);
  if (others.some((p) => p.evaluatedAt !== first.evaluatedAt || p.configurationDigest !== first.configurationDigest) ||
    layers.some((l) => layers.some((m) => !sameWhereShared(l.provenance.epochs, m.provenance.epochs) || !sameWhereShared(l.provenance.domain, m.provenance.domain)))) {
    out.push('The layers were not evaluated together, on the same data.');
  }
  const held = a.privileges.map((p) => p.outcome);
  const l1 = a.layers.privileges.outcome;
  if ((l1 === 'CONFIRMED') !== held.every((o) => o === 'CONFIRMED') || (l1 === 'DENIED' && !held.includes('DENIED'))) {
    out.push('The layer of the privileges does not agree with the three privileges.');
  }
  const command = commandText(a.question.request['command']);
  if (command !== null && a.privileges[2].privilege !== command.privilege) {
    out.push('The privilege on the relation is not the one that the statement needs.');
  }
  if ((a.outcome === 'DENIED') !== (a.causes.length > 0)) {
    out.push(a.outcome === 'DENIED' ? 'It is denied, and no cause is given.' : 'It gives a cause of a denial, and it is not denied.');
  } else if (a.causes.some((c) => { const l = layerOfCause(c.code); return l !== null && a.layers[l].outcome !== 'DENIED'; })) {
    out.push('It gives a cause of a denial for a layer that does not deny.');
  }
  return out;
}

/** The text of the whole answer. It never says more than the answer: a confirmation is always about a supposed login. */
export function rowVerdict(a: RowAccessEvaluation): VerdictText {
  const text = outcomeText(a.outcome, a.currency);
  if (text === null || contradictions(a).length > 0) {
    return { tone: 'unrecognised', symbol: '!', title: 'The answer contradicts itself', explanation: 'Its parts do not agree, so conclude nothing from it.' };
  }
  const command = commandText(a.question.request['command']);
  const does = command?.does ?? 'run this statement';
  if (a.outcome === 'CONFIRMED') {
    const login = loginText(a.question.hypotheses['login']);
    return {
      ...text,
      title: `${text.title}, if the login is admitted as supposed`,
      explanation: `The role can ${does}, if ${login?.if ?? 'the login is as supposed'}. Nobody observed that it does.`,
    };
  }
  if (a.outcome === 'DENIED') {
    // Row security hides rows without an error: only an INSERT fails. That the server gets that far takes the login and the privileges.
    const hidden = (c: { code: string }) => c.code === 'no-policy-lets-a-row-through';
    const mayBeSilent = a.causes.some(hidden) && a.question.request['command'] !== 'INSERT_ROWS';
    return {
      ...text,
      title: a.conditionalOn.length > 0 && !a.causes.some((c) => holdsAnyway(c.code)) ? `${text.title} (under a hypothesis)` : text.title,
      explanation: !mayBeSilent
        ? 'The server refuses this, for the causes below.'
        : !a.causes.every(hidden)
        ? // A session that begins as another role may have the privileges that this one lacks, and then it is no error either.
          'The role reaches no row, for the causes below. The server refuses the statement, or gives no error and finds no row.'
        : a.layers.privileges.outcome === 'CONFIRMED' && a.layers.login.outcome === 'CONFIRMED'
          ? 'The server accepts the statement and gives no error, but it finds no row. A setting that is not observed could make it refuse instead.'
          : 'No row is let through for this role. If the server admits the login and the statement, it gives no error and finds no row.',
    };
  }
  return { ...text, explanation: 'The evaluator cannot tell whether the role can do this. It may or may not.' };
}
