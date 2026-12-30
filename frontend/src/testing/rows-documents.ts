/*
 * Answers about the rows of a PostgreSQL relation (FR-046), WRITTEN BY HAND from the proposed contract of the API of 24 December
 * 2026 and from the evaluator (M2-7). They are not recordings.
 */
import { AccessDomain, AccessProvenance, CodedDetail, EntityRef, RowAccessEvaluation, RowPart, RowPrivilege } from '../app/access/access.models';

const SOURCE = 'pg-finance';
const AT = '2026-12-24T05:00:00Z';
const ROLE: EntityRef = { source: SOURCE, type: 'pg.role', nativeId: '16400' };
export const RELATION: EntityRef = { source: SOURCE, type: 'pg.relation', nativeId: 'schema:finance.ledger/16384.17000' };
const DATABASE: EntityRef = { source: SOURCE, type: 'pg.database', nativeId: '16384' };
const SCHEMA: EntityRef = { source: SOURCE, type: 'pg.schema', nativeId: 'database:finance/16384.16500' };

export type Login = 'admitted-with-password' | 'admitted-without-password' | null;
const LAYERS = { L1: 'postgresql-row-privileges', L2: 'postgresql-row-security', L3: 'postgresql-login' } as const;

const provenance = (evaluator: string, login: Login): AccessProvenance => ({
  evaluatedAt: AT, configurationDigest: 'c'.repeat(64), epochs: { [SOURCE]: 'e1' }, evaluator, evaluatorVersion: '1',
  domain: { 'role-and-database-settings': 'none that takes an access away' },
  assumptions: login === null ? {} : { 'postgresql-login': login },
});
const digests = (n: string) => ({ semantic: `s-${n}`, content: `t-${n}`, context: `x-${n}` });
const step = (name: string, to: EntityRef, kind: 'DECLARATION' | 'ASSUMPTION' = 'DECLARATION') => ({
  kind, name, from: ROLE, to, applicability: kind === 'ASSUMPTION' ? null : 'CONTEMPORARY' as const, findings: [], run: kind === 'ASSUMPTION' ? null : 'run-1',
  observation: kind === 'ASSUMPTION' ? null : 'obs-1',
});

type Decided = { outcome: 'CONFIRMED' | 'DENIED' | 'UNKNOWN'; reasons?: CodedDetail[]; residual?: CodedDetail[] };

function part(layer: 'L1' | 'L2' | 'L3', evaluator: string, { outcome, reasons = [], residual = [] }: Decided, login: Login, to: EntityRef): RowPart {
  // As in the core: an absence depends on every hypothesis and says so, and a login is confirmed by the hypothesis alone.
  const supposed = login !== null && (outcome === 'DENIED' || (outcome === 'CONFIRMED' && layer === 'L3'));
  const why = outcome === 'UNKNOWN' ? reasons : [...reasons, ...(supposed ? [{ code: 'assumption', detail: 'postgresql-login' }] : [])];
  const currency = outcome === 'UNKNOWN' ? null : why.length === 0 ? 'CONTEMPORARY' : 'UNCERTAIN';
  return {
    layer, outcome, currency, definitive: currency === 'CONTEMPORARY', conditionalOn: supposed ? ['postgresql-login'] : [], reasons: why,
    ...(outcome === 'CONFIRMED' ? { path: [step(evaluator, to), ...(layer === 'L3' ? [step('postgresql-login', to, 'ASSUMPTION')] : [])] } : {}),
    ...(outcome === 'DENIED' ? { coverage: [{ source: SOURCE, partition: 'cluster', kind: 'OBJECT' as const, type: 'pg.role', latestResult: 'COMPLETE', freshness: 'FRESH' }] } : {}),
    ...(outcome === 'UNKNOWN' ? { residualConditions: residual } : {}),
    provenance: provenance(evaluator, login), digests: digests(evaluator),
  };
}

const YES: Decided = { outcome: 'CONFIRMED' };
const PRIVILEGE = { READ_ROWS: 'SELECT', INSERT_ROWS: 'INSERT', UPDATE_ROWS: 'UPDATE', DELETE_ROWS: 'DELETE' } as const;

export interface Case {
  command?: keyof typeof PRIVILEGE;
  login?: Login;
  /** CONNECT, USAGE and the privilege on the relation. */
  held?: [Decided, Decided, Decided];
  l1?: Decided;
  l2?: Decided;
  l3?: Decided;
  causes?: CodedDetail[];
}

/** A whole answer from its parts, composed as the core composes them. */
export function rowsAnswer(c: Case = {}): RowAccessEvaluation {
  const { command = 'READ_ROWS', login = 'admitted-without-password', held = [YES, YES, YES], l2 = YES, causes = [] } = c;
  const l1 = c.l1 ?? YES;
  const l3 = c.l3 ?? (login === null ? NOT_SUPPOSED : YES);
  const layers = {
    privileges: part('L1', LAYERS.L1, l1, login, RELATION), rowSecurity: part('L2', LAYERS.L2, l2, login, RELATION), login: part('L3', LAYERS.L3, l3, login, DATABASE),
  };
  const all = Object.values(layers);
  const denied = all.filter((l) => l.outcome === 'DENIED');
  const outcome = denied.length > 0 ? 'DENIED' : all.every((l) => l.outcome === 'CONFIRMED') ? 'CONFIRMED' : 'UNKNOWN';
  const now = outcome === 'DENIED' ? denied.some((l) => l.definitive) : all.every((l) => l.definitive);
  const names = ['CONNECT', 'USAGE', PRIVILEGE[command]];
  const on = [DATABASE, SCHEMA, RELATION];
  return {
    format: 'row-access-evaluation/1',
    question: {
      format: 'access-question/1', domain: 'postgresql-rows', source: SOURCE, subject: { kind: 'role', nativeId: ROLE.nativeId },
      request: { command, type: 'pg.relation', nativeId: RELATION.nativeId }, hypotheses: { login },
    },
    outcome, currency: outcome === 'UNKNOWN' ? null : now ? 'CONTEMPORARY' : 'UNCERTAIN', definitive: outcome !== 'UNKNOWN' && now,
    conditionalOn: outcome === 'UNKNOWN' ? [] : [...new Set((outcome === 'DENIED' ? denied : all).flatMap((l) => l.conditionalOn))],
    causes, layers,
    privileges: held.map((h, i): RowPrivilege => ({ ...part('L1', 'postgresql-privileges', h, null, on[i]), privilege: names[i], on: on[i] })),
    digests: { question: 'q-1' },
    limits: ['Settings of a role or of a database are not observed: CONFIRMED can be wrong.', 'A policy that applies is not evaluated.'],
  };
}

const why = (code: string, detail = ''): CodedDetail => ({ code, detail });
const NOT_SUPPOSED: Decided = { outcome: 'UNKNOWN', reasons: [why('pg-hba-not-observed')], residual: [why('login-admitted', 'pg.database/16384')] };
const NO_PRIVILEGE: Decided = { outcome: 'DENIED', reasons: [why('role-change-available', 'pg.role/16401')] };
const NO_ROW: Decided = { outcome: 'DENIED', reasons: [why('owner-can-change-row-security', 'pg.role/16402')] };
const REFUSED: Decided = { outcome: 'DENIED', reasons: [why('indirect-paths-not-modelled')] };
const STARTS_AS: Decided = { outcome: 'UNKNOWN', reasons: [why('role-settings-not-observed', 'pg.role/any')] };
const COLUMNS: Decided = { outcome: 'DENIED', reasons: [why('granted-on-columns', 'pg.relation/17000')] };

export const ROWS = {
  confirmed: rowsAnswer(),
  confirmedWithPassword: rowsAnswer({ login: 'admitted-with-password', command: 'DELETE_ROWS' }),
  nothingSupposed: rowsAnswer({ login: null }),
  noPrivilege: rowsAnswer({ held: [YES, YES, NO_PRIVILEGE], l1: NO_PRIVILEGE, causes: [why('privilege-not-held', 'SELECT')] }),
  deniedNow: rowsAnswer({ login: null, held: [YES, YES, { outcome: 'DENIED' }], l1: { outcome: 'DENIED' }, causes: [why('privilege-not-held', 'SELECT')] }),
  noRow: rowsAnswer({ l2: NO_ROW, causes: [why('no-policy-lets-a-row-through')] }),
  noInsert: rowsAnswer({ command: 'INSERT_ROWS', l2: NO_ROW, causes: [why('no-policy-lets-a-row-through')] }),
  noLogin: rowsAnswer({ l3: REFUSED, causes: [why('role-cannot-log-in')] }),
  expired: rowsAnswer({ login: 'admitted-with-password', l3: REFUSED, causes: [why('password-expired')] }),
  many: rowsAnswer({
    command: 'UPDATE_ROWS', held: [{ outcome: 'DENIED' }, YES, NO_PRIVILEGE], l1: NO_PRIVILEGE, l2: NO_ROW, l3: REFUSED,
    causes: [why('no-policy-lets-a-row-through'), why('privilege-not-held', 'CONNECT'), why('privilege-not-held', 'UPDATE'), why('role-cannot-log-in')],
  }),
  policy: rowsAnswer({ l2: { outcome: 'UNKNOWN', reasons: [why('policy-not-evaluated', 'pg.policy/schema:finance.ledger/18000')] } }),
  view: rowsAnswer({ l2: { outcome: 'UNKNOWN', reasons: [why('view-definition-not-observed', 'pg.relation/17000')] } }),
  startsAs: rowsAnswer({ held: [YES, YES, { outcome: 'DENIED', reasons: [why('identity-switch-available', 'pg.role/16401')] }], l1: STARTS_AS, l2: STARTS_AS }),
  columns: rowsAnswer({ held: [YES, YES, COLUMNS], l1: { outcome: 'UNKNOWN', reasons: [why('columns-not-observed', 'pg.relation/17000')] } }),
} satisfies Record<string, RowAccessEvaluation>;

export const ROWS_DOMAIN_CAPABILITIES: AccessDomain = {
  domain: 'postgresql-rows', evaluationFormat: 'row-access-evaluation/1', layers: ['L1', 'L2', 'L3'],
  evaluators: [
    { layer: 'L1', evaluator: LAYERS.L1, evaluatorVersion: '1' }, { layer: 'L2', evaluator: LAYERS.L2, evaluatorVersion: '1' },
    { layer: 'L3', evaluator: LAYERS.L3, evaluatorVersion: '2' },
  ],
  questions: ['forward'], outcomes: ['CONFIRMED', 'DENIED', 'UNKNOWN'], subjects: { kinds: ['role'], person: 'not-supported' },
  actions: { 'pg.relation': ['READ_ROWS', 'INSERT_ROWS', 'UPDATE_ROWS', 'DELETE_ROWS'] }, hypotheses: ['login'],
  hypothesisValues: { login: ['admitted-with-password', 'admitted-without-password'] }, assumptions: { 'role-and-database-settings': 'none' },
  unmodelledPaths: ['views', 'security-definer-functions'], limits: ['A policy that applies is not evaluated.'], sources: [SOURCE],
};
