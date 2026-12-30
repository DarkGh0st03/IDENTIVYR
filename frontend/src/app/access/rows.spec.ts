/*
 * The question about the rows of a PostgreSQL relation (FR-046) through the real router, interceptor and HTTP testing backend, on
 * the documents of src/testing/rows-documents.ts, which are written by hand from the contract.
 */
import { TestBed } from '@angular/core/testing';
import { RouterTestingHarness } from '@angular/router/testing';
import { REAL_CAPABILITIES, REAL_POSTGRESQL_CONFIRMED } from '../../testing/access-documents';
import { ACCESS_CAPABILITIES, ACCESS_QUESTION, ACCESS_REFUSAL, ROW_EVALUATION, violations } from '../../testing/contract-schema';
import { all, carriesOverride, open, overridden, q, settle } from '../../testing/page-harness';
import { REAL_ROWS, REAL_ROWS_DOMAIN, REAL_ROWS_INVERSE_REFUSAL } from '../../testing/rows-recorded-documents';
import { Case, ROWS, ROWS_DOMAIN_CAPABILITIES, rowsAnswer } from '../../testing/rows-documents';
import { ACCESS_CAPABILITIES_URL, ACCESS_EVALUATIONS_URL } from './access-api';
import { AccessCapabilities, AccessDomain, RowAccessEvaluation, RowPart } from './access.models';

const withRows = (rows: Partial<AccessDomain> = {}): AccessCapabilities => ({ ...REAL_CAPABILITIES, domains: [{ ...ROWS_DOMAIN_CAPABILITIES, ...rows }] });
const RELATION = 'schema:finance.ledger/16384.17000';

function render(harness: RouterTestingHarness): HTMLElement {
  TestBed.tick();
  harness.detectChanges();
  return harness.routeNativeElement as HTMLElement;
}
/** The text of an element, with a space where a block ends: the page has a new line there. */
const words = (e: Element | null | undefined): string => {
  const copy = e?.cloneNode(true) as Element | undefined;
  copy?.querySelectorAll('p, li, dt, dd, ul, h4, h5, summary, .alert > strong').forEach((b) => (b.before(' '), b.after(' ')));
  return (copy?.textContent ?? '').replace(/\s+/g, ' ').trim();
};
const text = (el: HTMLElement, id: string) => words(q(el, id));
const items = (el: HTMLElement, id: string) => all(el, `[data-testid="${id}"] > li`).map(words);
const inside = (el: HTMLElement, outer: string, id: string) => words(q(el, outer)?.querySelector(`[data-testid="${id}"]`));

function type(el: HTMLElement, id: string, value: string): void {
  const field = q(el, id) as HTMLInputElement;
  field.value = value;
  field.dispatchEvent(new Event(field.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
}

async function ready(capabilities: AccessCapabilities = withRows()) {
  const page = await open('/access');
  page.http.expectOne(ACCESS_CAPABILITIES_URL).flush(capabilities);
  return { ...page, el: await settle(page.harness) };
}

async function asked(login = 'none', command = 'READ_ROWS') {
  const page = await ready();
  type(page.el, 'role', '16400');
  type(page.el, 'command', command);
  type(page.el, 'object-id', RELATION);
  (q(page.el, `login-${login}`) as HTMLInputElement).click();
  (q(page.el, 'ask') as HTMLButtonElement).click();
  render(page.harness);
  return { ...page, request: page.http.expectOne({ url: ACCESS_EVALUATIONS_URL, method: 'POST' }) };
}

async function answered(document: unknown) {
  const page = await asked();
  page.request.flush(document as object);
  await settle(page.harness);
  return page.el;
}

/** The answer with one part changed by hand. */
function changed(document: RowAccessEvaluation, change: (d: RowAccessEvaluation) => unknown): RowAccessEvaluation {
  const copy = structuredClone(document);
  change(copy);
  return copy;
}

describe('Rows contract', () => {
  it.each(Object.entries(ROWS))('%s conforms to the format', (_, document) => {
    expect(violations(document, ROW_EVALUATION)).toEqual([]);
  });

  it.each(Object.entries(REAL_ROWS))('the recorded answer %s conforms to the format', (_, document) => {
    expect(violations(document, ROW_EVALUATION)).toEqual([]);
  });

  it('the domain and the refusal conform to their formats', () => {
    expect(violations(withRows(), ACCESS_CAPABILITIES)).toEqual([]);
    expect(violations(withRows(REAL_ROWS_DOMAIN), ACCESS_CAPABILITIES)).toEqual([]);
    expect(violations(REAL_ROWS_INVERSE_REFUSAL, ACCESS_REFUSAL)).toEqual([]);
  });
});

describe('Rows question', () => {
  it('says what it asks, and that it is not the question about one privilege', async () => {
    const { el } = await ready();
    expect(text(el, 'rows-hint')).toBe(
      'Asks whether a role that logs in as itself can work on the rows of one table or view. It takes three privileges, row security and the login together. ' +
        'A question about one single privilege is in the domain postgresql-privileges.',
    );
    expect(text(el, 'domain-name')).toBe(
      'Domain postgresql-rows, evaluator version 1 (postgresql-row-privileges), 1 (postgresql-row-security), 2 (postgresql-login)',
    );
    expect(q(el, 'ask-inverse')).toBeNull();
    expect(q(el, 'privilege')).toBeNull();
  });

  it('offers what the core declares, in words and with its name', async () => {
    const { el } = await ready();
    expect(all(el, '[data-testid="command"] option').map(words)).toEqual([
      'Choose', 'Read rows (READ_ROWS)', 'Insert rows (INSERT_ROWS)', 'Update rows (UPDATE_ROWS)', 'Delete rows (DELETE_ROWS)',
    ]);
    expect(all(el, '[data-testid="source"] option').map(words)).toEqual(['Choose a source', 'pg-finance']);
    expect((q(el, 'source') as HTMLSelectElement).value).toBe('pg-finance');
    expect(all(el, 'fieldset .choice').map(words)).toEqual([
      'Nothing', 'The server admits the login, with a password', 'The server admits the login, without a password (a certificate, for example)',
    ]);
    expect(all(el, 'fieldset .choice input').map((i) => (i as HTMLInputElement).checked)).toEqual([true, false, false]);
    expect(words(el.querySelector('#access-login-hint'))).toBe(
      'Nobody observes whether the server admits a login. If nothing is supposed, the answer is never Confirmed.',
    );
    expect(words(el.querySelector('#access-object-hint'))).toContain('schema:app.sales/16384.17000');
    expect(words(el.querySelector('#access-role-hint'))).toContain('The number that identifies the role, not its name.');
  });

  it('does not choose between sources, shows a statement it has no words for, and offers no hypothesis it cannot explain', async () => {
    const { el } = await ready(withRows({
      sources: ['a', 'b'], actions: { 'pg.relation': ['TRUNCATE_ROWS'] }, hypothesisValues: { login: ['admitted-by-magic', 'admitted-with-password'] },
    }));
    expect((q(el, 'source') as HTMLSelectElement).value).toBe('');
    expect(all(el, '[data-testid="command"] option').map(words)).toEqual(['Choose', 'TRUNCATE_ROWS']);
    expect(all(el, 'fieldset .choice').length).toBe(2);
  });

  it.each([
    ['none', null], ['admitted-with-password', 'admitted-with-password'], ['admitted-without-password', 'admitted-without-password'],
  ])('sends the hypothesis %s as chosen, and the question in the body only', async (choice, login) => {
    const { request } = await asked(choice, 'DELETE_ROWS');
    expect(request.request.urlWithParams).toBe(ACCESS_EVALUATIONS_URL);
    expect(violations(request.request.body, ACCESS_QUESTION)).toEqual([]);
    expect(request.request.body).toEqual({
      format: 'access-question/1', domain: 'postgresql-rows', source: 'pg-finance', subject: { kind: 'role', nativeId: '16400' },
      request: { command: 'DELETE_ROWS', type: 'pg.relation', nativeId: RELATION }, hypotheses: { login },
    });
  });

  it('can go back to supposing nothing', async () => {
    const { el, http, harness } = await ready();
    type(el, 'role', '1');
    type(el, 'command', 'READ_ROWS');
    type(el, 'object-id', RELATION);
    (q(el, 'login-admitted-with-password') as HTMLInputElement).click();
    (q(el, 'login-none') as HTMLInputElement).click();
    (q(el, 'ask') as HTMLButtonElement).click();
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body.hypotheses).toEqual({ login: null });
  });

  it('sends a value as written and says when it holds spaces', async () => {
    const { el, harness, http } = await ready();
    expect(q(el, 'spaces')).toBeNull();
    type(el, 'role', ' 16400');
    render(harness);
    expect(text(el, 'spaces')).toBe('A value begins or ends with a space. It is sent as written.');
    type(el, 'role', '16400');
    type(el, 'object-id', `${RELATION} `);
    render(harness);
    expect(q(el, 'spaces')).not.toBeNull();
    type(el, 'role', '16400 ');
    type(el, 'command', 'READ_ROWS');
    (q(el, 'ask') as HTMLButtonElement).click();
    render(harness);
    const { body } = http.expectOne(ACCESS_EVALUATIONS_URL).request;
    expect([body.subject.nativeId, body.request.nativeId]).toEqual(['16400 ', `${RELATION} `]);
  });

  it('asks nothing while an evaluation runs, and keeps the focus when it is cancelled', async () => {
    const { el, harness, http, request } = await asked();
    expect(q(el, 'ask')?.getAttribute('aria-disabled')).toBe('true');
    (q(el, 'ask') as HTMLButtonElement).click();
    render(harness);
    http.expectNone(ACCESS_EVALUATIONS_URL);
    (q(el, 'cancel') as HTMLButtonElement).click();
    render(harness);
    expect(request.cancelled).toBe(true);
    expect(document.activeElement).toBe(q(el, 'ask'));
    expect(q(el, 'ask')?.getAttribute('aria-disabled')).toBeNull();
  });

  it.each<[string, Partial<AccessDomain>]>([
    ['in another format of answers', { evaluationFormat: 'row-access-evaluation/2' }],
    ['without the hypothesis about the login', { hypotheses: [] }],
    ['about something else than a relation', { actions: { 'pg.database': ['READ_ROWS'] } }],
    ['only for everybody', { questions: ['inverse'] }],
  ])('is not offered by the console %s', async (_, change) => {
    const { el } = await ready(withRows(change));
    expect(text(el, 'no-domain')).toBe('The core offers no domain that this console can ask about.');
    expect(text(el, 'other-domains')).toContain('postgresql-rows');
  });

  it('stands beside the other domains and leaves them as they are', async () => {
    const { el, harness } = await ready({ ...REAL_CAPABILITIES, domains: [...REAL_CAPABILITIES.domains, ROWS_DOMAIN_CAPABILITIES] });
    expect(q(el, 'rows-hint')).toBeNull();
    type(el, 'domain', 'postgresql-rows');
    render(harness);
    expect(q(el, 'rows-hint')).not.toBeNull();
    expect(q(el, 'other-domains')).toBeNull();
    expect(q(el, 'login-none')).not.toBeNull();
  });
});

describe('Recorded answers about rows', () => {
  const CONFIRMED = 'Confirmed, with reservations, if the login is admitted as supposed';
  const DENIED = 'Denied, with reservations';
  const OPEN = 'Not determinable';
  it.each<[keyof typeof REAL_ROWS, string, [string, string, string]]>([
    ['confirmed-with-password', CONFIRMED, ['CONFIRMED', 'CONFIRMED', 'CONFIRMED']],
    ['confirmed-without-password', CONFIRMED, ['CONFIRMED', 'CONFIRMED', 'CONFIRMED']],
    ['denied-connect-and-columns', DENIED, ['DENIED', 'CONFIRMED', 'CONFIRMED']],
    ['denied-login-and-columns', DENIED, ['UNKNOWN', 'CONFIRMED', 'DENIED']],
    ['denied-login', DENIED, ['CONFIRMED', 'CONFIRMED', 'DENIED']],
    ['denied-many-causes', DENIED, ['DENIED', 'DENIED', 'DENIED']],
    ['denied-no-policy', DENIED, ['CONFIRMED', 'DENIED', 'CONFIRMED']],
    ['denied-password-expired', `${DENIED} (under a hypothesis)`, ['CONFIRMED', 'CONFIRMED', 'DENIED']],
    ['denied-privilege', DENIED, ['DENIED', 'CONFIRMED', 'CONFIRMED']],
    ['unknown-columns', OPEN, ['UNKNOWN', 'CONFIRMED', 'CONFIRMED']],
    ['unknown-no-assumption', OPEN, ['CONFIRMED', 'CONFIRMED', 'UNKNOWN']],
    ['unknown-policy', OPEN, ['CONFIRMED', 'UNKNOWN', 'CONFIRMED']],
    ['unknown-role-settings', OPEN, ['UNKNOWN', 'CONFIRMED', 'CONFIRMED']],
    ['unknown-schema-not-observed', OPEN, ['UNKNOWN', 'CONFIRMED', 'CONFIRMED']],
    ['unknown-view', OPEN, ['CONFIRMED', 'UNKNOWN', 'CONFIRMED']],
  ])('%s', async (name, title, layers) => {
    const el = await answered(REAL_ROWS[name]);
    expect(text(el, 'verdict-title')).toBe(title);
    expect(q(el, 'contradictions')).toBeNull();
    expect(['layer-privileges', 'layer-rowSecurity', 'layer-login'].map((l) => words(q(el, l)?.querySelector('[data-testid="part-outcome"] .code')))).toEqual(layers);
    expect(all(el, '[data-testid="causes"] > ul > li').length).toBe(REAL_ROWS[name].causes.length);
    expect(q(el, 'policy') !== null).toBe(name === 'unknown-policy');
    expect(q(el, 'related-way')).toBeNull();
    expect(['starts-as', 'as-it-is'].map((id) => q(el, id) !== null)).toEqual(Array(2).fill(name === 'unknown-role-settings'));
    expect(q(el, 'settings') !== null).toBe(title === CONFIRMED);
    expect(q(el, 'on-columns') !== null).toBe(name.endsWith('columns'));
    expect(items(el, 'limits').length).toBe(11);
    // Every code of the evaluator has a text here.
    expect(words(el)).not.toContain('The console has no explanation of this code.');
  });

  it('names a schema that was not observed as the core does', async () => {
    const el = await answered(REAL_ROWS['unknown-schema-not-observed']);
    expect(words(all(el, '[data-testid="privileges"] > li')[1].querySelector('p'))).toBe(
      `USAGE on ${REAL_ROWS['unknown-schema-not-observed'].question.source} / pg.schema database:app/ghost`,
    );
  });

  it('there are all the paths that the core does not evaluate, in words', async () => {
    const page = await ready(withRows(REAL_ROWS_DOMAIN));
    type(page.el, 'source', REAL_ROWS_DOMAIN.sources[0]);
    type(page.el, 'role', '20002');
    type(page.el, 'command', 'READ_ROWS');
    type(page.el, 'object-id', 'schema:app.s/5.30001');
    (q(page.el, 'ask') as HTMLButtonElement).click();
    render(page.harness);
    page.http.expectOne(ACCESS_EVALUATIONS_URL).flush(REAL_ROWS['denied-privilege']);
    await settle(page.harness);
    expect(items(page.el, 'unmodelled').length).toBe(7);
    expect(items(page.el, 'unmodelled').filter((t) => REAL_ROWS_DOMAIN.unmodelledPaths.includes(t))).toEqual([]);
  });
});

describe('Rows answer', () => {
  const HELD = 'Nobody observed that it does.';
  it.each<[string, RowAccessEvaluation, string, string, string]>([
    ['confirmed', ROWS.confirmed, 'confirmed', 'Confirmed, with reservations, if the login is admitted as supposed',
      `The role can read every row of this relation, if the server admits the login without a password. ${HELD}`],
    ['confirmed with a password', ROWS.confirmedWithPassword, 'confirmed', 'Confirmed, with reservations, if the login is admitted as supposed',
      `The role can delete every row of this relation, if the server admits the login with a password. ${HELD}`],
    ['confirmed insert', rowsAnswer({ command: 'INSERT_ROWS' }), 'confirmed', 'Confirmed, with reservations, if the login is admitted as supposed',
      `The role can insert rows into this relation, if the server admits the login without a password. ${HELD}`],
    ['confirmed update', rowsAnswer({ command: 'UPDATE_ROWS' }), 'confirmed', 'Confirmed, with reservations, if the login is admitted as supposed',
      `The role can update every row of this relation, if the server admits the login without a password. ${HELD}`],
    ['nothing supposed', ROWS.nothingSupposed, 'unknown', 'Not determinable', 'The evaluator cannot tell whether the role can do this. It may or may not.'],
    ['no privilege', ROWS.noPrivilege, 'denied', 'Denied, with reservations', 'The server refuses this, for the causes below.'],
    ['no privilege, nothing supposed', ROWS.deniedNow, 'denied', 'Denied', 'The server refuses this, for the causes below.'],
    ['no row', ROWS.noRow, 'denied', 'Denied, with reservations', 'The server accepts the statement and gives no error, but it finds no row. A setting that is not observed could make it refuse instead.'],
    ['no row, and a login that nobody supposed', rowsAnswer({ login: null, l2: { outcome: 'DENIED' }, causes: [{ code: 'no-policy-lets-a-row-through', detail: '' }] }),
      'denied', 'Denied', 'No row is let through for this role. If the server admits the login and the statement, it gives no error and finds no row.'],
    ['no row, and a privilege on columns', changed(ROWS.noRow, (d) => {
      d.layers.privileges = structuredClone(ROWS.columns.layers.privileges);
      d.privileges = structuredClone(ROWS.columns.privileges);
    }), 'denied', 'Denied, with reservations', 'No row is let through for this role. If the server admits the login and the statement, it gives no error and finds no row.'],
    ['no insert', ROWS.noInsert, 'denied', 'Denied, with reservations', 'The server refuses this, for the causes below.'],
    ['no login', ROWS.noLogin, 'denied', 'Denied, with reservations', 'The server refuses this, for the causes below.'],
    ['many causes', ROWS.many, 'denied', 'Denied, with reservations',
      'The role reaches no row, for the causes below. The server refuses the statement, or gives no error and finds no row.'],
    ['many causes of a refused insert', changed(ROWS.many, (d) => {
      d.question.request['command'] = 'INSERT_ROWS';
      d.privileges[2].privilege = 'INSERT';
    }), 'denied', 'Denied, with reservations', 'The server refuses this, for the causes below.'],
    ['an expired password', ROWS.expired, 'denied', 'Denied, with reservations (under a hypothesis)', 'The server refuses this, for the causes below.'],
    ['an unknown cause', changed(ROWS.expired, (d) => (d.causes = [{ code: 'new-cause', detail: '' }])), 'denied', 'Denied, with reservations (under a hypothesis)',
      'The server refuses this, for the causes below.'],
    ['an expired password and another cause', changed(ROWS.expired, (d) => d.causes.push({ code: 'role-cannot-log-in', detail: '' })), 'denied',
      'Denied, with reservations', 'The server refuses this, for the causes below.'],
    ['a policy', ROWS.policy, 'unknown', 'Not determinable', 'The evaluator cannot tell whether the role can do this. It may or may not.'],
  ])('%s', async (_, document, tone, title, explanation) => {
    const el = await answered(document);
    expect(q(el, 'verdict')?.getAttribute('data-tone')).toBe(tone);
    expect(text(el, 'verdict-title')).toBe(title);
    expect(text(el, 'explanation')).toBe(explanation);
    expect(text(el, 'announcement')).toBe(`Answer about the rows: ${title}`);
    expect(q(el, 'contradictions')).toBeNull();
    expect(q(el, 'unknown-format')).toBeNull();
  });

  it.each<[RowAccessEvaluation, string]>([[ROWS.confirmed, '✓?'], [ROWS.many, '✕?'], [ROWS.deniedNow, '✕'], [ROWS.policy, '?']])('has a sign beside its colour (%#)', async (document, sign) => {
    expect(words(q(await answered(document), 'verdict')?.querySelector('.verdict-symbol'))).toBe(sign);
  });

  it('says beside the outcome what was supposed about the login', async () => {
    expect(text(await answered(ROWS.confirmed), 'hypothesis')).toBe('Supposed, not observed: the server admits the login without a password.');
  });
  it('says beside the outcome that nothing was supposed', async () => {
    expect(text(await answered(ROWS.nothingSupposed), 'hypothesis')).toBe('Nothing was supposed about the login. Without that the answer is never Confirmed.');
  });

  it('says that a policy exists and was not evaluated, only where one is', async () => {
    const el = await answered(ROWS.policy);
    expect(text(el, 'policy')).toBe('A policy exists and was not evaluated. It decides which rows the role reaches: perhaps all, some or none.');
    expect(inside(el, 'layer-rowSecurity', 'part-reasons')).toContain('Its expression was not evaluated');
    expect(inside(el, 'layer-rowSecurity', 'part-reasons')).toContain('pg.policy/schema:finance.ledger/18000');
  });
  it('says why a role that would be refused is not denied', async () => {
    const el = await answered(ROWS.startsAs);
    expect(text(el, 'verdict-title')).toBe('Not determinable');
    expect(text(el, 'starts-as')).toBe(
      'The role as it is would be denied. A session of it could begin as another role, by a setting that is not observed. That is why the answer is not Denied.',
    );
    expect(q(el, 'policy')).toBeNull();
    expect(inside(el, 'layer-rowSecurity', 'part-reasons')).toBe(
      'The role as it is would be refused, or would find no row. A session of it could begin as another role, by a setting of the role or of the database that is not observed. ' +
        'role-settings-not-observed Another role. The core cannot tell which one. pg.role/any',
    );
    expect(all(el, '[data-testid="as-it-is"]').map(words)).toEqual([
      'This speaks of the role as it is. A session could begin as another role, so the layer does not take it for a denial.',
    ]);
  });
  it('names the other role as the core does, where it is known, and only in the layer that it opens', async () => {
    const el = await answered(changed(ROWS.startsAs, (d) => {
      d.layers.privileges = structuredClone(ROWS.columns.layers.privileges);
      d.layers.rowSecurity.reasons = [{ code: 'role-settings-not-observed', detail: 'pg.role/16401' }];
    }));
    expect(q(el, 'starts-as')).not.toBeNull();
    expect(q(el, 'as-it-is')).toBeNull();
    expect(inside(el, 'layer-rowSecurity', 'part-reasons')).toMatch(/role-settings-not-observed pg\.role\/16401$/);
  });
  it.each([ROWS.policy, ROWS.confirmed, ROWS.noPrivilege])('says nothing of another role where there is none (%#)', async (document) => {
    expect(q(await answered(document), 'starts-as')).toBeNull();
  });

  it('says nothing of a policy for a view', async () => {
    const el = await answered(ROWS.view);
    expect(q(el, 'policy')).toBeNull();
    expect(inside(el, 'layer-rowSecurity', 'part-reasons')).toContain('This is a view');
  });

  it.each<[string, RowAccessEvaluation, boolean]>([['a confirmation', ROWS.confirmed, true], ['a denial', ROWS.deniedNow, false], ['no outcome', ROWS.policy, false]])(
    'warns of the settings nobody observes, which can only take away from a confirmation: %s', async (_, document, warned) => {
      const el = await answered(document);
      expect(text(el, 'settings')).toBe(
        warned ? 'Settings of the role and of the database are not observed. If one changes the role at login or makes transactions read-only, the role may be able to do less than this.' : '',
      );
    });

  it.each<[string, RowAccessEvaluation, boolean]>([
    ['a role to take', ROWS.noPrivilege, true], ['an owner', ROWS.noRow, true], ['none', ROWS.noLogin, false],
    ['one in a layer that does not deny', changed(ROWS.noLogin, (d) => {
      d.layers.privileges = { ...structuredClone(ROWS.columns.layers.privileges), reasons: [{ code: 'role-change-available', detail: 'pg.role/1' }] };
      d.privileges = structuredClone(ROWS.columns.privileges);
    }), false], ['no denial', ROWS.policy, false],
  ])('names another way to the rows beside a denial: %s', async (_, document, named) => {
    expect(text(await answered(document), 'related-way')).toBe(
      named ? 'The denial is about the role as it logs in. The core also names another way that may lead to the rows: see the layers below.' : '',
    );
  });

  it('shows when it was evaluated, whether it is established, and what the core reported', async () => {
    const el = await answered(ROWS.deniedNow);
    expect(text(el, 'evaluated-at')).toBe('Evaluated at 2026-12-24T05:00:00Z.');
    expect(text(el, 'definitive')).toBe('The core marks this as an established fact at the evaluation time.');
    expect(text(el, 'reported')).toBe('As reported: DENIED CONTEMPORARY definitive');
  });
  it('shows an answer that is not established as such', async () => {
    const el = await answered(ROWS.nothingSupposed);
    expect(text(el, 'definitive')).toBe('Not an established fact.');
    expect(text(el, 'reported')).toBe('As reported: UNKNOWN no currency not definitive');
  });

  it('gives every cause of a denial, with its meaning', async () => {
    const el = await answered(ROWS.many);
    expect(all(el, '[data-testid="causes"] > ul > li').map(words)).toEqual([
      'Row security is on, and no policy lets a row through for this role. no-policy-lets-a-row-through',
      'The role does not have this privilege. privilege-not-held CONNECT UPDATE',
      'The role is not allowed to log in (NOLOGIN). role-cannot-log-in',
    ]);
  });
  it('has no part about causes without a denial', async () => {
    const el = await answered(ROWS.policy);
    expect(q(el, 'causes')).toBeNull();
    expect(all(el, 'h4').map(words)).not.toContain('Why it is denied');
  });

  it('shows each layer with an outcome of its own, in words', async () => {
    const el = await answered(ROWS.many);
    const three = ['layer-privileges', 'layer-rowSecurity', 'layer-login'];
    expect(three.map((l) => words(q(el, l)?.querySelector('h5')))).toEqual([
      'Privileges: may the role run the statement on this relation?', 'Row security: does it leave the rows to the role?', 'Login: can the role log in to the database?',
    ]);
    expect(three.map((l) => inside(el, l, 'part-outcome'))).toEqual(Array(3).fill('✕? Denied, with reservations DENIED UNCERTAIN'));
  });
  it('does not mix the layers up', async () => {
    const el = await answered(ROWS.policy);
    expect(inside(el, 'layer-privileges', 'part-outcome')).toBe('✓ Confirmed CONFIRMED CONTEMPORARY');
    expect(inside(el, 'layer-rowSecurity', 'part-outcome')).toBe('? Not determinable UNKNOWN no currency');
    expect(inside(el, 'layer-login', 'part-outcome')).toBe('✓? Confirmed, with reservations CONFIRMED UNCERTAIN');
  });
  it('says what would decide', async () => {
    expect(inside(await answered(ROWS.nothingSupposed), 'layer-login', 'part-conditions')).toBe('The server admits the login of the role to this database. login-admitted pg.database/16384');
  });

  it('shows the three privileges, each with what it is on and its outcome', async () => {
    const el = await answered(ROWS.noPrivilege);
    const three = all(el, '[data-testid="privileges"] > li');
    expect(three.map((li) => words(li.querySelector('p')))).toEqual([
      'CONNECT on pg-finance / pg.database 16384', 'USAGE on pg-finance / pg.schema database:finance/16384.16500', `SELECT on pg-finance / pg.relation ${RELATION}`,
    ]);
    expect(three.map((li) => words(li.querySelector('[data-testid="part-outcome"]')))).toEqual([
      '✓ Confirmed CONFIRMED CONTEMPORARY', '✓ Confirmed CONFIRMED CONTEMPORARY', '✕? Denied, with reservations DENIED UNCERTAIN',
    ]);
    expect(q(el, 'on-columns')).toBeNull();
  });
  it.each(['granted-on-columns', 'columns-not-observed'])('explains a privilege denied on the whole relation that leaves its layer open: %s', async (code) => {
    const el = await answered(changed(ROWS.columns, (d) => (d.privileges[2].reasons[0].code = code)));
    expect(all(el, '[data-testid="on-columns"]').map(words)).toEqual([
      'This speaks of the whole relation. The privilege may be given on single columns, so the layer does not take it for a denial.',
    ]);
    expect(text(el, 'verdict-title')).toBe('Not determinable');
  });

  it('keeps the evidence of each part one step away, with a name of its own', async () => {
    const el = await answered(ROWS.noRow);
    const names = all(el, '[data-testid="rows-answer"] summary').map(words).filter((n) => n.startsWith('What it rests on'));
    expect(names).toEqual([
      'What it rests on: Privileges: may the role run the statement on this relation?', 'What it rests on: CONNECT', 'What it rests on: USAGE', 'What it rests on: SELECT',
      'What it rests on: Row security: does it leave the rows to the role?', 'What it rests on: Login: can the role log in to the database?',
    ]);
    expect(q(el, 'layer-rowSecurity')?.querySelector('[data-testid="coverage"]')).not.toBeNull();
    expect(q(el, 'layer-rowSecurity')?.querySelector('[data-testid="path"]')).toBeNull();
    expect(q(el, 'layer-login')?.querySelector('[data-testid="path"]')).not.toBeNull();
    expect(q(el, 'layer-login')?.querySelector('[data-testid="coverage"]')).toBeNull();
    expect(words(q(el, 'layer-login')?.querySelector('dl'))).toBe(
      'Evaluator postgresql-login, version 1 Digest of the conclusion s-postgresql-login Digest of conclusion and evidence t-postgresql-login Digest of the context x-postgresql-login',
    );
  });

  it('gives each table of evidence a name of its own', async () => {
    const el = await answered(ROWS.many);
    const names = all(el, '[role="region"]').map((r) => r.getAttribute('aria-label'));
    expect(names).toContain('Coverage of the denial: CONNECT, scrollable');
    expect(names).toContain('Coverage of the denial: Login: can the role log in to the database?, scrollable');
    expect(new Set(names).size).toBe(names.length);
  });

  it('repeats the question as the core understood it', async () => {
    const el = await answered(ROWS.confirmed);
    expect(all(el, '[data-testid="asked"] dt').map((dt) => [words(dt), words(dt.nextElementSibling)])).toEqual([
      ['Domain and source', 'postgresql-rows / pg-finance'], ['Subject kind', 'role'], ['Subject identifier', '16400'], ['Statement', 'READ_ROWS'],
      ['Object type', 'pg.relation'], ['Object identifier', RELATION], ['Supposed about the login', 'admitted-without-password'],
    ]);
  });
  it('repeats that nothing was supposed', async () => {
    const el = await answered(ROWS.nothingSupposed);
    expect(words(all(el, '[data-testid="asked"] dd').at(-1))).toBe('Nothing supposed');
    expect(all(el, '[data-testid="asked"] dd').map((d) => d.classList.contains('muted'))).toEqual([false, false, false, false, false, false, true]);
  });

  it('gives the limits of the core, or says that there are none', async () => {
    expect(items(await answered(ROWS.confirmed), 'limits')).toEqual(ROWS.confirmed.limits);
  });
  it('says that an answer without limits lacks them', async () => {
    expect(items(await answered({ ...ROWS.confirmed, limits: [] }), 'limits')).toEqual(['The core reported no limits, although every answer has some.']);
  });

  it.each<[string, RowAccessEvaluation, boolean]>([
    ['a denial', ROWS.deniedNow, true], ['a confirmation', ROWS.confirmed, false],
    ['a reason that points at them', changed(ROWS.policy, (d) => d.layers.rowSecurity.reasons.push({ code: 'indirect-paths-not-modelled', detail: '' })), true],
    ['a privilege that points at them', changed(ROWS.columns, (d) => d.privileges[2].reasons.push({ code: 'indirect-paths-not-modelled', detail: '' })), true],
  ])('names the paths nobody evaluated: %s', async (_, document, shown) => {
    const el = await answered(document);
    expect(items(el, 'unmodelled')).toEqual(shown ? ['Views, which read with the privileges of their owner', 'Functions that run with the privileges of their owner'] : []);
  });

  it('gives the provenance once, for all the layers', async () => {
    const el = await answered(changed(ROWS.confirmed, (d) => {
      d.layers.login.provenance.domain['server-state'] = 'accepts writes';
      d.layers.login.provenance.epochs['other'] = 'e9';
    }));
    expect(all(el, '[data-testid="provenance"] dt').map((dt) => [words(dt), words(dt.nextElementSibling)])).toEqual([
      ['Taken as given: role-and-database-settings', 'none that takes an access away'],
      ['Taken as given: server-state', 'accepts writes'], ['Epoch of pg-finance', 'e1'], ['Epoch of other', 'e9'],
      ['Projection configuration', 'c'.repeat(64)], ['Digest of the question', 'q-1'],
    ]);
  });

  it('says that the form has changed since', async () => {
    const page = await asked();
    page.request.flush(ROWS.confirmed);
    await settle(page.harness);
    expect(q(page.el, 'edited')).toBeNull();
    type(page.el, 'role', '1');
    render(page.harness);
    expect(text(page.el, 'edited')).toContain('The answer is about the question it repeats.');
  });

  it.each<[string, RowAccessEvaluation]>([['a denial', ROWS.many], ['an open answer', ROWS.nothingSupposed]])(
    'shows what hides or reverses characters by its code, wherever it stands: %s', async (_, whole) => {
    const page = await asked();
    page.request.flush(whole);
    await settle(page.harness);
    for (const [place, document] of overridden(whole)) {
      (q(page.el, 'ask') as HTMLButtonElement).click();
      render(page.harness);
      page.http.expectOne(ACCESS_EVALUATIONS_URL).flush(document);
      await settle(page.harness);
      expect(carriesOverride(page.el), place).toBe(false);
    }
  }, 30_000);
});

describe('Rows answer that contradicts itself', () => {
  const layer = (name: keyof RowAccessEvaluation['layers'], change: Partial<RowPart>) => (d: RowAccessEvaluation) => Object.assign(d.layers[name], change);
  const OUTCOME = 'The outcome is not the one that follows from the three layers.';
  const CURRENCY = 'A part has an outcome that does not go with its currency.';
  const OBSERVED = 'The login is confirmed, although nobody can observe that: it can only be supposed.';
  const HYPOTHESIS = 'A layer was evaluated with another hypothesis about the login than the question.';
  const TOGETHER = 'The layers were not evaluated together, on the same data.';
  const PRIVILEGES = 'The layer of the privileges does not agree with the three privileges.';
  const STATEMENT = 'The privilege on the relation is not the one that the statement needs.';
  const FOREIGN = 'It gives a cause of a denial for a layer that does not deny.';

  it.each<[string, RowAccessEvaluation, (d: RowAccessEvaluation) => unknown, string[]]>([
    ['confirmed over a policy', ROWS.policy, (d) => Object.assign(d, { outcome: 'CONFIRMED', currency: 'CONTEMPORARY' }), [OUTCOME]],
    ['another outcome only', ROWS.policy, (d) => (d.outcome = 'CONFIRMED'), [OUTCOME]],
    ['more current than its layers', ROWS.noRow, (d) => (d.currency = 'CONTEMPORARY'), [OUTCOME]],
    ['established without being so', ROWS.noRow, (d) => (d.definitive = true), [OUTCOME]],
    ['silent about its hypothesis', ROWS.confirmed, (d) => (d.conditionalOn = []), [OUTCOME]],
    ['another hypothesis named', ROWS.confirmed, (d) => (d.conditionalOn = ['other']), [OUTCOME]],
    ['a layer without currency', ROWS.policy, layer('privileges', { currency: null, definitive: false }), [CURRENCY]],
    ['a privilege without currency', ROWS.policy, (d) => Object.assign(d.privileges[0], { currency: null, definitive: false }), [CURRENCY]],
    ['a layer established on uncertain evidence', ROWS.policy, layer('login', { definitive: true, currency: 'UNCERTAIN' }), [CURRENCY]],
    ['a login that nobody supposed', ROWS.policy, (d) => {
      d.question.hypotheses['login'] = null;
      Object.values(d.layers).forEach((l) => (l.provenance.assumptions = {}));
    }, [OBSERVED]],
    ['a login that says it was observed', ROWS.policy, layer('login', { conditionalOn: [] }), [OBSERVED]],
    ['a layer that supposed something else', ROWS.policy, (d) => (d.layers.rowSecurity.provenance.assumptions = { 'postgresql-login': 'admitted-with-password' }), [HYPOTHESIS]],
    ['a layer that supposed nothing', ROWS.policy, (d) => (d.layers.privileges.provenance.assumptions = {}), [HYPOTHESIS]],
    ['another time', ROWS.policy, (d) => (d.layers.login.provenance.evaluatedAt = '2026-12-24T05:00:01Z'), [TOGETHER]],
    ['another configuration', ROWS.policy, (d) => (d.layers.rowSecurity.provenance.configurationDigest = 'd'), [TOGETHER]],
    ['another epoch', ROWS.policy, (d) => (d.layers.login.provenance.epochs['pg-finance'] = 'e2'), [TOGETHER]],
    ['other things taken as given', ROWS.policy, (d) => (d.layers.login.provenance.domain['role-and-database-settings'] = 'some'), [TOGETHER]],
    ['confirmed privileges with one that is not', ROWS.policy, (d) => (d.privileges[1] = { ...structuredClone(ROWS.many.privileges[2]), privilege: 'USAGE' }), [PRIVILEGES]],
    ['denied privileges that are all held', ROWS.noPrivilege, (d) => (d.privileges = structuredClone(ROWS.confirmed.privileges)), [PRIVILEGES]],
    ['the privilege of another statement', ROWS.policy, (d) => (d.privileges[2].privilege = 'DELETE'), [STATEMENT]],
    ['a denial without a cause', ROWS.noRow, (d) => (d.causes = []), ['It is denied, and no cause is given.']],
    ['a cause without a denial', ROWS.policy, (d) => (d.causes = [{ code: 'role-cannot-log-in', detail: '' }]), ['It gives a cause of a denial, and it is not denied.']],
    ['a cause of row security that does not deny', ROWS.noPrivilege, (d) => d.causes.push({ code: 'no-policy-lets-a-row-through', detail: '' }), [FOREIGN]],
    ['a missing privilege that denies nothing', ROWS.noRow, (d) => d.causes.push({ code: 'privilege-not-held', detail: 'SELECT' }), [FOREIGN]],
    ...['role-cannot-log-in', 'role-connection-limit-is-zero', 'password-expired', 'database-takes-no-connection', 'database-is-invalid', 'database-connection-limit-is-zero'].map(
      (code): [string, RowAccessEvaluation, (d: RowAccessEvaluation) => unknown, string[]] => [
        `${code} with a login that is not denied`, ROWS.noRow, (d) => d.causes.push({ code, detail: '' }), [FOREIGN]]),
  ])('%s', async (_, document, change, found) => {
    const el = await answered(changed(document, change));
    expect(items(el, 'contradictions')).toEqual(found);
    expect(text(el, 'verdict-title')).toBe('The answer contradicts itself');
    expect(text(el, 'explanation')).toBe('Its parts do not agree, so conclude nothing from it.');
    expect(q(el, 'verdict')?.getAttribute('data-tone')).toBe('unrecognised');
    expect(['policy', 'related-way', 'settings', 'definitive'].filter((id) => q(el, id) !== null)).toEqual([]);
    expect(q(el, 'layer-login')).not.toBeNull();
  });

  it('shows a cause it does not know, and compares it with nothing', async () => {
    const el = await answered(changed(ROWS.noRow, (d) => d.causes.push({ code: 'new-cause', detail: 'x' })));
    expect(q(el, 'contradictions')).toBeNull();
    expect(text(el, 'causes')).toContain('The console has no explanation of this code. new-cause');
  });

  it('takes a denial that is established, whatever another layer rests on', async () => {
    const el = await answered(rowsAnswer({
      login: null, held: [{ outcome: 'DENIED' }, { outcome: 'CONFIRMED' }, { outcome: 'CONFIRMED' }], l1: { outcome: 'DENIED' },
      l2: { outcome: 'DENIED', reasons: [{ code: 'cross-consistency-scope', detail: '' }] },
      causes: [{ code: 'no-policy-lets-a-row-through', detail: '' }, { code: 'privilege-not-held', detail: 'CONNECT' }],
    }));
    expect(q(el, 'contradictions')).toBeNull();
    expect(text(el, 'verdict-title')).toBe('Denied');
  });

  it('asks a denial only for the hypotheses of the layers that deny', async () => {
    const el = await answered(changed(ROWS.noRow, (d) => (d.conditionalOn = d.layers.rowSecurity.conditionalOn = [])));
    expect(q(el, 'contradictions')).toBeNull();
  });

  it('allows a layer to rest on more than another', async () => {
    const more: Case = { l2: { outcome: 'UNKNOWN', reasons: [{ code: 'policy-not-evaluated', detail: 'p' }] } };
    const el = await answered(changed(rowsAnswer(more), (d) => (d.layers.rowSecurity.provenance.domain['row-security-setting'] = 'on')));
    expect(q(el, 'contradictions')).toBeNull();
  });
});

describe('Rows answer that is not one', () => {
  const at = (path: string, value: unknown): [string, unknown] => [`${path} = ${JSON.stringify(value) ?? 'missing'}`, (() => {
    const copy = structuredClone(ROWS.many) as unknown;
    const keys = path.split('.');
    const owner = keys.slice(0, -1).reduce<Record<string, unknown>>((o, k) => o[k] as Record<string, unknown>, copy as Record<string, unknown>);
    if (value === undefined) delete owner[keys.at(-1)!];
    else owner[keys.at(-1)!] = value;
    return copy;
  })()];
  const parts = ['layers.privileges', 'layers.rowSecurity', 'layers.login', 'privileges.0', 'privileges.1', 'privileges.2'];

  it.each<[string, unknown]>([
    ['another format', REAL_POSTGRESQL_CONFIRMED], ['nothing', {}], ['a list', []],
    at('format', 'row-access-evaluation/2'), at('outcome', 'POTENTIAL'), at('outcome', undefined), at('currency', 'OLD'), at('definitive', 'no'), at('conditionalOn', [1]),
    at('question', undefined), at('question.domain', 'postgresql-privileges'), at('question.source', 1), at('question.subject', null), at('question.request', null),
    at('question.hypotheses', null), at('question.hypotheses', {}), at('question.hypotheses.login', 'admitted-by-magic'),
    at('causes', undefined), at('causes', [{ code: 'x' }]), at('limits', undefined), at('limits', [1]), at('layers', undefined),
    at('privileges', []), at('privileges', ROWS.many.privileges.slice(0, 2)), at('privileges', [...ROWS.many.privileges, ROWS.many.privileges[2]]), at('privileges', undefined), at('privileges.0.privilege', 'USAGE'), at('privileges.1.privilege', 'CONNECT'), at('privileges.2.privilege', 1),
    at('privileges.2.on', { source: 'a', type: 'b' }), at('digests', undefined), at('digests.question', 1),
    ...parts.flatMap((p) => [at(p, null), at(`${p}.layer`, 'L4'), at(`${p}.reasons`, undefined), at(`${p}.outcome`, 'POTENTIAL'), at(`${p}.provenance`, undefined)]),
    ...['outcome', 'definitive', 'conditionalOn', 'reasons', 'coverage', 'provenance', 'digests'].map((k) => at(`layers.login.${k}`, undefined)),
    ...['evaluatedAt', 'configurationDigest', 'evaluator', 'evaluatorVersion', 'epochs', 'domain', 'assumptions'].map((k) => at(`layers.login.provenance.${k}`, undefined)),
    ...['epochs', 'domain', 'assumptions'].map((k) => at(`layers.login.provenance.${k}`, { a: 1 })),
    ...['semantic', 'content', 'context'].map((k) => at(`layers.login.digests.${k}`, undefined)),
    at('layers.login.coverage', []), at('layers.login.path', []), at('layers.login.residualConditions', []), at('layers.login.reasons', ['x']),
    ['a confirmation without steps', changed(ROWS.confirmed, (d) => (d.layers.login.path = []))],
    ['a confirmation with coverage', changed(ROWS.confirmed, (d) => (d.layers.login.coverage = ROWS.many.layers.login.coverage))],
    ['an unknown without a reason', changed(ROWS.policy, (d) => (d.layers.rowSecurity.reasons = []))],
    ['an unknown without conditions', changed(ROWS.policy, (d) => delete d.layers.rowSecurity.residualConditions)],
  ])('is not shown: %s', async (_, document) => {
    const el = await answered(document);
    expect(q(el, 'rows-answer')).toBeNull();
    expect(q(el, 'answer')).toBeNull();
    expect(text(el, 'unknown-format')).toBe('Unexpected response The core answered in a form this console does not know. Conclude nothing from it.');
    expect(text(el, 'announcement')).toBe('');
  });

  it('is not shown for another question', async () => {
    const page = await ready({ ...REAL_CAPABILITIES, domains: REAL_CAPABILITIES.domains.filter((d) => d.domain === 'postgresql-privileges') });
    type(page.el, 'source', REAL_POSTGRESQL_CONFIRMED.question.source);
    type(page.el, 'role', '1');
    type(page.el, 'object-type', 'pg.role');
    render(page.harness);
    type(page.el, 'privilege', (q(page.el, 'privilege') as HTMLSelectElement).options[1].value);
    type(page.el, 'object-id', '1');
    (q(page.el, 'ask') as HTMLButtonElement).click();
    render(page.harness);
    page.http.expectOne(ACCESS_EVALUATIONS_URL).flush(ROWS.confirmed);
    await settle(page.harness);
    expect(q(page.el, 'rows-answer')).toBeNull();
    expect(q(page.el, 'unknown-format')).not.toBeNull();
  });
});
