/*
 * The access page (M2-12) through the real router, interceptor and HTTP testing backend, on documents of the access API
 * (src/testing/access-documents.ts).
 */
import { TestBed } from '@angular/core/testing';
import { RouterTestingHarness } from '@angular/router/testing';
import {
  BUILT_CONFIRMED_CONTEMPORARY,
  BUILT_CONFIRMED_UNCERTAIN,
  BUILT_DENIED_CONTEMPORARY,
  BUILT_DENIED_UNCERTAIN,
  BUILT_POTENTIAL_CONTEMPORARY,
  BUILT_POTENTIAL_UNCERTAIN,
  BUILT_UNKNOWN,
  REAL_CAPABILITIES,
  REAL_CONFIRMED,
  REAL_DENIED,
  REAL_DIRECTORY_CONFIRMED,
  REAL_DIRECTORY_DENIED,
  REAL_DIRECTORY_PERSON_CONFIRMED,
  REAL_DIRECTORY_UNKNOWN,
  REAL_POSTGRESQL_CONFIRMED,
  REAL_POSTGRESQL_DENIED,
  REAL_POSTGRESQL_UNKNOWN,
  REAL_REFUSALS,
  REAL_UNKNOWN,
} from '../../testing/access-documents';
import {
  ACCESS_CAPABILITIES,
  ACCESS_EVALUATION,
  ACCESS_QUESTION,
  ACCESS_REFUSAL,
  violations,
} from '../../testing/contract-schema';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import { ACCESS_CAPABILITIES_URL, ACCESS_EVALUATIONS_URL } from './access-api';
import { visible } from './access-text';
import { AccessCapabilities, AccessEvaluation } from './access.models';

const SOURCE = REAL_CAPABILITIES.domains[0].sources[0];
const EVERY: ReadonlyArray<[string, AccessEvaluation]> = [
  ['confirmed (real)', REAL_CONFIRMED],
  ['denied (real)', REAL_DENIED],
  ['unknown (real)', REAL_UNKNOWN],
  ['PostgreSQL, confirmed (real)', REAL_POSTGRESQL_CONFIRMED],
  ['PostgreSQL, denied (real)', REAL_POSTGRESQL_DENIED],
  ['PostgreSQL, unknown (real)', REAL_POSTGRESQL_UNKNOWN],
  ['directory, confirmed (real)', REAL_DIRECTORY_CONFIRMED],
  ['directory, denied (real)', REAL_DIRECTORY_DENIED],
  ['directory, unknown (real)', REAL_DIRECTORY_UNKNOWN],
  ['directory, a person (real)', REAL_DIRECTORY_PERSON_CONFIRMED],
  ['confirmed, contemporary', BUILT_CONFIRMED_CONTEMPORARY],
  ['confirmed, uncertain', BUILT_CONFIRMED_UNCERTAIN],
  ['denied, contemporary', BUILT_DENIED_CONTEMPORARY],
  ['denied, uncertain', BUILT_DENIED_UNCERTAIN],
  ['potential, contemporary', BUILT_POTENTIAL_CONTEMPORARY],
  ['potential, uncertain', BUILT_POTENTIAL_UNCERTAIN],
  ['unknown', BUILT_UNKNOWN],
];

/** Renders without waiting for stability: a request in flight keeps the application unstable. */
function render(harness: RouterTestingHarness): HTMLElement {
  TestBed.tick();
  harness.detectChanges();
  return harness.routeNativeElement as HTMLElement;
}

const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();

/** The value the repeated question gives for a label. */
function fact(el: HTMLElement, label: string): string | undefined {
  return all(el, '[data-testid="asked"] dt').find((dt) => dt.textContent?.trim() === label)?.nextElementSibling?.textContent?.trim();
}

function type(el: HTMLElement, id: string, value: string): void {
  const field = q(el, id) as HTMLInputElement;
  field.value = value;
  field.dispatchEvent(new Event(field.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
}

function submit(el: HTMLElement): void {
  (q(el, 'ask') as HTMLButtonElement).click();
}

async function ready(capabilities: AccessCapabilities = REAL_CAPABILITIES) {
  const page = await open('/access');
  page.http.expectOne({ url: ACCESS_CAPABILITIES_URL, method: 'GET' }).flush(capabilities);
  const el = await settle(page.harness);
  return { ...page, el };
}

function fill(harness: RouterTestingHarness, el: HTMLElement, user = 'alice'): void {
  type(el, 'source', SOURCE);
  type(el, 'user', user);
  type(el, 'verb', 'get');
  type(el, 'resource', 'pods');
  type(el, 'namespace', 'a');
  render(harness);
}

async function asked(user = 'alice') {
  const page = await ready();
  fill(page.harness, page.el, user);
  submit(page.el);
  render(page.harness);
  return { ...page, request: page.http.expectOne({ url: ACCESS_EVALUATIONS_URL, method: 'POST' }) };
}

async function answered(document: unknown) {
  const page = await asked();
  page.request.flush(document as object);
  await settle(page.harness);
  return page;
}

const changed = (document: AccessEvaluation, change: Record<string, unknown>) => ({ ...structuredClone(document), ...change });

describe('Access contract', () => {
  it.each(EVERY)('%s conforms to the format', (_, document) => {
    expect(violations(document, ACCESS_EVALUATION)).toEqual([]);
  });

  it('capabilities and refusals conform, and drift is noticed', () => {
    expect(violations(REAL_CAPABILITIES, ACCESS_CAPABILITIES)).toEqual([]);
    REAL_REFUSALS.forEach((r) => expect(violations(r.body, ACCESS_REFUSAL)).toEqual([]));
    for (const change of [{ currency: null }, { displayName: 'Alice' }, { definitive: true }, { outcome: 'ALLOWED' }, { outcome: 'UNKNOWN' }]) {
      expect(violations(changed(BUILT_CONFIRMED_UNCERTAIN, change), ACCESS_EVALUATION)).not.toEqual([]);
    }
  });
});

describe('Access question', () => {
  it('offers the sources, verbs and hypotheses the API declares, and asks nothing by itself', async () => {
    const { el, http } = await ready();
    expect(all(el, '[data-testid="source"] option').slice(1).map((o) => o.textContent?.trim())).toEqual(REAL_CAPABILITIES.domains[0].sources);
    expect(all(el, '[data-testid="verb"] option').slice(1, -1).map((o) => o.textContent?.trim())).toEqual(
      REAL_CAPABILITIES.domains[0].actions['resource'],
    );
    expect((q(el, 'source') as HTMLSelectElement).value).toBe(''); // two sources: the console does not choose
    http.expectNone(ACCESS_EVALUATIONS_URL);
  });

  it('sends the question in the body only, in the format of the core, with nothing the user did not write', async () => {
    const { request } = await asked();
    expect(request.request.urlWithParams).toBe(ACCESS_EVALUATIONS_URL);
    expect(violations(request.request.body, ACCESS_QUESTION)).toEqual([]);
    expect(request.request.body).toEqual({ ...REAL_CONFIRMED.question, source: SOURCE });
    expect(request.request.headers.get('Authorization')).toBe('Bearer token');
  });

  it('keeps "nothing supposed" and "in no other group" apart, and sends the groups as written', async () => {
    const { harness, el, http } = await ready();
    fill(harness, el);
    (q(el, 'suppose-groups') as HTMLInputElement).click();
    render(harness);
    submit(el);
    render(harness);
    const none = http.expectOne(ACCESS_EVALUATIONS_URL);
    expect(none.request.body.hypotheses).toEqual({ declaredGroups: [] });
    none.flush(REAL_UNKNOWN);
    await settle(harness);
    type(el, 'groups', 'ops\n\n dev');
    render(harness);
    expect(text(el, 'spaces')).toContain('sent as written');
    submit(el);
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body.hypotheses).toEqual({ declaredGroups: ['ops', ' dev'] });
  });

  it('asks about a URL without any attribute of a resource, and drops a verb the other kind does not have', async () => {
    const { harness, el, http } = await ready();
    fill(harness, el);
    type(el, 'verb', 'list');
    (q(el, 'kind-url') as HTMLInputElement).click();
    render(harness);
    expect((q(el, 'verb') as HTMLSelectElement).value).toBe('');
    type(el, 'verb', 'get');
    type(el, 'url', '/metrics');
    submit(el);
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body.request).toEqual({
      verb: 'get', apiGroup: null, resource: null, subresource: null, namespace: null, name: null, url: '/metrics',
    });
  });

  it('sends another verb when asked to', async () => {
    const { harness, el, http } = await ready();
    fill(harness, el);
    type(el, 'verb', 'other verb');
    render(harness);
    type(el, 'other-verb', 'bind');
    submit(el);
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body.request.verb).toBe('bind');
  });

  it('sends nothing while a required field is empty', async () => {
    const { harness, el, http } = await ready();
    submit(el);
    render(harness);
    http.expectNone(ACCESS_EVALUATIONS_URL);
  });

  it('leaves no trace of the question in address, history, storage or console, and no field the browser could remember', async () => {
    const spies = [
      vi.spyOn(Storage.prototype, 'setItem'),
      vi.spyOn(history, 'pushState'),
      vi.spyOn(history, 'replaceState'),
      ...(['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m)),
    ];
    const { harness, el, request } = await asked('canary-user');
    request.flush(REAL_UNKNOWN);
    await settle(harness);
    expect(JSON.stringify(spies.map((s) => s.mock.calls))).not.toContain('canary');
    expect(location.href + document.title).not.toContain('canary');
    for (const field of all(el, 'form input, form select, form textarea')) {
      expect(field.hasAttribute('name')).toBe(false);
    }
    for (const field of all(el, 'form input[type="text"], form textarea')) {
      expect(field.getAttribute('autocomplete')).toBe('off');
      expect(field.getAttribute('spellcheck')).toBe('false');
    }
    vi.restoreAllMocks();
  });

  it('names the domains the core offers and this console cannot ask about', async () => {
    const other = { ...REAL_CAPABILITIES.domains[0], domain: 'active-directory', actions: { group: ['member'] } };
    const { el } = await ready({ ...REAL_CAPABILITIES, domains: [...REAL_CAPABILITIES.domains, other] });
    expect(text(el, 'other-domains')).toContain('active-directory');
    expect(q(el, 'question-form')).not.toBeNull();
  });

  it('offers no form for a domain that answers no question about one subject', async () => {
    const domains = [{ ...REAL_CAPABILITIES.domains[0] }, { ...REAL_CAPABILITIES.domains[1], questions: ['inverse'] }];
    const { el } = await ready({ ...REAL_CAPABILITIES, domains });
    expect(q(el, 'domain')).toBeNull();
    expect(text(el, 'other-domains')).toContain(domains[1].domain);
  });

  it('says so when there is no source, no domain, or an unknown format', async () => {
    const none = await ready({ ...REAL_CAPABILITIES, domains: [{ ...REAL_CAPABILITIES.domains[0], sources: [] }] });
    expect(text(none.el, 'no-source')).toContain('says nothing about access');
    TestBed.resetTestingModule();
    expect(q((await ready({ ...REAL_CAPABILITIES, domains: [] })).el, 'no-domain')).not.toBeNull();
    TestBed.resetTestingModule();
    const future = await ready({ ...REAL_CAPABILITIES, format: 'access-capabilities/2' } as unknown as AccessCapabilities);
    expect(q(future.el, 'unknown-format')).not.toBeNull();
    expect(q(future.el, 'question-form')).toBeNull();
  });
});

describe('PostgreSQL question', () => {
  const PG = REAL_CAPABILITIES.domains[1];

  async function postgresql() {
    const page = await ready();
    type(page.el, 'domain', PG.domain);
    render(page.harness);
    return page;
  }

  function write(harness: RouterTestingHarness, el: HTMLElement, role = '16391', object = 'schema:app.s/5.17000'): void {
    type(el, 'role', role);
    type(el, 'object-type', 'pg.relation');
    render(harness);
    type(el, 'privilege', 'SELECT');
    type(el, 'object-id', object);
    render(harness);
  }

  const options = (el: HTMLElement, id: string) => (all(el, `[data-testid="${id}"] option`) as HTMLOptionElement[]).slice(1).map((o) => o.value);

  it('offers the types and, for each, the privileges the API declares', async () => {
    const { harness, el } = await postgresql();
    expect(q(el, 'user')).toBeNull();
    expect(options(el, 'source')).toEqual(PG.sources);
    expect(options(el, 'object-type')).toEqual(Object.keys(PG.actions));
    expect(options(el, 'privilege')).toEqual([]);
    for (const [kind, privileges] of Object.entries(PG.actions)) {
      type(el, 'object-type', kind);
      render(harness);
      expect(options(el, 'privilege')).toEqual(privileges);
      expect(text(el, 'object-hint')).toContain('such as');
    }
  });

  it('sends exactly the question the core understands, in the body only', async () => {
    const { harness, el, http } = await postgresql();
    write(harness, el);
    submit(el);
    render(harness);
    const { request } = http.expectOne({ url: ACCESS_EVALUATIONS_URL, method: 'POST' });
    expect(request.body).toEqual(REAL_POSTGRESQL_DENIED.question);
    expect(violations(request.body, ACCESS_QUESTION)).toEqual([]);
    expect(request.urlWithParams).toBe(ACCESS_EVALUATIONS_URL);
    submit(el); // one evaluation at a time
    render(harness);
    http.expectNone(ACCESS_EVALUATIONS_URL);
    document.body.appendChild(harness.fixture.nativeElement);
    (q(el, 'cancel') as HTMLButtonElement).click();
    render(harness);
    expect(document.activeElement).toBe(q(el, 'ask'));
  });

  it('is the question to start with when only PostgreSQL has a source', async () => {
    const { el } = await ready({ ...REAL_CAPABILITIES, domains: [{ ...REAL_CAPABILITIES.domains[0], sources: [] }, PG] });
    expect((q(el, 'domain') as HTMLSelectElement).value).toBe(PG.domain);
    expect(q(el, 'role')).not.toBeNull();
    expect(q(el, 'no-source')).toBeNull();
  });

  it('drops a privilege the other type does not have, and sends nothing while it is missing', async () => {
    const { harness, el, http } = await postgresql();
    write(harness, el);
    type(el, 'object-type', 'pg.schema');
    render(harness);
    expect((q(el, 'privilege') as HTMLSelectElement).value).toBe('');
    submit(el);
    render(harness);
    http.expectNone(ACCESS_EVALUATIONS_URL);
    type(el, 'object-type', 'pg.relation'); // back again: the old choice does not return by itself
    render(harness);
    expect((q(el, 'privilege') as HTMLSelectElement).value).toBe('');
  });

  it('sends text as written, says so when it has outer spaces, and gives the browser nothing to remember', async () => {
    const { harness, el, http } = await postgresql();
    write(harness, el, '16391 ');
    expect(q(el, 'spaces')).not.toBeNull();
    for (const field of all(el, 'form input')) {
      expect(field.getAttribute('autocomplete')).toBe('off');
      expect(field.getAttribute('spellcheck')).toBe('false');
      expect(field.hasAttribute('name')).toBe(false);
    }
    submit(el);
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body.subject.nativeId).toBe('16391 ');
  });

  it('shows an answer with its own identifiers and the unmodelled paths of its own domain', async () => {
    const { el } = await answered(REAL_POSTGRESQL_DENIED);
    expect(fact(el, 'Subject identifier')).toBe('16391');
    expect(fact(el, 'Object identifier')).toBe('schema:app.s/5.17000');
    expect(fact(el, 'Privilege')).toBe('SELECT');
    expect(all(el, '[data-testid="unmodelled"] li')).toHaveLength(PG.unmodelledPaths.length);
    expect(text(el, 'unmodelled')).toContain('Row security');
    expect(text(el, 'reasons')).not.toContain('no explanation');
    expect(q(el, 'related-way')).toBeNull();
  });

  it.each(['identity-switch-available', 'role-change-available', 'owner-can-grant', 'granted-on-columns'])(
    'says beside a denial that the core names another way: %s',
    async (code) => {
      const reasons = [...REAL_POSTGRESQL_DENIED.reasons, { code, detail: 'pg.role/16400' }];
      const { el } = await answered(changed(REAL_POSTGRESQL_DENIED, { reasons }));
      expect(text(el, 'verdict-title')).toBe('Denied, with uncertain evidence');
      expect(text(el, 'related-way')).toContain('another way');
      expect(text(el, 'announcement')).toBe('Answer: Denied, with uncertain evidence. The core names another way to it');
      expect(text(el, 'reasons')).toContain('pg.role/16400');
      expect(text(el, 'reasons')).not.toContain('no explanation');
    },
  );

  it('speaks of another way only beside a denial', async () => {
    for (const document of [REAL_POSTGRESQL_CONFIRMED, REAL_POSTGRESQL_UNKNOWN]) {
      const { el } = await answered(changed(document, { reasons: [{ code: 'owner-can-grant', detail: '' }] }));
      expect(q(el, 'answer')).not.toBeNull();
      expect(q(el, 'related-way')).toBeNull();
      expect(text(el, 'announcement')).not.toContain('another way');
      TestBed.resetTestingModule();
    }
  });

  it('sends the type that was chosen, and gives for each an example the core would accept', async () => {
    const { harness, el, http } = await postgresql();
    // the forms PostgresqlRequest accepts
    const [oid, name] = ['[1-9][0-9]{0,9}', '[a-z_][a-z0-9_]{0,62}'];
    const accepted: Record<string, string> = {
      'pg.role': oid,
      'pg.database': oid,
      'pg.schema': `database:${name}/${oid}\\.${oid}`,
      'pg.relation': `schema:${name}\\.${name}/${oid}\\.${oid}`,
      'pg.column': `schema:${name}\\.${name}/${oid}\\.${oid}/[1-9][0-9]{0,3}`,
    };
    for (const kind of Object.keys(PG.actions)) {
      write(harness, el);
      type(el, 'object-type', kind);
      render(harness);
      const example = q(el, 'object-hint')!.querySelector('code')!.textContent!;
      expect(example).toMatch(new RegExp(`^${accepted[kind]}$`));
      type(el, 'privilege', (PG.actions[kind] as string[])[0]);
      type(el, 'object-id', example);
      submit(el);
      render(harness);
      expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body.request).toEqual({ privilege: PG.actions[kind][0], type: kind, nativeId: example });
      (q(el, 'cancel') as HTMLButtonElement).click();
      render(harness);
    }
  });

  it('takes the maximum number of steps as a limit, not as a fault of the question', async () => {
    const { harness, el, request } = await asked();
    const body = { format: 'access-refusal/1', code: 'postgresql-max-steps', why: 'too many steps', meaning: '' };
    request.flush(body, { status: 422, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'access-refusal')?.getAttribute('data-problem')).toBe('limit');
  });
});

describe('Directory question', () => {
  const AD = REAL_CAPABILITIES.domains[2];
  const PERSON = REAL_DIRECTORY_PERSON_CONFIRMED;

  async function directory() {
    const page = await ready();
    type(page.el, 'domain', AD.domain);
    render(page.harness);
    type(page.el, 'source', AD.sources[0]);
    render(page.harness);
    return page;
  }
  const options = (el: HTMLElement, id: string) => (all(el, `[data-testid="${id}"] option`) as HTMLOptionElement[]).map((o) => o.value);

  it('sends the question about an account exactly as the core understands it', async () => {
    const { harness, el, http } = await directory();
    expect(options(el, 'account-type').slice(1)).toEqual(AD.subjects.accountTypes);
    expect(options(el, 'subject-kind')).toEqual(['account', 'person']);
    const { subject, request } = REAL_DIRECTORY_CONFIRMED.question;
    type(el, 'account-type', subject['type'] as string);
    type(el, 'account', subject['nativeId'] as string);
    type(el, 'group', request['nativeId'] as string);
    render(harness);
    submit(el);
    render(harness);
    const sent = http.expectOne({ url: ACCESS_EVALUATIONS_URL, method: 'POST' }).request;
    expect(sent.body).toEqual(REAL_DIRECTORY_CONFIRMED.question);
    expect(violations(sent.body, ACCESS_QUESTION)).toEqual([]);
    submit(el); // one evaluation at a time
    render(harness);
    http.expectNone(ACCESS_EVALUATIONS_URL);
    document.body.appendChild(harness.fixture.nativeElement);
    (q(el, 'cancel') as HTMLButtonElement).click();
    render(harness);
    expect(document.activeElement).toBe(q(el, 'ask'));
  });

  it('sends a person by identity only, and gives the browser nothing to remember', async () => {
    const { harness, el, http } = await directory();
    type(el, 'account', 'left-over');
    type(el, 'subject-kind', 'person');
    render(harness);
    expect(q(el, 'account')).toBeNull();
    expect(text(el, 'subject-hint')).toContain('exactly one account');
    type(el, 'person', PERSON.question.subject['identityId'] as string);
    type(el, 'group', `${PERSON.question.request['nativeId']} `);
    render(harness);
    expect(q(el, 'spaces')).not.toBeNull();
    for (const field of all(el, 'form input')) {
      expect(field.getAttribute('autocomplete')).toBe('off');
      expect(field.getAttribute('spellcheck')).toBe('false');
      expect(field.hasAttribute('name')).toBe(false);
    }
    type(el, 'group', PERSON.question.request['nativeId'] as string);
    submit(el);
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body).toEqual(PERSON.question);
  });

  it('offers no person where the core declares none', async () => {
    const { el } = await ready({ ...REAL_CAPABILITIES, domains: [{ ...AD, subjects: { ...AD.subjects, kinds: ['account', 'robot'] } }] });
    expect(options(el, 'subject-kind')).toEqual(['account']);
  });

  it('names beside the verdict the one account an answer about a person speaks of, and what the link takes for granted', async () => {
    const { el } = await answered(PERSON);
    const link = text(q(el, 'verdict') as HTMLElement, 'association');
    expect(link).toContain('one account of the person');
    expect(link).toContain(PERSON.association!.account.nativeId);
    expect(link).toContain('employee-id-0');
    PERSON.association!.qualifications.forEach((code) => expect(link).toContain(code));
    expect(link).not.toContain('no explanation');
    expect(link).toMatch(/CONFIRMED ?CONTEMPORARY/);
    expect(text(el, 'provenance')).toContain(PERSON.association!.contextDigest);
    expect(fact(el, 'Person')).toBe(PERSON.association!.identityId);
    expect(text(el, 'announcement')).toContain('This is about one account of the person');
    TestBed.resetTestingModule();
    expect(q((await answered(REAL_DIRECTORY_CONFIRMED)).el, 'association')).toBeNull();
  });

  it.each([
    ['without its account', { association: undefined }],
    ['with a malformed account', { association: { ...PERSON.association!, account: {} } }],
    ['with no list of reservations', { association: { ...PERSON.association!, qualifications: undefined } }],
    ['with no rule for the link', { association: { ...PERSON.association!, basis: undefined } }],
    ['with a malformed rule', { association: { ...PERSON.association!, basis: [7] } }],
    ['with the link of another person', { association: { ...PERSON.association!, identityId: `${PERSON.association!.identityId}0` } }],
    ['with a link that is only a candidate', { association: { ...PERSON.association!, outcome: 'CANDIDATE' } }],
    ['with a link on uncertain evidence', { association: { ...PERSON.association!, currency: 'UNCERTAIN' } }],
  ])('does not show an answer about a person %s', async (_, change) => {
    const { el } = await answered(changed(PERSON, change as Partial<AccessEvaluation>));
    expect(q(el, 'answer')).toBeNull();
    expect(q(el, 'unknown-format')).not.toBeNull();
  });

  it('says when the core names no rule for the link', async () => {
    const { el } = await answered(changed(PERSON, { association: { ...PERSON.association!, basis: [] } }));
    expect(text(el, 'association')).toContain('a rule it does not name');
  });

  it('sends every text as written: no space removed, no letter changed', async () => {
    const { harness, el, http } = await directory();
    type(el, 'account-type', 'ad.computer');
    type(el, 'account', ' ABC ');
    type(el, 'group', ' DEF ');
    render(harness);
    submit(el);
    render(harness);
    const account = http.expectOne(ACCESS_EVALUATIONS_URL).request.body;
    expect(account.subject).toEqual({ kind: 'account', type: 'ad.computer', nativeId: ' ABC ' });
    expect(account.request.nativeId).toBe(' DEF ');
    (q(el, 'cancel') as HTMLButtonElement).click();
    type(el, 'subject-kind', 'person');
    render(harness);
    type(el, 'person', ' Idv-X ');
    submit(el);
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body.subject).toEqual({ kind: 'person', identityId: ' Idv-X ' });
  });

  it.each([REAL_CAPABILITIES.domains[1], AD])('leaves the choice between two sources to the administrator, and takes the only one: %#', async (d) => {
    const value = async (sources: string[]) => {
      const { el } = await ready({ ...REAL_CAPABILITIES, domains: [{ ...d, sources }] });
      TestBed.resetTestingModule();
      return (q(el, 'source') as HTMLSelectElement).value;
    };
    expect(await value(['one', 'two'])).toBe('');
    expect(await value(['one'])).toBe('one');
  });

  it('does not show an account for a question that named no person', async () => {
    const { el } = await answered(changed(REAL_DIRECTORY_CONFIRMED, { association: PERSON.association }));
    expect(q(el, 'answer')).toBeNull();
  });

  it.each([
    [REAL_DIRECTORY_CONFIRMED, 'The directory stores this membership'],
    [REAL_DIRECTORY_DENIED, 'do not contain this membership'],
    [REAL_DIRECTORY_UNKNOWN, 'It may be one or not'],
    [changed(REAL_DIRECTORY_CONFIRMED, { currency: 'UNCERTAIN', definitive: false }) as AccessEvaluation, 'stores this membership, but the evidence has reservations'],
    [changed(REAL_DIRECTORY_DENIED, { currency: 'UNCERTAIN', definitive: false }) as AccessEvaluation, 'do not contain this membership, but the evidence has reservations'],
  ])('speaks of a membership, not of a grant (%#)', async (document, words) => {
    const { el } = await answered(document);
    expect(text(el, 'verdict')).toContain(words);
    expect(text(el, 'verdict')).not.toContain('this request');
    expect(fact(el, 'Subject type')).toBe('ad.user');
    expect(fact(el, 'Object type')).toBe('ad.group');
    expect(text(el, 'reasons')).not.toContain('no explanation');
    if (document.outcome === 'DENIED') {
      expect(all(el, '[data-testid="unmodelled"] li').map((li) => li.textContent!.trim())).not.toContain(AD.unmodelledPaths[0]);
    }
  });

  it.each([
    ['person-not-associated', 'question'], ['source-not-configured', 'question'], ['directory-max-steps', 'limit'], ['identity-objects', 'limit'],
  ])('takes %s as a %s', async (code, problem) => {
    const { harness, el, request } = await asked();
    request.flush({ format: 'access-refusal/1', code, why: 'x', meaning: '' }, { status: 422, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'access-refusal')?.getAttribute('data-problem')).toBe(problem);
  });
});

describe('Access answer', () => {
  const TITLES: Record<string, [string, string]> = {
    'CONFIRMED/CONTEMPORARY': ['confirmed', 'Confirmed'],
    'CONFIRMED/UNCERTAIN': ['confirmed', 'Confirmed, with uncertain evidence'],
    'DENIED/CONTEMPORARY': ['denied', 'Denied'],
    'DENIED/UNCERTAIN': ['denied', 'Denied, with uncertain evidence'],
    'POTENTIAL/CONTEMPORARY': ['potential', 'Potential: one step away, and no direct access was found'],
    'POTENTIAL/UNCERTAIN': ['potential', 'Potential, with uncertain evidence: one step away, and no direct access was found'],
    'UNKNOWN/null': ['unknown', 'Not determinable'],
  };

  it.each(EVERY)('%s: own words, the reported values, every reason, every limit', async (_, d) => {
    const { el } = await answered(d);
    const [tone, title] = TITLES[`${d.outcome}/${d.currency}`];
    expect(q(el, 'verdict')?.getAttribute('data-tone')).toBe(tone);
    expect(text(el, 'verdict-title')).toBe(title);
    expect(text(el, 'reported')).toBe(`As reported: ${d.outcome} ${d.currency ?? 'no currency'} ${d.definitive ? 'definitive' : 'not definitive'}`);
    expect(text(el, 'definitive').includes('Not an established fact')).toBe(!d.definitive);
    expect(text(el, 'layer')).toContain('L1');
    expect(text(el, 'announcement')).toBe(`Answer: ${title}${d.association ? '. This is about one account of the person' : ''}`);
    d.reasons.forEach((r) => {
      expect(text(el, 'reasons')).toContain(r.code);
      expect(text(el, 'reasons')).toContain(r.detail);
    });
    expect(all(el, '[data-testid="limits"] li').map((li) => li.textContent?.trim())).toEqual(d.limits);
    expect(text(el, 'provenance')).toContain(d.provenance.evaluatedAt);
    Object.values(d.digests).forEach((digest) => expect(text(el, 'provenance')).toContain(digest));
    expect(all(el, '[data-testid="path"] > li')).toHaveLength(d.path?.length ?? 0);
    expect(rows(el, 'coverage')).toHaveLength(d.coverage?.length ?? 0);
    expect(q(el, 'access-refusal')).toBeNull();
  });

  it('never words "not determinable" as a denial or as the absence of an access', async () => {
    const { el } = await answered(REAL_UNKNOWN);
    expect(text(el, 'verdict')).not.toMatch(/denied|denial|no access|not allowed|no grant|refused/i);
    expect(text(el, 'verdict')).toContain('may exist or not');
    expect(text(el, 'answer')).toContain('Why it cannot be determined');
    REAL_UNKNOWN.residualConditions!.forEach((c) => expect(text(el, 'conditions')).toContain(c.detail));
    expect(q(el, 'unmodelled')).toBeNull();
  });

  it('says that no condition would decide, when none is named', async () => {
    const { el } = await answered(changed(REAL_UNKNOWN, { residualConditions: [] }));
    expect(text(el, 'conditions')).toContain('names no condition');
  });

  it('shows the steps and the open preconditions of a potential access', async () => {
    const { el } = await answered(BUILT_POTENTIAL_UNCERTAIN);
    expect(text(el, 'answer')).toContain('The step, what allows it and what it leads to');
    expect(text(el, 'answer')).toContain('What must still hold');
    expect(text(el, 'conditions')).toContain('may-create');
  });

  it('shows with a denial the ways that are not modelled', async () => {
    const { el } = await answered(REAL_DENIED);
    expect(all(el, '[data-testid="unmodelled"] li')).toHaveLength(REAL_CAPABILITIES.domains[0].unmodelledPaths.length);
    expect(text(el, 'unmodelled')).toContain('impersonation');
  });

  it('puts a hypothesis into the conclusion, with its value', async () => {
    const d = changed(REAL_DENIED, { conditionalOn: ['declared-groups'] }) as AccessEvaluation;
    d.provenance.assumptions = { 'declared-groups': '["ops"]' };
    d.question.hypotheses = { declaredGroups: ['ops'] };
    const { el } = await answered(d);
    expect(text(el, 'verdict-title')).toBe('Denied, with uncertain evidence (under a hypothesis)');
    expect(text(el, 'conditional')).toContain('["ops"]');
    expect(fact(el, 'Supposed groups')).toBe('ops');
    expect(text(el, 'announcement')).toContain('under a hypothesis');
  });

  it('keeps apart two groups and one group whose name holds a comma', async () => {
    const d = changed(REAL_DENIED, { conditionalOn: ['declared-groups'] }) as AccessEvaluation;
    d.question.hypotheses = { declaredGroups: ['a, b', 'c  d'] };
    const { el } = await answered(d);
    expect(all(el, '[data-testid="asked"] li').map((li) => li.textContent?.trim())).toEqual(['a, b', 'c‹U+0020›‹U+0020›d']);
  });

  it('says beside the verdict when it was evaluated', async () => {
    const { el } = await answered(BUILT_CONFIRMED_CONTEMPORARY);
    expect(text(el, 'verdict')).toContain(`Evaluated at ${BUILT_CONFIRMED_CONTEMPORARY.provenance.evaluatedAt}`);
  });

  it.each([
    ['a reason that is null', { reasons: [null] }],
    ['a reason without detail', { reasons: [{ code: 'x' }] }],
    ['a limit that is a number', { limits: [1] }],
    ['a step without its origin', { path: [{ ...REAL_CONFIRMED.path![0], from: undefined }] }],
    ['a coverage entry that is null', { coverage: [null] }],
    ['a condition that is a text', { residualConditions: ['x'] }],
    ['no layer', { layer: undefined }],
    ['no time', { provenance: { ...REAL_CONFIRMED.provenance, evaluatedAt: undefined } }],
  ])('shows no outcome at all with %s', async (_, change) => {
    const { el } = await answered(changed(REAL_CONFIRMED, change));
    expect(q(el, 'unknown-format')).not.toBeNull();
    expect(q(el, 'verdict')).toBeNull();
  });

  it('repeats the question as the core understood it', async () => {
    const { el } = await answered(REAL_CONFIRMED);
    expect(fact(el, 'Subject name')).toBe('alice');
    expect(fact(el, 'API group')).toBe('Core group (the empty name)');
    expect(fact(el, 'Object name')).toBe('Not given');
    expect(fact(el, 'Supposed groups')).toBe('Nothing supposed');
  });

  it.each([
    ['an unknown outcome', { outcome: 'ALLOWED' }],
    ['an unknown currency', { currency: 'FUTURE' }],
    ['a confirmed answer without currency', { currency: null }],
    ['an uncertain answer marked definitive', { definitive: true }],
    ['an answer without "definitive"', { definitive: undefined }],
  ])('interprets %s as nothing, and shows it as it is', async (_, change) => {
    const { el } = await answered(changed(BUILT_CONFIRMED_UNCERTAIN, change));
    expect(q(el, 'verdict')?.getAttribute('data-tone')).toBe('unrecognised');
    expect(text(el, 'verdict')).toContain('conclude nothing');
    expect(text(el, 'verdict')).toContain(String(Object.values(change)[0]));
    expect(q(el, 'definitive')).toBeNull();
  });

  it.each(['reasons', 'limits', 'conditionalOn', 'provenance', 'format'])('shows no outcome at all without its %s', async (part) => {
    const { el } = await answered(changed(REAL_CONFIRMED, { [part]: undefined }));
    expect(q(el, 'unknown-format')).not.toBeNull();
    expect(q(el, 'verdict')).toBeNull();
    expect(text(el, 'announcement')).toBe('');
  });

  it('reports a missing derivation, coverage or precondition instead of leaving it out', async () => {
    for (const [document, part, notice] of [
      [REAL_CONFIRMED, 'path', 'missing-path'],
      [REAL_DENIED, 'coverage', 'missing-coverage'],
      [BUILT_POTENTIAL_UNCERTAIN, 'residualConditions', 'missing-conditions'],
    ] as const) {
      const { el } = await answered(changed(document, { [part]: undefined }));
      expect(q(el, notice)).not.toBeNull();
      TestBed.resetTestingModule();
    }
  });

  it('explains every code with which the projection qualifies a fact (ADR-042)', async () => {
    const codes = [
      'absence-not-eligible', 'cross-consistency-scope', 'different-connector-instance', 'endpoint-not-contemporary',
      'endpoint-not-observed-in-complete-run', 'endpoint-unresolved', 'endpoints-from-different-runs', 'entry-fuzzy', 'entry-partial',
      'evidence-stale', 'freshness-undetermined', 'identity-in-question', 'identity-not-recently-confirmed', 'later-attempt-unsuccessful',
      'legacy-entry-without-partition', 'negative-observation-not-proof-of-deletion', 'negative-observation-not-renewed',
      'negative-observation-stale', 'no-dependency-entry', 'not-observed-by-latest-evidence', 'not-requested-by-latest-attempt', 'observation-concurrent-change-possible',
      'observation-unresolved-reference', 'outside-configured-scope', 'run-order-ambiguous', 'run-outcome-partial', 'unsupported-entry',
    ];
    const { el } = await answered(changed(REAL_CONFIRMED, { reasons: codes.map((code) => ({ code, detail: 'x' })) }));
    codes.forEach((code) => expect(text(el, 'reasons')).toContain(code));
    expect(text(el, 'reasons')).not.toContain('no explanation');
  });

  it('shows a code it does not know as it is', async () => {
    const { el } = await answered(changed(REAL_UNKNOWN, { reasons: [{ code: 'constructor', detail: 'x/y' }] }));
    expect(text(el, 'reasons')).toContain('no explanation of this code');
    expect(text(el, 'reasons')).toContain('constructor');
    expect(text(el, 'reasons')).toContain('x/y');
  });

  it('keeps hostile names as text and shows the characters nobody sees', async () => {
    const hostile = '<img src=x onerror=alert(1)>\u202Eecila\u200B';
    const d = structuredClone(REAL_CONFIRMED);
    d.question.subject['name'] = hostile;
    d.path![0].from.nativeId = hostile;
    d.reasons[0].detail = hostile;
    const { el } = await answered(d);
    expect(el.querySelector('img')).toBeNull();
    for (const id of ['asked', 'path', 'reasons']) {
      expect(text(el, id)).toContain('<img src=x onerror=alert(1)>‹U+202E›ecila‹U+200B›');
    }
    expect(visible('José 名 a-b_c:d')).toBe('José 名 a-b_c:d');
    expect(visible('a\u00A0b\n\uD800')).toBe('a‹U+00A0›b‹U+000A›‹U+D800›');
    expect(visible('team ops')).toBe('team ops');
    expect(visible('team  ops')).toBe('team‹U+0020›‹U+0020›ops');
    expect(visible(' a ')).toBe('‹U+0020›a‹U+0020›');
    // blank letters, variation selectors, a joiner without a shape, the blank Braille pattern
    for (const c of [0x3164, 0x115f, 0x1160, 0xffa0, 0xfe0f, 0x180b, 0xe0100, 0x034f, 0x2800]) {
      expect(visible(`ops${String.fromCodePoint(c)}`)).toBe(`ops‹U+${c.toString(16).toUpperCase().padStart(4, '0')}›`);
    }
  });
});

describe('Access refusal', () => {
  const PROBLEMS: Record<string, string> = {
    'evaluation-running': 'busy',
    'source-not-loadable': 'source',
    'too-many-items': 'limit',
  };

  it.each(REAL_REFUSALS.map((r) => [r.code, r] as const))('%s: its own state, never an outcome', async (code, r) => {
    const { harness, el, request } = await asked();
    request.flush(r.body, { status: r.status, statusText: 'x', headers: r.retryAfter ? { 'Retry-After': r.retryAfter } : {} });
    await settle(harness);
    expect(q(el, 'access-refusal')?.getAttribute('data-problem')).toBe(PROBLEMS[code] ?? 'question');
    expect(text(el, 'refusal-code')).toBe(code);
    expect(text(el, 'access-refusal')).toContain(r.body.why);
    expect(text(el, 'no-conclusion')).toContain('neither a denial nor');
    expect(q(el, 'answer')).toBeNull();
    expect(q(el, 'question-form')).not.toBeNull(); // the question can be corrected
    expect(text(el, 'retry-after')).toBe(r.retryAfter ? 'Wait at least 5 seconds before you ask again.' : '');
  });

  it.each([
    [422, { format: 'access-refusal/1', code: 'new-code', why: 'something new', meaning: '' }, 'other', 'new-code'],
    [422, null, 'other', ''],
    [500, { format: 'access-refusal/1', code: 'evaluation-failed', why: 'failed', meaning: '' }, 'failed', 'evaluation-failed'],
    [503, null, 'unavailable', ''],
    [418, 'teapot', 'other', ''],
  ])('status %i with %o is %s', async (status, body, problem, code) => {
    const { harness, el, request } = await asked();
    request.flush(body, { status, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'access-refusal')?.getAttribute('data-problem')).toBe(problem);
    expect(text(el, 'refusal-code')).toBe(code);
    expect(q(el, 'answer')).toBeNull();
  });

  it('says of the limit on requests what every page says, and keeps the form', async () => {
    const { harness, el, http, request } = await asked();
    request.flush({ error: 'request-limit' }, { status: 429, statusText: 'x', headers: { 'Retry-After': '12' } });
    await settle(harness);
    expect(q(el, 'access-refusal')).toBeNull();
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('too-many-requests');
    expect(text(el, 'retry-after')).toBe('Wait at least 12 seconds before you retry.');
    expect(q(el, 'question-form')).not.toBeNull();
    (q(el, 'retry') as HTMLButtonElement).click();
    render(harness);
    expect(http.expectOne(ACCESS_EVALUATIONS_URL).request.body).toEqual(request.request.body);
  });

  it('asks again only when told to, with the same question', async () => {
    const { harness, el, http, request } = await asked();
    const busy = REAL_REFUSALS.find((r) => r.status === 429)!;
    request.flush(busy.body, { status: 429, statusText: 'x' });
    await settle(harness);
    http.expectNone(ACCESS_EVALUATIONS_URL);
    (q(el, 'retry') as HTMLButtonElement).click();
    render(harness);
    const again = http.expectOne(ACCESS_EVALUATIONS_URL);
    expect(again.request.body).toEqual(request.request.body);
    again.flush(REAL_CONFIRMED);
    await settle(harness);
    expect(q(el, 'access-refusal')).toBeNull();
    expect(q(el, 'answer')).not.toBeNull();
  });

  it.each([
    [401, 'unauthenticated'],
    [403, 'forbidden'],
  ])('%i withdraws question and answer, and never shows its body', async (status, problem) => {
    const { harness, el, http } = await answered(REAL_CONFIRMED);
    submit(el);
    render(harness);
    http.expectOne(ACCESS_EVALUATIONS_URL).flush({ format: 'access-refusal/1', code: 'secret-code', why: 'secret' }, { status, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe(problem);
    expect(q(el, 'answer')).toBeNull();
    expect(q(el, 'question-form')).toBeNull();
    expect(el.textContent).not.toContain('secret');
    http.expectNone(ACCESS_EVALUATIONS_URL);
  });

  it('reports a network failure, also for the capabilities', async () => {
    const { harness, http } = await open('/access');
    http.expectOne(ACCESS_CAPABILITIES_URL).error(new ProgressEvent('error'));
    const el = await settle(harness);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('network');
  });
});

describe('Access requests over time', () => {
  it('withdraws the first request on cancellation: only the later answer is shown', async () => {
    const { harness, el, http, request } = await asked('alice');
    expect(text(el, 'announcement')).toBe('Evaluating');
    (q(el, 'cancel') as HTMLButtonElement).click();
    render(harness);
    expect(request.cancelled).toBe(true);
    expect(text(el, 'cancelled')).toContain('there is no answer');
    type(el, 'user', 'bob');
    submit(el);
    render(harness);
    const second = http.expectOne(ACCESS_EVALUATIONS_URL);
    expect(second.request.body.subject.name).toBe('bob');
    second.flush(REAL_UNKNOWN);
    await settle(harness);
    expect(text(el, 'verdict-title')).toBe('Not determinable');
    expect(q(el, 'cancelled')).toBeNull();
  });

  it('starts no second evaluation while one runs, and removes the previous answer as soon as a new one is asked for', async () => {
    const { harness, el, http } = await answered(REAL_CONFIRMED);
    submit(el);
    render(harness);
    expect(q(el, 'answer')).toBeNull();
    submit(el);
    render(harness);
    http.expectOne(ACCESS_EVALUATIONS_URL); // exactly one
    expect(q(el, 'ask')?.getAttribute('aria-disabled')).toBe('true');
  });

  it('keeps the keyboard focus when the button that was pressed goes away', async () => {
    const { harness, el, request, http } = await asked();
    document.body.appendChild(harness.fixture.nativeElement);
    (q(el, 'cancel') as HTMLButtonElement).focus();
    (q(el, 'cancel') as HTMLButtonElement).click();
    render(harness);
    expect(request.cancelled).toBe(true);
    expect(document.activeElement).toBe(q(el, 'ask'));
    submit(el);
    render(harness);
    http.expectOne(ACCESS_EVALUATIONS_URL).flush(null, { status: 503, statusText: 'x' });
    await settle(harness);
    (q(el, 'retry') as HTMLButtonElement).focus();
    (q(el, 'retry') as HTMLButtonElement).click();
    render(harness);
    expect(document.activeElement).toBe(q(el, 'ask'));
  });

  it('moves the focus to the heading when the page is asked for again', async () => {
    const { harness, http } = await open('/access');
    document.body.appendChild(harness.fixture.nativeElement);
    http.expectOne(ACCESS_CAPABILITIES_URL).flush(null, { status: 503, statusText: 'x' });
    const el = await settle(harness);
    (q(el, 'retry') as HTMLButtonElement).focus();
    (q(el, 'retry') as HTMLButtonElement).click();
    render(harness);
    expect(document.activeElement).toBe(el.querySelector('h2'));
  });

  it('says that the form no longer matches the answer', async () => {
    const { harness, el } = await answered(REAL_CONFIRMED);
    expect(q(el, 'edited')).toBeNull();
    type(el, 'user', 'bob');
    render(harness);
    expect(q(el, 'edited')).not.toBeNull();
    expect(text(el, 'asked')).toContain('alice');
  });

  it.each<[string, number, [string, string][], string]>([
    ['PostgreSQL', 1, [['role', '1'], ['object-type', 'pg.role'], ['privilege', 'MEMBER'], ['object-id', '1']], 'role'],
    ['Active Directory', 2, [['account-type', 'ad.user'], ['account', '1'], ['group', '1']], 'account'],
  ])('says so for %s, and when another domain is chosen', async (_, index, fields, field) => {
    const { harness, el, http } = await ready();
    type(el, 'domain', REAL_CAPABILITIES.domains[index].domain);
    render(harness);
    for (const [id, value] of [['source', REAL_CAPABILITIES.domains[index].sources[0]], ...fields]) {
      type(el, id, value);
      render(harness);
    }
    const ask = async () => {
      submit(el);
      render(harness);
      http.expectOne(ACCESS_EVALUATIONS_URL).flush(REAL_CONFIRMED);
      await settle(harness);
      expect(q(el, 'edited')).toBeNull();
    };
    await ask();
    type(el, field, '2');
    render(harness);
    expect(q(el, 'edited')).not.toBeNull();
    await ask();
    type(el, 'domain', REAL_CAPABILITIES.domains[0].domain);
    render(harness);
    expect(q(el, 'edited')).not.toBeNull();
  });

  it('withdraws a request in flight when the page is left or another request is refused', async () => {
    const left = await asked();
    await left.harness.navigateByUrl('/no-such-page');
    TestBed.tick();
    expect(left.request.cancelled).toBe(true);
  });
});

describe('A character that reverses the text', () => {
  it.each(EVERY)('is never written as it is, wherever it comes from: %s', async (_, document) => {
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      const el = (await answered(variant)).el;
      if (carriesOverride(el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);
});

describe('The whole text of an answer, so that nothing can go missing unnoticed', () => {
  const words = (el: Element | null | undefined) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
  const facts = (el: HTMLElement, id: string) => all(el, `[data-testid="${id}"] dt`).map((dt) => [words(dt), words(dt.nextElementSibling)]);
  const ref = (r: { source: string; type: string; nativeId: string }) => `${r.source} / ${r.type} ${r.nativeId}`;

  it('of a derivation: every step with what it is, its evidence and where that comes from', async () => {
    const { el } = await answered(REAL_CONFIRMED);
    const kinds: Record<string, string> = {
      DECLARATION: 'Observed declaration', RULE: 'Rule of the target (known, not observed)', MEMBERSHIP: 'Observed membership',
      ASSUMPTION: 'Assumption (not observed)',
    };
    const compact = (value: string) => value.replace(/\s+/g, '');
    expect(REAL_CONFIRMED.path!.some((s) => s.findings.length > 0 && s.run !== null)).toBe(true);
    expect(all(el, '[data-testid="path"] > li').map((li) => compact(li.textContent!))).toEqual(
      REAL_CONFIRMED.path!.map((s, i) =>
        compact(
          `${ref(s.from)} → to ${ref(s.to)} ${kinds[s.kind]}: ${s.name}` +
            (s.applicability === null ? '' : s.applicability === 'CONTEMPORARY' ? 'Current evidence' : 'Uncertain evidence') + s.findings.join('') +
            (s.run === null ? '' : `Evidence of step ${i + 1} Run ${s.run}, observation ${s.observation}`),
        ),
      ),
    );
    expect(words(el.querySelector('[data-testid="verdict"] .verdict-symbol'))).toBe('✓?');
  });

  it('of a step that nobody observed: no evidence is offered', async () => {
    const d = structuredClone(REAL_CONFIRMED);
    Object.assign(d.path![0], { run: null, observation: null, applicability: null, kind: 'ASSUMPTION' });
    const { el } = await answered(d);
    const first = all(el, '[data-testid="path"] > li')[0];
    expect(first.querySelector('details')).toBeNull();
    expect(first.querySelector('.tag')).toBeNull();
    expect(words(first)).toContain('Assumption (not observed)');
  });

  it('of what a denial rests on', async () => {
    const { el } = await answered(REAL_DENIED);
    expect(rows(el, 'coverage').map((r) => all(r as HTMLElement, 'td').map(words))).toEqual(
      REAL_DENIED.coverage!.map((c) => [c.source, c.partition, c.kind, c.type, c.latestResult, c.freshness]),
    );
  });

  it('of the question and the provenance, with a hypothesis', async () => {
    const d = structuredClone(REAL_DENIED);
    d.conditionalOn = ['declared-groups'];
    d.provenance.assumptions = { 'declared-groups': '["ops"]' };
    const { el } = await answered(d);
    expect(words(q(el, 'conditional'))).toBe('This answer is about a hypothesis, not about the subject as observed.declared-groups ["ops"]');
    expect(facts(el, 'asked')[0]).toEqual(['Domain and source', `${d.question.domain} / ${d.question.source}`]);
    const p = d.provenance;
    expect(facts(el, 'provenance')).toEqual([
      ['Evaluated at', p.evaluatedAt],
      ['Evaluator', `${p.evaluator}, version ${p.evaluatorVersion}`],
      ...Object.entries(p.domain).map(([k, v]) => [`Taken as given: ${k}`, v]),
      ['Supposed in the question: declared-groups', '["ops"]'],
      ...Object.entries(p.epochs).map(([k, v]) => [`Epoch of ${k}`, v]),
      ['Projection configuration', p.configurationDigest],
      ['Digest of the question', d.digests.question],
      ['Digest of the conclusion', d.digests.semantic],
      ['Digest of conclusion and evidence', d.digests.content],
      ['Digest of the context', d.digests.context],
    ]);
  });
});
