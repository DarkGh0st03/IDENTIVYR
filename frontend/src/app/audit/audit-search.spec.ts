/* The search in the audit page (UIR-013), with answers of the real ledger API, through the router, interceptor and HTTP testing backend. */
import { TestBed } from '@angular/core/testing';
import { Location } from '@angular/common';
import { Router } from '@angular/router';
import { AUDIT_SEARCH_PAGE, violations } from '../../testing/contract-schema';
import * as LIST from '../../testing/audit-documents';
import * as DOC from '../../testing/audit-search-documents';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import { AUDIT_EVENTS_URL } from './audit-api';
import { Criteria, KNOWN_ACTIONS, KNOWN_TARGET_TYPES, NO_CRITERIA, isPublic, isSearchPage, problems } from './audit-search';
import { AuditSearchPage } from './audit.models';

const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLElement).click();
const url = () => TestBed.inject(Router).url;
type Page = Awaited<ReturnType<typeof open>>;

function fill(el: HTMLElement, values: Partial<Criteria> & { after?: string }) {
  for (const [name, value] of Object.entries(values)) (q(el, `search-${name}`) as HTMLInputElement).value = value;
}

/** The one request that is waiting, with its parameters. */
function asked(p: Page) {
  TestBed.tick();
  const r = p.http.expectOne((x) => x.url === AUDIT_EVENTS_URL);
  return { params: decodeURIComponent(r.request.params.toString()), flush: (b: unknown) => r.flush(b as object) };
}

async function answer(p: Page, body: unknown) {
  asked(p).flush(body);
  return settle(p.harness);
}

/** What a click starts: the navigation ends, and a request stays open. */
async function moved(p: Page) {
  await new Promise((done) => setTimeout(done));
  p.harness.detectChanges();
  return p.harness.routeNativeElement as HTMLElement;
}

/** The plain page, then a search from the form. The answer to it is still to come. */
async function searched(values: Partial<Criteria> & { after?: string }, from = '/audit') {
  const p = await open(from);
  const el = await answer(p, from.includes('after') ? LIST.END : LIST.EVENTS);
  fill(el, values);
  click(el, 'search');
  await moved(p);
  return p;
}

/** The next part of the search for alice, with something left. */
const LATER = { events: [], nextAfter: 6, search: { ...DOC.ALICE_REST.search, through: 6 } };

describe('A search in the ledger', () => {
  it('fits the contract', () => {
    for (const page of Object.values(DOC)) expect(violations(page, AUDIT_SEARCH_PAGE)).toEqual([]);
  });

  it('shows what matches, how far it looked and what it looked for', async () => {
    const p = await searched({ actorId: 'alice' });
    const r = asked(p);
    expect(r.params).toBe('recordClass=AUDIT&actorId=alice&after=0&limit=50');
    expect(text(p.harness.routeNativeElement!, 'loading')).toBe('Searching the ledger…');
    expect(text(p.harness.routeNativeElement!, 'announcement')).toBe('Searching the ledger');
    r.flush(DOC.ALICE_REST);
    const el = await settle(p.harness);
    expect(rows(el, 'audit-events').map((x) => x.querySelector('td')!.textContent)).toEqual(['1', '4']);
    expect(text(el, 'reach')).toBe('2 audit events match in numbers 1 to 4. The rest, up to number 8, was not searched yet.');
    expect(text(el, 'announcement')).toBe(text(el, 'reach'));
    expect(text(el, 'searched-for')).toBe('Searched for: Records audit events, By: identifier alice.');
    expect(text(el, 'event-count')).toBe('Oldest first. Numbers skip what does not match.');
    expect(q(el, 'evidence-note')).toBeNull();
    expect((q(el, 'open-search')!.parentElement as HTMLDetailsElement).open).toBe(true);
  });

  it('never says that nothing matches where it has not looked, and goes on only when asked', async () => {
    const p = await searched({ actorId: 'rare', after: '25000' });
    let el = await answer(p, DOC.NONE_YET);
    expect(text(el, 'reach')).toBe('No audit event matches in numbers 25001 to 50000. The rest, up to number 100001, was not searched yet.');
    expect(q(el, 'no-events')).toBeNull();
    expect(q(el, 'audit-events')).toBeNull();
    p.http.expectNone(() => true);
    expect(text(el, 'search-on')).toBe('Search on, from number 50001');
    click(el, 'search-on');
    const r = asked(p);
    expect(r.params).toBe('recordClass=AUDIT&actorId=rare&after=50000&limit=50');
    r.flush({ ...DOC.NONE_YET, nextAfter: 75000, search: { ...DOC.NONE_YET.search, through: 75000 } });
    el = await settle(p.harness);
    click(el, 'search-on');
    el = await answer(p, DOC.RARE_REST);
    expect(text(el, 'reach')).toContain('5 audit events match in numbers 75001 to 100000. The rest');
    click(el, 'search-on');
    el = await answer(p, DOC.NONE_AT_ALL);
    expect(text(el, 'reach')).toBe('No audit event matches in numbers 100001 to 100004. That was the end of the ledger when this was read.');
    expect(q(el, 'search-on')).toBeNull();
    expect(url()).toBe('/audit');
  });

  it('says that nothing was searched after the end', async () => {
    const p = await searched({ actorId: 'alice', after: '500' });
    const el = await answer(p, DOC.AFTER_THE_END);
    expect(text(el, 'reach')).toBe('The ledger ended at number 8 when this was read. Nothing was searched after number 500.');
    expect(q(el, 'search-on')).toBeNull();
  });

  it('shows evidence only when it is chosen, says what it is, and does not call a recorded step done', async () => {
    const p = await searched({ recordClass: 'EVIDENCE' });
    expect(url()).toBe('/audit?recordClass=EVIDENCE');
    const r = asked(p);
    expect(r.params).toBe('recordClass=EVIDENCE&after=0&limit=50');
    r.flush(DOC.EVIDENCE);
    const el = await settle(p.harness);
    expect(text(el, 'reach')).toBe('1 evidence record matches in numbers 1 to 8. That was the end of the ledger when this was read.');
    expect(rows(el, 'audit-events')[0].children[3].textContent).toBe('Step recorded');
    expect(text(el, 'evidence-note')).toBe(
      'These are not actions of a person. They are the steps that IDENTIVYR recorded of a correction or of an evaluation. A recorded step does not mean ' +
        'that the correction or the evaluation succeeded: to see how a correction ended, open Corrections.',
    );
    expect(text(el, 'searched-for')).toBe('Searched for: Records evidence.');
    expect(q(el, 'audit-events')!.closest('[role=region]')!.getAttribute('aria-label')).toBe('Evidence, scrollable');
    expect(text(el, 'not-listed')).toContain('This is not everything that was done.');
  });

  it('puts a search without identifiers in the address, asks once for it, and goes on there', async () => {
    const p = await searched({
      eventType: 'admin.audit.read', outcome: 'DENIED', targetType: 'ledger', occurredFrom: '2026-01-01T08:00', occurredBefore: '2026-02-01T08:00:30',
    });
    expect(url()).toBe(
      '/audit?recordClass=AUDIT&eventType=admin.audit.read&outcome=DENIED&targetType=ledger&occurredFrom=2026-01-01T08:00:00Z&occurredBefore=2026-02-01T08:00:30Z',
    );
    const r = asked(p);
    expect(r.params).toBe(
      'recordClass=AUDIT&eventType=admin.audit.read&outcome=DENIED&targetType=ledger&occurredFrom=2026-01-01T08:00:00Z&occurredBefore=2026-02-01T08:00:30Z&after=0&limit=50',
    );
    const search = { filters: ['eventType', 'outcome', 'targetType', 'occurredFrom', 'occurredBefore'], recordClass: 'AUDIT', through: 25000, lastSequence: 30000, complete: false };
    r.flush({ events: [], nextAfter: 25000, search });
    const el = await settle(p.harness);
    click(el, 'search-on');
    await vi.waitFor(() => expect(url()).toMatch(/&after=25000$/));
    expect(asked(p).params).toMatch(/&after=25000&limit=50$/);
  });

  it.each<[string, Partial<Criteria>]>([
    ['an actor', { actorId: 'sought' }],
    ['an object', { targetId: 'sought' }],
    ['a correlation', { correlationId: 'sought' }],
    ['an action that the core does not record today', { eventType: 'sought.person' }],
    ['a kind that the core does not record today', { targetType: 'sought' }],
  ])('keeps a search with %s out of the address, whole, and does not read the list in between', async (_, values) => {
    const p = await searched({ outcome: 'DENIED', ...values }, '/audit?after=100000');
    expect(url()).toBe('/audit');
    const r = asked(p); // one request only
    expect(r.params).toContain('outcome=DENIED');
    expect(r.params).toContain('sought');
    expect(r.params).toContain('after=0');
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it('shows what the address says after going back', async () => {
    const p = await searched({ actorId: 'alice' }, '/audit?after=100000');
    await answer(p, DOC.ALICE_REST);
    TestBed.inject(Router).setUpLocationChangeListener();
    TestBed.inject(Location).back();
    await vi.waitFor(() => expect(url()).toBe('/audit?after=100000'));
    const r = asked(p);
    expect(r.params).toBe('after=100000&limit=50');
    r.flush(LIST.END);
    const el = await settle(p.harness);
    expect(q(el, 'reach')).toBeNull();
    expect((q(el, 'search-actorId') as HTMLInputElement).value).toBe('');
  });

  it('goes from a search in the page to one in the address without reading the list', async () => {
    const p = await searched({ actorId: 'alice' });
    const el = await answer(p, DOC.ALICE_REST);
    fill(el, { actorId: '', outcome: 'DENIED' });
    click(el, 'search');
    TestBed.tick();
    p.http.expectNone(() => true); // nothing before the address has changed
    await vi.waitFor(() => expect(url()).toBe('/audit?recordClass=AUDIT&outcome=DENIED'));
    expect(asked(p).params).toBe('recordClass=AUDIT&outcome=DENIED&after=0&limit=50');
  });

  it('is cleared, form and all, and the list comes back', async () => {
    for (const values of [{ actorId: 'alice' }, { outcome: 'DENIED' }] as Partial<Criteria>[]) {
      const p = await searched(values);
      const el = await answer(p, values.actorId ? DOC.ALICE_REST : DOC.DENIED);
      for (const id of ['after', 'go', 'oldest', 'latest-unknown', 'next']) expect(q(el, id), id).toBeNull();
      fill(el, { targetId: 'half-typed' });
      click(el, 'clear-search');
      await moved(p);
      expect(url()).toBe('/audit');
      const list = await answer(p, LIST.EVENTS);
      expect(q(list, 'reach')).toBeNull();
      expect(q(list, 'go')).not.toBeNull();
      for (const id of ['actorId', 'targetId', 'outcome']) expect((q(list, `search-${id}`) as HTMLInputElement).value).toBe('');
      TestBed.resetTestingModule();
    }
  });

  it('reads nothing when there was no search to clear', async () => {
    const p = await open('/audit?after=8');
    const el = await answer(p, LIST.END);
    fill(el, { targetId: 'half-typed' });
    click(el, 'clear-search');
    await moved(p);
    p.http.expectNone(() => true);
    expect(url()).toBe('/audit?after=8');
    expect((q(el, 'search-targetId') as HTMLInputElement).value).toBe('');
  });

  it('asks again when the same search is sent again', async () => {
    for (const values of [{ actorId: 'alice' }, { outcome: 'DENIED' }] as Partial<Criteria>[]) {
      const p = await searched(values);
      const el = await answer(p, values.actorId ? DOC.ALICE_REST : DOC.DENIED);
      click(el, 'search');
      await moved(p);
      expect(asked(p).params).toContain('after=0');
      TestBed.resetTestingModule();
    }
  });

  it('repeats the search of the address, and fills the form with it', async () => {
    const p = await open('/audit?recordClass=AUDIT&outcome=DENIED&occurredFrom=2026-01-01T00:00:00Z&after=1');
    const r = asked(p);
    expect(r.params).toBe('recordClass=AUDIT&outcome=DENIED&occurredFrom=2026-01-01T00:00:00Z&after=1&limit=50');
    r.flush({ ...DOC.DENIED, search: { ...DOC.DENIED.search, filters: ['outcome', 'occurredFrom'] } });
    const el = await settle(p.harness);
    expect((q(el, 'search-outcome') as HTMLSelectElement).value).toBe('DENIED');
    expect((q(el, 'search-occurredFrom') as HTMLInputElement).value).toMatch(/^2026-01-01T00:00/);
    expect((q(el, 'search-after') as HTMLInputElement).value).toBe('1');
    expect(rows(el, 'audit-events')).toHaveLength(1);
  });

  it.each([
    'actorId=alice', 'targetId=b-1', 'correlationId=c-1', 'outcome=DENIED&actorId=alice', 'eventType=somebody.typed_this', 'targetType=typed', 'outcome=denied',
    'outcome=', 'recordClass=ALL', 'outcome=DENIED&outcome=DENIED', 'outcome=DENIED&after=1&after=2', 'outcome=DENIED&after=x', 'occurredFrom=2026-02-30T00:00:00Z',
    'occurredFrom=2026-01-01', 'occurredFrom=2026-01-02T00:00:00Z&occurredBefore=2026-01-02T00:00:00Z',
  ])('reads nothing for an address with %s', async (query) => {
    const p = await open(`/audit?${query}`);
    const el = await settle(p.harness);
    p.http.expectNone(() => true);
    expect(text(el, 'invalid-search')).toContain('Nothing was read.');
    expect(q(el, 'go')).toBeNull();
    click(el, 'clear-search');
    await vi.waitFor(() => expect(url()).toBe('/audit'));
    asked(p);
  });

  it.each<[string, Partial<Criteria> & { after?: string }, string]>([
    ['an action', { eventType: 'Read' }, 'Action'],
    ['a kind', { targetType: 'Role Binding' }, 'On: kind'],
    ['a correlation', { correlationId: 'a b' }, 'Correlation'],
    ['an actor', { actorId: 'a'.repeat(257) }, 'By: identifier'],
    ['an object', { targetId: 'a\u0007' }, 'On: identifier'],
    ['a period', { occurredFrom: '2026-01-02T00:00', occurredBefore: '2026-01-01T00:00' }, 'From (UTC), Before (UTC)'],
    ['a number', { outcome: 'DENIED', after: '-1' }, 'After event number'],
    ['several', { eventType: 'x', correlationId: '?' }, 'Action, Correlation'],
  ])('asks nothing for %s that no event can have, and names the field', async (_, values, names) => {
    const p = await searched(values);
    const el = await settle(p.harness);
    p.http.expectNone(() => true);
    expect(text(el, 'search-problem')).toBe(`No event can match: ${names}. Values are compared whole, as the core recorded them. Nothing was asked.`);
    expect(q(el, 'search-actorId')!.getAttribute('aria-describedby')).toBe('search-problem');
    expect(rows(el, 'audit-events')).toHaveLength(LIST.EVENTS.events.length); // the list stays
    click(el, 'clear-search');
    TestBed.tick();
    expect(q(el, 'search-problem')).toBeNull();
  });

  it('sends its form itself, and not the browser', async () => {
    const p = await open('/audit');
    const el = await answer(p, LIST.EVENTS);
    const sent = new Event('submit', { bubbles: true, cancelable: true });
    q(el, 'search-form')!.dispatchEvent(sent);
    expect(sent.defaultPrevented).toBe(true);
  });

  it('asks nothing for half a date, which the browser gives as an empty field', async () => {
    const p = await open('/audit');
    const el = await answer(p, LIST.EVENTS);
    fill(el, { outcome: 'DENIED' });
    Object.defineProperty(q(el, 'search-occurredFrom'), 'validity', { value: { badInput: true } });
    click(el, 'search');
    await settle(p.harness);
    p.http.expectNone(() => true);
    expect(text(el, 'search-problem')).toContain('No event can match: From (UTC).');
  });

  it('asks nothing without a field, and takes away the spaces around a value', async () => {
    const p = await searched({ actorId: '  ' });
    let el = await settle(p.harness);
    p.http.expectNone(() => true);
    expect(text(el, 'search-problem')).toBe('Fill in at least one field, or choose the evidence. Nothing was asked.');
    fill(el, { actorId: ' alice ' });
    click(el, 'search');
    await moved(p);
    el = await answer(p, DOC.ALICE_REST);
    expect(q(el, 'search-problem')).toBeNull();
    expect(text(el, 'searched-for')).toContain('alice.');
  });

  it('has fields that neither complete nor check what is typed, and says what is recorded and what the address holds', async () => {
    const p = await open('/audit');
    const el = await answer(p, LIST.EVENTS);
    for (const id of ['eventType', 'actorId', 'targetType', 'targetId', 'correlationId']) {
      const field = q(el, `search-${id}`)!;
      expect(field.getAttribute('autocomplete')).toBe('off');
      expect(field.getAttribute('spellcheck')).toBe('false');
      expect(field.hasAttribute('name')).toBe(false);
    }
    expect(all(el, '#search-actions option').map((o) => (o as HTMLOptionElement).value)).toEqual(KNOWN_ACTIONS);
    expect(all(el, '#search-kinds option').map((o) => (o as HTMLOptionElement).value)).toEqual(KNOWN_TARGET_TYPES);
    expect(text(el, 'search-hints')).toBe(
      'An event has to match every field. The time is the one that the event declares. The content of the events is not searched. ' +
        'The core records each search with the names of its fields, and not with their values. ' +
        'With an identifier, a correlation, or an action or kind that is not suggested, the search stays in this page and not in its address: ' +
        'loading the page again shows the list without it.',
    );
    expect((q(el, 'open-search')!.parentElement as HTMLDetailsElement).open).toBe(false);
  });

  it('moves the focus to a place that stays', async () => {
    const p = await searched({ actorId: 'alice' });
    document.body.appendChild(p.harness.fixture.nativeElement);
    const el = await answer(p, DOC.ALICE_REST);
    for (const id of ['search-on', 'search', 'clear-search']) {
      (q(el, id) as HTMLElement).focus();
      click(el, id);
      expect(document.activeElement?.id, id).toBe('events-heading');
      await moved(p);
      if (id !== 'clear-search') await answer(p, id === 'search' ? DOC.ALICE_REST : LATER);
    }
    p.harness.fixture.nativeElement.remove();
  });

  it('withdraws the events when the session is refused', async () => {
    const p = await searched({ actorId: 'alice' });
    TestBed.tick();
    p.http.expectOne(() => true).flush(null, { status: 403, statusText: 'Forbidden' });
    const el = await settle(p.harness);
    expect(q(el, 'reach')).toBeNull();
    expect(q(el, 'audit-events')).toBeNull();
    expect(el.textContent).toContain('403');
  });

  it('keeps hostile text as text, also in what it was asked', async () => {
    const hostile = '<img src=x onerror=alert(1)>\u202e';
    const p = await searched({ actorId: hostile });
    const events = DOC.ALICE_REST.events.map((e) => ({ ...e, actorId: hostile }));
    const el = await answer(p, { ...DOC.ALICE_REST, events });
    expect(el.querySelector('img')).toBeNull();
    expect(text(el, 'searched-for')).toContain('<img src=x onerror=alert(1)>');
    expect(carriesOverride(el)).toBe(false);
    for (const [page, path] of overridden(DOC.EVIDENCE)) {
      if (isSearchPage(page, { criteria: { ...NO_CRITERIA, recordClass: 'EVIDENCE' }, after: 0 })) expect(path).toBeTruthy();
    }
  });
});

describe('An answer that is not of the search', () => {
  const S = { criteria: { ...NO_CRITERIA, actorId: 'alice' }, after: 0 };
  const A = DOC.ALICE_REST;
  const E = A.events;
  const page = (more: object, search: object = {}) => ({ ...A, ...more, search: { ...A.search, ...search } });

  it('is told from one that is', () => {
    expect(isSearchPage(A, S)).toBe(true);
    expect(isSearchPage(DOC.NONE_YET, { criteria: { ...NO_CRITERIA, actorId: 'rare' }, after: 25000 })).toBe(true);
    expect(isSearchPage(DOC.AFTER_THE_END, { ...S, after: 500 })).toBe(true);
    expect(isSearchPage(DOC.EVIDENCE, { criteria: { ...NO_CRITERIA, recordClass: 'EVIDENCE' }, after: 0 })).toBe(true);
  });

  it.each<[string, unknown]>([
    ['no account of the search', { events: E, nextAfter: 4 }],
    ['an empty account', { ...A, search: null }],
    ['another actor', page({ events: [E[0], { ...E[1], actorId: 'alicey' }] })],
    ['another class', page({ events: [E[0], { ...E[1], recordClass: 'EVIDENCE' }] })],
    ['another class in the account', page({}, { recordClass: 'EVIDENCE' })],
    ['a filter that was not applied', page({}, { filters: [] })],
    ['a filter that was not asked for', page({}, { filters: ['actorId', 'outcome'] })],
    ['another filter', page({}, { filters: ['outcome'] })],
    ['no list of filters', page({}, { filters: 'actorId' })],
    ['an end that is not where it goes on', page({ nextAfter: 5 })],
    ['an end before its last event', page({ nextAfter: 3 }, { through: 3 })],
    ['an end after the ledger', page({ nextAfter: 9 }, { through: 9 })],
    ['an end that is no number', page({ nextAfter: '4' }, { through: '4' })],
    ['no end of the ledger', page({}, { lastSequence: undefined })],
    ['an end after the ledger, and complete', page({ nextAfter: 9 }, { through: 9, complete: true })],
    ['an end of the ledger between two numbers', page({}, { lastSequence: 8.5 })],
    ['complete, and not at the end', page({}, { complete: true })],
    ['at the end, and not complete', page({ nextAfter: 8 }, { through: 8 })],
    ['nothing examined, and something left', page({ events: [], nextAfter: 0 }, { through: 0 })],
    ['events in another order', page({ events: [E[1], E[0]] })],
    ['the same event twice', page({ events: [E[0], E[0]] })],
    ['an event that is not complete', page({ events: [{ ...E[0], hash: undefined }] })],
  ])('has %s', async (_, body) => {
    expect(isSearchPage(body, S)).toBe(false);
    const p = await searched({ actorId: 'alice' });
    const el = await answer(p, body);
    expect(q(el, 'unknown-events')).not.toBeNull();
    for (const id of ['audit-events', 'reach', 'search-on', 'no-events']) expect(q(el, id), id).toBeNull();
  });

  it('has an event from before the position', () => {
    expect(isSearchPage(A, { ...S, after: 1 })).toBe(false);
  });

  it.each<[keyof Criteria, string, string]>([
    ['eventType', 'lab.binding.read', 'lab.binding.write'], ['outcome', 'SUCCESS', 'DENIED'], ['targetType', 'role_binding', 'finding'], ['targetId', 'b-1', 'b-2'],
    ['correlationId', 'c-1', 'c-2'], ['occurredFrom', '2026-01-01T08:00:00Z', '2026-01-01T08:00:01Z'], ['occurredBefore', '2026-01-01T08:00:01Z', '2026-01-01T08:00:00Z'],
  ])('has events with another %s', (field, good, bad) => {
    const body = { events: [E[0]], nextAfter: 1, search: { ...A.search, filters: [field], through: 1 } };
    expect(isSearchPage(body, { criteria: { ...NO_CRITERIA, [field]: good }, after: 0 })).toBe(true);
    expect(isSearchPage(body, { criteria: { ...NO_CRITERIA, [field]: bad }, after: 0 })).toBe(false);
  });

  it('is a list where a search was not asked for', async () => {
    const p = await open('/audit');
    const el = await answer(p, { ...LIST.EVENTS, search: (DOC.DENIED as AuditSearchPage).search });
    expect(q(el, 'unknown-events')).not.toBeNull();
  });
});

describe('The criteria', () => {
  it('suggest what the core records', () => {
    // The core names them in its own code: whoever adds one there adds it here and in KNOWN_ACTIONS.
    expect(KNOWN_ACTIONS).toEqual([
      'admin.access.capabilities.read', 'admin.access.denied', 'admin.access.evaluated', 'admin.access.inverse.evaluated', 'admin.access.reach.evaluated', 'admin.access.steps.evaluated',
      'admin.audit.read', 'admin.credentials.read', 'admin.governance.read', 'admin.identity.read', 'admin.ledger.verify', 'admin.observation_run.abandon', 'admin.projection.read', 'admin.remediation.propose',
      'admin.session.read', 'governance.evaluation_failed', 'governance.evaluation_recorded', 'governance.evaluation_refused', 'governance.evaluation_started',
      'idp.admin_event', 'idp.events_collected', 'idp.events_collection_failed', 'idp.user_event', 'ledger.compared',
      'remediation.access_reviewed', 'remediation.advanced', 'remediation.concluded',
    ]);
    expect(KNOWN_TARGET_TYPES).toEqual([
      'access', 'admin_api_endpoint', 'admin_session', 'finding', 'governance', 'governance_evaluation', 'governance_finding', 'identity', 'idp_client', 'idp_group', 'idp_collection',
      'idp_realm', 'idp_user', 'ledger',
      'observation_run', 'observed_identity', 'observed_object', 'projection', 'remediation', 'source_system',
    ]);
  });

  it('compare times as the ledger holds them, in any of its forms', () => {
    const e = { ...DOC.DENIED.events[0], occurredAt: '2026-01-02T08:00:00.000001Z' };
    const body = (f: string) => ({ events: [e], nextAfter: 2, search: { filters: [f], recordClass: 'AUDIT', through: 2, lastSequence: 8, complete: false } });
    const at = { ...NO_CRITERIA };
    expect(isSearchPage(body('occurredFrom'), { criteria: { ...at, occurredFrom: '2026-01-02T08:00:00Z' }, after: 0 })).toBe(true);
    expect(isSearchPage(body('occurredBefore'), { criteria: { ...at, occurredBefore: '2026-01-02T08:00:00Z' }, after: 0 })).toBe(false);
    const odd = { ...body('occurredFrom'), events: [{ ...e, occurredAt: 'yesterday' }] };
    expect(isSearchPage(odd, { criteria: { ...at, occurredFrom: '2026-01-02T08:00:00Z' }, after: 0 })).toBe(false);
  });

  it('are public only without what a person typed freely', () => {
    expect(isPublic({ ...NO_CRITERIA, eventType: 'admin.audit.read', targetType: 'ledger', outcome: 'DENIED', occurredFrom: '2026-01-01T00:00:00Z' })).toBe(true);
    expect(isPublic({ ...NO_CRITERIA, eventType: 'admin.audit' })).toBe(false);
  });

  it('take the longest value and refuse unpaired halves of a character', () => {
    expect(problems({ ...NO_CRITERIA, actorId: 'a'.repeat(256), targetId: '🙂' })).toEqual([]);
    expect(problems({ ...NO_CRITERIA, actorId: '\ud83d', targetId: 'a\u007f' })).toEqual(['actorId', 'targetId']);
  });
});
