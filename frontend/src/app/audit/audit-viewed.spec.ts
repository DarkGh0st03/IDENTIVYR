/* Who looked at an account or a person (ADR-065) in the audit page, with answers of the real ledger API. */
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { AUDIT_SEARCH_PAGE, violations } from '../../testing/contract-schema';
import { EVENTS } from '../../testing/audit-documents';
import * as OLD from '../../testing/audit-search-documents';
import * as DOC from '../../testing/audit-viewed-documents';
import { open, q, rows, settle } from '../../testing/page-harness';
import { AUDIT_EVENTS_URL } from './audit-api';
import { Criteria, NO_CRITERIA, conclusion, isPublic, isSearchPage, isWhole, problems } from './audit-search';
import { AuditSearchPage } from './audit.models';

const PERSON_ID = 'idv-identity:v1:llm5omooj5mbsnedaundioque2ju7zgw';
const ACCOUNT: Partial<Criteria> = { objectSource: 'viewed-ad', objectType: 'ad.user', objectNativeId: 'rosalind.quillfeather' };
const PERSON: Partial<Criteria> = { objectIdentity: PERSON_ID };
const all = (c: Partial<Criteria>): Criteria => ({ ...NO_CRITERIA, ...c });

const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLElement).click();
type Page = Awaited<ReturnType<typeof open>>;

function fill(el: HTMLElement, values: Partial<Criteria> & { after?: string }) {
  for (const [name, value] of Object.entries(values)) (q(el, `search-${name}`) as HTMLInputElement).value = value;
}

/** The one request that is waiting is answered. Gives its parameters and the page after the answer. */
async function answer(p: Page, body: unknown): Promise<{ asked: string; el: HTMLElement }> {
  TestBed.tick();
  const r = p.http.expectOne((x) => x.url === AUDIT_EVENTS_URL);
  r.flush(body as object);
  return { asked: decodeURIComponent(r.request.params.toString()), el: await settle(p.harness) };
}

async function send(p: Page, el: HTMLElement, values: Partial<Criteria> & { after?: string }) {
  fill(el, values);
  click(el, 'search');
  await new Promise((done) => setTimeout(done));
  p.harness.detectChanges();
}

async function searched(values: Partial<Criteria> & { after?: string }) {
  const p = await open('/audit');
  await send(p, (await answer(p, EVENTS)).el, values);
  return p;
}

const NEVER = 'Never read this as "nobody looked".';

describe('Who looked at an account', () => {
  it('fits the contract', () => {
    for (const page of Object.values(DOC)) expect(violations(page, AUDIT_SEARCH_PAGE)).toEqual([]);
  });

  it('asks for the object whole, keeps it out of the address, and says how many readings it found', async () => {
    const p = await searched(ACCOUNT);
    const { asked, el } = await answer(p, DOC.ACCOUNT_FOUND);
    expect(asked).toBe('recordClass=AUDIT&objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather&after=0&limit=50');
    expect(TestBed.inject(Router).url).toBe('/audit');
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(rows(el, 'audit-events')).toHaveLength(1);
    expect(text(el, 'who-looked')).toContain('1 reading of this object found.');
    expect(text(el, 'who-looked')).toContain(NEVER);
    expect(q(el, 'who-looked-doubt')).toBeNull();
    expect(text(el, 'searched-for')).toBe(
      'Searched for: Records audit events, Looked at: source viewed-ad, Looked at: type ad.user, Looked at: identifier in the source rosalind.quillfeather.',
    );
    expect(text(el, 'announcement')).toContain('1 reading of this object found.');
  });

  it('says that no reading is recorded only when nothing is left out, and even then not that nobody looked', async () => {
    const p = await searched({ ...ACCOUNT, objectType: 'ad.group' });
    const { el } = await answer(p, DOC.NOTHING);
    expect(text(el, 'who-looked')).toContain('No reading of this object is recorded.');
    expect(text(el, 'who-looked')).toContain(NEVER);
    expect(text(el, 'who-looked')).toContain('The core does not check that the identifier exists.');
  });

  it('gives no result while some readings do not say of which object they are', async () => {
    const p = await searched({ ...ACCOUNT, objectNativeId: 'nobody' });
    const { el } = await answer(p, DOC.KEY_GONE_NOTHING);
    expect(text(el, 'who-looked')).toContain('No reading of this object found, but there can be one.');
    expect(text(el, 'who-looked')).not.toContain('is recorded');
    expect(text(el, 'who-looked-doubt')).toBe(
      '2 readings of the same source, not in the list, do not say of which one, and can be of this object: 2 named with a key that this core does not have, 0 from a version that did not record it.',
    );
    expect(text(el, 'announcement')).toContain('do not say of which one');
  });

  it('counts the doubtful readings beside those that it found', async () => {
    const p = await searched(ACCOUNT);
    const { el } = await answer(p, DOC.OLDER_ACCOUNT);
    expect(text(el, 'who-looked')).toContain('1 reading of this object found.');
    expect(text(el, 'who-looked-doubt')).toContain('0 named with a key that this core does not have, 2 from a version that did not record it.');
  });

  it('adds up the parts: what an earlier one found or could not tell is not forgotten', async () => {
    const p = await searched(ACCOUNT);
    let { el } = await answer(p, DOC.FIRST_PART);
    expect(text(el, 'who-looked')).toContain('1 reading of this object found in numbers 1 to 1.');
    click(el, 'search-on');
    const second = await answer(p, DOC.SECOND_PART);
    el = second.el;
    expect(second.asked).toContain('after=1');
    expect(second.asked).toContain('objectNativeId=rosalind.quillfeather');
    expect(q(el, 'audit-events')).toBeNull();
    expect(text(el, 'who-looked')).toContain('1 reading of this object found.');
    expect(text(el, 'who-looked-doubt')).toContain('2 readings of the same source');
    // Sent again from the form, it is another search.
    await send(p, el, { after: '' });
    ({ el } = await answer(p, DOC.NOTHING));
    expect(text(el, 'who-looked')).toContain('No reading of this object is recorded.');
  });

  it.each(['unnamed', 'otherKeys'])('keeps the doubts of an earlier part when the last one has none: %s', async (count) => {
    const first = { ...DOC.FIRST_PART, events: [], search: { ...DOC.FIRST_PART.search, [count]: 1 } };
    const p = await searched(ACCOUNT);
    click((await answer(p, first)).el, 'search-on');
    const { el } = await answer(p, { ...DOC.SECOND_PART, search: { ...DOC.SECOND_PART.search, otherKeys: 0, unnamed: 0 } });
    expect(text(el, 'who-looked')).toContain('No reading of this object found, but there can be one.');
    expect(text(el, 'who-looked-doubt')).toContain('1 reading of the same source, not in the list, does not say');
  });

  it('finds a person by the name with a key and by the older one in clear', async () => {
    const p = await searched(PERSON);
    const { asked, el } = await answer(p, DOC.OLDER_PERSON);
    expect(asked).toBe(`recordClass=AUDIT&objectIdentity=${PERSON_ID}&after=0&limit=50`);
    expect(rows(el, 'audit-events')).toHaveLength(2);
    expect(text(el, 'who-looked')).toContain('2 readings of this person found.');
    expect(text(el, 'who-looked')).toContain('search also for each of their accounts');
  });

  it('says nothing of the kind for another search, or after the end of the ledger', async () => {
    const p = await searched({ actorId: 'alice' });
    expect(q((await answer(p, OLD.ALICE_REST)).el, 'who-looked')).toBeNull();
    expect(conclusion({ criteria: all(ACCOUNT), after: 500 }, { ...DOC.NOTHING, nextAfter: 500, search: { ...DOC.NOTHING.search, through: 500 } })).toBeNull();
  });

  it.each<[string, Partial<Criteria>]>([
    ['half an object', { objectSource: 'viewed-ad', objectType: 'ad.user' }],
    ['an identifier alone', { objectNativeId: 'x' }],
    ['an object and a person', { ...ACCOUNT, ...PERSON }],
    ['a part of an object and a person', { objectType: 'ad.user', ...PERSON }],
    ['an object and a kind', { ...ACCOUNT, targetType: 'observed_object' }],
    ['a person and an identifier under On', { ...PERSON, targetId: 'x' }],
    ['an object among the evidence', { ...ACCOUNT, recordClass: 'EVIDENCE' }],
  ])('asks nothing for %s, and says what goes together', async (_, values) => {
    const p = await searched(values);
    const el = await settle(p.harness);
    p.http.expectNone(() => true);
    expect(text(el, 'search-problem')).toContain('fill in its source, type and identifier, or only the person');
    expect(q(el, 'search-objectNativeId')!.getAttribute('aria-describedby')).toBe('search-problem');
    click(el, 'clear-search');
    TestBed.tick();
    expect(q(el, 'search-problem')).toBeNull();
  });

  it('names a field that no object can have', () => {
    const wrong = (c: Partial<Criteria>) => problems(all(c));
    expect(wrong({ ...ACCOUNT, ...PERSON })).toEqual([]);
    expect(wrong({ ...ACCOUNT, objectSource: 'Viewed AD' })).toEqual(['objectSource']);
    expect(wrong({ ...ACCOUNT, objectType: 'AD user' })).toEqual(['objectType']);
    expect(wrong({ ...ACCOUNT, objectNativeId: 'x'.repeat(512) })).toEqual([]);
    expect(wrong({ ...ACCOUNT, objectNativeId: 'x'.repeat(513) })).toEqual(['objectNativeId']);
    expect(wrong({ ...ACCOUNT, objectNativeId: '\ud83d' })).toEqual(['objectNativeId']);
    expect(wrong({ objectIdentity: PERSON_ID.toUpperCase() })).toEqual(['objectIdentity']);
  });

  it.each(['objectSource=viewed-ad', 'objectNativeId=x', `objectIdentity=${PERSON_ID}`])('never reads %s from the address', async (query) => {
    const p = await open(`/audit?${query}`);
    const el = await settle(p.harness);
    p.http.expectNone(() => true);
    expect(text(el, 'invalid-search')).toContain('Nothing was read.');
    expect(isPublic(all(ACCOUNT))).toBe(false);
    expect(isPublic(all(PERSON))).toBe(false);
    expect(isWhole(all({}))).toBe(true);
  });
});

describe('What can be said of a search for who looked', () => {
  const found = (c: Partial<Criteria>, page: AuditSearchPage, after = 0) => conclusion({ criteria: all(c), after }, page)!.found;

  it('names the other fields, which the counts follow too', () => {
    expect(found({ ...ACCOUNT, actorId: 'somebody-else', outcome: 'SUCCESS' }, DOC.ACCOUNT_OTHERS)).toBe(
      'No reading of this object that also matches the other fields (Outcome, By: identifier) is recorded.',
    );
  });

  it('does not give what it found with other fields as the total', () => {
    expect(found({ ...ACCOUNT, eventType: 'admin.projection.read' }, DOC.ACCOUNT_ACTION)).toBe(
      '1 reading of this object found. The other fields limit this search (Action): there can be more.',
    );
  });

  it('names the numbers when it did not look at them all', () => {
    expect(found(ACCOUNT, DOC.NOTHING, 5)).toBe('No reading of this object is recorded in numbers 6 to 16.');
    const part = { ...DOC.NOTHING, nextAfter: 9, search: { ...DOC.NOTHING.search, through: 9, complete: false } };
    expect(found(ACCOUNT, part)).toBe('No reading of this object found in numbers 1 to 9. This is not a result yet.');
  });

  it('says of a person that a reading in doubt is of a person', () => {
    expect(conclusion({ criteria: all(PERSON), after: 0 }, DOC.KEY_GONE_PERSON)!.doubt).toContain('1 reading of a person, not in the list, does not say');
  });
});

describe('An answer that is not of the search for who looked', () => {
  const S = { criteria: all(ACCOUNT), after: 0 };
  const A = DOC.OLDER_ACCOUNT;
  const E = A.events[0];
  const page = (more: object, search: object = {}) => ({ ...A, ...more, search: { ...A.search, ...search } });

  it('is told from one that is', () => {
    expect(isSearchPage(A, S)).toBe(true);
    expect(isSearchPage(DOC.ACCOUNT_ACTION, { criteria: all({ ...ACCOUNT, eventType: 'admin.projection.read' }), after: 0 })).toBe(true);
    expect(isSearchPage(DOC.KEY_GONE_ACCOUNT, S)).toBe(true);
    expect(isSearchPage(DOC.PERSON_FOUND, { criteria: all(PERSON), after: 0 })).toBe(true);
  });

  it.each<[string, unknown]>([
    ['without the count of other keys', page({}, { otherKeys: undefined })],
    ['without the count of the older ones', page({}, { unnamed: undefined })],
    ['a count below zero', page({}, { otherKeys: -1 })],
    ['a count that is no number', page({}, { unnamed: '2' })],
    ['more readings than numbers', page({}, { otherKeys: 5 })],
    ['a filter left out', page({}, { filters: ['objectSource', 'objectType'] })],
    ['an event on something else', page({ events: [{ ...E, targetType: 'source_system', targetId: 'viewed-ad' }] })],
    ['an identity', page({ events: [{ ...E, targetType: 'observed_identity' }] })],
    ['a name that was not made with a key', page({ events: [{ ...E, targetId: 'rosalind.quillfeather' }] })],
    ['an event without an object', page({ events: [{ ...E, targetType: null, targetId: null }] })],
  ])('has %s', async (_, body) => {
    expect(isSearchPage(body, S)).toBe(false);
    const p = await searched(ACCOUNT);
    const { el } = await answer(p, body);
    expect(q(el, 'unknown-events')).not.toBeNull();
    expect(q(el, 'who-looked')).toBeNull();
  });

  it('is of another person, or of an object', () => {
    const other = `idv-identity:v1:${'a'.repeat(32)}`;
    expect(isSearchPage(DOC.OLDER_PERSON, { criteria: all({ objectIdentity: other }), after: 0 })).toBe(false);
    const events = [{ ...DOC.OLDER_PERSON.events[1], targetType: 'observed_object' }];
    expect(isSearchPage({ ...DOC.OLDER_PERSON, events }, { criteria: all(PERSON), after: 0 })).toBe(false);
  });

  it('has the counts where they were not asked for', () => {
    const s = { ...OLD.ALICE_REST.search, otherKeys: 0, unnamed: 0 };
    expect(isSearchPage({ ...OLD.ALICE_REST, search: s }, { criteria: all({ actorId: 'alice' }), after: 0 })).toBe(false);
  });
});
