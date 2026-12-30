/*
 * The credentials (UIR-004): their page, and the part of the page of an account, through the real router, interceptor and HTTP testing backend,
 * on answers of the core (src/testing/credentials-documents.ts). What no recording has is built here from one of them.
 */
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { CREDENTIAL_PAGE, violations } from '../../testing/contract-schema';
import { CREDENTIALS } from '../../testing/credentials-documents';
import { principal, principalDetail, ref, references } from '../../testing/identity-fixtures';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import { PRINCIPAL_DETAIL_URL } from '../identity/identity-api';
import { AccountCredentials } from './account-credentials';
import { CREDENTIALS_URL, CredentialFilter, EXPIRIES, NO_FILTER, PERSISTENT, expiryOf, invalidCredentialFilters, isCredentialPage } from './credentials-api';
import { EXPIRY_TEXT, PERSISTENT_TEXT, WORD_MEANING, notReadMeaning, whyNoneText } from './credentials-text';
import { Credential, CredentialPage } from './credentials.models';
import { FIRST } from './list-place';

type Name = keyof typeof CREDENTIALS;
const doc = (name: Name) => structuredClone(CREDENTIALS[name].body) as unknown as CredentialPage;
const ALL = doc('all');
/** Of recordings with pages of another size: the console asks for 50, and would not take them. */
const SMALL = /page-/;
const LISTS = (Object.keys(CREDENTIALS) as Name[]).filter((n) => CREDENTIALS[n].status === 200 && !SMALL.test(n));
const queryOf = (name: Name) => Object.fromEntries((CREDENTIALS[name].query as string[]).map((p) => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)])) as Record<string, string>;
const filterOf = (name: Name): CredentialFilter => {
  const { type: _type, nativeId: _id, ...rest } = queryOf(name);
  return { ...NO_FILTER, ...rest };
};
const subjectOf = (name: Name) => (queryOf(name)['nativeId'] ? { source: queryOf(name)['source'], type: queryOf(name)['type'], nativeId: queryOf(name)['nativeId'] } : null);
/** What is read on the page: a new line and a new cell separate two words. */
const words = (el: Element | null | undefined) => {
  const copy = el?.cloneNode(true) as Element | undefined;
  copy?.querySelectorAll('br, td, th, li, dt, dd, idv-object-ref *').forEach((e) => e.before(' '));
  return (copy?.textContent ?? '').replace(/\s+/g, ' ').trim();
};
const text = (el: HTMLElement, id: string) => words(q(el, id));
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLElement).click();
const choose = (el: HTMLElement, id: string, value: string) => {
  const field = q(el, id) as HTMLSelectElement;
  field.value = value;
  field.dispatchEvent(new Event('change'));
};
const before = (a: Element | null, b: Element | null) => Boolean(a && b && a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
const isList = (r: { url: string }) => r.url === CREDENTIALS_URL;
const tick = () => TestBed.tick();

/** 120 credentials on three pages, made from the recorded ones. */
function pages(): CredentialPage[] {
  const entries = Array.from({ length: 120 }, (_, i) => {
    const c = structuredClone(ALL.entries[i % ALL.entries.length]) as Credential;
    c.subject.id = `${c.subject.id}-${i}`;
    return c;
  });
  return [0, 50, 100].map((from) => ({
    ...ALL, counts: { credentials: 120, matching: 120 }, entries: entries.slice(from, from + 50), next: from < 100 ? `cursor-${from + 50}` : null,
  }));
}

async function shown(name: Name, url = `/credentials?${(CREDENTIALS[name].query as string[]).join('&')}`) {
  const page = await open(url);
  page.http.expectOne(isList).flush(CREDENTIALS[name].body as object);
  return { ...page, el: await settle(page.harness) };
}

describe('the answers of the core', () => {
  it.each(LISTS)('%s fits the contract and is taken', (name) => {
    expect(violations(CREDENTIALS[name].body, CREDENTIAL_PAGE)).toEqual([]);
    expect(isCredentialPage(CREDENTIALS[name].body, filterOf(name), FIRST, subjectOf(name))).toBe(true);
  });

  it('every word that they have has a text, and every text of a value an explanation', () => {
    const lists = LISTS.map(doc);
    for (const c of lists.flatMap((d) => (d.list === 'credentials' ? (d.entries as Credential[]) : []))) {
      expect(EXPIRY_TEXT).toHaveProperty([expiryOf(c.passwordExpiry).word]);
      expect(EXPIRY_TEXT).toHaveProperty([expiryOf(c.accountExpiry).word]);
      expect(PERSISTENT_TEXT).toHaveProperty([c.persistent]);
    }
    for (const d of lists) {
      [...d.missing.sources, ...d.missing.objects].forEach((m) => expect(notReadMeaning(m.reason)).not.toBeNull());
      if (d.whyNone !== null) expect(whyNoneText(d.whyNone)).not.toContain('does not know');
    }
    expect(Object.keys(EXPIRY_TEXT)).toEqual([...EXPIRIES]);
    expect(Object.keys(PERSISTENT_TEXT)).toEqual([...PERSISTENT]);
    [...Object.values(EXPIRY_TEXT), ...Object.values(PERSISTENT_TEXT)].forEach((t) => expect(WORD_MEANING).toHaveProperty([t]));
  });

  const broken: [string, (d: CredentialPage) => void][] = [
    ['another format', (d) => (d.format = 'credentials/2')],
    ['no time', (d) => (d.evaluatedAt = '')],
    ['no limits', (d) => (d.limits = [])],
    ['another list', (d) => (d.list = 'missing')],
    ['a source twice', (d) => d.sources.push(d.sources[0])],
    ['an incomplete source that is not listed as such', (d) => (d.missing.sources = d.missing.sources.filter((m) => m.reason !== 'source-not-complete'))],
    ['a complete source listed as never read', (d) => (d.sources[3].reading = 'complete')],
    ['something not read of an unknown source', (d) => (d.missing.sources[0] = { ...d.missing.sources[0], source: 'other', about: 'other' })],
    ['an object among the sources not read', (d) => (d.missing.sources[2].about = 'ad.user/1')],
    ['no source read, with sources', (d) => d.missing.sources.push({ reason: 'no-source-read', detail: 'x' })],
    ['objects not read of an unknown source', (d) => (d.missing.objects[0].source = 'other')],
    ['no object not read', (d) => (d.missing.objects[0].count = 0)],
    ['fewer entries than counted', (d) => d.entries.pop()],
    ['more in all than match, without a filter', (d) => (d.counts.credentials += 1)],
    ['a next page after a short one', (d) => (d.next = 'x')],
    ['an entry of a source that is not there', (d) => ((d.entries[0] as Credential).source = 'other')],
    ['an entry of another system than its source', (d) => ((d.entries[0] as Credential).system = 'directory')],
    ['a date that is not one', (d) => ((d.entries[3] as Credential).passwordExpiry = 'expires:soon')],
    ['an end without its date', (d) => ((d.entries[3] as Credential).passwordExpiry = 'expires')],
    ['a word with a date it cannot have', (d) => ((d.entries[3] as Credential).passwordExpiry = 'no-expiry:2100-01-01T00:00:00Z')],
    ['an end that comes and is past', (d) => ((d.entries[3] as Credential).passwordExpiry = 'expires:2020-01-01T00:00:00Z')],
    ['an end that is past and comes', (d) => ((d.entries[4] as Credential).passwordExpiry = 'expired:2100-01-01T00:00:00Z')],
    ['an account that ends in the past and later', (d) => ((d.entries[15] as Credential).accountExpiry = 'expired:2100-01-01T00:00:00Z')],
    ['a Secret that says it exists', (d) => ((d.entries[0] as Credential).existence = 'yes')],
    ['a Secret with an end', (d) => ((d.entries[0] as Credential).passwordExpiry = 'no-expiry')],
    ['a Secret without its name', (d) => delete (d.entries[0] as Credential).secret],
    ['a password with a Secret', (d) => ((d.entries[3] as Credential).secret = { name: 's', field: 'secrets', type: 'not-observed' })],
    ['no time of observation', (d) => delete (d.entries[3] as Partial<Credential>).observedAt],
    ['a reason for having none, of no object', (d) => (d.whyNone = 'not-observed')],
  ];
  it.each(broken)('is not taken with %s', (_, spoil) => {
    const d = doc('all');
    spoil(d);
    expect(isCredentialPage(d, NO_FILTER, FIRST)).toBe(false);
  });

  it('is not taken when it is not of what was asked', () => {
    const f = (x: Partial<CredentialFilter>) => ({ ...NO_FILTER, ...x });
    expect(isCredentialPage(doc('all'), f({ source: 'database' }), FIRST)).toBe(false);
    expect(isCredentialPage(doc('all'), f({ system: 'postgresql' }), FIRST)).toBe(false);
    expect(isCredentialPage(doc('all'), f({ passwordExpiry: 'expired' }), FIRST)).toBe(false);
    expect(isCredentialPage(doc('all'), f({ accountExpiry: 'expired' }), FIRST)).toBe(false);
    expect(isCredentialPage(doc('all'), f({ persistent: 'yes' }), FIRST)).toBe(false);
    expect(isCredentialPage(doc('object-row'), NO_FILTER, FIRST, { source: 'database', type: 'pg.role', nativeId: '2' })).toBe(false);
    expect(isCredentialPage(doc('object-not-read'), NO_FILTER, FIRST, null)).toBe(false);
    const silent = { ...doc('object-not-read'), whyNone: null };
    expect(isCredentialPage(silent, NO_FILTER, FIRST, subjectOf('object-not-read'))).toBe(false);
    const missing = doc('missing');
    missing.missing.objects[0].count += 1;
    expect(isCredentialPage(missing, f({ list: 'missing' }), FIRST)).toBe(false);
  });

  it('is taken with a year after 9999, as the core writes it, and only on the right side of the list', () => {
    const far = '+30828-09-14T02:48:05.477580600Z';
    const d = doc('all');
    const c = d.entries[15] as Credential;
    c.accountExpiry = `expires:${far}`;
    c.changedAt = far;
    c.context = { ...c.context, lastSignIn: far };
    expect(isCredentialPage(d, NO_FILTER, FIRST)).toBe(true);
    c.accountExpiry = `expired:${far}`;
    expect(isCredentialPage(d, NO_FILTER, FIRST)).toBe(false);
  });

  it('within the same millisecond either word can be right', () => {
    const d = { ...doc('all'), evaluatedAt: '2100-01-01T00:00:00.000900Z' };
    (d.entries as Credential[]).forEach((c) => {
      if (c.passwordExpiry.startsWith('expires:')) c.passwordExpiry = 'expired:2100-01-01T00:00:00.000100Z';
      if (c.accountExpiry.startsWith('expires:')) c.accountExpiry = 'expires:2100-01-01T00:00:00.000999Z';
    });
    expect(isCredentialPage(d, NO_FILTER, FIRST)).toBe(true);
  });
});

describe('the page of the credentials', () => {
  it('reads once when it is opened, and says what was not read before the list', async () => {
    const { harness, http } = await open('/credentials');
    const el = harness.routeNativeElement as HTMLElement;
    expect(text(el, 'loading')).toContain('waits for its turn');
    const request = http.expectOne(isList);
    expect(request.request.method).toBe('GET');
    expect(request.request.urlWithParams).toBe(`${CREDENTIALS_URL}?limit=50`);
    request.flush(ALL);
    await settle(harness);
    http.expectNone(isList);
    expect(text(el, 'time-of-list')).toBe(`As of ${ALL.evaluatedAt}. For: every source, no filter.`);
    expect(q(el, 'coverage')?.classList).toContain('notice');
    expect(all(el, '[data-testid="not-read"]').map(words)).toEqual([
      'database: It was not read completely. Credentials can be missing from the list. source-not-complete',
      'database-never: It was never read. None of its credentials is in the list. source-never-read',
      expect.stringContaining('directory-without-dates: No date of its accounts was read, so none of them is in the list.'),
    ]);
    expect(text(el, 'not-read-objects')).toContain('database, 7: Roles that something names, and that were not read themselves.');
    expect(text(el, 'sources')).toContain('database-never (PostgreSQL): Never read; some of it was never observed. A reading is in progress');
    expect(before(q(el, 'coverage'), q(el, 'credentials'))).toBe(true);
    expect(text(el, 'result-count')).toBe('17 credentials in what was read. Here from 1 to 17.');
    expect(rows(el, 'credentials')).toHaveLength(17);
    expect(q(el, 'next')).toBeNull();
    expect(all(el, '[data-testid="limits"] li')).toHaveLength(ALL.limits.length);
    expect(words(el)).toContain('A password can have been changed since.');
  });

  it('says of each credential what was observed, with the time, and nothing more', async () => {
    const { el } = await shown('all');
    const line = (n: number) => words(rows(el, 'credentials')[n]);
    const at = (ALL.entries[0] as Credential).observedAt;
    expect(line(0)).toBe(`web / builder cluster / k8s.service-account sa-builder Secret first, secrets Its pods get a token unless they refuse it The account names this Secret. It was not read, and may not exist: nothing else is known of it. ${at}`);
    expect(line(2)).toContain('Secret registry, to pull images');
    expect(line(3)).toBe(`20001 database / pg.role 20001 Password. Whether it exists is not known. The role can log in Not observed Password: Expires 2100-01-01T00:00:00Z Account: PostgreSQL has none Not observed ${at}`);
    expect(line(4)).toContain('The role cannot log in Not observed Password: Expired 2020-01-01T00:00:00Z');
    expect(line(5)).toContain('Password: Does not expire');
    expect(line(6)).toContain('Password: No expiry is set');
    expect(line(7)).toContain('Password: Expired, no date given');
    expect(line(8)).toContain('The core says: a predefined PostgreSQL role; a password is unlikely');
    expect(line(12)).toContain('It exists. Last sign-in about 2021-03-04T05:06:07Z 2021-03-04T05:06:07Z Password: Does not expire Account: Not observed The account changes it by itself');
    expect(line(13)).toContain('To be changed at the next sign-in Password: To be changed at the next sign-in Account: Expires 2100-01-01T00:00:00Z Has to change');
    expect(line(14)).toContain('It exists. The account is enabled 2021-03-04T05:06:07Z Password: Does not expire Account: Does not expire Stays the same');
    expect(line(15)).toContain('The account is disabled The core says: sign-in requires a smart card');
    expect(line(15)).toContain('Account: Expired 2022-01-01T00:00:00Z Has to change');
    expect(line(16)).toContain('No date is recorded Password: No date is recorded Account: Not observed Not observed');
    expect(words(el)).not.toMatch(/risk|safe|secure\b/i);
    expect(all(el, '[data-testid="credentials"] a')[3].getAttribute('href')).toBe('/principals/detail?source=database&type=pg.role&nativeId=20001');
  });

  it('explains the words of the page, and only those', async () => {
    const { el } = await shown('persistent-rotation-delegated');
    expect(all(el, '[data-testid="words"] dt').map(words)).toEqual(['Does not expire', 'Not observed', 'The account changes it by itself']);
    expect(text(el, 'words')).toContain('it does not mean "no"');
  });

  it('shows a word that it does not know as it is', async () => {
    const d = doc('all');
    Object.assign(d.entries[3], { passwordExpiry: 'on-a-tuesday', persistent: 'maybe', existence: 'perhaps' });
    d.missing.objects[0].reason = 'a-new-reason';
    const page = await open('/credentials');
    page.http.expectOne(isList).flush(d);
    const el = await settle(page.harness);
    expect(words(rows(el, 'credentials')[3])).toContain('Password. perhaps.');
    expect(words(rows(el, 'credentials')[3])).toContain('Password: on-a-tuesday');
    expect(words(rows(el, 'credentials')[3])).toContain('maybe');
    expect(text(el, 'not-read-objects')).toContain('a-new-reason');
  });

  it('applies the filters with the button only, and says that they are not applied yet', async () => {
    const { harness, el, http } = await shown('all');
    choose(el, 'filter-source', 'database');
    choose(el, 'filter-persistent', 'yes');
    await settle(harness);
    http.expectNone(isList);
    expect(TestBed.inject(Router).url).toBe('/credentials');
    expect(text(el, 'not-applied')).toContain('The list is still the one of before');
    expect(text(el, 'time-of-list')).toContain('no filter');
    click(el, 'apply');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/credentials?source=database&persistent=yes'));
    tick();
    const request = http.expectOne(isList);
    expect(request.request.urlWithParams).toBe(`${CREDENTIALS_URL}?limit=50&source=database&persistent=yes`);
    request.flush(doc('filtered-out'));
    await settle(harness);
    expect(text(el, 'not-applied')).toBe('');
    expect(document.activeElement).toBe(q(el, 'results'));
    expect(text(el, 'time-of-list')).toContain('For: source database; persistence: Stays the same.');
    expect(text(el, 'result-count')).toBe('0 credentials of 6 in what was read.');
    expect(text(el, 'empty')).toContain('None has these values. This does not mean that there are no credentials');
    expect(q(el, 'not-read')).not.toBeNull();
    expect(all(el, '#credential-source option').length).toBe(7);
  });

  it('reads again with the same filters when the button is pressed again, and without them', async () => {
    const { harness, el, http } = await shown('source-database', '/credentials?source=database');
    click(el, 'apply');
    tick();
    http.expectOne(isList).flush(doc('source-database'));
    await settle(harness);
    click(el, 'reset');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/credentials'));
    tick();
    expect(http.expectOne(isList).request.urlWithParams).toBe(`${CREDENTIALS_URL}?limit=50`);
  });

  it.each([['source-database-never', 'It was never read'], ['source-directory-without-dates', 'No date of its accounts was read']] as [Name, string][])(
    'an empty list is not "no credentials": %s', async (name, why) => {
      const { el } = await shown(name);
      expect(text(el, 'empty')).toBe('What was read gives no entry. This does not mean that there are no credentials: what was not read is not counted, and some kinds are never in this list.');
      expect(text(el, 'not-read')).toContain(why);
    },
  );

  it('names a source that the list does not cover, and calls the list partial', async () => {
    const d = doc('source-cluster');
    d.missing = { sources: [{ source: 'staff', about: 'staff', reason: 'source-not-covered', detail: 'x' }], objects: [] };
    expect(isCredentialPage(d, NO_FILTER, FIRST)).toBe(true);
    const { el, harness, http } = await shown('all');
    click(el, 'apply');
    tick();
    http.expectOne(isList).flush(d);
    await settle(harness);
    expect(text(el, 'not-read')).toBe(
      'staff: This list does not cover systems of this kind. Whatever credentials it holds are not in the list. source-not-covered');
    expect(q(el, 'coverage')?.classList).toContain('notice');
    // Not when one source or one system was asked for, not of a source that is read, and no other reason for a source that is not there.
    expect(isCredentialPage(d, { ...NO_FILTER, source: 'cluster' }, FIRST)).toBe(false);
    expect(isCredentialPage(d, { ...NO_FILTER, system: 'kubernetes' }, FIRST)).toBe(false);
    d.missing.sources = [{ source: 'cluster', about: 'cluster', reason: 'source-not-covered', detail: 'x' }];
    expect(isCredentialPage(d, NO_FILTER, FIRST)).toBe(false);
    d.missing.sources = [{ source: 'staff', about: 'staff', reason: 'ad-dates-not-collected', detail: 'x' }];
    expect(isCredentialPage(d, NO_FILTER, FIRST)).toBe(false);
  });

  it('says when no source was read at all', async () => {
    const { el, harness, http } = await shown('all');
    choose(el, 'filter-system', 'kubernetes');
    tick();
    click(el, 'apply');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toContain('kubernetes'));
    tick();
    http.expectOne(isList).flush({
      ...ALL, sources: [], entries: [], counts: { credentials: 0, matching: 0 }, missing: { sources: [{ reason: 'no-source-read', detail: 'no Kubernetes source was read' }], objects: [] },
    });
    await settle(harness);
    expect(text(el, 'not-read')).toBe('No source that this list covers was read. no-source-read');
    expect(q(el, 'coverage')?.classList).toContain('notice');
  });

  it('without anything missing it says so, and with an old source it does not', async () => {
    const { el } = await shown('source-cluster');
    expect(q(el, 'coverage')?.classList).toContain('notice'); // one account could not be read
    const d = doc('object-not-observed');
    const clean = { ...d, whyNone: null, entries: [], counts: { credentials: 0, matching: 0 } };
    TestBed.resetTestingModule();
    for (const [age, notice] of [['fresh', false], ['stale', true], ['undetermined', true], ['a-new-age', true]] as [string, boolean][]) {
      const page = await open('/credentials?source=database-moving');
      page.http.expectOne(isList).flush({ ...clean, sources: [{ ...d.sources[0], age }] });
      const again = await settle(page.harness);
      expect(q(again, 'coverage')?.classList.contains('notice'), age).toBe(notice);
      TestBed.resetTestingModule();
    }
  });

  it('names the objects that were not read, one by one', async () => {
    const { el, harness, http } = await shown('all');
    expect(q(el, 'to-missing')?.getAttribute('href')).toBe('/credentials?list=missing');
    click(el, 'to-missing');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/credentials?list=missing'));
    tick();
    http.expectOne((r) => r.urlWithParams === `${CREDENTIALS_URL}?limit=50&list=missing`).flush(doc('missing'));
    await settle(harness);
    expect(text(el, 'result-count')).toBe('9 objects were not read. Here from 1 to 9.');
    const items = all(el, '[data-testid="missing-objects"] li');
    expect(items.map(words)[0]).toBe('cluster / k8s.service-account sa-odd k8s-references-unreadable');
    expect(items[1].querySelector('a')?.getAttribute('href')).toBe('/principals/detail?source=database&type=pg.role&nativeId=29000');
    expect(q(el, 'filter-password')).toBeNull();
    expect(q(el, 'filter-persistent')).toBeNull();
    expect(q(el, 'to-missing')).toBeNull();
  });

  it('drops the filters on values when that list is chosen', async () => {
    const { el, http } = await shown('persistent-yes');
    choose(el, 'filter-list', 'missing');
    tick();
    click(el, 'apply');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/credentials?list=missing'));
    tick();
    http.expectOne(isList);
  });

  it.each(['source=A', 'system=ldap', 'passwordExpiry=expires:2100', 'accountExpiry=never', 'persistent=maybe', 'list=all', 'list=missing&persistent=yes', 'system=constructor'])(
    'asks nothing for an address with %s', async (query) => {
      const { harness, http } = await open(`/credentials?${query}`);
      const el = await settle(harness);
      http.expectNone(isList);
      expect(q(el, 'invalid-filter')).not.toBeNull();
      click(el, 'reset');
      await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/credentials'));
      tick();
      http.expectOne(isList);
    },
  );

  it('says when the address repeats a filter, and takes no object from it', async () => {
    const { el, http, harness } = await shown('system-postgresql', '/credentials?system=postgresql&system=directory&type=pg.role&nativeId=20001');
    expect(text(el, 'repeated-parameters')).toContain('system');
    await settle(harness);
    http.expectNone(isList);
    expect(invalidCredentialFilters(NO_FILTER)).toEqual([]);
  });

  describe('on more pages', () => {
    async function first() {
      const page = await open('/credentials');
      page.http.expectOne(isList).flush(pages()[0]);
      return { ...page, el: await settle(page.harness) };
    }

    it('goes on with the cursor and the same filters, and back to the start', async () => {
      const { harness, el, http } = await first();
      expect(text(el, 'result-count')).toBe('120 credentials in what was read. Here from 1 to 50.');
      expect((q(el, 'from-start') as HTMLButtonElement).disabled).toBe(true);
      click(el, 'next');
      tick();
      expect(document.activeElement).toBe(q(el, 'results'));
      http.expectOne((r) => r.params.get('cursor') === 'cursor-50' && r.params.get('limit') === '50').flush(pages()[1]);
      await settle(harness);
      expect(text(el, 'result-count')).toContain('Here from 51 to 100.');
      expect(TestBed.inject(Router).url).toBe('/credentials');
      click(el, 'next');
      tick();
      http.expectOne((r) => r.params.get('cursor') === 'cursor-100').flush(pages()[2]);
      await settle(harness);
      expect(text(el, 'result-count')).toContain('Here from 101 to 120.');
      expect((q(el, 'next') as HTMLButtonElement).disabled).toBe(true);
      click(el, 'from-start');
      tick();
      http.expectOne((r) => !r.params.has('cursor')).flush(pages()[0]);
    });

    it.each([
      ['the time', (d: CredentialPage) => (d.evaluatedAt = '2026-12-27T11:27:54Z')], ['the counts', (d: CredentialPage) => (d.counts = { credentials: 121, matching: 121 })],
      ['what was not read', (d: CredentialPage) => (d.missing.objects[1].count = 8)], ['the page itself', (d: CredentialPage) => Object.assign(d, pages()[0])],
      ['the cursor', (d: CredentialPage) => (d.next = 'cursor-50')], ['the end', (d: CredentialPage) => (d.next = null)],
    ])('does not take a second page that differs in %s', async (what, spoil) => {
      const { harness, el, http } = await first();
      click(el, 'next');
      tick();
      const d = structuredClone(pages()[1]);
      spoil(d);
      http.expectOne(isList).flush(d);
      await settle(harness);
      expect(q(el, 'malformed') !== null, what).toBe(true);
      expect(q(el, 'credentials')).toBeNull();
      click(el, 'first-page');
      tick();
      http.expectOne((r) => !r.params.has('cursor')).flush(pages()[0]);
      await settle(harness);
      expect(rows(el, 'credentials')).toHaveLength(50);
    });

    it.each([[409, 'A source was read again', 'is no longer what the core knows'], [400, 'This list expired', '10 minutes']])(
      'starts again after a %i on a later page', async (status, title, why) => {
        const { harness, el, http } = await first();
        click(el, 'next');
        tick();
        http.expectOne(isList).flush(null, { status, statusText: 'x' });
        await settle(harness);
        expect(text(el, 'listing-moved')).toContain(title);
        expect(text(el, 'listing-moved')).toContain(why);
        expect(q(el, 'credentials')).toBeNull();
        click(el, 'first-page');
        tick();
        http.expectOne((r) => !r.params.has('cursor'));
      },
    );
  });

  it.each([
    [422, CREDENTIALS['refused-source'].body, 'question', 'No answer: Question not accepted', null],
    [422, { format: 'access-refusal/1', code: 'too-many-rows-use-source-to-narrow', why: 'x' }, 'limit', 'Choose one source.', null],
    [429, { format: 'access-refusal/1', code: 'evaluation-running', why: 'x' }, 'busy', 'Wait at least 5 seconds', '5'],
    [503, { format: 'access-refusal/1', code: 'source-not-loadable', why: 'x' }, 'source', 'Source not readable', null],
    [503, null, 'unavailable', 'gives no answer when it cannot record', null],
  ])('a refusal is not an empty list: %i %o', async (status, body, problem, words_, wait) => {
    const { harness, http } = await open('/credentials');
    http.expectOne(isList).flush(body as object, { status, statusText: 'x', headers: wait === null ? {} : { 'Retry-After': wait } });
    const el = await settle(harness);
    expect(q(el, 'access-refusal')?.getAttribute('data-problem')).toBe(problem);
    expect(text(el, 'access-refusal')).toContain(words_);
    expect(text(el, 'no-conclusion')).toBe('There is no list. This does not mean that there are no credentials.');
    http.expectNone(isList);
    if (q(el, 'retry')) {
      click(el, 'retry');
      tick();
      http.expectOne(isList);
    }
  });

  it('shows a name with characters that nobody sees as what it is', async () => {
    for (const [place, d] of [...overridden(ALL), ...overridden(doc('missing'))]) {
      const page = await open(d.list === 'missing' ? '/credentials?list=missing' : '/credentials');
      page.http.expectOne(isList).flush(d);
      expect(carriesOverride(await settle(page.harness)), place).toBe(false);
      TestBed.resetTestingModule();
    }
  });
});

describe('the credentials on the page of an account', () => {
  const USER = subjectOf('object-user')!;
  async function account(name: Name) {
    const r = subjectOf(name)!;
    const page = await open(`/principals/detail?source=${r.source}&type=${r.type}&nativeId=${r.nativeId}`);
    page.http.expectOne((x) => x.url === PRINCIPAL_DETAIL_URL).flush({ ...principalDetail(), principal: principal(r) });
    return { ...page, el: await settle(page.harness) };
  }

  it('are read only when somebody asks, of that account alone', async () => {
    const { harness, el, http } = await account('object-user');
    http.expectNone(isList);
    expect(text(el, 'account-credentials')).toBe('Nothing was asked yet.');
    click(el, 'read-credentials');
    tick();
    const request = http.expectOne(isList);
    expect(Object.fromEntries(request.request.params.keys().map((k) => [k, request.request.params.get(k)]))).toEqual({ limit: '50', ...USER });
    request.flush(doc('object-user'));
    await settle(harness);
    expect(document.activeElement).toBe(q(el, 'account-credentials'));
    expect(rows(el, 'credentials')).toHaveLength(1);
    expect(q(el, 'more')).toBeNull();
    expect(q(el, 'to-missing')).toBeNull();
    click(el, 'read-credentials');
    tick();
    http.expectOne(isList);
  });

  it.each(['not-read', 'source-not-completely-read', 'not-observed', 'names-no-secret-or-not-observed', 'dates-not-collected'])('say why there is no entry: %s', async (why) => {
    const name = `object-${why}` as Name;
    const { harness, el, http } = await account(name);
    click(el, 'read-credentials');
    tick();
    http.expectOne(isList).flush(CREDENTIALS[name].body as object);
    await settle(harness);
    expect(text(el, 'why-none')).toBe(`There is no entry for this object. ${whyNoneText(why)} This does not mean that it has no credentials.`);
    expect(q(el, 'credentials')).toBeNull();
    expect(q(el, 'coverage')).not.toBeNull();
  });

  it('do not take an answer about another account', async () => {
    const { harness, el, http } = await account('object-user');
    click(el, 'read-credentials');
    tick();
    http.expectOne(isList).flush(doc('object-computer'));
    await settle(harness);
    expect(q(el, 'credentials-malformed')).not.toBeNull();
    expect(q(el, 'credentials')).toBeNull();
  });

  it('say when they are more than one page, and where the others are', async () => {
    const { harness, el, http } = await account('object-rows');
    click(el, 'read-credentials');
    tick();
    const d = doc('object-rows');
    const entries = Array.from({ length: 50 }, (_, i) => ({ ...(d.entries[0] as Credential), secret: { name: `s${i}`, field: 'secrets', type: 'not-observed' } }));
    http.expectOne(isList).flush({ ...d, entries, counts: { credentials: 60, matching: 60 }, next: 'more' });
    await settle(harness);
    expect(text(el, 'more')).toContain('These are the first 50 of 60.');
    expect(q(el, 'more')?.querySelector('a')?.getAttribute('href')).toBe('/credentials?source=cluster');
  });

  it('are gone when the page passes to another account, and nothing is asked of that one', async () => {
    const { harness, el, http } = await account('object-user');
    click(el, 'read-credentials');
    tick();
    http.expectOne(isList).flush(doc('object-user'));
    await settle(harness);
    const other = ref('directory', 'ad.user', 'someone-else');
    await harness.navigateByUrl('/principals/detail?source=directory&type=ad.user&nativeId=someone-else');
    tick();
    http.expectOne((x) => x.url === PRINCIPAL_DETAIL_URL).flush({ ...principalDetail(), principal: principal(other) });
    await settle(harness);
    http.expectNone(isList);
    expect(q(harness.routeNativeElement as HTMLElement, 'credentials')).toBeNull();
  });

  it('are of the account that was asked about, also in a page that stays', async () => {
    const { http } = await account('object-user');
    const panel = TestBed.createComponent(AccountCredentials);
    const el = panel.nativeElement as HTMLElement;
    panel.componentRef.setInput('ref', USER);
    panel.detectChanges();
    click(el, 'read-credentials');
    tick();
    http.expectOne(isList).flush(doc('object-user'));
    await vi.waitFor(() => expect(rows(el, 'credentials')).toHaveLength(1));
    panel.componentRef.setInput('ref', { ...USER, nativeId: 'someone-else' });
    panel.detectChanges();
    tick();
    http.expectNone(isList);
    expect(q(el, 'credentials')).toBeNull();
    expect(text(el, 'account-credentials')).toBe('Nothing was asked yet.');
  });

  it('are refused with the words of their own, and asked again only when told', async () => {
    const { harness, el, http } = await account('object-row');
    click(el, 'read-credentials');
    tick();
    http.expectOne(isList).flush({ format: 'access-refusal/1', code: 'evaluation-running', why: 'x' }, { status: 429, statusText: 'x' });
    await settle(harness);
    expect(text(el, 'no-conclusion')).toContain('does not mean that the account has no credentials');
    click(el, 'retry');
    tick();
    http.expectOne(isList);
  });

  it('are not offered for a group, nor for a subject that nobody observed', async () => {
    for (const p of [principal(ref('directory', 'ad.group', 'g')), references()[0]]) {
      const page = await open(`/principals/detail?source=${p.ref.source}&type=${p.ref.type}&nativeId=${encodeURIComponent(p.ref.nativeId)}`);
      page.http.expectOne((x) => x.url === PRINCIPAL_DETAIL_URL).flush({ ...principalDetail(), principal: p });
      expect(q(await settle(page.harness), 'read-credentials'), p.ref.type).toBeNull();
      TestBed.resetTestingModule();
    }
  });
});
