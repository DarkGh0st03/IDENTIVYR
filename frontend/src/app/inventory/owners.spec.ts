/*
 * Who is declared to answer for the non-human identities (UIR-003), through the real router, interceptor and HTTP testing backend, on answers
 * of the core (src/testing/owners-documents.ts). What no recording has is built here from one of them.
 */
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { OWNERS_PAGE, violations } from '../../testing/contract-schema';
import { OWNERS } from '../../testing/owners-documents';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import { ACCESS_CAPABILITIES_URL } from '../access/access-api';
import { AccessHandover } from '../access/access-handover';
import { reasonMeaning } from '../governance/governance-text';
import { FIRST } from './list-place';
import { OUTCOMES, OWNERS_URL, OwnersFilter, isOwnersPage } from './owners-api';
import { NATURE_TEXT, OUTCOME_TEXT, TYPE_TEXT, observationText, reasonParts, standingsOf, violationText, withoutText } from './owners-text';
import { OwnedIdentity, OwnersPageDocument } from './owners.models';

type Name = keyof typeof OWNERS;
const doc = (name: Name) => structuredClone(OWNERS[name].body) as unknown as OwnersPageDocument;
const NONE: OwnersFilter = { source: '', type: '', outcome: '', owner: '' };
/** Of recordings with pages of another size: the console asks for 50, and would not take them. */
const LISTS = (Object.keys(OWNERS) as Name[]).filter((n) => OWNERS[n].status === 200 && !/page-/.test(n));
const queryOf = (name: Name) => Object.fromEntries((OWNERS[name].query as string[]).map((p) => p.split('='))) as Record<string, string>;
const filterOf = (name: Name): OwnersFilter => {
  const { name: _name, ...rest } = queryOf(name);
  return { ...NONE, ...rest };
};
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
const type = (el: HTMLElement, value: string) => ((q(el, 'filter-name') as HTMLInputElement).value = value);
const before = (a: Element | null, b: Element | null) => Boolean(a && b && a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
const isList = (r: { url: string }) => r.url === OWNERS_URL;
const tick = () => TestBed.tick();

async function shown(name: Name, url = '/non-human-identities') {
  const page = await open(url);
  page.http.expectOne(isList).flush(OWNERS[name].body as object);
  return { ...page, el: await settle(page.harness) };
}

/** 120 identities on three pages, made from the recorded ones. */
function pages(): OwnersPageDocument[] {
  const d = doc('current');
  const identities = Array.from({ length: 120 }, (_, i) => ({ ...d.identities![i % d.identities!.length], id: `id-${i}` }));
  return [0, 50, 100].map((from) => ({
    ...d, register: { ...d.register!, counts: { all: { violation: 120 } } }, matching: 120, identities: identities.slice(from, from + 50), next: from < 100 ? `cursor-${from + 50}` : null,
  }));
}

describe('the answers of the core', () => {
  it.each(LISTS)('%s fits the contract and is taken', (name) => {
    expect(violations(OWNERS[name].body, OWNERS_PAGE)).toEqual([]);
    expect(isOwnersPage(OWNERS[name].body, filterOf(name), queryOf(name)['name'] ?? '', FIRST)).toBe(true);
  });

  it('every word that they have has a text', () => {
    for (const d of LISTS.map(doc)) {
      for (const i of d.identities ?? []) {
        expect(NATURE_TEXT).toHaveProperty([i.nature]);
        expect(TYPE_TEXT).toHaveProperty([i.type]);
        expect(OUTCOME_TEXT).toHaveProperty([i.outcome ?? 'not-judged']);
        i.reasons.forEach((r) => expect(reasonMeaning(r.split(' ')[0]), r).not.toBeNull());
        expect(observationText(i)).toMatch(/^(Observed|A later complete reading)/);
        if (i.problem) expect(violationText(i)).not.toContain('_');
      }
      d.register?.declarationsWithoutIdentity.forEach((w) => expect(withoutText(w.reason)).not.toBe(w.reason));
    }
    expect(Object.keys(OUTCOME_TEXT)).toEqual([...OUTCOMES]);
  });

  const broken: [string, (d: OwnersPageDocument) => void][] = [
    ['no limits', (d) => (d.limits = [])],
    ['no evaluation and a register', (d) => (d.evaluation = null)],
    ['a list and no register', (d) => (d.register = null)],
    ['no list', (d) => (d.identities = null)],
    ['no standing', (d) => (d.register!.standing = [])],
    ['the present and something else', (d) => d.register!.standing.push('later-attempts-not-known')],
    ['the present, and changed sources', (d) => (d.register!.sourcesChangedSince = ['pg'])],
    ['the present, and another last evaluation', (d) => (d.evaluation!.sequence += 1)],
    ['the present, and a later attempt', (d) => (d.register!.laterAttempt = doc('everything').register!.laterAttempt)],
    ['a register after the last evaluation', (d) => (d.register!.evaluation += 1)],
    ['changed sources without their names', (d) => (d.register!.standing = ['sources-changed-since'])],
    ['a later attempt without it', (d) => (d.register!.standing = ['later-attempt-not-recorded'])],
    ['fewer identities than counted', (d) => d.identities!.pop()],
    ['another number than its counts', (d) => (d.register!.counts['pg.role']['compliant'] += 1)],
    ['a next page after a short one', (d) => (d.next = 'x')],
    ['an identity twice', (d) => (d.identities![1] = d.identities![0])],
    ['a violation of nothing', (d) => (d.identities!.find((i) => i.outcome === 'violation')!.problem = null)],
    ['a problem and no violation', (d) => (d.identities!.find((i) => i.outcome === 'compliant')!.problem = 'NOT_DECLARED')],
    ['an exception for no violation', (d) => (d.identities!.find((i) => i.outcome === 'compliant')!.acceptedUntil = '2027-01-01T00:00:00Z')],
    ['an owner and a person of the same role', (d) => (d.identities!.find((i) => i.declaredPerson)!.declaredOwner = 'E9')],
    ['an owner without a name', (d) => (d.identities![0].declaredOwner = '')],
    ['no time of observation', (d) => delete (d.identities![0] as Partial<OwnedIdentity>).lastObserved],
    ['no nature', (d) => delete (d.identities![0] as Partial<OwnedIdentity>).nature],
    ['no reasons', (d) => delete (d.identities![0] as Partial<OwnedIdentity>).reasons],
  ];
  it.each(broken)('is not taken with %s', (_, spoil) => {
    const d = doc('current');
    spoil(d);
    expect(isOwnersPage(d, NONE, '', FIRST)).toBe(false);
  });

  it('is not taken when an attempt that it calls not recorded was, or when it has both words about the attempts', () => {
    const d = doc('attempt-refused');
    expect(isOwnersPage(d, NONE, '', FIRST)).toBe(true);
    d.register!.standing.push('later-attempts-not-known');
    expect(isOwnersPage(d, NONE, '', FIRST)).toBe(false);
    const recorded = doc('attempt-refused');
    Object.assign(recorded.register!.laterAttempt!, { state: 'RECORDED', reason: null, evaluation: 9, declarations: { version: 1, digest: 'x' } });
    expect(isOwnersPage(recorded, NONE, '', FIRST)).toBe(false);
  });

  it('is not taken when it is not of what was asked', () => {
    for (const f of [{ source: 'pg' }, { type: 'pg.role' }, { outcome: 'violation' }, { outcome: 'not-judged' }, { owner: 'declared' }, { owner: 'not-declared' }]) {
      expect(isOwnersPage(doc('current'), { ...NONE, ...f }, '', FIRST), JSON.stringify(f)).toBe(false);
    }
    expect(isOwnersPage(doc('current'), NONE, 'rate', FIRST)).toBe(false);
    const fewer = doc('outcome-violation');
    fewer.identities!.pop();
    fewer.matching = 5;
    const mixed = doc('outcome-violation');
    mixed.identities![0] = doc('outcome-compliant').identities![0];
    expect(isOwnersPage(mixed, { ...NONE, outcome: 'violation' }, '', FIRST), 'one of another outcome').toBe(false);
    expect(isOwnersPage(fewer, { ...NONE, outcome: 'violation' }, '', FIRST), 'fewer than the register counts').toBe(false);
    expect(isOwnersPage(doc('never-evaluated'), NONE, '', { cursor: 'x', before: 50, same: '' })).toBe(false);
  });
});

describe('the page of the non-human identities', () => {
  it('says of which evaluation the owners are before it names one', async () => {
    const d = doc('current');
    const { harness, http } = await open('/non-human-identities');
    const request = http.expectOne(isList);
    expect(request.request.urlWithParams).toBe(`${OWNERS_URL}?limit=50`);
    request.flush(d);
    const el = await settle(harness);
    const r = d.register!;
    expect(text(el, 'standing')).toContain(`Who answers, as evaluation ${r.evaluation} of ${r.evaluatedAt} saw it. Declarations it, version 7 ${r.declarations.digest}`);
    expect(all(el, '[data-testid="standing-line"]').map(words)).toEqual(['It is the last evaluation, and no source was read again after it. The core does not know whether the declarations changed since.']);
    expect(text(el, 'standing')).toContain('Nobody verified it.');
    expect(text(el, 'standing')).toContain('what was recent can be old now, and an exception can have ended');
    expect(q(el, 'standing')?.classList).not.toContain('notice');
    expect(before(q(el, 'standing'), q(el, 'identities'))).toBe(true);
    expect(before(q(el, 'coverage'), q(el, 'identities'))).toBe(true);
    expect(text(el, 'sources-not-declared')).toBe('The declarations do not name pg-other (postgresql): the identities there are not in this list.');
    expect(all(el, '[data-testid="without-identity"] li').map(words)).toEqual([
      'ad, 1: the directory user is there without a service name, so the rule does not look at it',
      'k8s, 1: not found, but an object of that type was observed without its name and can be this one',
      'pg, 1: not in what is read. It can exist outside it, or the name can be misspelt',
    ]);
    expect(text(el, 'counts')).toContain('Kubernetes service account, 7. Not observed: 1, Compliant: 1, Not evaluable: 1, Violation: 4');
    expect(text(el, 'result-count')).toBe(`15 identities, in evaluation ${r.evaluation}. Here from 1 to 15.`);
    expect(all(el, '[data-testid="limits"] li')).toHaveLength(d.limits.length);
  });

  it('says of each identity who is declared, the outcome and why, without making one of the other', async () => {
    const { el } = await shown('current');
    const seen = doc('current').identities![0].lastObserved;
    const line = (id: string) => words(rows(el, 'identities')[doc('current').identities!.findIndex((i) => i.id === id)]);
    expect(line('msa')).toBe(`msa$ ad / ad.computer msa Not a person, by its type Prepare: what it reaches, msa$ Nobody is declared Violation no owner is declared Findings of G02 in this source Observed. Last seen at ${seen}`);
    expect(line('pc')).toContain('Nobody is declared Rule does not apply The rule asks for no owner here. no-owner-required');
    expect(line('svc')).toContain('A service name on the account indicates a program');
    expect(line('svc')).toContain('Owner E1 Compliant The declared owner is employed. owner-employed');
    expect(line('svc-maybe')).toContain('Whether a program uses it was not observed');
    expect(line('svc-maybe')).toContain('Nobody is declared Not evaluable It is not known whether it has a valid owner. A fact the rule needs was not observed. fact-not-observed has_service_principal_name');
    expect(line('svc-maybe')).toContain('Observed, with reservations.');
    expect(line('sa-dark')).toContain('a / (name not observed)');
    expect(line('sa-gone')).toContain('Owner E1 Not observed A complete reading no longer has it.');
    expect(line('sa-gone')).toContain('A later complete reading did not have it. Last seen at');
    expect(line('sa-left')).toContain('Owner E2 Violation the declared owner left Accepted until');
    expect(line('sa-left')).toContain('It is still a violation.');
    expect(line('1')).toContain('A person or a program can use it: which is not known');
    expect(line('2')).toContain('The role of the person E1 Compliant');
    expect(all(el, '[data-testid="identities"] th').map(words)).toContain('Rule G02, in evaluation 3');
    const links = [...rows(el, 'identities')[7].querySelectorAll('a')].map((a) => a.getAttribute('href'));
    expect(links).toEqual(['/principals/detail?source=k8s&type=k8s.service-account&nativeId=sa-left', '/findings?rule=G02&source=k8s']);
    expect(rows(el, 'identities')[1].querySelectorAll('a')).toHaveLength(1);
  });

  it('a violation of the role of a person has the words of its own finding', () => {
    const base = doc('current').identities!.find((i) => i.declaredPerson)!;
    expect(violationText({ ...base, outcome: 'violation', problem: 'PERSON_TERMINATED' })).toBe('the person left, and the role can still log in');
    expect(violationText({ ...base, outcome: 'violation', problem: 'UNKNOWN_PERSON' })).toBe('the HR data never had this employee number');
    expect(violationText({ ...base, outcome: 'violation', problem: 'A_NEW_ONE' })).toBe('A_NEW_ONE');
    expect(reasonParts('a-new-code where it is')).toEqual({ meaning: null, code: 'a-new-code', place: 'where it is' });
    expect(observationText({ ...base, observation: 'unknown', age: 'stale' })).toBe(`Observed once: whether it is still there is not known. Last seen at ${base.lastObserved} (old)`);
  });

  it('says all that makes the register old, what weighs most first', async () => {
    const { el } = await shown('everything');
    const lines = all(el, '[data-testid="standing-line"]');
    expect(lines.map((l) => l.getAttribute('data-standing'))).toEqual(['not-of-the-last-evaluation', 'later-attempt-not-recorded', 'sources-changed-since']);
    expect(words(lines[0])).toBe('It is not the last evaluation. The last is 4, recorded by an older program that does not save who answers. The findings are of that one, and can differ from this list.');
    expect(words(lines[1])).toMatch(/^Somebody tried another evaluation after it, at \S+Z\. Refused: no evaluation was recorded\. No file of declarations was configured\. declarations-file-not-configured The declarations can have changed\.$/);
    expect(words(lines[2])).toBe('Sources changed after it, read again or configured differently: pg.');
    expect(q(el, 'standing')?.classList).toContain('notice');
    expect(text(el, 'announcement')).toContain('may no longer be the present');
    expect(text(el, 'result-count')).toContain('in evaluation 3');
  });

  it('says that an attempt has no outcome, and that the attempts are not known', async () => {
    const { el } = await shown('attempt-without-end');
    expect(text(el, 'standing')).toContain('Outcome not recorded. The declarations can have changed.');
    TestBed.resetTestingModule();
    const d = doc('current');
    d.register!.standing = ['later-attempts-not-known'];
    const page = await open('/non-human-identities');
    page.http.expectOne(isList).flush(d);
    const other = await settle(page.harness);
    expect(text(other, 'standing')).toContain('It is not known whether somebody tried another evaluation after it');
    expect(q(other, 'standing')?.querySelector('a')?.getAttribute('href')).toBe('/findings/attempts');
    expect(q(other, 'standing')?.classList).toContain('notice');
  });

  it('a standing that it does not know is not good news, and comes first', async () => {
    const d = doc('source-changed');
    d.register!.standing.push('a-new-word');
    expect(standingsOf(d.register!)).toEqual(['a-new-word', 'sources-changed-since']);
    d.register!.standing = ['a-new-word'];
    d.register!.sourcesChangedSince = [];
    const { harness, http } = await open('/non-human-identities');
    http.expectOne(isList).flush(d);
    const el = await settle(harness);
    expect(text(el, 'standing-line')).toBe('It is not known whether it is still the present. The core says a-new-word, which this console does not know.');
    expect(q(el, 'standing')?.classList).toContain('notice');
  });

  it('without a register it does not say that nobody answers', async () => {
    const { el } = await shown('never-evaluated');
    expect(text(el, 'never-evaluated')).toContain('Never evaluated');
    expect(q(el, 'empty')).toBeNull();
    expect(q(el, 'identities')).toBeNull();
    TestBed.resetTestingModule();
    const { el: older } = await shown('evaluated-by-the-one-before');
    expect(text(older, 'never-saved')).toContain('Evaluation 1 of');
    expect(text(older, 'never-saved')).toContain('this does not mean that nobody answers');
    expect(q(older, 'never-evaluated')).toBeNull();
    expect(q(older, 'empty')).toBeNull();
  });

  it('says that the rule is switched off, and judges nothing in its place', async () => {
    const { el } = await shown('not-judged');
    for (const r of rows(el, 'identities')) {
      expect(words(r)).toContain('Not judged The declarations switch the rule off.');
      expect(words(r)).not.toMatch(/Compliant|Violation/);
    }
  });

  it('names the sources that were not read completely, and those that were waiting', async () => {
    const d = doc('current');
    Object.assign(d.register!.sources[2], { reading: 'not-complete', reasons: ['coverage-partial namespace:a', 'a-new-code'], runNotPublishedYet: 'open' });
    d.register!.sourcesNotDeclared = [];
    const page = await open('/non-human-identities');
    page.http.expectOne(isList).flush(d);
    const el = await settle(page.harness);
    expect(text(el, 'coverage')).toContain('k8s: not read completely. Identities can be missing. This part of the source was read only in part. coverage-partial namespace:a a-new-code');
    expect(text(el, 'coverage')).toContain('k8s: another reading had not ended when the evaluation ran.');
    expect(q(el, 'coverage')?.classList).toContain('notice');
    TestBed.resetTestingModule();
    Object.assign(d.register!.sources[2], { reading: 'complete', reasons: [], runNotPublishedYet: null });
    d.register!.declarationsWithoutIdentity = [];
    const clean = await open('/non-human-identities');
    clean.http.expectOne(isList).flush(d);
    const after = await settle(clean.harness);
    expect(text(after, 'coverage')).toBe('Every declared source was read completely.');
    expect(q(after, 'coverage')?.classList).not.toContain('notice');
  });

  it('puts the filters in the address and asks with them', async () => {
    const { harness, el, http } = await shown('current');
    expect(all(el, '#owners-source option').map(words)).toEqual(['Any', 'ad', 'k8s', 'pg']);
    choose(el, 'filter-outcome', 'violation');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/non-human-identities?outcome=violation'));
    tick();
    http.expectOne((r) => r.urlWithParams === `${OWNERS_URL}?limit=50&outcome=violation`).flush(doc('outcome-violation'));
    await settle(harness);
    expect(text(el, 'result-count')).toBe('6 identities with these filters, in evaluation 3. Here from 1 to 6.');
    choose(el, 'filter-owner', 'declared');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/non-human-identities?outcome=violation&owner=declared'));
    tick();
    http.expectOne((r) => r.params.get('owner') === 'declared' && r.params.get('outcome') === 'violation');
  });

  it('keeps the name that is searched out of the address, the history and the storage, and sends it only when told', async () => {
    const { harness, el, http } = await shown('current');
    const router = TestBed.inject(Router);
    type(el, 'RATE');
    tick();
    http.expectNone(isList);
    (q(el, 'filter-name') as HTMLInputElement).form!.requestSubmit();
    tick();
    http.expectOne((r) => r.params.get('name') === 'RATE').flush(doc('name'));
    await settle(harness);
    expect(document.activeElement).toBe(q(el, 'results'));
    expect(rows(el, 'identities')).toHaveLength(2);
    expect(text(el, 'result-count')).toContain('The name holds “RATE”.');
    choose(el, 'filter-type', 'k8s.service-account');
    await vi.waitFor(() => expect(router.url).toBe('/non-human-identities?type=k8s.service-account'));
    tick();
    http.expectOne((r) => r.params.get('name') === 'RATE' && r.params.get('type') === 'k8s.service-account');
    expect(JSON.stringify([router.url, history.state, router.getCurrentNavigation()?.extras.state ?? null, { ...localStorage }, { ...sessionStorage }])).not.toContain('RATE');
    expect((q(el, 'filter-name') as HTMLInputElement).autocomplete).toBe('off');
    expect((q(el, 'filter-name') as HTMLInputElement).name).toBe('');
    click(el, 'reset');
    await vi.waitFor(() => expect(router.url).toBe('/non-human-identities'));
    tick();
    http.expectOne((r) => r.urlWithParams === `${OWNERS_URL}?limit=50`);
    expect((q(el, 'filter-name') as HTMLInputElement).value).toBe('');
  });

  it('encodes a name with characters that mean something in an address', async () => {
    const { el, http } = await shown('current');
    type(el, 'a+b&c=%_ é');
    click(el, 'search');
    tick();
    expect(http.expectOne(isList).request.urlWithParams).toBe(`${OWNERS_URL}?limit=50&name=a%2Bb%26c%3D%25_%20%C3%A9`);
  });

  it('an empty list is of the evaluation and the filters', async () => {
    const { el } = await shown('nothing', '/non-human-identities?source=nowhere');
    expect(text(el, 'empty')).toBe('No identity of this evaluation matches these filters. What was not read is not counted.');
    expect(q(el, 'standing')).not.toBeNull();
  });

  it.each(['source=A', 'type=K8S', 'outcome=open', 'owner=E1', 'outcome=constructor'])('asks nothing for an address with %s', async (query) => {
    const { harness, http } = await open(`/non-human-identities?${query}`);
    const el = await settle(harness);
    http.expectNone(isList);
    expect(q(el, 'invalid-filter')).not.toBeNull();
    click(el, 'search');
    tick();
    http.expectNone(isList);
  });

  it('takes no name from the address, and says when a filter is repeated', async () => {
    const { harness, http } = await open('/non-human-identities?name=ann&source=pg&source=ad');
    expect(http.expectOne(isList).request.urlWithParams).toBe(`${OWNERS_URL}?limit=50&source=pg`);
    expect(text(await settle2(harness), 'repeated-parameters')).toContain('source');
  });
  const settle2 = async (harness: Awaited<ReturnType<typeof open>>['harness']) => {
    harness.detectChanges();
    return harness.routeNativeElement as HTMLElement;
  };

  it('brings an account to the question about what it reaches, by its name, and sends nothing', async () => {
    const { harness, el, http } = await shown('current');
    const buttons = rows(el, 'identities').map((r) => r.querySelector('[data-testid="reaches"]'));
    expect(buttons.map((b) => b !== null)).toEqual(doc('current').identities!.map((i) => i.name !== ''));
    const bring = vi.spyOn(TestBed.inject(AccessHandover), 'bring');
    (buttons[9] as HTMLElement).click();
    expect(bring).toHaveBeenCalledWith({ ask: 'reach', question: { domain: 'kubernetes-rbac', source: 'k8s', subject: { kind: 'user', name: 'system:serviceaccount:a:sa-ok' } } });
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/access'));
    await harness.fixture.whenStable;
    tick();
    http.match(() => true).forEach((r) => expect(r.request.url).toBe(ACCESS_CAPABILITIES_URL));
  });

  describe('on more pages', () => {
    async function first() {
      const page = await open('/non-human-identities');
      page.http.expectOne(isList).flush(pages()[0]);
      return { ...page, el: await settle(page.harness) };
    }

    it('goes on with the cursor, and back to the start', async () => {
      const { harness, el, http } = await first();
      click(el, 'next');
      tick();
      http.expectOne((r) => r.params.get('cursor') === 'cursor-50').flush(pages()[1]);
      await settle(harness);
      expect(document.activeElement).toBe(q(el, 'results'));
      expect(text(el, 'result-count')).toContain('Here from 51 to 100.');
      expect(TestBed.inject(Router).url).toBe('/non-human-identities');
      click(el, 'from-start');
      tick();
      http.expectOne((r) => !r.params.has('cursor'));
    });

    it.each([
      ['the page itself', (d: OwnersPageDocument) => Object.assign(d, pages()[0])], ['the number', (d: OwnersPageDocument) => (d.register!.counts = { all: { violation: 121 } })],
      ['the evaluation', (d: OwnersPageDocument) => ((d.register!.evaluation += 1), (d.evaluation!.sequence += 1))], ['the end', (d: OwnersPageDocument) => (d.next = null)],
      ['the register', (d: OwnersPageDocument) => Object.assign(d, doc('never-evaluated'))],
    ])('does not take a second page that differs in %s', async (_, spoil) => {
      const { harness, el, http } = await first();
      click(el, 'next');
      tick();
      const d = structuredClone(pages()[1]);
      spoil(d);
      http.expectOne(isList).flush(d);
      await settle(harness);
      expect(q(el, 'malformed')).not.toBeNull();
      expect(q(el, 'identities')).toBeNull();
      click(el, 'first-page');
      tick();
      http.expectOne((r) => !r.params.has('cursor'));
    });

    it.each([[409, 'A new evaluation was recorded'], [400, 'This list expired']])('starts again after a %i on a later page', async (status, title) => {
      const { harness, el, http } = await first();
      click(el, 'next');
      tick();
      http.expectOne(isList).flush(null, { status, statusText: 'x' });
      await settle(harness);
      expect(text(el, 'listing-moved')).toContain(title);
      click(el, 'first-page');
      tick();
      http.expectOne((r) => !r.params.has('cursor'));
    });

    it('another name starts from the first page', async () => {
      const { harness, el, http } = await first();
      click(el, 'next');
      tick();
      http.expectOne(isList).flush(pages()[1]);
      await settle(harness);
      type(el, 'x');
      click(el, 'search');
      tick();
      const r = http.expectOne(isList).request;
      expect([r.params.get('name'), r.params.has('cursor')]).toEqual(['x', false]);
    });
  });

  it.each([[503, 'unavailable'], [403, 'forbidden'], [400, 'invalid-request']])('a refusal is not an empty list: %i', async (status, problem) => {
    const { harness, http } = await open('/non-human-identities');
    http.expectOne(isList).flush(null, { status, statusText: 'x' });
    const el = await settle(harness);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe(problem);
    expect(q(el, 'empty')).toBeNull();
    expect(q(el, 'standing')).toBeNull();
  });

  it('shows a name with characters that nobody sees as what it is', async () => {
    for (const [place, d] of overridden(doc('everything'))) {
      const page = await open('/non-human-identities');
      page.http.expectOne(isList).flush(d);
      expect(carriesOverride(await settle(page.harness)), place).toBe(false);
      TestBed.resetTestingModule();
    }
  });
});
