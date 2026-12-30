/* The pages of findings (M3-C) through the real router, interceptor and HTTP testing backend. */
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import {
  ABSENT_DOCUMENT,
  BINDING,
  BINDING_DOCUMENT,
  BLIND,
  BLIND_DOCUMENT,
  CLEAR,
  EVALUATION,
  LATEST,
  LEAVER,
  LEAVER_DOCUMENT,
  MEMBER,
  NEVER,
  NEVER_EVALUATED,
  NO_OWNER,
  NO_OWNER_DOCUMENT,
  NOT_VERIFIABLE_DOCUMENT,
  page,
} from '../../testing/governance-documents';
import * as CLUSTER from '../../testing/governance-cluster-documents';
import * as LAB from '../../testing/governance-lab-documents';
import * as PERSON from '../../testing/governance-person-documents';
import { EVALUATION_DOCUMENT, FINDING_DOCUMENT, FINDING_PAGE, violations } from '../../testing/contract-schema';
import { click, detail, flushAttempt, latest, listing, text } from '../../testing/governance-pages';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import { FINDINGS_URL, LATEST_EVALUATION_URL } from './governance-api';
import { BindingDivergence, EvaluationDocument, Finding, FindingDocument, FindingPage, MemberNotAdmitted } from './governance.models';
import { evaluationContradictsItself } from './governance-text';

describe('Findings', () => {
  it('never says "no finding" when nothing was ever evaluated', async () => {
    const { el } = await listing(NEVER);
    expect(text(el, 'never-evaluated')).toContain('does not mean that there are no problems');
    expect(q(el, 'empty')).toBeNull();
    expect(q(el, 'result-count')).toBeNull();
    expect(el.textContent).not.toMatch(/no open finding|no finding/i);
  });

  it('says "no finding" only together with what could not be evaluated', async () => {
    const { el } = await listing(page([], { ...CLEAR, controlsNotEvaluable: 2, objectsNotEvaluable: 21 }));
    expect(text(el, 'empty')).toContain('among what could be evaluated');
    expect(text(el, 'empty')).toContain('not counted here');
    expect(text(el, 'blind-spots')).toBe('2 of 6 controls and 21 objects could not be evaluated: nothing is known about their compliance.');
    expect(q(el, 'blind-spots')?.classList).toContain('notice');
    TestBed.resetTestingModule();
    const clear = (await listing(page([], CLEAR))).el;
    expect(text(clear, 'blind-spots')).toContain('could be evaluated');
    expect(q(clear, 'blind-spots')?.classList).not.toContain('notice');
  });

  it('takes an evaluation without controls for blind, not for clean', async () => {
    const { el } = await listing(page([], { ...CLEAR, controls: 0 }));
    expect(text(el, 'blind-spots')).toContain('nothing is known about compliance');
    expect(q(el, 'blind-spots')?.classList).toContain('notice');
    expect(text(el, 'empty')).toContain('not counted here');
  });

  it('does not say "no open finding" when the evaluation counts some', async () => {
    const { el } = await listing(page([], { ...CLEAR, openFindings: 3 }));
    expect(text(el, 'empty')).toContain('the evaluation counts open ones');
    expect(text(el, 'empty')).not.toContain('No open finding');
  });

  it('does not take an empty later page for an empty listing', async () => {
    const { el, http, harness } = await listing(page([LEAVER], CLEAR, 'c1'), '/findings?rule=G01');
    click(el, 'next');
    TestBed.tick();
    http.expectOne((r) => r.params.has('cursor')).flush(page([], CLEAR));
    await settle(harness);
    expect(text(el, 'empty')).toContain('No other finding matches');
  });

  it('announces the listing from a region that is there before the answer', async () => {
    const p = await open('/findings');
    const el = p.harness.routeNativeElement as HTMLElement;
    const region = q(el, 'announcement');
    expect(text(el, 'announcement')).toBe('Loading the findings');
    p.http.expectOne((r) => r.url === FINDINGS_URL).flush(page([LEAVER]));
    await settle(p.harness);
    expect(q(el, 'announcement')).toBe(region);
    expect(text(el, 'announcement')).toContain('1 finding on page 1. 2 of 6 controls');
  });

  it.each([
    [{ state: 'CLOSED', change: 'UNCHANGED' }, true],
    [{ state: 'OPEN', change: 'CLOSED_COMPLIANT' }, true],
    [{ state: 'CLOSED', change: 'CLOSED_ABSENT' }, false],
    [{ state: 'OPEN', change: 'NOT_VERIFIABLE' }, false],
  ])('says when state and change disagree: %o', async (change, disagree) => {
    const { el } = await listing(page([{ ...BINDING, ...change } as Finding]), '/findings?state=all');
    expect(q(el, 'contradiction') !== null).toBe(disagree);
  });

  it.each([
    ['controls', { controlsNotEvaluable: 1, objectsNotEvaluable: 0 }],
    ['objects', { controlsNotEvaluable: 0, objectsNotEvaluable: 1 }],
  ])('reports blind %s alone too', async (_, counts) => {
    const { el } = await listing(page([], { ...CLEAR, ...counts }));
    expect(text(el, 'blind-spots')).toContain('nothing is known');
    expect(text(el, 'empty')).toContain('not counted here');
  });

  it('says when the evaluation is older than the observations', async () => {
    const { el } = await listing(page([LEAVER], { ...EVALUATION, sourcesChangedSince: ['k8s-lab'] }));
    expect(text(el, 'outdated')).toContain('k8s-lab');
    TestBed.resetTestingModule();
    expect(q((await listing(page([LEAVER]))).el, 'outdated')).toBeNull();
  });

  it('shows each kind in words, with its object, and links it', async () => {
    const { el } = await listing(page([LEAVER, NO_OWNER, BINDING, MEMBER, BLIND]));
    const shown = rows(el, 'findings').map((r) => r.textContent!.replace(/\s+/g, ' '));
    expect(shown[0]).toContain('The account is enabled and its holder left');
    expect(shown[1]).toContain('No valid owner: the declared owner left');
    expect(shown[1]).toContain('Reopened');
    expect(shown[2]).toContain('idv-ns-2/idv-hotfix');
    expect(shown[2]).toContain('it has subjects that were not approved');
    expect(shown[2]).toContain('Exception until 2027-01-10T00:00:00Z, approved by risk-board: migration');
    expect(shown[3]).toContain('S-1-5-21-512');
    expect(shown[4]).toContain('it says nothing about compliance');
    expect(all(el, '[data-testid="findings"] a[href*="/findings/detail"]').map((a) => new URL((a as HTMLAnchorElement).href).searchParams.get('id'))).toEqual(
      [LEAVER, NO_OWNER, BINDING, MEMBER, BLIND].map((f) => f.id),
    );
    // accounts and groups have a page; a binding and a control have none
    expect(rows(el, 'findings').map((r) => r.querySelectorAll('a[href*="/principals/detail"]').length)).toEqual([1, 1, 0, 2, 0]);
  });

  it.each([
    [{ change: 'NOT_VERIFIABLE' }, ['Open', 'still open']],
    [{ state: 'CLOSED', change: 'CLOSED_ABSENT' }, ['Closed', 'it may still exist']],
    [{ state: 'CLOSED', change: 'CLOSED_COMPLIANT' }, ['Closed', 'Observed as compliant']],
    [{ exception: { ...BINDING.exception!, expired: true } }, ['Open', 'Exception expired']],
    [{ change: 'constructor', kind: 'toString', problem: 'NEW_PROBLEM', severity: 'CRITICAL' }, ['constructor', 'toString', 'NEW_PROBLEM', 'CRITICAL']],
  ])('tells the state %o', async (change, expected) => {
    const { el } = await listing(page([{ ...BINDING, ...change } as Finding]), '/findings?state=all');
    expected.forEach((words) => expect(rows(el, 'findings')[0].textContent).toContain(words));
  });

  it('sends only the filters of the address, and refuses one that does not exist without asking', async () => {
    const { request, el } = await listing(page([]), '/findings?rule=G03&state=all&source=k8s-lab');
    expect(request.urlWithParams).toBe(`${FINDINGS_URL}?rule=G03&state=all&source=k8s-lab`);
    expect(text(el, 'empty')).toContain('No finding matches these filters');
    expect((q(el, 'filter-source') as HTMLSelectElement).value).toBe('k8s-lab');
    TestBed.resetTestingModule();
    const bad = await open('/findings?rule=G9&severity=x&source=A%20b');
    const page2 = await settle(bad.harness);
    bad.http.expectNone(() => true);
    expect(text(page2, 'invalid-filter')).toContain('rule, severity, source');
  });

  it('goes forward and back with the cursor and the same filters, and never puts the cursor in the address', async () => {
    const { el, http, harness } = await listing(page([LEAVER], EVALUATION, 'c+1/='), '/findings?severity=HIGH');
    click(el, 'next');
    TestBed.tick();
    const second = http.expectOne((r) => r.url === FINDINGS_URL);
    expect(second.request.urlWithParams).toBe(`${FINDINGS_URL}?severity=HIGH&cursor=c%2B1%2F%3D`);
    second.flush(page([MEMBER]));
    await settle(harness);
    expect(text(el, 'result-count')).toContain('page 2');
    expect((q(el, 'next') as HTMLButtonElement).disabled).toBe(true);
    expect(TestBed.inject(Router).url).toBe('/findings?severity=HIGH');
    click(el, 'previous');
    TestBed.tick();
    expect(http.expectOne((r) => r.url === FINDINGS_URL).request.params.has('cursor')).toBe(false);
  });

  it('starts from the first page when a filter changes', async () => {
    const { el, http, harness } = await listing(page([LEAVER], EVALUATION, 'c1'));
    click(el, 'next');
    TestBed.tick();
    http.expectOne((r) => r.params.get('cursor') === 'c1').flush(page([MEMBER]));
    await settle(harness);
    await harness.navigateByUrl('/findings?rule=G01');
    TestBed.tick();
    expect(http.expectOne((r) => r.url === FINDINGS_URL).request.urlWithParams).toBe(`${FINDINGS_URL}?rule=G01`);
  });

  it.each([
    [409, 'A new evaluation was recorded'],
    [400, 'This listing expired'],
  ])('asks to start again when a later page answers %i, and shows no page of the old listing', async (status, title) => {
    const { el, http, harness } = await listing(page([LEAVER], EVALUATION, 'c1'));
    click(el, 'next');
    TestBed.tick();
    http.expectOne((r) => r.params.has('cursor')).flush(null, { status, statusText: 'x' });
    await settle(harness);
    expect(text(el, 'listing-moved')).toContain(title);
    expect(q(el, 'findings')).toBeNull();
    click(el, 'first-page');
    TestBed.tick();
    http.expectOne((r) => r.url === FINDINGS_URL && !r.params.has('cursor')).flush(page([BINDING]));
    await settle(harness);
    expect(rows(el, 'findings')).toHaveLength(1);
  });

  it.each([
    [400, 'invalid-request'], [401, 'unauthenticated'], [403, 'forbidden'], [503, 'unavailable'], [0, 'network'],
  ])('status %i is its own state, not an empty listing', async (status, problem) => {
    const p = await open('/findings');
    const request = p.http.expectOne((r) => r.url === FINDINGS_URL);
    if (status === 0) request.error(new ProgressEvent('error'));
    else request.flush(null, { status, statusText: 'x' });
    const el = await settle(p.harness);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe(problem);
    expect(q(el, 'empty')).toBeNull();
    expect(q(el, 'never-evaluated')).toBeNull();
    if (status === 503) expect(text(el, 'api-error')).toContain('history of the evaluations');
  });

  it('keeps hostile text as text and shows the characters nobody sees', async () => {
    const hostile = '<img src=x onerror=alert(1)>\u202Egnp';
    const { el } = await listing(page([{ ...BINDING, name: hostile, exception: { ...BINDING.exception!, reason: hostile } }]));
    expect(q(el, 'findings')!.querySelector('img')).toBeNull();
    expect(text(el, 'binding-name')).toBe('idv-ns-2/<img src=x onerror=alert(1)>‹U+202E›gnp');
    expect(text(el, 'findings')).not.toContain('\u202E');
  });
});

describe('What a reader needs from the list', () => {
  it('shows since when, how many are open in all, and the sources it has seen', async () => {
    const { el } = await listing(page([LEAVER, NO_OWNER]));
    expect(rows(el, 'findings')[0].lastElementChild!.textContent).toBe(LEAVER.openedAt);
    expect(text(el, 'result-count')).toBe('2 findings on page 1. 13 open in all, blind controls included.');
    expect(all(el, '#finding-source option').map((o) => (o as HTMLOptionElement).value)).toEqual(['', 'corp-ad', 'finance-db']);
  });

  it('keeps the other filters when one changes, shows the ones in the address, and resets them all', async () => {
    const { el, http, harness } = await listing(page([]), '/findings?rule=G03&state=closed');
    const chosen = () => ['state', 'rule', 'severity'].map((n) => (q(el, `filter-${n}`) as HTMLSelectElement).value);
    expect(chosen()).toEqual(['closed', 'G03', '']);
    expect(text(el, 'empty')).toContain('No finding matches these filters');
    const severity = q(el, 'filter-severity') as HTMLSelectElement;
    severity.value = 'HIGH';
    severity.dispatchEvent(new Event('change'));
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/findings?rule=G03&state=closed&severity=HIGH'));
    TestBed.tick();
    http.expectOne((r) => r.params.get('severity') === 'HIGH' && r.params.get('state') === 'closed').flush(page([]));
    await settle(harness);
    click(el, 'reset');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/findings'));
    TestBed.tick();
    http.expectOne(FINDINGS_URL).flush(page([]));
    await settle(harness);
    expect(chosen()).toEqual(['', '', '']);
  });

  it('does not say "no open finding" when closed ones were asked for', async () => {
    const { el } = await listing(page([], CLEAR), '/findings?state=closed');
    expect(text(el, 'empty')).toContain('No finding matches these filters');
    expect(text(el, 'empty')).not.toContain('No open finding');
  });

  it('says which parameters the address repeats', async () => {
    const { el } = await listing(page([]), '/findings?rule=G01&rule=G02');
    expect(text(el, 'repeated-parameters')).toContain('repeats rule');
  });

  it('announces that nothing was ever evaluated', async () => {
    expect(text((await listing(NEVER)).el, 'announcement')).toBe('Never evaluated');
  });

  it.each([
    ['/findings?rule=G01', NO_OWNER], ['/findings?severity=HIGH', NO_OWNER], ['/findings?source=corp-ad', NO_OWNER],
    ['/findings', { ...LEAVER, state: 'CLOSED', change: 'CLOSED_ABSENT' }], ['/findings?state=closed', LEAVER],
  ])('shows nothing of an answer to other filters than %s', async (url, stranger) => {
    const asked = { ...LEAVER, ...(url.endsWith('closed') ? { state: 'CLOSED', change: 'CLOSED_ABSENT' } : {}) } as Finding;
    const { el } = await listing(page([asked, stranger as Finding]), url);
    expect(q(el, 'unasked')).not.toBeNull();
    expect(q(el, 'findings')).toBeNull();
    expect(q(el, 'empty')).toBeNull();
    expect(text(el, 'announcement')).toBe('');
    TestBed.resetTestingModule();
    expect(rows((await listing(page([asked]), url)).el, 'findings')).toHaveLength(1);
  });

  it('keeps the focus on the results when another page is asked for, when it arrives, and when the listing starts again', async () => {
    const { el, http, harness } = await listing(page([LEAVER], EVALUATION, 'c1'));
    document.body.appendChild(harness.fixture.nativeElement);
    const press = (id: string) => {
      (q(el, id) as HTMLButtonElement).focus();
      click(el, id);
      TestBed.tick();
      harness.detectChanges();
      expect(document.activeElement).toBe(q(el, 'results'));
    };
    const answer = async (status: number) => {
      const request = http.expectOne((r) => r.url === FINDINGS_URL);
      if (status === 200) request.flush(page([MEMBER], EVALUATION, 'c2'));
      else request.flush(null, { status, statusText: 'x' });
      await settle(harness);
      expect(document.activeElement).toBe(q(el, 'results'));
    };
    press('next');
    await answer(200);
    press('previous');
    await answer(200);
    press('next');
    await answer(409);
    press('first-page');
    await answer(503);
    press('retry');
    await answer(200);
    expect(rows(el, 'findings')).toHaveLength(1);
  });
});

describe('What a reader needs from a finding', () => {
  const facts = (el: Element) => el.textContent!.replace(/\s+/g, ' ');

  it('says what the evaluation could not judge and that it is old, also here', async () => {
    const d = structuredClone(BINDING_DOCUMENT);
    d.evaluation!.sourcesChangedSince = ['k8s-lab'];
    const { el } = await detail(d);
    expect(text(el, 'blind-spots')).toContain('2 of 6 controls and 21 objects could not be evaluated');
    expect(text(el, 'outdated')).toContain('Changed since: k8s-lab');
  });

  it('shows severity, that it was reopened, and every observation with its values, state, age and reservations', async () => {
    const { el } = await detail(LAB.LAB_BINDING_REOPENED);
    const f = LAB.LAB_BINDING_REOPENED.finding;
    expect(text(el, 'finding')).toContain('SeverityHigh');
    expect(text(el, 'state')).toContain('Reopened It had been closed before');
    const evidence = all(q(el, 'shown')!  as HTMLElement, '[data-testid="evidence"]').map(facts);
    expect(evidence).toHaveLength(f.shown.evidence.length);
    f.shown.evidence.forEach((e, i) => {
      expect(evidence[i]).toContain(e.object.nativeId);
      expect(evidence[i]).toContain(`since ${e.observed.since}; ${e.observed.standing}, ${e.observed.age}`);
      expect(evidence[i]).toContain(e.observed.observationId);
      Object.entries(e.values).forEach(([name, value]) => expect(evidence[i]).toContain(`${name}${value || '(empty)'}`));
      e.observed.reasons.forEach((r) => expect(evidence[i]).toContain(r.code));
    });
    expect(f.shown.evidence.some((e) => e.observed.reasons.length > 0)).toBe(true);
    expect(f.shown.evidence.some((e) => Object.keys(e.values).length > 0)).toBe(true);
    const reservations = all(q(el, 'shown') as HTMLElement, ':scope > idv-reasons').map(facts).join();
    expect(f.shown.qualifications.length).toBeGreaterThan(0);
    f.shown.qualifications.forEach((r) => expect(reservations).toContain(r.code));
  });

  it('shows what the latest evaluation says and what it saw', async () => {
    const { el } = await detail(LAB.LAB_BINDING_COMPLIANT);
    const latestEvent = LAB.LAB_BINDING_COMPLIANT.finding.latest!;
    expect(text(el, 'latest')).toContain(`Evaluation ${latestEvent.sequence} of ${latestEvent.evaluatedAt}: Observed as compliant.`);
    const evidence = all(q(el, 'latest') as HTMLElement, '[data-testid="evidence"]').map(facts);
    expect(evidence).toHaveLength(latestEvent.evidence.length);
    latestEvent.evidence.forEach((e, i) => expect(evidence[i]).toContain(e.observed.observationId));
  });

  it('sets the observed role against the approved one', async () => {
    const d = structuredClone(BINDING_DOCUMENT);
    d.finding.problem = 'ROLE_DIFFERS';
    const binding = d.finding.shown.detail as BindingDivergence;
    binding.observed.roleRef = { kind: 'ClusterRole', name: 'cluster-admin' };
    binding.approved!.roleRef = { kind: 'Role', name: 'reader' };
    const { el } = await detail(d);
    expect(text(el, 'statement')).toContain('it grants another role');
    expect(text(el, 'observed')).toContain('ClusterRole cluster-admin');
    expect(text(el, 'observed')).not.toContain('reader');
    expect(text(el, 'approved')).toContain('Role reader');
    expect(text(el, 'approved')).not.toContain('cluster-admin');
  });

  it('says how the membership was established, and which part was never read', async () => {
    expect(text((await detail(LAB.LAB_MEMBER)).el, 'shown')).toContain('Membership: CONFIRMED');
    TestBed.resetTestingModule();
    const d = structuredClone(LEAVER_DOCUMENT);
    d.finding.shown.coverage[0].runId = null;
    expect(text((await detail(d)).el, 'coverage')).toContain('Never read');
  });

  it('tells the history from the latest, with the exception each time had', async () => {
    const d = structuredClone(BINDING_DOCUMENT);
    d.history[1].exception = { reason: 'first weeks', approvedBy: 'ciso', expiresAt: '2026-12-21T00:00:00Z' };
    const { el } = await detail(d);
    const entries = all(el, '[data-testid="history"] > li').map(facts);
    expect(entries[0]).toContain('Unchanged');
    expect(entries[0]).not.toContain('Exception');
    expect(entries[1]).toContain('New');
    expect(entries[1]).toContain('Exception until 2026-12-21T00:00:00Z, approved by ciso: first weeks');
  });

  it.each<[string, FindingDocument, (d: FindingDocument) => void]>([
    ['the state is closed, the change is not', BINDING_DOCUMENT, (d) => (d.finding.state = 'CLOSED')],
    ['the change closes, the state does not', ABSENT_DOCUMENT, (d) => (d.finding.state = 'OPEN')],
    ['the latest evaluation says compliant', BINDING_DOCUMENT, (d) => (d.finding.latest = { ...ABSENT_DOCUMENT.finding.latest!, change: 'CLOSED_COMPLIANT' })],
    ['the latest evaluation could not verify it', BINDING_DOCUMENT, (d) => (d.finding.latest = NOT_VERIFIABLE_DOCUMENT.finding.latest)],
    ['the latest evaluation repeats what is shown', BINDING_DOCUMENT, (d) => (d.finding.latest = { ...ABSENT_DOCUMENT.finding.latest!, change: 'UNCHANGED' })],
    ['the latest evaluation closes it for another reason', ABSENT_DOCUMENT, (d) => (d.finding.latest!.change = 'CLOSED_COMPLIANT')],
    ['nothing says why it was closed', ABSENT_DOCUMENT, (d) => (d.finding.latest = null)],
    ['the history ends otherwise', BINDING_DOCUMENT, (d) => (d.history[0].change = 'CLOSED_COMPLIANT')],
  ])('warns when %s', async (_, document, change) => {
    const d = structuredClone(document);
    expect(q((await detail(d)).el, 'contradiction')).toBeNull();
    TestBed.resetTestingModule();
    change(d);
    const { el } = await detail(d);
    expect(text(el, 'contradiction')).toContain('do not take the finding as closed or as verified');
    expect(text(el, 'shown')).toContain(d.finding.state === 'CLOSED' || d.finding.latest ? 'What was wrong' : 'What is wrong');
  });

  it('asks again when told to, and has its own title for 404', async () => {
    const p = await open(`/findings/detail?id=${BINDING.id}`);
    p.http.expectOne(() => true).flush(null, { status: 503, statusText: 'x' });
    const el = await settle(p.harness);
    click(el, 'retry');
    TestBed.tick();
    p.http.expectOne(() => true).flush(null, { status: 404, statusText: 'x' });
    await settle(p.harness);
    expect(text(el, 'api-error')).toContain('No such finding was recorded (404)');
  });
});

describe('What a reader needs from the evaluation', () => {
  it('says what it could not judge and that it is old', async () => {
    const el = await latest({ ...LATEST, evaluation: { ...LATEST.evaluation!, sourcesChangedSince: ['corp-ad'] } });
    expect(text(el, 'blind-spots')).toContain('1 of 2 controls and 21 objects could not be evaluated');
    expect(text(el, 'outdated')).toContain('corp-ad');
  });

  it('names the source of each control, the group of a member, the declarations and the ledger event', async () => {
    const d = structuredClone(LATEST);
    d.notEvaluable[0].related = MEMBER.related;
    d.evaluation!.declarations.version = 7;
    const el = await latest(d);
    expect(rows(el, 'controls').map((r) => r.children[1].textContent)).toEqual(['corp-ad', 'corp-ad']);
    expect(text(el, 'not-evaluable')).toContain('in corp-ad / ad.groupS-1-5-21-512');
    expect(text(el, 'basis')).toContain('idv-lab, version 7');
    expect(text(el, 'basis')).toContain(`Ledger event${d.evaluation!.ledgerEventId}`);
  });

  it('explains a failure in its own words, and asks again when told to', async () => {
    const p = await open('/findings/evaluation');
    flushAttempt(p.http);
    p.http.expectOne(LATEST_EVALUATION_URL).flush(null, { status: 503, statusText: 'x' });
    const el = await settle(p.harness);
    expect(text(el, 'api-error')).toContain('history of the evaluations');
    click(el, 'retry');
    TestBed.tick();
    p.http.expectOne(LATEST_EVALUATION_URL).flush(LATEST);
    await settle(p.harness);
    expect(q(el, 'controls')).not.toBeNull();
  });

  it.each<[string, (d: EvaluationDocument) => void]>([
    ['no blind control counted, one listed', (d) => (d.evaluation!.controlsNotEvaluable = 0)],
    ['no control listed', (d) => (d.controls = [])],
    ['a control missing', (d) => (d.evaluation!.controls = 3)],
    ['fewer objects counted than in the controls', (d) => (d.evaluation!.objectsNotEvaluable = 20)],
    ['a list that calls itself complete and is not', (d) => (d.notEvaluableComplete = true)],
    ['a list that calls itself incomplete and is not', (d) => Object.assign(d.evaluation!, { objectsNotEvaluable: 1 }) && (d.controls[0].outcomes = {})],
    ['no evaluation, but controls', (d) => (d.evaluation = null)],
  ])('trusts no count of an evaluation with %s', async (_, change) => {
    const d = structuredClone(LATEST);
    change(d);
    expect(evaluationContradictsItself(d)).toBe(true);
    const el = await latest(d);
    expect(q(el, 'blind-spots')).toBeNull();
    expect(q(el, 'doubtful') ?? q(el, 'never-evaluated')).not.toBeNull();
  });

  it.each([LATEST, NEVER_EVALUATED, LAB.LAB_LATEST, LAB.LAB_LATEST_WITH_MEMBERS, LAB.LAB_ROLES_LATEST, CLUSTER.CLUSTER_LATEST, PERSON.PERSON_LATEST, PERSON.PERSON_LATEST_CANDIDATES])('but does those of a coherent one (%#)', async (document) => {
    expect(evaluationContradictsItself(document as EvaluationDocument)).toBe(false);
    expect(q(await latest(document), 'doubtful')).toBeNull();
  });
});

describe('The whole text, so that nothing can go missing unnoticed', () => {
  const words = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
  const options = (el: HTMLElement, id: string) => all(el, `[data-testid="${id}"] option`).map(words);
  const AT = EVALUATION.evaluatedAt;

  it('of the list', async () => {
    const { el } = await listing(page([NO_OWNER, BINDING, MEMBER], EVALUATION, 'c1'));
    expect(options(el, 'filter-rule')).toEqual([
      'Any', 'G01: Account of a person who left', 'G02: Identity without a valid owner',
      'G03: Role binding that is not as approved', 'G04: Privileged group whose members are not as approved', 'G05: Control that cannot see',
      'G06: Account that leads to no person', 'G07: Person in two incompatible groups',
      'G08: PostgreSQL membership or privilege not as approved', 'G09: Member or account that is not as midPoint decided',
      'G10: Credential that does not meet its policy',
    ]);
    expect(options(el, 'filter-severity')).toEqual(['Any', 'High', 'Medium', 'Low']);
    expect(options(el, 'filter-source')).toEqual(['Any', 'corp-ad', 'finance-db', 'k8s-lab']);
    expect(text(el, 'evaluation-line')).toBe(`Evaluation 5 of ${AT}`);
    expect(rows(el, 'findings').map((r) => all(r as HTMLElement, 'td').map(words))).toEqual([
      ['Medium', 'G02: Identity without a valid ownerNo valid owner: the declared owner left', 'finance-db / pg.role16390',
        'Open ReopenedUnchanged', '2026-12-20T08:00:00Z'],
      ['High', 'G03: Role binding that is not as approvedThe binding differs from its approval: it has subjects that were not approved',
        'idv-ns-2/idv-hotfixk8s-lab / k8s.role-bindinguid-1',
        'Open Unchanged Exception until 2027-01-10T00:00:00Z, approved by risk-board: migration', '2026-12-20T08:00:00Z'],
      ['High', 'G04: Privileged group whose members are not as approvedThe member is not among those admitted to the group',
        'corp-ad / ad.userS-1-5-21-2in corp-ad / ad.groupS-1-5-21-512', 'Open Unchanged', '2026-12-20T08:00:00Z'],
    ]);
    expect(words(el.querySelector('nav.pager'))).toBe('PreviousPage 1Next');
  });

  it('of a finding', async () => {
    const { el } = await detail(BINDING_DOCUMENT);
    expect(words(el.querySelector('h2'))).toBe('G03: Role binding that is not as approved');
    expect(all(q(el, 'finding') as HTMLElement, 'dt').map((dt) => [words(dt), words(dt.nextElementSibling)])).toEqual([
      ['Object', 'idv-ns-2/idv-hotfixk8s-lab / k8s.role-bindinguid-1'], ['Severity', 'High'], ['State', 'Open. Unchanged.'],
      ['Exception', 'Exception until 2027-01-10T00:00:00Z, approved by risk-board: migration'], ['Opened', '2026-12-20T08:00:00Z'],
      ['Last seen by', `evaluation 5 of ${AT}`], ['Identifier', BINDING.id], ['Digest of the divergence', 'f'.repeat(64)],
    ]);
    expect(text(el, 'observed')).toBe(
      'ObservedBindingidv-ns-2/idv-hotfixUIDuid-1RoleRole viewSubjectsServiceAccount idv-ns-2/builderServiceAccount idv-ns-2/intruder (2 times)');
    expect(text(el, 'approved')).toBe('ApprovedRoleRole viewSubjectsServiceAccount idv-ns-2/builder');
    const seen = BINDING_DOCUMENT.finding.shown.evidence[0].observed;
    expect(text(el, 'evidence')).toBe(
      `objectk8s-lab / k8s.role-bindinguid-1used-valueseenObservedsince ${seen.since}; CURRENT, FRESHRun and observation${seen.runId}, ${seen.observationId}`);
    expect(rows(el, 'coverage').map((r) => all(r as HTMLElement, 'td').map(words))).toEqual([['k8s-lab', 'all', 'k8s.role-binding', 'None', seen.runId]]);
    expect(all(el, '[data-testid="history"] > li').map(words)).toEqual([
      `Unchanged, severity High 3 evaluations, from 3 of 2026-12-21T08:00:00Z to 5 of ${AT}`,
      'New, severity High Evaluation 2 of 2026-12-20T08:00:00Z',
    ]);
  });

  it('of what a member and a blind control add', async () => {
    const answer = (LAB.LAB_MEMBER.finding.shown.detail as MemberNotAdmitted).answerDigest;
    expect(text((await detail(LAB.LAB_MEMBER)).el, 'shown')).toContain(`Digest of the answer about the membership: ${answer}`);
    TestBed.resetTestingModule();
    expect(text((await detail(BLIND_DOCUMENT)).el, 'shown')).toContain('Control G04 on corp-ad. Problems with what it reads:');
  });

  it('of an evaluation', async () => {
    const d = structuredClone(LATEST);
    d.evaluation!.runsInProgress.push({ source: 'hr', runId: 'r', status: 'RUNNING' });
    const el = await latest(d);
    expect(rows(el, 'controls').map((r) => all(r as HTMLElement, 'td').map(words))).toEqual([
      ['G01: Account of a person who left', 'corp-ad', 'Yes', 'Compliant: 40 Violation: 2 Not evaluable: 21'],
      ['G04: Privileged group whose members are not as approved', 'corp-ad', 'Not evaluable · why', 'No object'],
    ]);
    expect(rows(el, 'not-evaluable').map((r) => all(r as HTMLElement, 'td').map(words))).toEqual([
      ['G01', 'corp-ad / ad.userS-1-5-21-1', 'It is not settled which person the account belongs to. association-not-settled'],
    ]);
    expect(text(el, 'in-progress')).toContain('k8s-lab (COMPLETING), hr (RUNNING).');
    const e = d.evaluation!;
    expect(all(q(el, 'basis') as HTMLElement, 'dt').map((dt) => [words(dt), words(dt.nextElementSibling)])).toEqual([
      ['Recorded at', e.recordedAt], ['Rules', 'governance-rules/1'], ['Declarations', `idv-lab, version 1 ${'2'.repeat(64)}`],
      ['Findings by change, blind controls and withdrawn approvals included', 'New: 2 Unchanged: 11'], ['Epoch of hr', 'e1'], ['Epoch of k8s-lab', 'e2'],
      ['Evaluation', e.id], ['Ledger event', e.ledgerEventId],
    ]);
  });

  it('of the reasons, with their places', async () => {
    const d = structuredClone(BLIND_DOCUMENT);
    d.finding.shown.qualifications = [{ code: 'evidence-stale', detail: 'here' }, { code: 'not-correlated', detail: 'a' }, { code: 'not-correlated', detail: 'b' }];
    const { el } = await detail(d);
    expect(all(q(el, 'shown') as HTMLElement, ':scope > idv-reasons').map(words)[1]).toBe(
      'The evidence is older than its freshness threshold. evidence-stalehere The account was not matched with the people. not-correlated2 placesab');
  });
});

describe('A rule that is switched off (FR-078)', () => {
  const OFF: EvaluationDocument = {
    ...LATEST, evaluation: { ...LATEST.evaluation!, controlsDisabled: 1 },
    controls: [{ ...LATEST.controls[0], enabled: true }, { ...LATEST.controls[1], enabled: false, finding: null }],
  };

  it('is told from a control that could not see, and never from a compliant one', async () => {
    expect(violations(OFF, EVALUATION_DOCUMENT)).toEqual([]);
    const el = await latest(OFF);
    expect(q(el, 'doubtful')).toBeNull();
    expect(rows(el, 'controls')[1].children[2].textContent!.trim()).toBe('Switched off in the declarations: no longer evaluated');
    expect(text(el, 'blind-spots')).toBe(
      '1 of 2 controls and 21 objects could not be evaluated: nothing is known about their compliance. Of these controls, 1 is switched off in the declarations.');
    TestBed.resetTestingModule();
    expect(text((await listing(page([], { ...EVALUATION, controlsDisabled: 2 }))).el, 'blind-spots')).toContain('Of these controls, 2 are switched off');
  });

  it.each<[string, (d: EvaluationDocument) => void]>([
    ['counts none and lists one', (d) => (d.evaluation!.controlsDisabled = 0)],
    ['does not count them, but lists one', (d) => delete d.evaluation!.controlsDisabled],
    ['calls one evaluable', (d) => Object.assign(d.evaluation!, { controlsNotEvaluable: 0 }) && (d.controls[1].evaluable = true)],
  ])('is not trusted when the evaluation %s', async (_, change) => {
    const d = structuredClone(OFF);
    change(d);
    expect(q(await latest(d), 'doubtful')).not.toBeNull();
  });

  it('leaves its findings open, and says that they were not solved', async () => {
    const d = structuredClone(NOT_VERIFIABLE_DOCUMENT);
    d.finding.latest!.reasons = [{ code: 'rule-disabled', detail: '' }];
    const { el } = await detail(d);
    expect(text(el, 'state')).toContain('Open.');
    expect(text(el, 'switched-off')).toBe('Its rule is switched off: it is no longer evaluated, and it was not solved.');
    expect(text(el, 'latest')).toContain('The declarations switch this rule off');
    TestBed.resetTestingModule();
    expect(q((await detail(NOT_VERIFIABLE_DOCUMENT)).el, 'switched-off')).toBeNull();
  });
});

describe('A PostgreSQL login role (FR-029)', () => {
  it('is an identity without a valid owner: nothing says that it is not a person', async () => {
    const { el } = await detail(LAB.LAB_ROLE_NO_OWNER);
    expect(el.querySelector('h2')!.textContent).toBe('G02: Identity without a valid owner');
    expect(text(el, 'statement')).toBe('No valid owner: no owner is declared');
  });

  it.each([
    [LAB.LAB_ROLE_CANNOT_LOG_IN, 'The role cannot log in itself. A member may still be able to take it. login-not-allowed'],
    [LAB.LAB_ROLE_OF_A_PERSON, 'The declarations say that this is a person\'s role. Nobody verified it. declared-personal'],
  ])('is closed with the limit of what closed it (%#)', async (document, words) => {
    const { el } = await detail(document);
    expect(q(el, 'latest')!.querySelector('idv-reasons')!.textContent!.replace(/\s+/g, ' ').trim()).toBe(words);
  });
});

describe('Finding', () => {
  it('sets the observed binding against the approved one, with the native identifier', async () => {
    const { el } = await detail(BINDING_DOCUMENT);
    expect(text(el, 'statement')).toBe('The binding differs from its approval: it has subjects that were not approved');
    expect(text(el, 'uid')).toBe('uid-1');
    expect(text(el, 'observed')).toContain('ServiceAccount idv-ns-2/intruder (2 times)');
    expect(text(el, 'approved')).toContain('ServiceAccount idv-ns-2/builder');
    expect(text(el, 'approved')).not.toContain('intruder');
    expect(text(el, 'finding')).toContain('approved by risk-board');
    expect(q(el, 'latest')).toBeNull();
    expect(text(el, 'shown')).toContain('What is wrong');
    expect(all(el, '[data-testid="history"] > li')).toHaveLength(2);
    expect(text(el, 'history')).toContain('3 evaluations, from 3 of');
    expect(q(el, 'history-incomplete')).toBeNull();
    expect(all(el, 'section button')).toHaveLength(0); // it has an exception, so not even a proposal
  });

  it('does not show the answer about another finding', async () => {
    const p = await open(`/findings/detail?id=${LEAVER.id}`);
    p.http.expectOne(() => true).flush(BINDING_DOCUMENT);
    const el = await settle(p.harness);
    expect(q(el, 'other-finding')).not.toBeNull();
    expect(el.querySelector('h2')!.textContent!.trim()).toBe('Finding');
    expect(q(el, 'finding')).toBeNull();
  });

  it('says so when nobody approved the binding', async () => {
    const d = structuredClone(BINDING_DOCUMENT);
    (d.finding.shown.detail as { approved: unknown }).approved = null;
    expect(text((await detail(d)).el, 'approved')).toContain('no approval names this binding');
  });

  it('keeps a finding that could not be verified open, and says why', async () => {
    const { el } = await detail(NOT_VERIFIABLE_DOCUMENT);
    expect(text(el, 'state')).toContain('Open. Could not be verified again: still open');
    expect(text(el, 'latest')).toContain('Why it could not be verified again');
    expect(text(el, 'latest')).toContain('Not every subject of the binding was read');
    expect(text(el, 'shown')).toContain('What was wrong when it was last seen');
    expect(text(el, 'finding')).toContain('evaluation 4 of');
  });

  it('does not say that an absent object is gone', async () => {
    const { el } = await detail(ABSENT_DOCUMENT);
    expect(text(el, 'state')).toContain('it may still exist');
    expect(rows(q(el, 'latest') as HTMLElement, 'coverage')).toHaveLength(1);
    expect(el.textContent).not.toMatch(/deleted|no longer exists/i);
  });

  it.each([
    ['a leaver', LEAVER_DOCUMENT, 'E-7'],
    ['an owner who left', NO_OWNER_DOCUMENT, 'E-8'],
    ['a member', LAB.LAB_MEMBER, '258940da-a31d-41f0-95dd-497f29da98e6'],
    ['a blind control', BLIND_DOCUMENT, 'Nothing here can establish memberships'],
  ])('explains %s', async (_, document, words) => {
    const { el } = await detail(document);
    expect(text(el, 'shown')).toContain(words);
    expect(q(el, 'unknown-detail')).toBeNull();
  });

  it('counts the objects a blind control could not evaluate, by reason', async () => {
    expect(text((await detail(BLIND_DOCUMENT)).el, 'blind-objects')).toContain('4: A member of the group was not observed.');
  });

  it('shows an unknown kind as it is, and an incomplete history as incomplete', async () => {
    const d = structuredClone(LEAVER_DOCUMENT);
    d.finding.shown.detail = { kind: 'new-kind', what: 'ever' } as never;
    d.historyComplete = false;
    const { el } = await detail(d);
    expect(text(el, 'raw-detail')).toContain('"what": "ever"');
    expect(q(el, 'history-incomplete')).not.toBeNull();
  });

  it('sends nothing for a malformed identifier, and does not take 404 for a solved finding', async () => {
    const bad = await open('/findings/detail?id=G03:zz');
    expect(q(await settle(bad.harness), 'invalid-key')).not.toBeNull();
    bad.http.expectNone(() => true);
    TestBed.resetTestingModule();
    const p = await open(`/findings/detail?id=${BINDING.id}`);
    p.http.expectOne(() => true).flush(null, { status: 404, statusText: 'x' });
    expect(text(await settle(p.harness), 'api-error')).toContain('says nothing about the object');
  });
});

describe('Latest evaluation', () => {
  it('never takes a control that could not see for a compliant one', async () => {
    const el = await latest(LATEST);
    const [seen, blind] = rows(el, 'controls').map((r) => r.textContent!.replace(/\s+/g, ' '));
    expect(seen).toContain('Violation: 2');
    expect(seen).toContain('Not evaluable: 21');
    expect(blind).toContain('Not evaluable');
    expect(blind).not.toMatch(/ Yes /);
    expect((rows(el, 'controls')[1].querySelector('a') as HTMLAnchorElement).href).toContain(encodeURIComponent(BLIND.id).replace('%3A', ':'));
    expect(text(el, 'incomplete')).toContain('1 of 21');
    expect(text(el, 'not-evaluable')).toContain('It is not settled which person');
    expect(text(el, 'in-progress')).toContain('k8s-lab (COMPLETING)');
    expect(text(el, 'basis')).toContain('New: 2');
  });

  it('does not say "none" when objects are counted but not listed, even if the list calls itself complete', async () => {
    const el = await latest({ ...LATEST, notEvaluable: [], notEvaluableComplete: true });
    expect(q(el, 'none-blind')).toBeNull();
    expect(text(el, 'incomplete')).toContain('0 of 21');
  });

  it('says that nothing was ever evaluated', async () => {
    const el = await latest(NEVER_EVALUATED);
    expect(q(el, 'never-evaluated')).not.toBeNull();
    expect(q(el, 'controls')).toBeNull();
    expect(q(el, 'none-blind')).toBeNull();
  });
});

const isPage = (d: object): d is FindingPage => 'findings' in d;
const isFinding = (d: object): d is FindingDocument => 'finding' in d;
const schemaOf = (d: object) => (isPage(d) ? FINDING_PAGE : isFinding(d) ? FINDING_DOCUMENT : EVALUATION_DOCUMENT);
const LAB_DOCUMENTS = Object.entries({ ...LAB, ...CLUSTER, ...PERSON }) as [string, object][];
const LAB_FINDINGS = LAB_DOCUMENTS.filter((d): d is [string, FindingDocument] => isFinding(d[1]));

describe('Answers of the laboratory', () => {
  it.each(LAB_DOCUMENTS)('%s fits the contract', (_, document) => {
    expect(violations(document, schemaOf(document))).toEqual([]);
  });

  it.each([
    LEAVER_DOCUMENT, NO_OWNER_DOCUMENT, BINDING_DOCUMENT, BLIND_DOCUMENT, NOT_VERIFIABLE_DOCUMENT, ABSENT_DOCUMENT,
    LATEST, NEVER_EVALUATED, NEVER, page([LEAVER, NO_OWNER, BINDING, MEMBER, BLIND]),
  ])('the document written by hand (%#) fits the same contract', (document) => {
    expect(violations(document, schemaOf(document))).toEqual([]);
  });

  it('the contract catches a drift', () => {
    const drift = (change: (d: FindingDocument) => void) => {
      const d = structuredClone(LAB.LAB_BINDING_NOT_VERIFIABLE);
      change(d);
      return violations(d, FINDING_DOCUMENT);
    };
    expect(drift((d) => (d.finding.state = 'CLOSED'))).toHaveLength(1);
    expect(drift((d) => (d.finding.latest = null))).toHaveLength(1);
    expect(drift((d) => (d.finding.shown.detail.kind = 'other' as never))).toHaveLength(1);
    expect(drift((d) => delete (d as Partial<FindingDocument>).historyComplete)).toHaveLength(1);
  });

  it.each(LAB_FINDINGS)('%s is explained, with a meaning for every code', async (_, document) => {
    const { el } = await detail(document);
    expect(text(el, 'state')).toMatch(document.finding.state === 'OPEN' ? /^Open\. / : /^Closed\. /);
    expect(q(el, 'unknown-detail')).toBeNull();
    expect(q(el, 'contradiction')).toBeNull();
    expect(q(el, 'latest') === null).toBe(document.finding.latest === null);
    for (const item of all(el, 'ul.coded > li')) {
      const code = item.querySelector('.code');
      if (code) expect(item.textContent!.trim().startsWith(code.textContent!)).toBe(false);
    }
    expect(el.textContent).not.toMatch(/undefined|\[object/);
  });

  it('a control that sees again is not called compliant', async () => {
    const { el } = await detail(LAB.LAB_SEES_AGAIN);
    expect(text(el, 'state')).toContain('The control could see again; what it saw is in its own findings');
    expect(el.textContent).not.toContain('Observed as compliant');
    TestBed.resetTestingModule();
    expect(text((await detail(LAB.LAB_BINDING_COMPLIANT)).el, 'state')).toContain('Observed as compliant');
  });

  it('says of a member who left the group what was seen before and why the finding is closed', async () => {
    const { el } = await detail(LAB.LAB_MEMBER_REMOVED);
    expect(text(el, 'state')).toContain('Observed as compliant');
    expect(text(el, 'shown')).toContain('7d1d48b1-c6a0-4338-9bee-b053b7899a6f');
    expect(text(el, 'latest')).toContain('It is not a member of the group');
  });

  it('explains every reason that closes a finding, and those of the access evaluator', async () => {
    const codes = [
      'account-disabled', 'admitted', 'as-approved', 'control-evaluable', 'declared-non-human', 'no-configured-subtree', 'no-owner-required',
      'not-a-member', 'owner-employed', 'person-employed', 'endpoint-unresolved', 'primary-group-not-observed', 'member-list-not-observed',
    ];
    const d = structuredClone(LAB.LAB_MEMBER_REMOVED);
    d.finding.latest!.reasons = codes.map((code) => ({ code, detail: '' }));
    const { el } = await detail(d);
    const items = all(el, '[data-testid="latest"] ul.coded > li').map((i) => i.textContent!.trim());
    codes.forEach((code) => expect(items.some((i) => i.includes(code) && !i.startsWith(code))).toBe(true));
  });

  it('says a reason once, with every place it applies to', async () => {
    const { el } = await detail(LAB.LAB_BLIND_REOPENED);
    const reasons = all(q(el, 'shown') as HTMLElement, ':scope > idv-reasons > ul > li');
    const problems = (LAB.LAB_BLIND_REOPENED.finding.shown.detail as { coverageProblems: { code: string }[] }).coverageProblems;
    expect(reasons).toHaveLength(new Set(problems.map((p) => p.code)).size);
    expect(reasons.flatMap((r) => all(r as HTMLElement, 'details li'))).toHaveLength(problems.length);
    const coverage = LAB.LAB_BLIND_REOPENED.finding.shown.coverage;
    expect(text(el, 'coverage-summary')).toBe(`${coverage.length} in all, ${coverage.filter((c) => c.blocking.length + c.qualifying.length > 0).length} with problems`);
    expect(rows(el, 'coverage')).toHaveLength(coverage.length);
    expect(text(el, 'coverage')).toContain('coverage-complete-not-eligible'); // blocking
    expect(text(el, 'coverage')).toContain('coverage-not-fresh'); // qualifying
  });

  it('lists every finding, and every object that could not be evaluated', async () => {
    const { el } = await listing(LAB.LAB_OPEN);
    expect(rows(el, 'findings')).toHaveLength(LAB.LAB_OPEN.findings.length);
    expect(text(el, 'outdated')).toContain('k8s-lab');
    TestBed.resetTestingModule();
    const evaluation = await latest(LAB.LAB_LATEST);
    expect(rows(evaluation, 'not-evaluable')).toHaveLength(LAB.LAB_LATEST.evaluation!.objectsNotEvaluable);
    expect(rows(evaluation, 'controls').filter((r) => r.textContent!.includes('Not evaluable'))).toHaveLength(4);
  }, 60_000);
});

describe('A character that reverses the text', () => {
  it.each(LAB_FINDINGS)('is never written as it is in a finding: %s', async (_, document) => {
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      const el = (await detail({ ...variant, finding: { ...variant.finding, id: document.finding.id } })).el;
      if (carriesOverride(el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);

  it('is never written as it is in the list', async () => {
    const document = { ...LAB.LAB_OPEN, findings: LAB.LAB_OPEN.findings.slice(0, 6) };
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      const el = (await listing(variant)).el;
      if (carriesOverride(el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);

  it('is never written as it is in the evaluation', async () => {
    const document = { ...LAB.LAB_LATEST, notEvaluable: LAB.LAB_LATEST.notEvaluable.slice(0, 3) };
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      const el = await latest(variant);
      if (carriesOverride(el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);
});
