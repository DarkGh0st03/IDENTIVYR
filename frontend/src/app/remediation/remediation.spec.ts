/* Proposing a correction and following it (M4-C), through the real router, interceptor and HTTP testing backend. */
import { HttpErrorResponse } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { REMEDIATION_DETAIL, REMEDIATION_LIST, violations } from '../../testing/contract-schema';
import * as CLUSTER from '../../testing/governance-cluster-documents';
import * as LAB from '../../testing/governance-lab-documents';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import * as DOC from '../../testing/remediation-documents';
import * as REAL from '../../testing/remediation-lab-documents';
import { SessionRoles } from '../auth/session-roles';
import { FINDINGS_URL } from '../governance/governance-api';
import { BindingDivergence, FindingDocument } from '../governance/governance.models';
import { REMEDIATIONS_URL, neverProposable, notProposable, proposalFailure, webAddress } from './remediation-api';
import { RemediationDetail, RemediationSummary } from './remediation.models';
import { standing } from './remediation-text';

const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLButtonElement).click();
const FINDING = LAB.LAB_BINDING_NEW;
const STEP_UP = 'Bearer realm="identivyr-admin-api", error="insufficient_user_authentication", acr_values="mfa", max_age="300"';

const vary = (document: FindingDocument, change: (d: FindingDocument) => void) => {
  const copy = structuredClone(document);
  change(copy);
  return copy;
};
const subjects = (d: FindingDocument) => (d.finding.shown.detail as BindingDivergence).observed.subjects;

async function finding(document: FindingDocument) {
  const p = await open(`/findings/detail?id=${document.finding.id}`);
  p.http.expectOne(`${FINDINGS_URL}/${encodeURIComponent(document.finding.id)}`).flush(document);
  return { ...p, el: await settle(p.harness) };
}

async function sent() {
  const p = await finding(FINDING);
  click(p.el, 'propose');
  await settle(p.harness);
  click(p.el, 'send-proposal');
  p.harness.detectChanges();
  return { ...p, request: p.http.expectOne({ url: REMEDIATIONS_URL, method: 'POST' }) };
}

async function correction(document: unknown, id = DOC.PROPOSED.summary.operation) {
  const p = await open(`/corrections/detail?id=${id}`);
  p.http.expectOne(`${REMEDIATIONS_URL}/${id}`).flush(document as object);
  return { ...p, el: await settle(p.harness) };
}

describe('Proposing a correction', () => {
  it('sends nothing before the second step, and then only the key of the finding', async () => {
    const { el, http, harness } = await finding(FINDING);
    document.body.appendChild(harness.fixture.nativeElement);
    expect(q(el, 'send-proposal')).toBeNull();
    click(el, 'propose');
    await settle(harness);
    http.expectNone(REMEDIATIONS_URL);
    const observed = (FINDING.finding.shown.detail as BindingDivergence).observed;
    expect(text(el, 'proposal')).toContain(`${observed.namespace}/${observed.name}`);
    expect(text(el, 'proposal')).toContain(`${observed.subjects[0].namespace}/${observed.subjects[0].name}`);
    expect(text(el, 'proposal')).toContain('another person approves it');
    expect(el.contains(document.activeElement)).toBe(true);
    click(el, 'cancel-proposal');
    await settle(harness);
    expect(document.activeElement).toBe(q(el, 'propose'));
    click(el, 'propose');
    await settle(harness);
    click(el, 'send-proposal');
    click(el, 'send-proposal'); // twice in a row
    const { request } = http.expectOne({ url: REMEDIATIONS_URL, method: 'POST' });
    expect(request.body).toEqual({ finding: FINDING.finding.id });
    expect(request.urlWithParams).toBe(REMEDIATIONS_URL);
  });

  it('opens the correction that was recorded', async () => {
    const { request, harness, http } = await sent();
    request.flush({ ...DOC.PROPOSED, summary: { ...DOC.PROPOSED.summary, finding: FINDING.finding.id } }, { status: 201, statusText: 'Created' });
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toContain('/corrections'));
    harness.detectChanges();
    TestBed.tick();
    expect(TestBed.inject(Router).url).toBe(`/corrections/detail?id=${DOC.PROPOSED.summary.operation}`);
    http.expectOne(`${REMEDIATIONS_URL}/${DOC.PROPOSED.summary.operation}`);
  });

  it('asks for a new sign-in without withdrawing the finding, and comes back to it', async () => {
    const { request, harness, el, auth, http } = await sent();
    request.flush(null, { status: 401, statusText: 'x', headers: { 'WWW-Authenticate': STEP_UP } });
    await settle(harness);
    expect(q(el, 'proposal-failure')?.getAttribute('data-kind')).toBe('step-up');
    expect(text(el, 'proposal-failure')).toContain('Nothing was recorded');
    expect(q(el, 'finding')).not.toBeNull();
    click(el, 'sign-in-afresh');
    expect(auth.calls.signInAfresh).toEqual([`/findings/detail?id=${FINDING.finding.id}`]);
    http.expectNone(REMEDIATIONS_URL);
  });

  it('withdraws the finding when the session itself is refused', async () => {
    const { request, harness, el } = await sent();
    request.flush(null, { status: 401, statusText: 'x', headers: { 'WWW-Authenticate': 'Bearer realm="identivyr-admin-api", error="invalid_token"' } });
    await settle(harness);
    expect(q(el, 'finding')).toBeNull();
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('unauthenticated');
  });

  it.each([
    [404, 'no-remediable-finding', 'latest evaluation has no such'], [409, 'source-not-configured', 'not configured'],
    [409, 'binding-not-current', 'Run a discovery'], [409, 'not-one-service-account', 'by hand'], [409, 'finding-outdated', 'new evaluation'],
    [409, 'not-expressible', 'by hand'], [409, 'already-open', 'Follow that one'], [503, 'decision-expired', 'Try again'], [429, 'request-limit', 'Wait a moment, then propose again. Nothing was recorded.'],
    [409, 'a-new-code', 'does not know'], [409, 'toString', 'does not know'],
  ])('explains the refusal %i %s', async (status, code, words) => {
    const { request, harness, el } = await sent();
    request.flush({ error: code }, { status, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'proposal-failure')?.getAttribute('data-kind')).toBe('refused');
    expect(text(el, 'proposal-failure')).toContain(words);
    expect(text(el, 'proposal-failure')).toContain('Nothing was recorded');
    expect(text(el, 'proposal-failure')).toContain(code);
  });

  it.each([[0, null], [500, null], [502, null], [503, null], [504, null], [201, {}], [201, DOC.PROPOSED]])(
    'does not know whether it was recorded after %i, and does not say that it was not',
    async (status, body) => {
      const { request, harness, el, http } = await sent();
      if (status === 0) request.error(new ProgressEvent('error'));
      else request.flush(body, { status, statusText: 'x' });
      await settle(harness);
      expect(text(el, 'proposal-failure')).toContain('It is not known whether the proposal was recorded');
      expect(text(el, 'proposal-failure')).not.toContain('Nothing was recorded');
      http.expectNone(REMEDIATIONS_URL); // never again by itself
    },
  );

  it.each([
    [503, { status: 503, error: 'Service Unavailable' }], [503, { error: 'already-open' }], [500, { error: 'already-open' }], [500, { error: 'decision-expired' }],
  ])('takes a %i with the body %o for no refusal, because its code is not one of that status', async (status, body) => {
    const { request, harness, el } = await sent();
    request.flush(body, { status, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'proposal-failure')?.getAttribute('data-kind')).toBe('uncertain');
    expect(text(el, 'proposal-failure')).toBe(
      'It is not known whether the proposal was recorded The answer was lost or not understood. Look at the list of corrections before proposing again. Corrections',
    );
  });

  it.each([
    [404, { status: 404, error: 'Not Found' }, 'Corrections are not available This core does not offer them. Nothing was recorded.'],
    [400, null, 'Not accepted (400) The core did not accept the request. Nothing was recorded.'],
  ])('reads a %i without a code of the core for what it is', async (status, body, words) => {
    const { request, harness, el } = await sent();
    request.flush(body, { status, statusText: 'x' });
    await settle(harness);
    expect(text(el, 'proposal-failure')).toBe(words);
  });

  it('says that a refused permission recorded nothing', () => {
    expect(proposalFailure(new HttpErrorResponse({ status: 403 }))).toMatchObject({ kind: 'other', title: 'Not accepted (403)' });
  });

  it('can send again, or be cancelled, after a failure, without the old failure beside it', async () => {
    const { request, harness, el, http } = await sent();
    request.flush(null, { status: 502, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'send-proposal')?.getAttribute('aria-disabled')).toBeNull();
    click(el, 'send-proposal');
    harness.detectChanges();
    expect(q(el, 'proposal-failure')).toBeNull();
    http.expectOne(REMEDIATIONS_URL).flush(null, { status: 502, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'proposal-failure')).not.toBeNull();
    click(el, 'cancel-proposal');
    await settle(harness);
    expect(q(el, 'proposal-failure')).toBeNull();
    expect(q(el, 'propose')).not.toBeNull();
  });

  it('does not bring back who has left the page', async () => {
    const { request, harness, http } = await sent();
    await harness.navigateByUrl('/corrections');
    http.expectOne({ url: REMEDIATIONS_URL, method: 'GET' }).flush(DOC.LIST);
    request.flush({ ...DOC.PROPOSED, summary: { ...DOC.PROPOSED.summary, finding: FINDING.finding.id } }, { status: 201, statusText: 'Created' });
    await settle(harness);
    expect(TestBed.inject(Router).url).toBe('/corrections');
  });

  it('says before anything else that another person approves, outside this console', async () => {
    const { el } = await finding(FINDING);
    expect(text(el, 'correction')).toBe(
      'CorrectionThe deletion of this binding can be proposed. Another person has to approve it, outside this console.Propose its deletion…',
    );
  });

  it('says that the core does not offer corrections', async () => {
    const { request, harness, el } = await sent();
    request.flush(null, { status: 404, statusText: 'x' });
    await settle(harness);
    expect(text(el, 'proposal-failure')).toContain('does not offer them');
  });

  it('says that the approved part of a binding goes too', async () => {
    const both = vary(FINDING, (d) => ((d.finding.shown.detail as BindingDivergence).approved = { roleRef: { kind: 'Role', name: 'r' }, subjects: [] }));
    for (const [document, expected] of [[FINDING, false], [both, true]] as const) {
      const { el, harness } = await finding(document);
      click(el, 'propose');
      await settle(harness);
      expect(q(el, 'approved-part') !== null).toBe(expected);
      TestBed.resetTestingModule();
    }
  });

  it.each([
    ['closed', LAB.LAB_BINDING_ABSENT, 'closed'],
    ['not verifiable', LAB.LAB_BINDING_NOT_VERIFIABLE, 'could not verify'],
    ['of a rule that is switched off', vary(LAB.LAB_BINDING_NOT_VERIFIABLE, (d) => (d.finding.latest!.reasons = [{ code: 'rule-disabled', detail: '' }])), 'switched off'],
    ['excepted', vary(FINDING, (d) => (d.finding.exception = { reason: 'r', approvedBy: 'a', expiresAt: 'e', expired: false })), 'exception'],
    ['less than approved', vary(FINDING, (d) => ((d.finding.shown.detail as BindingDivergence).problem = 'SUBJECT_MISSING')), 'less than was approved'],
    ['of a user', vary(FINDING, (d) => (subjects(d)[0].kind = 'User')), 'by hand'],
    ['of two accounts', vary(FINDING, (d) => subjects(d).push(subjects(d)[0])), 'by hand'],
  ])('offers nothing for a finding that is %s, and says why', async (_, document, words) => {
    const { el } = await finding(document);
    expect(q(el, 'propose')).toBeNull();
    expect(text(el, 'not-proposable')).toContain(words);
  });

  it.each([
    [['platform-viewer'], 'platform-operator'],
    [['platform-operator', 'platform-auditor'], 'platform-auditor too'],
    [['platform-operator'], null],
  ])('offers it to %j only if the core would take it, and says why not', async (roles, words) => {
    const p = await finding(FINDING);
    expect(q(p.el, 'propose')).not.toBeNull(); // not known yet: the core decides
    void TestBed.inject(SessionRoles).load();
    p.http.expectOne('/api/v1/admin/session').flush({ roles });
    await settle(p.harness);
    expect(q(p.el, 'propose') === null).toBe(words !== null);
    expect(text(p.el, 'not-proposable')).toContain(words ?? '');
  });

  it('offers nothing for a finding whose parts disagree', async () => {
    const { el } = await finding(vary(FINDING, (d) => (d.history[0].change = 'CLOSED_COMPLIANT')));
    expect(q(el, 'propose')).toBeNull();
    expect(text(el, 'not-proposable')).toContain('disagree');
  });

  it('is not on findings of other rules', async () => {
    expect(q((await finding(LAB.LAB_LEAVER)).el, 'correction')).toBeNull();
    expect(notProposable(FINDING.finding)).toBeNull();
  });
});

describe('No correction of a cluster binding or of one that is missing', () => {
  const EVERY_STATE = Object.values(CLUSTER).filter((d): d is FindingDocument => 'finding' in d);
  const NOW = 'The binding was not found, so there is nothing to delete. If it was removed on purpose, its approval has to leave the declarations.';
  const THEN = 'This finding is about a binding that was not found, and a correction from here only deletes one.';
  const WIDE = 'Only a binding of a single namespace can be corrected from here. One of the whole cluster is corrected by hand.';
  /** What is said of today is said only if the latest evaluation confirmed it, and not if the answer contradicts itself. */
  const words = ({ finding: f }: FindingDocument, doubtful: boolean) =>
    f.state === 'CLOSED' && !doubtful ? 'The finding is closed.'
    : f.kind === 'cluster-binding-divergence' ? WIDE
    : doubtful || f.change === 'NOT_VERIFIABLE' ? THEN : NOW;

  it.each(EVERY_STATE.map((d) => [`${d.finding.kind} ${d.finding.change}`, d] as const))('is offered or promised: %s', async (_, document) => {
    const contradictory = vary(document, (c) => (c.history[0].change = c.finding.state === 'OPEN' ? 'CLOSED_COMPLIANT' : 'OPENED'));
    for (const [d, doubtful] of [[document, false], [contradictory, true]] as const) {
      const { el } = await finding(d);
      expect(q(el, 'propose')).toBeNull();
      expect(text(el, 'not-proposable')).toContain(words(d, doubtful));
      expect(text(el, 'not-proposable')).not.toMatch(/less than was approved|comes? first/);
      TestBed.resetTestingModule();
    }
  });

  it('is not explained by an absence that the latest evaluation did not confirm', async () => {
    const said: Record<string, string> = {};
    for (const name of ['CLUSTER_MISSING', 'CLUSTER_JUDGED_AS_OBSERVED', 'CLUSTER_MISSING_NOT_VERIFIABLE', 'CLUSTER_CAME_BACK', 'CLUSTER_WITHDRAWN', 'CLUSTER_ABSENT'] as const) {
      said[name] = text((await finding(CLUSTER[name])).el, 'not-proposable').replace('No correction can be proposed from here. ', '');
      TestBed.resetTestingModule();
    }
    const closed = 'The finding is closed.';
    expect(said).toEqual({
      CLUSTER_MISSING: NOW, CLUSTER_JUDGED_AS_OBSERVED: THEN, CLUSTER_MISSING_NOT_VERIFIABLE: THEN,
      CLUSTER_CAME_BACK: closed, CLUSTER_WITHDRAWN: closed, CLUSTER_ABSENT: closed,
    });
  });

  it('is not offered even for a single service account, nor for a kind that is not known', async () => {
    const single = (CLUSTER.CLUSTER_NOT_APPROVED.finding.shown.detail as BindingDivergence).observed.subjects;
    expect(single.map((s) => s.kind)).toEqual(['ServiceAccount']);
    expect(notProposable(CLUSTER.CLUSTER_NOT_APPROVED.finding)).toContain('whole cluster');
    const unknown = vary(LAB.LAB_BINDING_NEW, (d) => (d.finding.shown.detail = { kind: 'new-kind' } as never));
    expect(neverProposable(unknown.finding, false)).toBe('The console knows no correction for this kind of finding.');
    expect(text((await finding(unknown)).el, 'not-proposable')).toContain('knows no correction');
  });

  it('while one of a namespace is still proposed', async () => {
    const { el, harness } = await finding(LAB.LAB_BINDING_NEW);
    click(el, 'propose');
    await settle(harness);
    expect(neverProposable(LAB.LAB_BINDING_NEW.finding, false)).toBeNull();
    expect(text(el, 'proposal')).toContain('idv-ns-2/idv-hotfix');
  });
});

describe('Corrections', () => {
  it.each(Object.entries(DOC.ALL))('%s fits the contract', (_, document) => {
    expect(violations(document, REMEDIATION_DETAIL)).toEqual([]);
  });

  it('the answers of the laboratory fit it too', () => {
    const { LAB_LIST_VERIFYING, LAB_LIST_CLOSED, ...details } = REAL;
    expect(Object.values(details)).toHaveLength(10);
    Object.values(details).forEach((d) => expect(violations(d, REMEDIATION_DETAIL)).toEqual([]));
    [LAB_LIST_VERIFYING, LAB_LIST_CLOSED].forEach((l) => expect(violations(l, REMEDIATION_LIST)).toEqual([]));
  });

  it('lists each with how it stands', async () => {
    expect(violations(DOC.LIST, REMEDIATION_LIST)).toEqual([]);
    const p = await open('/corrections');
    p.http.expectOne(REMEDIATIONS_URL).flush(DOC.LIST);
    const el = await settle(p.harness);
    expect(rows(el, 'corrections')).toHaveLength(DOC.LIST.remediations.length);
    rows(el, 'corrections').forEach((row, i) => expect(row.textContent).toContain(standing(DOC.LIST.remediations[i]).title));
    expect(text(el, 'result-count')).not.toContain('Older');
    expect(all(el, 'main form, form')).toHaveLength(0);
  });

  it('says when older ones are left out, when there is none, and when the core does not offer them', async () => {
    const show = async (body: object | null, status = 200) => {
      TestBed.resetTestingModule();
      const p = await open('/corrections');
      p.http.expectOne(REMEDIATIONS_URL).flush(body, { status, statusText: 'x' });
      return settle(p.harness);
    };
    expect(text(await show({ ...DOC.LIST, remediations: Array.from({ length: 100 }, (_, i) => ({ ...DOC.PROPOSED.summary, operation: `${String(i).padStart(8, '0')}${DOC.PROPOSED.summary.operation.slice(8)}` })) }), 'result-count')).toContain('Older ones are not listed');
    expect(text(await show({ ...DOC.LIST, remediations: [] }), 'empty')).toContain('nothing about the findings');
    expect(text(await show({ ...DOC.LIST, remediations: [] }), 'announcement')).toBe('0 corrections shown');
    for (const odd of [{}, { remediations: null }, { remediations: [{ ...DOC.PROPOSED.summary, operation: 'x' }] }]) {
      const el = await show(odd);
      expect(q(el, 'unknown-format')).not.toBeNull();
      expect(q(el, 'empty')).toBeNull();
    }
    expect(text(await show(null, 404), 'api-error')).toContain('does not offer corrections: they are not enabled');
    expect(text(await show(null, 503), 'api-error')).toContain('Corrections cannot be read now (503)');
  });
});

describe('Correction', () => {
  it.each([
    ['PENDING_APPROVAL', 'The authority refuses an approval unless the accounts of both are declared in its configuration, as two different people. It says so on its own pages only: this one goes on waiting.'],
    ['APPROVED', 'Nor does it start if the authority no longer has the accounts of both declared as two different people. This page cannot tell.'],
  ])('%s: says what an account that nobody declared does to it', async (authorityState, sentence) => {
    const waiting = structuredClone(DOC.WAITING);
    waiting.summary.authorityState = authorityState;
    waiting.events.at(-1)!.authorityState = authorityState;
    expect(text((await correction(waiting)).el, 'standing')).toContain(sentence);
  });

  const titles: Record<string, [string, string]> = {
    PROPOSED: ['potential', 'not with the authority yet'], SUBMITTED: ['potential', 'With the authority'], WAITING: ['potential', 'Waiting for another person'],
    EXECUTING: ['potential', 'outcome not known'], CONTRADICTED: ['potential', 'With the authority'], VERIFYING: ['potential', 'Executed, not verified yet'],
    FOUND_ABSENT: ['potential', 'Executed, not verified yet'], VERIFIED: ['confirmed', 'Verified: the access is gone'], NOT_SATISFIED: ['denied', 'Not corrected'],
    PARTIAL: ['unknown', 'this is not a success'], UNKNOWN: ['unknown', 'Result not known'], REJECTED: ['potential', 'Ended without a change'],
    NOT_ACCEPTED: ['potential', 'Not accepted by the authority'],
  };
  it.each(Object.entries(DOC.ALL))('tells how %s stands, and only a verified one looks like a success', async (name, document) => {
    const { el } = await correction(document);
    const [tone, words] = titles[name];
    expect(q(el, 'standing')?.getAttribute('data-tone')).toBe(tone);
    expect(text(el, 'standing-title')).toContain(words);
    expect(text(el, 'digest')).toBe(document.digest);
    expect(text(el, 'document')).toBe(document.document);
    expect(text(el, 'impact')).toContain(document.impact);
    expect(all(el, '[data-testid="events"] > li')).toHaveLength(document.events.length);
    // The only button reads again: nothing here approves, executes or withdraws.
    expect(all(el, 'button').map((b) => b.getAttribute('data-testid'))).toEqual(['read-again']);
    expect(q(el, 'authority') !== null).toBe(document.summary.state !== 'CLOSED');
  });

  it.each([
    [REAL.LAB_PROPOSED, 'not with the authority yet'], [REAL.LAB_PARTLY_NAMED, 'this is not a success'], [REAL.LAB_AWAITING_REQUESTER, 'Waiting for who proposed it'],
    [REAL.LAB_VERIFYING, 'not verified yet'], [REAL.LAB_VERIFIED, 'Verified: the access is gone'], [REAL.LAB_SECOND_BINDING, 'Not corrected'],
    [REAL.LAB_MADE_AGAIN, 'Not corrected'], [REAL.LAB_WILDCARD, 'this is not a success'], [REAL.LAB_REJECTED, 'Ended without a change'],
    [REAL.LAB_NOT_COVERED, 'Not accepted'],
  ])('tells how a correction of the laboratory stands', async (document, words) => {
    const { el } = await correction(document, document.summary.operation);
    expect(text(el, 'standing-title')).toContain(words);
    expect(q(el, 'impact')?.textContent).toBe(document.impact); // its lines are kept
    expect(text(el, 'events')).toContain(document.events.at(-1)!.ledgerEventId);
  });

  it('names the binding that was made again under the same name', async () => {
    const { el } = await correction(REAL.LAB_MADE_AGAIN, REAL.LAB_MADE_AGAIN.summary.operation);
    expect(text(el, 'conditions')).toContain('No binding with its name was made againNo');
    expect(text(el, 'verification')).toContain(REAL.LAB_MADE_AGAIN.events.at(-1)!.verification!.bindingOfThatName!);
    expect(text(el, 'still-given')).toContain('RoleBinding idv-ns-2/idv-rem-again');
  });

  it.each([
    { state: 'CLOSED', conclusion: null }, { state: 'VERIFYING', conclusion: 'VERIFIED' }, { state: 'CLOSED', conclusion: 'SUCCEEDED' },
    { state: 'SUBMITTED', authorityState: 'DONE' }, { state: 'FINISHED' }, { state: 'CLOSED', conclusion: 'NOT_CHANGED', outcome: 'UNKNOWN' },
    { state: 'CLOSED', conclusion: 'NOT_CHANGED', outcome: 'APPLIED' }, { state: 'CLOSED', conclusion: 'NOT_CHANGED', outcome: 'FOUND_ABSENT' },
    { state: 'CLOSED', conclusion: 'NOT_ACCEPTED', outcome: 'APPLIED' }, { state: 'CLOSED', conclusion: 'constructor' },
  ])('interprets nothing it does not know: %o', (change) => {
    expect(standing({ ...DOC.PROPOSED.summary, ...change } as RemediationSummary).tone).toBe('unrecognised');
  });

  const last = (d: RemediationDetail) => d.events.at(-1)!;
  it.each<[string, (d: RemediationDetail) => void]>([
    ['no evidence', (d) => (last(d).verification = null)],
    ['a condition not known', (d) => (last(d).verification!.conditions.accessRemoved = 'UNDETERMINED')],
    ['a condition violated', (d) => (last(d).verification!.conditions.notRecreated = 'VIOLATED')],
    ['a condition that is missing', (d) => delete (last(d).verification!.conditions as Partial<object> as Record<string, string>)['bindingAbsent']],
    ['an answer still allowed', (d) => (last(d).verification!.allowed = 1)],
    ['a question without an answer', (d) => (last(d).verification!.unanswered = 1)],
    ['fewer denied than asked', (d) => (last(d).verification!.denied = 1)],
    ['no question', (d) => Object.assign(d, { questions: [] }) && Object.assign(last(d).verification!, { questions: 0, denied: 0 })],
    ['a listed permission still allowed', (d) => (d.questions[0].allowed = 'ALLOWED')],
    ['a listed permission not asked', (d) => (d.questions[0].allowed = null)],
    ['fewer permissions listed than asked', (d) => d.questions.pop()],
    ['a gap', (d) => (last(d).verification!.gaps = ['WILDCARD'])],
    ['access still given', (d) => (last(d).verification!.stillGivenBy = [])],
    ['a discovery that is not complete', (d) => (last(d).verification!.observationComplete = false)],
    ['a discovery from before', (d) => (last(d).verification!.observationStartedAt = '2026-12-23T11:00:00Z')],
    ['no time of its questions', (d) => delete last(d).verification!.reviewAskedAt],
    ['no discovery', (d) => delete last(d).verification!.observationStartedAt],
    ['a course that ends otherwise', (d) => (last(d).conclusion = 'UNKNOWN')],
    ['a course that has not ended', (d) => d.events.pop()],
    ['a course in another state', (d) => (last(d).state = 'VERIFYING')],
    ['another outcome in the course', (d) => (last(d).outcome = 'UNKNOWN')],
    ['another word of the authority in the course', (d) => (last(d).authorityState = 'REJECTED')],
    ['no course', (d) => (d.events = [])],
  ])('does not call verified an answer with %s', async (_, change) => {
    const d = structuredClone(DOC.VERIFIED);
    change(d);
    const { el } = await correction(d);
    expect(q(el, 'standing')?.getAttribute('data-tone')).toBe('unrecognised');
    expect(text(el, 'standing-title')).toBe('The answer contradicts itself');
    expect(text(el, 'announcement')).toBe('The answer contradicts itself');
  });

  it.each([
    ['PARTIAL', { bindingAbsent: 'VIOLATED' }], ['PARTIAL', { accessRemoved: 'SATISFIED' }], ['PARTIAL', { bindingAbsent: 'UNDETERMINED' }],
    ['UNKNOWN', { bindingAbsent: 'SATISFIED' }], ['NOT_SATISFIED', { accessRemoved: 'SATISFIED' }],
  ])('nor any other result that its conditions do not give: %s with %o', async (name, conditions) => {
    const d = structuredClone(DOC.ALL[name]);
    Object.assign(last(d).verification!.conditions, conditions);
    expect(text((await correction(d)).el, 'standing-title')).toBe('The answer contradicts itself');
  });

  it.each(['bindingAbsent', 'notRecreated'])('takes a violation of %s alone for not corrected', async (condition) => {
    const d = structuredClone(DOC.NOT_SATISFIED);
    Object.assign(last(d).verification!.conditions, { accessRemoved: 'SATISFIED', [condition]: 'VIOLATED' });
    expect(text((await correction(d)).el, 'standing-title')).toBe('Not corrected');
  });

  it('keeps a verified result when only the clock of the verifier is behind, and says so', async () => {
    const d = structuredClone(REAL.LAB_VERIFIED);
    const note = 'By the clock of the verifier, which is behind the clock of the core: the core gives it the questions only after the time above.';
    expect(text((await correction(d, d.summary.operation)).el, 'answers')).not.toContain('clock');
    const v = last(d).verification!;
    v.reviewAskedAt = new Date(Date.parse(v.countsFrom) - 1000).toISOString();
    TestBed.resetTestingModule();
    const { el } = await correction(d, d.summary.operation);
    expect(text(el, 'standing-title')).toBe('Verified: the access is gone');
    expect(text(el, 'answers')).toContain(note);
    TestBed.resetTestingModule();
    expect(text((await correction(DOC.PARTIAL)).el, 'answers')).toBe('It was not asked');
  });

  it('says of a partial result that some access is left only when it is', async () => {
    const left = 'The binding is not there any more, but some of the access is left: see below what gives it.';
    expect(text((await correction(REAL.LAB_PARTLY_NAMED, REAL.LAB_PARTLY_NAMED.summary.operation)).el, 'standing')).toContain(left);
    TestBed.resetTestingModule();
    const { el } = await correction(DOC.PARTIAL);
    expect(text(el, 'standing')).not.toContain(left);
    expect(text(el, 'standing')).toContain('Whether the access is gone, or was given again, is not fully known.');
  });

  it('does not show the answer about another correction', async () => {
    const { el } = await correction(DOC.VERIFIED, '00000000-0000-4000-8000-000000000001');
    expect(q(el, 'other-correction')).not.toBeNull();
    expect(q(el, 'standing')).toBeNull();
    expect(text(el, 'announcement')).toBe('');
  });

  it('never presents what the executor reports as the result', async () => {
    const { el } = await correction(DOC.FOUND_ABSENT);
    expect(text(el, 'outcome')).toContain('not the result');
    expect(text(el, 'outcome')).toContain('does not say that this operation removed it');
    expect(q(el, 'verification')).toBeNull();
  });

  it('shows what the result rests on, and who still gives the access', async () => {
    const { el } = await correction(DOC.NOT_SATISFIED);
    expect(text(el, 'conditions')).toBe('The approved binding is goneYesNo binding with its name was made againYesThe cluster denies what it gaveNo');
    expect(text(el, 'still-given')).toContain('ClusterRoleBinding everything');
    expect(text(el, 'answers')).toContain('1 denied, 1 still allowed');
    expect(rows(el, 'questions').map((r) => r.lastElementChild!.textContent)).toEqual(['Still allowed', 'Denied']);
    expect(rows(el, 'questions')[0].textContent).toContain('get secrets, only db');
    expect(rows(el, 'questions')[1].textContent).toContain('get deployments/scale in apps');
  });

  it('says that access is left when only another binding shows it, and the answers of the cluster do not', async () => {
    const { el } = await correction(REAL.LAB_PARTLY_NAMED, REAL.LAB_PARTLY_NAMED.summary.operation);
    expect(text(el, 'still-given')).toContain('Some of the access is left, although the cluster allowed none');
    expect(text(el, 'still-given')).toContain('ClusterRoleBinding idv-rem-part');
    expect(text(el, 'gaps')).toContain('Another binding still gives part of the role, on objects by name');
    const d = structuredClone(REAL.LAB_PARTLY_NAMED);
    Object.assign(d.events.at(-1)!.verification!, { gaps: ['OTHER_BINDINGS_UNKNOWN'], stillGivenBy: null });
    TestBed.resetTestingModule();
    const other = await correction(d, d.summary.operation);
    expect(text(other.el, 'gaps')).toContain('What the other bindings give was not completely read');
    expect(q(other.el, 'still-given')).toBeNull();
  });

  it('says that the source of the remaining access was not found', async () => {
    const d = structuredClone(DOC.NOT_SATISFIED);
    d.events.at(-1)!.verification!.stillGivenBy = [];
    expect(text((await correction(d)).el, 'still-given')).toContain('was not found');
  });

  it('says what is missing from a partial or unknown result', async () => {
    const { el } = await correction(DOC.PARTIAL);
    expect(text(el, 'conditions')).toContain('gaveNot known');
    expect(text(el, 'gaps')).toContain('wildcard');
    expect(text(el, 'answers')).toContain('It was not asked');
    expect(rows(el, 'questions')[0].textContent).toContain('Not asked');
    TestBed.resetTestingModule();
    const unknown = (await correction(DOC.UNKNOWN)).el;
    expect(text(unknown, 'verification')).toContain('Discovery used None');
    expect(text(unknown, 'events')).toContain('time for the verification ended');
  });

  it('calls for a person when the authority contradicts the core', async () => {
    const { el } = await correction(DOC.CONTRADICTED);
    expect(text(el, 'contradiction')).toContain('holds another document');
    expect(q((await (TestBed.resetTestingModule(), correction(DOC.WAITING))).el, 'contradiction')).toBeNull();
  });

  it.each([
    ['unknown-to-authority', 'The authority does not know this operation, although the core sent it.'],
    ['unexpected-state', 'The authority reports a state the core does not know.'],
    ['unexpected-outcome', 'The authority reports an outcome that does not fit.'],
  ])('calls for a person on %s too', async (code, words) => {
    const d = structuredClone(DOC.CONTRADICTED);
    last(d).detail = code;
    expect(text((await correction(d)).el, 'contradiction')).toBe(
      `The approval authority contradicts the core${words} The correction stays open. A person has to compare both ledgers.`,
    );
  });

  it('asks to compare the digest on the site of the authority', async () => {
    const { el } = await correction(DOC.WAITING);
    expect(text(el, 'authority')).toBe('Open the approval authority (another site, with its own sign-in). Check that it shows the digest below before you decide there.');
    expect(q(el, 'impact')!.previousElementSibling?.textContent).toBe('In words, not part of the document');
  });

  it('links the authority only at an address of the web', async () => {
    const link = q((await correction(DOC.WAITING)).el, 'authority')!.querySelector('a')!;
    expect(link.getAttribute('href')).toBe(DOC.AUTHORITY);
    expect(link.rel).toContain('noopener');
    TestBed.resetTestingModule();
    const { el } = await correction({ ...DOC.WAITING, authority: 'javascript:alert(1)' });
    expect(q(el, 'authority')!.querySelector('a')).toBeNull();
    expect(webAddress('data:text/html,x')).toBeNull();
  });

  it.each<[string, (d: RemediationDetail) => void]>([
    ['digest', (d) => delete (d as Partial<RemediationDetail>).digest], ['gaps', (d) => delete (last(d).verification as Partial<object> as Record<string, unknown>)['gaps']],
  ])('shows nothing of an answer without its %s', async (_, change) => {
    const d = structuredClone(DOC.VERIFIED);
    change(d);
    const { el } = await correction(d);
    expect(q(el, 'unknown-format')).not.toBeNull();
    expect(q(el, 'standing')).toBeNull();
  });

  it('shows no state without its course, and sends nothing for a malformed identifier', async () => {
    const { el } = await correction({ ...DOC.VERIFIED, events: undefined });
    expect(q(el, 'unknown-format')).not.toBeNull();
    expect(q(el, 'standing')).toBeNull();
    TestBed.resetTestingModule();
    const bad = await open('/corrections/detail?id=../findings');
    expect(q(await settle(bad.harness), 'invalid-key')).not.toBeNull();
    bad.http.expectNone(() => true);
  });

  it('reads again only when asked, and withdraws the correction when the session is refused', async () => {
    const { el, http, harness } = await correction(DOC.VERIFYING);
    http.expectNone(() => true);
    click(el, 'read-again');
    TestBed.tick();
    harness.detectChanges();
    expect(text(el, 'announcement')).toBe('Loading the correction');
    http.expectOne(`${REMEDIATIONS_URL}/${DOC.PROPOSED.summary.operation}`).flush(null, { status: 403, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'standing')).toBeNull();
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('forbidden');
  });

  it('keeps hostile text as text', async () => {
    const hostile = '<img src=x onerror=alert(1)>\u202Egnp';
    const d: RemediationDetail = structuredClone(DOC.NOT_SATISFIED);
    d.summary.binding = hostile;
    d.events.at(-1)!.verification!.stillGivenBy = [hostile];
    const { el } = await correction(d);
    expect(el.querySelector('img')).toBeNull();
    expect(text(el, 'binding')).toContain('‹U+202E›');
    expect(el.textContent).not.toContain('\u202E');
  });
});

describe('The whole text, so that nothing can go missing unnoticed', () => {
  const words = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
  const facts = (el: Element | null) => all(el as HTMLElement, 'dt').map((dt) => [words(dt), words(dt.nextElementSibling)]);
  const cells = (el: HTMLElement, id: string) => rows(el, id).map((r) => all(r as HTMLElement, 'td').map(words));

  it('of the list', async () => {
    const p = await open('/corrections');
    p.http.expectOne(REMEDIATIONS_URL).flush({ ...DOC.LIST, remediations: DOC.LIST.remediations.slice(0, 2) });
    const el = await settle(p.harness);
    expect(cells(el, 'corrections')).toEqual([
      ['payments/deployk8s-lab', '… Proposed, not with the authority yet', '2026-12-23T12:00:00Z', 'Finding'],
      ['payments/deployk8s-lab', '… With the authority', '2026-12-23T12:00:00Z', 'Finding'],
    ]);
    expect(text(el, 'result-count')).toBe('2 shown, newest first.');
    const links = all(el, '[data-testid="corrections"] tr:first-child a').map((a) => new URL((a as HTMLAnchorElement).href)).map((u) => [u.pathname, u.searchParams.get('id')]);
    expect(links).toEqual([['/corrections/detail', DOC.LIST.remediations[0].operation], ['/findings/detail', DOC.LIST.remediations[0].finding]]);
  });

  it('of the introduction to the list, which is read again only when asked', async () => {
    const p = await open('/corrections');
    p.http.expectOne(REMEDIATIONS_URL).flush(DOC.LIST);
    const el = await settle(p.harness);
    expect(words(el.querySelector('.hint'))).toBe(
      'Proposals to delete a role binding that nobody authorised, and what became of them. A proposal starts from its finding. Nobody approves here.',
    );
    p.http.expectNone(REMEDIATIONS_URL);
    click(el, 'read-again');
    TestBed.tick();
    p.http.expectOne(REMEDIATIONS_URL);
  });

  it('of a correction made again', async () => {
    const d = REAL.LAB_MADE_AGAIN;
    const v = d.events.at(-1)!.verification!;
    const { el } = await correction(d, d.summary.operation);
    expect(words(el)).toContain('Deletion of role binding idv-ns-2/idv-rem-again in k8s-lab, for this finding.');
    expect((el.querySelector('a[href*="/findings/detail"]') as HTMLAnchorElement).href).toContain(encodeURIComponent(d.summary.finding).replace('%3A', ':'));
    expect(text(el, 'standing')).toBe(
      '✕Not correctedNew evidence contradicts at least one condition: the binding is still there, it was made again, or the access remains. ' +
      'See below which.Reported by the executor, not the result: The cluster accepted the deletion. APPLIED');
    expect(facts(q(el, 'verification'))).toEqual([
      ['The approved binding is gone', 'Yes'], ['No binding with its name was made again', 'No'], ['The cluster denies what it gave', 'No'],
      ['Only evidence that began after', v.countsFrom], ['Discovery used', `Complete, began ${v.observationStartedAt} ${v.observationRun}`],
      ['Binding that has the name now', v.bindingOfThatName],
      ['Answers of the cluster', `0 denied, 4 still allowed, 0 without an answer, asked from ${v.reviewAskedAt} to ${v.reviewFinishedAt}`],
    ]);
    expect(facts(q(el, 'digest')!.closest('dl'))).toEqual([
      ['Digest', d.digest], ['Proposed by', d.requester], ['Proposed at', d.summary.proposedAt], ['From discovery', d.observationRun],
      ['Operation', d.summary.operation],
    ]);
    expect(cells(el, 'questions')).toEqual([
      ['get configmaps', 'Still allowed'], ['list configmaps', 'Still allowed'], ['get pods/log', 'Still allowed'], ['list pods/log', 'Still allowed'],
    ]);
  });

  it('of a course, with a discovery that is not complete and gaps in the questions', async () => {
    const d = structuredClone(DOC.UNKNOWN);
    Object.assign(d.events.at(-1)!.verification!, { observationRun: 'run-1', observationStartedAt: '2026-12-23T12:06:00Z', observationComplete: false });
    d.questionGaps = ['TOO_MANY'];
    d.questions = [];
    d.events[2].attempt = 1;
    const { el } = await correction(d);
    expect(text(el, 'verification')).toContain('Not complete, began 2026-12-23T12:06:00Z run-1');
    expect(text(el, 'question-gaps')).toBe('The role has more than 50 permissions, and not all were asked about.');
    expect(q(el, 'question-gaps')!.parentElement!.textContent).toContain('None is listed.');
    const event = (n: number) => `Ledger event 00000000-0000-4000-8000-00000000000${n}`;
    expect(all(el, '[data-testid="events"] > li').map(words)).toEqual([
      `Proposed at 2026-12-23T12:01:00Z ${event(1)}`,
      `With the authority at 2026-12-23T12:02:00Z ${event(2)}`,
      `With the authority at 2026-12-23T12:03:00Z Authority: waiting for another person Attempt 1: no outcome yet ${event(3)}`,
      `Executed, to be verified at 2026-12-23T12:04:00Z Authority: execution concluded Attempt 1: The cluster accepted the deletion, reported at 2026-12-23T12:04:00Z ${event(4)}`,
      'Ended at 2026-12-23T12:05:00Z Authority: execution concluded Attempt 1: The cluster accepted the deletion, reported at 2026-12-23T12:04:00Z ' +
        `The time for the verification ended. The conclusion uses the evidence there was. ${event(5)}`,
    ]);
  });

  it('of a proposal, and of an address that cannot be opened', async () => {
    const { el, harness } = await finding(FINDING);
    click(el, 'propose');
    await settle(harness);
    expect(text(el, 'proposal')).toBe(
      'You are about to propose the deletion of the whole binding idv-ns-2/idv-hotfix, which gives Role idv-write to service account ' +
      'idv-ns-2/monitor-kubernetes-1. Nothing is deleted now. The core checks the binding again and sends the proposal to the approval authority. ' +
      'You confirm it there, and another person approves it. The authority accepts that only if your account and theirs are declared in its ' +
      'configuration, as two different people. This console cannot check it. Send the proposal Cancel');
    TestBed.resetTestingModule();
    expect(text((await correction({ ...DOC.WAITING, authority: 'ftp://x' })).el, 'authority')).toContain('is not one this console can open: ftp://x');
  });

  it('of the way to the corrections after a failure, only where it helps', async () => {
    for (const [status, body, expected] of [[409, { error: 'already-open' }, true], [502, null, true], [409, { error: 'finding-outdated' }, false]] as const) {
      const { request, harness, el } = await sent();
      expect(words(el.querySelector('[data-testid="correction"] [role="status"]'))).toBe('Sending the proposal');
      expect(q(el, 'send-proposal')!.getAttribute('aria-disabled')).toBe('true');
      expect((q(el, 'cancel-proposal') as HTMLButtonElement).disabled).toBe(true);
      request.flush(body, { status, statusText: 'x' });
      await settle(harness);
      expect(q(el, 'proposal-failure')!.querySelector('a[href="/corrections"]') !== null).toBe(expected);
      TestBed.resetTestingModule();
    }
  });
});

describe('A failure', () => {
  it.each([['/corrections', DOC.LIST, 'result-count'], [`/corrections/detail?id=${DOC.PROPOSED.summary.operation}`, DOC.PROPOSED, 'standing']])(
    'at %s is explained in its own words, and asking again does not lose the focus',
    async (url, answer, shown) => {
      const p = await open(url);
      p.http.expectOne(() => true).flush(null, { status: 503, statusText: 'x' });
      const el = await settle(p.harness);
      document.body.appendChild(p.harness.fixture.nativeElement);
      expect(text(el, 'api-error')).toContain('The history of the corrections');
      (q(el, 'retry') as HTMLButtonElement).focus();
      click(el, 'retry');
      TestBed.tick();
      p.http.expectOne(() => true).flush(answer);
      await settle(p.harness);
      expect(q(el, shown)).not.toBeNull();
      expect(document.activeElement).toBe(el.querySelector('h2'));
      TestBed.resetTestingModule();
      const missing = await open(url);
      missing.http.expectOne(() => true).flush(null, { status: 404, statusText: 'x' });
      expect(text(await settle(missing.harness), 'api-error')).toMatch(/^(No such correction|Corrections are not available) \(404\)/);
    },
  );
});

describe('A character that reverses the text', () => {
  it.each(Object.entries(REAL).filter((d): d is [string, RemediationDetail] => 'summary' in d[1]))('is never written as it is: %s', async (_, document) => {
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      const el = (await correction(variant, document.summary.operation)).el;
      if (carriesOverride(el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);
});
