/* Credentials that do not meet their policy (G10), and rules that this console does not know. */
import { TestBed } from '@angular/core/testing';
import { EVALUATION_DOCUMENT, FINDING_DOCUMENT, FINDING_PAGE, PAST_EVALUATION, violations } from '../../testing/contract-schema';
import * as CRED from '../../testing/governance-credential-documents';
import { page } from '../../testing/governance-documents';
import { detail, latest, listing, text } from '../../testing/governance-pages';
import { all, open, q, rows, settle } from '../../testing/page-harness';
import { FINDINGS_URL, isFindingId } from './governance-api';
import { CredentialOutOfPolicy, FindingDocument, Rule } from './governance.models';
import { axisText, changeText, reasonMeaning, ruleText } from './governance-text';
import { EVALUATIONS_URL } from './history-api';

const vary = <T extends object>(document: T, change: (d: T) => void) => {
  const d = structuredClone(document);
  change(d);
  return d;
};
const flat = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
const judged = (d: FindingDocument) => d.finding.shown.detail as CredentialOutOfPolicy;
const AXIS = (nativeId: string) => ({ source: 'governance', type: 'credential-axis', nativeId });
const facts = (el: HTMLElement) => all(el, '[data-testid="credential"] > dd').map(flat);

describe('Findings about credentials', () => {
  it('come in the form that the console knows', () => {
    expect(violations(CRED.CREDENTIAL_LIST, FINDING_PAGE)).toEqual([]);
    for (const d of [CRED.ACCOUNT_EXPIRED, CRED.PASSWORD_OLD, CRED.ROLE_EXPIRED]) expect(violations(d, FINDING_DOCUMENT)).toEqual([]);
    expect(violations(CRED.CREDENTIAL_LATEST, EVALUATION_DOCUMENT)).toEqual([]);
    expect(violations(CRED.CREDENTIAL_PAST, PAST_EVALUATION)).toEqual([]);
    const wrong = (change: (d: CredentialOutOfPolicy) => void) => violations(vary(CRED.PASSWORD_OLD, (d) => change(judged(d))), FINDING_DOCUMENT).length;
    expect(wrong((d) => (d.state = 'EXPIRED'))).toBeGreaterThan(0);
    expect(wrong((d) => Object.assign(d, { axis: 'OTHER', state: 'EXPIRED' }))).toBeGreaterThan(0);
  });

  it('are told in the list with what was judged, so that two of one account do not look alike', async () => {
    const { el } = await listing(CRED.CREDENTIAL_LIST, '/findings?rule=G10');
    const list = rows(el, 'findings');
    expect(list.map((r) => flat(r.children[1]))).toEqual(Array(3).fill('G10: Credential that does not meet its policyThe credential does not meet the declared policy'));
    expect(list.map((r) => flat(r.querySelector('.related')))).toEqual([
      'for the expiry of the account', 'for the age of the password', 'for the expiry of the password']);
  });

  it('say what was judged, what is wrong and the policy, and nothing that looks like a date of the credential', async () => {
    const expired = (await detail(CRED.ACCOUNT_EXPIRED)).el;
    expect(flat(expired.querySelector('h2'))).toBe('G10: Credential that does not meet its policy');
    expect(facts(expired)).toEqual(['the expiry of the account', 'Expired, and the account is still enabled',
      'The password must have an expiryGreatest age of the password: 90 daysNotice before an expiry: 14 days']);
    expect(text(expired, 'no-date')).toContain('The finding has no date of the credential.');
    expect(text(expired, 'what-to-do')).toBe('Somebody who answers for the account decides: if it is not needed, whoever administers its system can disable it; if it is, ' +
      'its expiry can be moved. To loosen the policy would solve nothing: the finding could close, and the credential would be the same. ' +
      'To take the whole policy out leaves the finding open, and no longer verified.');
    expect(q(expired, 'unknown-detail')).toBeNull();
    TestBed.resetTestingModule();
    const old = (await detail(CRED.PASSWORD_OLD)).el;
    expect(facts(old).slice(0, 2)).toEqual(['the age of the password', 'Older than the policy allows']);
    expect(text(old, 'what-to-do')).toContain('its password can be changed, or given an expiry where none is set.');
    expect(text(old, 'what-to-do')).not.toContain('PostgreSQL');
    TestBed.resetTestingModule();
    const role = (await detail(CRED.ROLE_EXPIRED)).el;
    expect(facts(role)).toEqual(['the expiry of the password', 'Expired, and the account is still enabled',
      'The password must have an expiryNo greatest age of the passwordNo notice before an expiry']);
    expect(text(role, 'what-to-do')).toContain('In PostgreSQL the expiry is set apart from the password (VALID UNTIL): a new password alone does not move it.');
  });

  it('say the other states, one day as one, and a value that is not known as it is', async () => {
    const shown = async (change: (d: CredentialOutOfPolicy) => void) => {
      TestBed.resetTestingModule();
      return facts((await detail(vary(CRED.ROLE_EXPIRED, (d) => change(judged(d))))).el);
    };
    expect((await shown((d) => (d.state = 'EXPIRING')))[1]).toBe('It expires within the days of notice of the policy');
    expect((await shown((d) => (d.state = 'EXPIRY_REQUIRED_BUT_NONE')))[1]).toBe('The policy asks for an expiry, and none is set');
    expect((await shown((d) => Object.assign(d, { expiryRequired: false, maxAgeDays: 1, warnBeforeDays: 1 })))[2]).toBe(
      'No expiry of the password is asked forGreatest age of the password: 1 dayNotice before an expiry: 1 day');
    expect((await shown((d) => Object.assign(d, { axis: 'TOKEN\u202e', state: 'constructor' }))).slice(0, 2)).toEqual(['TOKEN‹U+202E›', 'constructor']);
  });

  it('when closed do not say what to do, or that anything was renewed', async () => {
    const closed = vary(CRED.PASSWORD_OLD, (d) => {
      Object.assign(d.finding, { state: 'CLOSED', change: 'CLOSED_COMPLIANT' });
      d.finding.latest = { sequence: 2, evaluatedAt: d.finding.shown.evaluatedAt, change: 'CLOSED_COMPLIANT', reasons: [{ code: 'account-disabled', detail: '' }], evidence: [], coverage: [] };
      d.history.unshift({ ...d.history[0], change: 'CLOSED_COMPLIANT' });
    });
    const { el } = await detail(closed);
    expect(q(el, 'what-to-do')).toBeNull();
    expect(text(el, 'state')).toBe('Closed. No longer against the policy: the reasons say why, which need not be a renewed credential.');
    expect(text(el, 'latest')).toContain('The account is disabled.');
    expect(changeText({ rule: 'G10', object: closed.finding.object }, 'CLOSED_ABSENT')).toBe('No longer in the perimeter that is read; it may still exist');
    expect(changeText({ rule: 'G01', object: closed.finding.object }, 'CLOSED_COMPLIANT')).toBe('Observed as compliant');
  });

  it('come with what the rule does not judge, and only where the rule ran', async () => {
    expect(text((await listing(page([]), '/findings?rule=G10')).el, 'credential-limits')).toContain('only what is read of them.');
    TestBed.resetTestingModule();
    expect(q((await listing(page([]), '/findings?rule=G08')).el, 'credential-limits')).toBeNull();
    TestBed.resetTestingModule();
    const el = await latest(CRED.CREDENTIAL_LATEST);
    expect(text(el, 'credential-limits')).toContain('nothing of a Kubernetes Secret.');
    expect(all(el, '[data-testid="stands-for"]').length).toBe(3);
    expect(q(el, 'doubtful')).toBeNull();
    TestBed.resetTestingModule();
    const without = vary(CRED.CREDENTIAL_LATEST, (d) => (d.controls = d.controls.filter((c) => c.rule !== 'G10')));
    expect(q(await latest(without), 'credential-limits')).toBeNull();
  });

  it('are told in an evaluation of before with what was judged', async () => {
    const { sequence } = CRED.CREDENTIAL_PAST.evaluation;
    const p = await open(`/findings/evaluations/${sequence}`);
    p.http.expectOne((r) => r.url === `${EVALUATIONS_URL}/${sequence}`).flush(CRED.CREDENTIAL_PAST);
    const el = await settle(p.harness);
    expect(flat(el)).toContain('The credential does not meet the declared policy: the age of the password. Older than the policy allows');
  });

  it('name what was judged only when the reference is one of the rule', () => {
    expect(axisText(AXIS('coverage'))).toBe('what could not be read of its credentials');
    expect(axisText(AXIS('to-string'))).toBeNull();
    expect(axisText({ ...AXIS('password-age'), source: 'corp-ad' })).toBeNull();
    expect(axisText({ ...AXIS('password-age'), type: 'ad.user' })).toBeNull();
  });

  it.each([
    'account-disabled', 'account-disabled-not-observed', 'account-expiry-not-observed', 'ad-account-not-read', 'ad-dates-not-collected', 'age-not-observed',
    'change-at-next-sign-in', 'changed-at-not-set', 'expiry-not-required', 'k8s-references-unreadable', 'k8s-secret-not-observed',
    'k8s-service-account-not-read', 'login-not-allowed', 'login-not-observed', 'no-account-expiry', 'no-expiry', 'not-expired',
    'password-existence-not-observed', 'password-expiry-not-observed', 'pg-role-not-read', 'read-before-expiry', 'rotation-delegated',
    'smart-card-required', 'within-max-age',
  ])('explain the reason %s', (code) => expect(reasonMeaning(code)).toMatch(/\.$/));
});
