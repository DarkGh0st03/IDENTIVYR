/* Groups entrusted to a midPoint (G09), and rules that this console does not know. */
import { TestBed } from '@angular/core/testing';
import { EVALUATION_DOCUMENT, FINDING_DOCUMENT, FINDING_PAGE, PAST_EVALUATION, violations } from '../../testing/contract-schema';
import { page } from '../../testing/governance-documents';
import * as MID from '../../testing/governance-midpoint-documents';
import { detail, latest, listing, text } from '../../testing/governance-pages';
import { all, open, q, rows, settle } from '../../testing/page-harness';
import { FINDINGS_URL, isFindingId } from './governance-api';
import { EntrustedMembership, FindingDocument, Rule } from './governance.models';
import { changeText, reasonMeaning, ruleText } from './governance-text';
import { EVALUATIONS_URL, isPastEvaluationDocument } from './history-api';

const vary = <T extends object>(document: T, change: (d: T) => void) => {
  const d = structuredClone(document);
  change(d);
  return d;
};
const flat = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
const FINDINGS = [MID.ENABLED, MID.COPIED, MID.NOT_GIVEN, MID.NOT_GIVEN_TO_ANYBODY, MID.MISSING_WITHOUT_ACCOUNT, MID.GIVEN_MISSING, MID.DISABLED, MID.COPIED_NOT_VERIFIABLE, MID.ENABLED_NOT_VERIFIABLE];
const facts = (el: HTMLElement) => all(el, '[data-testid="entrusted"] > dd').map(flat);
const member = (d: FindingDocument) => d.finding.shown.detail as EntrustedMembership;
const id = (r: { source: string; type: string; nativeId: string }) => `${r.source} / ${r.type}${r.nativeId}`;

describe('Findings about groups entrusted to a midPoint', () => {
  it('come in the form that the console knows', () => {
    expect(violations(MID.MIDPOINT_LIST, FINDING_PAGE)).toEqual([]);
    for (const d of FINDINGS) expect(violations(d, FINDING_DOCUMENT)).toEqual([]);
    for (const d of [MID.MIDPOINT_LATEST, MID.MIDPOINT_PARTIAL]) expect(violations(d, EVALUATION_DOCUMENT)).toEqual([]);
    expect(violations(MID.MIDPOINT_PAST, PAST_EVALUATION)).toEqual([]);
    expect(violations(vary(MID.COPIED, (d) => (member(d).account = null)), FINDING_DOCUMENT).length).toBeGreaterThan(0);
    expect(violations(vary(MID.COPIED, (d) => (member(d).problem = 'OTHER')), FINDING_DOCUMENT).length).toBeGreaterThan(0);
  });

  it('are told in words in the list, and who is not a member is not said to be in the group', async () => {
    const { el } = await listing(MID.MIDPOINT_LIST, '/findings?rule=G09');
    const list = rows(el, 'findings').map((r) => [flat(r.children[1]), flat(r.querySelector('.related')).split(' ')[0]]);
    const title = 'G09: Member or account that is not as midPoint decided';
    const group = `${title}The group does not have the members that midPoint decided: `;
    const state = `${title}The state of the account is not the one that midPoint recorded: `;
    expect(list).toEqual([
      [`${state}it is enabled, and midPoint recorded it as disabled`, ''],
      [`${group}midPoint has the role only because it copied the membership from the directory`, 'in'],
      [`${group}the account is a member, and midPoint did not give it the role`, 'in'],
      [`${group}the account is a member, and midPoint did not give it the role`, 'in'],
      [`${group}midPoint gives the role, and the membership is not there`, 'for'],
      [`${group}midPoint gives the role, and the membership is not there`, 'for'],
      [`${state}it is disabled, and midPoint recorded it as enabled`, ''],
    ]);
  });

  it('are not said to be none without what the rule judges', async () => {
    expect(text((await listing(page([]), '/findings?rule=G09')).el, 'midpoint-limits')).toBe(
      'G09 judges only the groups that the declarations entrust to a midPoint, and the accounts tied to them. What the latest evaluation covered');
    TestBed.resetTestingModule();
    expect(q((await listing(page([]))).el, 'midpoint-limits')).toBeNull();
  });

  it('name the group, the role, the account and the person, or say that there is none', async () => {
    const d = member(MID.COPIED);
    const { el } = await detail(MID.COPIED);
    expect(facts(el)).toEqual([id(d.group), id(d.role), id(d.account!), id(d.person!)]);
    expect(q(el, 'unknown-detail')).toBeNull();
    expect(flat(el)).toContain(`Digest of the answer about the membership: ${d.answerDigest}`);
    TestBed.resetTestingModule();
    expect(facts((await detail(MID.NOT_GIVEN_TO_ANYBODY)).el)[3]).toBe('midPoint does not say whose the account is');
    TestBed.resetTestingModule();
    const without = (await detail(MID.MISSING_WITHOUT_ACCOUNT)).el;
    expect(facts(without)[2]).toBe('None was found for this person');
    expect(flat(without)).not.toContain('Digest of the answer');
  });

  it('say where to act: in midPoint, unless midPoint did not give it', async () => {
    const advice = async (d: FindingDocument) => {
      TestBed.resetTestingModule();
      const { el } = await detail(d);
      expect(q(el, 'propose')).toBeNull();
      return text(el, 'what-to-do');
    };
    expect(await advice(MID.NOT_GIVEN)).toBe('Decide first who is right. If the membership is not wanted, whoever administers the directory can take it away. If it is, the role can be ' +
      'given in midPoint. No correction is offered here.');
    const copied = await advice(MID.COPIED);
    expect(copied).toContain('take the role away there: midPoint would put back what is taken away only in the directory.');
    expect(copied).toContain('The rule that copies has to be switched off too');
    expect(await advice(MID.GIVEN_MISSING)).toContain('midPoint can be asked to reconcile the person. If it is not, take the role away in midPoint');
    for (const d of [MID.ENABLED, MID.DISABLED]) expect(await advice(d)).toContain('then change it in midPoint: it can undo what is changed only in the directory.');
    const closed = (d: FindingDocument) => vary(d, (x) => Object.assign(x.finding, { state: 'CLOSED', change: 'CLOSED_ABSENT' }));
    for (const d of [MID.COPIED, MID.ENABLED]) expect(await advice(closed(d))).toBe('');
  });

  it('say whose state is compared, and why nothing could be verified', async () => {
    const { el } = await detail(MID.ENABLED_NOT_VERIFIABLE);
    expect(text(el, 'shown')).toContain('the state that midPoint recorded for the account, and not that of the person.');
    expect(text(el, 'latest')).toContain('midPoint was not read completely, or not recently.');
    expect(q(el, 'what-to-do')).not.toBeNull();
  });

  it('are not called solved when the group is no longer entrusted', () => {
    const { object } = MID.COPIED.finding;
    expect(changeText({ rule: 'G09', object }, 'CLOSED_ABSENT')).toBe('No longer compared: it is no longer read, or the group is no longer entrusted to midPoint');
    expect(changeText({ rule: 'G09', object }, 'CLOSED_COMPLIANT')).toBe('Observed as compliant');
    expect(changeText({ rule: 'G01', object }, 'CLOSED_ABSENT')).toBe('No longer in the perimeter that is read; it may still exist');
    expect(reasonMeaning('entrustment-withdrawn')).toContain('Nothing was put right by this.');
  });

  it('come with what the rule compares, only where it ran, and with every object that it did not judge', async () => {
    const el = await latest(MID.MIDPOINT_PARTIAL);
    expect(text(el, 'midpoint-limits')).toContain('believes what midPoint says of itself');
    expect(all(el, '[data-testid="stands-for"]').map(flat)).toContain('and 7 more of this source, with the same type and the same reasons: only the first is named.');
    expect(flat(q(el, 'not-evaluable'))).toContain('(a group that the declarations entrust to midPoint, not an observed object)');
    TestBed.resetTestingModule();
    const without = vary(MID.MIDPOINT_LATEST, (d) => (d.controls = d.controls.filter((c) => c.rule !== 'G09')));
    expect(q(await latest(without), 'midpoint-limits')).toBeNull();
  });

  it('are told in an evaluation of before with their group', async () => {
    const { sequence } = MID.MIDPOINT_PAST.evaluation;
    const p = await open(`/findings/evaluations/${sequence}`);
    p.http.expectOne((r) => r.url === `${EVALUATIONS_URL}/${sequence}`).flush(MID.MIDPOINT_PAST);
    const el = await settle(p.harness);
    expect(flat(el).split(`for the entrusted group ${id(member(MID.COPIED).group)}`).length - 1).toBe(MID.MIDPOINT_PAST.events.filter((e) => e.detail?.kind === 'entrusted-membership').length);
  });

  it.each([
    'accounts-not-completely-read', 'directory-account-not-observed', 'entrusted-group-not-current', 'entrustment-withdrawn', 'given-by-midpoint', 'judged-by-account',
    'judged-by-g01', 'judged-by-g04', 'member-not-observed', 'membership-not-established', 'midpoint-account-not-current', 'midpoint-account-not-there',
    'midpoint-account-of-several-people', 'midpoint-account-state-not-observed', 'midpoint-account-without-identifier', 'midpoint-change-time-not-observed',
    'midpoint-changed-since-directory-was-read', 'midpoint-membership-not-current', 'midpoint-not-completely-read', 'midpoint-observation-not-current',
    'midpoint-origin-not-known', 'midpoint-person-state-not-observed', 'midpoint-read-before-directory', 'midpoint-role-is-not-of-this-group', 'midpoint-role-not-current',
    'neither-given-nor-member', 'no-entrusted-group', 'no-longer-in-midpoint', 'not-an-account-of-midpoint', 'person-not-active', 'role-not-given', 'state-as-in-midpoint',
  ])('explain the reason %s', (code) => expect(reasonMeaning(code)).toMatch(/\.$/));
});

describe('A rule that this console does not know', () => {
  const NEW = 'G77';
  const later = vary(MID.MIDPOINT_LIST, (d) => d.findings.forEach((f) => Object.assign(f, { rule: NEW, id: f.id.replace('G09', NEW), kind: 'something-new', problem: 'ODD' })));

  it('has an address, and is asked for and listed by its number', async () => {
    expect(['G09', NEW, 'G99', 'G00', 'G9', 'G100', 'H01'].map((r) => isFindingId(`${r}:${'a'.repeat(64)}`))).toEqual([true, true, true, false, false, false, false]);
    const p = await open(`/findings?rule=${NEW}`);
    p.http.expectOne((r) => r.url === FINDINGS_URL && r.params.get('rule') === NEW).flush(later);
    const el = await settle(p.harness);
    expect(flat(rows(el, 'findings')[0].children[1])).toBe(`${NEW}: Rule that this console does not knowsomething-new: ODD`);
    expect((q(el, 'filter-rule') as HTMLSelectElement).value).toBe(NEW);
  });

  it('can be chosen among the filters once a finding has it, and before the answer if the address has it', async () => {
    const choices = (el: HTMLElement) => all(el, '[data-testid="filter-rule"] option').map((o) => (o as HTMLOptionElement).value);
    const known = choices((await listing(page([]))).el);
    TestBed.resetTestingModule();
    expect(choices((await listing(later)).el)).toEqual([...known, NEW]);
    TestBed.resetTestingModule();
    expect(choices((await listing(page([]), `/findings?rule=${NEW}`)).el)).toEqual([...known, NEW]);
    TestBed.resetTestingModule();
    expect(choices((await listing(vary(later, (d) => d.findings.forEach((f) => (f.rule = 'x' as Rule))))).el)).toEqual(known);
  });

  it('has a page for its finding, with the details as they are', async () => {
    const d = vary(MID.COPIED, (x) => {
      Object.assign(x.finding, { rule: NEW, id: x.finding.id.replace('G09', NEW), kind: 'something-new' });
      Object.assign(x.finding.shown.detail, { kind: 'something-new' });
    });
    const { el } = await detail(d);
    expect(flat(el.querySelector('h2'))).toBe(`${NEW}: Rule that this console does not know`);
    expect(text(el, 'unknown-detail')).toContain('does not know this kind of finding');
    expect(text(el, 'raw-detail')).toContain('COPIED_FROM_DIRECTORY');
  });

  it('does not make an evaluation of before unreadable, whatever its detail holds', async () => {
    const past = vary(MID.MIDPOINT_PAST, (d) => {
      const e = d.events.filter((x) => x.rule === 'G09');
      Object.assign(e[0], { rule: NEW, finding: e[0].finding.replace('G09', NEW) });
      Object.assign(e[0].detail!, { kind: 'something-new', group: 'a name', policy: { maxAgeDays: 90 } });
    });
    const { sequence } = past.evaluation;
    expect(isPastEvaluationDocument(past, sequence, 0)).toBe(true);
    expect(isPastEvaluationDocument(vary(past, (d) => (d.events.find((e) => e.rule === NEW)!.rule = 'G01')), sequence, 0)).toBe(false);
    expect(isPastEvaluationDocument(vary(MID.MIDPOINT_PAST, (d) => d.events.forEach((e) => e.detail?.kind === 'entrusted-membership' && delete e.detail.group)), sequence, 0)).toBe(false);
    const p = await open(`/findings/evaluations/${sequence}`);
    p.http.expectOne((r) => r.url === `${EVALUATIONS_URL}/${sequence}`).flush(past);
    expect(flat(q(await settle(p.harness), 'recorded-events'))).toContain(`${NEW}: Rule that this console does not know`);
  });

  it('is among the controls of the evaluation', async () => {
    const el = await latest(vary(MID.MIDPOINT_LATEST, (d) => d.controls.forEach((c) => c.rule === 'G09' && (c.rule = NEW as Rule))));
    expect(rows(el, 'controls').map((r) => flat(r.children[0]))).toContain(`${NEW}: Rule that this console does not know`);
    expect(ruleText('constructor')).toBe('Rule that this console does not know');
  });
});
