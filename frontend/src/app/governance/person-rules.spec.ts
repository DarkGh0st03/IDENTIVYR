/* Accounts that lead to no person (G06) and people in two incompatible groups (G07). */
import { TestBed } from '@angular/core/testing';
import { EVALUATION_DOCUMENT, FINDING_DOCUMENT, violations } from '../../testing/contract-schema';
import { CLEAR, page } from '../../testing/governance-documents';
import { detail, latest, listing, text } from '../../testing/governance-pages';
import * as PERSON from '../../testing/governance-person-documents';
import { all, open, q, rows, settle } from '../../testing/page-harness';
import { FINDINGS_URL, isFindingId } from './governance-api';
import { AccountWithoutPerson, EvaluationDocument, FindingDocument, IncompatibleMembership } from './governance.models';
import { evaluationContradictsItself, reasonMeaning } from './governance-text';

const vary = <T extends object>(document: T, change: (d: T) => void) => {
  const d = structuredClone(document);
  change(d);
  return d;
};
const flat = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();

describe('Findings about people', () => {
  it('have an address and a filter, and G00 has none', async () => {
    expect(['G05', 'G06', 'G07', 'G09', 'G00'].map((r) => isFindingId(`${r}:${'a'.repeat(64)}`))).toEqual([true, true, true, true, false]);
    for (const rule of ['G06', 'G07']) {
      const p = await open(`/findings?rule=${rule}`);
      p.http.expectOne((r) => r.url === FINDINGS_URL && r.params.get('rule') === rule);
      TestBed.resetTestingModule();
    }
    const bad = await open('/findings?rule=G00');
    expect(text(await settle(bad.harness), 'invalid-filter')).toContain('rule');
  });

  it('are told in words in the list', async () => {
    const { el } = await listing(PERSON.PERSON_OPEN);
    const list = rows(el, 'findings').map((r) => flat(r.children[1]));
    expect(list.filter((r) => r.startsWith('G06'))).toEqual([
      'its employee number is not in the HR data', 'the person it leads to is no longer in the HR data', 'the declared owner left',
      'the directory gives no employee number for it',
    ].map((why) => `G06: Account that leads to no personNothing read so far shows who answers for the account: ${why}`));
    TestBed.resetTestingModule();
    const conflict = (await listing(page([PERSON.INCOMPATIBLE.finding]))).el;
    expect(flat(rows(conflict, 'findings')[0].children[1])).toBe(
      'G07: Person in two incompatible groupsThe person is in two groups that are declared incompatible');
  });

  it('tell two pairs of one person apart in the list, once the answer has the pair', async () => {
    const pair = (nativeId: string) => ({ source: 'hr', type: 'governance.incompatible-groups', nativeId });
    const two = ['one', 'two'].map((id) => ({ ...PERSON.INCOMPATIBLE.finding, related: pair(id) }));
    const list = rows((await listing(page(two))).el, 'findings').map(flat);
    ['one', 'two'].forEach((id, i) =>
      expect(list[i]).toContain(`for hr / governance.incompatible-groups${id} (a pair of groups in the declarations, not an observed object)`));
  });

  it('have no correction, in any state', async () => {
    const documents = Object.values(PERSON).filter((d): d is FindingDocument => 'finding' in d);
    expect(new Set(documents.map((d) => d.finding.rule))).toEqual(new Set(['G06', 'G07']));
    for (const document of documents) {
      expect(q((await detail(document)).el, 'correction')).toBeNull();
      TestBed.resetTestingModule();
    }
  });

  it('are missing only together with what could not be evaluated', async () => {
    const { el } = await listing(page([], { ...CLEAR, controlsNotEvaluable: 1, objectsNotEvaluable: 900 }), '/findings?rule=G07');
    expect(text(el, 'empty')).toBe('No finding matches these filters. What could not be evaluated is not counted here.');
    expect(text(el, 'blind-spots')).toContain('900 objects could not be evaluated: nothing is known');
  });
});

describe('An account that leads to no person', () => {
  it('names nobody, and is not called unused or illegitimate', async () => {
    for (const document of [PERSON.ORPHAN_NO_IDENTIFIER, PERSON.ORPHAN_UNKNOWN_PERSON, PERSON.ORPHAN_NO_LONGER_IN_HR]) {
      const { el } = await detail(document);
      expect(text(el, 'shown')).toContain('This does not say that nobody uses the account, or that it should not exist.');
      expect(text(el, 'shown')).not.toContain('Its declared owner is');
      expect(el.textContent).not.toMatch(/orphan|illegitimate|abusive/i);
      TestBed.resetTestingModule();
    }
  });

  it('can be corrected, declared or disabled, and one whose person may have left is not to be declared', async () => {
    const OTHER = 'Somebody who knows the account can correct its number in the directory, or declare the account if it belongs to nobody. ' +
      'If it is not needed, whoever administers the directory can disable it.';
    const LEFT = 'The person may have left: then whoever administers the directory can disable the account. Declaring it as belonging to nobody ' +
      'would hide that. If the person is still there, the number or the HR data are to be corrected.';
    for (const [document, words] of [[PERSON.ORPHAN_NO_IDENTIFIER, OTHER], [PERSON.ORPHAN_UNKNOWN_PERSON, OTHER], [PERSON.ORPHAN_NOT_VERIFIABLE, OTHER],
      [PERSON.ORPHAN_NO_LONGER_IN_HR, LEFT]] as const) {
      expect(text((await detail(document)).el, 'what-to-do')).toBe(words);
      TestBed.resetTestingModule();
    }
    for (const closed of [PERSON.ORPHAN_CLOSED_UNCONFIRMED, PERSON.ORPHAN_ABSENT]) {
      expect(q((await detail(closed)).el, 'what-to-do')).toBeNull();
      TestBed.resetTestingModule();
    }
  });

  it('names the declared owner only when it is one who left', async () => {
    const { el } = await detail(PERSON.ORPHAN_OWNER_LEFT);
    expect(text(el, 'statement')).toBe('Nothing read so far shows who answers for the account: the declared owner left');
    expect(text(el, 'shown')).toContain('Its declared owner is hr / hr.employeeE2, whose HR record says that they left.');
    expect(text(el, 'shown')).not.toContain('This does not say');
  });

  it('is closed by a number that nobody confirmed, and says so', async () => {
    const { el } = await detail(PERSON.ORPHAN_CLOSED_UNCONFIRMED);
    expect(text(el, 'latest')).toContain('Nobody has confirmed that the account is theirs.');
  });

  it('stays open when the HR data were not read completely', async () => {
    const { el } = await detail(PERSON.ORPHAN_NOT_VERIFIABLE);
    expect(text(el, 'state')).toContain('Open.');
    expect(text(el, 'latest')).toContain('The HR data were not read completely, so a person who is not in them may exist.');
  });

  it('may still exist when it is no longer read', async () => {
    expect(text((await detail(PERSON.ORPHAN_ABSENT)).el, 'state')).toContain('it may still exist');
  });
});

describe('A person in two incompatible groups', () => {
  it('shows the person, the pair, and for each group the account and the answer', async () => {
    const { el } = await detail(PERSON.INCOMPATIBLE);
    const d = PERSON.INCOMPATIBLE.finding.shown.detail as IncompatibleMembership;
    expect(text(el, 'shown')).toContain('The person is hr / hr.employeeE3. The declarations call these two groups incompatible, as payments-and-approval.');
    expect(text(el, 'shown')).toContain('A membership can also come through other groups.');
    expect(all(el, '[data-testid="memberships"] > li').map(flat)).toEqual(d.memberships.map((m) =>
      `Group ad / ad.group${m.group.nativeId}, with the account ad / ad.user${m.account.nativeId}. Membership: CONFIRMED. Digest of the answer about the membership: ${m.answerDigest}`));
    expect(all(el, '[data-testid="memberships"] a[href*="/principals/detail"]')).toHaveLength(4);
  });

  it('shows the account of each group, also when they are two', async () => {
    const two = vary<FindingDocument>(PERSON.INCOMPATIBLE, (d) => {
      (d.finding.shown.detail as IncompatibleMembership).memberships.forEach((m, i) => (m.account.nativeId = `account-${i}`));
    });
    const items = Array.from(q((await detail(two)).el, 'memberships')!.querySelectorAll('li')).map(flat);
    expect(items.map((t) => /account-\d/.exec(t)?.[0])).toEqual(['account-0', 'account-1']);
  });

  it('stays open when the associations are only suggestions, and closes when one group is left', async () => {
    const open = (await detail(PERSON.INCOMPATIBLE_NOT_VERIFIABLE)).el;
    expect(text(open, 'state')).toContain('Open.');
    expect(text(open, 'latest')).toContain('It is not settled which person the account belongs to.');
    TestBed.resetTestingModule();
    expect(text((await detail(PERSON.INCOMPATIBLE_CLOSED)).el, 'latest')).toContain('The person is not in both groups.');
  });
});

describe('A person who is no longer judged', () => {
  it('is not said to be only out of the reading: the pair can have left the declarations', async () => {
    const list = rows((await listing(PERSON.PERSON_GONE, '/findings?rule=G07&state=all')).el, 'findings').map(flat);
    const closed = list.filter((r) => r.includes('Closed'));
    expect(closed).toHaveLength(2);
    for (const row of closed) {
      expect(row).toContain('No longer judged: the person is no longer read, or the pair is no longer declared');
      expect(row).not.toContain('perimeter');
    }
    TestBed.resetTestingModule();
    expect(text((await detail(PERSON.ORPHAN_ABSENT)).el, 'state')).toContain('No longer in the perimeter that is read');
  });
});

describe('What the evaluation could not judge of people', () => {
  it('is told for the pair of groups, which is no observed object', async () => {
    const list = rows(await latest(PERSON.PERSON_LATEST_CANDIDATES), 'not-evaluable').map((r) => flat(r.children[1]));
    const pair = (id: string) => `hr / governance.incompatible-groups${id}`;
    const declared = ' (a pair of groups in the declarations, not an observed object)';
    expect(list.map((r) => r.replace(/ {2,}/g, ' '))).toContain(pair('nobody-reads-it') + declared);
    expect(list).toContain(`hr / hr.employeeE1for ${pair('nobody-reads-it')}${declared}`);
  });

  it('says that one entry can stand for several pairs only when one does', async () => {
    const folded = PERSON.PERSON_LATEST_FOLDED;
    expect(violations(folded, EVALUATION_DOCUMENT)).toEqual([]);
    expect(evaluationContradictsItself(folded)).toBe(false);
    const el = await latest(folded);
    expect(text(el, 'incomplete')).toBe(
      'The evaluation counts 22, and 18 entries are listed. One entry of G07 can stand for several pairs of groups. ' +
      'Others may be missing from this page, not from the evaluation.');
    TestBed.resetTestingModule();
    // The pair itself has no related object either, and an account of G06 neither.
    const cut = vary<EvaluationDocument>(PERSON.PERSON_LATEST_FOLDED, (d) => {
      d.notEvaluable = d.notEvaluable.filter((n) => n.related !== null || n.object.type !== 'hr.employee');
    });
    expect(cut.notEvaluable.some((n) => n.rule === 'G06' && n.related === null)).toBe(true);
    expect(cut.notEvaluable.some((n) => n.object.type === 'governance.incompatible-groups')).toBe(true);
    expect(text(await latest(cut), 'incomplete')).toBe(
      `${cut.notEvaluable.length} of ${cut.evaluation!.objectsNotEvaluable} are listed. The others are missing from this page, not from the evaluation.`);
  });

  it('is told for a group of a pair that accounts of nobody leave open, once and with their number', async () => {
    // Not a recorded answer: the entry as IncompatibleMembershipsTest expects it from the rules.
    const open = vary<EvaluationDocument>(PERSON.PERSON_LATEST_FOLDED, (d) => {
      d.notEvaluable = [
        ...d.notEvaluable.filter((n) => n.related !== null || n.object.type !== 'hr.employee'),
        {
          rule: 'G07', object: { source: 'hr', type: 'governance.incompatible-group', nativeId: 'ad/PAY' }, related: null,
          reasons: [{ code: 'association-not-settled', detail: 'accounts: 1' }, { code: 'premise-unknown', detail: 'accounts: 150' }],
        },
      ];
    });
    expect(violations(open, EVALUATION_DOCUMENT)).toEqual([]);
    const el = await latest(open);
    const row = rows(el, 'not-evaluable').at(-1)!;
    expect(flat(row.children[1])).toBe(
      'hr / governance.incompatible-groupad/PAY (a group of an incompatible pair in the declarations, not an object of this source: the reasons say how many accounts leave it open)');
    expect(flat(row)).toContain('accounts: 1');
    expect(flat(row)).toContain('It is not settled which person the account belongs to.');
    expect(flat(row)).toContain('accounts: 150');
    // It is one object, and does not stand for several pairs.
    expect(text(el, 'incomplete')).toBe(
      `${open.notEvaluable.length} of ${open.evaluation!.objectsNotEvaluable} are listed. The others are missing from this page, not from the evaluation.`);
  });
});

describe('The reasons about people', () => {
  it.each([
    ['held-by-a-person', 'It is settled which person the account belongs to.'],
    ['leads-to-a-person-unconfirmed', 'Its number is that of a person in the HR data. Nobody has confirmed that the account is theirs.'],
    ['declared-without-person', 'The account is declared as belonging to nobody.'],
    ['service-use-not-observed', 'Whether the account is used by a service was not observed.'],
    ['people-not-completely-read', 'The HR data were not read completely, so nobody can be called missing.'],
    ['accounts-not-completely-read', 'The accounts of this directory were not read completely.'],
    ['no-account-leads-to-a-person', 'No account of this directory leads to a person. The attribute that is read may be the wrong one.'],
    ['incompatible-group-not-current', 'A group of the pair was not observed now.'],
    ['account-not-current', "The observation of an account that may be the person's is not current."],
    ['not-in-both-groups', 'The person is not in both groups.'],
    ['pair-withdrawn', 'The pair is no longer in the declarations, so it is no longer judged. Nothing was read to say this.'],
    // Why an account is of nobody in particular: the words of the correlation, which both rules pass on.
    ['association-candidate', 'A rule suggests a person for the account. Nobody confirmed it.'],
    ['association-confirmed', 'A trusted rule leads the account to one person.'],
    ['association-not-applicable', 'This is not an account of a person.'],
    ['association-unsupported', 'No rule can say whose account this is.'],
    ['association-evidence-historical', 'The evidence about the holder is history: the account or the person is no longer observed.'],
    ['association-evidence-uncertain', 'The evidence about the holder has reservations.'],
    ['association-evidence-unknown', 'It is not known how old the evidence about the holder is.'],
    ['authoritative-source-identity-conflict', 'The HR data come from another system than before.'],
    ['principal-source-identity-conflict', 'The accounts come from another directory than before.'],
    ['authoritative-source-incomplete', 'The HR data were not read completely, so a person who is not in them may exist.'],
    ['candidate-rule', 'The rule that leads to the person only suggests: it confirms nothing.'],
    ['trusted-binding', 'A trusted rule leads the account to the person.'],
    ['trusted-binding-without-identifier', 'A trusted rule exists, but the account carries no identifier for it.'],
    ['current-claimant-present', 'Another account that is observed now carries the same identifier.'],
    ['retired-claimant-present', 'An account that is no longer observed carried the same identifier.'],
    ['rules-disagree', 'Two rules lead the account to different people.'],
    ['no-rule-enabled', 'No rule that reads the identifiers of the accounts is switched on.'],
    ['no-identifier-evidence', 'Nothing that is read can carry an identifier of a person here.'],
    ['no-authoritative-identity-source', 'No source of people is configured.'],
    ['not-associated-with-a-person', 'A group is not associated with a person.'],
  ])('explain %s', (code, words) => expect(reasonMeaning(code)).toBe(words));
});

describe('The contract of the answers about people', () => {
  const orphan = (d: FindingDocument) => d.finding.shown.detail as AccountWithoutPerson;
  const conflict = (d: FindingDocument) => d.finding.shown.detail as IncompatibleMembership;
  it.each<[string, FindingDocument, (d: FindingDocument) => void]>([
    ['an owner without its problem', PERSON.ORPHAN_NO_IDENTIFIER, (d) => (orphan(d).declaredOwner = { source: 'hr', type: 'hr.employee', nativeId: 'E1' })],
    ['a problem without its owner', PERSON.ORPHAN_OWNER_LEFT, (d) => (orphan(d).declaredOwner = null)],
    ['a problem of another kind', PERSON.ORPHAN_NO_IDENTIFIER, (d) => (orphan(d).problem = 'NOT_DECLARED')],
    ['one membership', PERSON.INCOMPATIBLE, (d) => conflict(d).memberships.pop()],
    ['three memberships', PERSON.INCOMPATIBLE, (d) => conflict(d).memberships.push(conflict(d).memberships[0])],
    ['a membership that is not confirmed', PERSON.INCOMPATIBLE, (d) => (conflict(d).memberships[0].outcome = 'UNKNOWN')],
    ['no name of the pair', PERSON.INCOMPATIBLE, (d) => delete (d.finding.shown.detail as Partial<IncompatibleMembership>).policy],
  ])('refuses %s', (_, document, change) => {
    expect(violations(document, FINDING_DOCUMENT)).toEqual([]);
    expect(violations(vary(document, change), FINDING_DOCUMENT)).toHaveLength(1);
  });
});
