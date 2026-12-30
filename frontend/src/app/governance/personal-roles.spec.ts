/* A PostgreSQL role that the declarations give to a person who is not there (G02). */
import { TestBed } from '@angular/core/testing';
import { EVALUATION_DOCUMENT, FINDING_DOCUMENT, FINDING_PAGE, violations } from '../../testing/contract-schema';
import { page } from '../../testing/governance-documents';
import { detail, latest, listing, text } from '../../testing/governance-pages';
import * as PERSON from '../../testing/governance-person-documents';
import * as ROLE from '../../testing/governance-role-documents';
import { open, q, rows, settle } from '../../testing/page-harness';
import { FindingDocument, PersonalRoleWithoutPerson } from './governance.models';
import { problemText, titleText } from './governance-text';
import { EVALUATIONS_URL } from './history-api';
import { PastEvaluationDocument } from './history.models';

const KIND = 'personal-role-without-person';
const TITLE = 'G02: Role of a person who is not there';
const OWNERLESS = 'G02: Identity without a valid owner';
const STATEMENT = 'A PostgreSQL role is declared to be of a person who is not there';
const LEFT = 'the person left, and the role can still log in';
const GONE = 'the person is no longer in the HR data';
const UNKNOWN = 'the HR data never had this employee number';

const vary = <T extends object>(document: T, change: (d: T) => void) => {
  const d = structuredClone(document);
  change(d);
  return d;
};
const flat = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
const documents = Object.values(ROLE).filter((d): d is FindingDocument => 'finding' in d);
const role = (d: FindingDocument) => d.finding.shown.detail as PersonalRoleWithoutPerson;

async function past(document: PastEvaluationDocument) {
  const { sequence } = document.evaluation;
  const p = await open(`/findings/evaluations/${sequence}`);
  p.http.expectOne((r) => r.url === `${EVALUATIONS_URL}/${sequence}`).flush(document);
  return settle(p.harness);
}

describe('The recorded answers about the roles of people', () => {
  it('have the shape of the contract', () => {
    expect(documents).toHaveLength(11);
    for (const [name, d] of Object.entries(ROLE)) {
      if ('finding' in d) expect(violations(d, FINDING_DOCUMENT), name).toEqual([]);
      else if ('findings' in d) expect(violations(d, FINDING_PAGE), name).toEqual([]);
      else if (!('events' in d)) expect(violations(d, EVALUATION_DOCUMENT), name).toEqual([]);
    }
  });

  it('always name the person, and only a problem that the console has words for', () => {
    expect(new Set(documents.map((d) => role(d).kind))).toEqual(new Set([KIND]));
    expect(new Set(documents.map((d) => role(d).problem))).toEqual(new Set(['PERSON_TERMINATED', 'PERSON_NO_LONGER_IN_HR', 'UNKNOWN_PERSON']));
    const refused = (change: (d: PersonalRoleWithoutPerson) => void) => violations(vary(ROLE.ROLE_LEFT, (d) => change(role(d))), FINDING_DOCUMENT).length;
    expect(refused((d) => (d.declaredPerson = null as never))).toBeGreaterThan(0);
    expect(refused((d) => (d.problem = 'NOT_DECLARED'))).toBeGreaterThan(0);
  });
});

describe('The list of findings', () => {
  it('tells each role of a person in words of its own, beside the roles that nobody owns', async () => {
    const cells = rows((await listing(ROLE.ROLE_OPEN)).el, 'findings').map((r) => flat(r.children[1]));
    expect(cells.filter((c) => c.startsWith(TITLE)).sort()).toEqual([GONE, GONE, LEFT, UNKNOWN].sort().map((why) => `${TITLE}${STATEMENT}: ${why}`).sort());
    expect(cells.filter((c) => !c.startsWith(TITLE))).toEqual([`${OWNERLESS}No valid owner: no owner is declared`, `${OWNERLESS}No valid owner: no owner is declared`]);
  });

  it('keeps the words of the same problems for an account and for an owner', async () => {
    const cells = rows((await listing(PERSON.PERSON_OPEN)).el, 'findings').map((r) => flat(r.children[1]));
    expect(cells.some((c) => c.endsWith(': its employee number is not in the HR data'))).toBe(true);
    expect(cells.some((c) => c.endsWith(': the person it leads to is no longer in the HR data'))).toBe(true);
    for (const kind of ['no-valid-owner', 'account-without-person']) {
      for (const problem of ['PERSON_TERMINATED', 'PERSON_NO_LONGER_IN_HR', 'UNKNOWN_PERSON']) {
        expect([LEFT, GONE, UNKNOWN]).not.toContain(problemText(kind, problem));
      }
    }
    expect(titleText('G02', 'no-valid-owner')).toBe('Identity without a valid owner');
    expect(titleText('G02', undefined)).toBe('Identity without a valid owner');
  });

  it('shows a problem it does not know as it is', async () => {
    // The second has words, but for an owner: said of a role, they would be wrong.
    for (const problem of ['NEW_PROBLEM', 'NOT_DECLARED']) {
      const odd = vary(ROLE.ROLE_LEFT, (d) => (d.finding.problem = problem)).finding;
      expect(flat(rows((await listing(page([odd]))).el, 'findings')[0].children[1])).toBe(`${TITLE}${STATEMENT}: ${problem}`);
      TestBed.resetTestingModule();
    }
  });

  it('shows open and closed ones with the same title', async () => {
    const cells = rows((await listing(ROLE.ROLE_CLOSED, '/findings?state=all')).el, 'findings').map((r) => flat(r.children[1]));
    expect(cells.length).toBeGreaterThan(0);
    expect(cells.filter((c) => c.startsWith(TITLE))).toHaveLength(ROLE.ROLE_CLOSED.findings.filter((f) => f.kind === KIND).length);
  });
});

describe('The page of a role of a person', () => {
  const CORRECT_NUMBER = 'Whoever writes the declarations can correct the employee number. If it is right, the person is missing from the HR data.';
  const TAKE_AWAY = 'If the role is theirs, whoever administers the server can take its login away. If the declarations name the wrong person, they are to be corrected.';
  const MAY_HAVE_LEFT = 'The person may have left: then whoever administers the server can take the login of the role away. '
    + 'If the person is still there, the HR data are to be corrected.';
  const NOT_A_WAY_OUT = 'To declare the role without a person would close the finding, and nobody would lose the access.';

  it.each<[string, FindingDocument, string, string]>([
    ['left', ROLE.ROLE_LEFT, LEFT, TAKE_AWAY],
    ['is no longer in HR, whose last record said that they had left', ROLE.ROLE_GONE_A, GONE, TAKE_AWAY],
    ['is no longer in HR, last seen at work', ROLE.ROLE_GONE_B, GONE, MAY_HAVE_LEFT],
    ['was never in HR', ROLE.ROLE_UNKNOWN, UNKNOWN, CORRECT_NUMBER],
    ['left, of a role that had no owner before', ROLE.ROLE_CHANGED, LEFT, TAKE_AWAY],
  ])('says what is wrong and who can act when the person %s', async (_, document, why, act) => {
    const { el } = await detail(document);
    expect(flat(el.querySelector('h2'))).toBe(TITLE);
    expect(text(el, 'statement')).toBe(`${STATEMENT}: ${why}`);
    expect(text(el, 'what-to-do')).toBe(`${act} ${NOT_A_WAY_OUT}`);
    expect(q(el, 'person-no-longer-named')).toBeNull();
  });

  it('names the person whom the declarations name, says that nobody verified it, and that no login was tried', async () => {
    const { el } = await detail(ROLE.ROLE_LEFT);
    const { source, type, nativeId } = role(ROLE.ROLE_LEFT).declaredPerson;
    expect(text(el, 'declared-person')).toBe(`The declarations say that this role is of ${source} / ${type}${nativeId}. Nobody verified it. `
      + 'The role is allowed to log in: that somebody can enter was not tried.');
  });

  it('says what the last HR record said only when it is gone and said that the person had left', async () => {
    const LAST = 'The last HR record of the person, which is no longer there, said that they had left.';
    for (const document of documents) {
      const told = text((await detail(document)).el, 'declared-person').includes(LAST);
      expect(told).toBe(document === ROLE.ROLE_GONE_A || document === ROLE.ROLE_CLOSED_A);
      TestBed.resetTestingModule();
    }
    const elsewhere = vary(ROLE.ROLE_GONE_B, (d) => (d.finding.shown.evidence[0].values['employment'] = 'terminated'));
    expect(text((await detail(elsewhere)).el, 'declared-person')).not.toContain(LAST);
  });

  it('is the only one that says so', async () => {
    const owner = ROLE.ROLE_OPEN.findings.find((f) => f.kind === 'no-valid-owner')!;
    const document = vary(ROLE.ROLE_LEFT, (d) => {
      Object.assign(d.finding, { kind: owner.kind, problem: owner.problem });
      d.finding.shown.detail = { kind: 'no-valid-owner', problem: 'NOT_DECLARED', declaredOwner: null };
    });
    const { el } = await detail(document);
    expect(flat(el.querySelector('h2'))).toBe(OWNERLESS);
    for (const id of ['declared-person', 'what-to-do', 'person-no-longer-named']) expect(q(el, id), id).toBeNull();
  });

  it('offers no correction, in any state', async () => {
    for (const document of documents) {
      expect(q((await detail(document)).el, 'correction')).toBeNull();
      TestBed.resetTestingModule();
    }
  });

  it('shows text from the sources as text', async () => {
    const hostile = '<img src=x onerror=alert(1)>\u202eE2';
    const { el } = await detail(vary(ROLE.ROLE_LEFT, (d) => (role(d).declaredPerson.nativeId = hostile)));
    expect(el.querySelector('img')).toBeNull();
    expect(text(el, 'declared-person')).toContain('<img src=x onerror=alert(1)>');
    expect(text(el, 'declared-person')).not.toContain('\u202e');
  });
});

describe('A role of a person that was closed', () => {
  it('is not called solved when the declarations only stopped naming the person', async () => {
    const { el } = await detail(ROLE.ROLE_WITHOUT_PERSON);
    expect(text(el, 'person-no-longer-named')).toBe(
      'Closed because the declarations no longer name the person. This does not say that anybody lost the access.');
    expect(q(el, 'what-to-do')).toBeNull();
    expect(q(el, 'declared-person')).not.toBeNull();
  });

  it.each<[string, FindingDocument, string]>([
    ['the role cannot log in', ROLE.ROLE_CLOSED_A, 'The role cannot log in itself. A member may still be able to take it.'],
    ['the person is back', ROLE.ROLE_CLOSED_B, 'The person whom the declarations name now for the role is employed.'],
    ['another person is named', ROLE.ROLE_OTHER_PERSON, 'The person whom the declarations name now for the role is employed.'],
  ])('says why when %s, and nothing about the declarations', async (_, document, why) => {
    const { el } = await detail(document);
    expect(flat(el)).toContain(why);
    expect(q(el, 'person-no-longer-named')).toBeNull();
    expect(q(el, 'what-to-do')).toBeNull();
  });

  it('is not said of one that is open, nor of another kind', async () => {
    const open = vary(ROLE.ROLE_WITHOUT_PERSON, (d) => (d.finding.state = 'OPEN'));
    expect(q((await detail(open)).el, 'person-no-longer-named')).toBeNull();
    TestBed.resetTestingModule();
    const other = vary(ROLE.ROLE_WITHOUT_PERSON, (d) => {
      Object.assign(d.finding, { kind: 'no-valid-owner', problem: 'NOT_DECLARED' });
      d.finding.shown.detail = { kind: 'no-valid-owner', problem: 'NOT_DECLARED', declaredOwner: null };
    });
    expect(q((await detail(other)).el, 'person-no-longer-named')).toBeNull();
  });
});

describe('A role of a person that could not be verified again', () => {
  it.each<[string, FindingDocument, string]>([
    ['the HR record is not observed now', ROLE.ROLE_NOT_VERIFIABLE, 'The HR record of the person is not current.'],
    ['the HR data hold nobody', ROLE.ROLE_NOBODY_IN_HR, 'The HR data were read and hold nobody, so nobody is called missing.'],
  ])('stays open and says why when %s', async (_, document, why) => {
    const { el } = await detail(document);
    expect(flat(el)).toContain('Why it could not be verified again');
    expect(flat(el)).toContain(why);
    expect(q(el, 'what-to-do')).not.toBeNull();
  });

  it('is counted in the latest evaluation, with a reason in words', async () => {
    expect(flat(await latest(ROLE.ROLE_EMPTY_LATEST))).toContain('The HR data were read and hold nobody, so nobody is called missing.');
    TestBed.resetTestingModule();
    expect(flat(await latest(ROLE.ROLE_PARTIAL_LATEST))).toContain('The HR record of the person is not current.');
  });
});

describe('An evaluation of before, with roles of people', () => {
  it('has the same title and words as the list', async () => {
    const events = rows(await past(ROLE.ROLE_OPEN_PAST), 'recorded-events').map(flat);
    expect(events.filter((e) => e.includes(TITLE) && e.includes(STATEMENT))).toHaveLength(4);
    for (const [why, times] of [[LEFT, 1], [GONE, 2], [UNKNOWN, 1]] as const) {
      expect(events.filter((e) => e.includes(`${STATEMENT}: ${why}`)), why).toHaveLength(times);
    }
    expect(events.filter((e) => e.includes(OWNERLESS) && e.includes('No valid owner: no owner is declared'))).toHaveLength(2);
  });

  it('gives the title of the rule to what it closed, because the record has no kind', async () => {
    const at = ROLE.ROLE_CLOSED_PAST.events.map((e, i) => ({ e, i })).filter(({ e }) => e.rule === 'G02' && e.change === 'CLOSED_COMPLIANT');
    expect(at.length).toBeGreaterThan(0);
    const list = rows(await past(ROLE.ROLE_CLOSED_PAST), 'recorded-events').map(flat);
    for (const { i } of at) expect(list[i]).toContain(OWNERLESS);
  });
});
