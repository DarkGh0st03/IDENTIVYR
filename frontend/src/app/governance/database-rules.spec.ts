/* What a PostgreSQL server grants (G08), and an approved member who is not in the group (G04). */
import { TestBed } from '@angular/core/testing';
import { EVALUATION_DOCUMENT, FINDING_DOCUMENT, FINDING_PAGE, violations } from '../../testing/contract-schema';
import * as DB from '../../testing/governance-database-documents';
import { page } from '../../testing/governance-documents';
import { detail, latest, listing, text } from '../../testing/governance-pages';
import { all, open, q, rows, settle } from '../../testing/page-harness';
import { FINDINGS_URL, isFindingId } from './governance-api';
import { ApprovedMemberMissing, DatabaseGrant, DatabaseMembership, EvaluationDocument, FindingDocument, FindingPage } from './governance.models';
import { evaluationContradictsItself, isApproval, reasonMeaning } from './governance-text';
import { EVALUATIONS_URL, isPastEvaluationDocument } from './history-api';
import { PastEvaluationDocument } from './history.models';

const vary = <T extends object>(document: T, change: (d: T) => void) => {
  const d = structuredClone(document);
  change(d);
  return d;
};
const flat = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
const documents = Object.values(DB).filter((d): d is FindingDocument => 'finding' in d);
const WITHDRAWN = 'No longer approved, so no longer expected';
const membership = (d: FindingDocument) => d.finding.shown.detail as DatabaseMembership;
const grant = (d: FindingDocument) => d.finding.shown.detail as DatabaseGrant;

async function past(document: PastEvaluationDocument) {
  const { sequence } = document.evaluation;
  const p = await open(`/findings/evaluations/${sequence}`);
  p.http.expectOne((r) => r.url === `${EVALUATIONS_URL}/${sequence}`).flush(document);
  return settle(p.harness);
}

describe('Findings about what a PostgreSQL server grants', () => {
  it('have an address and a filter', async () => {
    expect(isFindingId(`G08:${'a'.repeat(64)}`)).toBe(true);
    const p = await open('/findings?rule=G08');
    p.http.expectOne((r) => r.url === FINDINGS_URL && r.params.get('rule') === 'G08');
  });

  it('are told in words in the list, each name once', async () => {
    const list = rows((await listing(DB.DB_OPEN)).el, 'findings');
    expect(new Set(list.map((r) => flat(r.children[1])))).toEqual(new Set([
      'The membership of the PostgreSQL role differs from what is approved: nobody approved it',
      'The membership of the PostgreSQL role differs from what is approved: it gives more than was approved',
      'The privileges on the PostgreSQL object differ from what is approved: nobody approved it',
      'The privileges on the PostgreSQL object differ from what is approved: it gives more than was approved',
      'An approved membership of a PostgreSQL role is not there as approved: a complete reading does not have it',
      'An approved membership of a PostgreSQL role is not there as approved: what is there does not cover all that was approved',
      'Approved privileges on a PostgreSQL object are not there as approved: a complete reading does not have it',
      'Approved privileges on a PostgreSQL object are not there as approved: what is there does not cover all that was approved',
    ].map((words) => `G08: PostgreSQL membership or privilege not as approved${words}`)));
    const objects = list.map((r) => flat(r.children[2]));
    DB.DB_OPEN.findings.forEach((f, i) => {
      expect(objects[i].split(f.name!).length - 1, f.name!).toBe(1);
      expect(objects[i].includes('not an observed object'), f.name!).toBe(f.object.type.startsWith('governance.'));
    });
  });

  it('are missing only together with what the rule does not judge, and only for this rule', async () => {
    const empty = (await listing(page([]), '/findings?rule=G08')).el;
    expect(text(empty, 'database-limits')).toContain('SELECT given on every column of a table, for example, gives no finding.');
    expect(q(empty, 'database-limits')!.querySelector('a')!.getAttribute('href')).toBe('/findings/evaluation');
    for (const [document, url] of [[page([]), '/findings?rule=G03'], [page([]), '/findings'], [page([DB.DB_GRANT.finding]), '/findings?rule=G08']] as const) {
      TestBed.resetTestingModule();
      expect(q((await listing(document, url)).el, 'database-limits'), url).toBeNull();
    }
  });

  it('have no correction, in any state', async () => {
    expect(new Set(documents.map((d) => d.finding.rule))).toEqual(new Set(['G04', 'G05', 'G08']));
    for (const document of documents) {
      expect(q((await detail(document)).el, 'correction')).toBeNull();
      TestBed.resetTestingModule();
    }
  });
});

describe('A membership of a PostgreSQL role', () => {
  it('that nobody approved shows the role, the member and what it lets do', async () => {
    const { el } = await detail(DB.DB_MEMBERSHIP);
    expect(text(el, 'statement')).toBe('The membership of the PostgreSQL role differs from what is approved: nobody approved it');
    expect(text(el, 'granted')).toBe('RoleownerMemberbob');
    expect(text(el, 'observed')).toBe('ObservedCan give the role to others (ADMIN)YesHas its privileges at once (INHERIT)YesCan become the role (SET)No');
    expect(text(el, 'approved')).toBe('ApprovedNothing: no approval names it.');
    expect(q(el, 'absence-not-shown')).toBeNull();
  });

  it('that gives more than was approved shows the two side by side', async () => {
    const { el } = await detail(DB.DB_MEMBERSHIP_MORE);
    expect(text(el, 'observed')).toContain('(ADMIN)Yes');
    expect(text(el, 'approved')).toContain('(ADMIN)NoHas its privileges at once (INHERIT)YesCan become the role (SET)Yes');
  });

  it('is one row, and another grantor can have given the same', async () => {
    for (const document of [DB.DB_MEMBERSHIP, DB.DB_GRANT]) {
      expect(text((await detail(document)).el, 'one-row')).toContain('look for the other before you conclude that the access ended');
      TestBed.resetTestingModule();
    }
    for (const document of [DB.DB_MEMBERSHIP_MISSING, DB.DB_GRANT_PARTIAL]) {
      expect(q((await detail(document)).el, 'one-row')).toBeNull();
      TestBed.resetTestingModule();
    }
  });

  it('that is approved and not there has nothing observed, and is told from one that is there in part', async () => {
    const missing = (await detail(DB.DB_MEMBERSHIP_MISSING)).el;
    expect(text(missing, 'observed')).toBe('ObservedNothing: the reading below is complete and does not have it.');
    expect(text(missing, 'granted')).toBe('RoleownerMemberann');
    expect(text(missing, 'approved')).toContain('(ADMIN)No');
    TestBed.resetTestingModule();
    const part = (await detail(DB.DB_MEMBERSHIP_PARTIAL)).el;
    expect(text(part, 'observed')).toContain('(INHERIT)YesCan become the role (SET)No');
    expect(text(part, 'approved')).toContain('(INHERIT)YesCan become the role (SET)Yes');
    expect(text(part, 'observed')).not.toContain('Nothing');
  });
});

describe('Privileges on a PostgreSQL object', () => {
  it('show the object with where it is, the grantee, and what can be given to others', async () => {
    const { el } = await detail(DB.DB_GRANT);
    expect(text(el, 'granted')).toBe('Objectrelation ordersSchemasalesDatabaseshopGrantee role bob');
    expect(text(el, 'observed')).toBe('ObservedPrivilegesINSERT, SELECTOf these, it can give to othersINSERT');
    expect(text(el, 'approved')).toBe('ApprovedNothing: no approval names it.');
  });

  it('given to everybody are never shown as given to a role, and a schema or database only where it is', async () => {
    const everybody = (await detail(DB.DB_GRANT_PUBLIC)).el;
    expect(text(everybody, 'granted')).toBe('Objectschema salesDatabaseshopGranteeevery role of the server (PUBLIC)');
    TestBed.resetTestingModule();
    expect(text((await detail(DB.DB_GRANT_PARTIAL)).el, 'granted')).toBe('Objectdatabase shopGranteeevery role of the server (PUBLIC)');
  });

  it('that are more, less or not there show both states', async () => {
    const more = (await detail(DB.DB_GRANT_MORE)).el;
    expect([text(more, 'observed'), text(more, 'approved')]).toEqual([
      'ObservedPrivilegesDELETE, SELECTOf these, it can give to othersNone', 'ApprovedPrivilegesSELECTOf these, it can give to othersNone']);
    TestBed.resetTestingModule();
    const part = (await detail(DB.DB_GRANT_PARTIAL)).el;
    expect([text(part, 'observed'), text(part, 'approved')]).toEqual([
      'ObservedPrivilegesCONNECTOf these, it can give to othersNone', 'ApprovedPrivilegesCREATEOf these, it can give to othersNone']);
    TestBed.resetTestingModule();
    expect(text((await detail(DB.DB_GRANT_MISSING)).el, 'observed')).toBe('ObservedNothing: the reading below is complete and does not have it.');
  });

  it('keep hostile names visible, whichever they are', async () => {
    const bad = (name: string) => `${name}\u202E<b>`;
    const seen = (name: string) => `${name}‹U+202E›<b>`;
    const d = vary(DB.DB_GRANT_MORE, (c) => {
      Object.assign(grant(c), {
        on: { kind: bad('kind'), database: bad('database'), schema: bad('schema'), name: bad('name') }, grantee: { public: false, role: bad('role') },
        observed: { privileges: [bad('has')], grantable: [bad('gives')] }, approved: { privileges: [bad('may')], grantable: [] },
      });
    });
    const shown = text((await detail(d)).el, 'shown');
    ['kind', 'database', 'schema', 'name', 'role', 'has', 'gives', 'may'].forEach((n) => expect(shown).toContain(seen(n)));
    TestBed.resetTestingModule();
    const m = text((await detail(vary(DB.DB_MEMBERSHIP, (c) => Object.assign(membership(c), { role: bad('role'), member: bad('member') })))).el, 'granted');
    expect(m).toBe(`Role${seen('role')}Member${seen('member')}`);
    expect([shown, m].join('')).not.toContain('\u202E');
  });
});

describe('An approval that is not satisfied', () => {
  it('is known by the type of its object', () => {
    expect(['governance.approved-member', 'governance.approved-role-binding', 'governance.incompatible-groups', 'pg.membership'].map(isApproval))
      .toEqual([true, true, false, false]);
  });

  const MISSING: [string, FindingDocument][] = [['membership', DB.DB_MEMBERSHIP_MISSING], ['grant', DB.DB_GRANT_MISSING], ['part of a grant', DB.DB_GRANT_PARTIAL],
    ['member', DB.MEMBER_MISSING]];
  const spoil: [string, (d: FindingDocument) => void][] = [
    ['no reading', (d) => (d.finding.shown.coverage = [])],
    ['a reading with a problem', (d) => (d.finding.shown.coverage[0].blocking = [{ code: 'coverage-partial', detail: '' }])],
    ['a reading that never ran', (d) => (d.finding.shown.coverage[0].runId = null)],
  ];
  it.each(MISSING.flatMap(([name, document]) => spoil.map(([how, change]) => [name, how, document, change] as const)))(
    'is not called missing (%s) with %s', async (_, __, document, change) => {
      expect(q((await detail(document)).el, 'absence-not-shown')).toBeNull();
      TestBed.resetTestingModule();
      const { el } = await detail(vary(document, change));
      expect(text(el, 'absence-not-shown')).toMatch(/shows no complete reading without problems. Do not take (it|anything) as missing\./);
      expect(text(el, 'shown')).not.toMatch(/Nothing: the reading|is not in it/);
    });

  it('is closed as no longer approved when it was withdrawn, and not as out of the perimeter', async () => {
    for (const document of [DB.DB_GRANT_WITHDRAWN, DB.MEMBER_WITHDRAWN]) {
      const { el } = await detail(document);
      expect(text(el, 'state')).toBe(`Closed. ${WITHDRAWN}.`);
      expect(el.textContent).not.toContain('perimeter');
      TestBed.resetTestingModule();
    }
    expect(text((await detail(DB.DB_MEMBERSHIP_GONE)).el, 'state')).toContain('it may still exist');
    TestBed.resetTestingModule();
    expect(text((await detail(DB.DB_MEMBERSHIP_CAME)).el, 'state')).toBe('Closed. Observed as compliant.');
  });
});

describe('Another owner', () => {
  it('leaves the finding open, and the page says why it was not judged', async () => {
    const { el } = await detail(DB.DB_GRANT_OWNED);
    expect(text(el, 'state')).toContain('Open. Could not be verified again');
    expect(text(el, 'latest')).toContain(
      'The role owns the object, so these are its own privileges and not a grant. Whether it should own the object is not judged.');
  });
});

describe('An approved member who is not in the group', () => {
  it('shows the account and the group, and how it looked for the membership', async () => {
    const { el } = await detail(DB.MEMBER_MISSING);
    const { member, group } = DB.MEMBER_MISSING.finding.shown.detail as ApprovedMemberMissing;
    expect(text(el, 'statement')).toBe('An approved member is not in the group: a complete reading does not have it');
    expect(text(el, 'shown')).toContain(
      `${member.source} / ad.user${member.nativeId} is approved for the group ${group.source} / ad.group${group.nativeId}, and is not in it: not directly`);
    expect(all(el, '[data-testid="shown"] a[href*="/principals/detail"]').length).toBeGreaterThanOrEqual(2);
    expect(text(el, 'finding')).toContain(`(an approval in the declarations, not an observed object)for ${group.source} / ad.group`);
  });

  it('is told from a member who is not admitted, in the list too', async () => {
    const list = rows((await listing(page([DB.MEMBER_MISSING.finding]))).el, 'findings').map(flat);
    expect(list[0]).toContain('G04: Privileged group whose members are not as approvedAn approved member is not in the group');
    expect(list[0]).not.toMatch(/\bin ad-/);
  });
});

describe('What the evaluation could not judge of a server', () => {
  const entries = (el: HTMLElement) => rows(el, 'not-evaluable').map((r) => flat(r.children[1]));

  it('is counted in full when an entry stands for several', async () => {
    const d = DB.DB_LATEST_PARTIAL;
    expect(evaluationContradictsItself(d)).toBe(false);
    const el = await latest(d);
    expect(text(el, 'folded')).toBe('The 5 entries listed stand for all 19 objects.');
    expect(q(el, 'incomplete')).toBeNull();
    d.notEvaluable.forEach((n, i) => {
      const more = `and ${(n.count ?? 1) - 1} more of this source, with the same type and the same reasons: only the first is named.`;
      expect(entries(el)[i].includes('only the first is named')).toBe(n.count !== undefined);
      if (n.count !== undefined) expect(entries(el)[i]).toContain(more);
    });
    TestBed.resetTestingModule();
    const whole = await latest(DB.MEMBER_LATEST);
    expect(q(whole, 'folded') ?? q(whole, 'incomplete')).toBeNull();
  });

  it('says how many objects are missing from the list, also beside an entry of G07', async () => {
    const cut = vary<EvaluationDocument>(DB.DB_LATEST_PARTIAL, (d) => d.notEvaluable.splice(1, 1));
    expect(text(await latest(cut), 'incomplete')).toBe(
      'The 4 entries listed stand for 12 of 19 objects. The others are missing from this page, not from the evaluation.');
    TestBed.resetTestingModule();
    const both = vary<EvaluationDocument>(cut, (d) =>
      d.notEvaluable.push({ rule: 'G07', object: { source: 'hr', type: 'hr.employee', nativeId: 'E1' }, related: null, reasons: [] }));
    expect(text(await latest(both), 'incomplete')).toBe(
      'The evaluation counts 19, and 5 entries are listed, which stand for at least 13. One entry of G07 can stand for several pairs of groups. ' +
      'Others may be missing from this page, not from the evaluation.');
  });

  it.each<[string, (d: EvaluationDocument) => void]>([
    ['more objects than were counted', (d) => (d.notEvaluable[1].count = 8)],
    ['an entry that stands for none', (d) => (d.notEvaluable[1].count = 0)],
    ['an entry that says it stands for itself', (d) => (d.notEvaluable[1].count = 1)],
    ['a complete list that is shorter', (d) => (d.notEvaluableComplete = true)],
  ])('is not trusted with %s', async (_, change) => {
    const d = vary<EvaluationDocument>(DB.DB_LATEST_PARTIAL, change);
    expect(evaluationContradictsItself(d)).toBe(true);
    expect(q(await latest(d), 'doubtful')).not.toBeNull();
  });

  it('comes with what the rule never sees, only where the rule ran', async () => {
    expect(text(await latest(DB.DB_LATEST), 'database-limits')).toBe(
      'G08 judges role memberships, and privileges on databases, schemas and relations. It does not see privileges on single columns, on functions ' +
      'or on types, default privileges, who owns an object, or the attributes of a role. SELECT given on every column of a table gives no finding.');
    TestBed.resetTestingModule();
    const el = await latest(DB.MEMBER_LATEST);
    expect(q(el, 'database-limits')).toBeNull();
    expect(flat(el)).toContain('So does G04 for a group whose members are listed in full, and G08.');
  });

  it('does not count a withdrawn approval as something that was not read', async () => {
    const { controls } = DB.MEMBER_PAST_WITHDRAWN;
    const row = controls.findIndex((c) => c.rule === 'G04');
    expect(controls[row].outcomes['ABSENT']).toBe(1);
    expect(flat(rows(await past(DB.MEMBER_PAST_WITHDRAWN), 'controls')[row])).toContain('No longer read, or withdrawn: 1');
  });

  it('names an approval for what it is', async () => {
    const own = entries(await latest(DB.DB_LATEST_PARTIAL));
    expect(own.filter((o) => o.includes('not an observed object'))).toHaveLength(4);
    TestBed.resetTestingModule();
    const members = entries(await latest(DB.MEMBER_LATEST));
    expect(members.filter((o) => o.includes('governance.approved-member') && o.includes('not an observed object'))).toHaveLength(1);
  });
});

describe('An evaluation of before, with these findings', () => {
  it('is read, and names each object once', async () => {
    const cells = rows(await past(DB.DB_PAST), 'recorded-events').map((r) => [flat(r.children[1]), flat(r.children[2])]);
    expect(cells).toHaveLength(DB.DB_PAST.events.length);
    DB.DB_PAST.events.forEach((e, i) => {
      if (e.detail?.name) expect(cells[i][0].split(e.detail.name).length - 1, e.detail.name).toBe(1);
      expect(cells[i][1].includes(WITHDRAWN)).toBe(e.object.type.startsWith('governance.approved-') && e.change === 'CLOSED_ABSENT');
    });
    expect(cells.filter((c) => c[1].includes(WITHDRAWN))).toHaveLength(1);
    expect(cells.some((c) => c[1].includes('it may still exist'))).toBe(true);
  });

  it('names the group of an approved member while it has it, and does not say that it is in it', async () => {
    const rowOf = async (d: PastEvaluationDocument) => {
      const i = d.events.findIndex((e) => e.object.type === 'governance.approved-member');
      return flat(rows(await past(d), 'recorded-events')[i].children[1]);
    };
    expect(await rowOf(DB.MEMBER_PAST)).toMatch(/not an observed object\)for ad-6-446jo \/ ad\.group/);
    TestBed.resetTestingModule();
    const closed = await rowOf(DB.MEMBER_PAST_WITHDRAWN);
    expect(closed).toContain('admins/ad.user/');
    expect(closed).not.toContain('does not name the group');
  });

  it.each<[string, (d: PastEvaluationDocument) => void]>([
    ['a missing member without its group', (d) => delete d.events.find((e) => e.detail?.kind === 'approved-member-missing')!.detail!.group],
    ['a name that is no text', (d) => (d.events.find((e) => e.detail)!.detail!.name = 7 as never)],
  ])('is refused with %s', (_, change) => {
    const [at, count] = [DB.MEMBER_PAST.evaluation.sequence, 0];
    expect(isPastEvaluationDocument(DB.MEMBER_PAST, at, count)).toBe(true);
    expect(isPastEvaluationDocument(vary(DB.MEMBER_PAST, change), at, count)).toBe(false);
  });
});

describe('The reasons about PostgreSQL and approved members', () => {
  it.each([
    ['built-in-default', 'It is what the server itself gives everybody on a new database.'],
    ['grant-not-resolved', 'A grant whose object or grantee is not known could be this one.'],
    ['grantor-or-owner-not-observed', 'Who gave this, or who owns the object, was not observed.'],
    ['is-a-member', 'It is a member of the group, directly or through other groups.'],
    ['member-not-current', 'The observation of the member is not current.'],
    ['membership-not-resolved', 'A membership whose role or member is not known could be this one.'],
    ['object-name-not-observed', 'The name of an object in the same place was not observed: it could be this one.'],
    ['object-not-current', 'The observation of the PostgreSQL object is not current.'],
    ['owner-not-observed', 'Who owns the PostgreSQL object was not observed.'],
    ['privilege-not-recognized', 'It gives a privilege that this rule does not know, and that nobody can approve yet.'],
    ['reference-not-current', 'What the row of the server refers to was not read together with it.'],
    ['role-not-current', 'The observation of a PostgreSQL role is not current.'],
  ])('explain %s', (code, words) => expect(reasonMeaning(code)).toBe(words));

  it('are all explained in the recorded answers', () => {
    const codes = [...JSON.stringify(DB).matchAll(/"code":"([^"]+)"/g)].map((m) => m[1]);
    expect(new Set(codes).size).toBeGreaterThan(10);
    expect([...new Set(codes)].filter((c) => reasonMeaning(c) === null)).toEqual([]);
  });
});

describe('The contract of these answers', () => {
  it('is that of every recorded one', () => {
    for (const [name, d] of Object.entries(DB)) {
      const schema = 'finding' in d ? FINDING_DOCUMENT : 'findings' in d ? FINDING_PAGE : 'events' in d ? null : EVALUATION_DOCUMENT;
      if (schema !== null) expect(violations(d as FindingPage, schema), name).toEqual([]);
    }
  });

  it.each<[string, FindingDocument, (d: FindingDocument) => void]>([
    ['an approval of what nobody approved', DB.DB_MEMBERSHIP, (d) => (membership(d).approved = membership(d).observed)],
    ['no approval of what is more', DB.DB_GRANT_MORE, (d) => (grant(d).approved = null)],
    ['a missing one without its approval', DB.DB_GRANT_MISSING, (d) => (grant(d).approved = null)],
    ['a problem of the other side', DB.DB_MEMBERSHIP_MISSING, (d) => (membership(d).problem = 'NOT_APPROVED')],
    ['everybody with a name', DB.DB_GRANT_PUBLIC, (d) => (grant(d).grantee.role = 'public')],
    ['a role without a name', DB.DB_GRANT, (d) => (grant(d).grantee.role = null)],
    ['a grantable privilege that is not there', DB.DB_GRANT, (d) => grant(d).observed.grantable.push('DELETE')],
    ['an object of another kind', DB.DB_GRANT, (d) => (grant(d).on.kind = 'function')],
    ['a member without the group', DB.MEMBER_MISSING, (d) => delete (d.finding.shown.detail as Partial<ApprovedMemberMissing>).group],
  ])('refuses %s', (_, document, change) => {
    expect(violations(vary(document, change), FINDING_DOCUMENT)).toHaveLength(1);
  });

  it.each<[string, (d: EvaluationDocument) => void]>([
    ['a count of one', (d) => (d.notEvaluable[1].count = 1)],
    ['a count of another rule', (d) => (d.notEvaluable[1].rule = 'G03')],
  ])('refuses %s', (_, change) => {
    expect(violations(vary<EvaluationDocument>(DB.DB_LATEST_PARTIAL, change), EVALUATION_DOCUMENT)).toHaveLength(1);
  });
});
