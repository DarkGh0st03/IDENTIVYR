/*
 * What a PostgreSQL role reaches, which groups a principal of a directory is in, and whom an identity could become (FR-048, FR-049, UIR-006), on
 * the access page through the real router, interceptor and HTTP testing backend, on answers of the core (src/testing/list-documents.ts).
 */
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { ACCESS_CAPABILITIES, ACCESS_REFUSAL, ACCOUNT_STEPS, MEMBERSHIP_REACH, ROLE_REACH, ROLE_STEPS, Schema, violations } from '../../testing/contract-schema';
import { LEAVER_DOCUMENT } from '../../testing/governance-documents';
import { ROLE_LEFT } from '../../testing/governance-role-documents';
import { K8S_REF, PG_ROLE, principal, principalDetail, ref, references } from '../../testing/identity-fixtures';
import * as documents from '../../testing/list-documents';
import { all, carriesOverride, open, overridden, q, settle } from '../../testing/page-harness';
import { PRINCIPAL_DETAIL_URL } from '../identity/identity-api';
import { PrincipalRecord } from '../identity/identity.models';
import { ACCESS_CAPABILITIES_URL, ACCESS_EVALUATIONS_URL, REACH_EVALUATIONS_URL, STEPS_URL } from './access-api';
import { AccessCapabilities } from './access.models';
import { AccessHandover } from './access-handover';
import { isMembershipReach, isRoleReach, isSteps } from './lists-api';
import { identityQuestion } from './lists-prepare';
import { ruleText, byText, stepName, typeText } from './lists-text';
import { AccountStepsEvaluation, MembershipReachEvaluation, RoleReachEvaluation, RoleStepsEvaluation, StepsEvaluation } from './lists.models';

const d = documents;
type List = RoleReachEvaluation | MembershipReachEvaluation | AccountStepsEvaluation | RoleStepsEvaluation;
const everyOf = <T extends List>(format: string, domain?: string) =>
  Object.entries(documents).filter(([, v]) => 'question' in v && (v as List).format === format && (!domain || (v as List).question.domain === domain)) as unknown as [string, T][];
const ROLES = everyOf<RoleReachEvaluation>('role-reach-evaluation/1');
const GROUPS = everyOf<MembershipReachEvaluation>('membership-reach-evaluation/1');
const ACCOUNT = everyOf<AccountStepsEvaluation>('access-steps-evaluation/1', 'kubernetes-rbac');
const ROLE = everyOf<RoleStepsEvaluation>('access-steps-evaluation/1', 'postgresql-privileges');
const EVERY: [string, List, Schema, string][] = [
  ...ROLES.map(([n, v]) => [n, v, ROLE_REACH, 'role-answer'] as [string, List, Schema, string]),
  ...GROUPS.map(([n, v]) => [n, v, MEMBERSHIP_REACH, 'membership-answer'] as [string, List, Schema, string]),
  ...ACCOUNT.map(([n, v]) => [n, v, ACCOUNT_STEPS, 'steps-answer'] as [string, List, Schema, string]),
  ...ROLE.map(([n, v]) => [n, v, ROLE_STEPS, 'steps-answer'] as [string, List, Schema, string]),
];

/** The text as it is read: what is a block or an item of a list stands apart from its neighbours. */
const read = (node: Node): string =>
  node.nodeType === Node.TEXT_NODE ? (node.textContent ?? '') : [...node.childNodes].map(read).join('').replace(/^|$/g, /^(LI|UL|DL|DT|DD|P|DIV|H\d|BUTTON|SUMMARY)$/.test(node.nodeName) ? ' ' : '');
const words = (el: Element | null | undefined) => (el ? read(el) : '').replace(/\s+/g, ' ').trim();
const text = (el: HTMLElement, id: string) => words(q(el, id));
const click = (el: Element, id: string) => (el.querySelector(`[data-testid="${id}"]`) as HTMLElement).click();
const value = (el: HTMLElement, id: string) => (q(el, id) as HTMLInputElement | null)?.value;
const lines = (el: HTMLElement) => all(el, '[data-testid="line"]') as HTMLElement[];
const before = (a: Element | null, b: Element | null) => Boolean(a && b && a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

function type(el: HTMLElement, id: string, to: string): void {
  const field = q(el, id) as HTMLInputElement;
  field.value = to;
  field.dispatchEvent(new Event(field.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
}

/** The core that gave the documents, with their sources. */
const CAPABILITIES: AccessCapabilities = {
  ...d.LIST_CAPABILITIES,
  domains: d.LIST_CAPABILITIES.domains.map((x) => ({
    ...x, sources: [...new Set([...x.sources, ...EVERY.filter(([, v]) => v.question.domain === x.domain).map(([, v]) => v.question.source)])],
  })),
};

async function dress(page: Awaited<ReturnType<typeof open>>, capabilities: AccessCapabilities | null) {
  if (capabilities !== null) {
    page.http.expectOne({ url: ACCESS_CAPABILITIES_URL, method: 'GET' }).flush(capabilities);
  }
  const render = () => {
    TestBed.tick();
    page.harness.detectChanges();
  };
  return { ...page, el: await settle(page.harness), render };
}
const ready = async (capabilities: AccessCapabilities = CAPABILITIES) => {
  TestBed.resetTestingModule();
  return dress(await open('/access'), capabilities);
};

const steps = (v: { question: { format: string } }) => v.question.format === 'access-steps-question/1';

/** The page with the question that a document answers, sent. */
async function asked({ question }: Pick<List, 'question'>, capabilities?: AccessCapabilities) {
  const page = await ready(capabilities);
  type(page.el, 'domain', question.domain);
  page.render();
  click(page.el, steps({ question }) ? 'ask-steps' : 'ask-reach');
  page.render();
  const { subject } = question;
  const [namespace, name] = subject.kind === 'user' ? subject.name.split(':').slice(2) : [];
  const fields: [string, string][] = [
    ['source', question.source],
    ...(subject.kind === 'user' ? [['account-namespace', namespace], ['account-name', name]] : subject.kind === 'role' ? [['role', subject.nativeId]] : [['account-type', subject.type], ['account', subject.nativeId]]) as [string, string][],
    ...('within' in question && question.within !== null ? [['within', question.within]] : []) as [string, string][],
  ];
  for (const [id, to] of fields) {
    type(page.el, id, to);
    page.render();
  }
  click(page.el, 'ask');
  page.render();
  return { ...page, request: page.http.expectOne({ url: steps({ question }) ? STEPS_URL : REACH_EVALUATIONS_URL, method: 'POST' }) };
}

async function answered(document: List, about: List = document) {
  const page = await asked(about);
  page.request.flush(document);
  await settle(page.harness);
  return page;
}

const vary = <T>(document: T, change: (d: T) => void): T => {
  const copy = structuredClone(document) as T;
  change(copy);
  return copy;
};
type Page = Awaited<ReturnType<typeof answered>>;
/** Opens every part that is filled only when it is opened. */
function unfold({ el, render }: Page): void {
  (all(el, 'details') as HTMLDetailsElement[]).forEach((x) => {
    x.open = true;
    x.dispatchEvent(new Event('toggle'));
  });
  render();
}
/** Without what is not given: the core takes a field that is absent and one that is null alike. */
const strip = (value: unknown): unknown =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, strip(v)]).filter(([, v]) => v !== null && !(typeof v === 'object' && Object.keys(v as object).length === 0)))
    : value;

/** Presses a button that prepares a question, asks it, and gives what is sent. */
async function sent(page: Page, button: HTMLElement, url = ACCESS_EVALUATIONS_URL): Promise<Record<string, unknown>> {
  button.click();
  page.render();
  await settle(page.harness);
  expect(q(page.el, 'prepared')).not.toBeNull();
  page.http.verify(); // nothing was sent
  click(page.el, 'ask');
  page.render();
  return page.http.expectOne({ url, method: 'POST' }).request.body as Record<string, unknown>;
}

describe('The contract of the lists', () => {
  it('has every answer that was recorded', () => {
    expect([ROLES.length, GROUPS.length, ACCOUNT.length, ROLE.length]).toEqual([12, 6, 5, 10]);
  });

  it.each(EVERY)('%s conforms to the format, and the page shows each of its lines once', async (_, document, schema, id) => {
    expect(violations(document, schema)).toEqual([]);
    const { el } = await answered(document);
    expect(q(el, id)).not.toBeNull();
    expect(lines(el)).toHaveLength(document.lines.length);
  });

  it('describes the capabilities and the refusals, and notices drift', () => {
    expect(violations(d.LIST_CAPABILITIES, ACCESS_CAPABILITIES)).toEqual([]);
    Object.values(d.REAL_LIST_REFUSALS).forEach((r) => expect(violations(r.body, ACCESS_REFUSAL)).toEqual([]));
    expect(violations(vary(d.REAL_ROLE, (x) => (x.complete = true)), ROLE_REACH)).not.toEqual([]);
    expect(violations(vary(d.REAL_ROLE, (x) => (x.lines[0].privileges[0].currency = null)), ROLE_REACH)).not.toEqual([]);
    expect(violations(vary(d.REAL_MEMBERSHIP, (x) => (x.lines[0].how = 'nested')), MEMBERSHIP_REACH)).not.toEqual([]);
    expect(violations(vary(d.REAL_STEPS_POSTGRESQL, (x) => (x.lines[0].residualConditions = [])), ROLE_STEPS)).not.toEqual([]);
    expect(violations(vary(d.REAL_STEPS_KUBERNETES, (x) => (x.lines[0].as = 'IMPERSONATION')), ACCOUNT_STEPS)).not.toEqual([]);
  });

  it('refuses an answer that does not hold together, for each reason', () => {
    const role = (change: (x: RoleReachEvaluation) => void, of = d.REAL_ROLE_IN_A_SCHEMA) => isRoleReach(vary(of, change), of.question);
    const groups = (change: (x: MembershipReachEvaluation) => void, of = d.REAL_MEMBERSHIP) => isMembershipReach(vary(of, change), of.question);
    const chain = <T extends StepsEvaluation>(of: T, change: (x: T) => void) => isSteps(vary(of, change), of.question);
    expect([role(() => undefined), groups(() => undefined), chain(d.REAL_STEPS_POSTGRESQL, () => undefined), chain(d.REAL_STEPS_KUBERNETES_WHOLE, () => undefined)]).toEqual([true, true, true, true]);
    const wrong: [string, boolean][] = [
      ['another role', role((x) => (x.question.subject.nativeId = '1'))],
      ['another part', role((x) => (x.question.within = null))],
      ['another source', role((x) => (x.question.source = 'other'))],
      ['a subject with more', role((x) => ((x.question.subject as object as Record<string, string>)['also'] = 'x'))],
      ['complete with a reason', role((x) => (x.why = [{ code: 'work-limit-reached', detail: '' }]))],
      ['incomplete without a reason', role((x) => (x.complete = false))],
      ['complete without a boundary', isRoleReach(vary(d.REAL_ROLE, (x) => ((x.complete = true), (x.why = []))), d.REAL_ROLE.question)],
      ['complete with a part left open', role((x) => (x.partitions[0].why = [{ reason: { code: 'facts-incomplete', detail: '' }, privileges: [] }]))],
      ['unread and unsaid', role((x) => (x.partitions[0].unreadable = 1))],
      ['a number that its lines contradict', role((x) => (x.partitions[x.partitions.length - 1].listed += 1))], // of many more objects
      ['more on a line than there are', role((x) => (x.partitions[0].objects = 0))],
      ['a line of no part', role((x) => (x.lines[0].partition = 'elsewhere'))],
      ['confirmed without a currency', role((x) => (x.lines[0].privileges[0].currency = null))],
      ['an outcome of its own', role((x) => ((x.lines[0].privileges[0].outcome as string) = 'DENIED'))],
      ['a line that says nothing', role((x) => ((x.lines[0].ownedAs = null), (x.lines[0].privileges = [])))],
      ['no limits', role((x) => (x.limits = []))],
      ['groups said to be complete', groups((x) => (((x.complete as boolean) = true), (x.why = [])))],
      ['groups without the word on permissions', groups((x) => ((x.elsewhere as string) = 'observed'))],
      ['nested through nobody', groups((x) => x.lines.forEach((l) => (l.through = [])))],
      ['more open groups than named', groups((x) => (x.groups.undecided = 2))],
      ['confirmed and open', groups((x) => ((x.groups.undecided = 1), (x.groups.undecidedGroups = [x.lines[0].group])))],
      ['a step called confirmed', chain(d.REAL_STEPS_POSTGRESQL, (x) => ((x.lines[0].outcome as string) = 'CONFIRMED'))],
      ['a step that needs nothing', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.lines[0].residualConditions = []))],
      ['a step on nothing', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.lines[0].path = []))],
      ['a chain that starts from itself', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.lines[2].before = 2))],
      ['a chain that starts further on', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.lines[2].before = 3))],
      ['a wrong length', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.lines[3].length = 2))],
      ['a length beyond the most', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.maxLength = 2))],
      ['taken by somebody else', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.lines[2].by.nativeId = '7'))],
      ['a superuser unsaid', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.reachesSuperuser = false))],
      ['a superuser that is not there', chain(d.REAL_STEPS_POSTGRESQL_DATABASE_OWNER, (x) => (x.reachesSuperuser = true))],
      ['lines of a superuser', chain(d.REAL_STEPS_POSTGRESQL, (x) => (x.superuser = true))],
      ['complete with a doubt', chain(d.REAL_STEPS_POSTGRESQL_UNDECIDED, (x) => ((x.complete = true), (x.why = [])))],
      ['other ways unsaid', chain(d.REAL_STEPS_KUBERNETES_WHOLE, (x) => (x.notSought = []))],
      ['an account of another namespace', chain(d.REAL_STEPS_KUBERNETES_WHOLE, (x) => (x.lines[1].by = 'system:serviceaccount:c:any-name'))],
      ['the first step by another account', chain(d.REAL_STEPS_KUBERNETES_WHOLE, (x) => (x.lines[0].by = 'system:serviceaccount:a:t'))],
    ];
    expect(wrong.filter(([, shown]) => shown).map(([name]) => name)).toEqual([]);
  });

  it('shows no list, and says so, when the answer does not hold together', async () => {
    for (const [document, change] of [
      [d.REAL_ROLE, (x: RoleReachEvaluation) => (x.partitions[0].listed += 1)],
      [d.REAL_MEMBERSHIP, (x: MembershipReachEvaluation) => (x.groups.undecided = 9)],
      [d.REAL_STEPS_POSTGRESQL, (x: RoleStepsEvaluation) => (x.reachesSuperuser = false)],
    ] as [List, (x: never) => void][]) {
      const { el } = await answered(vary(document, change as (x: List) => void), document);
      expect(lines(el)).toHaveLength(0);
      expect(q(el, 'unknown-format')).not.toBeNull();
    }
  });

  it('takes no answer of another question', async () => {
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL_NONE, d.REAL_STEPS_POSTGRESQL);
    expect(q(el, 'steps-answer')).toBeNull();
    expect(q(el, 'unknown-format')).not.toBeNull();
  });
});

describe('Asking about one identity', () => {
  it('is offered where the core answers it, in formats the console knows', async () => {
    const c = CAPABILITIES;
    const offered = async (capabilities: AccessCapabilities, domain: string) => {
      const page = await ready(capabilities);
      type(page.el, 'domain', domain);
      page.render();
      return [q(page.el, 'ask-reach'), q(page.el, 'ask-steps'), q(page.el, 'steps-not-here')].map((e) => e !== null);
    };
    expect(await offered(c, 'kubernetes-rbac')).toEqual([true, true, false]);
    expect(await offered(c, 'postgresql-privileges')).toEqual([true, true, false]);
    expect(await offered(c, 'active-directory-membership')).toEqual([true, false, true]);
    expect(await offered(c, 'postgresql-rows')).toEqual([false, false, false]);
    expect(await offered({ ...c, steps: undefined }, 'active-directory-membership')).toEqual([true, false, false]);
    expect(await offered({ ...c, roleReach: undefined }, 'postgresql-privileges')).toEqual([false, true, false]);
    expect(await offered({ ...c, roleReach: { ...c.roleReach!, evaluationFormat: 'role-reach-evaluation/2' } }, 'postgresql-privileges')).toEqual([false, true, false]);
    expect(await offered({ ...c, membershipReach: { ...c.membershipReach!, questionFormat: 'access-reach-question/2' } }, 'active-directory-membership')).toEqual([false, false, true]);
    expect(await offered({ ...c, steps: { ...c.steps!, evaluationFormat: 'access-steps-evaluation/2' } }, 'postgresql-privileges')).toEqual([true, false, false]);
  });

  it('says that nobody looks for chains in a directory, and what that leaves out', async () => {
    const page = await ready();
    type(page.el, 'domain', 'active-directory-membership');
    page.render();
    expect(text(page.el, 'steps-not-here')).toBe(
      'Whom an account could become is not computed for a directory. Nobody looks for delegations, the access control lists of directory objects, the reset of a password, the writing of member, or Kerberos delegation. This does not mean that there are none.',
    );
  });

  it('sends exactly the question of each answer, and nothing of it goes in the address', async () => {
    for (const [, document] of EVERY.filter(([n]) => ['REAL_ROLE', 'REAL_ROLE_IN_A_SCHEMA', 'REAL_MEMBERSHIP', 'REAL_MEMBERSHIP_OF_A_GROUP', 'REAL_STEPS_KUBERNETES', 'REAL_STEPS_POSTGRESQL'].includes(n))) {
      const page = await asked(document);
      expect(page.request.request.body).toEqual(document.question);
      expect(TestBed.inject(Router).url).toBe('/access');
      expect(page.request.request.urlWithParams).toBe(steps(document) ? STEPS_URL : REACH_EVALUATIONS_URL);
    }
  });

  it('says in the form what the answer will not hold', async () => {
    const scope = async (document: List) => text((await asked(document)).el, 'list-scope');
    expect(await scope(d.REAL_ROLE)).toContain('What it could get with SET ROLE is not in the list.');
    expect(await scope(d.REAL_MEMBERSHIP)).toContain('Which groups it is in, and not what the groups permit.');
    expect(await scope(d.REAL_MEMBERSHIP)).toContain('For a person, ask about each of their accounts.');
    expect(await scope(d.REAL_STEPS_KUBERNETES)).toContain('only two steps: running a pod as another account, and impersonating one');
    expect(await scope(d.REAL_STEPS_POSTGRESQL)).toContain('Every line of the answer is a possibility that nobody tried');
  });

  it('presents each refusal as no answer, with what to do about it', async () => {
    const refused = async (document: List, name: string) => {
      const page = await asked(document);
      const { status, body } = d.REAL_LIST_REFUSALS[name];
      page.request.flush(body, { status, statusText: 'x' });
      return settle(page.harness);
    };
    const long = await refused(d.REAL_STEPS_POSTGRESQL, 'steps-max-lines');
    expect(text(long, 'advice')).toContain('This question has no narrower form. Ask whether it may take one step');
    expect(text(long, 'no-conclusion')).toContain('Nothing was concluded');
    expect(text(await refused(d.REAL_ROLE, 'reach-max-lines'), 'advice')).toContain('Ask within one database or one schema');
    expect(text(await refused(d.REAL_MEMBERSHIP, 'reach-max-lines'), 'advice')).toContain('Ask whether it is in one group');
    for (const name of ['steps-not-supported', 'source-not-configured', 'subject', 'within', 'person']) {
      const el = await refused(d.REAL_ROLE, name);
      expect(text(el, 'refusal-code')).toBe(d.REAL_LIST_REFUSALS[name].body.code);
      expect(q(el, 'advice')).toBeNull();
    }
  });
});

describe('What a role reaches', () => {
  it('says first that a list is not complete and why, in words', async () => {
    const { el } = await answered(d.REAL_ROLE);
    expect(text(el, 'incomplete')).toContain('the role may have more than it shows');
    expect(text(el, 'incomplete')).toContain('Only the databases and schemas that the source is configured to read were looked at. The role may have privileges in others.');
    expect(q(el, 'complete')).toBeNull();
    expect(before(q(el, 'incomplete'), q(el, 'lines'))).toBe(true);
    expect(text(el, 'announcement')).toContain('The list is not complete: the role may have more');
  });

  it('is complete only for a part, with what contains it, and says how many are not determinable', async () => {
    const whole = await answered(d.REAL_ROLE_IN_A_SCHEMA);
    expect(text(whole.el, 'complete')).toContain('no direct privilege is missing from this list, in schema:app.s and what contains it.');
    expect(q(whole.el, 'complete-but')).toBeNull();
    expect(text(whole.el, 'complete')).toContain('a grant on one of them is not in the list');
    const open = d.REAL_ROLE_IN_DOUBT.lines.flatMap((l) => l.privileges).filter((p) => p.outcome === 'UNKNOWN').length;
    expect(open).toBeGreaterThan(1);
    const doubt = await answered(d.REAL_ROLE_IN_DOUBT);
    expect(text(doubt.el, 'complete-but')).toBe(`But ${open} privileges on it are not determinable.`);
    expect(text(doubt.el, 'announcement')).toContain(`${open} not determinable`);
  });

  it('says at the top that a superuser has everything, and that the empty list means that', async () => {
    const { el } = await answered(d.REAL_ROLE_SUPERUSER);
    expect(text(el, 'superuser')).toBe('This role is a superuser: it has every privilege on every object. The list of objects below is empty for this reason, not because it has nothing.');
    expect(before(q(el, 'superuser'), q(el, 'incomplete'))).toBe(true);
    expect(text(el, 'lines')).toBe('None, because a superuser needs none.');
    expect(all(el, '[data-testid="rule"]')).toHaveLength(d.REAL_ROLE_SUPERUSER.everywhere.length);
    expect(text(el, 'rule')).toContain('As a superuser: every privilege on');
    expect(text(el, 'rule')).not.toContain('without the rule too');
    expect(text(el, 'other-roles')).toBe('None is named: a superuser can act as every role.');
    expect(text(el, 'partitions')).not.toContain('is not had. ');
    expect(text(el, 'partition')).not.toContain('what is not above is not had');
    expect(text(el, 'announcement')).toContain('a superuser, with every privilege');
  });

  it('says that nobody knows whether it is one', async () => {
    const { el } = await answered(d.REAL_ROLE_SUPERUSER_UNKNOWN);
    expect(text(el, 'superuser-unknown')).toContain('What is not listed may still be had.');
    expect(q(el, 'superuser')).toBeNull();
    expect(text(el, 'other-roles')).toBe('None is named, and it is not known whether there is one.');
    const known = await answered(d.REAL_ROLE);
    expect(q(known.el, 'superuser-unknown')).toBeNull();
  });

  it('gives what a rule of the server gives apart from the objects, and says when it is in doubt', async () => {
    const has = await answered(d.REAL_ROLE_READ_ALL_DATA);
    const [rule] = d.REAL_ROLE_READ_ALL_DATA.everywhere;
    expect(text(has.el, 'rule')).toContain(`By the predefined role pg_read_all_data: ${rule.privilege} on ${typeText(rule.type)}`);
    expect(text(has.el, 'rule')).toContain(`${rule.objects[0].contemporary} on current and ${rule.objects[0].uncertain} on uncertain evidence`);
    expect(text(has.el, 'rule')).not.toContain('Not determinable');
    const perhaps = await answered(d.REAL_ROLE_READ_ALL_DATA_PERHAPS);
    expect(text(perhaps.el, 'rule')).toContain('Not determinable');
    expect(text(perhaps.el, 'rule')).toContain('It is not known whether the role has it, because:');
    expect(text(perhaps.el, 'rule')).not.toContain('on current and');
  });

  it('shows a line with its object, its owner, how each privilege comes, and the column alone', async () => {
    const { el } = await answered(d.REAL_ROLE);
    const at = (test: (l: RoleReachEvaluation['lines'][number]) => boolean) => lines(el)[d.REAL_ROLE.lines.findIndex(test)];
    const owned = at((l) => l.ownedAs !== null);
    const line = d.REAL_ROLE.lines.find((l) => l.ownedAs !== null)!;
    expect(words(owned.querySelector('[data-testid="owned"]'))).toBe(
      `It owns the object, as the role ${line.ownedAs!.role.nativeId}. An owner can give itself again what it took away, whatever the privileges are.`,
    );
    expect(words(owned)).toContain(line.object.nativeId);
    expect(words(owned)).toContain(line.partition);
    line.privileges.forEach((p) => expect(words(owned)).toContain(p.privilege));
    const column = at((l) => l.column !== null);
    expect(words(column.querySelector('[data-testid="column"]'))).toBe(`column ${d.REAL_ROLE.lines.find((l) => l.column !== null)!.column} only`);
    expect(words(at((l) => l.privileges.some((p) => p.by === 'granted-to-public')))).toContain('granted to everybody (PUBLIC)');
    expect(all(el, '[data-testid="column"]')).toHaveLength(d.REAL_ROLE.lines.filter((l) => l.column !== null).length);
  });

  it('writes together what agrees in everything but the name, and apart what does not', async () => {
    const line = d.REAL_ROLE.lines.findIndex((l) => l.privileges.length > 2);
    const one = await answered(d.REAL_ROLE);
    expect(lines(one.el)[line].querySelectorAll('[data-testid="held"]')).toHaveLength(1);
    const changed = await answered(vary(d.REAL_ROLE, (x) => (x.lines[line].privileges[1].currency = x.lines[line].privileges[1].currency === 'UNCERTAIN' ? 'CONTEMPORARY' : 'UNCERTAIN')), d.REAL_ROLE);
    const held = [...lines(changed.el)[line].querySelectorAll('[data-testid="held"]')].map(words);
    expect(held).toHaveLength(2);
    expect(held.filter((h) => h.includes('Uncertain evidence'))).toHaveLength(1);
    expect(held.filter((h) => h.includes('Current evidence'))).toHaveLength(1);
  });

  it('never puts what cannot be determined with what it has', async () => {
    const { el } = await answered(d.REAL_ROLE_IN_DOUBT);
    d.REAL_ROLE_IN_DOUBT.lines.forEach((l, i) => {
      const part = (id: string) => words(lines(el)[i].querySelector(`[data-testid="${id}"]`));
      const unknown = l.privileges.filter((p) => p.outcome === 'UNKNOWN');
      expect(part('open') !== '').toBe(unknown.length > 0);
      unknown.forEach((p) => {
        expect(part('open')).toContain(p.privilege);
        expect(part('has').split(' ')).not.toContain(p.privilege);
      });
      if (unknown.length > 0) {
        expect(part('open')).toContain('neither had nor missing');
        expect(part('open')).toContain(unknown[0].reasons[0].code);
      }
    });
  });

  it('says what holds for the objects on no line, and what is open there', async () => {
    const cut = await answered(d.ROLE_CUT_SHORT);
    expect(text(cut.el, 'partitions')).toContain('832 not examined');
    expect(text(cut.el, 'partitions')).toContain('Left open, on at least one object: Every privilege: The work of one question is bounded');
    expect(text(cut.el, 'counts')).toContain('Objects not examined: 832.');
    const whole = await answered(d.REAL_ROLE_IN_A_SCHEMA);
    expect(all(whole.el, '[data-testid="partition"]')).toHaveLength(d.REAL_ROLE_IN_A_SCHEMA.partitions.length);
    expect(text(whole.el, 'partition')).toContain('Nothing is left open: what is not above is not had.');
    expect(text(whole.el, 'partitions')).not.toContain('Left open');
  });

  it('concludes nothing from an empty list of a role that nobody observed', async () => {
    const { el } = await answered(d.REAL_ROLE_NOT_OBSERVED);
    expect(text(el, 'not-observed')).toContain('says nothing about a real one');
    expect(q(el, 'nothing')).toBeNull();
    expect(text(el, 'still-open')).toContain('The role was not observed, so nothing follows for a real one.');
    expect(text(el, 'still-open')).toContain('The list is not complete');
    expect(text(el, 'announcement')).toContain('The identity was not observed');
  });

  it('says that nothing was found only where the list is complete', async () => {
    const empty = vary(d.REAL_ROLE_IN_A_SCHEMA, (x) => {
      x.lines = [];
      x.partitions.forEach((p) => (p.listed = 0));
    });
    const { el } = await answered(empty);
    expect(text(el, 'nothing')).toBe('No direct privilege was found in schema:app.s and what contains it.');
    expect(q(el, 'still-open')).toBeNull();
  });

  it('keeps the other roles apart, and prepares no question about one that nobody can name', async () => {
    const page = await answered(d.REAL_ROLE);
    expect(text(page.el, 'other-roles')).toContain('What these roles have is not in the list above. This role gets it only after SET ROLE.');
    const named = d.REAL_ROLE.otherRoles;
    expect(all(page.el, '[data-testid="other-role"]')).toHaveLength(named.length);
    expect(await sent(page, all(q(page.el, 'other-roles') as HTMLElement, '[data-testid="prepare-reach"]')[1] as HTMLElement, REACH_EVALUATIONS_URL)).toEqual({
      ...d.REAL_ROLE.question, subject: { kind: 'role', nativeId: named[1].role!.nativeId },
    });
    const any = await answered(d.REAL_ROLE_ANY_OTHER);
    expect(d.REAL_ROLE_ANY_OTHER.otherRoles.some((o) => o.role === null)).toBe(true);
    expect(text(any.el, 'other-roles')).toContain('it could be any, so there is no question to prepare');
    expect(q(any.el, 'prepare-reach')).toBeNull();
    expect(text(any.el, 'other-roles')).toContain('It is not known whether it can, because:');
  });

  it('asks a question for the whole source again after one within a part', async () => {
    const page = await answered(vary(d.REAL_ROLE, (x) => (x.question.within = 'database:app')), vary(d.REAL_ROLE, (x) => (x.question.within = 'database:app')));
    (q(page.el, 'prepare-reach') as HTMLElement).click();
    page.render();
    await settle(page.harness);
    expect(value(page.el, 'within')).toBe('');
  });
});

describe('Which groups it is in', () => {
  it('says first that groups are not permissions, and that the list is never complete', async () => {
    for (const [, document] of GROUPS) {
      const { el } = await answered(document);
      expect(text(el, 'elsewhere')).toContain('These are groups, not permissions.');
      expect(before(q(el, 'elsewhere'), q(el, 'incomplete'))).toBe(true);
      expect(text(el, 'incomplete')).toContain('This is not a failure of the reading.');
      expect(text(el, 'announcement')).toContain('What the groups permit was not observed');
    }
  });

  it('says how it is in each group, and through which', async () => {
    const { el } = await answered(d.REAL_MEMBERSHIP);
    const how = lines(el).map((l) => words(l.querySelector('[data-testid="how"]')));
    d.REAL_MEMBERSHIP.lines.forEach((l) => {
      const said = { direct: 'Directly', 'primary-group': 'As its primary group', nested: `Through other groups: ${l.through.map((t) => t.nativeId).join(' → , then ')}` }[l.how]!;
      expect(how).toContain(said);
    });
    expect(text(el, 'open-groups')).toBe('In every observed group that is on no line it is not a member.');
  });

  it('keeps a membership in doubt apart, and never counts it', async () => {
    const { el } = await answered(d.REAL_MEMBERSHIP_OLD_CONNECTOR);
    const unknown = d.REAL_MEMBERSHIP_OLD_CONNECTOR.lines.filter((l) => l.outcome === 'UNKNOWN').length;
    expect(all(q(el, 'unknown') as HTMLElement, '[data-testid="line"]')).toHaveLength(unknown);
    expect(text(el, 'unknown')).toContain('These are neither a membership nor a missing one.');
    expect(text(el, 'unknown')).toContain('Why it cannot be determined:');
    expect(text(el, 'confirmed')).toContain('No group is confirmed. This does not mean that it is in none. Of 4 it cannot be determined.');
    expect(text(el, 'counts')).toContain('in 0, and of 4 it cannot be determined.');
  });

  it('names the open groups and why, or says that they are only counted', async () => {
    const named = await answered(d.REAL_MEMBERSHIP_UNDECIDED);
    d.REAL_MEMBERSHIP_UNDECIDED.groups.undecidedGroups.forEach((g) => expect(text(named.el, 'open-groups')).toContain(g.nativeId));
    expect(text(named.el, 'causes')).toContain(`${d.REAL_MEMBERSHIP_UNDECIDED.groups.causes[0].groups} groups:`);
    expect(q(named.el, 'only-counted')).toBeNull();
    const counted = await answered(d.REAL_MEMBERSHIP_ONLY_COUNTED);
    expect(text(counted.el, 'only-counted')).toContain('ask about that group');
    expect(text(counted.el, 'counts')).toContain('of 1001 it cannot be determined');
  });

  it('concludes nothing about an identifier that nobody observed', async () => {
    const { el } = await answered(d.REAL_MEMBERSHIP_NOT_OBSERVED);
    expect(text(el, 'not-observed')).toContain('says nothing about a real one');
    expect(text(el, 'confirmed')).not.toContain('In none of');
  });
});

describe('Whom it could become', () => {
  it('never says that a step is confirmed, on any line', async () => {
    for (const [, document] of [...ACCOUNT, ...ROLE]) {
      const { el } = await answered(document);
      lines(el).forEach((l) => expect(words(l)).toContain('Possible, not tried'));
      expect(text(el, 'lines').includes('the core does not say that they would succeed')).toBe(document.lines.length > 0);
    }
  });

  it('shows on each line the whole chain, and a condition of several steps once with their numbers', async () => {
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL);
    const last = lines(el)[3];
    expect(words(last.querySelector('[data-testid="chain"]'))).toBe('Whole chain: 20001 → , then 20003 → , then 20004 → , then 10. It starts from line 3');
    const conditions = [...last.querySelectorAll('[data-testid="conditions"] li')].map(words);
    expect(conditions).toHaveLength(3);
    expect(conditions[0]).toMatch(/^Steps 1 and 3: .*session-runs-set-role$/);
    expect(conditions[1]).toBe('Step 1: Somebody opens a session as the role that was asked about. subject-opens-a-session');
    expect(conditions[2]).toMatch(/^Step 2: The role grants itself the membership\. That is a change on the server, and it stays\. role-changes-its-memberships$/);
    expect(words(last.querySelector('[data-testid="conditions"]'))).toContain('The chain needs all of this, which nobody observed:');
    expect(words(lines(el)[0].querySelector('[data-testid="conditions"]'))).toMatch(/^It needs all of this/);
    expect(lines(el)[0].querySelector('[data-testid="chain"]')).toBeNull();
  });

  it('goes to the line that a chain starts from', async () => {
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL);
    document.body.append(el);
    click(lines(el)[3], 'go-before');
    expect(document.activeElement).toBe(lines(el)[2]);
    el.remove();
  });

  it('groups the lines by how many steps, in the order of the core', async () => {
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL);
    expect(all(el, '[data-testid="lines"] h5').map(words)).toEqual(['With one step (2)', 'With 2 steps (1)', 'With 3 steps (1)']);
    expect(lines(el).map((l) => l.dataset['line'])).toEqual(['1', '2', '3', '4']);
  });

  it('says at the top that a superuser is reached, that nothing went wrong, and both reasons for the list to be incomplete', async () => {
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL);
    expect(text(el, 'reaches-superuser')).toContain('Among those it could become there is a superuser.');
    expect(text(el, 'reaches-superuser')).toContain('nothing went wrong');
    expect(before(q(el, 'reaches-superuser'), q(el, 'incomplete'))).toBe(true);
    expect(text(el, 'incomplete')).toContain('superuser-reached');
    expect(text(el, 'incomplete')).toContain('facts-not-readable');
    expect(lines(el).map((l) => words(l.querySelector('[data-testid="line-superuser"]')))).toEqual(['', 'Not known whether it is a superuser', '', 'Superuser']);
    expect(text(el, 'announcement')).toContain('A superuser is among them');
    expect(q((await answered(d.REAL_STEPS_POSTGRESQL_DATABASE_OWNER)).el, 'reaches-superuser')).toBeNull();
  });

  it('says of a superuser that it already is whoever it wants', async () => {
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL_SUPERUSER);
    expect(text(el, 'already-superuser')).toContain('The empty list does not mean that it could become nobody.');
    expect(q(el, 'nobody')).toBeNull();
    expect(text(el, 'lines')).toBe('Nobody is listed for a superuser.');
    expect(text(el, 'announcement')).toContain('The role is a superuser already');
    const unknown = await answered(d.REAL_STEPS_POSTGRESQL_UNKNOWN);
    expect(text(unknown.el, 'superuser-unknown')).toContain('It is not known whether this role is a superuser.');
    expect(text(unknown.el, 'login-unknown')).toContain('It is not known whether this role can open a session.');
    expect(q(unknown.el, 'nobody')).toBeNull();
  });

  it('says that a role that cannot log in is taken only by who acts as it already', async () => {
    expect(text((await answered(d.REAL_STEPS_POSTGRESQL_NO_LOGIN)).el, 'cannot-log-in')).toContain('Only somebody who is acting as this role already could take these steps.');
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL_NONE);
    expect([q(el, 'cannot-log-in'), q(el, 'login-unknown')]).toEqual([null, null]);
  });

  it('names the ways that nobody looked for in every answer, complete or not, each in words', async () => {
    for (const [, document] of [...ACCOUNT, ...ROLE]) {
      const { el } = await answered(document);
      expect(text(el, 'not-sought')).toContain('Other ways to another identity, which nobody looked for:');
      expect(all(el, '[data-testid="not-sought"] li')).toHaveLength(document.notSought.length);
      expect(text(el, 'not-sought')).not.toContain('does not know');
      expect(before(q(el, 'not-sought'), q(el, 'lines'))).toBe(true);
    }
    const { el } = await answered(d.REAL_STEPS_KUBERNETES_NONE);
    expect(text(el, 'complete')).toContain('This says nothing about the other ways below.');
    expect(text(el, 'nobody')).toBe('No identity was found that running a pod as an account and impersonating one lead to. The other ways above were not looked for.');
  });

  it('says of a step taken by any account of a namespace that the name is an example', async () => {
    const { el } = await answered(d.REAL_STEPS_KUBERNETES_WHOLE);
    const [first, second] = lines(el);
    expect(words(first.querySelector('[data-testid="by"]'))).toBe('system:serviceaccount:a:s');
    expect(first.querySelector('[data-testid="example"]')).toBeNull();
    expect(words(second.querySelector('[data-testid="example"]'))).toBe('One of the service accounts of namespace b, for example system:serviceaccount:b:any-name, which may not exist,');
    expect(second.querySelector('[data-testid="by"]')).toBeNull();
  });

  it('says of a line about a whole namespace how many accounts it is about, and prepares nothing about what they reach', async () => {
    const page = await answered(d.REAL_STEPS_KUBERNETES);
    unfold(page);
    const [first, second] = lines(page.el);
    expect(words(first.querySelector('[data-testid="every-account"]'))).toContain('2 observed, and 0 more that are only named by a binding');
    expect(words(second.querySelector('[data-testid="every-account"]'))).toContain('1 observed, and 1 more');
    expect(words(first.querySelector('[data-testid="every-account"]'))).toContain('The account that was asked about, or one of an earlier line, can be among them.');
    expect(words(first.querySelector('[data-testid="every-account"]'))).toContain('There can be others, because:');
    expect(first.querySelector('[data-testid="prepare-reach"]')).toBeNull();
    expect(words(first.querySelector('[data-testid="no-reach"]'))).toContain('it is about many accounts');
    expect(lines(page.el)[3].querySelector('[data-testid="every-account"]')).toBeNull();
    expect(lines(page.el)[3].querySelector('[data-testid="prepare-reach"]')).not.toBeNull();
  });

  it('tells a token from an impersonation, on the line and before what the account reaches', async () => {
    const page = await answered(d.REAL_STEPS_KUBERNETES);
    unfold(page);
    expect(words(lines(page.el)[0].querySelector('[data-testid="as"]'))).toBe('With its token: everything that the account may do could be done.');
    expect(words(lines(page.el)[3].querySelector('[data-testid="as"]'))).toContain('By impersonation, for single requests: everything that the account may do could be done, except impersonating somebody else.');
    expect(words(lines(page.el)[3])).toContain('What it reaches is asked about system:serviceaccount:b:relay, not about system:serviceaccount:a:runner, who gets there only if the whole chain succeeds, and then for single requests.');
    const role = await answered(d.REAL_STEPS_POSTGRESQL);
    unfold(role);
    expect(words(lines(role.el)[3])).toContain('What it reaches is asked about 10, not about 20001, who gets there only if the whole chain succeeds.');
    expect(q(role.el, 'as')).toBeNull();
  });

  it('keeps the steps in doubt apart from the lines, with no question', async () => {
    const { el } = await answered(d.REAL_STEPS_KUBERNETES);
    expect(all(el, '[data-testid="doubt"]')).toHaveLength(d.REAL_STEPS_KUBERNETES.undecided.length);
    expect(text(el, 'undecided')).toContain('These steps are neither possible nor excluded. Nobody was looked for beyond them.');
    expect(text(el, 'doubt')).toContain('To run a pod as some service account of namespace c, whichever, which 6 of those above, or the identity itself, would take. Not known, for 13 reasons');
    expect((q(el, 'undecided') as HTMLElement).querySelector('button')).toBeNull();
    const any = await answered(d.REAL_STEPS_POSTGRESQL_ANY);
    expect(text(any.el, 'doubt')).toContain('a role that nobody can name: it could be any');
    expect(text(any.el, 'doubt')).toContain('Not known, because:');
  });

  it('does not say that it could become nobody while something is open', async () => {
    for (const [document, words] of [
      [d.REAL_STEPS_POSTGRESQL_UNDECIDED, 'Steps in doubt, listed below: 1.'], [d.REAL_STEPS_KUBERNETES_NOT_OBSERVED, 'The identity was not observed, so nothing follows for a real one.'],
      [d.STEPS_CUT_SHORT, 'The list is not complete, for the reasons above.'],
    ] as [List, string][]) {
      const { el } = await answered(document);
      expect(text(el, 'lines')).toContain('Nobody is listed. This does not mean that it could become nobody:');
      expect(text(el, 'still-open')).toContain(words);
      expect(q(el, 'nobody')).toBeNull();
    }
  });

  it('says what nobody gains by becoming a role, of roles alone', async () => {
    const { el } = await answered(d.REAL_STEPS_POSTGRESQL);
    expect(all(el, '[data-testid="of-the-session"] li')).toHaveLength(d.REAL_STEPS_POSTGRESQL.ofTheSession.length);
    expect(text(el, 'of-the-session')).not.toContain('does not know');
    expect(q((await answered(d.REAL_STEPS_KUBERNETES)).el, 'of-the-session')).toBeNull();
  });

  it('draws the longest list the core gives, with the whole chain on every line', async () => {
    const long = vary(d.REAL_STEPS_POSTGRESQL, (x) => {
      const [first, , second, third] = x.lines;
      const role = (n: number) => ({ ...first.role, nativeId: `${30000 + n}` });
      const make = (like: typeof first, n: number, from: number | null): typeof first =>
        ({ ...like, before: from, length: from === null ? 1 : like.length, by: from === null ? first.by : role(from), role: role(n), superuser: false });
      x.lines = [
        ...Array.from({ length: 300 }, (_, i) => make(first, i, null)), ...Array.from({ length: 300 }, (_, i) => make(second, 300 + i, i)),
        ...Array.from({ length: 400 }, (_, i) => make(third, 600 + i, 300 + (i % 300))),
      ];
      x.reachesSuperuser = false;
      x.why = x.why.filter((w) => w.code !== 'superuser-reached');
    });
    const { el } = await answered(long);
    expect(lines(el)).toHaveLength(1000);
    expect(words(lines(el)[999].querySelector('[data-testid="chain"]'))).toBe('Whole chain: 20001 → , then 30099 → , then 30399 → , then 30999. It starts from line 400');
    expect(all(el, '[data-testid="prepare-permission"]')).toHaveLength(0); // drawn when it is opened
  });
});

describe('A question prepared from a line', () => {
  const requests = (of: string) => d.REAL_QUESTIONS.filter((x) => x.of === of).map((x) => JSON.stringify(sorted(x.question)));
  const sorted = (v: unknown): unknown => (v !== null && typeof v === 'object' ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a.localeCompare(b)).map(([k, w]) => [k, sorted(w)])) : v);
  const buttons = (page: Page, id: string) => {
    unfold(page);
    return all(page.el, `[data-testid="${id}"]`) as HTMLElement[];
  };

  it.each([
    ['role', d.REAL_ROLE, 'prepare'], ['role-in-doubt', d.REAL_ROLE_IN_DOUBT, 'prepare'], ['role-one-step-more', d.REAL_ROLE_ONE_STEP_MORE, 'prepare'],
    ['membership', d.REAL_MEMBERSHIP, 'prepare'], ['membership-of-a-group', d.REAL_MEMBERSHIP_OF_A_GROUP, 'prepare'], ['membership-old-connector', d.REAL_MEMBERSHIP_OLD_CONNECTOR, 'prepare'],
    ['steps-kubernetes', d.REAL_STEPS_KUBERNETES, 'prepare-permission'], ['steps-kubernetes-impersonation', d.REAL_STEPS_KUBERNETES_IMPERSONATION, 'prepare-permission'],
    ['steps-kubernetes-whole', d.REAL_STEPS_KUBERNETES_WHOLE, 'prepare-permission'], ['steps-postgresql', d.REAL_STEPS_POSTGRESQL, 'prepare-permission'],
  ] as [string, List, string][])('of %s is the one that the core answered, for each line', async (of, document, id) => {
    const expected = requests(of);
    const count = buttons(await answered(document), id).length;
    expect(count).toBe(expected.length);
    const got: string[] = [];
    for (let i = 0; i < count; i++) {
      const page = await answered(document);
      got.push(JSON.stringify(sorted(strip(await sent(page, buttons(page, id)[i])))));
    }
    expect(got.sort()).toEqual(expected.sort());
  }, 60_000);

  it('answers a certain line as the list does, and one in doubt with "not determinable" or, one step more, "potential"', () => {
    const outcomes = (of: string) => [...new Set(d.REAL_QUESTIONS.filter((x) => x.of === of).map((x) => x.outcome))].sort();
    expect(outcomes('role')).toEqual(['CONFIRMED']);
    expect(outcomes('role-in-doubt')).toEqual(['CONFIRMED', 'UNKNOWN']);
    expect(outcomes('role-one-step-more')).toEqual(['CONFIRMED', 'POTENTIAL']);
    expect(outcomes('steps-postgresql')).toEqual(['CONFIRMED', 'POTENTIAL']);
  });

  it('is said beforehand to be able to answer otherwise', async () => {
    const doubt = await answered(d.REAL_ROLE_ONE_STEP_MORE);
    unfold(doubt);
    const questions = lines(doubt.el).map((l) => words(l.querySelector('[data-testid="questions"]')));
    d.REAL_ROLE_ONE_STEP_MORE.lines.forEach((l, i) => expect(questions[i].includes('the answer can be “Potential”')).toBe(l.privileges.some((p) => p.outcome === 'UNKNOWN')));
    const chain = await answered(d.REAL_STEPS_POSTGRESQL);
    unfold(chain);
    const hints = lines(chain.el).map((l) => words(l.querySelector('[data-testid="permission-hint"]')).includes('The answer to expect is “Potential”, not “Confirmed”'));
    expect(hints).toEqual([false, false, true, false]);
  });

  it('is not offered about pg_database_owner, which the core refuses to be asked', async () => {
    expect(d.REAL_QUESTIONS.find((x) => x.of === 'steps-postgresql-database-owner')!.outcome).toBe('invalid-question');
    const page = await answered(d.REAL_STEPS_POSTGRESQL_DATABASE_OWNER);
    expect(buttons(page, 'prepare-permission')).toHaveLength(0);
    expect(text(page.el, 'no-permission')).toContain('the core takes none about a membership in pg_database_owner');
    expect(buttons(page, 'prepare-reach')).toHaveLength(1);
  });

  it('asks what the one reached reaches, about that one', async () => {
    const role = await answered(d.REAL_STEPS_POSTGRESQL);
    expect(await sent(role, buttons(role, 'prepare-reach')[3], REACH_EVALUATIONS_URL)).toEqual({
      format: 'access-reach-question/1', domain: 'postgresql-privileges', source: d.REAL_STEPS_POSTGRESQL.question.source, subject: { kind: 'role', nativeId: '10' }, within: null,
    });
    const account = await answered(d.REAL_STEPS_KUBERNETES);
    expect(await sent(account, buttons(account, 'prepare-reach')[0], REACH_EVALUATIONS_URL)).toEqual({
      format: 'access-reach-question/1', domain: 'kubernetes-rbac', source: d.REAL_STEPS_KUBERNETES.question.source, subject: { kind: 'user', name: 'system:serviceaccount:b:relay' }, within: null,
    });
  });

  it('stays unsent with the list in sight, moves the keyboard to Ask, and is taken back by a change', async () => {
    const page = await answered(d.REAL_MEMBERSHIP);
    document.body.append(page.el);
    (q(page.el, 'prepare') as HTMLElement).click();
    page.render();
    await settle(page.harness);
    page.http.verify();
    expect(q(page.el, 'membership-answer')).not.toBeNull();
    expect(text(page.el, 'prepared')).toContain('The form holds a question about one group of this list. Nothing was sent.');
    expect(document.activeElement).toBe(q(page.el, 'ask'));
    type(page.el, 'group', 'x');
    page.render();
    expect(q(page.el, 'prepared')).toBeNull();
    page.el.remove();
  });
});

describe('What the console does not know', () => {
  it('is shown as it is and never left out', async () => {
    const code = 'a-code-of-tomorrow';
    const chain = await answered(vary(d.REAL_STEPS_POSTGRESQL, (x) => {
      x.notSought.push(code);
      x.ofTheSession.push(code);
      x.why.push({ code, detail: '' });
      x.lines[0].residualConditions.push({ code, detail: '' });
    }), d.REAL_STEPS_POSTGRESQL);
    for (const id of ['not-sought', 'of-the-session', 'incomplete', 'conditions']) {
      expect(text(chain.el, id)).toContain(`The console has no explanation of this code. ${code}`);
    }
    const role = await answered(vary(d.REAL_ROLE_READ_ALL_DATA, (x) => ((x.everywhere[0].rule = code), (x.lines[0].privileges[0].by = code))), d.REAL_ROLE_READ_ALL_DATA);
    expect(text(role.el, 'rule')).toContain(`By the rule ${code}, which this console does not know`);
    expect(text(role.el, 'lines')).toContain(`${code}, which this console does not know`);
  });

  it('is a step with no question about its permission', async () => {
    for (const document of [d.REAL_STEPS_POSTGRESQL, d.REAL_STEPS_KUBERNETES] as StepsEvaluation[]) {
      const page = await answered(vary(document, (x) => ((x.lines[0].step = 'a-step-of-tomorrow'), x)), document);
      unfold(page);
      const [first] = lines(page.el);
      expect(words(first)).toContain('could take a step that this console does not know (a-step-of-tomorrow) to');
      expect(first.querySelector('[data-testid="prepare-permission"]')).toBeNull();
      expect(words(first.querySelector('[data-testid="no-permission"]'))).toContain('because this console does not know the step');
    }
  });

  it('is not taken for a word of the language', () => {
    for (const name of ['constructor', 'toString', '__proto__']) {
      expect(stepName(name)).toBeNull();
      expect(ruleText(name)).toContain('does not know');
      expect(byText(name)).toContain('does not know');
      expect(typeText(name)).toBe(name);
    }
  });

  it('cannot reverse the text around it, wherever a source or a person can choose it', async () => {
    for (const document of [d.REAL_ROLE, d.REAL_ROLE_READ_ALL_DATA_PERHAPS, d.REAL_ROLE_ANY_OTHER, d.REAL_MEMBERSHIP, d.REAL_MEMBERSHIP_UNDECIDED] as List[]) {
      const page = await answered(document);
      expect(carriesOverride(page.el)).toBe(false);
      for (const [place, copy] of overridden(document).filter(([p]) => !p.startsWith('question.') && !p.includes('.partition') && p !== 'format')) {
        const again = await answered(copy as List, document);
        unfold(again);
        expect([place, carriesOverride(again.el)]).toEqual([place, false]);
      }
    }
  }, 120_000);

  it('cannot reverse the text of a chain either', async () => {
    for (const document of [d.REAL_STEPS_POSTGRESQL, d.REAL_STEPS_KUBERNETES_WHOLE, d.REAL_STEPS_POSTGRESQL_ANY] as List[]) {
      for (const [place, copy] of overridden(document).filter(([p]) => !p.startsWith('question.') && p !== 'format')) {
        const again = await answered(copy as List, document);
        unfold(again);
        expect([place, carriesOverride(again.el)]).toEqual([place, false]);
      }
    }
  }, 120_000);
});

describe('From another page of the console', () => {
  const PRINCIPAL = (r: { source: string; type: string; nativeId: string }) => `/principals/detail?source=${r.source}&type=${encodeURIComponent(r.type)}&nativeId=${encodeURIComponent(r.nativeId)}`;
  const role = ref(d.REAL_ROLE.question.source, 'pg.role', '20001');
  const pgRole = (r = role): PrincipalRecord => principal(r, { kind: 'PG_LOGIN_ROLE' });

  async function principalPage(record: PrincipalRecord) {
    TestBed.resetTestingModule();
    const page = await open(PRINCIPAL(record.ref));
    page.http.expectOne((r) => r.url === PRINCIPAL_DETAIL_URL).flush({ context: principalDetail().context, principal: record, claimantGroups: [] });
    return dress(page, null);
  }
  /** The page of Access is there and waits for the capabilities, so the application is not stable yet. */
  async function landed(harness: Page['harness']) {
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/access'));
    harness.detectChanges();
    TestBed.tick();
  }
  /** Presses a button of that page and lands on Access. */
  async function brought(record = pgRole(), button = 'ask-reaches', capabilities = CAPABILITIES) {
    const from = await principalPage(record);
    click(from.el, button);
    await landed(from.harness);
    return dress(from, capabilities);
  }

  it('is offered for each kind of principal that a question can name, by buttons that say that nothing is sent', async () => {
    const offered = async (record: PrincipalRecord) => {
      const { el } = await principalPage(record);
      expect(all(el, '[data-testid="ask-reaches"], [data-testid="ask-becomes"]').every((b) => b.tagName === 'BUTTON')).toBe(true);
      expect(el.textContent!.includes('Nothing is sent before you press Ask there.')).toBe(q(el, 'ask-reaches') !== null);
      return [text(el, 'ask-reaches'), text(el, 'ask-becomes')];
    };
    expect(await offered(pgRole())).toEqual(['Prepare: what it reaches, 20001', 'Prepare: whom it could become, 20001']);
    expect(await offered(principal(ref('ad-lab', 'ad.user', 'g-1')))).toEqual(['Prepare: which groups it is in, g-1', '']);
    expect(await offered(principal(ref('k8s-lab', 'k8s.service-account', 'uid-1'), { kind: 'K8S_SERVICE_ACCOUNT' }))).toEqual(['', '']);
    expect(await offered(references()[0])).toEqual(['', '']);
    const account = { ...references()[0].reference!, kind: 'ServiceAccount', name: 'runner', namespace: 'a' };
    const named = principal(K8S_REF, { entityKind: 'PRINCIPAL_REFERENCE', kind: 'K8S_SERVICE_ACCOUNT_REFERENCE', reference: account });
    expect(await offered(named)).toEqual(['Prepare: what it reaches, system:serviceaccount:a:runner', 'Prepare: whom it could become, system:serviceaccount:a:runner']);
    expect(await offered(principal(K8S_REF, { entityKind: 'PRINCIPAL_REFERENCE', kind: 'K8S_SERVICE_ACCOUNT_REFERENCE', reference: { ...account, namespace: null } }))).toEqual(['', '']);
    expect(identityQuestion(PG_ROLE)?.subject).toEqual({ kind: 'role', nativeId: 'app_reader' });
  });

  it('is offered from a finding about a role or an account', async () => {
    for (const [document, becomes] of [[ROLE_LEFT, true], [LEAVER_DOCUMENT, false]] as const) {
      TestBed.resetTestingModule();
      const page = await open(`/findings/detail?id=${document.finding.id}`);
      page.http.expectOne((r) => r.url.includes('/governance/')).flush(document);
      const el = await settle(page.harness);
      expect(q(el, 'ask-reaches')).not.toBeNull();
      expect(q(el, 'ask-becomes') !== null).toBe(becomes);
      expect(text(el, 'ask-reaches')).toContain(document.finding.object.nativeId);
    }
  });

  it.each([['ask-reaches', 'ask-reach', REACH_EVALUATIONS_URL], ['ask-becomes', 'ask-steps', STEPS_URL]])('%s fills the form, says so and sends nothing', async (button, mode, url) => {
    const page = await brought(pgRole(), button);
    expect((q(page.el, mode) as HTMLInputElement).checked).toBe(true);
    expect([value(page.el, 'source'), value(page.el, 'role')]).toEqual([role.source, '20001']);
    expect(text(page.el, 'handed-over')).toBe('The form holds a question about the identity of the page you came from. Nothing was sent: press Ask to send it.');
    expect(text(page.el, 'announcement')).toBe(text(page.el, 'handed-over'));
    page.http.verify();
    click(page.el, 'ask');
    page.render();
    expect(page.http.expectOne({ url, method: 'POST' }).request.body).toMatchObject({ domain: 'postgresql-privileges', source: role.source, subject: { kind: 'role', nativeId: '20001' } });
    expect(q(page.el, 'handed-over')).toBeNull();
  });

  it('fills the form of a directory and of a service account too', async () => {
    const guid = d.REAL_MEMBERSHIP.question.subject.nativeId;
    const user = await brought(principal(ref(d.REAL_MEMBERSHIP.question.source, 'ad.user', guid)));
    expect([value(user.el, 'domain'), value(user.el, 'account-type'), value(user.el, 'account')]).toEqual(['active-directory-membership', 'ad.user', guid]);
    const account = { ...references()[0].reference!, kind: 'ServiceAccount', name: 'runner', namespace: 'a' };
    const record = principal(ref(d.REAL_STEPS_KUBERNETES.question.source, 'k8s.subject', 'x'), { entityKind: 'PRINCIPAL_REFERENCE', reference: account });
    for (const button of ['ask-reaches', 'ask-becomes']) {
      const page = await brought(record, button);
      expect([value(page.el, 'account-namespace'), value(page.el, 'account-name')]).toEqual(['a', 'runner']);
      page.http.verify();
    }
  });

  it('leaves nothing in the address or in the history of the browser', async () => {
    const page = await brought();
    const router = TestBed.inject(Router);
    expect(router.url).toBe('/access');
    expect(JSON.stringify([router.lastSuccessfulNavigation()?.extras.state ?? null, history.state])).not.toContain('20001');
    expect(page.el).toBeTruthy();
  });

  it('is forgotten once it is read', async () => {
    const page = await brought();
    await page.harness.navigateByUrl('/session');
    page.http.match(() => true);
    await page.harness.navigateByUrl('/access');
    const again = await dress(page, CAPABILITIES);
    expect(q(again.el, 'handed-over')).toBeNull();
    expect(q(again.el, 'role')).toBeNull();
    expect(TestBed.inject(AccessHandover).take()).toBeNull();
  });

  const held = async () => {
    const page = await principalPage(pgRole());
    const handover = TestBed.inject(AccessHandover);
    const bring = () => {
      // as bring() does, without the navigation that would read it
      const go = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
      handover.bring({ ask: 'reach', question: identityQuestion(role)! });
      go.mockRestore();
    };
    return { page, handover, bring };
  };

  it('is forgotten when the session ends', async () => {
    const { page, handover, bring } = await held();
    bring();
    page.auth.state.set(false);
    TestBed.tick();
    page.auth.state.set(true); // somebody else signs in
    TestBed.tick();
    expect(handover.take()).toBeNull();
  });

  it.each([401, 403])('is forgotten when the core refuses the session with %s', async (status) => {
    const { page, handover, bring } = await held();
    bring();
    void page.harness.navigateByUrl('/sources');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/sources'));
    page.harness.detectChanges();
    TestBed.tick();
    bring(); // whatever happened before
    page.http.match(() => true).filter((r) => !r.cancelled).forEach((r) => r.flush(null, { status, statusText: 'x' }));
    TestBed.tick();
    expect(handover.over()).toBe(true);
    expect(handover.take()).toBeNull();
  });

  it('is forgotten when another page opens first', async () => {
    const { page, handover, bring } = await held();
    bring();
    await page.harness.navigateByUrl('/session');
    expect(handover.take()).toBeNull();
    bring();
    expect(handover.take()).not.toBeNull(); // it is there while nothing of this happens
    expect(handover.take()).toBeNull(); // and only once
  });

  it('says why nothing is in the form when the core does not offer the question for that source', async () => {
    for (const capabilities of [
      { ...CAPABILITIES, roleReach: undefined },
      { ...CAPABILITIES, domains: CAPABILITIES.domains.map((x) => ({ ...x, sources: x.sources.filter((s) => s !== role.source) })) },
    ] as AccessCapabilities[]) {
      const page = await brought(pgRole(), 'ask-reaches', capabilities);
      expect(text(page.el, 'handed-over')).toContain('cannot be asked: the core does not offer it for that source. This says nothing about the identity.');
      expect(q(page.el, 'role')).toBeNull();
      page.http.verify();
    }
  });
});
