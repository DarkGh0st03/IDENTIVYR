/*
 * "Who has this access?" on the access page (M2-12), through the real router, interceptor and HTTP testing backend, on
 * answers of the core (src/testing/inverse-access-documents.ts).
 */
import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { REAL_CAPABILITIES, REAL_CONFIRMED } from '../../testing/access-documents';
import { ACCESS_CAPABILITIES, INVERSE_EVALUATION, INVERSE_QUESTION, violations } from '../../testing/contract-schema';
import {
  INVERSE_CAPABILITIES,
  REAL_WHO_CUT_SHORT,
  REAL_WHO_DIRECTORY,
  REAL_WHO_DIRECTORY_OLD,
  REAL_WHO_KUBERNETES,
  REAL_WHO_POSTGRESQL,
} from '../../testing/inverse-access-documents';
import { all, carriesOverride, open, overridden, q, settle } from '../../testing/page-harness';
import { ACCESS_CAPABILITIES_URL, ACCESS_EVALUATIONS_URL, INVERSE_EVALUATIONS_URL } from './access-api';
import { AccessCapabilities, InverseAccessEvaluation } from './access.models';
import { RowParts } from './row-parts';

const EVERY: ReadonlyArray<[string, InverseAccessEvaluation]> = [
  ['Kubernetes', REAL_WHO_KUBERNETES],
  ['PostgreSQL', REAL_WHO_POSTGRESQL],
  ['Active Directory', REAL_WHO_DIRECTORY],
  ['Active Directory, old connector', REAL_WHO_DIRECTORY_OLD],
  ['PostgreSQL, cut short', REAL_WHO_CUT_SHORT],
];
const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLElement).click();

function type(el: HTMLElement, id: string, value: string): void {
  const field = q(el, id) as HTMLInputElement;
  field.value = value;
  field.dispatchEvent(new Event(field.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
}

async function ready(capabilities: AccessCapabilities = INVERSE_CAPABILITIES) {
  const page = await open('/access');
  page.http.expectOne({ url: ACCESS_CAPABILITIES_URL, method: 'GET' }).flush(capabilities);
  const el = await settle(page.harness);
  const render = () => {
    TestBed.tick();
    page.harness.detectChanges();
  };
  return { ...page, el, render };
}

/** The form of a domain, asking who has the access, filled in with the given fields. */
async function filled(domain: string, fields: Record<string, string>) {
  const page = await ready();
  type(page.el, 'domain', domain);
  page.render();
  click(page.el, 'ask-inverse');
  page.render();
  for (const [id, value] of Object.entries(fields)) {
    type(page.el, id, value);
    page.render();
  }
  return page;
}

const SOURCE = INVERSE_CAPABILITIES.domains[0].sources[0];
const PODS = { source: SOURCE, verb: 'get', resource: 'pods', namespace: 'a' };

async function asked() {
  const page = await filled('kubernetes-rbac', PODS);
  click(page.el, 'ask');
  page.render();
  return { ...page, request: page.http.expectOne({ url: INVERSE_EVALUATIONS_URL, method: 'POST' }) };
}

async function answered(document: unknown) {
  const page = await asked();
  page.request.flush(document as object);
  await settle(page.harness);
  return page;
}

const vary = (document: InverseAccessEvaluation, change: (d: InverseAccessEvaluation) => void) => {
  const copy = structuredClone(document);
  change(copy);
  return copy;
};

/** Puts a copy of the confirmed subject, with its certainty, in another list. */
const moved = (d: InverseAccessEvaluation, list: 'unknown' | 'potential', count: 'UNKNOWN' | 'POTENTIAL') => {
  d[list].push(structuredClone(d.confirmed[0]));
  d.counts[count] += 1;
  d.counts.candidates += 1;
};

describe('Inverse contract', () => {
  it.each(EVERY)('%s conforms to the format', (_, document) => {
    expect(violations(document, INVERSE_EVALUATION)).toEqual([]);
  });

  it('describes capabilities with and without inverse questions', () => {
    expect(violations(INVERSE_CAPABILITIES, ACCESS_CAPABILITIES)).toEqual([]);
    expect(violations(vary(REAL_WHO_KUBERNETES, (d) => (d.counts.DENIED = 7)), INVERSE_EVALUATION)).not.toEqual([]);
    expect(violations(vary(REAL_WHO_KUBERNETES, (d) => (d.subjectSet.enumerable = true)), INVERSE_EVALUATION)).not.toEqual([]);
  });
});

describe('Asking who has an access', () => {
  it('is offered only by a core that answers it, in formats the console knows', async () => {
    expect(q((await ready()).el, 'ask-inverse')).not.toBeNull();
    for (const capabilities of [
      REAL_CAPABILITIES,
      { ...INVERSE_CAPABILITIES, inverseQuestionFormat: 'inverse-access-question/2' },
      { ...INVERSE_CAPABILITIES, inverseEvaluationFormat: 'inverse-access-evaluation/2' },
      { ...INVERSE_CAPABILITIES, domains: INVERSE_CAPABILITIES.domains.map((d) => ({ ...d, questions: ['forward'] })) },
    ]) {
      TestBed.resetTestingModule();
      const { el } = await ready(capabilities);
      expect(q(el, 'question-form')).not.toBeNull();
      expect(q(el, 'ask-inverse')).toBeNull();
      expect(el.querySelector('.hint')!.textContent).toContain('Ask whether a subject can do something, according to');
    }
  });

  it('is named by the introduction where it can be asked', async () => {
    expect((await ready()).el.querySelector('.hint')!.textContent).toContain('Ask whether a subject can do something, or who can, according to');
  });

  it('stays chosen in another domain that answers it, and not in one that does not', async () => {
    const domains = INVERSE_CAPABILITIES.domains.map((d) => (d.domain === 'active-directory-membership' ? { ...d, questions: ['forward'] } : d));
    const page = await ready({ ...INVERSE_CAPABILITIES, domains });
    click(page.el, 'ask-inverse');
    page.render();
    type(page.el, 'domain', 'postgresql-privileges');
    page.render();
    expect((q(page.el, 'ask-inverse') as HTMLInputElement).checked).toBe(true);
    expect(q(page.el, 'role')).toBeNull();
    type(page.el, 'domain', 'active-directory-membership');
    page.render();
    expect(q(page.el, 'ask-inverse')).toBeNull();
    expect(q(page.el, 'inverse-hint')).toBeNull();
    expect(q(page.el, 'account')).not.toBeNull(); // the form asks about one subject again
  });

  it('does not warn about spaces in supposed groups, which it does not send', async () => {
    const page = await ready();
    click(page.el, 'suppose-groups');
    page.render();
    type(page.el, 'groups', ' ops');
    page.render();
    expect(q(page.el, 'spaces')).not.toBeNull();
    click(page.el, 'ask-inverse');
    page.render();
    expect(q(page.el, 'spaces')).toBeNull();
  });

  it('starts from the question about one subject, and says what the other one costs', async () => {
    const page = await ready();
    expect((q(page.el, 'ask-forward') as HTMLInputElement).checked).toBe(true);
    expect(q(page.el, 'user')).not.toBeNull();
    expect(q(page.el, 'inverse-hint')).toBeNull();
    click(page.el, 'ask-inverse');
    page.render();
    expect(text(page.el, 'inverse-hint')).toBe(
      'The core evaluates every subject it knows, one by one, and answers nobody else meanwhile. This can take much longer than a question about one subject. With more than 1000 subjects it refuses the question.',
    );
    for (const id of ['user', 'suppose-groups']) expect(q(page.el, id)).toBeNull();
  });

  it.each([
    ['kubernetes-rbac', PODS, { verb: 'get', apiGroup: '', resource: 'pods', subresource: null, namespace: 'a', name: null, url: null }],
    [
      'postgresql-privileges',
      { 'object-type': 'pg.relation', privilege: 'SELECT', 'object-id': 'schema:app.s/5.17000' },
      { privilege: 'SELECT', type: 'pg.relation', nativeId: 'schema:app.s/5.17000' },
    ],
    [
      'active-directory-membership',
      { group: '50c9b5e7-cf3a-331e-a31c-43f9a14c781b' },
      { action: 'member', type: 'ad.group', nativeId: '50c9b5e7-cf3a-331e-a31c-43f9a14c781b' },
    ],
  ])('sends the request alone: %s', async (domain, fields, request) => {
    const source = INVERSE_CAPABILITIES.domains.find((d) => d.domain === domain)!.sources[0];
    const page = await filled(domain, { source, ...fields });
    for (const id of ['role', 'account', 'person', 'subject-kind', 'account-type']) expect(q(page.el, id)).toBeNull();
    click(page.el, 'ask');
    page.render();
    const { request: sent } = page.http.expectOne({ url: INVERSE_EVALUATIONS_URL, method: 'POST' });
    expect(sent.body).toEqual({ format: 'inverse-access-question/1', domain, source, request });
    expect(violations(sent.body, INVERSE_QUESTION)).toEqual([]);
    expect(sent.urlWithParams).toBe(INVERSE_EVALUATIONS_URL);
    page.http.expectNone(ACCESS_EVALUATIONS_URL);
  });

  it('keeps the request when the kind of question changes, and forgets nothing of the subject', async () => {
    const page = await filled('kubernetes-rbac', PODS);
    click(page.el, 'ask-forward');
    page.render();
    type(page.el, 'user', 'alice ');
    page.render();
    expect(q(page.el, 'spaces')).not.toBeNull();
    click(page.el, 'ask-inverse');
    page.render();
    expect(q(page.el, 'spaces')).toBeNull(); // the name is not sent
    expect((q(page.el, 'resource') as HTMLInputElement).value).toBe('pods');
  });

  it('calls too many subjects a limit, and not a fault of the question', async () => {
    const page = await asked();
    const body = { format: 'access-refusal/1', code: 'inverse-max-candidates', why: 'too many', meaning: 'x' };
    page.request.flush(body, { status: 422, statusText: 'x' });
    await settle(page.harness);
    expect(page.el.textContent).toContain('Stopped at a limit');
    expect(q(page.el, 'inverse-answer')).toBeNull();
  });
});

describe('Who has the access', () => {
  it('says before the lists that somebody may be missing, and why', async () => {
    const { el } = await answered(REAL_WHO_KUBERNETES);
    expect(text(el, 'incomplete')).toMatch(/^Somebody who is not listed may have the access too\. The core cannot name every subject, because: /);
    expect(text(el, 'incomplete')).toContain('user-groups-not-observed');
    expect(q(el, 'complete')).toBeNull();
    expect(q(el, 'incomplete')!.compareDocumentPosition(q(el, 'confirmed')!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(text(el, 'announcement')).toBe('Answer: 1 confirmed, 0 not determinable. Somebody who is not listed may have the access too');
  });

  it('says that nobody is missing only when the core does', async () => {
    const { el } = await answered(REAL_WHO_POSTGRESQL);
    expect(text(el, 'complete')).toBe(
      'Nobody is missing from this answer, according to the core: every subject of this source that could have the access was evaluated. That holds within the limits below.',
    );
    expect(q(el, 'incomplete')).toBeNull();
    expect(text(el, 'counts')).toContain('Of 18 known subjects: 3 confirmed, 0 not determinable, 0 potential, 15 denied, 0 not evaluated');
  });

  it('gives every subject its own certainty', async () => {
    const lines = async (d: InverseAccessEvaluation) => all((await answered(d)).el, '[data-testid="line"]').map((l) => l.textContent!);
    const directory = await lines(REAL_WHO_DIRECTORY);
    expect(directory).toHaveLength(2);
    directory.forEach((l) => expect(l).toContain('Established fact'));
    TestBed.resetTestingModule();
    const { el } = await answered(vary(REAL_WHO_DIRECTORY, (d) => (d.confirmed[1].definitive = false)));
    expect(all(el, '[data-testid="line"] .tag').map((t) => t.classList.contains('tag-candidate'))).toEqual([false, true]); // only a fact looks like one
    TestBed.resetTestingModule();
    const roles = await lines(REAL_WHO_POSTGRESQL);
    expect(roles).toHaveLength(3);
    roles.forEach((l) => expect(l).toContain('Uncertain evidence, not an established fact'));
    expect(roles[1]).toContain('16390');
    expect(roles[1]).toContain('Reservations (2)');
  });

  it('shows those nobody can tell about beside the others, and never as without the access', async () => {
    const { el } = await answered(REAL_WHO_DIRECTORY_OLD);
    expect(text(el, 'confirmed')).toContain('None of the evaluated subjects is confirmed');
    expect(text(el, 'unknown')).toContain('These are not without the access');
    expect(all(q(el, 'unknown') as HTMLElement, '[data-testid="line"]')).toHaveLength(4);
    expect(text(el, 'unknown')).toContain('evidence-from-superseded-connector');
    expect(text(el, 'announcement')).toContain('4 not determinable');
    expect(el.textContent).not.toContain('no explanation');
  });

  it('names those the core did not get to, and never says that they lack the access', async () => {
    const { el } = await answered(REAL_WHO_CUT_SHORT);
    expect(text(el, 'not-evaluated')).toContain('Nothing is known about these');
    expect(all(q(el, 'not-evaluated') as HTMLElement, 'li').map((l) => l.textContent)).toHaveLength(17);
    expect(text(el, 'not-evaluated')).toContain('PUBLIC');
    expect(text(el, 'incomplete')).toContain('it ran out before every subject was evaluated');
    expect(text(el, 'counts')).toContain('Of 18 known subjects: 1 confirmed, 0 not determinable, 0 potential, 0 denied, 17 not evaluated');
    expect(text(el, 'announcement')).toContain('17 not evaluated');
    TestBed.resetTestingModule();
    expect(q((await answered(REAL_WHO_POSTGRESQL)).el, 'not-evaluated')).toBeNull();
  });

  it('is not complete when somebody was not evaluated', async () => {
    const d = vary(REAL_WHO_CUT_SHORT, (x) => (x.subjectSet = { enumerable: true, notice: null, reasons: [] }));
    expect(q((await answered(d)).el, 'inverse-answer')).toBeNull();
  });

  it('says what PUBLIC is', async () => {
    const { el } = await answered(vary(REAL_WHO_POSTGRESQL, (d) => (d.confirmed[0].subject = { ...d.confirmed[0].subject, type: 'pg.public', nativeId: 'PUBLIC' })));
    expect(all(el, '[data-testid="everybody"]').map((e) => e.textContent)).toEqual(['PUBLIC is no role: what it has, every role of the server has.']);
  });

  it('counts the denied without naming them, with what the denials leave open', async () => {
    const { el } = await answered(REAL_WHO_POSTGRESQL);
    expect(text(el, 'denied')).toContain('does not name them');
    expect(text(el, 'denied')).toContain('15 of 15: Indirect ways to the same effect are not evaluated');
  });

  it('calls a member of a group a member', async () => {
    expect((await answered(REAL_WHO_DIRECTORY)).el.textContent).toContain('Members (2)');
    TestBed.resetTestingModule();
    expect((await answered(REAL_WHO_POSTGRESQL)).el.textContent).toContain('Have the access (3)');
  });

  it('shows a potential access, a hypothesis and an invented member for what they are', async () => {
    const { el } = await answered(
      vary(REAL_WHO_KUBERNETES, (d) => {
        const [line] = d.confirmed;
        line.askedAs = { source: SOURCE, type: 'k8s.user', nativeId: 'identivyr-any-member' };
        line.conditionalOn = ['declaredGroups'];
        d.potential = [{ ...structuredClone(line), askedAs: null, conditionalOn: [], residualConditions: [{ code: 'premise-unknown', detail: 'x/y' }] }];
        d.counts = { candidates: 3, CONFIRMED: 1, POTENTIAL: 1, UNKNOWN: 0, DENIED: 1, NOT_EVALUATED: 0 };
      }),
    );
    expect(text(el, 'asked-as')).toContain('invented member of this group alone');
    expect(text(el, 'asked-as')).toContain('identivyr-any-member');
    expect(text(el, 'conditional')).toContain('Only under a hypothesis: declaredGroups');
    expect(el.textContent).toContain('Potential: not a confirmed access (1)');
    expect(text(el, 'potential')).toMatch(
      /^These could give themselves the access, if every open precondition holds\. This answer does not say whether they have it already\./,
    );
    expect(text(el, 'potential')).toContain('What must still hold');
    expect(text(el, 'potential')).toContain('x/y');
  });

  it('repeats the question, and the limits', async () => {
    const { el } = await answered(REAL_WHO_KUBERNETES);
    expect(text(el, 'asked')).toContain('Core group (the empty name)');
    expect(text(el, 'asked')).toContain('L1');
    expect(all(el, '[data-testid="limits"] li')).toHaveLength(REAL_WHO_KUBERNETES.limits.length);
    expect(text(el, 'unmodelled')).toContain('Acting as another user by impersonation');
    expect(text(el, 'provenance')).toContain(REAL_WHO_KUBERNETES.digests.question);
  });

  it('explains every code of the inverse evaluator', async () => {
    const codes = [
      'access-of-unlisted-subjects', 'service-account-not-observed', 'server-version-not-determined', 'subject-not-evaluable', 'subject-not-observed',
      'subject-not-readable', 'subject-type-not-evaluable', 'subjects-incomplete', 'user-groups-not-observed',
      'work-limit-reached',
    ];
    const { el } = await answered(vary(REAL_WHO_KUBERNETES, (d) => (d.subjectSet.reasons = codes.map((code) => ({ code, detail: '' })))));
    codes.forEach((code) => expect(text(el, 'incomplete')).toContain(code));
    expect(text(el, 'incomplete')).not.toContain('no explanation');
  });

  it.each<[string, (d: InverseAccessEvaluation) => void]>([
    ['a list shorter than its number', (d) => d.confirmed.pop()],
    ['numbers that do not add up', (d) => (d.counts.candidates += 1)],
    ['a number the console does not know', (d) => Object.assign(d.counts, { NOT_ASKED: 0 })],
    ['no word on who may be missing', (d) => delete (d as Partial<InverseAccessEvaluation>).subjectSet],
    ['a complete set with reasons against it', (d) => (d.subjectSet.enumerable = true)],
    ['an established fact on uncertain evidence', (d) => (d.confirmed[0].definitive = true)],
    ['no list of the unknown', (d) => delete (d as Partial<InverseAccessEvaluation>).unknown],
    ['no list of those not evaluated', (d) => delete (d as Partial<InverseAccessEvaluation>).notEvaluated],
    ['more not evaluated than it counts', (d) => d.notEvaluated.push(d.confirmed[0].subject)],
    ['a number below zero', (d) => ((d.counts.candidates -= d.counts.DENIED + 1), (d.counts.DENIED = -1))],
    ['no total', (d) => delete (d.counts as Partial<typeof d.counts>).candidates],
    ['a certainty for somebody it cannot determine', (d) => moved(d, 'unknown', 'UNKNOWN')],
    ['no certainty for somebody confirmed', (d) => (d.confirmed[0].currency = null)],
    ['a malformed subject asked in place of a group', (d) => (d.confirmed[0].askedAs = 'x' as never)],
    ['malformed notes', (d) => (d.confirmed[0].notes = ['x'] as never)],
    ['malformed reasons of a subject', (d) => (d.confirmed[0].reasons = ['x'] as never)],
    ['malformed open conditions', (d) => (d.confirmed[0].residualConditions = ['x'] as never)],
    ['a malformed subject not evaluated', (d) => ((d.notEvaluated = ['x'] as never), (d.counts.NOT_EVALUATED = 1), (d.counts.candidates += 1))],
    ['a set neither complete nor incomplete', (d) => (d.subjectSet.enumerable = null as never)],
    ['malformed reasons for who may be missing', (d) => (d.subjectSet.reasons = ['x'] as never)],
    ['a malformed number of open denials', (d) => (d.deniedReasons = { 'cross-consistency-scope': '1' } as never)],
    ['no time', (d) => delete (d.provenance as Partial<typeof d.provenance>).evaluatedAt],
    ['no epochs', (d) => delete (d.provenance as Partial<typeof d.provenance>).epochs],
    ['no question', (d) => (d.question = null as never)],
    ['no digests', (d) => (d.digests = null as never)],
    ['no limits', (d) => delete (d as Partial<InverseAccessEvaluation>).limits],
    ['another format', (d) => (d.format = 'inverse-access-evaluation/2' as never)],
  ])('concludes nothing from an answer with %s', async (_, change) => {
    const { el } = await answered(vary(REAL_WHO_KUBERNETES, change));
    expect(q(el, 'inverse-answer')).toBeNull();
    expect(text(el, 'unknown-format')).toContain('Conclude nothing from it');
  });

  it('does not take an answer about everybody for one about a subject', async () => {
    const page = await ready();
    for (const [id, value] of Object.entries({ ...PODS, user: 'alice' })) {
      type(page.el, id, value);
      page.render();
    }
    click(page.el, 'ask');
    page.render();
    page.http.expectOne(ACCESS_EVALUATIONS_URL).flush(REAL_WHO_KUBERNETES);
    await settle(page.harness);
    expect(q(page.el, 'inverse-answer')).toBeNull();
    expect(q(page.el, 'unknown-format')).not.toBeNull();
  });

  it('keeps speaking of the domain of the answer when another one is chosen', async () => {
    const [kubernetes, ...rest] = INVERSE_CAPABILITIES.domains;
    const page = await ready({ ...INVERSE_CAPABILITIES, domains: [{ ...kubernetes, steps: ['impersonate'] }, ...rest] });
    click(page.el, 'ask-inverse');
    page.render();
    for (const [id, value] of Object.entries(PODS)) {
      type(page.el, id, value);
      page.render();
    }
    click(page.el, 'ask');
    page.render();
    page.http.expectOne(INVERSE_EVALUATIONS_URL).flush(REAL_WHO_KUBERNETES);
    await settle(page.harness);
    const before = [text(page.el, 'no-steps'), text(page.el, 'unmodelled')];
    expect(before[0]).toContain('does not look for steps');
    type(page.el, 'domain', 'active-directory-membership');
    page.render();
    expect(q(page.el, 'edited')).not.toBeNull();
    expect([text(page.el, 'no-steps'), text(page.el, 'unmodelled')]).toEqual(before);
  });

  it('does not take the answer to one kind of question for the other', async () => {
    const { el } = await answered(REAL_CONFIRMED);
    expect(q(el, 'answer')).toBeNull();
    expect(q(el, 'unknown-format')).not.toBeNull();
  });

  it('says when the form no longer asks what was answered', async () => {
    const page = await answered(REAL_WHO_KUBERNETES);
    expect(q(page.el, 'edited')).toBeNull();
    click(page.el, 'ask-forward');
    page.render();
    expect(q(page.el, 'edited')).not.toBeNull();
    expect(q(page.el, 'inverse-answer')).not.toBeNull();
  });

  it.each(EVERY)('never writes a character that reverses the text as it is: %s', async (_, document) => {
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      if (carriesOverride((await answered(variant)).el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);
});

describe('The whole text of who has an access, so that nothing can go missing unnoticed', () => {
  const words = (el: Element | null | undefined) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
  const facts = (el: HTMLElement, id: string) => all(el, `[data-testid="${id}"] dt`).map((dt) => [words(dt), words(dt.nextElementSibling)]);

  it('of the numbers, the question and the headings', async () => {
    const d = REAL_WHO_CUT_SHORT;
    const { el } = await answered(d);
    const n = d.counts;
    expect(text(el, 'counts')).toBe(
      `Of ${n.candidates} known subjects: ${n.CONFIRMED} confirmed, ${n.UNKNOWN} not determinable, ${n.POTENTIAL} potential, ${n.DENIED} denied, ` +
        `${n.NOT_EVALUATED} not evaluated. Evaluated at ${d.provenance.evaluatedAt}.`,
    );
    expect(facts(el, 'asked')).toEqual([
      ['Domain and source', `${d.question.domain}, ${d.question.source}`],
      ['Privilege', d.question.request['privilege']],
      ['Object type', d.question.request['type']],
      ['Object identifier', d.question.request['nativeId']],
      ['Layer', 'L1: what the authorization data of the target grant'],
    ]);
    const headings = all(el, '[data-testid="inverse-answer"] h4').map(words);
    for (const heading of [`Have the access (${n.CONFIRMED})`, `Not determinable (${n.UNKNOWN})`, `Not evaluated (${n.NOT_EVALUATED})`, `Denied (${n.DENIED})`]) {
      expect(headings).toContain(heading);
    }
  });

  it('of what the denials leave open, the limits and the provenance', async () => {
    const d = vary(REAL_WHO_KUBERNETES, (c) => {
      c.counts.candidates += 7 - c.counts.DENIED;
      c.counts.DENIED = 7;
      c.deniedReasons = { 'cross-consistency-scope': 7, 'a-new-code': 2 };
      c.provenance.assumptions = { supposed: 'x' };
    });
    const { el } = await answered(d);
    const open = all(el, '[data-testid="denied"] li').map(words);
    expect(open).toHaveLength(2);
    expect(open.find((o) => o.startsWith('7 of 7: '))).toMatch(/one single moment\. cross-consistency-scope$/);
    expect(open).toContain('2 of 7: The console has no explanation of this code. a-new-code');
    expect(all(el, '[data-testid="limits"] li').map(words)).toEqual(d.limits);
    const p = d.provenance;
    expect(facts(el, 'provenance').slice(0, 1 + Object.keys(p.domain).length)).toEqual([
      ['Evaluator', `${p.evaluator}, version ${p.evaluatorVersion}`],
      ...Object.entries(p.domain).map(([k, v]) => [`Taken as given: ${k}`, v]),
    ]);
    expect(facts(el, 'provenance')).toEqual(expect.arrayContaining([...Object.entries(p.epochs).map(([k, v]) => [`Epoch of ${k}`, v]), ['Projection configuration', p.configurationDigest]]));
  });
});

describe('A long list of subjects', () => {
  type List = 'confirmed' | 'unknown' | 'potential' | 'notEvaluated';
  const COUNT = { confirmed: 'CONFIRMED', unknown: 'UNKNOWN', potential: 'POTENTIAL', notEvaluated: 'NOT_EVALUATED' } as const;
  const PART: Record<List, string> = { confirmed: 'confirmed', unknown: 'unknown', potential: 'potential', notEvaluated: 'not-evaluated' };
  const OTHERS = 'The others are in this answer too: search, or show more.';

  /** So many subjects in one list, called s-0, S-1, s-2 and so on. */
  const many = (n: number, list: List = 'confirmed') =>
    vary(REAL_WHO_KUBERNETES, (d) => {
      const line = d.confirmed[0];
      const ref = (i: number) => ({ ...line.subject, nativeId: `${i % 2 ? 'S' : 's'}-${i}` });
      d.confirmed = [];
      if (list === 'notEvaluated') {
        d.notEvaluated = Array.from({ length: n }, (_, i) => ref(i));
      } else {
        d[list] = Array.from({ length: n }, (_, i) => ({ ...line, ...(list === 'unknown' ? { currency: null, definitive: false } : {}), subject: ref(i) }));
      }
      d.counts = { candidates: n, CONFIRMED: 0, POTENTIAL: 0, UNKNOWN: 0, DENIED: 0, NOT_EVALUATED: 0, [COUNT[list]]: n };
    });
  const rows = (el: HTMLElement) => all(el, '[data-testid="inverse-answer"] ul.path > li');
  const names = (el: HTMLElement) => rows(el).map((r) => /s-\d+/i.exec(r.textContent!)![0]);

  it('is written whole, with nothing added, up to 200 subjects', async () => {
    const { el } = await answered(many(200));
    expect(rows(el)).toHaveLength(200);
    for (const id of ['part-search', 'part-shown', 'part-more']) expect(q(el, id)).toBeNull();
  });

  it('is written in part from 201 on, and says so', async () => {
    const page = await answered(many(201));
    expect(rows(page.el)).toHaveLength(200);
    expect(page.el.textContent).toContain('Have the access (201)');
    expect(text(page.el, 'part-shown')).toBe(`Shown: the first 200 of 201. ${OTHERS}`);
    expect(q(page.el, 'part-shown')!.getAttribute('role')).toBe('status');
    expect(text(page.el, 'part-more')).toBe('Show 1 more');
    click(page.el, 'part-more');
    page.render();
    expect(rows(page.el)).toHaveLength(201);
    expect(text(page.el, 'part-shown')).toBe('Shown: all 201.');
    expect(q(page.el, 'part-more')).toBeNull();
    expect(document.activeElement).toBe(rows(page.el)[200]); // the first of the new ones
  });

  it('keeps the order of the core, and leads to every subject of the longest answer', async () => {
    const page = await answered(many(20_400));
    expect(names(page.el).slice(0, 3)).toEqual(['s-0', 'S-1', 's-2']);
    expect(text(page.el, 'part-shown')).toBe(`Shown: the first 200 of 20400. ${OTHERS}`);
    click(page.el, 'part-more');
    page.render();
    expect(names(page.el).slice(199, 202)).toEqual(['S-199', 's-200', 'S-201']);
    expect(rows(page.el)).toHaveLength(400);
    expect(text(page.el, 'part-shown')).toBe(`Shown: the first 400 of 20400. ${OTHERS}`);
    type(page.el, 'part-search', ' s-20399 ');
    page.render();
    expect(names(page.el)).toEqual(['S-20399']);
    expect(text(page.el, 'part-shown')).toBe('Shown: the 1 that matches, out of 20400.');
    type(page.el, 'part-search', 's-2039');
    page.render();
    expect(text(page.el, 'part-shown')).toBe('Shown: the 11 that match, out of 20400.');
    type(page.el, 'part-search', 's-20');
    page.render();
    expect(rows(page.el)).toHaveLength(200);
    expect(text(page.el, 'part-shown')).toBe(`Shown: the first 200 of the 511 that match, out of 20400. ${OTHERS}`);
    page.http.verify(); // nothing is asked of the core
  });

  it.each([
    ['confirmed', 'Have the access'],
    ['unknown', 'Not determinable'],
    ['potential', 'Potential'],
    ['notEvaluated', 'Not evaluated'],
  ] as const)('does not let a search without a match look like no access: %s', async (list, name) => {
    const page = await answered(many(201, list));
    const part = q(page.el, PART[list]) as HTMLElement;
    expect(part.querySelectorAll('ul.path > li')).toHaveLength(200);
    expect(q(part, 'part-search')!.getAttribute('aria-label')).toBe(`Identifier contains, in the list ${name}`);
    type(part, 'part-search', 'nobody');
    page.render();
    expect(rows(page.el)).toHaveLength(0);
    expect(text(part, 'part-shown')).toBe(
      `No identifier in the list "${name}" contains this. That does not say that the subject is without the access: it can be in another list of this ` +
        'answer, among the denied, who are only counted, or not known to the core.',
    );
    expect(q(part, 'part-more')).toBeNull();
  });

  it('calls the list of a group Members in its search too', async () => {
    const page = await answered(vary(REAL_WHO_DIRECTORY, (d) => {
      d.confirmed = Array.from({ length: 201 }, () => structuredClone(d.confirmed[0]));
      d.counts = { ...d.counts, candidates: d.counts.candidates - d.counts.CONFIRMED + 201, CONFIRMED: 201 };
    }));
    expect(q(page.el, 'part-search')!.getAttribute('aria-label')).toBe('Identifier contains, in the list Members');
  });

  it('starts again with another answer', async () => {
    const page = await answered(many(1_000));
    click(page.el, 'part-more');
    page.render();
    type(page.el, 'part-search', 's-7');
    page.render();
    click(page.el, 'ask');
    page.render();
    page.http.expectOne({ url: INVERSE_EVALUATIONS_URL, method: 'POST' }).flush(many(900));
    await settle(page.harness);
    expect((q(page.el, 'part-search') as HTMLInputElement).value).toBe('');
    expect(rows(page.el)).toHaveLength(200);
    expect(text(page.el, 'part-shown')).toBe(`Shown: the first 200 of 900. ${OTHERS}`);
  });

  it('starts again with another list, where the page keeps the old one in its place', () => {
    const list = signal(Array.from({ length: 1_000 }, (_, i) => `s-${i}`));
    const parts = new RowParts(list, (name) => name);
    parts.wanted.set('s-7');
    parts.more();
    expect(parts.shown()).toHaveLength(111);
    list.set(Array.from({ length: 900 }, (_, i) => `t-${i}`));
    expect(parts.wanted()).toBe('');
    expect(parts.shown()).toHaveLength(200);
  });
});
