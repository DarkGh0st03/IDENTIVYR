/*
 * "What does this account reach?" on the access page (FR-049), through the real router, interceptor and HTTP testing backend, on
 * answers of the core (src/testing/reach-documents.ts).
 */
import { TestBed } from '@angular/core/testing';
import { REAL_CONFIRMED } from '../../testing/access-documents';
import { ACCESS_CAPABILITIES, ACCESS_REFUSAL, REACH_EVALUATION, REACH_QUESTION, violations } from '../../testing/contract-schema';
import { INVERSE_CAPABILITIES } from '../../testing/inverse-access-documents';
import { all, carriesOverride, open, overridden, q, settle } from '../../testing/page-harness';
import {
  REACH_BUILT,
  REACH_CAPABILITIES,
  REACH_CUT_SHORT,
  REAL_REACH_COMPLETE,
  REAL_REACH_COVERAGE,
  REAL_REACH_EMPTY,
  REAL_REACH_EMPTY_INCOMPLETE,
  REAL_REACH_EVERY_NAMESPACE,
  REAL_REACH_NOT_OBSERVED,
  REAL_REACH_PARTS,
  REAL_REACH_REFUSALS,
  REAL_REACH_ROLE_NOT_FOUND,
  REAL_REACH_UNKNOWN,
  REAL_REACH_WILDCARD,
} from '../../testing/reach-documents';
import { ACCESS_CAPABILITIES_URL, ACCESS_EVALUATIONS_URL, REACH_EVALUATIONS_URL } from './access-api';
import { AccessCapabilities, ReachEvaluation, ReachLine } from './access.models';
import { NOT_PRECISE, permissions } from './reach-permissions';
import { reachMeaning } from './reach-text';

const EVERY: ReadonlyArray<[string, ReachEvaluation]> = [
  ['complete', REAL_REACH_COMPLETE],
  ['every namespace', REAL_REACH_EVERY_NAMESPACE],
  ['a part read only in part', REAL_REACH_COVERAGE],
  ['a role that was not found', REAL_REACH_ROLE_NOT_FOUND],
  ['empty', REAL_REACH_EMPTY],
  ['empty and incomplete', REAL_REACH_EMPTY_INCOMPLETE],
  ['an account that nobody observed', REAL_REACH_NOT_OBSERVED],
  ['wildcards', REAL_REACH_WILDCARD],
  ['parts', REAL_REACH_PARTS],
  ['not determinable', REAL_REACH_UNKNOWN],
  ['cut short', REACH_CUT_SHORT],
  ['every part of the format', REACH_BUILT],
];

/** The text as it is read: what is a block or an item of a list stands apart from its neighbours. */
const read = (node: Node): string =>
  node.nodeType === Node.TEXT_NODE ? (node.textContent ?? '') : [...node.childNodes].map(read).join('').replace(/^|$/g, /^(LI|UL|DL|DT|DD|P|DIV)$/.test(node.nodeName) ? ' ' : '');
const words = (el: Element | null | undefined) => (el ? read(el) : '').replace(/\s+/g, ' ').trim();
const text = (el: HTMLElement, id: string) => words(q(el, id));
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLElement).click();
const value = (el: HTMLElement, id: string) => (q(el, id) as HTMLInputElement).value;
const before = (a: Element, b: Element) => Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

function type(el: HTMLElement, id: string, to: string): void {
  const field = q(el, id) as HTMLInputElement;
  field.value = to;
  field.dispatchEvent(new Event(field.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
}

async function ready(capabilities: AccessCapabilities = REACH_CAPABILITIES) {
  const page = await open('/access');
  page.http.expectOne({ url: ACCESS_CAPABILITIES_URL, method: 'GET' }).flush(capabilities);
  const el = await settle(page.harness);
  const render = () => {
    TestBed.tick();
    page.harness.detectChanges();
  };
  return { ...page, el, render };
}

/** The page with the question that a document answers, sent. */
async function asked({ question }: Pick<ReachEvaluation, 'question'> = REAL_REACH_COMPLETE) {
  const page = await ready({
    ...REACH_CAPABILITIES,
    domains: REACH_CAPABILITIES.domains.map((d) => (d.domain === 'kubernetes-rbac' ? { ...d, sources: [...new Set([...d.sources, question.source])] } : d)),
  });
  click(page.el, 'ask-reach');
  page.render();
  const [namespace, name] = question.subject.name.split(':').slice(2);
  for (const [id, to] of [['source', question.source], ['account-namespace', namespace], ['account-name', name], ['within', question.within ?? '']]) {
    type(page.el, id, to);
    page.render();
  }
  click(page.el, 'ask');
  page.render();
  return { ...page, request: page.http.expectOne({ url: REACH_EVALUATIONS_URL, method: 'POST' }) };
}

async function answered(document: ReachEvaluation, about: ReachEvaluation = document) {
  TestBed.resetTestingModule();
  const page = await asked(about);
  page.request.flush(document);
  await settle(page.harness);
  return page;
}

const vary = (document: ReachEvaluation, change: (d: ReachEvaluation) => void) => {
  const copy = structuredClone(document);
  change(copy);
  return copy;
};
const lines = (el: HTMLElement, list: 'confirmed' | 'unknown') => all(q(el, list) as HTMLElement, '[data-testid="line"]') as HTMLElement[];
/** The value of a label of the rule in a line. */
const written = (line: HTMLElement, label: string) => {
  const dt = all(line, '[data-testid="rule"] dt').find((d) => words(d) === label);
  return dt === undefined ? null : words(dt.nextElementSibling);
};

describe('Reach contract', () => {
  it.each(EVERY)('%s conforms to the format, and the page shows it', async (_, document) => {
    expect(violations(document, REACH_EVALUATION)).toEqual([]);
    const { el } = await answered(document);
    expect(q(el, 'reach-answer')).not.toBeNull();
    expect(lines(el, 'confirmed')).toHaveLength(document.counts.CONFIRMED);
    expect(lines(el, 'unknown')).toHaveLength(document.counts.UNKNOWN);
  });

  it('describes the capabilities and the refusals, and notices drift', () => {
    expect(violations(REACH_CAPABILITIES, ACCESS_CAPABILITIES)).toEqual([]);
    Object.values(REAL_REACH_REFUSALS).forEach((r) => expect(violations(r.body, ACCESS_REFUSAL)).toEqual([]));
    for (const change of [
      (d: ReachEvaluation) => (d.complete = false),
      (d: ReachEvaluation) => (d.lines[0].currency = null),
      (d: ReachEvaluation) => (d.lines[0].ways[0].usable = false),
      (d: ReachEvaluation) => (d.limits = []),
    ]) {
      expect(violations(vary(REAL_REACH_COMPLETE, change), REACH_EVALUATION)).not.toEqual([]);
    }
  });
});

describe('Asking what an account reaches', () => {
  it('is offered only by a core that answers it, in formats the console knows', async () => {
    const page = await ready();
    expect(q(page.el, 'ask-reach')).not.toBeNull();
    expect(q(page.el, 'reach-not-here')).toBeNull();
    expect(words(page.el.querySelector('.hint'))).toContain('Ask whether a subject can do something, or who can, or what one account reaches, according to');
    const reach = REACH_CAPABILITIES.reach!;
    for (const capabilities of [
      INVERSE_CAPABILITIES,
      { ...REACH_CAPABILITIES, reach: { ...reach, questionFormat: 'access-reach-question/2' } },
      { ...REACH_CAPABILITIES, reach: { ...reach, evaluationFormat: 'access-reach-evaluation/2' } },
    ]) {
      TestBed.resetTestingModule();
      const { el } = await ready(capabilities);
      expect(q(el, 'question-form')).not.toBeNull();
      expect(q(el, 'ask-reach')).toBeNull();
      expect(q(el, 'reach-not-here')).toBeNull();
      expect(words(el.querySelector('.hint'))).not.toContain('reaches');
    }
  });

  it('is offered without the inverse question too', async () => {
    const { el } = await ready({ ...REACH_CAPABILITIES, domains: REACH_CAPABILITIES.domains.map((d) => ({ ...d, questions: ['forward'] })) });
    expect(q(el, 'ask-reach')).not.toBeNull();
    expect(q(el, 'ask-inverse')).toBeNull();
  });

  it.each(['postgresql-privileges', 'active-directory-membership'])('says that %s has no such question yet, and nothing about what its accounts reach', async (domain) => {
    const page = await ready();
    click(page.el, 'ask-reach');
    page.render();
    type(page.el, 'domain', domain);
    page.render();
    expect(q(page.el, 'ask-reach')).toBeNull();
    expect((q(page.el, 'ask-forward') as HTMLInputElement).checked).toBe(true);
    expect(text(page.el, 'reach-not-here')).toBe('What one account reaches cannot be asked for this domain yet. This says nothing about what its accounts reach.');
  });

  it('is not offered for a domain that the core does not name, even Kubernetes', async () => {
    const { el } = await ready({ ...REACH_CAPABILITIES, reach: { ...REACH_CAPABILITIES.reach!, domains: [] } });
    expect(q(el, 'ask-reach')).toBeNull();
    expect(q(el, 'reach-not-here')).not.toBeNull();
  });

  it('says before asking what the answer is about', async () => {
    const page = await ready();
    expect(q(page.el, 'reach-scope')).toBeNull();
    click(page.el, 'ask-reach');
    page.render();
    const scope = text(page.el, 'reach-scope');
    expect(scope).toContain('Only for Kubernetes service accounts.');
    expect(scope).toContain('Only direct access: what the account could give itself with one more step is not in the list.');
    expect(scope).toContain('Only the last reading of the source.');
    expect(words(page.el.querySelector('#reach-within-hint'))).toBe(
      'This is where the rules hold, not where the account is. The bindings of the whole cluster are always included. Only within one namespace can the core say that the list is complete.',
    );
    for (const id of ['user', 'verb', 'suppose-groups', 'inverse-hint']) expect(q(page.el, id)).toBeNull();
  });

  it.each([
    ['in one namespace', REAL_REACH_COMPLETE],
    ['in every namespace', REAL_REACH_EVERY_NAMESPACE],
  ])('sends the question in the body only: %s', async (_, document) => {
    const { request, http } = await asked(document);
    expect(request.request.urlWithParams).toBe(REACH_EVALUATIONS_URL);
    expect(request.request.body).toEqual(document.question);
    expect(violations(request.request.body, REACH_QUESTION)).toEqual([]);
    http.expectNone(ACCESS_EVALUATIONS_URL);
    expect(location.href).not.toContain('reader');
  });

  it('keeps nothing of what is typed in the browser, and says when a value has a space', async () => {
    const page = await ready();
    click(page.el, 'ask-reach');
    page.render();
    const fields = all(page.el, 'form input') as HTMLInputElement[];
    expect(fields).toHaveLength(3);
    fields.forEach((f) => {
      expect(f.name).toBe('');
      expect(f.autocomplete).toBe('off');
      expect(f.getAttribute('spellcheck')).toBe('false');
    });
    expect(value(page.el, 'source')).toBe(''); // several sources: the console does not choose
    for (const id of ['account-namespace', 'account-name', 'within']) {
      expect(q(page.el, 'spaces')).toBeNull();
      type(page.el, id, 'a ');
      page.render();
      expect(q(page.el, 'spaces')).not.toBeNull();
      type(page.el, id, 'a');
      page.render();
    }
  });

  it('chooses the only source, and waits while another question runs', async () => {
    const { source } = REAL_REACH_COMPLETE.question;
    const single = await ready({ ...REACH_CAPABILITIES, domains: REACH_CAPABILITIES.domains.map((d) => ({ ...d, sources: [source] })) });
    click(single.el, 'ask-reach');
    single.render();
    expect(value(single.el, 'source')).toBe(source);
    TestBed.resetTestingModule();
    const page = await asked();
    expect(q(page.el, 'ask')!.getAttribute('aria-disabled')).toBe('true');
    click(page.el, 'ask');
    page.render();
    page.http.expectNone(REACH_EVALUATIONS_URL); // the first one was taken already
    click(page.el, 'cancel');
    page.render();
    expect(page.request.cancelled).toBe(true);
    expect(document.activeElement).toBe(q(page.el, 'ask'));
  });
});

describe('What the list can lack', () => {
  it('is said before everything else, with why', async () => {
    const { el } = await answered(REAL_REACH_EVERY_NAMESPACE);
    expect(text(el, 'incomplete')).toBe(
      'This list can lack rules: the account may reach more than it shows. It is about the bindings in the namespaces that are read and those of the whole cluster, and it is not complete, because:' +
        ' Only the namespaces that the source is configured to read were looked at. The account may have bindings in others. only-configured-namespaces',
    );
    expect(q(el, 'complete')).toBeNull();
    for (const id of ['counts', 'confirmed', 'unknown']) expect(before(q(el, 'incomplete')!, q(el, id)!)).toBe(true);
    expect(text(el, 'announcement')).toBe('Answer: 2 rules give access, 0 cannot be determined. The list is not complete: the account may reach more');
  });

  it('names the part of the source that was not read in full', async () => {
    const { el } = await answered(REAL_REACH_COVERAGE);
    expect(text(el, 'incomplete')).toContain('The last reading of this part of the source did not get all of it. coverage-partial');
    expect(text(el, 'incomplete')).not.toContain('no explanation');
  });

  it('is nothing only when the core says so, and only where it was asked', async () => {
    const { el } = await answered(REAL_REACH_COMPLETE);
    expect(text(el, 'complete')).toBe(
      'According to the core, no direct grant is missing from this list, for the bindings in namespace a and those of the whole cluster. That holds within the limits below.' +
        ' What the account reaches in other namespaces was not asked.',
    );
    expect(q(el, 'incomplete')).toBeNull();
    expect(q(el, 'not-observed')).toBeNull();
    expect(text(el, 'announcement')).toBe('Answer: 2 rules give access, 0 cannot be determined');
    expect(text((await answered(REAL_REACH_UNKNOWN)).el, 'complete')).toContain('The rules that cannot be determined stay open.');
  });

  it('includes the bindings that were not examined, by name', async () => {
    const { el } = await answered(REACH_CUT_SHORT);
    expect(text(el, 'incomplete')).toContain('it ran out before every binding was examined');
    expect(text(el, 'not-evaluated')).toContain('Nothing is known about these.');
    expect(text(el, 'not-evaluated')).toContain('In namespace a: 6');
    expect(all(q(el, 'not-evaluated') as HTMLElement, 'details li')).toHaveLength(6);
    expect(q(el, 'only-counted')).toBeNull();
    expect(text(el, 'counts')).toContain('Bindings not examined: 6.');
    expect(q((await answered(REAL_REACH_COMPLETE)).el, 'not-evaluated')).toBeNull();
  });

  it('includes the bindings that were only counted', async () => {
    const { el } = await answered(REACH_BUILT);
    expect(text(el, 'not-evaluated')).toContain('In the whole cluster: 2 In namespace a: 1500');
    expect(text(el, 'only-counted')).toBe('They are more than an answer names, so the core only counts them.');
    expect(q(el, 'not-evaluated')!.querySelector('details')).toBeNull();
  });

  it('is said of an account that nobody observed, before the lines', async () => {
    const { el } = await answered(REAL_REACH_NOT_OBSERVED);
    expect(text(el, 'not-observed')).toBe(
      'This service account was not observed. Its name may be wrong, or it may not exist. The list is about the name, and says nothing about a real account.',
    );
    expect(before(q(el, 'not-observed')!, q(el, 'confirmed')!)).toBe(true);
    expect(text(el, 'announcement')).toBe('Answer: 0 rules give access, 0 cannot be determined. The account was not observed');
  });
});

describe('An empty list', () => {
  it('says that nothing was found only where nothing is open, and where it looked', async () => {
    const { el } = await answered(REAL_REACH_EMPTY);
    expect(text(el, 'confirmed')).toBe('No rule was found that gives this account a direct access through the bindings in namespace a and those of the whole cluster.');
  });

  it.each([
    ['incomplete', REAL_REACH_EMPTY_INCOMPLETE, ['The list is not complete, for the reasons above.']],
    ['a role not found', REAL_REACH_ROLE_NOT_FOUND, ['The list is not complete, for the reasons above.']],
    ['not observed', REAL_REACH_NOT_OBSERVED, ['The account was not observed, so nothing follows for a real one.']],
    [
      'rules that nobody can tell about',
      vary(REAL_REACH_UNKNOWN, (d) => {
        d.lines = d.lines.filter((l) => l.outcome === 'UNKNOWN');
        d.counts.CONFIRMED = 0;
      }),
      ['Rules that cannot be determined, listed below: 2.'],
    ],
    [
      'bindings not examined',
      vary(REACH_CUT_SHORT, (d) => {
        d.lines = [];
        d.counts.CONFIRMED = 0;
      }),
      ['The list is not complete, for the reasons above.', 'Bindings that were not examined: 6.'],
    ],
  ])('is not "no access": %s', async (_, document, why) => {
    const { el } = await answered(document);
    expect(text(el, 'confirmed')).toMatch(/^No rule is confirmed\. This does not mean that the account reaches nothing:/);
    expect(all(q(el, 'still-open') as HTMLElement, 'li').map(words)).toEqual(why);
    expect(text(el, 'confirmed')).not.toContain('No rule was found');
  });

  it('says why a role that was not found matters', async () => {
    expect(text((await answered(REAL_REACH_ROLE_NOT_FOUND)).el, 'incomplete')).toContain(
      'A binding names a role that was not found. It may not exist, or may have been created between two readings and give something. role-not-found k8s.role-binding/b8',
    );
  });
});

describe('A rule in the list', () => {
  it('stands as it is written, with a * as a *, and where it holds', async () => {
    const { el } = await answered(REAL_REACH_WILDCARD);
    const [cluster, urls, everything] = lines(el, 'confirmed');
    expect(text(cluster, 'place')).toBe('In the whole cluster');
    expect(words(cluster)).toMatch(/^In the whole cluster, by the role lister Gives access, on uncertain evidence /);
    expect(['Verbs', 'API groups', 'Resources', 'Names', 'URL paths'].map((l) => written(cluster, l))).toEqual([
      'get list', 'Core group (the empty name)', 'pods nodes', 'Whatever the name', null,
    ]);
    expect(['Verbs', 'API groups', 'Resources', 'Names', 'URL paths'].map((l) => written(urls, l))).toEqual(['get', null, null, null, '/metrics /healthz*']);
    expect(text(everything, 'place')).toBe('In namespace a');
    expect(['Verbs', 'API groups', 'Resources', 'Names'].map((l) => written(everything, l))).toEqual(['*', '*', '*', 'Whatever the name']);
  });

  it('shows names, the empty one too, and never as "whatever the name"', async () => {
    const { el } = await answered(REAL_REACH_PARTS);
    expect(lines(el, 'confirmed').map((l) => written(l, 'Names'))).toEqual([
      'settings', 'Whatever the name', 'Whatever the name', 'The empty name (a request sent without a name) tls', 'Whatever the name',
    ]);
  });

  it('says it when a rule names nothing', async () => {
    const { el } = await answered(vary(REAL_REACH_COMPLETE, (d) => Object.assign(d.lines[0], { apiGroups: [], resources: [], names: [], urls: [] })));
    expect(['API groups', 'Resources'].map((l) => written(lines(el, 'confirmed')[0], l))).toEqual(['None written', 'None written']);
  });

  it('shows what it does not give, in sight and with the reason beside the resource', async () => {
    const { el } = await answered(REAL_REACH_PARTS);
    const [first, second, , , last] = lines(el, 'confirmed');
    expect(text(first, 'not-granted')).toBe(
      'Not given by this rule here: The server gets no name with a request for a whole collection, so a rule for names does not cover it. collection-request-has-no-name' +
        ' Verbs: deletecollection Resources: configmaps (core group) Names: settings',
    );
    expect(first.querySelector('[data-testid="not-granted"]')!.closest('details')).toBeNull();
    expect(all(second, '[data-testid="not-granted"] [data-testid="part"]').map(words)).toEqual([
      'There is no such request, so there is nothing to give. not-a-request Verbs: list Resources: pods/log (core group) Names: whatever the name',
      'This is about those of the resources that belong to the whole cluster: a binding in a namespace does not give them. resource-of-the-whole-cluster' +
        ' Verbs: get list Resources: nodes (core group) Names: whatever the name',
    ]);
    for (const id of ['not-granted', 'undecided', 'uncertain']) expect(q(last, id)).toBeNull();
  });

  it('shows what nobody can tell, never as given', async () => {
    const { el } = await answered(REAL_REACH_PARTS);
    const [first, , , fourth] = lines(el, 'confirmed');
    expect(text(first, 'undecided')).toBe(
      'Nobody can tell whether this is given: The server may not know the name when it decides, and the rule is for names only. name-not-known-when-authorized' +
        ' Verbs: create Resources: configmaps (core group) Names: settings',
    );
    expect(first.querySelector('[data-testid="undecided"]')!.closest('details')).toBeNull();
    expect(text(fourth, 'undecided')).toContain('Names: The empty name (a request sent without a name)');
  });

  it('shows what rests on something nobody observed, and claims no access for a rule that cannot be determined', async () => {
    const { el } = await answered(REAL_REACH_PARTS);
    const third = lines(el, 'confirmed')[2];
    expect(text(third, 'uncertain')).toBe(
      'Given, but resting on something nobody observed: It holds only if the resource is in a namespace, and nobody observed whether it is. resource-scope-not-observed' +
        ' Verbs: get list watch Resources: widgets (API group example.org) Names: whatever the name',
    );
    expect(third.querySelector('[data-testid="uncertain"]')!.closest('details')).toBeNull();
    const unknown = vary(REAL_REACH_UNKNOWN, (d) => (d.lines.find((l) => l.outcome === 'UNKNOWN')!.uncertain = structuredClone(REAL_REACH_PARTS.lines[2].uncertain)));
    expect(text(lines((await answered(unknown)).el, 'unknown')[0], 'uncertain')).toMatch(/^Would also rest on something nobody observed:/);
  });

  it('shows the parts about URLs', async () => {
    const { el } = await answered(REACH_BUILT);
    expect(text(lines(el, 'confirmed')[0], 'uncertain')).toContain('Verbs: get URLs: /healthz');
    expect(text(lines(el, 'confirmed')[0], 'uncertain')).not.toContain('Names:');
  });

  it('says that nobody can tell about a rule for a name with a *, and does not speak of an empty name', async () => {
    const { el } = await answered(
      vary(REAL_REACH_PARTS, (d) => {
        d.lines[3].names = ['app-*'];
        d.lines[3].undecided[0].names = ['app-*'];
      }),
    );
    const line = lines(el, 'confirmed')[3];
    expect(text(line, 'undecided')).toBe(
      'Nobody can tell whether this is given: The rule is for certain names only, and the core cannot tell whether a request carries one of them. request-name-not-given' +
        ' Verbs: get Resources: secrets (core group) Names: app-*',
    );
    expect(text(line, 'not-precise')).toBe('No question is prepared from this line: the rule has a *, so it names no exact request.');
  });

  it('is confirmed by one established way, and says which other is not', async () => {
    const { el } = await answered(
      vary(REAL_REACH_COMPLETE, (d) => d.lines[0].ways.push({ ...structuredClone(d.lines[0].ways[0]), kind: 'Group', name: 'system:serviceaccounts', usable: false })),
    );
    expect(all(lines(el, 'confirmed')[0], '[data-testid="ways"] li').map((w) => words(w).includes('(not established)'))).toEqual([false, true]);
  });

  it('that nobody can tell about is apart from the others, with why in sight', async () => {
    const { el } = await answered(REAL_REACH_UNKNOWN);
    expect(text(el, 'unknown')).toMatch(/^These are neither an access nor a missing one\. The evaluator cannot tell whether each of them gives something\./);
    const [first] = lines(el, 'unknown');
    expect(text(first, 'certainty')).toBe('Not determinable');
    expect(text(first, 'open')).toContain('Why it cannot be determined: More than one observed object has this name, so none of them was chosen. ambiguous-name k8s.role/R-twin-1');
    expect(first.querySelector('[data-testid="open"]')!.closest('details')).toBeNull();
    expect(words(first.querySelector('summary'))).toBe('Where this comes from, rule R-twin-1:1 by the binding b11');
    expect(q(first, 'reservations')).toBeNull();
    expect(text(first, 'ways')).toContain('the service account twin (not established)');
    expect(text(el, 'confirmed')).not.toContain('secrets');
    expect(lines(el, 'confirmed').map((l) => text(l, 'certainty'))).toEqual(['Gives access, on uncertain evidence']);
    expect(q(el, 'announcement')!.textContent).toContain('1 rule gives access, 2 cannot be determined');
    expect(text((await answered(REAL_REACH_COMPLETE)).el, 'unknown')).toBe('None of the evaluated rules.');
  });

  it('says how certain it is, and looks certain only on current evidence', async () => {
    const current = vary(REAL_REACH_COMPLETE, (d) => Object.assign(d.lines[0], { currency: 'CONTEMPORARY', reasons: [] }));
    const { el } = await answered(current);
    const tags = lines(el, 'confirmed').map((l) => q(l, 'certainty')!);
    expect(tags.map(words)).toEqual(['Gives access, on current evidence', 'Gives access, on uncertain evidence']);
    expect(tags.map((t) => t.classList.contains('tag-candidate'))).toEqual([false, true]);
    expect(text(lines(el, 'confirmed')[0], 'reservations')).toBe('');
  });

  it('gives its reservations, the ways to it and its references', async () => {
    const { el } = await answered(REAL_REACH_COMPLETE);
    const [first] = lines(el, 'confirmed');
    expect(words(first.querySelector('summary'))).toBe('Reservations (3) and where this comes from, rule R-secret-reader:1 by the binding b1');
    expect(text(first, 'reservations')).toContain('cross-consistency-scope');
    expect(text(first, 'ways')).toMatch(/^the service account reader /);
    expect(text(first, 'ways')).not.toContain('not established');
    expect(text(first, 'references')).toMatch(/^Binding: .*k8s\.role-binding b1 Role: .*k8s\.role R-secret-reader Rule: .*k8s\.policy-rule R-secret-reader:1$/);
    const silent = await answered(vary(REAL_REACH_COMPLETE, (d) => (d.lines[0].reasons = [])));
    expect(text(lines(silent.el, 'confirmed')[0], 'reservations')).toBe('The core gave no reason for the uncertain evidence.');
    expect(text(lines((await answered(REACH_BUILT)).el, 'confirmed')[0], 'ways')).toContain('its group system:serviceaccounts');
    const user = await answered(vary(REAL_REACH_COMPLETE, (d) => (d.lines[0].ways[0].kind = 'User')));
    expect(text(lines(user.el, 'confirmed')[0], 'ways')).toContain('its user name reader');
  });
});

describe('The rest of the answer', () => {
  it('counts the rules without effect, with why', async () => {
    const { el } = await answered(REACH_BUILT);
    expect(text(el, 'counts')).toBe('1 rule gives access, 1 cannot be determined, 3 without effect. Bindings not examined: 1502.');
    expect(text(el, 'without-effect')).toContain('The core counts them and does not name them.');
    expect(text(el, 'without-effect')).toContain('3: A binding in a namespace gives no URL. url-through-a-role-binding');
    expect(text((await answered(REAL_REACH_COMPLETE)).el, 'without-effect')).not.toContain('Why');
  });

  it('says that the time is that of the evaluation, and where to find that of the reading', async () => {
    const { el } = await answered(REAL_REACH_COMPLETE);
    expect(text(el, 'evaluated-at')).toBe(
      `Evaluated at ${REAL_REACH_COMPLETE.provenance.evaluatedAt}, on the last reading of the source. The answer does not say when that was: see Sources.`,
    );
    expect(q(el, 'evaluated-at')!.querySelector('a')!.getAttribute('href')).toBe('/sources');
    expect(text(el, 'reach-means')).toBe(
      'Only for Kubernetes service accounts, and only direct access. These are rules, not objects: a rule for Secrets does not say that there is one.',
    );
  });

  it('repeats the question, the limits and the provenance', async () => {
    const { el } = await answered(REAL_REACH_COMPLETE);
    expect(text(el, 'asked')).toContain('Account system:serviceaccount:a:reader');
    expect(text(el, 'asked')).toContain(REAL_REACH_COMPLETE.question.source);
    expect(text(el, 'asked')).toContain('Where The bindings in namespace a and those of the whole cluster');
    expect(text(el, 'asked')).toContain('L1');
    expect(all(el, '[data-testid="limits"] li').map(words)).toEqual(REAL_REACH_COMPLETE.limits);
    const provenance = text(el, 'provenance');
    for (const v of ['kubernetes-rbac-reach, version 1', 'Taken as given: authorizers Node,RBAC', REAL_REACH_COMPLETE.digests.question]) expect(provenance).toContain(v);
    const { epochs, configurationDigest } = REAL_REACH_COMPLETE.provenance;
    for (const v of [configurationDigest, ...Object.values(epochs)]) expect(provenance).toContain(v);
    const without = await answered(vary(REAL_REACH_COMPLETE, (d) => (d.limits = [])));
    expect(text(without.el, 'limits')).toBe('The core reported no limits, although every answer has some.');
  });

  it('has words for every code of the list, and shows another one as it is', async () => {
    const codes = [
      'another-namespace', 'collection-request-has-no-name', 'name-not-known-when-authorized', 'not-a-request', 'not-a-standard-http-method',
      'only-configured-namespaces', 'request-name-not-given', 'resource-of-the-whole-cluster', 'resource-scope-not-observed', 'role-not-found',
      'rule-names-nothing', 'url-through-a-role-binding', 'work-limit-reached', 'ambiguous-name', 'premise-unknown', 'facts-incomplete', 'facts-not-readable',
      'more-reasons', 'cross-consistency-scope', 'coverage-not-fresh', 'coverage-not-reported', 'evidence-stale',
      'coverage-abandoned-run', 'coverage-complete-not-eligible', 'coverage-failed', 'coverage-failed-run', 'coverage-never-attempted', 'coverage-partial',
      'coverage-rejected-run', 'coverage-unsupported', 'freshness-missing', 'freshness-never-observed', 'freshness-undetermined', 'not-requested-by-latest-attempt', 'outside-configured-scope',
    ];
    codes.forEach((code) => expect(reachMeaning(code), code).not.toBeNull());
    expect(reachMeaning('constructor')).toBeNull();
    const { el } = await answered(
      vary(REAL_REACH_PARTS, (d) => {
        d.lines[0].notGranted[0].reason = 'a-new-code';
        d.withoutEffectReasons = { 'another-new-code': 1 };
      }),
    );
    expect(text(lines(el, 'confirmed')[0], 'not-granted')).toContain('The console has no explanation of this code. a-new-code');
    expect(text(el, 'without-effect')).toContain('1: The console has no explanation of this code. another-new-code');
  });

  it('shows what is hidden in every text of the answer', async () => {
    for (const document of [REACH_BUILT, REACH_CUT_SHORT]) {
      for (const [place, changed] of overridden(document)) {
        if (/^(format|question\.(format|domain|subject\.\w+)|lines\.\d+\.namespace)$/.test(place)) continue; // fixed by the format, or by what was asked
        const page = await answered(changed);
        expect(q(page.el, 'reach-answer'), place).not.toBeNull();
        expect(carriesOverride(q(page.el, 'reach-answer') as HTMLElement), place).toBe(false);
      }
    }
    const asked = vary(REAL_REACH_COMPLETE, (d) => Object.assign(d.question, { subject: { kind: 'user', name: 'system:serviceaccount:a:x\u202Ey' }, within: 'a\u202Eb' }));
    asked.lines.forEach((l) => (l.namespace = asked.question.within));
    const { el } = await answered(asked);
    expect(carriesOverride(q(el, 'reach-answer') as HTMLElement)).toBe(false);
    expect(text(el, 'complete')).toContain('in namespace a‹U+202E›b');
  }, 60_000);

  it('says when the form has changed since', async () => {
    const page = await answered(REAL_REACH_COMPLETE);
    expect(q(page.el, 'edited')).toBeNull();
    type(page.el, 'account-name', 'other');
    page.render();
    expect(text(page.el, 'edited')).toContain('The answer is about the question it repeats.');
    expect(q(page.el, 'reach-answer')).not.toBeNull();
  });
});

describe('An answer that is not shown', () => {
  const line = (change: (l: ReachLine) => void) => (d: ReachEvaluation) => change(d.lines[0]);
  const cases: [string, ReachEvaluation, (d: ReachEvaluation) => void][] = [
    ['another format', REAL_REACH_COMPLETE, (d) => (d.format = 'access-reach-evaluation/2' as never)],
    ['another account', REAL_REACH_COMPLETE, (d) => (d.question.subject.name = 'system:serviceaccount:a:other')],
    ['another kind of subject', REAL_REACH_COMPLETE, (d) => (d.question.subject.kind = 'person' as never)],
    ['another source', REAL_REACH_COMPLETE, (d) => (d.question.source = 'other')],
    ['another domain', REAL_REACH_COMPLETE, (d) => (d.question.domain = 'postgresql-privileges')],
    ['another boundary', REAL_REACH_COMPLETE, (d) => (d.question.within = null)],
    ['a rule outside the namespace', REAL_REACH_COMPLETE, line((l) => (l.namespace = 'b'))],
    ['complete with what is missing', REAL_REACH_EVERY_NAMESPACE, (d) => (d.complete = true)],
    ['complete with bindings not examined', REACH_CUT_SHORT, (d) => Object.assign(d, { complete: true, why: [] })],
    ['incomplete without why', REAL_REACH_COMPLETE, (d) => (d.complete = false)],
    ['no word on whether it is complete', REAL_REACH_COMPLETE, (d) => delete (d as Partial<ReachEvaluation>).complete],
    ['no word on whether the account was observed', REAL_REACH_COMPLETE, (d) => delete (d as Partial<ReachEvaluation>).subjectObserved],
    ['more confirmed than listed', REAL_REACH_COMPLETE, (d) => (d.counts.CONFIRMED = 3)],
    ['more unknown than listed', REAL_REACH_COMPLETE, (d) => (d.counts.UNKNOWN = 1)],
    ['another number of bindings not examined', REACH_CUT_SHORT, (d) => (d.counts.NOT_EVALUATED = 5)],
    ['fewer bindings named than counted', REACH_CUT_SHORT, (d) => d.notEvaluated.bindings.pop()],
    ['bindings named and only counted', REACH_CUT_SHORT, (d) => (d.notEvaluated.onlyCounted = true)],
    ['only counted, and none', REAL_REACH_EVERY_NAMESPACE, (d) => (d.notEvaluated.onlyCounted = true)],
    ['no word on whether they are only counted', REACH_CUT_SHORT, (d) => delete (d.notEvaluated as Partial<ReachEvaluation['notEvaluated']>).onlyCounted],
    ['a number the console does not know', REAL_REACH_COMPLETE, (d) => Object.assign(d.counts, { POTENTIAL: 1 })],
    ['an outcome the list does not have', REAL_REACH_COMPLETE, line((l) => (l.outcome = 'DENIED' as never))],
    ['confirmed without a certainty', REAL_REACH_COMPLETE, line((l) => (l.currency = null))],
    ['confirmed by no way', REAL_REACH_COMPLETE, line((l) => (l.ways[0].usable = false))],
    ['a rule by no way at all', REAL_REACH_UNKNOWN, line((l) => (l.ways = []))],
    ['current, on something nobody observed', REAL_REACH_PARTS, (d) => (d.lines[2].currency = 'CONTEMPORARY')],
    ['unknown with a certainty', REAL_REACH_UNKNOWN, line((l) => (l.currency = 'UNCERTAIN'))],
    ['unknown without why', REAL_REACH_UNKNOWN, line((l) => (l.reasons = []))],
    ['a rule without verbs', REAL_REACH_COMPLETE, line((l) => (l.verbs = []))],
    ['a part without verbs', REAL_REACH_PARTS, line((l) => (l.notGranted[0].verbs = []))],
    ['a part without a reason', REAL_REACH_PARTS, line((l) => delete (l.notGranted[0] as Partial<ReachLine['notGranted'][number]>).reason)],
    ['a resource without its group', REAL_REACH_PARTS, line((l) => delete (l.notGranted[0].resources[0] as { apiGroup?: string }).apiGroup)],
    ['a reason without words', REAL_REACH_COMPLETE, line((l) => delete (l.reasons[0] as { detail?: string }).detail)],
    ['a count of nothing', REAL_REACH_COMPLETE, (d) => (d.withoutEffectReasons = { x: -1 })],
    ['a provenance that is no text', REAL_REACH_COMPLETE, (d) => (d.provenance.epochs = { x: 1 as never })],
    ...(['notGranted', 'undecided', 'uncertain', 'names', 'urls', 'apiGroups', 'resources', 'binding', 'role', 'rule', 'roleName', 'namespace'] as const).map(
      (field): [string, ReachEvaluation, (d: ReachEvaluation) => void] => [`a rule without ${field}`, REAL_REACH_COMPLETE, line((l) => delete (l as Partial<ReachLine>)[field])],
    ),
    ...(['why', 'limits', 'provenance', 'digests', 'notEvaluated', 'lines', 'counts', 'withoutEffectReasons', 'layer'] as const).map(
      (field): [string, ReachEvaluation, (d: ReachEvaluation) => void] => [`no ${field}`, REAL_REACH_COMPLETE, (d) => delete (d as Partial<ReachEvaluation>)[field]],
    ),
  ];
  it.each(cases)('%s', async (_, document, change) => {
    const { el } = await answered(vary(document, change), document);
    expect(q(el, 'reach-answer')).toBeNull();
    expect(text(el, 'unknown-format')).toContain('Conclude nothing from it.');
  });

  it('an answer to another question', async () => {
    const { el } = await answered(REAL_CONFIRMED as never, REAL_REACH_COMPLETE);
    expect(q(el, 'answer')).toBeNull();
    expect(q(el, 'unknown-format')).not.toBeNull();
  });

  it('but true answers that look odd are', async () => {
    for (const change of [
      (d: ReachEvaluation) => (d.lines.find((l) => l.outcome === 'UNKNOWN')!.ways[0].usable = true),
      (d: ReachEvaluation) => (d.withoutEffectReasons = { 'not-a-request': 4, 'another-namespace': 4 }),
    ]) {
      expect(q((await answered(vary(REAL_REACH_UNKNOWN, change))).el, 'reach-answer')).not.toBeNull();
    }
    const spent = vary(REAL_REACH_EVERY_NAMESPACE, (d) => (d.why = [{ code: 'work-limit-reached', detail: '' }]));
    expect(q((await answered(spent)).el, 'reach-answer')).not.toBeNull();
  });
});

describe('A refusal', () => {
  const refused = async (which: keyof typeof REAL_REACH_REFUSALS) => {
    TestBed.resetTestingModule();
    const page = await asked();
    const { status, body } = REAL_REACH_REFUSALS[which];
    page.request.flush(body, { status, statusText: 'x' });
    await settle(page.harness);
    expect(q(page.el, 'reach-answer')).toBeNull();
    return page.el;
  };

  it.each([
    ['lines', 'The account has more rules than one answer may hold.'],
    ['values', 'The rules of the account name more verbs, resources and names than one answer may hold.'],
  ] as const)('because of %s says what to do, and that it is no answer', async (which, first) => {
    const el = await refused(which);
    expect(text(el, 'access-refusal')).toContain('Stopped at a limit');
    expect(text(el, 'advice')).toBe(
      `${first} There is no shortened list, because a part of it would look like all of it. If you asked about every namespace, ask within one. If that is too much as well, ask whether the account has one access.`,
    );
    expect(text(el, 'no-conclusion')).toContain('Nothing was concluded about access');
    expect(q(el, 'retry')).toBeNull();
  });

  it.each(['subject', 'domain', 'within'] as const)('of the %s is about the question', async (which) => {
    const el = await refused(which);
    expect(text(el, 'access-refusal')).toContain('Question not accepted');
    expect(text(el, 'access-refusal')).toContain(REAL_REACH_REFUSALS[which].body.why);
    expect(q(el, 'advice')).toBeNull();
  });
});

describe('From a line to a precise question', () => {
  const PARTS = REAL_REACH_PARTS.lines;
  const rule = (change: Partial<ReachLine>): ReachLine => ({ ...structuredClone(REAL_REACH_COMPLETE.lines[0]), ...change });
  const names = (l: ReachLine) => {
    const found = permissions(l);
    return 'why' in found ? found.why : found.ask.map((p) => `${p.verb} ${p.url ?? `${p.apiGroup}/${p.resource}/${p.subresource ?? ''}`} ${p.namespace}/${p.name}`);
  };

  it.each([
    ['one permission', REAL_REACH_COMPLETE.lines[0], ['get /secrets/ a/null']],
    ['what the rule does not give, or nobody can tell, left out', PARTS[0], ['get /configmaps/ a/settings']],
    ['a subresource apart from its resource', PARTS[1], ['get /pods/ a/null', 'list /pods/ a/null', 'get /pods/log a/null']],
    ['an uncertain part kept', PARTS[2], ['get example.org/widgets/ a/null', 'list example.org/widgets/ a/null', 'watch example.org/widgets/ a/null']],
    ['a namespace by its own name', rule({ resources: ['namespaces'] }), ['get /namespaces/ a/a']],
    ['namespaces of another API group as anything else', rule({ apiGroups: ['x.org'], resources: ['namespaces'] }), ['get x.org/namespaces/ a/null']],
    ['list and watch in the whole cluster', rule({ namespace: null, verbs: ['get', 'list', 'watch'] }), ['list /secrets/ null/null', 'watch /secrets/ null/null']],
    ['deletecollection in the whole cluster', rule({ namespace: null, verbs: ['deletecollection'] }), NOT_PRECISE.place],
    ['URLs', rule({ namespace: null, apiGroups: [], resources: [], verbs: ['get', 'post'], urls: ['/a', '/b'] }), ['get /a null/null', 'post /a null/null', 'get /b null/null', 'post /b null/null']],
    ['a value written twice', rule({ verbs: ['get', 'get'], apiGroups: ['', ''] }), ['get /secrets/ a/null']],
    ['a * in the verbs', rule({ verbs: ['*'] }), NOT_PRECISE.wildcard],
    ['a * in the groups', rule({ apiGroups: ['*'] }), NOT_PRECISE.wildcard],
    ['a * in the resources', rule({ resources: ['*/scale'] }), NOT_PRECISE.wildcard],
    ['a * in the names', rule({ names: ['example.org/*'] }), NOT_PRECISE.wildcard],
    ['a * in the URLs', REAL_REACH_WILDCARD.lines[1], NOT_PRECISE.wildcard],
    ['several API groups', rule({ apiGroups: ['', 'apps'] }), NOT_PRECISE.groups],
    ['no API group', rule({ apiGroups: [] }), NOT_PRECISE.groups],
    ['several names', rule({ names: ['x', 'y'] }), NOT_PRECISE.names],
    ['the empty name', rule({ names: [''] }), NOT_PRECISE.names],
    ['get in the whole cluster', rule({ namespace: null }), NOT_PRECISE.place],
    ['a name in the whole cluster', rule({ namespace: null, verbs: ['list'], names: ['x'] }), NOT_PRECISE.place],
    ['nothing left', PARTS.find((l) => l.outcome === 'UNKNOWN')!, NOT_PRECISE.parts],
    ['too many', rule({ verbs: ['get', 'list', 'watch'], resources: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] }), NOT_PRECISE.many],
  ])('%s', (_, line, expected) => {
    expect(names(line)).toEqual(expected);
  });

  const part = { reason: 'x', verbs: ['get'], resources: [], names: [], urls: [] };
  const secrets = [{ apiGroup: '', resource: 'secrets' }];
  it.each([
    ['any verb', { ...part, verbs: ['*'], resources: secrets }],
    ['any resource', { ...part, resources: [{ apiGroup: '', resource: '*' }] }],
    ['any group', { ...part, resources: [{ apiGroup: '*', resource: 'secrets' }] }],
    ['no resource at all', part],
  ])('offers nothing that a part covers with %s', (_, covering) => {
    for (const list of ['notGranted', 'undecided'] as const) expect(names(rule({ [list]: [covering] }))).toBe(NOT_PRECISE.parts);
  });

  it.each([
    ['another verb', { ...part, verbs: ['list'], resources: secrets }],
    ['another resource', { ...part, resources: [{ apiGroup: '', resource: 'pods' }] }],
    ['another group', { ...part, resources: [{ apiGroup: 'apps', resource: 'secrets' }] }],
    ['a URL', { ...part, urls: ['/secrets'] }],
  ])('offers what a part about %s leaves', (_, other) => {
    expect(names(rule({ notGranted: [other] }))).toEqual(['get /secrets/ a/null']);
  });

  it('compares the URLs with the parts too', () => {
    const urls = { namespace: null, apiGroups: [], resources: [], urls: ['/a', '/b'] };
    expect(names(rule({ ...urls, notGranted: [{ ...part, urls: ['/a'] }] }))).toEqual(['get /b null/null']);
    expect(names(rule({ ...urls, undecided: [{ ...part, urls: ['/*'] }] }))).toBe(NOT_PRECISE.parts);
  });

  /** Opens the choice of a line, as a browser does. */
  const choose = (page: { render: () => void }, line: HTMLElement) => {
    const details = q(line, 'permissions') as HTMLDetailsElement;
    details.open = true;
    details.dispatchEvent(new Event('toggle'));
    page.render();
    return all(details, '[data-testid="prepare"]') as HTMLButtonElement[];
  };

  it('has controls that can be told apart without the line', async () => {
    const { el } = await answered(REAL_REACH_PARTS);
    const names = all(el, '[data-testid="line"] summary').map(words);
    expect(new Set(names).size).toBe(names.length);
    expect(names).toContain('Prepare a question about one permission, rule R-mixed:2 by the binding b10');
  });

  it('offers one control for each line, or says why there is none', async () => {
    const page = await answered(REAL_REACH_PARTS);
    const second = lines(page.el, 'confirmed')[1];
    expect(all(page.el, '[data-testid="prepare"]')).toEqual([]);
    expect(choose(page, second).map(words)).toEqual(['get pods in namespace a', 'list pods in namespace a', 'get pods/log in namespace a']);
    expect(text(second, 'permissions')).toContain(
      'It asks whether the account has this access, by whatever rule, on the last reading at that moment: the answer can differ from this line. Nothing is sent before you press Ask.',
    );
    expect(text(second, 'left-out')).toBe('Not offered: 3 that this rule does not give here, that nobody can tell, or that need a place it does not name.');
    expect(choose(page, lines(page.el, 'confirmed')[0]).map(words)).toEqual(['get configmaps named settings in namespace a']);
    const last = lines(page.el, 'confirmed')[4];
    choose(page, last);
    expect(q(last, 'left-out')).toBeNull();
    expect(text(lines(page.el, 'unknown')[0], 'not-precise')).toBe(`No question is prepared from this line: ${NOT_PRECISE.parts}.`);
    const wild = await answered(REAL_REACH_WILDCARD);
    expect(all(wild.el, '[data-testid="not-precise"]').map(words)).toEqual([NOT_PRECISE.wildcard, NOT_PRECISE.wildcard].map((w) => `No question is prepared from this line: ${w}.`));
  });

  it('fills the form with that question alone, keeps the list, and sends nothing', async () => {
    const page = await answered(REAL_REACH_PARTS);
    choose(page, lines(page.el, 'confirmed')[0])[0].click();
    page.render();
    page.render();
    expect((q(page.el, 'ask-forward') as HTMLInputElement).checked).toBe(true);
    page.http.expectNone(ACCESS_EVALUATIONS_URL);
    expect(document.activeElement).toBe(q(page.el, 'ask'));
    expect(q(page.el, 'reach-answer')).not.toBeNull();
    expect(text(page.el, 'prepared')).toBe(
      'The form holds a question about one permission of this list. Nothing was sent. The list stays until you press Ask, and then the answer replaces it.',
    );
    expect(before(q(page.el, 'prepared')!, q(page.el, 'reach-answer')!)).toBe(true);
    expect(text(page.el, 'announcement')).toBe('The form holds the question. Nothing was sent, and the list is still there');
    click(page.el, 'ask');
    page.render();
    const { request } = page.http.expectOne({ url: ACCESS_EVALUATIONS_URL, method: 'POST' });
    expect(request.body).toEqual({
      format: 'access-question/1', domain: 'kubernetes-rbac', source: REAL_REACH_PARTS.question.source,
      subject: { kind: 'user', name: 'system:serviceaccount:a:mixed' },
      request: { verb: 'get', apiGroup: '', resource: 'configmaps', subresource: null, namespace: 'a', name: 'settings', url: null },
      hypotheses: { declaredGroups: null },
    });
    expect(q(page.el, 'prepared')).toBeNull();
    expect(q(page.el, 'reach-answer')).toBeNull();
  });

  it('takes the namespace of the line, also from a list about every namespace', async () => {
    const page = await answered(REAL_REACH_EVERY_NAMESPACE);
    choose(page, lines(page.el, 'confirmed')[0])[0].click();
    page.render();
    page.render();
    expect(value(page.el, 'namespace')).toBe('a');
  });

  it('leaves nothing of what the form held before', async () => {
    const page = await answered(REAL_REACH_PARTS);
    const second = lines(page.el, 'confirmed')[1];
    const [pods, , log] = choose(page, second);
    log.click();
    page.render();
    page.render();
    expect(value(page.el, 'subresource')).toBe('log');
    type(page.el, 'object-name', 'one');
    click(page.el, 'suppose-groups');
    page.render();
    type(page.el, 'groups', 'ops');
    page.render();
    expect(q(page.el, 'prepared')).toBeNull(); // it is no longer the question that was prepared
    expect(q(page.el, 'edited')).not.toBeNull();
    pods.click();
    page.render();
    page.render();
    expect([value(page.el, 'subresource'), value(page.el, 'object-name'), value(page.el, 'resource')]).toEqual(['', '', 'pods']);
    expect((q(page.el, 'suppose-groups') as HTMLInputElement).checked).toBe(false);
    expect(q(page.el, 'groups')).toBeNull();
  });

  it('prepares a URL and a verb that is not among those of requests, in the domain of the list', async () => {
    const document = vary(REAL_REACH_WILDCARD, (d) => {
      d.lines[1].urls = ['/metrics'];
      d.lines[0] = { ...d.lines[0], namespace: 'a', verbs: ['impersonate'], resources: ['serviceaccounts'], names: ['x'] };
    });
    const page = await answered(document);
    type(page.el, 'domain', 'postgresql-privileges');
    page.render();
    choose(page, lines(page.el, 'confirmed')[1])[0].click();
    page.render();
    page.render();
    expect(value(page.el, 'domain')).toBe('kubernetes-rbac');
    expect((q(page.el, 'kind-url') as HTMLInputElement).checked).toBe(true);
    expect([value(page.el, 'verb'), value(page.el, 'url')]).toEqual(['get', '/metrics']);
    choose(page, lines(page.el, 'confirmed')[0])[0].click();
    page.render();
    page.render();
    expect([value(page.el, 'other-verb'), value(page.el, 'resource'), value(page.el, 'object-name')]).toEqual(['impersonate', 'serviceaccounts', 'x']);
  });
});
