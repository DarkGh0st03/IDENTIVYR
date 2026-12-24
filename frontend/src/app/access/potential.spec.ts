/*
 * Potential access on the access page (M2-11-b), through the real router, interceptor and HTTP testing backend, on answers of
 * the core (src/testing/potential-access-documents.ts).
 */
import { HttpErrorResponse } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { BUILT_POTENTIAL_CONTEMPORARY, REAL_CONFIRMED } from '../../testing/access-documents';
import { ACCESS_CAPABILITIES, ACCESS_EVALUATION, INVERSE_EVALUATION, violations } from '../../testing/contract-schema';
import { INVERSE_CAPABILITIES } from '../../testing/inverse-access-documents';
import { all, carriesOverride, open, overridden, q, settle } from '../../testing/page-harness';
import {
  NO_STEP_DENIED,
  POTENTIAL_CREATE_POD,
  POTENTIAL_GROUPS_UNKNOWN,
  POTENTIAL_IMPERSONATE,
  POTENTIAL_INHERIT_UNKNOWN,
  POTENTIAL_SELF_GRANT,
  POTENTIAL_SET_ROLE,
  POTENTIAL_UNDER_HYPOTHESIS,
  STEP_CAPABILITIES,
  STEP_WHO_KUBERNETES,
  UNDECIDED_STEP_DENIED,
  UNDECIDED_STEP_UNKNOWN,
} from '../../testing/potential-access-documents';
import { ACCESS_CAPABILITIES_URL, ACCESS_EVALUATIONS_URL, INVERSE_EVALUATIONS_URL, classifyAccessError } from './access-api';
import { codeMeaning, detailMeaning, unmodelledText } from './access-text';
import { AccessCapabilities, AccessEvaluation } from './access.models';

const NONE = 'one step away, and no direct access was found';
const MAYBE = 'one step away, and the subject may have the access already';
const POTENTIAL: ReadonlyArray<[string, AccessEvaluation, string, string]> = [
  ['run a pod', POTENTIAL_CREATE_POD, NONE, 'run a pod as this ServiceAccount'],
  ['impersonate', POTENTIAL_IMPERSONATE, NONE, 'act as this ServiceAccount by impersonation'],
  ['SET ROLE', POTENTIAL_SET_ROLE, NONE, 'switch to this role with SET ROLE'],
  ['grant to itself', POTENTIAL_SELF_GRANT, NONE, 'grant itself this role, which it administers'],
  ['groups not observed', POTENTIAL_GROUPS_UNKNOWN, MAYBE, 'run a pod as this ServiceAccount'],
  ['denied under a hypothesis', POTENTIAL_UNDER_HYPOTHESIS, `${NONE} under a hypothesis`, 'run a pod as this ServiceAccount'],
  ['inheritance not known', POTENTIAL_INHERIT_UNKNOWN, MAYBE, 'switch to this role with SET ROLE'],
];
const OTHERS: ReadonlyArray<[string, AccessEvaluation]> = [
  ['a step not decided, denied', UNDECIDED_STEP_DENIED],
  ['a step not decided, unknown', UNDECIDED_STEP_UNKNOWN],
  ['no step', NO_STEP_DENIED],
];

const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();
const vary = (document: AccessEvaluation, change: (d: AccessEvaluation) => void) => {
  const copy = structuredClone(document);
  change(copy);
  return copy;
};

async function page(document: unknown, inverse = false, capabilities: AccessCapabilities = STEP_CAPABILITIES): Promise<HTMLElement> {
  const { harness, http } = await open('/access');
  http.expectOne(ACCESS_CAPABILITIES_URL).flush(capabilities);
  const el = await settle(harness);
  const render = () => {
    TestBed.tick();
    harness.detectChanges();
  };
  if (inverse) {
    (q(el, 'ask-inverse') as HTMLElement).click();
    render();
  }
  const fields = { source: capabilities.domains[0].sources[0], ...(inverse ? {} : { user: 'alice' }), verb: 'get', resource: 'secrets', namespace: 'a' };
  for (const [id, value] of Object.entries(fields)) {
    const field = q(el, id) as HTMLInputElement;
    field.value = value;
    field.dispatchEvent(new Event(field.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
    render();
  }
  (q(el, 'ask') as HTMLElement).click();
  render();
  http.expectOne(inverse ? INVERSE_EVALUATIONS_URL : ACCESS_EVALUATIONS_URL).flush(document as object);
  await settle(harness);
  return el;
}

describe('Potential access contract', () => {
  it.each([...POTENTIAL.map(([name, d]) => [name, d] as const), ...OTHERS])('%s conforms to the format', (_, document) => {
    expect(violations(document, ACCESS_EVALUATION)).toEqual([]);
  });

  it('capabilities and the inverse answer conform, and a potential without its direct access does not', () => {
    expect(violations(STEP_CAPABILITIES, ACCESS_CAPABILITIES)).toEqual([]);
    expect(violations(STEP_WHO_KUBERNETES, INVERSE_EVALUATION)).toEqual([]);
    expect(violations(vary(POTENTIAL_SET_ROLE, (d) => delete d.directAccess), ACCESS_EVALUATION)).not.toEqual([]);
    expect(violations(vary(NO_STEP_DENIED, (d) => (d.directAccess = POTENTIAL_SET_ROLE.directAccess)), ACCESS_EVALUATION)).not.toEqual([]);
  });

  it('has a meaning for every code of these answers', () => {
    const documents = [...POTENTIAL.map(([, d]) => d), ...OTHERS.map(([, d]) => d)];
    const coded = documents.flatMap((d) => [...d.reasons, ...(d.residualConditions ?? []), ...(d.directAccess?.reasons ?? [])]);
    expect(coded.filter((c) => codeMeaning(c.code) === null)).toEqual([]);
    const composed = coded.filter((c) => c.code === 'path-not-modelled' || c.code === 'step-not-decided');
    expect(composed.length).toBeGreaterThan(20);
    expect(composed.filter((c) => detailMeaning(c.code, c.detail) === null)).toEqual([]);
    STEP_CAPABILITIES.domains.flatMap((d) => d.unmodelledPaths).forEach((p) => expect(unmodelledText(p)).not.toBe(p));
  });

  it.each(['work-limit', 'kubernetes-max-accounts', 'postgresql-max-roles'])('takes the refusal %s as a bound', (code) => {
    const error = new HttpErrorResponse({ status: 422, error: { format: 'access-refusal/1', code, why: 'x', meaning: '' } });
    expect(classifyAccessError(error)).toBe('limit');
  });
});

describe('Potential access', () => {
  it.each(POTENTIAL)('%s: the title follows what is known without the step', async (_, d, end, step) => {
    const el = await page(d);
    const title = `Potential, with uncertain evidence: ${end}`;
    expect(q(el, 'verdict')?.getAttribute('data-tone')).toBe('potential');
    expect(text(el, 'verdict-title')).toBe(title);
    expect(text(el, 'announcement')).toBe(`Answer: ${title}`);
    expect(text(el, 'verdict')).toContain(
      'The subject could take this access itself with the step below, if every open condition holds. Nobody saw it take the step, and the core does not say that the step would succeed. The evidence of the step has reservations too: the reasons below say which.',
    );
    expect(text(el, 'answer')).not.toMatch(/not an access now|does not have the access|has the access now/);
    expect(all(el, '[data-testid="path"] > li')).toHaveLength(d.path!.length);
    expect(all(el, '[data-testid="step"]')).toHaveLength(1);
    expect(text(el, 'step')).toBe(`The step, which nobody saw: the subject would have to ${step}.`);
    const at = d.path!.findIndex((s) => s.kind === 'IDENTITY_SWITCH');
    expect(all(el, '[data-testid="path"] > li')[at].querySelector('[data-testid="step"]')).not.toBeNull();
    for (const c of d.residualConditions!) {
      expect(text(el, 'conditions')).toContain(codeMeaning(c.code)!);
      expect(text(el, 'conditions')).toContain(c.detail);
    }
    for (const r of d.directAccess!.reasons) expect(text(el, 'direct')).toContain(`${codeMeaning(r.code)} ${r.code}`);
    expect(text(el, 'verdict')).toMatch(/^…\?Potential, with/);
    for (const id of ['missing-step', 'missing-direct', 'missing-path', 'missing-conditions', 'step-open']) expect(q(el, id)).toBeNull();
    expect(text(el, 'provenance')).toContain(
      `Evaluator of the access without the step${d.directAccess!.evaluator}, version ${d.directAccess!.evaluatorVersion}Digest of the access without the step${d.directAccess!.contentDigest}`,
    );
  });

  it.each([['SET ROLE', POTENTIAL_SET_ROLE], ['grant to itself', POTENTIAL_SELF_GRANT]] as const)('%s: names the indirect ways where a reason points at their list', async (_, d) => {
    const el = await page(d);
    const paths = STEP_CAPABILITIES.domains.find((x) => x.domain === d.question.domain)!.unmodelledPaths;
    expect(text(el, 'direct')).toContain('Indirect ways to the same effect are not evaluated: the list below names them.');
    expect(all(el, '[data-testid="unmodelled"] li').map((li) => li.textContent)).toEqual(paths.map(unmodelledText));
    expect(text(el, 'unmodelled-hint')).toBe('This answer says nothing about them.');
    expect(q(el, 'direct')!.compareDocumentPosition(q(el, 'unmodelled')!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('shows the list for a reason of the answer itself too, and not where nothing points at it', async () => {
    const own = await page(vary(POTENTIAL_GROUPS_UNKNOWN, (d) => d.reasons.push({ code: 'indirect-paths-not-modelled', detail: '' })));
    expect(q(own, 'unmodelled')).not.toBeNull();
    TestBed.resetTestingModule();
    expect(q(await page(POTENTIAL_GROUPS_UNKNOWN), 'unmodelled')).toBeNull();
    TestBed.resetTestingModule();
    expect(text(await page(NO_STEP_DENIED), 'unmodelled-hint')).toBe('The denial says nothing about them.');
  });

  it('is no established fact: one that says so is interpreted as nothing', async () => {
    const el = await page(vary(BUILT_POTENTIAL_CONTEMPORARY, (d) => (d.definitive = true)));
    expect(q(el, 'verdict')?.getAttribute('data-tone')).toBe('unrecognised');
    expect(text(el, 'verdict-title')).toBe('Answer not recognised');
  });

  it('reports a potential access without its path', async () => {
    const el = await page(vary(POTENTIAL_SET_ROLE, (d) => delete d.path));
    expect(text(el, 'missing-path')).toBe('The answer does not carry the steps it should.');
  });

  it('tells the evaluator of the access without the step from that of the step', async () => {
    const el = await page(vary(POTENTIAL_SET_ROLE, (d) => Object.assign(d.directAccess!, { evaluator: 'direct', evaluatorVersion: '7' })));
    expect(text(el, 'provenance')).toContain('Evaluator of the access without the stepdirect, version 7');
    expect(text(el, 'provenance')).toContain(`Evaluator${POTENTIAL_SET_ROLE.provenance.evaluator}, version ${POTENTIAL_SET_ROLE.provenance.evaluatorVersion}`);
  });

  it('keeps the parts in one order: verdict, access without the step, step, conditions', async () => {
    const el = await page(POTENTIAL_SET_ROLE);
    expect(all(el, '[data-testid="answer"] h4').map((h) => h.textContent)).toEqual([
      'Question answered',
      'The access without the step',
      'Reservations about the evidence',
      'The step, what allows it and what it leads to',
      'What must still hold',
      'Paths the evaluator does not model',
      'What this answer does not cover',
      'Provenance',
    ]);
  });

  it('says that a denied direct access is no proof that the subject cannot get it', async () => {
    const el = await page(POTENTIAL_CREATE_POD);
    expect(q(el, 'direct-conditional')).toBeNull();
    expect(text(el, 'direct')).toBe(
      'Denied, with uncertain evidence. This does not say that the subject cannot get the access. The denial has these reservations: ' +
        `${codeMeaning('cross-consistency-scope')} cross-consistency-scope As reported: DENIED UNCERTAIN not definitive`,
    );
  });

  it('says that the subject may have the access already, and why nobody can tell', async () => {
    const el = await page(POTENTIAL_GROUPS_UNKNOWN);
    expect(text(el, 'direct')).toBe(
      'Not determinable: the subject may have the access already. This is why: ' +
        `${codeMeaning('user-groups-not-observed')} user-groups-not-observed As reported: UNKNOWN no currency not definitive`,
    );
  });

  it('tells a denial without reservations from one with them', async () => {
    const el = await page(vary(BUILT_POTENTIAL_CONTEMPORARY, (d) => {
      d.directAccess = { ...d.directAccess!, outcome: 'DENIED', currency: 'CONTEMPORARY', definitive: true, reasons: [] };
    }));
    expect(text(el, 'verdict-title')).toBe(`Potential: ${NONE}`);
    expect(text(el, 'verdict')).toMatch(/^…Potential:/);
    expect(text(el, 'verdict')).not.toContain('reservations too');
    expect(text(el, 'direct')).toBe(
      'Denied. This does not say that the subject cannot get the access. The core reported no reservation about the denial. As reported: DENIED CONTEMPORARY definitive',
    );
  });

  it('claims nothing about the access without the step, if the answer does not say', async () => {
    const el = await page(vary(POTENTIAL_SET_ROLE, (d) => delete d.directAccess));
    expect(text(el, 'verdict-title')).toBe('Potential, with uncertain evidence: not a confirmed access');
    expect(text(el, 'missing-direct')).toBe('The answer does not say what is known of the access without the step. The subject may have it already.');
    expect(q(el, 'direct')).toBeNull();
    expect(text(el, 'provenance')).not.toContain('without the step');
  });

  it('puts the hypothesis of a direct denial beside it, although the step supposes nothing', async () => {
    const el = await page(vary(POTENTIAL_UNDER_HYPOTHESIS, (d) => d.directAccess!.conditionalOn.push('x')));
    expect(q(el, 'conditional')).toBeNull();
    expect(text(el, 'direct-conditional')).toBe(
      'This denial is about a hypothesis, not about the subject as observed.declared-groups ["staff"]x value not reported',
    );
  });

  it('says once that the whole answer is about a hypothesis', async () => {
    const el = await page(vary(POTENTIAL_UNDER_HYPOTHESIS, (d) => (d.conditionalOn = ['declared-groups'])));
    expect(text(el, 'verdict-title')).toBe(`Potential, with uncertain evidence: ${NONE} (under a hypothesis)`);
  });

  it('names the hypothesis in the title', async () => {
    const el = await page(vary(POTENTIAL_CREATE_POD, (d) => (d.conditionalOn = ['declared-groups'])));
    expect(text(el, 'verdict-title')).toBe(`Potential, with uncertain evidence: ${NONE} (under a hypothesis)`);
  });

  it.each([
    ['no step', (d: AccessEvaluation) => (d.path = d.path!.filter((s) => s.kind !== 'IDENTITY_SWITCH'))],
    ['two steps', (d: AccessEvaluation) => d.path!.push(d.path!.find((s) => s.kind === 'IDENTITY_SWITCH')!)],
  ])('reports %s where the format has one', async (_, change) => {
    const el = await page(vary(POTENTIAL_SET_ROLE, change));
    expect(text(el, 'missing-step')).toBe('The answer does not name one single step of the subject, as it should.');
  });

  it('shows a step it does not know as unexplained', async () => {
    const el = await page(vary(POTENTIAL_SET_ROLE, (d) => (d.path!.find((s) => s.kind === 'IDENTITY_SWITCH')!.name = 'toString')));
    expect(text(el, 'step')).toBe('The step, which nobody saw: the console has no explanation of this step.');
    expect(text(el, 'path')).toContain('toString');
  });

  it('marks no step in a confirmed access', async () => {
    const el = await page(vary(REAL_CONFIRMED, (d) => (d.path![0].kind = 'IDENTITY_SWITCH')));
    for (const id of ['step', 'missing-step', 'direct', 'missing-direct']) expect(q(el, id)).toBeNull();
    expect(text(el, 'answer')).toContain('How the access is derived');
  });

  const direct = (change: Record<string, unknown>) => (d: AccessEvaluation) => Object.assign(d.directAccess!, change);
  it.each<[string, AccessEvaluation, (d: AccessEvaluation) => void]>([
    ['with a denial', NO_STEP_DENIED, (d) => (d.directAccess = POTENTIAL_SET_ROLE.directAccess)],
    ['null', POTENTIAL_SET_ROLE, (d) => (d.directAccess = null as never)],
    ['as no object', POTENTIAL_SET_ROLE, (d) => (d.directAccess = 'DENIED' as never)],
    ['confirmed', POTENTIAL_SET_ROLE, direct({ outcome: 'CONFIRMED' })],
    ['denied without a currency', POTENTIAL_SET_ROLE, direct({ currency: null })],
    ['uncertain and definitive', POTENTIAL_SET_ROLE, direct({ definitive: true })],
    ['uncertain without a reason', POTENTIAL_SET_ROLE, direct({ reasons: [] })],
    ['contemporary, definitive not told', POTENTIAL_SET_ROLE, direct({ currency: 'CONTEMPORARY', definitive: null })],
    ['with malformed reasons', POTENTIAL_SET_ROLE, direct({ reasons: ['x'] })],
    ['with a malformed hypothesis', POTENTIAL_SET_ROLE, direct({ conditionalOn: [1] })],
    ['without its evaluator', POTENTIAL_SET_ROLE, direct({ evaluator: undefined })],
    ['without its version', POTENTIAL_SET_ROLE, direct({ evaluatorVersion: undefined })],
    ['without its digest', POTENTIAL_SET_ROLE, direct({ contentDigest: undefined })],
    ['confirmed without a currency', POTENTIAL_GROUPS_UNKNOWN, direct({ outcome: 'CONFIRMED' })],
    ['unknown with a currency', POTENTIAL_GROUPS_UNKNOWN, direct({ currency: 'UNCERTAIN' })],
    ['unknown and definitive', POTENTIAL_GROUPS_UNKNOWN, direct({ definitive: true })],
    ['unknown without a reason', POTENTIAL_GROUPS_UNKNOWN, direct({ reasons: [] })],
    ['unknown under a hypothesis', POTENTIAL_GROUPS_UNKNOWN, direct({ conditionalOn: ['x'] })],
  ])('does not show an answer whose direct access is %s', async (_, document, change) => {
    const el = await page(vary(document, change));
    expect(q(el, 'answer')).toBeNull();
    expect(q(el, 'unknown-format')).not.toBeNull();
  });

  it('does not show an answer with a step that has no findings', async () => {
    const el = await page(vary(POTENTIAL_SET_ROLE, (d) => delete (d.path![0] as Partial<NonNullable<AccessEvaluation['path']>[number]>).findings));
    expect(q(el, 'answer')).toBeNull();
    expect(q(el, 'unknown-format')).not.toBeNull();
  });

  it('shows hostile text by its code', async () => {
    expect(carriesOverride(await page(overridden(POTENTIAL_SET_ROLE)))).toBe(false);
  });
});

describe('A step that is not decided', () => {
  it('stands beside a denial, in the announcement too', async () => {
    const el = await page(UNDECIDED_STEP_DENIED);
    expect(text(el, 'step-open')).toBe('The core could not tell whether the subject could take the access itself. The reasons below name the step.');
    expect(text(el, 'announcement')).toMatch(/\. The core could not tell whether the subject could take the access itself$/);
    expect(text(el, 'reasons')).toContain(
      `Whether it could switch to this role with SET ROLE. ${codeMeaning('facts-not-readable')} set-role/16390/facts-not-readable`,
    );
    expect(text(el, 'reasons')).toContain('A view that reads with the privileges of another role view-of-another-role');
  });

  it('is only a reason of an answer that is not determinable', async () => {
    const el = await page(UNDECIDED_STEP_UNKNOWN);
    expect(text(el, 'verdict-title')).toBe('Not determinable');
    expect(q(el, 'step-open')).toBeNull();
    expect(text(el, 'reasons')).toContain('Whether it could run a pod as this ServiceAccount.');
  });

  it('is not claimed by a denial that decided every step', async () => {
    const el = await page(NO_STEP_DENIED);
    expect(q(el, 'step-open')).toBeNull();
    expect(text(el, 'announcement')).toBe('Answer: Denied, with uncertain evidence');
    expect(text(el, 'reasons')).toContain('Running a command in a running pod exec-in-a-running-pod');
  });

  it.each([
    ['path-not-modelled', 'toString'],
    ['step-not-decided', 'set-role'],
    ['step-not-decided', 'other/16390/facts-not-readable'],
    ['step-not-decided', 'set-role/16390/other'],
    ['cross-consistency-scope', 'bind'],
  ])('has no meaning for %s about %s', (code, detail) => {
    expect(detailMeaning(code, detail)).toBeNull();
  });
});

describe('Who has the access, beside potential access', () => {
  it('says that the denied and the undetermined could still take it', async () => {
    const el = await page(STEP_WHO_KUBERNETES, true);
    expect(text(el, 'no-steps')).toBe(
      'This answer does not look for steps. A subject counted as denied, or listed as not determinable, could still take the access itself. To know, ask about that subject alone.',
    );
  });

  it('does not send to a question that looks for no steps either', async () => {
    const el = await page(STEP_WHO_KUBERNETES, true, INVERSE_CAPABILITIES);
    expect(q(el, 'inverse-answer')).not.toBeNull();
    expect(q(el, 'no-steps')).toBeNull();
  });
});
